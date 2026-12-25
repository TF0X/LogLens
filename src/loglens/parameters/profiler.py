"""Bounded-memory parameter statistics and conservative classification."""

from __future__ import annotations

import re

import numpy as np

from loglens.models import NumericStats, ParameterCategory, ParameterSummary

_NUM_WITH_UNIT_RE = re.compile(
    r"^(?P<num>-?\d+(?:\.\d+)?)(?P<unit>ns|us|µs|ms|s|m|h|b|kb|mb|gb|tb|%)?$",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{12,64}$", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")

_ID_NAME_HINTS = (
    "id",
    "uuid",
    "guid",
    "trace",
    "span",
    "request",
    "req",
    "session",
    "job",
    "run",
    "user",
    "order",
    "txn",
    "transaction",
    "correlation",
    "key",
    "pod",
    "container",
)
_NUMERIC_NAME_HINTS = (
    "duration",
    "latency",
    "elapsed",
    "timeout",
    "time_ms",
    "delay",
    "rtt",
    "size",
    "bytes",
    "count",
    "retries",
    "retry",
    "attempt",
    "pool",
    "active",
    "idle",
    "queue",
    "connections",
    "conns",
    "cpu",
    "mem",
    "memory",
    "usage",
    "percent",
    "pct",
    "rate",
    "limit",
    "threshold",
    "wait",
    "ms",
    "sec",
    "seconds",
)
_CONFIG_NAME_HINTS = (
    "config",
    "cfg",
    "setting",
    "param",
    "flag",
    "feature",
    "max_",
    "min_",
    "pool_size",
    "timeout_ms",
    "env",
    "version",
    "image",
    "mode",
    "log_level",
    "replicas",
    "enabled",
    "disabled",
)
_ENUM_NAME_HINTS = (
    "status",
    "state",
    "method",
    "action",
    "op",
    "operation",
    "type",
    "kind",
    "reason",
    "code",
    "phase",
    "stage",
    "role",
    "result",
    "outcome",
    "region",
    "zone",
    "env",
)


def classify_parameter(
    name: str,
    occurrence_count: int,
    distinct_count: int,
    numeric_count: int,
    sample_values: list[str],
) -> ParameterCategory:
    """Classify a parameter using name hints, regexes, types, and cardinality ratio."""
    norm = name.lower().replace("-", "_")

    # 1. Explicit timestamp signals
    if (
        "time" in norm
        and "timeout" not in norm
        and "time_ms" not in norm
        and any(_ISO_DATE_RE.match(v) for v in sample_values)
    ):
        return "timestamp"
    if sample_values and all(_ISO_DATE_RE.match(v) for v in sample_values):
        return "timestamp"

    # 2. Explicit config hints
    if any(hint in norm for hint in _CONFIG_NAME_HINTS):
        return "configuration"

    # 3. Identifier signals (name or value pattern)
    # Exception: numeric id-like counts shouldn't be treated as IDs if e.g. max_retries.
    if any(
        norm == h or norm.endswith(f"_{h}") or norm.startswith(f"{h}_") for h in _ID_NAME_HINTS
    ) and not any(nh in norm for nh in ("count", "size", "retries", "limit")):
        return "identifier"
    if sample_values and sum(
        1 for v in sample_values if _UUID_RE.match(v) or _HEX_ID_RE.match(v)
    ) >= max(1, len(sample_values) // 2):
        return "identifier"

    # 4. Numeric measurements
    if (
        numeric_count > 0
        and numeric_count >= int(occurrence_count * 0.8)
        and (
            any(hint in norm for hint in _NUMERIC_NAME_HINTS)
            or not any(hint in norm for hint in _ENUM_NAME_HINTS)
        )
    ):
        return "numeric"

    # 5. Enumeration (combining name hints + bounded cardinality + short token values)
    cardinality_ratio = distinct_count / max(1, occurrence_count)
    if any(hint in norm for hint in _ENUM_NAME_HINTS) and distinct_count <= 20:
        return "enumeration"
    if (
        occurrence_count >= 4
        and 1 < distinct_count <= 8
        and cardinality_ratio <= 0.5
        and all(len(v) <= 32 and " " not in v for v in sample_values)
    ):
        return "enumeration"

    return "unknown"


class ParameterAccumulator:
    """Bounded-memory accumulator for a single template parameter."""

    def __init__(
        self,
        name: str,
        max_tracked_values: int = 500,
        max_numeric_reservoir: int = 512,
    ) -> None:
        self.name = name
        self.max_tracked_values = max_tracked_values
        self.max_numeric_reservoir = max_numeric_reservoir

        self.occurrence_count = 0
        self.numeric_count = 0
        self.num_min: float | None = None
        self.num_max: float | None = None
        self.num_sum: float = 0.0
        self._num_reservoir: list[float] = []
        self._unit_counts: dict[str, int] = {}

        self._value_counts: dict[str, int] = {}
        self._distinct_capped = False
        self._sample_values: list[str] = []

    def add(self, raw_value: str) -> None:
        if type(raw_value) is str:
            val = raw_value
            if not val:
                return
            if val[0] <= " " or val[-1] <= " ":
                val = val.strip()
                if not val:
                    return
        else:
            val = str(raw_value).strip()
            if not val:
                return
        self.occurrence_count += 1

        # Track bounded sample list preserving first-seen diversity.
        sv = self._sample_values
        if len(sv) < 8 and val not in sv:
            sv.append(val)

        # Track bounded value frequency table using plain dict (faster than Counter).
        vc = self._value_counts
        prev = vc.get(val)
        if prev is not None:
            vc[val] = prev + 1
        elif len(vc) < self.max_tracked_values:
            vc[val] = 1
        else:
            self._distinct_capped = True

        # Fast-path pure numeric values (avoids regex sweep for integers/floats).
        ch0 = val[0]
        if ch0 in "0123456789-":
            last_ch = val[-1]
            num: float | None = None
            unit: str | None = None
            if "0" <= last_ch <= "9" or last_ch == ".":
                try:
                    num = float(val)
                except ValueError:
                    return
            elif last_ch in "sSmMhHbB%":
                match = _NUM_WITH_UNIT_RE.match(val)
                if match is None:
                    return
                try:
                    num = float(match.group("num"))
                except ValueError:
                    return
                unit = match.group("unit")
            else:
                return

            self.numeric_count += 1
            if unit:
                ul = unit.lower()
                self._unit_counts[ul] = self._unit_counts.get(ul, 0) + 1
            nmin = self.num_min
            self.num_min = num if (nmin is None or num < nmin) else nmin
            nmax = self.num_max
            self.num_max = num if (nmax is None or num > nmax) else nmax
            self.num_sum += num
            res = self._num_reservoir
            max_r = self.max_numeric_reservoir
            if len(res) < max_r:
                res.append(num)
            else:
                res[self.numeric_count % max_r] = num

    def summarize(self) -> ParameterSummary:
        distinct_count = len(self._value_counts)
        category = classify_parameter(
            name=self.name,
            occurrence_count=self.occurrence_count,
            distinct_count=distinct_count,
            numeric_count=self.numeric_count,
            sample_values=self._sample_values,
        )

        numeric_stats: NumericStats | None = None
        if (
            self.numeric_count > 0
            and self.num_min is not None
            and self.num_max is not None
            and category in ("numeric", "configuration", "unknown")
        ):
            avg = self.num_sum / self.numeric_count
            p50: float | None = None
            p95: float | None = None
            std: float | None = None
            if len(self._num_reservoir) >= 2:
                arr = np.asarray(self._num_reservoir, dtype=np.float64)
                p50 = round(float(np.percentile(arr, 50)), 2)
                p95 = round(float(np.percentile(arr, 95)), 2)
                std = round(float(np.std(arr)), 2)
            numeric_stats = NumericStats(
                count=self.numeric_count,
                min=round(self.num_min, 2),
                max=round(self.num_max, 2),
                avg=round(avg, 2),
                p50=p50,
                p95=p95,
                std=std,
            )

        unit = (
            max(self._unit_counts.items(), key=lambda kv: kv[1])[0] if self._unit_counts else None
        )
        top_values = sorted(self._value_counts.items(), key=lambda kv: -kv[1])[:5]
        has_changes = category == "configuration" and distinct_count > 1

        return ParameterSummary(
            name=self.name,
            category=category,
            occurrence_count=self.occurrence_count,
            distinct_count=distinct_count,
            distinct_is_exact=not self._distinct_capped,
            numeric=numeric_stats,
            top_values=top_values,
            sample_values=self._sample_values[:5],
            unit=unit,
            has_changes=has_changes,
        )
