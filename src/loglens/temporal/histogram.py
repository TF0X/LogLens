"""Bounded-memory sparse temporal histogram with exact count conservation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from loglens.temporal.windows import (
    INTERVAL_LADDER_S,
    floor_bucket,
    format_interval,
    format_utc_iso,
    next_bucket_size,
    normalize_timestamp_utc,
    select_bucket_size,
)


@dataclass
class TemporalHistogram:
    """Per-template sparse UTC time histogram with adaptive bucket coarsening.

    Invariant: `sum(buckets.values()) + missing_timestamp_count == total_count`
    holds across out-of-order inserts and bucket coarsening merges.
    """

    max_buckets: int = 24
    bucket_size_s: int = INTERVAL_LADDER_S[0]
    buckets: dict[int, int] = field(default_factory=dict)
    total_count: int = 0
    missing_timestamp_count: int = 0
    first_epoch_s: float | None = None
    last_epoch_s: float | None = None
    _out_of_order_count: int = 0
    _prev_epoch_s: float | None = None

    def add(
        self,
        timestamp: datetime | None = None,
        timestamp_raw: str | None = None,
        *,
        epoch_s: float | None = None,
        count: int = 1,
    ) -> None:
        """Record `count` events at the given timestamp, coarsening buckets as needed."""
        self.total_count += count
        ts = epoch_s if epoch_s is not None else normalize_timestamp_utc(timestamp, timestamp_raw)
        if ts is None:
            self.missing_timestamp_count += count
            return

        prev_ep = self._prev_epoch_s
        if prev_ep is not None and ts < prev_ep:
            self._out_of_order_count += count
        self._prev_epoch_s = ts

        expanded = False
        first_ep = self.first_epoch_s
        last_ep = self.last_epoch_s
        if first_ep is None or ts < first_ep:
            self.first_epoch_s = ts
            expanded = True
        if last_ep is None or ts > last_ep:
            self.last_epoch_s = ts
            expanded = True

        # Only re-evaluate bucket resolution when the observed time span grows.
        bsize = self.bucket_size_s
        if expanded:
            f_ep = self.first_epoch_s
            l_ep = self.last_epoch_s
            if f_ep is not None and l_ep is not None:
                min_needed = select_bucket_size(l_ep - f_ep, self.max_buckets)
                if min_needed > bsize:
                    self._coarsen_to(min_needed)
                    bsize = self.bucket_size_s

        bkey = int(ts // bsize) * bsize
        buckets = self.buckets
        buckets[bkey] = buckets.get(bkey, 0) + count

        # Enforce hard bucket bound via lossless merging.
        if len(buckets) > self.max_buckets:
            while len(self.buckets) > self.max_buckets:
                self._coarsen_to(next_bucket_size(self.bucket_size_s))

    def _coarsen_to(self, new_size_s: int) -> None:
        """Merge sparse buckets into coarser `new_size_s` intervals conserving exact totals."""
        if new_size_s <= self.bucket_size_s:
            return
        merged: dict[int, int] = {}
        for bkey, cnt in self.buckets.items():
            target = int(bkey // new_size_s) * new_size_s
            merged[target] = merged.get(target, 0) + cnt
        self.buckets = merged
        self.bucket_size_s = new_size_s

    @property
    def timestamped_count(self) -> int:
        return self.total_count - self.missing_timestamp_count

    @property
    def out_of_order_count(self) -> int:
        return self._out_of_order_count

    def verify_invariant(self) -> bool:
        """Check exact event count conservation."""
        return (sum(self.buckets.values()) + self.missing_timestamp_count) == self.total_count

    def span_seconds(self) -> float:
        if self.first_epoch_s is None or self.last_epoch_s is None:
            return 0.0
        return max(0.0, self.last_epoch_s - self.first_epoch_s)

    def avg_events_per_min(self) -> float | None:
        """Return observed frequency (events/min), or None if duration is zero/missing."""
        if self.timestamped_count == 0 or self.first_epoch_s is None or self.last_epoch_s is None:
            return None
        span_s = max(self.last_epoch_s - self.first_epoch_s, float(self.bucket_size_s))
        return self.timestamped_count / (span_s / 60.0)

    def dense_timeline(self) -> tuple[list[int], int | None, int | None]:
        """Return compact dense bucket counts spanning active buckets (capped by max_buckets)."""
        if not self.buckets:
            return [], None, None
        start_b = min(self.buckets)
        end_b = max(self.buckets)
        num_slots = int((end_b - start_b) // self.bucket_size_s) + 1
        if num_slots <= max(self.max_buckets * 2, 48):
            timeline = [
                self.buckets.get(start_b + i * self.bucket_size_s, 0) for i in range(num_slots)
            ]
            return timeline, start_b, end_b
        # Very sparse range: return sorted active bucket counts without huge zero padding.
        sorted_keys = sorted(self.buckets)
        return [self.buckets[k] for k in sorted_keys], start_b, end_b

    def project_onto_window(
        self,
        window_start_s: float,
        window_end_s: float,
        *,
        max_buckets: int | None = None,
    ) -> tuple[list[int], int, int]:
        """Project this histogram's counts onto `[window_start_s, window_end_s]`."""
        mb = max_buckets or self.max_buckets
        span = max(0.0, window_end_s - window_start_s)
        target_bsize = max(self.bucket_size_s, select_bucket_size(span, mb))
        b_start = floor_bucket(window_start_s, target_bsize)
        b_end = floor_bucket(window_end_s, target_bsize)
        num_slots = int((b_end - b_start) // target_bsize) + 1
        timeline = [0] * max(1, num_slots)
        for bkey, cnt in self.buckets.items():
            # Assign each source bucket to the target slot containing its midpoint.
            mid = bkey + (self.bucket_size_s * 0.5)
            idx = int((mid - b_start) // target_bsize)
            idx = max(0, min(len(timeline) - 1, idx))
            timeline[idx] += cnt
        return timeline, b_start, target_bsize

    def to_dict(self) -> dict[str, Any]:
        """Serialize sparse representation deterministically for storage/JSON."""
        return {
            "max_buckets": self.max_buckets,
            "bucket_size_s": self.bucket_size_s,
            "bucket_label": format_interval(self.bucket_size_s),
            "total_count": self.total_count,
            "missing_timestamp_count": self.missing_timestamp_count,
            "out_of_order_count": self._out_of_order_count,
            "first_seen": format_utc_iso(self.first_epoch_s)
            if self.first_epoch_s is not None
            else None,
            "last_seen": format_utc_iso(self.last_epoch_s)
            if self.last_epoch_s is not None
            else None,
            "buckets": [[k, self.buckets[k]] for k in sorted(self.buckets)],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TemporalHistogram:
        """Reconstruct a `TemporalHistogram` from its serialized dictionary."""
        hist = cls(
            max_buckets=int(data.get("max_buckets", 24)),
            bucket_size_s=int(data.get("bucket_size_s", 1)),
            total_count=int(data.get("total_count", 0)),
            missing_timestamp_count=int(data.get("missing_timestamp_count", 0)),
            _out_of_order_count=int(data.get("out_of_order_count", 0)),
        )
        for pair in data.get("buckets", []):
            hist.buckets[int(pair[0])] = int(pair[1])
        first_seen = data.get("first_seen")
        last_seen = data.get("last_seen")
        hist.first_epoch_s = normalize_timestamp_utc(timestamp_raw=first_seen)
        hist.last_epoch_s = normalize_timestamp_utc(timestamp_raw=last_seen)
        return hist
