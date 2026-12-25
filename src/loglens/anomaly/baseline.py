"""Historical baseline profile construction and deterministic fingerprinting."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from loglens.models import EventCluster


@dataclass
class TemplateBaseline:
    """Baseline statistics for one template key."""

    template: str
    semantic_signature: str
    count: int
    rate_per_min: float | None
    severity_counts: dict[str, int] = field(default_factory=dict)
    numeric_params: dict[str, dict[str, float | None]] = field(default_factory=dict)


@dataclass
class BaselineProfile:
    """Summary profile built from a baseline log file (or provisional self-baseline)."""

    fingerprint: str
    source_label: str
    duration_minutes: float
    total_events: int
    error_events: int
    error_rate: float | None
    is_self_baseline: bool = False
    templates: dict[str, TemplateBaseline] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "source_label": self.source_label,
            "duration_minutes": round(self.duration_minutes, 4),
            "total_events": self.total_events,
            "error_events": self.error_events,
            "error_rate": round(self.error_rate, 6) if self.error_rate is not None else None,
            "is_self_baseline": self.is_self_baseline,
            "template_count": len(self.templates),
        }


def _template_key(cluster: EventCluster) -> str:
    return f"{cluster.semantic_signature}||{cluster.template}"


def build_baseline_profile(
    clusters: list[EventCluster],
    *,
    total_events: int,
    duration_seconds: float,
    source_label: str,
    is_self_baseline: bool = False,
) -> BaselineProfile:
    """Construct a deterministic `BaselineProfile` from clustered baseline logs."""
    duration_min = duration_seconds / 60.0 if duration_seconds > 0 else 0.0
    error_events = sum(
        c.severity_counts.get("ERROR", 0) + c.severity_counts.get("FATAL", 0) for c in clusters
    )
    error_rate = (error_events / total_events) if total_events > 0 else None

    templates: dict[str, TemplateBaseline] = {}
    for c in clusters:
        key = _template_key(c)
        rate = (c.count / duration_min) if duration_min > 0 else None
        num_params: dict[str, dict[str, float | None]] = {}
        for p in c.parameters:
            if p.numeric is not None:
                num_params[p.name] = {
                    "min": p.numeric.min,
                    "max": p.numeric.max,
                    "avg": p.numeric.avg,
                    "p50": p.numeric.p50,
                    "p95": p.numeric.p95,
                    "std": p.numeric.std,
                    "count": float(p.numeric.count),
                }
        templates[key] = TemplateBaseline(
            template=c.template,
            semantic_signature=c.semantic_signature,
            count=c.count,
            rate_per_min=rate,
            severity_counts=dict(c.severity_counts),
            numeric_params=num_params,
        )

    canonical = json.dumps(
        {
            "source_label": source_label,
            "total_events": total_events,
            "duration_min": round(duration_min, 4),
            "templates": sorted(templates.keys()),
        },
        sort_keys=True,
    )
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]

    return BaselineProfile(
        fingerprint=fingerprint,
        source_label=source_label,
        duration_minutes=duration_min,
        total_events=total_events,
        error_events=error_events,
        error_rate=error_rate,
        is_self_baseline=is_self_baseline,
        templates=templates,
    )
