"""Deterministic statistical anomaly detection package."""

from loglens.anomaly.baseline import BaselineProfile, TemplateBaseline, build_baseline_profile
from loglens.anomaly.detector import detect_anomalies
from loglens.anomaly.scoring import (
    compute_iqr_bounds,
    compute_mad,
    modified_z_score,
    percentile_compare,
    rolling_average,
    safe_rate,
    safe_rate_ratio,
)

__all__ = [
    "BaselineProfile",
    "TemplateBaseline",
    "build_baseline_profile",
    "compute_iqr_bounds",
    "compute_mad",
    "detect_anomalies",
    "modified_z_score",
    "percentile_compare",
    "rolling_average",
    "safe_rate",
    "safe_rate_ratio",
]
