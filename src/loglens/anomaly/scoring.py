"""Deterministic statistical scoring primitives (MAD, IQR, rolling avg, rate-of-change).

All helpers guard against zero-variance baselines, small sample sizes, and
division by zero, distinguishing `insufficient_evidence` from `normal`.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence

import numpy as np


def compute_mad(values: Sequence[float]) -> tuple[float, float] | None:
    """Return `(median, MAD)` or `None` when fewer than 3 samples exist."""
    if len(values) < 3:
        return None
    med = float(statistics.median(values))
    mad = float(statistics.median(abs(v - med) for v in values))
    return med, mad


def modified_z_score(value: float, values: Sequence[float]) -> float | None:
    """Compute Iglewicz-Hoaglin modified z-score using MAD.

    Returns `None` when sample size < 3 or when MAD is zero (caller should fall
    back to ratio-of-change / exact equality check rather than dividing by zero).
    """
    res = compute_mad(values)
    if res is None:
        return None
    med, mad = res
    if mad <= 0.0:
        return None
    return 0.6745 * (value - med) / mad


def compute_iqr_bounds(
    values: Sequence[float], multiplier: float = 1.5
) -> tuple[float, float, float, float] | None:
    """Return `(q1, q3, lower_fence, upper_fence)` or `None` if `< 4` samples."""
    if len(values) < 4:
        return None
    arr = np.asarray(values, dtype=np.float64)
    q1 = float(np.percentile(arr, 25))
    q3 = float(np.percentile(arr, 75))
    iqr = q3 - q1
    return q1, q3, q1 - multiplier * iqr, q3 + multiplier * iqr


def rolling_average(values: Sequence[float], window: int = 3) -> list[float]:
    """Compute simple trailing rolling average over `values`."""
    if not values or window <= 0:
        return []
    out: list[float] = []
    running = 0.0
    for idx, val in enumerate(values):
        running += val
        if idx >= window:
            running -= values[idx - window]
            out.append(running / window)
        else:
            out.append(running / (idx + 1))
    return out


def safe_rate_ratio(observed: float, baseline: float) -> float | None:
    """Compute `observed / baseline`, returning `None` when baseline <= 0."""
    if baseline <= 0.0:
        return None
    return observed / baseline


def safe_rate(numerator: float, denominator: float) -> float | None:
    """Compute rate only when denominator is strictly positive."""
    if denominator <= 0.0:
        return None
    return numerator / denominator


def percentile_compare(
    observed_p95: float | None,
    baseline_p95: float | None,
    min_ratio: float = 1.5,
) -> tuple[str, float | None]:
    """Compare observed p95 against baseline p95 safely.

    Returns `(status, ratio)` where status is `'degraded'`, `'normal'`, or
    `'insufficient_evidence'`.
    """
    if observed_p95 is None or baseline_p95 is None or baseline_p95 <= 0.0:
        return "insufficient_evidence", None
    ratio = observed_p95 / baseline_p95
    if ratio >= min_ratio:
        return "degraded", round(ratio, 2)
    return "normal", round(ratio, 2)
