"""Recovery state classification across incident onset, peak, mitigation, and baseline return."""

from __future__ import annotations

import re
from typing import Any, Literal

from loglens.temporal.histogram import TemporalHistogram
from loglens.temporal.windows import format_utc_iso, format_window

RecoveryState = Literal[
    "ONGOING",
    "PARTIAL_RECOVERY",
    "RECOVERED",
    "RECURRENT",
    "INSUFFICIENT_DATA",
]

_MITIGATION_RE = re.compile(
    r"(?i)\b(?:rollback|rolled\s+back|reverted|mitigat(?:ed|ion)|restarted|scale[d]?\s+(?:up|out)|"
    r"circuit\s+breaker\s+(?:closed|reset)|failover\s+completed|recovered)\b"
)


_MITIGATION_TRIGGERS = (
    "roll",
    "revert",
    "mitigat",
    "restart",
    "scale",
    "circuit",
    "failover",
    "recover",
)


def is_mitigation_message(text: str) -> bool:
    """Return True if text describes a mitigation, rollback, or recovery action."""
    if not text:
        return False
    low = text.lower()
    if not any(t in low for t in _MITIGATION_TRIGGERS):
        return False
    return _MITIGATION_RE.search(text) is not None


def detect_recovery(
    error_histogram: TemporalHistogram,
    *,
    activity_histogram: TemporalHistogram | None = None,
    mitigation_epochs: list[float] | None = None,
    baseline_rate_per_bucket: float | None = None,
    min_sustained_buckets: int = 2,
    peak_count_min: int = 3,
) -> dict[str, Any]:
    """Classify incident recovery conservatively without treating missing logs as recovery.

    Requires:
    - A valid activity histogram or explicit non-zero trailing coverage before
      declaring `RECOVERED` (missing logs -> `INSUFFICIENT_DATA`).
    - Sustained trailing decline/baseline return across `min_sustained_buckets`.
    """
    result: dict[str, Any] = {
        "state": "INSUFFICIENT_DATA",
        "onset": None,
        "peak_time": None,
        "mitigation_times": [format_utc_iso(t) for t in sorted(mitigation_epochs or [])[:5]],
        "residual_failures": 0,
        "coverage_observed": False,
        "reason": "Insufficient temporal samples to classify recovery.",
    }

    timeline, start_b, end_b = error_histogram.dense_timeline()
    if not timeline or start_b is None or end_b is None or len(timeline) < 3:
        return result

    bsize = error_histogram.bucket_size_s
    num_slots = int((end_b - start_b) // bsize) + 1
    if num_slots != len(timeline):
        return result

    peak_idx = max(range(len(timeline)), key=lambda i: timeline[i])
    peak_val = timeline[peak_idx]
    if peak_val < peak_count_min:
        result["reason"] = (
            "Peak event count below minimum threshold for incident recovery analysis."
        )
        return result

    onset_idx = next((i for i, v in enumerate(timeline) if v > 0), peak_idx)
    onset_epoch = float(start_b + onset_idx * bsize)
    peak_epoch = float(start_b + peak_idx * bsize)
    result["onset"] = format_utc_iso(onset_epoch)
    result["peak_time"] = format_utc_iso(peak_epoch)
    result["peak_window"] = format_window(peak_epoch, peak_epoch + bsize)

    # Check activity coverage in trailing window to avoid mistaking missing logs for recovery.
    tail_start = max(0, len(timeline) - min_sustained_buckets)
    tail_err = timeline[tail_start:]
    trailing_covered = True
    if activity_histogram is not None and activity_histogram.buckets:
        tail_activity = 0
        for slot_i in range(tail_start, len(timeline)):
            slot_start = start_b + slot_i * bsize
            slot_end = slot_start + bsize
            for act_b, act_cnt in activity_histogram.buckets.items():
                act_end = act_b + activity_histogram.bucket_size_s
                if act_b < slot_end and act_end > slot_start:
                    tail_activity += act_cnt
        trailing_covered = tail_activity > 0
    result["coverage_observed"] = trailing_covered

    # Determine baseline tolerance per bucket.
    base_tol = (
        baseline_rate_per_bucket
        if baseline_rate_per_bucket is not None
        else max(0.0, min(1.0, peak_val * 0.1))
    )
    high_thresh = max(2.0, peak_val * 0.5)

    # Count post-peak residual failures.
    post_peak = timeline[peak_idx + 1 :]
    residual = sum(post_peak)
    result["residual_failures"] = residual

    if not post_peak or len(post_peak) < min_sustained_buckets:
        result["state"] = "ONGOING"
        result["reason"] = "Peak occurs at or near end of observation window."
        return result

    # Check for recurrence: peak -> low/baseline -> second spike >= high_thresh.
    saw_drop = False
    for val in post_peak[:-1]:
        if val <= max(1.0, base_tol * 1.5):
            saw_drop = True
        elif saw_drop and val >= high_thresh:
            result["state"] = "RECURRENT"
            result["reason"] = "Failure rate returned toward baseline then spiked again."
            return result

    if all(v == 0 for v in tail_err):
        if not trailing_covered:
            result["state"] = "INSUFFICIENT_DATA"
            result["reason"] = (
                "No trailing error events, but no background log activity observed either; "
                "missing logs cannot be treated as recovery."
            )
            return result
        if activity_histogram is None and residual == 0:
            # No background activity stream provided: conservatively note partial/recovered only
            # if mitigation occurred or we have explicit baseline return with active coverage.
            result["state"] = "PARTIAL_RECOVERY" if mitigation_epochs else "INSUFFICIENT_DATA"
            result["reason"] = (
                "Error stream stopped without independent background log coverage "
                "to confirm healthy traffic."
            )
            return result
        result["state"] = "RECOVERED"
        result["reason"] = (
            "Sustained zero-error trailing window with observed background log activity."
        )
        return result

    # Trailing window has declining non-zero residual failures.
    avg_tail = sum(tail_err) / len(tail_err)
    if avg_tail <= max(1.0, base_tol * 1.5) and avg_tail < peak_val * 0.35:
        if not trailing_covered:
            result["state"] = "INSUFFICIENT_DATA"
            result["reason"] = "Insufficient trailing log coverage to confirm recovery."
            return result
        result["state"] = "PARTIAL_RECOVERY"
        result["reason"] = (
            f"Failure rate declined from peak {peak_val} to avg {avg_tail:.2f}/bucket "
            f"with {residual} post-peak failure(s)."
        )
        return result

    result["state"] = "ONGOING"
    result["reason"] = f"Elevated failure activity continues (tail avg {avg_tail:.2f}/bucket)."
    return result
