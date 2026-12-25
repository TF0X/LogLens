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


def is_mitigation_message(text: str, *, text_lower: str | None = None) -> bool:
    """Return True if text describes a mitigation, rollback, or recovery action."""
    if not text:
        return False
    low = text_lower if text_lower is not None else text.lower()
    for t in _MITIGATION_TRIGGERS:
        if t in low:
            return _MITIGATION_RE.search(text) is not None
    return False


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

    if not error_histogram.buckets:
        return result

    # Project onto the complete observation window (union of activity & error bounds)
    # so recovery after an incident spike is not clipped to the last error event.
    act_timeline: list[int] | None = None
    if activity_histogram is not None and activity_histogram.buckets:
        bounds_s: list[float] = [float(min(error_histogram.buckets))]
        bounds_e: list[float] = [float(max(error_histogram.buckets))]
        if error_histogram.first_epoch_s is not None:
            bounds_s.append(error_histogram.first_epoch_s)
        if error_histogram.last_epoch_s is not None:
            bounds_e.append(error_histogram.last_epoch_s)
        bounds_s.append(float(min(activity_histogram.buckets)))
        bounds_e.append(float(max(activity_histogram.buckets)))
        if activity_histogram.first_epoch_s is not None:
            bounds_s.append(activity_histogram.first_epoch_s)
        if activity_histogram.last_epoch_s is not None:
            bounds_e.append(activity_histogram.last_epoch_s)

        win_start = min(bounds_s)
        win_end = max(bounds_e)
        mb = max(error_histogram.max_buckets, activity_histogram.max_buckets)
        timeline, start_b, bsize = error_histogram.project_onto_window(
            win_start, win_end, max_buckets=mb
        )
        act_timeline, _a_start, _a_bsize = activity_histogram.project_onto_window(
            win_start, win_end, max_buckets=mb
        )
        if len(timeline) < 3:
            return result
    else:
        timeline, start_b, end_b = error_histogram.dense_timeline()
        if not timeline or start_b is None or end_b is None or len(timeline) < 3:
            return result
        bsize = error_histogram.bucket_size_s
        num_slots = int((end_b - start_b) // bsize) + 1
        if num_slots != len(timeline):
            return result

    tail_start = max(0, len(timeline) - min_sustained_buckets)
    tail_err = timeline[tail_start:]
    peak_idx = max(range(len(timeline)), key=lambda i: timeline[i])
    peak_val = timeline[peak_idx]
    total_err = sum(timeline)
    if peak_val < peak_count_min and not (
        total_err >= max(8, peak_count_min * 3) and sum(tail_err) > 0
    ):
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
    trailing_covered = True
    if act_timeline is not None:
        tail_act = act_timeline[tail_start:]
        trailing_covered = sum(tail_act) > 0
    result["coverage_observed"] = trailing_covered

    # Determine baseline tolerance per bucket.
    base_tol = (
        baseline_rate_per_bucket
        if baseline_rate_per_bucket is not None
        else max(0.0, min(1.0, peak_val * 0.1))
    )
    quiet_thresh = max(0.0, base_tol * 1.5) if baseline_rate_per_bucket is not None else 0.0
    high_thresh = max(2.0, peak_val * 0.5)

    # Count post-peak residual failures.
    post_peak = timeline[peak_idx + 1 :]
    residual = sum(post_peak)
    result["residual_failures"] = residual

    # Check for recurrence across the ENTIRE timeline:
    # high spike -> quiet bucket(s) -> second high spike (>= high_thresh).
    saw_first_spike = False
    saw_quiet_gap = False
    for val in timeline:
        if not saw_first_spike:
            if val >= high_thresh:
                saw_first_spike = True
        elif not saw_quiet_gap:
            if val <= quiet_thresh:
                saw_quiet_gap = True
        elif val >= high_thresh:
            result["state"] = "RECURRENT"
            result["reason"] = "Failure rate returned toward baseline then spiked again."
            return result

    if not post_peak or len(post_peak) < min_sustained_buckets:
        result["state"] = "ONGOING"
        result["reason"] = "Peak occurs at or near end of observation window."
        return result

    if all(v == 0 for v in tail_err):
        if not trailing_covered:
            result["state"] = "INSUFFICIENT_DATA"
            result["reason"] = (
                "No trailing error events, but no background log activity observed either; "
                "missing logs cannot be treated as recovery."
            )
            return result
        if act_timeline is None and residual == 0:
            # No background activity stream provided: conservatively note partial/recovered only
            # if mitigation occurred or we have explicit baseline return with active coverage.
            result["state"] = "PARTIAL_RECOVERY" if mitigation_epochs else "INSUFFICIENT_DATA"
            result["reason"] = (
                "Error stream stopped without independent background log coverage "
                "to confirm healthy traffic."
            )
            return result
        if residual > 0 and mitigation_epochs:
            # Explicit mitigation/rollback followed by residual errors before quieting down.
            mit_after = [t for t in mitigation_epochs if t >= peak_epoch]
            if mit_after:
                last_mit = max(mit_after)
                res_after_mit = sum(
                    cnt
                    for idx, cnt in enumerate(timeline)
                    if (start_b + idx * bsize) >= last_mit and cnt > 0
                )
                if res_after_mit > 0:
                    result["state"] = "PARTIAL_RECOVERY"
                    result["residual_failures"] = res_after_mit
                    result["reason"] = (
                        f"Mitigation observed with {res_after_mit} post-mitigation residual "
                        "failure(s) before trailing zero-error window."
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
