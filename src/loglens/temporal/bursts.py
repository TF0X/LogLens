"""Deterministic burst window, peak concentration, and quiet-period analysis."""

from __future__ import annotations

import statistics
from typing import Any

from loglens.temporal.histogram import TemporalHistogram
from loglens.temporal.windows import format_interval, format_utc_iso, format_window


def analyze_histogram_bursts(
    histogram: TemporalHistogram,
    *,
    burst_z_threshold: float = 2.0,
    min_quiet_buckets: int = 2,
) -> dict[str, Any]:
    """Compute peak window, burst duration, concentration, and quiet periods.

    Uses adaptive statistical thresholds (median/MAD and mean/std) rather than
    hardcoded incident windows or fixed thresholds.
    """
    timeline, start_b, end_b = histogram.dense_timeline()
    ts_count = histogram.timestamped_count
    avg_freq = histogram.avg_events_per_min()

    base: dict[str, Any] = {
        "first_seen": format_utc_iso(histogram.first_epoch_s)
        if histogram.first_epoch_s is not None
        else None,
        "last_seen": format_utc_iso(histogram.last_epoch_s)
        if histogram.last_epoch_s is not None
        else None,
        "window_label": format_window(histogram.first_epoch_s, histogram.last_epoch_s),
        "bucket_size_s": histogram.bucket_size_s,
        "bucket_label": format_interval(histogram.bucket_size_s),
        "total_count": histogram.total_count,
        "timestamped_count": ts_count,
        "missing_timestamp_count": histogram.missing_timestamp_count,
        "out_of_order_count": histogram.out_of_order_count,
        "avg_events_per_min": round(avg_freq, 3) if avg_freq is not None else None,
        "timeline": timeline,
        "timeline_start_epoch": start_b,
        "peak_window_start": None,
        "peak_window_end": None,
        "peak_window_label": None,
        "peak_count": 0,
        "concentration_pct": 0.0,
        "burst_duration_s": 0,
        "quiet_periods": [],
        "buckets": [[k, histogram.buckets[k]] for k in sorted(histogram.buckets)],
    }

    if not histogram.buckets or ts_count == 0 or start_b is None or end_b is None:
        return base

    sorted_keys = sorted(histogram.buckets)
    active_counts = [histogram.buckets[k] for k in sorted_keys]

    # Build contiguous slot sequence for peak/quiet detection if reasonably dense.
    bsize = histogram.bucket_size_s
    num_slots = int((end_b - start_b) // bsize) + 1
    is_dense = num_slots <= max(histogram.max_buckets * 2, 48)
    slots: list[tuple[int, int]] = (
        [
            (start_b + i * bsize, histogram.buckets.get(start_b + i * bsize, 0))
            for i in range(num_slots)
        ]
        if is_dense
        else [(k, histogram.buckets[k]) for k in sorted_keys]
    )
    vals = [c for _t, c in slots]

    peak_idx = max(range(len(vals)), key=lambda i: vals[i])
    peak_bucket_val = vals[peak_idx]

    # Adaptive burst threshold from median + MAD and mean + k*std (handles zero variance).
    med = float(statistics.median(vals))
    abs_devs = [abs(v - med) for v in vals]
    mad = float(statistics.median(abs_devs))
    mean_v = float(statistics.fmean(vals))
    std_v = float(statistics.pstdev(vals)) if len(vals) >= 2 else 0.0

    if len(vals) < 3 or (mad == 0.0 and std_v == 0.0):
        # Uniform or too few buckets: peak window is just the single peak bucket.
        burst_lo = peak_idx
        burst_hi = peak_idx
    else:
        mad_thresh = med + (1.4826 * mad * burst_z_threshold if mad > 0 else 0.0)
        std_thresh = mean_v + std_v * (burst_z_threshold * 0.5)
        # Ensure threshold sits strictly below the peak when there is meaningful elevation.
        threshold = max(2.0, min(max(mad_thresh, mean_v * 1.25), peak_bucket_val * 0.85))
        if std_v > 0 and max(vals) > mean_v + std_v:
            threshold = min(threshold, max(1.0, mean_v * 0.9, min(mad_thresh, std_thresh)))
        burst_lo = peak_idx
        burst_hi = peak_idx
        # Expand contiguously around the peak while elevated above baseline activity.
        while (
            burst_lo > 0
            and vals[burst_lo - 1] >= max(2.0, threshold * 0.5)
            and vals[burst_lo - 1] > med
        ):
            if not is_dense and (slots[burst_lo][0] - slots[burst_lo - 1][0]) > bsize:
                break
            burst_lo -= 1
        while (
            burst_hi < len(vals) - 1
            and vals[burst_hi + 1] >= max(2.0, threshold * 0.5)
            and vals[burst_hi + 1] > med
        ):
            if not is_dense and (slots[burst_hi + 1][0] - slots[burst_hi][0]) > bsize:
                break
            burst_hi += 1

    peak_start_epoch = float(slots[burst_lo][0])
    peak_end_epoch = float(slots[burst_hi][0] + bsize)
    peak_window_count = sum(vals[burst_lo : burst_hi + 1])
    concentration = round((peak_window_count / ts_count) * 100.0, 2)

    # Identify quiet periods (contiguous runs of zero-count buckets when dense,
    # or large inter-event gaps when sparse).
    quiet_periods: list[dict[str, Any]] = []
    if is_dense:
        q_start: int | None = None
        q_len = 0
        for b_epoch, cnt in slots:
            if cnt == 0:
                if q_start is None:
                    q_start = b_epoch
                q_len += 1
            else:
                if q_start is not None and q_len >= min_quiet_buckets:
                    q_end = q_start + q_len * bsize
                    quiet_periods.append(
                        {
                            "start": format_utc_iso(q_start),
                            "end": format_utc_iso(q_end),
                            "duration_s": q_len * bsize,
                            "window_label": format_window(q_start, q_end),
                        }
                    )
                q_start = None
                q_len = 0
        if q_start is not None and q_len >= min_quiet_buckets:
            q_end = q_start + q_len * bsize
            quiet_periods.append(
                {
                    "start": format_utc_iso(q_start),
                    "end": format_utc_iso(q_end),
                    "duration_s": q_len * bsize,
                    "window_label": format_window(q_start, q_end),
                }
            )
    else:
        min_gap_s = bsize * min_quiet_buckets
        for i in range(1, len(sorted_keys)):
            gap_start = sorted_keys[i - 1] + bsize
            gap_end = sorted_keys[i]
            if gap_end - gap_start >= min_gap_s:
                quiet_periods.append(
                    {
                        "start": format_utc_iso(gap_start),
                        "end": format_utc_iso(gap_end),
                        "duration_s": gap_end - gap_start,
                        "window_label": format_window(gap_start, gap_end),
                    }
                )

    base.update(
        {
            "peak_window_start": format_utc_iso(peak_start_epoch),
            "peak_window_end": format_utc_iso(peak_end_epoch),
            "peak_window_label": format_window(peak_start_epoch, peak_end_epoch),
            "peak_count": peak_window_count,
            "concentration_pct": concentration,
            "burst_duration_s": int(peak_end_epoch - peak_start_epoch),
            "quiet_periods": quiet_periods[:8],
            "active_buckets": len(active_counts),
        }
    )
    return base
