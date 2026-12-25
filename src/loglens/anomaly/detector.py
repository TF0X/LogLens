"""Deterministic statistical anomaly detector separating facts from inferences."""

from __future__ import annotations

import statistics
from typing import Any

from loglens.anomaly.baseline import BaselineProfile, _template_key
from loglens.anomaly.scoring import (
    compute_iqr_bounds,
    modified_z_score,
    percentile_compare,
    safe_rate,
    safe_rate_ratio,
)
from loglens.config import AnomalyConfig
from loglens.models import EventCluster
from loglens.temporal.histogram import TemporalHistogram
from loglens.temporal.windows import format_window

_LATENCY_NAMES = ("duration", "latency", "elapsed", "wait_ms", "duration_ms", "rtt", "time_ms")
_DISCRETE_PARAM_NAMES = frozenset(
    {
        "status",
        "http_status",
        "status_code",
        "code",
        "error_code",
        "exit_code",
        "port",
        "pid",
        "attempt",
        "retry",
        "retries",
        "count",
        "seq",
        "line",
        "shard",
        "worker",
    }
)


def _dominant_severity(severity_counts: dict[str, int]) -> str:
    if not severity_counts:
        return "UNKNOWN"
    order = {"FATAL": 5, "ERROR": 4, "WARN": 3, "INFO": 2, "DEBUG": 1, "TRACE": 0, "UNKNOWN": -1}
    return max(severity_counts.items(), key=lambda kv: (kv[1], order.get(kv[0], -1)))[0]


def _severity_rank(sev: str) -> int:
    return {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARN": 3, "ERROR": 4, "FATAL": 5}.get(sev, -1)


def _find_step_change_window(timeline: list[int]) -> tuple[int, int, int] | None:
    """Detect a sustained error step-on / step-off regime where median masks the burst.

    Returns `(start_idx, end_idx_exclusive, active_sum)` when at least 3 quiet (`0`)
    buckets coexist with a contiguous elevated run (`>= 3` buckets, `sum >= 8`, avg `>= 2`).
    """
    if len(timeline) < 6:
        return None
    zero_buckets = sum(1 for v in timeline if v == 0)
    if zero_buckets < 3:
        return None
    # Find longest contiguous run of elevated (>= 1) buckets containing substantial mass.
    best: tuple[int, int, int] | None = None
    i = 0
    n = len(timeline)
    while i < n:
        if timeline[i] >= 1:
            j = i
            total = 0
            while j < n and timeline[j] >= 1:
                total += timeline[j]
                j += 1
            run_len = j - i
            avg = total / run_len
            if (
                run_len >= 3
                and total >= 8
                and (
                    avg >= 2.0
                    or (run_len >= 4 and zero_buckets >= 4 and total >= 10 and avg >= 1.5)
                )
                and (best is None or total > best[2])
            ):
                best = (i, j, total)
            i = j
        else:
            i += 1
    return best


def detect_anomalies(
    clusters: list[EventCluster],
    *,
    histograms: dict[str, TemporalHistogram] | None = None,
    burst_summaries: dict[str, dict[str, Any]] | None = None,
    baseline: BaselineProfile | None = None,
    error_histogram: TemporalHistogram | None = None,
    total_events: int = 0,
    duration_seconds: float = 0.0,
    session_start_epoch: float | None = None,
    session_end_epoch: float | None = None,
    config: AnomalyConfig | None = None,
) -> dict[str, Any]:
    """Run deterministic statistical anomaly checks across clusters and temporal profiles.

    Explicitly separates `observed_facts` from `inference` and reports
    `insufficient_evidence` instead of assuming normal behavior when samples or
    denominators are too small.
    """
    cfg = config or AnomalyConfig()
    hists = histograms or {}
    bursts = burst_summaries or {}
    duration_min = duration_seconds / 60.0 if duration_seconds > 0 else 0.0

    # Derive global observation window from provided bounds or all histograms.
    g_start = session_start_epoch
    g_end = session_end_epoch
    if (g_start is None or g_end is None) and hists:
        starts = [h.first_epoch_s for h in hists.values() if h.first_epoch_s is not None]
        ends = [h.last_epoch_s for h in hists.values() if h.last_epoch_s is not None]
        if starts and ends:
            g_start = min(starts) if g_start is None else g_start
            g_end = max(ends) if g_end is None else g_end

    anomalies: list[dict[str, Any]] = []
    insufficient_checks: list[str] = []

    def _emit(
        *,
        kind: str,
        title: str,
        ref_id: str | None,
        score: float,
        evidence_refs: list[str],
        services: list[str],
        baseline_label: str | None = None,
        observed_label: str | None = None,
        increase_label: str | None = None,
        window_label: str | None = None,
        window_start_epoch: float | None = None,
        window_end_epoch: float | None = None,
        observed_facts: dict[str, Any] | None = None,
        inference: str = "",
    ) -> None:
        anomalies.append(
            {
                "anomaly_id": "",  # Assigned after deterministic sorting.
                "kind": kind,
                "title": title,
                "template": ref_id,
                "score": round(score, 3),
                "evidence_refs": sorted(set(evidence_refs)),
                "services": sorted(set(services)),
                "baseline": baseline_label,
                "observed": observed_label,
                "increase": increase_label,
                "window": window_label,
                "window_start_epoch": window_start_epoch,
                "window_end_epoch": window_end_epoch,
                "observed_facts": observed_facts or {},
                "inference": inference,
                "source_mode": "historical_baseline"
                if (baseline is not None and not baseline.is_self_baseline)
                else "self_baseline",
            }
        )

    # 1. Global error-rate increase (only when valid denominator exists in both).
    if total_events >= cfg.min_samples:
        obs_errors = sum(
            c.severity_counts.get("ERROR", 0) + c.severity_counts.get("FATAL", 0) for c in clusters
        )
        obs_err_rate = safe_rate(obs_errors, total_events)
        if baseline is not None and baseline.error_rate is not None and obs_err_rate is not None:
            diff_pp = (obs_err_rate - baseline.error_rate) * 100.0
            ratio = safe_rate_ratio(obs_err_rate, baseline.error_rate)
            if (
                diff_pp >= cfg.error_rate_increase_pp
                or (diff_pp >= 2.0 and ratio is not None and ratio >= 4.0)
            ) and (ratio is None or ratio >= 2.0):
                err_refs = [
                    c.ref_id
                    for c in clusters
                    if c.severity_counts.get("ERROR", 0) + c.severity_counts.get("FATAL", 0) > 0
                ][:5]
                err_svcs = sorted({s for c in clusters for s in c.services if c.ref_id in err_refs})
                _emit(
                    kind="error_rate_increase",
                    title="Error rate increase",
                    ref_id=err_refs[0] if err_refs else None,
                    score=min(100.0, 40.0 + diff_pp),
                    evidence_refs=err_refs,
                    services=err_svcs,
                    baseline_label=f"{baseline.error_rate * 100:.2f}%",
                    observed_label=f"{obs_err_rate * 100:.2f}%",
                    increase_label=f"{ratio:.1f}x" if ratio is not None else f"+{diff_pp:.1f}pp",
                    observed_facts={
                        "observed_errors": obs_errors,
                        "total_events": total_events,
                        "baseline_error_rate_pct": round(baseline.error_rate * 100, 2),
                        "observed_error_rate_pct": round(obs_err_rate * 100, 2),
                    },
                    inference=(
                        "Statistical deviation from provided baseline error rate "
                        "(correlation only; root cause requires verification)."
                    ),
                )
    else:
        insufficient_checks.append(
            f"global_error_rate: only {total_events} event(s) (min={cfg.min_samples})"
        )

    seen_baseline_keys: set[str] = set()

    # 2. Per-template checks.
    for c in clusters:
        key = _template_key(c)
        b_tmpl = baseline.templates.get(key) if baseline is not None else None
        if b_tmpl is not None:
            seen_baseline_keys.add(key)

        hist = hists.get(c.ref_id)
        burst = bursts.get(c.ref_id)
        win_label = burst.get("peak_window_label") if burst else None
        win_start_ep = None
        win_end_ep = None
        if burst and burst.get("peak_window_start"):
            from loglens.temporal.windows import normalize_timestamp_utc

            win_start_ep = normalize_timestamp_utc(timestamp_raw=burst["peak_window_start"])
        if burst and burst.get("peak_window_end"):
            from loglens.temporal.windows import normalize_timestamp_utc

            win_end_ep = normalize_timestamp_utc(timestamp_raw=burst["peak_window_end"])

        err_count = c.severity_counts.get("ERROR", 0) + c.severity_counts.get("FATAL", 0)
        is_error_tmpl = err_count > 0

        # 2a. New error template (only when historical baseline is supplied).
        if (
            baseline is not None
            and not baseline.is_self_baseline
            and b_tmpl is None
            and is_error_tmpl
            and c.count >= 1
        ):
            _emit(
                kind="new_error_template",
                title="New error template",
                ref_id=c.ref_id,
                score=min(95.0, 55.0 + min(30.0, c.count * 0.5)),
                evidence_refs=[c.ref_id],
                services=c.services,
                baseline_label="0 events",
                observed_label=f"{c.count} events",
                window_label=win_label
                or (
                    format_window(hist.first_epoch_s, hist.last_epoch_s)
                    if hist is not None
                    else None
                ),
                window_start_epoch=win_start_ep or (hist.first_epoch_s if hist else None),
                window_end_epoch=win_end_ep or (hist.last_epoch_s if hist else None),
                observed_facts={"count": c.count, "template": c.template},
                inference="Template was not present in the supplied baseline file.",
            )

        # 2b. Frequency spike against historical baseline rate.
        obs_rate = (c.count / duration_min) if duration_min > 0 else None
        if b_tmpl is not None and b_tmpl.rate_per_min is not None and obs_rate is not None:
            if c.count >= cfg.min_samples:
                ratio = safe_rate_ratio(obs_rate, b_tmpl.rate_per_min)
                if ratio is not None and ratio >= cfg.spike_ratio_threshold:
                    _emit(
                        kind="frequency_spike",
                        title="Error frequency spike" if is_error_tmpl else "Event frequency spike",
                        ref_id=c.ref_id,
                        score=min(100.0, 50.0 + min(50.0, ratio)),
                        evidence_refs=[c.ref_id],
                        services=c.services,
                        baseline_label=f"{b_tmpl.rate_per_min:.2f} events/min",
                        observed_label=f"{obs_rate:.2f} events/min",
                        increase_label=f"{ratio:.0f}x" if ratio >= 10 else f"{ratio:.1f}x",
                        window_label=win_label,
                        window_start_epoch=win_start_ep,
                        window_end_epoch=win_end_ep,
                        observed_facts={
                            "baseline_rate_per_min": round(b_tmpl.rate_per_min, 3),
                            "observed_rate_per_min": round(obs_rate, 3),
                            "count": c.count,
                        },
                        inference="Observed rate exceeds baseline threshold.",
                    )
            else:
                insufficient_checks.append(
                    f"frequency_spike:{c.ref_id}: count={c.count} < min={cfg.min_samples}"
                )

        # 2c. Self-baseline temporal burst & step-change detection on the FULL session timeline.
        # Allow short concentrated ERROR/FATAL bursts (>= 3 events) to be evaluated too.
        min_burst_samples = min(cfg.min_samples, 3) if is_error_tmpl else cfg.min_samples
        if hist is not None and hist.timestamped_count >= min_burst_samples:
            if g_start is not None and g_end is not None and g_end > g_start:
                timeline, tl_start, tl_bsize = hist.project_onto_window(g_start, g_end)
            else:
                timeline, raw_start, _ = hist.dense_timeline()
                tl_start = raw_start or 0
                tl_bsize = hist.bucket_size_s

            if len(timeline) >= 4:
                peak_idx = max(range(len(timeline)), key=lambda i: timeline[i])
                peak_bucket_val = timeline[peak_idx]
                med = float(statistics.median(timeline))
                zero_frac = sum(1 for v in timeline if v == 0) / len(timeline)
                mz = modified_z_score(float(peak_bucket_val), [float(x) for x in timeline])
                iqr = compute_iqr_bounds([float(x) for x in timeline], cfg.iqr_multiplier)

                # Compute contiguous burst window around the peak on the global timeline.
                lo_i = peak_idx
                hi_i = peak_idx
                burst_floor = max(1, int(med + 1)) if med > 0 else 1
                while lo_i > 0 and timeline[lo_i - 1] >= burst_floor and timeline[lo_i - 1] > med:
                    lo_i -= 1
                while (
                    hi_i < len(timeline) - 1
                    and timeline[hi_i + 1] >= burst_floor
                    and timeline[hi_i + 1] > med
                ):
                    hi_i += 1
                p_count = sum(timeline[lo_i : hi_i + 1])
                conc = round((p_count / max(1, hist.timestamped_count)) * 100.0, 2)
                p_start_ep = float(tl_start + lo_i * tl_bsize)
                p_end_ep = float(tl_start + (hi_i + 1) * tl_bsize)
                ratio_vs_med = (peak_bucket_val / med) if med > 0 else None

                # Update burst window metadata when global projection captures the episode better.
                if (
                    burst is not None
                    and is_error_tmpl
                    and conc > float(burst.get("concentration_pct", 0.0))
                ):
                    from loglens.temporal.windows import format_interval, format_utc_iso

                    burst["peak_window_start"] = format_utc_iso(p_start_ep)
                    burst["peak_window_end"] = format_utc_iso(p_end_ep)
                    burst["peak_window_label"] = format_window(p_start_ep, p_end_ep)
                    burst["peak_count"] = p_count
                    burst["concentration_pct"] = conc
                    burst["burst_duration_s"] = int(p_end_ep - p_start_ep)
                    burst["timeline"] = timeline
                    burst["bucket_size_s"] = tl_bsize
                    burst["bucket_label"] = format_interval(tl_bsize)
                    win_label = burst["peak_window_label"]
                    win_start_ep = p_start_ep
                    win_end_ep = p_end_ep

                is_short_error_burst = (
                    is_error_tmpl
                    and hist.timestamped_count < cfg.min_samples
                    and peak_bucket_val >= 3
                    and med == 0.0
                    and conc >= 60.0
                )
                is_mad_spike = mz is not None and mz >= cfg.mad_threshold
                is_iqr_spike = (
                    iqr is not None
                    and peak_bucket_val > max(iqr[3], 2.0)
                    and (ratio_vs_med is None or ratio_vs_med >= cfg.spike_ratio_threshold)
                )
                is_zero_var_burst = (
                    med == 0.0
                    and peak_bucket_val >= max(2, cfg.min_samples // 2)
                    and (
                        conc >= 30.0
                        or (is_error_tmpl and peak_bucket_val >= 3 and zero_frac >= 0.5)
                    )
                )
                step_win = _find_step_change_window(timeline) if is_error_tmpl else None

                # Guard against noisy Poisson fluctuations on steady INFO/WARN background traffic.
                if is_error_tmpl:
                    if hist.timestamped_count < cfg.min_samples:
                        significant = is_short_error_burst
                    else:
                        significant = (
                            (is_mad_spike or is_iqr_spike or is_zero_var_burst)
                            and (
                                conc >= 30.0
                                or (med == 0.0 and peak_bucket_val >= 3 and zero_frac >= 0.5)
                                or (
                                    ratio_vs_med is not None
                                    and ratio_vs_med >= cfg.spike_ratio_threshold
                                )
                            )
                        ) or step_win is not None
                        # If median masked a sustained step-on/step-off outage, use step window.
                        if step_win is not None and not (
                            is_mad_spike or is_iqr_spike or is_zero_var_burst
                        ):
                            lo_s, hi_s, s_total = step_win
                            p_start_ep = float(tl_start + lo_s * tl_bsize)
                            p_end_ep = float(tl_start + hi_s * tl_bsize)
                            p_count = s_total
                            conc = round((p_count / max(1, hist.timestamped_count)) * 100.0, 2)
                else:
                    significant = (
                        (is_mad_spike or is_iqr_spike)
                        and peak_bucket_val >= max(5, cfg.min_samples)
                        and conc >= 55.0
                        and (ratio_vs_med is not None and ratio_vs_med >= 4.0)
                    )

                if significant:
                    bsize_min = max(tl_bsize / 60.0, 1.0 / 60.0)
                    base_rate_min = (med / bsize_min) if med > 0 else 0.0
                    peak_rate_min = peak_bucket_val / bsize_min
                    ratio_lbl = (
                        f"{(peak_rate_min / base_rate_min):.1f}x" if base_rate_min > 0 else "burst"
                    )
                    already = any(
                        a["kind"] == "frequency_spike" and a["template"] == c.ref_id
                        for a in anomalies
                    )
                    if not already:
                        _emit(
                            kind="frequency_spike" if is_error_tmpl else "event_concentration",
                            title=(
                                "Error frequency spike"
                                if is_error_tmpl
                                else "Unusual event concentration"
                            ),
                            ref_id=c.ref_id,
                            score=min(98.0, 45.0 + conc * 0.45 + (15.0 if is_error_tmpl else 0.0)),
                            evidence_refs=[c.ref_id],
                            services=c.services,
                            baseline_label=f"{base_rate_min:.2f} events/min (median)"
                            if base_rate_min > 0
                            else "0.00 events/min (median)",
                            observed_label=f"{peak_rate_min:.2f} events/min (peak)",
                            increase_label=ratio_lbl,
                            window_label=format_window(p_start_ep, p_end_ep),
                            window_start_epoch=p_start_ep,
                            window_end_epoch=p_end_ep,
                            observed_facts={
                                "peak_count": p_count,
                                "concentration_pct": conc,
                                "modified_z": round(mz, 2) if mz is not None else None,
                                "bucket_size_s": tl_bsize,
                            },
                            inference=(
                                "Temporal spike detected from session timeline distribution "
                                "(provisional self-baseline; does not assume system was healthy)."
                            ),
                        )

        # 2d. Severity change relative to baseline template.
        if b_tmpl is not None and c.count >= cfg.min_samples:
            old_dom = _dominant_severity(b_tmpl.severity_counts)
            new_dom = _dominant_severity(c.severity_counts)
            if _severity_rank(new_dom) > _severity_rank(old_dom) and _severity_rank(new_dom) >= 3:
                _emit(
                    kind="severity_change",
                    title="Severity escalation",
                    ref_id=c.ref_id,
                    score=62.0,
                    evidence_refs=[c.ref_id],
                    services=c.services,
                    baseline_label=old_dom,
                    observed_label=new_dom,
                    window_label=win_label,
                    window_start_epoch=win_start_ep,
                    window_end_epoch=win_end_ep,
                    observed_facts={
                        "baseline_severities": b_tmpl.severity_counts,
                        "observed_severities": c.severity_counts,
                    },
                    inference="Dominant severity level increased relative to baseline.",
                )

        # 2e. Latency degradation & parameter outliers.
        for p in c.parameters:
            if p.numeric is None or p.numeric.count < cfg.min_samples:
                continue
            pname_l = p.name.lower()
            is_lat = any(h in pname_l for h in _LATENCY_NAMES)
            b_param = b_tmpl.numeric_params.get(p.name) if b_tmpl is not None else None

            if b_param is not None and is_lat:
                status, lat_ratio = percentile_compare(
                    p.numeric.p95, b_param.get("p95"), cfg.latency_increase_ratio
                )
                if status == "degraded" and lat_ratio is not None:
                    _emit(
                        kind="latency_degradation",
                        title=f"Latency degradation ({p.name})",
                        ref_id=c.ref_id,
                        score=min(90.0, 48.0 + lat_ratio * 10.0),
                        evidence_refs=[c.ref_id],
                        services=c.services,
                        baseline_label=f"p95={b_param['p95']}",
                        observed_label=f"p95={p.numeric.p95}",
                        increase_label=f"{lat_ratio:.2f}x",
                        window_label=win_label,
                        window_start_epoch=win_start_ep,
                        window_end_epoch=win_end_ep,
                        observed_facts={
                            "param": p.name,
                            "baseline_p95": b_param["p95"],
                            "observed_p95": p.numeric.p95,
                        },
                        inference="Observed p95 latency exceeded baseline ratio threshold.",
                    )
            elif (
                pname_l not in _DISCRETE_PARAM_NAMES
                and p.numeric.std is not None
                and p.numeric.std > 0
                and p.numeric.p50 is not None
                and p.numeric.count >= max(20, cfg.min_samples)
            ):
                # Require strong tail separation to prevent false positives on normal
                # heavy-tailed healthy traffic (e.g. exponential latency + GC pauses).
                z_max = (p.numeric.max - p.numeric.avg) / p.numeric.std
                z_req = 6.0 if is_error_tmpl else 10.0
                p95_mult = 2.5 if is_error_tmpl else 8.0
                tail_ok = (
                    p.numeric.p95 is None
                    or p.numeric.p95 <= 0
                    or p.numeric.max >= p.numeric.p95 * p95_mult
                )
                if z_max >= z_req and tail_ok:
                    _emit(
                        kind="parameter_outlier",
                        title=f"Numeric outlier ({p.name})",
                        ref_id=c.ref_id,
                        score=min(75.0, 35.0 + z_max * 3.0),
                        evidence_refs=[c.ref_id],
                        services=c.services,
                        baseline_label=f"avg={p.numeric.avg}, std={p.numeric.std}",
                        observed_label=f"max={p.numeric.max}",
                        increase_label=f"{z_max:.1f} sd",
                        window_label=win_label,
                        window_start_epoch=win_start_ep,
                        window_end_epoch=win_end_ep,
                        observed_facts={
                            "param": p.name,
                            "min": p.numeric.min,
                            "max": p.numeric.max,
                            "avg": p.numeric.avg,
                            "std": p.numeric.std,
                            "z_score": round(z_max, 2),
                        },
                        inference="Observed maximum value is far above template distribution.",
                    )

    # 2f. Aggregate error-histogram fallback when an incident is split across many small
    # templates (each below `min_samples`) so no per-template spike fired.
    if (
        error_histogram is not None
        and error_histogram.timestamped_count >= cfg.min_samples
        and g_start is not None
        and g_end is not None
        and g_end > g_start
    ):
        err_tl, err_tl_start, err_bsize = error_histogram.project_onto_window(g_start, g_end)
        if len(err_tl) >= 4:
            e_peak_idx = max(range(len(err_tl)), key=lambda i: err_tl[i])
            e_peak_val = err_tl[e_peak_idx]
            e_med = float(statistics.median(err_tl))
            e_mz = modified_z_score(float(e_peak_val), [float(x) for x in err_tl])
            e_step = _find_step_change_window(err_tl)
            e_zero_frac = sum(1 for v in err_tl if v == 0) / len(err_tl)

            agg_fire = (
                (e_mz is not None and e_mz >= cfg.mad_threshold and e_peak_val >= 3)
                or (e_med == 0.0 and e_peak_val >= 4 and e_zero_frac >= 0.5)
                or (e_step is not None)
            )
            if agg_fire:
                if e_step is not None and not (e_med == 0.0 and e_peak_val >= 4):
                    lo_e, hi_e, e_cnt = e_step
                else:
                    lo_e = hi_e = e_peak_idx
                    floor_e = max(1, int(e_med + 1)) if e_med > 0 else 1
                    while lo_e > 0 and err_tl[lo_e - 1] >= floor_e and err_tl[lo_e - 1] > e_med:
                        lo_e -= 1
                    while (
                        hi_e < len(err_tl) - 1
                        and err_tl[hi_e + 1] >= floor_e
                        and err_tl[hi_e + 1] > e_med
                    ):
                        hi_e += 1
                    hi_e += 1
                    e_cnt = sum(err_tl[lo_e:hi_e])
                ep_s = float(err_tl_start + lo_e * err_bsize)
                ep_e = float(err_tl_start + hi_e * err_bsize)
                # Only emit when no per-template spike anomaly already overlaps this window.
                covered = any(
                    a["kind"] == "frequency_spike"
                    and a.get("window_start_epoch") is not None
                    and a.get("window_end_epoch") is not None
                    and a["window_start_epoch"] < ep_e
                    and a["window_end_epoch"] > ep_s
                    for a in anomalies
                )
                if not covered:
                    top_err = sorted(
                        (
                            c
                            for c in clusters
                            if c.severity_counts.get("ERROR", 0) + c.severity_counts.get("FATAL", 0)
                            > 0
                        ),
                        key=lambda x: -x.count,
                    )[:5]
                    bsize_min = max(err_bsize / 60.0, 1.0 / 60.0)
                    _emit(
                        kind="error_rate_spike",
                        title="Aggregate error spike",
                        ref_id=top_err[0].ref_id if top_err else None,
                        score=min(92.0, 52.0 + min(35.0, e_cnt * 0.6)),
                        evidence_refs=[c.ref_id for c in top_err],
                        services=sorted({s for c in top_err for s in c.services}),
                        baseline_label=f"{(e_med / bsize_min):.2f} events/min (median)",
                        observed_label=f"{(e_peak_val / bsize_min):.2f} events/min (peak)",
                        increase_label=(f"{(e_peak_val / e_med):.1f}x" if e_med > 0 else "burst"),
                        window_label=format_window(ep_s, ep_e),
                        window_start_epoch=ep_s,
                        window_end_epoch=ep_e,
                        observed_facts={
                            "peak_count": e_cnt,
                            "total_errors": error_histogram.timestamped_count,
                            "bucket_size_s": err_bsize,
                        },
                        inference=(
                            "Aggregate ERROR/FATAL burst detected across multiple templates "
                            "(provisional self-baseline)."
                        ),
                    )

    # 3. Sudden disappearance of previously common baseline templates.
    if baseline is not None and not baseline.is_self_baseline:
        for key, b_tmpl in baseline.templates.items():
            if key in seen_baseline_keys:
                continue
            if b_tmpl.count >= max(10, cfg.min_samples * 2):
                _emit(
                    kind="event_disappearance",
                    title="Baseline event disappeared",
                    ref_id=None,
                    score=52.0,
                    evidence_refs=[],
                    services=[],
                    baseline_label=f"{b_tmpl.count} events",
                    observed_label="0 events",
                    observed_facts={"baseline_template": b_tmpl.template},
                    inference=(
                        "Frequent baseline event was absent; verify whether traffic stopped, "
                        "logging changed, or component became unavailable."
                    ),
                )

    anomalies.sort(key=lambda a: (-a["score"], a["kind"], a["template"] or "", a["title"]))
    for idx, a in enumerate(anomalies, start=1):
        a["anomaly_id"] = f"A{idx:03d}"

    return {
        "anomalies": anomalies,
        "baseline": baseline.to_dict() if baseline is not None else None,
        "insufficient_evidence": insufficient_checks[:15],
        "mode": (
            "historical_baseline"
            if (baseline is not None and not baseline.is_self_baseline)
            else "self_baseline"
        ),
        "note": (
            "Statistical anomalies are deterministic indicators derived from counts, rates, "
            "and distributions; they do not prove root-cause relationships."
        ),
    }
