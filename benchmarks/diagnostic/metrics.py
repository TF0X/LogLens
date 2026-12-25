"""Honest window-matched scoring metrics for diagnostic benchmark evaluation.

Replaces scenario-level `len(anomalies) > 0` checks with strict per-anomaly
temporal window matching, exact anomaly-window IoU, recovery accuracy, and
F1 scoring. Kept completely separate from the LogLens compression engine.
"""

from __future__ import annotations

from typing import Any

from loglens.temporal.windows import normalize_timestamp_utc


def compute_window_iou(
    pred_start: str | float | None,
    pred_end: str | float | None,
    gt_start: str | float | None,
    gt_end: str | float | None,
) -> float | None:
    """Compute temporal Intersection-over-Union between predicted and ground-truth windows."""
    if pred_start is None or pred_end is None or gt_start is None or gt_end is None:
        return None if (gt_start is not None and gt_end is not None) else 1.0
    ps = (
        float(pred_start)
        if isinstance(pred_start, (int, float))
        else normalize_timestamp_utc(timestamp_raw=pred_start)
    )
    pe = (
        float(pred_end)
        if isinstance(pred_end, (int, float))
        else normalize_timestamp_utc(timestamp_raw=pred_end)
    )
    gs = (
        float(gt_start)
        if isinstance(gt_start, (int, float))
        else normalize_timestamp_utc(timestamp_raw=gt_start)
    )
    ge = (
        float(gt_end)
        if isinstance(gt_end, (int, float))
        else normalize_timestamp_utc(timestamp_raw=gt_end)
    )
    if None in (ps, pe, gs, ge):
        return None
    assert ps is not None and pe is not None and gs is not None and ge is not None
    inter = max(0.0, min(pe, ge) - max(ps, gs))
    union = max(pe, ge) - min(ps, gs)
    if union <= 0.0:
        return 1.0 if inter >= 0.0 else 0.0
    return round(inter / union, 4)


def _extract_gt_windows(gt: dict[str, Any]) -> list[tuple[float, float]]:
    raw_windows = gt.get("incident_windows")
    out: list[tuple[float, float]] = []
    if isinstance(raw_windows, list) and raw_windows:
        for w in raw_windows:
            s = w.get("start") if isinstance(w, dict) else w[0]
            e = w.get("end") if isinstance(w, dict) else w[1]
            es = normalize_timestamp_utc(timestamp_raw=s)
            ee = normalize_timestamp_utc(timestamp_raw=e)
            if es is not None and ee is not None:
                out.append((es, ee))
        return out
    if gt.get("has_incident") and gt.get("incident_window_start") and gt.get("incident_window_end"):
        es = normalize_timestamp_utc(timestamp_raw=gt["incident_window_start"])
        ee = normalize_timestamp_utc(timestamp_raw=gt["incident_window_end"])
        if es is not None and ee is not None:
            out.append((es, ee))
    return out


def _extract_anomaly_window(
    anom: dict[str, Any],
    cluster_by_ref: dict[str, dict[str, Any]],
) -> tuple[float, float] | None:
    s = anom.get("window_start_epoch")
    e = anom.get("window_end_epoch")
    if isinstance(s, (int, float)) and isinstance(e, (int, float)) and e >= s:
        return float(s), float(e)
    ref = anom.get("template")
    if ref and ref in cluster_by_ref:
        tp = cluster_by_ref[ref].get("temporal") or {}
        ps = normalize_timestamp_utc(timestamp_raw=tp.get("peak_window_start"))
        pe = normalize_timestamp_utc(timestamp_raw=tp.get("peak_window_end"))
        if ps is not None and pe is not None:
            return ps, pe
    if isinstance(s, (int, float)):
        return float(s), float(s) + 30.0
    return None


def _windows_match(
    pred_win: tuple[float, float],
    gt_win: tuple[float, float],
    tolerance_s: float = 30.0,
) -> bool:
    ps, pe = pred_win
    gs, ge = gt_win
    iou = compute_window_iou(ps, pe, gs, ge)
    if iou is not None and iou >= 0.1:
        return True
    # Allow small bucket-edge tolerance for tight spikes.
    return ps <= (ge + tolerance_s) and pe >= (gs - tolerance_s)


def evaluate_scenario_result(
    summary: str,
    payload: dict[str, Any],
    gt: dict[str, Any],
) -> dict[str, Any]:
    """Score one scenario compression output against its ground-truth JSON."""
    summary_l = summary.lower()
    expected_kw = gt.get("expected_keywords") or []
    kw_hits = sum(1 for kw in expected_kw if kw.lower() in summary_l)
    evidence_recall = round(kw_hits / len(expected_kw), 4) if expected_kw else 1.0

    # Unique failed request accuracy (exact match flagged separately).
    pred_failed = payload.get("unique_failed_requests")
    gt_failed = int(gt.get("unique_failed_requests", 0))
    if gt_failed == 0:
        failed_exact = pred_failed in (None, 0)
        failed_acc = 1.0 if failed_exact else 0.0
    elif pred_failed is None:
        failed_exact = False
        failed_acc = 0.0
    else:
        failed_exact = int(pred_failed) == gt_failed
        failed_acc = round(max(0.0, 1.0 - abs(pred_failed - gt_failed) / gt_failed), 4)

    # Config change retention.
    cfg_changes = payload.get("config_changes") or []
    cfg_retained: bool | None = None
    if gt.get("has_config_change"):
        p_exp = str(gt.get("expected_config_param") or "").lower()
        b_exp = str(gt.get("expected_config_before") or "")
        a_exp = str(gt.get("expected_config_after") or "")
        cfg_retained = any(
            (not p_exp or str(c.get("parameter") or "").lower() == p_exp)
            and (not b_exp or str(c.get("before") or "") == b_exp)
            and (not a_exp or str(c.get("after") or "") == a_exp)
            for c in cfg_changes
        )

    # Strict per-anomaly window-matched TP / FP / FN scoring.
    anomalies = payload.get("anomalies") or []
    has_incident = bool(gt.get("has_incident"))
    cluster_by_ref = {c["ref_id"]: c for c in (payload.get("clusters") or []) if c.get("ref_id")}
    gt_windows = _extract_gt_windows(gt)

    anom_tp = 0
    anom_fp = 0
    anom_fn = 0
    best_iou: float | None = None

    if not gt_windows:
        # Healthy workload: every emitted anomaly is a false positive.
        anom_fp = len(anomalies)
    else:
        matched_gt: set[int] = set()
        iou_candidates: list[float] = []
        for anom in anomalies:
            aw = _extract_anomaly_window(anom, cluster_by_ref)
            if aw is None:
                # An untimed global anomaly on an incident scenario counts as FP unless
                # no window exists at all.
                anom_fp += 1
                continue
            hit_any = False
            for idx, gw in enumerate(gt_windows):
                if _windows_match(aw, gw):
                    hit_any = True
                    matched_gt.add(idx)
                    iou = compute_window_iou(aw[0], aw[1], gw[0], gw[1])
                    if iou is not None:
                        iou_candidates.append(iou)
            if not hit_any:
                anom_fp += 1
        anom_tp = len(matched_gt)
        anom_fn = len(gt_windows) - anom_tp
        best_iou = round(max(iou_candidates), 4) if iou_candidates else 0.0

    # Recovery state accuracy (scored on incident scenarios with expected recovery).
    gt_rec = gt.get("expected_recovery")
    pred_rec = (payload.get("recovery") or {}).get("state", "NONE")
    recovery_correct: bool | None = None
    if has_incident and gt_rec:
        recovery_correct = pred_rec == gt_rec

    # Correlation check on cascading scenario.
    rels = payload.get("relationships") or []
    corr_hit: bool | None = None
    if gt.get("expects_correlation"):
        corr_hit = any(len(r.get("service_flow") or []) >= 2 for r in rels)

    meta = payload.get("metadata") or {}
    uniq_t = int(meta.get("unique_template_count") or 0)
    inc_t = int(meta.get("included_template_count") or 0)
    template_coverage = round(inc_t / uniq_t, 4) if uniq_t > 0 else 1.0

    return {
        "scenario": gt["scenario"],
        "has_incident": has_incident,
        "original_tokens": meta.get("original_token_count", 0),
        "compressed_tokens": meta.get("compressed_token_count", 0),
        "token_reduction_pct": meta.get("token_reduction_pct", 0.0),
        "template_coverage": template_coverage,
        "evidence_recall": evidence_recall,
        "window_iou": best_iou,
        "gt_unique_failed_requests": gt_failed,
        "pred_unique_failed_requests": pred_failed,
        "failed_request_exact": failed_exact,
        "failed_request_accuracy": failed_acc,
        "config_change_retained": cfg_retained,
        "correlation_detected": corr_hit,
        "gt_recovery": gt_rec,
        "pred_recovery": pred_rec,
        "recovery_correct": recovery_correct,
        "anomaly_count": len(anomalies),
        "anomaly_tp": anom_tp,
        "anomaly_fp": anom_fp,
        "anomaly_fn": anom_fn,
    }
