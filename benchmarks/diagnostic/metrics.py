"""Scoring metrics for diagnostic benchmark evaluation (kept separate from engine)."""

from __future__ import annotations

from typing import Any

from loglens.temporal.windows import normalize_timestamp_utc


def compute_window_iou(
    pred_start: str | None,
    pred_end: str | None,
    gt_start: str | None,
    gt_end: str | None,
) -> float | None:
    """Compute temporal Intersection-over-Union between predicted and ground-truth windows."""
    if not (pred_start and pred_end and gt_start and gt_end):
        return None if (gt_start and gt_end) else 1.0
    ps = normalize_timestamp_utc(timestamp_raw=pred_start)
    pe = normalize_timestamp_utc(timestamp_raw=pred_end)
    gs = normalize_timestamp_utc(timestamp_raw=gt_start)
    ge = normalize_timestamp_utc(timestamp_raw=gt_end)
    if None in (ps, pe, gs, ge):
        return None
    assert ps is not None and pe is not None and gs is not None and ge is not None
    inter = max(0.0, min(pe, ge) - max(ps, gs))
    union = max(pe, ge) - min(ps, gs)
    if union <= 0.0:
        return 1.0 if inter >= 0.0 else 0.0
    return round(inter / union, 4)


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

    # Unique failed request accuracy.
    pred_failed = payload.get("unique_failed_requests")
    gt_failed = int(gt.get("unique_failed_requests", 0))
    if gt_failed == 0:
        failed_acc = 1.0 if (pred_failed in (None, 0)) else 0.0
    elif pred_failed is None:
        failed_acc = 0.0
    else:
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

    # Anomaly detection check.
    anomalies = payload.get("anomalies") or []
    has_incident = bool(gt.get("has_incident"))
    detected_anomaly = len(anomalies) > 0
    anom_tp = 1 if (has_incident and detected_anomaly) else 0
    anom_fp = 1 if (not has_incident and detected_anomaly) else 0
    anom_fn = 1 if (has_incident and not detected_anomaly) else 0

    # Best matching anomaly window IoU.
    best_iou: float | None = None
    if has_incident:
        gt_s = gt.get("incident_window_start")
        gt_e = gt.get("incident_window_end")
        best_val = 0.0
        for cl in payload.get("clusters") or []:
            tp = cl.get("temporal")
            if tp and tp.get("peak_window_start") and tp.get("peak_window_end"):
                iou = compute_window_iou(tp["peak_window_start"], tp["peak_window_end"], gt_s, gt_e)
                if iou is not None and iou > best_val:
                    best_val = iou
        best_iou = round(best_val, 4)

    # Correlation precision/recall check on cascading scenario.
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
        "failed_request_accuracy": failed_acc,
        "config_change_retained": cfg_retained,
        "correlation_detected": corr_hit,
        "anomaly_tp": anom_tp,
        "anomaly_fp": anom_fp,
        "anomaly_fn": anom_fn,
    }
