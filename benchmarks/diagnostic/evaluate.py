"""Evaluation runner for the 12-scenario diagnostic benchmark suite."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_incidents import GROUND_TRUTH_DIR, SCENARIO_NAMES, SCENARIOS_DIR, generate_all
from metrics import evaluate_scenario_result

from loglens.config import (
    AnomalyConfig,
    CorrelationConfig,
    EvidenceStoreConfig,
    LogLensConfig,
    StackTraceConfig,
    TemporalConfig,
)
from loglens.pipeline import CompressionPipeline

REPORTS_DIR = Path(__file__).resolve().parent / "reports"


def evaluate_all(*, budget: int = 4096, tokenizer: str = "o200k_base") -> dict:
    if not SCENARIOS_DIR.exists() or len(list(SCENARIOS_DIR.glob("*.log"))) < len(SCENARIO_NAMES):
        generate_all()

    results = []
    tp = fp = fn = 0
    total_ms = 0.0
    peak_mem_mib = 0.0

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "diag.db"
        for name in SCENARIO_NAMES:
            log_path = SCENARIOS_DIR / f"{name}.log"
            gt = json.loads((GROUND_TRUTH_DIR / f"{name}.json").read_text(encoding="utf-8"))
            cfg = LogLensConfig(
                token_budget=budget,
                tokenizer=tokenizer,  # type: ignore[arg-type]
                persist_session=True,
                evidence=EvidenceStoreConfig(db_path=db_path),
                temporal=TemporalConfig(enabled=True),
                correlation=CorrelationConfig(enabled=True),
                anomaly=AnomalyConfig(enabled=True),
                stack_traces=StackTraceConfig(enabled=True),
            )
            tracemalloc.start()
            t0 = time.perf_counter()
            out = CompressionPipeline(config=cfg).run_file(log_path)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            _cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            total_ms += dt_ms
            peak_mem_mib = max(peak_mem_mib, peak / (1024 * 1024))

            sc = evaluate_scenario_result(out.summary, out.payload.model_dump(mode="json"), gt)
            sc["latency_ms"] = round(dt_ms, 2)
            sc["peak_rss_mib"] = out.aggregate_peak_rss_mib
            results.append(sc)
            tp += sc["anomaly_tp"]
            fp += sc["anomaly_fp"]
            fn += sc["anomaly_fn"]

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = (
        round((2.0 * precision * recall) / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )
    fpr = round(fp / max(1, sum(1 for r in results if not r["has_incident"])), 4)
    avg_red = round(sum(r["token_reduction_pct"] for r in results) / len(results), 2)
    avg_cov = round(sum(r["template_coverage"] for r in results) / len(results), 4)
    avg_ev_rec = round(sum(r["evidence_recall"] for r in results) / len(results), 4)
    ious = [r["window_iou"] for r in results if r["window_iou"] is not None]
    avg_iou = round(sum(ious) / len(ious), 4) if ious else 0.0
    rec_items = [r["recovery_correct"] for r in results if r["recovery_correct"] is not None]
    rec_hits = sum(1 for x in rec_items if x)
    rec_acc = round(rec_hits / len(rec_items), 4) if rec_items else 0.0
    failed_exact_hits = sum(1 for r in results if r["failed_request_exact"])

    report = {
        "scenarios": len(results),
        "tokenizer": tokenizer,
        "token_budget": budget,
        "aggregate": {
            "avg_token_reduction_pct": avg_red,
            "avg_template_coverage": avg_cov,
            "avg_evidence_recall": avg_ev_rec,
            "avg_window_iou": avg_iou,
            "anomaly_tp": tp,
            "anomaly_fp": fp,
            "anomaly_fn": fn,
            "anomaly_precision": precision,
            "anomaly_recall": recall,
            "anomaly_f1": f1,
            "false_positive_rate": fpr,
            "recovery_correct": rec_hits,
            "recovery_total": len(rec_items),
            "recovery_accuracy": rec_acc,
            "failed_request_exact_matches": f"{failed_exact_hits}/{len(results)}",
            "total_latency_ms": round(total_ms, 2),
            "peak_tracemalloc_mib": round(peak_mem_mib, 2),
        },
        "results": results,
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "latest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--budget", type=int, default=4096)
    parser.add_argument("--tokenizer", default="o200k_base")
    args = parser.parse_args()
    report = evaluate_all(budget=args.budget, tokenizer=args.tokenizer)
    print(json.dumps(report["aggregate"], indent=2))


if __name__ == "__main__":
    main()
