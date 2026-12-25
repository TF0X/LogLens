"""Cold-start, warm-start, and Phase 2 feature-overhead benchmark script."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fixtures"))
from generate_fixtures import generate_repetitive_db_log

from loglens.config import (
    AnomalyConfig,
    CorrelationConfig,
    EvidenceStoreConfig,
    LogLensConfig,
    PerformanceConfig,
    StackTraceConfig,
    TemporalConfig,
)
from loglens.pipeline import CompressionPipeline
from loglens.tokenizers import get_tokenizer


def _measure_cold_start_5k(log_path: Path, db_path: Path, phase2: bool) -> float:
    cmd = [
        sys.executable,
        "-m",
        "loglens.cli",
        "analyze",
        str(log_path),
        "--budget",
        "4096",
        "--workers",
        "auto",
        "--tokenizer",
        "o200k_base",
        "--db-path",
        str(db_path),
    ]
    if phase2:
        cmd.extend(["--temporal", "--correlate", "--anomalies", "--stacktraces"])
    t0 = time.perf_counter()
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return round((time.perf_counter() - t0) * 1000.0, 2)


def _measure_import_and_tok_init() -> dict[str, float]:
    t0 = time.perf_counter()
    subprocess.run(
        [sys.executable, "-c", "import loglens.cli"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    import_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    get_tokenizer("o200k_base")
    tok_ms = (time.perf_counter() - t1) * 1000.0
    return {"cli_import_startup_ms": round(import_ms, 2), "tiktoken_init_ms": round(tok_ms, 2)}


def main() -> None:
    report: dict = {"startup": _measure_import_and_tok_init()}
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        log_5k = td / "events_5k.log"
        generate_repetitive_db_log(log_5k, count=5_000)

        # Cold-start CLI execution (includes Python startup + imports + tiktoken load).
        report["cold_start_5k_ms"] = {
            "phase1_only": _measure_cold_start_5k(log_5k, td / "cs_p1.db", phase2=False),
            "phase2_all": _measure_cold_start_5k(log_5k, td / "cs_p2.db", phase2=True),
        }

        # Warm-start in-process execution (reusing imported modules & tokenizer).
        shared_tok = get_tokenizer("o200k_base")
        warm_results: dict = {}
        for label, p2 in (("phase1_only", False), ("phase2_all", True)):
            cfg = LogLensConfig(
                token_budget=4096,
                tokenizer="o200k_base",
                persist_session=True,
                evidence=EvidenceStoreConfig(db_path=td / f"warm_{label}.db"),
                performance=PerformanceConfig(workers="auto"),
                temporal=TemporalConfig(enabled=p2),
                correlation=CorrelationConfig(enabled=p2),
                anomaly=AnomalyConfig(enabled=p2),
                stack_traces=StackTraceConfig(enabled=p2),
            )
            t0 = time.perf_counter()
            out = CompressionPipeline(config=cfg, tokenizer=shared_tok).run_file(log_5k)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            warm_results[label] = {
                "duration_ms": round(dt_ms, 2),
                "events_per_sec": round(5000 / (dt_ms / 1000.0), 1),
                "workers_used": out.workers_used,
                "stage_timings_s": out.stage_timings_s,
            }
        report["warm_start_5k"] = warm_results

        # 100K throughput retention check (Phase 2 off vs on, w=4).
        log_100k = td / "events_100k.log"
        generate_repetitive_db_log(log_100k, count=100_000)
        res_100k: dict = {}
        for label, p2 in (("phase1_w4_off", False), ("phase2_w4_on", True)):
            cfg = LogLensConfig(
                token_budget=4096,
                tokenizer="o200k_base",
                persist_session=True,
                evidence=EvidenceStoreConfig(db_path=td / f"r100k_{label}.db", batch_size=10_000),
                performance=PerformanceConfig(workers=4, batch_size=10_000, memory_limit_mib=1024),
                temporal=TemporalConfig(enabled=p2),
                correlation=CorrelationConfig(enabled=p2),
                anomaly=AnomalyConfig(enabled=p2),
                stack_traces=StackTraceConfig(enabled=p2),
            )
            t0 = time.perf_counter()
            out = CompressionPipeline(config=cfg).run_file(log_100k)
            dt_s = time.perf_counter() - t0
            res_100k[label] = {
                "runtime_s": round(dt_s, 3),
                "events_per_sec": round(100_000 / dt_s, 1),
                "peak_rss_mib": out.aggregate_peak_rss_mib,
                "stage_timings_s": out.stage_timings_s,
            }
        report["throughput_100k"] = res_100k

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
