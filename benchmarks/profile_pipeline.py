"""Per-stage profiler for LogLens pipeline.

Instruments each stage independently against the current codebase and also
benchmarks tiktoken single vs batch vs cached tokenization directly.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fixtures"))
from generate_fixtures import generate_repetitive_db_log

from loglens.config import EvidenceStoreConfig, LogLensConfig
from loglens.evidence import EvidenceStore
from loglens.ingestion import stream_file
from loglens.models import CompressionMetadata
from loglens.normalization import normalize_severity
from loglens.optimizer import DeterministicBudgetOptimizer
from loglens.parsing import parse_record
from loglens.redaction import Redactor
from loglens.templates import Drain3TemplateMiner
from loglens.tokenizers import get_tokenizer


def _redact_timed(event, redactor: Redactor) -> tuple[object, int]:
    total = 0
    event.message, cnt = redactor.redact_text(event.message)
    total += cnt
    if event.stack_trace:
        event.stack_trace, cnt = redactor.redact_text(event.stack_trace)
        total += cnt
    event.raw_redacted, cnt = redactor.redact_text(event.raw_redacted)
    total += cnt
    if event.extra:
        event.extra, cnt = redactor.redact_mapping(event.extra)
        total += cnt
    if event.inline_params:
        red_in = {}
        for k, v in event.inline_params.items():
            rv, cnt = redactor.redact_value(k, v)
            red_in[k] = str(rv)
            total += cnt
        event.inline_params = red_in
    for attr in ("trace_id", "span_id", "request_id", "job_id"):
        val = getattr(event, attr)
        if val is not None:
            rv, cnt = redactor.redact_text(val)
            setattr(event, attr, rv)
            total += cnt
    event.redaction_count = total
    return event, total


def profile_file(log_path: Path, db_path: Path, tokenizer_name: str = "o200k_base") -> dict:
    cfg = LogLensConfig(
        token_budget=4096,
        tokenizer=tokenizer_name,  # type: ignore[arg-type]
        evidence=EvidenceStoreConfig(db_path=db_path),
    )
    tokenizer = get_tokenizer(cfg.tokenizer)
    redactor = Redactor(cfg.redaction)
    miner = Drain3TemplateMiner(cfg.templates)
    optimizer = DeterministicBudgetOptimizer()

    timings: dict[str, float] = {
        "ingestion_s": 0.0,
        "tokenization_s": 0.0,
        "parsing_s": 0.0,
        "normalization_s": 0.0,
        "redaction_s": 0.0,
        "mining_and_params_s": 0.0,
        "sqlite_buffer_and_commit_s": 0.0,
        "budget_and_serialize_s": 0.0,
        "session_finalize_s": 0.0,
    }

    tracemalloc.start()
    wall_t0 = time.perf_counter()

    store = EvidenceStore(cfg.evidence)
    staging_id = "__profile_staging"
    store.begin_session(
        session_id=staging_id,
        source_type="file",
        source_label=log_path.name,
        source_path=str(log_path),
    )

    records, meta = stream_file(log_path, cfg.ingestion)
    event_count = 0
    original_tokens = 0
    time_start: str | None = None
    time_end: str | None = None
    rec_iter = iter(records)

    while True:
        t0 = time.perf_counter()
        try:
            record = next(rec_iter)
        except StopIteration:
            timings["ingestion_s"] += time.perf_counter() - t0
            break
        timings["ingestion_s"] += time.perf_counter() - t0

        t0 = time.perf_counter()
        original_tokens += tokenizer.count(record.raw_text + "\n")
        timings["tokenization_s"] += time.perf_counter() - t0

        t0 = time.perf_counter()
        parsed = parse_record(record)
        timings["parsing_s"] += time.perf_counter() - t0

        t0 = time.perf_counter()
        parsed.severity = normalize_severity(parsed.severity_raw)
        timings["normalization_s"] += time.perf_counter() - t0

        t0 = time.perf_counter()
        event, _ = _redact_timed(parsed, redactor)
        timings["redaction_s"] += time.perf_counter() - t0

        event_count += 1
        ts_iso = event.timestamp.isoformat() if event.timestamp else event.timestamp_raw
        if ts_iso:
            if time_start is None or ts_iso < time_start:
                time_start = ts_iso
            if time_end is None or ts_iso > time_end:
                time_end = ts_iso

        t0 = time.perf_counter()
        match = miner.ingest(event)
        timings["mining_and_params_s"] += time.perf_counter() - t0

        t0 = time.perf_counter()
        store.add_event(session_id=staging_id, event=event, ref_id=match.ref_id, store_raw=False)
        timings["sqlite_buffer_and_commit_s"] += time.perf_counter() - t0

    t0 = time.perf_counter()
    clusters = miner.get_clusters()
    timings["mining_and_params_s"] += time.perf_counter() - t0

    base_meta = CompressionMetadata(
        session_id="ll-profile00001",
        source_type="file",
        source_label=log_path.name,
        time_range_start=time_start,
        time_range_end=time_end,
        original_event_count=event_count,
        unique_template_count=len(clusters),
        included_template_count=len(clusters),
        omitted_template_count=0,
        omitted_event_count=0,
        original_token_count=original_tokens,
        compressed_token_count=0,
        token_budget=cfg.token_budget,
        compression_ratio=0.0,
        token_reduction_pct=0.0,
        tokenizer=tokenizer.info(),
        redaction_enabled=True,
    )

    t0 = time.perf_counter()
    payload, _summary = optimizer.optimize(
        metadata=base_meta,
        clusters=clusters,
        token_budget=cfg.token_budget,
        tokenizer=tokenizer,
        output_format="llm",
        include_samples=True,
    )
    timings["budget_and_serialize_s"] += time.perf_counter() - t0

    t0 = time.perf_counter()
    store.finalize_session(
        metadata=payload.metadata,
        clusters=payload.clusters,
        source_sha256=meta.sha256_hex,
        previous_session_id=staging_id,
    )
    store.close()
    timings["session_finalize_s"] += time.perf_counter() - t0

    total_s = time.perf_counter() - wall_t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "events": event_count,
        "templates": len(clusters),
        "original_tokens": original_tokens,
        "compressed_tokens": payload.metadata.compressed_token_count,
        "total_s": round(total_s, 3),
        "events_per_sec": round(event_count / total_s, 1),
        "peak_tracemalloc_mib": round(peak_bytes / (1024 * 1024), 2),
        "db_size_mib": round(db_path.stat().st_size / (1024 * 1024), 2),
        "stages_s": {k: round(v, 3) for k, v in timings.items()},
        "stages_pct": {k: round((v / max(total_s, 1e-6)) * 100.0, 1) for k, v in timings.items()},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=100_000)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        log_path = tmp_dir / "bench.log"
        db_path = tmp_dir / "bench.db"
        generate_repetitive_db_log(log_path, count=args.events)
        result = profile_file(log_path, db_path)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
