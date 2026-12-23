"""Reproducible performance & multiprocessing benchmark matrix for LogLens.

Measures:
- Independent tokenization microbenchmark (single vs batch vs cached batch)
- Representative (workers, batch_size, memory_limit_mib) matrix on 100K events
- Diverse workloads (high-cardinality templates, high-cardinality IDs, structured
  JSON, multiline stack traces, mixed app/infra logs)
- Optional 1M-event benchmark for best-performing configurations (`--include-1m`)
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fixtures"))
from generate_fixtures import generate_repetitive_db_log

from loglens.config import EvidenceStoreConfig, LogLensConfig, PerformanceConfig
from loglens.evidence import EvidenceStore
from loglens.pipeline import CompressionPipeline
from loglens.tokenizers import get_tokenizer


def _ts(i: int) -> str:
    return (
        f"2026-12-22T{(14 + i // 36000) % 24:02d}:{(i // 600) % 60:02d}:"
        f"{(i // 10) % 60:02d}.{(i % 10) * 100:03d}Z"
    )


def generate_high_card_templates(path: Path, count: int) -> None:
    rng = random.Random(11)
    with path.open("w", encoding="utf-8") as fh:
        for i in range(count):
            kind = i % 120
            fh.write(
                f"{_ts(i)} ERROR svc-{i % 6}: Operation op_{kind} stage_{kind % 7} "
                f"failed code=E{kind:03d} latency={rng.randint(10, 4000)}ms "
                f"request_id=req-{i % 5000:05d}\n"
            )


def generate_high_card_ids(path: Path, count: int) -> None:
    rng = random.Random(19)
    with path.open("w", encoding="utf-8") as fh:
        for i in range(count):
            fh.write(
                f"{_ts(i)} ERROR svc-{i % 4}: DB timeout after {rng.randint(2500, 4500)}ms "
                f"request_id=550e8400-e29b-41d4-a716-{i:012d} "
                f"trace_id={i:032x}\n"
            )


def generate_structured_json(path: Path, count: int) -> None:
    rng = random.Random(23)
    with path.open("w", encoding="utf-8") as fh:
        for i in range(count):
            payload = {
                "timestamp": _ts(i),
                "level": "ERROR" if i % 4 else "INFO",
                "service": f"payment-api-{i % 3}",
                "namespace": "prod",
                "pod": f"pay-{i % 5}",
                "message": (
                    f"DB query timeout after {rng.randint(2000, 5000)}ms"
                    if i % 4
                    else f"HTTP GET /orders/{i % 20} status=200 latency={rng.randint(10, 90)}ms"
                ),
                "request_id": f"req-{i % 1000:04d}",
                "trace_id": f"tr-{i % 500:016x}",
                "tenant_tier": rng.choice(["enterprise", "pro", "free"]),
            }
            fh.write(json.dumps(payload) + "\n")


def generate_multiline_traces(path: Path, count: int) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for i in range(count):
            if i % 5 == 0:
                fh.write(
                    f"{_ts(i)} ERROR payment-svc: Pool failed request_id=req-{i % 200:04d}\n"
                    "Traceback (most recent call last):\n"
                    '  File "/app/services/payment.py", line 142, in charge\n'
                    "    conn = pool.acquire(timeout=5.0)\n"
                    "PoolExhaustedException: no idle connections\n"
                )
            else:
                fh.write(
                    f"{_ts(i)} ERROR svc-{i % 4}: DB timeout after {3000 + (i % 700)}ms "
                    f"request_id=req-{i % 200:04d}\n"
                )


def generate_mixed_workload(path: Path, count: int) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for i in range(count):
            if i == 5:
                fh.write(
                    f"{_ts(i)} INFO config-mgr: Configuration changed "
                    "from db_pool=50 to db_pool=5\n"
                )
            elif i % 10 == 0:
                fh.write(
                    json.dumps(
                        {
                            "timestamp": _ts(i),
                            "level": "WARN",
                            "service": "kubelet",
                            "pod": f"api-{i % 4}",
                            "message": "Container restarted reason=OOMKilled",
                            "error_code": "OOMKilled",
                        }
                    )
                    + "\n"
                )
            elif i % 15 == 0:
                fh.write(
                    f"{_ts(i)} ERROR auth-svc: JWT expired error_code=ERR_JWT_EXPIRED "
                    f"request_id=req-{i % 400:04d}\n"
                )
            else:
                fh.write(
                    f"{_ts(i)} ERROR svc-{i % 4}: DB timeout after {2800 + (i % 900)}ms "
                    f"request_id=550e8400-e29b-41d4-a716-{i % 250:012d}\n"
                )


def benchmark_tokenization(sample_lines: list[str]) -> dict:
    tok_single = get_tokenizer("o200k_base", cache_max_entries=0)
    t0 = time.perf_counter()
    c_single = sum(tok_single.count(ln) for ln in sample_lines)
    dt_single = time.perf_counter() - t0

    t0 = time.perf_counter()
    c_raw_batch = sum(
        len(t) for t in tok_single._encoding.encode_batch(sample_lines, disallowed_special=())
    )
    dt_raw_batch = time.perf_counter() - t0

    tok_adaptive = get_tokenizer("o200k_base", cache_max_entries=16_384)
    t0 = time.perf_counter()
    c_adaptive = sum(tok_adaptive.count_batch(sample_lines, use_cache=True))
    dt_adaptive = time.perf_counter() - t0

    # Also measure repeated messages (simulating identical templates/repeats).
    repeated = (sample_lines[:500] * 40)[: len(sample_lines)]
    tok_rep = get_tokenizer("o200k_base", cache_max_entries=16_384)
    t0 = time.perf_counter()
    c_rep = sum(tok_rep.count_batch(repeated, use_cache=True))
    dt_rep = time.perf_counter() - t0
    c_rep_ref = sum(tok_single.count(ln) for ln in repeated)

    assert c_single == c_raw_batch == c_adaptive
    assert c_rep == c_rep_ref
    return {
        "lines": len(sample_lines),
        "unique_tokens": c_single,
        "direct_encode_s": round(dt_single, 4),
        "tiktoken_encode_batch_s": round(dt_raw_batch, 4),
        "adaptive_count_batch_s": round(dt_adaptive, 4),
        "repeated_cached_count_batch_s": round(dt_rep, 4),
        "repeated_cache_stats": tok_rep.cache_stats(),
        "unique_cache_stats": tok_adaptive.cache_stats(),
    }


def run_one(
    log_path: Path,
    db_path: Path,
    *,
    workers: int,
    batch_size: int,
    memory_limit_mib: int,
    db_batch_size: int = 5000,
    use_writer_thread: bool = True,
    tokenizer: str = "o200k_base",
    label: str = "",
) -> dict:
    if db_path.exists():
        db_path.unlink()
    for suf in ("-wal", "-shm"):
        p = Path(str(db_path) + suf)
        if p.exists():
            p.unlink()

    cfg = LogLensConfig(
        token_budget=4096,
        tokenizer=tokenizer,  # type: ignore[arg-type]
        persist_session=True,
        evidence=EvidenceStoreConfig(
            db_path=db_path,
            batch_size=db_batch_size,
            use_writer_thread=use_writer_thread,
        ),
        performance=PerformanceConfig(
            workers=workers,
            batch_size=batch_size,
            memory_limit_mib=memory_limit_mib,
        ),
    )

    t0 = time.perf_counter()
    out = CompressionPipeline(config=cfg).run_file(log_path)
    wall_s = time.perf_counter() - t0

    db_size_mib = round(db_path.stat().st_size / (1024 * 1024), 2)
    expand_ms = 0.0
    if out.payload.clusters:
        te = time.perf_counter()
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            store.expand(out.session_id, out.payload.clusters[0].ref_id, limit=10)
        expand_ms = round((time.perf_counter() - te) * 1000.0, 2)

    m = out.payload.metadata
    return {
        "label": label or f"w{workers}_b{batch_size}_m{memory_limit_mib}",
        "session_id": out.session_id,
        "workers": workers,
        "batch_size": batch_size,
        "memory_limit_mib": memory_limit_mib,
        "db_batch_size": db_batch_size,
        "writer_thread": use_writer_thread,
        "events": m.original_event_count,
        "templates": m.unique_template_count,
        "original_tokens": m.original_token_count,
        "compressed_tokens": m.compressed_token_count,
        "compression_ratio": m.compression_ratio,
        "runtime_s": round(wall_s, 3),
        "events_per_sec": round(m.original_event_count / max(wall_s, 1e-6), 1),
        "peak_rss_mib": out.aggregate_peak_rss_mib,
        "finalize_ms": round(out.stage_timings_s.get("session_finalize_s", 0.0) * 1000.0, 2),
        "db_size_mib": db_size_mib,
        "expand_ms": expand_ms,
        "stages_s": out.stage_timings_s,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--include-1m", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    report: dict = {}
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)

        # 1. Tokenization microbenchmark on 20K repetitive lines.
        rep_100k = td / "rep_100k.log"
        generate_repetitive_db_log(rep_100k, count=100_000)
        with rep_100k.open(encoding="utf-8") as fh:
            sample_20k = [fh.readline() for _ in range(20_000)]
        report["tokenization_microbench"] = benchmark_tokenization(sample_20k)

        # 2. Representative matrix on 100K repetitive DB events.
        matrix_configs = [
            (1, 5000, 512, 5000, False, "100k_w1_b5k_m512"),
            (1, 10000, 1024, 10000, False, "100k_w1_b10k_m1024"),
            (1, 5000, 512, 5000, True, "100k_w1_writer_thread"),
            (2, 1000, 256, 5000, False, "100k_w2_b1k_m256"),
            (2, 10000, 512, 10000, False, "100k_w2_b10k_m512"),
            (4, 10000, 1024, 10000, False, "100k_w4_b10k_m1024"),
            (4, 50000, 2048, 25000, False, "100k_w4_b50k_m2048"),
            (8, 10000, 1024, 10000, False, "100k_w8_b10k_m1024"),
        ]
        matrix_results = []
        base_sig: tuple[str, int, int, int] | None = None
        for w, b, mib, dbb, wt, lbl in matrix_configs:
            res = run_one(
                rep_100k,
                td / f"{lbl}.db",
                workers=w,
                batch_size=b,
                memory_limit_mib=mib,
                db_batch_size=dbb,
                use_writer_thread=wt,
                label=lbl,
            )
            sig = (
                res["session_id"],
                res["templates"],
                res["original_tokens"],
                res["compressed_tokens"],
            )
            if base_sig is None:
                base_sig = sig
            res["consistent_with_w1"] = sig == base_sig
            matrix_results.append(res)
            print(
                f"[{lbl}] {res['runtime_s']:.2f}s | {res['events_per_sec']:,.0f}/s | "
                f"RSS={res['peak_rss_mib']:.1f} MiB | fin={res['finalize_ms']:.1f} ms | "
                f"match={res['consistent_with_w1']}",
                file=sys.stderr,
                flush=True,
            )
        report["matrix_100k"] = matrix_results

        # 3. Diverse 100K workloads with best fast config (w=4, b=10k, m=1024).
        best = max(matrix_results, key=lambda r: r["events_per_sec"])
        bw, bb, bm, bdb = (
            best["workers"],
            best["batch_size"],
            best["memory_limit_mib"],
            best["db_batch_size"],
        )
        workloads = [
            ("high_card_templates", generate_high_card_templates),
            ("high_card_ids", generate_high_card_ids),
            ("structured_json", generate_structured_json),
            ("multiline_traces", generate_multiline_traces),
            ("mixed_app_infra", generate_mixed_workload),
        ]
        wl_results = []
        for name, gen in workloads:
            wpath = td / f"{name}.log"
            gen(wpath, 100_000)
            res = run_one(
                wpath,
                td / f"{name}.db",
                workers=bw,
                batch_size=bb,
                memory_limit_mib=bm,
                db_batch_size=bdb,
                use_writer_thread=best["writer_thread"],
                label=f"wl_{name}",
            )
            wl_results.append(res)
            print(
                f"[wl_{name}] {res['runtime_s']:.2f}s | {res['events_per_sec']:,.0f}/s | "
                f"templates={res['templates']} | ratio={res['compression_ratio']}x",
                file=sys.stderr,
                flush=True,
            )
        report["workloads_100k"] = wl_results

        # 4. Optional 1M-event test on best config.
        if args.include_1m:
            rep_1m = td / "rep_1m.log"
            generate_repetitive_db_log(rep_1m, count=1_000_000)
            res_1m = run_one(
                rep_1m,
                td / "rep_1m.db",
                workers=bw,
                batch_size=bb,
                memory_limit_mib=bm,
                db_batch_size=bdb,
                use_writer_thread=best["writer_thread"],
                label=f"1m_best_w{bw}_b{bb}",
            )
            report["scale_1m"] = res_1m
            print(
                f"[1M] {res_1m['runtime_s']:.2f}s | {res_1m['events_per_sec']:,.0f}/s | "
                f"RSS={res_1m['peak_rss_mib']:.1f} MiB | fin={res_1m['finalize_ms']:.1f} ms | "
                f"DB={res_1m['db_size_mib']:.1f} MiB",
                file=sys.stderr,
                flush=True,
            )

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
