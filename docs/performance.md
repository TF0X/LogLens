# LogLens Performance & Parallelization Report

This document records the measured profiling results, bottlenecks found, optimizations
implemented, and reproducible before/after benchmarks for LogLens.

> **Measurement environments**
> - **Reference baseline (user-reported)**: Windows, Python 3.12.10, AMD Ryzen 5 3550H
>   (4 cores / 8 threads), SQLite persistence enabled, exact `o200k_base`, 4,096 budget
>   (100K: 66.78 s / 1,497/s; 1M: 838.39 s / 1,193/s; 10M: 10,413.44 s / 960/s with ~45 min
>   spent in session finalization).
> - **Linux VM benchmark environment (all new numbers below)**: Ubuntu 24.04, Python 3.12.16,
>   4 vCPU cores, 15 GiB RAM, SQLite persistence enabled, exact `o200k_base`, 4,096 budget.
>
> All comparisons below compare baseline vs. optimized **on the same Linux VM** using
> identical workloads, tokenizer settings, and persistence settings. Re-run
> `benchmarks/run_perf_matrix.py` on Windows to capture exact Ryzen 5 3550H numbers;
> 10M-event runs were not executed on this VM.

## 1. Baseline Per-Stage Profile (100K Events, Linux VM)

Run via `uv run python benchmarks/profile_pipeline.py --events 100000`:

- **Total runtime**: **161.208 s** (**620.3 events/s**)
- **Peak Python memory (`tracemalloc`)**: 10.77 MiB
- **SQLite DB size**: 34.89 MiB
- **Templates**: 5 | **Original tokens**: 5,004,006 | **Compressed tokens**: 1,497

| Stage | Time (s) | % | Root Cause |
| :--- | ---: | ---: | :--- |
| `redaction_s` | 56.997 | 35.4% | 12+ regexes executed separately on `raw_redacted`, `message`, inline params, and IDs per line |
| `mining_and_params_s` | 46.390 | 28.8% | Repeated Drain3 tree traversal & regex parameter extraction per line |
| `parsing_s` | 19.373 | 12.0% | Per-event Pydantic validation, repeated JSON field alias maps, regex overhead |
| `sqlite_buffer_and_commit_s` | 14.348 | 8.9% | Small 500-row transactions with `INSERT OR REPLACE` |
| `tokenization_s` | 9.165 | 5.7% | Per-event `tiktoken.encode()` overhead |
| `ingestion_s` | 7.198 | 4.5% | Per-line `RawLogRecord` Pydantic objects & per-line SHA-256 updates |
| `session_finalize_s` | 2.076 | 1.3% | **O(N) `UPDATE events SET session_id = ? WHERE session_id = ?`** (explodes at 10M!) |
| `normalization_s` | 0.664 | 0.4% | Minor |
| `budget_and_serialize_s` | 0.010 | 0.0% | Negligible for 5 templates |

## 2. Optimizations Implemented (Data-Driven)

1. **O(1) Session Finalization (`EvidenceStoreBase` + Schema v2)**:
   Introduced immutable internal integer `storage_id` across `sessions`, `clusters`, and
   `events`. Promoting a staging session to its deterministic public `session_id` updates
   one row in `sessions` instead of rewriting every event row and rebuilding B-tree indexes.
   WAL mode (`synchronous=NORMAL`) preserves crash safety with larger bounded transactions
   (`batch_size=5000` default) and `INSERT INTO` instead of `INSERT OR REPLACE`.
   *(Legacy v1 DBs auto-migrate to schema v2 on open.)*

2. **Exact Fast-Path Redaction (`redaction.py`, `normalizer.py`)**:
   Single-pass compiled trigger regex (`_quick_scan_re`) skips the 12-regex sweep and
   JSON structural check when no built-in secret trigger appears in the line (zero false
   negatives; verified against every built-in pattern).

3. **Fast Parser & Batched Ingestion (`parser.py`, `reader.py`)**:
   Precomputed O(1) JSON alias lookup map, fast ISO-8601 `fromisoformat`, newline trigger
   before stack-trace search, `ParsedEvent.model_construct()` on the hot path, lightweight
   raw tuple batches, and chunked SHA-256 updates per batch.

4. **Bounded Multiprocessing with Backpressure (`parallel.py`, `pipeline.py`)**:
   Spawn-safe worker pool (`--workers 1|2|4|8|auto`, `--batch-size`, `--memory-limit`,
   `--max-in-flight`) offloads parsing, normalization, redaction, batch tokenization, **and
   stateless Drain3 masking/semantic bucketing**. The coordinator drains batches strictly
   in order into a single Drain3 miner and SQLite store, preserving deterministic outputs,
   event ordering, and stable `E001, E002, ...` references.

5. **Drain3 Template Cache & Compiled Slot Extractor (`drain3_miner.py`)**:
   Bounded LRU cache `(semantic_bucket, masked_message) -> cluster_id` skips repeated tree
   traversal while preserving identical cluster evolution, plus cached compiled regexes for
   fast positional parameter extraction.

6. **Binary-Search Budget Optimizer (`optimizer/budget.py`)**:
   Replaced linear per-cluster downgrade loop with binary search within each tier
   (`L3 -> L2 -> L1 -> L0`). Cut 120-template optimization from **4.185 s** to **0.093 s**
   (**45× faster**).

7. **Tokenization Findings (`tokenizers/registry.py`)**:
   Microbenchmarking revealed `tiktoken.encode_batch()` was **3.8× slower** than direct
   `encode()` on short log lines due to thread-pool/GIL overhead. LogLens uses direct
   `encode()` plus an adaptive bounded cache that pauses churn on near-zero hit rates and
   accelerates repeated lines by **~20×**.

8. **Writer Thread A/B Finding**:
   An optional dedicated SQLite background writer thread (`--no-writer-thread` /
   `use_writer_thread`) hit severe Python GIL contention during `executemany` parameter
   binding (`28.3 s` vs `1.38 s` sync on 100K events). It is **disabled by default** and
   retained as an opt-in config flag for further experiments.

## 3. Tokenization Microbenchmark (20,000 lines, 1,000,806 tokens, `o200k_base`)

| Method | Time (s) | Cache Stats |
| :--- | ---: | :--- |
| Direct `encode()` | **0.3752** | — |
| `tiktoken.encode_batch()` | 1.4241 | — (3.8× slower) |
| Adaptive `count_batch()` (all unique) | 0.3883 | 0 hits / 20,000 misses / size=255 |
| Adaptive `count_batch()` (repeated) | **0.0190** | 19,255 hits / 745 misses / size=500 |

## 4. Before vs. After Benchmark Matrix (100K Events, Linux VM)

Raw JSON recorded in [benchmarks/perf_results_vm.json](../benchmarks/perf_results_vm.json).
All 8 configurations matched `session_id=ll-fe772c1d9471`, `templates=5`,
`original_tokens=5,004,006`, `compressed_tokens=1,508`.

| Config | Runtime (s) | Throughput | Speedup vs VM Baseline | Agg. Peak RSS (MiB) | Finalize (ms) | DB Size (MiB) | Expand (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline (original, w=1)** | **161.21** | **620/s** | **1.0×** | 10.77 (`tracemalloc`) | **2,076.0** | 34.89 | — |
| `w=1, b=5k, m=512` (sync DB) | 23.53 | 4,250/s | **6.9×** | 163.2 | **1.1** | 27.31 | 58.3 |
| `w=1, b=10k, m=1024` (sync DB) | 34.49 | 2,899/s | 4.7× | 169.1 | 66.8 | 27.31 | — |
| `w=1, b=5k, m=512` (writer thread) | 43.73 | 2,287/s | 3.7× | 200.8 | 440.5 | 27.31 | — |
| `w=2, b=1k, m=256` | 14.57 | 6,863/s | 11.1× | 444.4 | 1.1 | 27.31 | — |
| `w=2, b=10k, m=512` | 11.11 | 9,002/s | **14.5×** | 483.2 | 3.7 | 27.31 | — |
| **`w=4, b=10k, m=1024`** | **10.41** | **9,608/s** | **15.5×** | **799.9** | **4.7** | **27.31** | **56.8** |
| `w=4, b=50k, m=2048` | 16.90 | 5,918/s | 9.5× | 821.5 | 4.1 | 27.31 | — |
| `w=8, b=10k, m=1024` | 14.61 | 6,847/s | 11.0× | 1,447.9 | 4.5 | 27.31 | — |

## 5. Diverse 100K Workloads (`w=4, b=10k, m=1024`)

| Workload | Runtime (s) | Throughput | Templates | Ratio | Finalize (ms) | DB Size (MiB) | Expand (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `high_card_templates` | 11.52 | 8,681/s | 120 | 1,072.61× | 16.2 | 25.04 | 54.5 |
| `high_card_ids` | 11.82 | 8,458/s | 1 | 9,631.18× | 4.5 | 35.09 | 78.0 |
| `structured_json` | 12.58 | 7,949/s | 2 | 12,867.65× | 4.5 | 26.33 | 107.7 |
| `multiline_traces` | 9.66 | 10,352/s | 2 | 6,807.82× | 3.4 | 24.64 | 59.7 |
| `mixed_app_infra` | 10.04 | 9,963/s | 4 | 5,354.83× | 4.0 | 26.34 | 61.5 |

## 6. 1M-Event Scale Test (`w=4, b=10k, m=1024`)

| Metric | Value |
| :--- | ---: |
| Events | 1,000,000 |
| Templates | 5 |
| Tokens (`o200k_base`, exact) | 50,040,006 → 1,523 (**32,856.21×**) |
| Runtime | **86.455 s** (1 min 26 s) |
| Throughput | **11,566.7 events/s** |
| DB Finalization | **4.5 ms** (O(1) `storage_id`) |
| DB Size | 273.13 MiB |
| Expand Latency | 496.32 ms (includes SHA-256 modification check) |
| Aggregate Peak RSS (5 procs) | 1,138.31 MiB |
| Stage Breakdown | `ingestion=7.30s`, `worker_wait=3.27s`, `mining_and_params=54.02s`, `sqlite_write=21.32s`, `budget=0.004s`, `finalize=0.0045s` |

## 7. Memory Limit Semantics

`--memory-limit` (in MiB) is a **best-effort target**, not a hard OS-enforced cgroup or job
object limit. LogLens uses it to bound:
- In-flight worker IPC batch window (`max_in_flight_batches`)
- Adaptive tokenizer cache size (`tokenizer_cache_entries`)
- SQLite page cache (`PRAGMA cache_size`)
- Bounded batch read size & SQLite write buffer (`batch_size`, `db_batch_size`)

Note that each spawned worker loads its own copy of the `tiktoken` `o200k_base` vocabulary
(~40–100 MiB RSS per process), so 8 workers on a 4-core machine uses ~1.45 GiB RSS without
improving throughput over 4 workers (`w=4`: 9,608/s vs `w=8`: 6,847/s). Recommended default
on 4-core hosts: `--workers 2` (483 MiB RSS, 9,002/s) or `--workers 4 --batch-size 10000`.

## 8. Reproduce

```bash
uv run python benchmarks/profile_pipeline.py --events 100000
uv run python benchmarks/run_perf_matrix.py --include-1m --out benchmarks/perf_results_vm.json
```
