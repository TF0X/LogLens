# LogLens Benchmarks

Detailed benchmark measurements, workload notes, and reproduction scripts for LogLens.

> **Important:** All benchmarks below are preliminary measurements. Token reduction does
> not imply lossless compression or guaranteed diagnostic/RCA accuracy. High-cardinality
> benchmark hardware details should be documented prior to formal publication.

## 1. Processing Benchmarks (AMD Ryzen 5 3550H, 4 workers)

Environment: AMD Ryzen 5 3550H (4 cores / 8 threads), Windows, Python 3.12.10, exact
`o200k_base` tokenizer, SQLite persistence enabled, 4,096-token budget.

| Events | Original | Optimized (4 workers) | Speedup |
| ------ | -------: | --------------------: | ------: |
| 10K    | 729/s    | 897/s                 | 1.23×   |
| 100K   | 1,497/s  | 5,584/s               | 3.73×   |
| 1M     | 1,193/s  | 5,233/s               | 4.39×   |

Reference baseline runtimes reported previously on the same hardware (5 unique templates):
- 100K: 66.78 s (1,497/s), 109.94 MiB peak RAM
- 1M: 838.39 s (1,193/s), 108.04 MiB peak RAM
- 10M: 10,413.44 s (960/s), 108.11 MiB peak RAM (~45 min spent in O(N) finalization before
  the immutable `storage_id` fix)

## 2. Compression Benchmarks

| Workload                   | Input Tokens | Output Tokens | Ratio (input ÷ output) | Reduction |
| -------------------------- | -----------: | ------------: | ---------------------: | --------: |
| 10K mixed logs             | 343,000      | 831           | 412.8×                 | 99.76%    |
| 100K repetitive logs       | 5,004,300    | 1,514         | 3,305.4×               | 99.97%    |
| 1M repetitive logs         | 50,043,000   | 1,531         | 32,686.5×              | 99.997%   |
| 1M unique identifiers      | 64.16M       | 668           | 96,047.9×              | 99.999%   |
| 1M events, 120 templates   | 43.75M       | 4,086         | 10,707.3×              | 99.991%   |
| 1M events, 1,000 templates | 38M          | 4,081         | 9,311.4×               | 99.989%   |

## 3. High-Cardinality Performance

> **Note:** Hardware configuration for these high-cardinality runs should be confirmed and
> documented before formal publication.

| Workload                 | Events/sec | Templates Detected | Template Coverage |
| ------------------------ | ---------: | -----------------: | ----------------: |
| 1M unique identifiers    | 9,875      | 1                  | 100%              |
| 120 distinct templates   | 10,444     | 120                | 93.33%            |
| 1,000 distinct templates | 8,786      | 1,000              | 13%               |

All one million events were persisted to SQLite in each high-cardinality test, including
events omitted from the initial token-budgeted summary.

## 4. Phase 1 Synthetic Fixture Benchmarks

Measured via `uv run python benchmarks/run_benchmarks.py` (`o200k_base`, exact tokenizer,
`--budget 2048`, `--format llm`, `--persist` disabled, Linux VM):

| Fixture | Size (bytes) | Events | Templates | Original Tokens | Compressed Tokens | Ratio | Reduction | Duration (ms) | Events/s | Peak Python Memory (MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `incident_app.log` | 25,144 | 116 | 15 | 8,683 | 2,042 | 4.25× | 76.5% | 2,384.43 | 48.6 | 41.11 |
| `structured_k8s.jsonl` | 57,735 | 180 | 5 | 20,938 | 1,283 | 16.32× | 93.9% | 3,179.59 | 56.6 | 41.11 |
| `repetitive_db.log` | 238,933 | 2,000 | 5 | 100,086 | 1,498 | 66.81× | 98.5% | 5,489.28 | 364.3 | 41.11 |

Peak Python memory (`tracemalloc`) is dominated by the one-time `tiktoken` `o200k_base`
vocabulary loaded in-process (~41 MB).

## 5. Linux VM Optimization Matrix & Profiling

Full per-stage profiling, tokenization microbenchmark, writer-thread A/B results, and the
8-config matrix comparing baseline vs. optimized on the same 4-vCPU Linux VM (100K events:
**161.21 s → 10.41 s / 9,608 events/s**; 1M events: **86.46 s / 11,567 events/s**,
**4.5 ms** O(1) finalization) are documented in:

- [docs/performance.md](../docs/performance.md)
- [perf_results_vm.json](perf_results_vm.json)

## Reproducing Benchmarks and Charts

```bash
# Quick Phase 1 fixture suite
uv run python benchmarks/run_benchmarks.py

# Per-stage pipeline profiler
uv run python benchmarks/profile_pipeline.py --events 100000

# Full worker/batch/memory matrix (add --include-1m for 1M scale test)
uv run python benchmarks/run_perf_matrix.py --out benchmarks/perf_results_vm.json

# Regenerate README SVG charts in docs/assets/
uv run python benchmarks/generate_charts.py
```
