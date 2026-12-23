# Diagnostic Benchmark Suite (Phase 2)

Reproducible synthetic incident benchmark evaluating **diagnostic evidence preservation**,
temporal localization, identifier correlation, anomaly detection, and Phase 2 feature overhead.

> **Important**: Ground truth files live strictly under `ground_truth/` and are never passed to
> or read by the LogLens compression engine. Results below come from synthetic scenarios on a
> Linux VM (Ubuntu 24.04, 4 vCPU, Python 3.12.16) and do not establish general production RCA
> accuracy.

## Scenarios (12)

Generated deterministically by `generate_incidents.py` with randomized UTC incident start
times, background noise, unrelated warnings, a misleading docs configuration change, duplicate
request IDs/retries, out-of-order timestamps, and missing timestamps:

| Scenario | Incident | Notable Ground-Truth Check |
| --- | --- | --- |
| `db_pool_exhaustion` | Yes | Config change (`max_connections` before/after) + 34 unique failed requests |
| `k8s_crashloop` | Yes | 24 unique failed requests |
| `oomkilled` | Yes | 18 unique failed requests |
| `dns_failure` | Yes | 28 unique failed requests |
| `auth_expired` | Yes | 30 unique failed requests |
| `redis_connectivity` | Yes | 25 unique failed requests |
| `deployment_regression` | Yes | Config change / rollback + 42 unique failed requests |
| `rate_limiting` | Yes | 35 unique failed requests |
| `network_timeout` | Yes | 22 unique failed requests |
| `cascading_failure` | Yes | Cross-service correlation + 30 unique failed requests |
| `overlapping_incidents` | Yes | 40 unique failed requests across overlapping windows |
| `healthy_workload` | No | Zero incidents (false-positive check) |

## Measured Diagnostic Results

Source: [`reports/latest.json`](reports/latest.json) (`o200k_base`, `--budget 4096`, all Phase 2
features enabled, SQLite persisted, Linux VM 4 vCPU, Python 3.12.16):

### Aggregate Metrics

| Metric | Measured Value |
| --- | ---: |
| Scenarios | 12 |
| Avg token reduction | **84.92%** |
| Avg template coverage | **1.0000** (100%) |
| Avg diagnostic evidence recall | **1.0000** (100%) |
| Avg incident window IoU | **0.7645** |
| Anomaly precision | **1.0000** |
| Anomaly recall | **1.0000** |
| False-positive rate (`healthy_workload`) | **0.0000** |
| Total evaluation latency (12 scenarios) | 5,692.52 ms |
| Peak `tracemalloc` memory | 41.01 MiB |

### Per-Scenario Results

| Scenario | Input Tokens | Output Tokens | Reduction | Window IoU | Failed Req (GT / Pred) | Anomaly (TP/FP/FN) | Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `db_pool_exhaustion` | 14,365 | 2,106 | 85.3% | 0.9149 | 34 / 34 | 1 / 0 / 0 | 2,232.71 |
| `k8s_crashloop` | 10,196 | 1,782 | 82.5% | 0.9780 | 24 / 24 | 1 / 0 / 0 | 314.41 |
| `oomkilled` | 9,890 | 1,497 | 84.9% | 0.7500 | 18 / 18 | 1 / 0 / 0 | 296.07 |
| `dns_failure` | 10,236 | 1,432 | 86.0% | 0.8367 | 28 / 28 | 1 / 0 / 0 | 296.30 |
| `auth_expired` | 10,406 | 1,461 | 86.0% | 0.9780 | 30 / 30 | 1 / 0 / 0 | 299.90 |
| `redis_connectivity` | 10,266 | 1,453 | 85.8% | 0.7500 | 25 / 25 | 1 / 0 / 0 | 303.54 |
| `deployment_regression` | 11,155 | 1,869 | 83.2% | 0.6000 | 42 / 42 | 1 / 0 / 0 | 336.33 |
| `rate_limiting` | 10,481 | 1,452 | 86.1% | 0.8750 | 35 / 35 | 1 / 0 / 0 | 304.44 |
| `network_timeout` | 10,040 | 1,445 | 85.6% | 0.2121 | 22 / 22 | 1 / 0 / 0 | 288.56 |
| `cascading_failure` | 12,266 | 2,146 | 82.5% | 0.7647 | 30 / 30 | 1 / 0 / 0 | 370.81 |
| `overlapping_incidents` | 10,716 | 1,779 | 83.4% | 0.7500 | 40 / 40 | 1 / 0 / 0 | 324.59 |
| `healthy_workload` | 11,276 | 1,376 | 87.8% | — | 0 / 0 | 0 / 0 / 0 | 324.87 |

Additional verified checks:
- `config_change_retained`: `true` on `db_pool_exhaustion` and `deployment_regression`.
- `correlation_detected`: `true` on `cascading_failure`.
- `failed_request_accuracy`: `1.0` across all 12 scenarios.
- `db_pool_exhaustion` includes cold `tiktoken` initialization on the first scenario in the loop.
- `network_timeout` has the lowest window IoU (`0.2121`) due to intermittent burst spacing across
  bucket boundaries.

## Phase 2 Performance & Overhead Profiling (Linux VM)

Source: [`reports/phase2_perf_vm.json`](reports/phase2_perf_vm.json) (Ubuntu 24.04, 4 vCPU,
Python 3.12.16, `o200k_base`, SQLite persisted). These Linux VM measurements are separate from
the Windows AMD Ryzen 5 3550H baselines in [`../README.md`](../README.md).

### Startup & 5K-Event Latency

`--workers auto` selects 1 worker automatically for files under 1 MiB to avoid multiprocessing
spawn overhead.

| Measurement | Phase 1 Only | Phase 2 All-On | Notes |
| --- | ---: | ---: | --- |
| CLI import startup | 728.16 ms | — | Python + dependencies |
| `tiktoken` initialization | 488.58 ms | — | `o200k_base` load |
| Cold-start 5K (`w=1`) | 2,617.12 ms | 2,870.46 ms | Target: 2,740 ms break-even (stretch `<1s` unmet on cold start) |
| Warm-start 5K (`w=1`) | 1,198.69 ms (4,171.2/s) | 1,431.69 ms (3,492.4/s) | +233.00 ms for all Phase 2 stages |

### 100K-Event Throughput (`workers=4`, `batch_size=10,000`)

| Configuration | Runtime | Throughput | Aggregate Peak RSS |
| --- | ---: | ---: | ---: |
| Phase 1 only (features off) | 11.135 s | 8,980.5 events/s | 833.45 MiB |
| Phase 2 all-on (`temporal`, `correlate`, `anomalies`, `stacktraces`) | 15.324 s | 6,525.6 events/s | 862.16 MiB |

Stage timings for 100K Phase 2 all-on:

- `mining_and_params_s`: 5.5499 s
- `worker_cpu_s`: 2.5954 s
- `temporal_s`: 2.0964 s
- `sqlite_enqueue_s`: 1.6514 s (`sqlite_writer_io_s`: 1.6472 s)
- `correlation_s`: 1.6188 s
- `ingestion_s`: 0.7159 s
- `config_change_s`: 0.3824 s
- `session_finalize_s`: 0.0046 s
- `budget_and_serialize_s`: 0.0042 s
- `anomaly_s`: 0.0014 s

## Reproduction

```bash
# Regenerate synthetic scenarios and ground truth
uv run python benchmarks/diagnostic/generate_incidents.py

# Run diagnostic evaluation (writes benchmarks/diagnostic/reports/latest.json)
uv run python benchmarks/diagnostic/evaluate.py --budget 4096 --tokenizer o200k_base

# Run Phase 2 startup, 5K cold/warm, and 100K overhead profiler
uv run python benchmarks/profile_phase2.py
```
