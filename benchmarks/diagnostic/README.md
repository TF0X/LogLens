# Diagnostic Benchmark Suite (Phase 2 / Phase 2.1)

Reproducible synthetic incident benchmark evaluating **diagnostic evidence preservation**,
window-matched anomaly scoring, recovery classification, failed-request exactness,
redaction safety, and Phase 2.1 overhead.

> **Important**: Ground truth files live strictly under `ground_truth/` and are never passed to
> or read by the LogLens compression engine. Results below come from controlled synthetic
> scenarios on a Linux VM (Ubuntu 24.04, 4 vCPU, Python 3.12.16). Independent validation on
> larger unseen datasets and live LLM comparisons are the next step after Phase 2.1.

## Scenarios (12)

Generated deterministically by `generate_incidents.py` with randomized UTC incident start
times, background noise, unrelated warnings, a misleading docs configuration change, duplicate
request IDs/retries, out-of-order timestamps, and missing timestamps:

| Scenario | Incident | Expected Recovery | Notable Ground-Truth Check |
| --- | --- | --- | --- |
| `db_pool_exhaustion` | Yes | `PARTIAL_RECOVERY` | Config change (`max_connections` 40→4) + rollback + 34 unique failed requests |
| `k8s_crashloop` | Yes | `ONGOING` | Failures continue through end of observation window (24 unique failed requests) |
| `oomkilled` | Yes | `PARTIAL_RECOVERY` | Burst + 3 low-rate trailing residual OOMs (21 unique failed requests) |
| `dns_failure` | Yes | `RECOVERED` | 28 unique failed requests |
| `auth_expired` | Yes | `RECOVERED` | 30 unique failed requests |
| `redis_connectivity` | Yes | `RECOVERED` | 25 unique failed requests |
| `deployment_regression` | Yes | `PARTIAL_RECOVERY` | Config change + rollback + 42 unique failed requests |
| `rate_limiting` | Yes | `RECOVERED` | 35 unique failed requests |
| `network_timeout` | Yes | `RECURRENT` | Two bursts separated by quiet gap (22 unique failed requests) |
| `cascading_failure` | Yes | `RECOVERED` | Cross-service correlation + 30 unique failed requests |
| `overlapping_incidents` | Yes | `RECOVERED` | 40 unique failed requests across overlapping windows |
| `healthy_workload` | No | `INSUFFICIENT_DATA` (N/A) | Zero incidents (false-positive check) |

## Measured Diagnostic Results (Phase 2.1 — Honest Window-Matched Scorer)

Source: [`reports/latest.json`](reports/latest.json) (`o200k_base`, `--budget 4096`, all Phase 2
features enabled, SQLite persisted, Linux VM 4 vCPU, Python 3.12.16).

Scoring in `metrics.py` matches emitted anomalies strictly against ground-truth incident
windows (unmatched anomalies count as FP, unmatched windows count as FN) and computes
`window_iou` strictly from detected anomalies' own `[window_start_epoch, window_end_epoch]`.

### Aggregate Metrics

| Metric | Measured Value |
| --- | ---: |
| Scenarios | 12 |
| Avg token reduction | **84.97%** |
| Avg template coverage | **1.0000** (100%) |
| Avg diagnostic evidence recall | **1.0000** (100%) |
| Avg anomaly-window IoU | **0.7757** |
| Anomaly TP / FP / FN | **11 / 0 / 0** |
| Anomaly precision | **1.0000** |
| Anomaly recall | **1.0000** |
| Anomaly F1 | **1.0000** |
| False-positive rate (`healthy_workload`) | **0.0000** |
| Recovery accuracy (incident scenarios) | **11 / 11 (1.0000)** |
| Failed-request exact matches | **12 / 12** |
| Total evaluation latency (12 scenarios) | 6,199.25 ms |
| Peak `tracemalloc` memory | 41.01 MiB |

### Phase 2.1 Regression Checks (`tests/test_phase21_correctness.py`)

- **Redaction**: 0/25 pattern/idempotency leaks (bare `token`, `x-api-key`, `Authorization: ApiKey`/`Bearer`, multi-pair `Cookie`/`Set-Cookie`, `dsn`/`connection_string`, `hmac`, `signature`, provider prefixes, empty-user/slash URL creds, `[REDACTED]suffix` bypass, `extra_secret_keys`), 0/6 end-to-end leaks across `summary`, `expand`, `trace`, and `inline_params`, and session `RedactionConfig` reconstruction on `expand`/`trace`.
- **Failed-request counting**: exact parity (`5/5`) between SQLite and in-memory modes using unified `classify_event_outcome(severity, message, error_code, exception_type)` (eliminated divergent SQL `LIKE '% 5__'` heuristics).
- **Recovery matrix**: **8/8** regression cases (`RECOVERED`, `ONGOING` tail, `ONGOING` sustained, `PARTIAL_RECOVERY` declining tail, `PARTIAL_RECOVERY` post-mitigation, `RECURRENT` second taller, `RECURRENT` last bucket, `INSUFFICIENT_DATA` missing logs).
- **Anomaly stress cases**: catches `split_4x3` multi-template incidents, `step_on_60pct` sustained outages, and `short_fatal_3` bursts, with **0 false positives** on heavy-tailed healthy traffic with GC pauses.

## Phase 2.1 Performance & Overhead Profiling (Linux VM)

Source: [`reports/phase2_perf_vm.json`](reports/phase2_perf_vm.json) (Ubuntu 24.04, 4 vCPU,
Python 3.12.16, `o200k_base`, SQLite persisted). Separate from the Windows AMD Ryzen 5 3550H
baselines in [`../README.md`](../README.md).

### Startup & 5K-Event Latency

`--workers auto` selects 1 worker automatically for files under 1 MiB to avoid multiprocessing
spawn overhead.

| Measurement | Phase 1 Only | Phase 2.1 All-On | Change vs Phase 2.0 |
| --- | ---: | ---: | --- |
| CLI import startup | 1,053.68 ms | — | (cold VM load) |
| `tiktoken` initialization | 585.23 ms | — | `o200k_base` load |
| Cold-start 5K (`w=1`) | 2,734.34 ms | 3,041.71 ms | includes higher startup import variance |
| Warm-start 5K (`w=1`) | **1,040.23 ms** (4,806.7/s) | **1,360.56 ms** (3,675.0/s) | **-13.2% off / -5.0% on** |
| `parse_norm_redact_s` (5K) | **0.3347 s** | **0.3820 s** | **-37.0% off / -30.0% on** (C-substring prescreen) |

### 100K-Event Throughput (`workers=4`, `batch_size=10,000`)

| Configuration | Runtime | Throughput | Aggregate Peak RSS |
| --- | ---: | ---: | ---: |
| Phase 1 only (features off) | 12.284 s | 8,140.5 events/s | 847.64 MiB |
| Phase 2.1 all-on (`temporal`, `correlate`, `anomalies`, `stacktraces`) | **14.692 s** | **6,806.4 events/s** | 866.10 MiB |

Phase 2.1 stage improvements on 100K all-on (vs Phase 2.0 `f4a74fe`):
- `worker_cpu_s`: `2.5954 s` → **`2.1881 s`** (**-15.7%**)
- `temporal_s`: `2.0964 s` → **`1.5570 s`** (**-25.7%**, pre-parsed `ts_epoch` forwarded from workers)
- `correlation_s`: `1.6188 s` → **`1.3884 s`** (**-14.2%**, removed 3 redundant SQL `COUNT(DISTINCT)` scans)
- `mining_and_params_s`: `5.5487 s`
- `sqlite_enqueue_s`: `1.7177 s` (`sqlite_writer_io_s`: `1.7121 s`)
- `config_change_s`: `0.3858 s`
- `session_finalize_s`: `0.0055 s`
- `budget_and_serialize_s`: `0.0047 s`
- `anomaly_s`: `0.0018 s`

## Reproduction

```bash
# Regenerate synthetic scenarios and ground truth
uv run python benchmarks/diagnostic/generate_incidents.py

# Run diagnostic evaluation (writes benchmarks/diagnostic/reports/latest.json)
uv run python benchmarks/diagnostic/evaluate.py --budget 4096 --tokenizer o200k_base

# Run Phase 2.1 startup, 5K cold/warm, and 100K overhead profiler
uv run python benchmarks/profile_phase2.py
```
