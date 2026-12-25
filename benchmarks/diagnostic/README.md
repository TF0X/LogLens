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
| Total evaluation latency (12 scenarios) | 5,057.05 ms |
| Peak `tracemalloc` memory | 41.00 MiB |

### Phase 2.1 Regression Checks (`tests/test_phase21_correctness.py`)

- **Redaction**: 0/25 pattern/idempotency leaks (bare `token`, `x-api-key`, `Authorization: ApiKey`/`Bearer`, multi-pair `Cookie`/`Set-Cookie`, `dsn`/`connection_string`, `hmac`, `signature`, provider prefixes, empty-user/slash URL creds, `[REDACTED]suffix` bypass, `extra_secret_keys`), 0/6 end-to-end leaks across `summary`, `expand`, `trace`, and `inline_params`, and session `RedactionConfig` reconstruction on `expand`/`trace`.
- **Failed-request counting**: exact parity (`5/5`) between SQLite and in-memory modes using unified `classify_event_outcome(severity, message, error_code, exception_type)` (eliminated divergent SQL `LIKE '% 5__'` heuristics).
- **Recovery matrix**: **8/8** regression cases (`RECOVERED`, `ONGOING` tail, `ONGOING` sustained, `PARTIAL_RECOVERY` declining tail, `PARTIAL_RECOVERY` post-mitigation, `RECURRENT` second taller, `RECURRENT` last bucket, `INSUFFICIENT_DATA` missing logs).
- **Anomaly stress cases**: catches `split_4x3` multi-template incidents, `step_on_60pct` sustained outages, and `short_fatal_3` bursts, with **0 false positives** on heavy-tailed healthy traffic with GC pauses.
- **Masking parity**: `fast_mask_message(s) == LogMasker.mask(s)` verified exact across UUIDs (including digitless), timestamps, IPs, IDs, hex tokens, units, and plain messages.

## Low-End CPU & Real-Time Performance Profiling (Linux VM)

Source: [`reports/phase2_perf_vm.json`](reports/phase2_perf_vm.json) (Ubuntu 24.04, 4 vCPU,
Python 3.12.16, `o200k_base`, SQLite persisted). Separate from the Windows AMD Ryzen 5 3550H
baselines in [`../README.md`](../README.md).

Key hot-path optimizations (zero behavior change):
- Slotted `@dataclass(slots=True)` `FastEvent` replacing per-event Pydantic `model_construct`
  (eliminated 560K `dict.pop` + 620K `set.add` per 20K events).
- Trigger-gated `fast_mask_message()` replacing unconditional 12-regex Drain3 `LogMasker.mask()`.
- Single-pass `ts_iso` & `msg_lower` reuse across parsing, Drain3, temporal, config, and SQLite.
- C-level substring prescreen in `Redactor` (~11× faster than 45-branch `re.IGNORECASE` regex).
- Fast numeric path + plain dicts in `ParameterAccumulator.add()`.
- Skip `select_bucket_size()` in `TemporalHistogram.add()` unless bounds expand; forward pre-parsed
  `ts_epoch` from workers.
- Replaced `any(genexpr)` loops with plain loops and switched `tiktoken` to `encode_ordinary()`.

### Startup & 5K-Event Latency (`--workers auto` → 1 core)

| Measurement | Phase 2.0 (`f4a74fe`) | Optimized (Now) | Speedup |
| --- | ---: | ---: | ---: |
| CLI import startup | 728.16 ms | 758.56 ms | — |
| `tiktoken` initialization | 488.58 ms | 547.37 ms | — |
| Cold-start 5K (Phase 1 only) | 2,617.12 ms | **2,186.72 ms** | **1.20×** (below 2.74s break-even) |
| Cold-start 5K (Phase 2 all-on) | 2,870.46 ms | **2,196.40 ms** | **1.31×** (below 2.74s break-even) |
| Warm-start 5K (Phase 1 only) | 1,198.69 ms (4,171/s) | **707.99 ms (7,062/s)** | **1.69×** (below 1s stretch) |
| Warm-start 5K (Phase 2 all-on) | 1,431.69 ms (3,492/s) | **843.76 ms (5,926/s)** | **1.70×** (below 1s stretch) |
| `parse_norm_redact_s` (5K, off) | 0.5312 s | **0.1840 s** | **2.89×** |
| `mining_and_params_s` (5K, off) | 0.3904 s | **0.2530 s** | **1.54×** |

### 100K-Event Throughput (`workers=4`, `batch_size=10,000`)

| Configuration | Phase 2.0 (`f4a74fe`) | Optimized (Now) | Throughput | Aggregate Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Phase 1 only (features off) | 11.135 s | **8.685 s** | **11,513.9 events/s** | 846.27 MiB |
| Phase 2 all-on | 15.324 s | **12.005 s** | **8,330.2 events/s** | 876.78 MiB |

Single-core 20K-event stream measurement (separate run, SQLite persisted):
- Phase 1 `o200k_base`: **3.293 s (6,073 ev/s)** | `approx`: **2.669 s (7,494 ev/s)**
- Phase 2 all-on `o200k_base`: **4.052 s (4,936 ev/s)** | `approx`: **3.369 s (5,937 ev/s)**

## Reproduction

```bash
# Regenerate synthetic scenarios and ground truth
uv run python benchmarks/diagnostic/generate_incidents.py

# Run diagnostic evaluation (writes benchmarks/diagnostic/reports/latest.json)
uv run python benchmarks/diagnostic/evaluate.py --budget 4096 --tokenizer o200k_base

# Run Phase 2.1 startup, 5K cold/warm, and 100K overhead profiler
uv run python benchmarks/profile_phase2.py
```
