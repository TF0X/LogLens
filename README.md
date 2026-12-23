# LogLens

**Deterministic log compression for AI agents and LLM-powered incident investigation.**

Reduce LLM context consumption while preserving diagnostic evidence, event frequencies,
parameter distributions, and on-demand access to original redacted logs.

- Up to **99.999% token reduction** on synthetic compression benchmarks.
- **98.85% fewer input tokens** in a live DeepSeek API experiment.
- Up to **10,444 events/sec** measured throughput.
- **Zero LLM inference** during compression.
- Local processing with no external AI dependencies.

## Features

- **Streaming ingestion & multiline grouping** (`src/loglens/ingestion/`): bounded-memory
  batched reader for files and `stdin`, grouping Python tracebacks, Java
  `at ...` / `Caused by:` chains, and indented continuations with byte-offset tracking and
  SHA-256 source fingerprinting.
- **JSON/JSONL & plaintext parsing** (`src/loglens/parsing/`): extracts timestamps,
  severity, service, host, namespace, pod, container, trace/span/request/job IDs,
  exception classes, error codes, and inline `key=value` pairs while preserving
  unrecognized JSON fields in `extra`.
- **Pre-storage normalization & secret redaction** (`src/loglens/normalization/`,
  `src/loglens/redaction.py`): canonicalizes severity labels and redacts credentials
  (AWS keys, Bearer/JWT tokens, API keys, DB URL passwords, `password=...`, JSON secret
  keys) before template mining, SQLite storage, or expansion retrieval.
- **Replaceable template mining with Drain3** (`src/loglens/templates/`): semantic
  bucketing prevents collapsing distinct exception types or error codes with similar
  phrasing (e.g., `AuthenticationError` vs `AuthorizationError`, `ERR_JWT_EXPIRED` vs
  `ERR_JWT_SIG`).
- **Bounded-memory parameter profiling** (`src/loglens/parameters/`): tracks numeric
  `min`/`max`/`avg`/`p50`/`p95`/`std` (via NumPy reservoirs), distinct counts, top values,
  and parameter category classification (`identifier`, `enumeration`, `configuration`,
  `numeric`, `timestamp`, `unknown`).
- **SQLite evidence store & progressive retrieval** (`src/loglens/evidence/`): O(1) session
  finalization via immutable `storage_id`, `0700` dir / `0600` file permissions on POSIX,
  batched WAL writes, retention pruning, source-modification detection, and `expand`.
- **Pluggable tokenizers & hard budget enforcement** (`src/loglens/tokenizers/`,
  `src/loglens/optimizer/`): exact `o200k_base` and `cl100k_base` counts via `tiktoken`,
  plus an explicitly labeled approximate fallback (`approx`). Raises an explicit error if
  mandatory metadata exceeds `--budget`.
- **Parallel processing & deterministic outputs** (`src/loglens/parallel.py`,
  `src/loglens/serialization/`): spawn-safe multiprocessing (`--workers int|auto`) with
  backpressure, ordered coordinator aggregation, and `llm`, `text`, and `json` outputs
  (diagnostics go to `stderr` so `stdout` stays clean).

## Installation

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/TF0X/LogLens.git loglens
cd loglens
uv sync --extra dev
```

## CLI Usage

```bash
# Analyze a log file with a 4,000-token budget (default tokenizer: o200k_base)
uv run loglens analyze fixtures/incident_app.log --budget 4000

# Stream from stdin (Kubernetes / Docker logs)
kubectl logs deployment/backend | uv run loglens analyze - --budget 4000
docker logs backend 2>&1 | uv run loglens analyze - --budget 2000

# Parallel processing with bounded memory target (best-effort MiB)
uv run loglens analyze application.log \
  --budget 4096 \
  --workers 4 \
  --batch-size 10000 \
  --memory-limit 1024

# Auto-select worker count based on available CPU cores
uv run loglens analyze application.log --workers auto

# Machine-readable JSON output (clean stdout; diagnostics go to stderr)
uv run loglens analyze fixtures/structured_k8s.jsonl --format json

# Progressive evidence retrieval with surrounding context
uv run loglens expand E004 --session SESSION_ID --context 2 --limit 10

# Inspect persisted session statistics or list sessions
uv run loglens stats --session SESSION_ID
uv run loglens sessions

# Run measured benchmark on any file
uv run loglens benchmark fixtures/repetitive_db.log --budget 2048 --workers 4 --persist
```

## Python SDK

```python
from loglens import compress

result = compress(
    source="fixtures/repetitive_db.log",
    token_budget=1024,
    tokenizer="o200k_base",
)

print(result.summary)
print(result.token_count, result.compression_ratio)

evidence = result.expand("E001", limit=2)
for event in evidence.events:
    print(event.raw_redacted)
```

## Performance & Scalability

LogLens processes millions of log events using deterministic template mining, parallel
processing, and token-budget-aware compression without additional LLM inference.

- **10,444 events/sec** peak measured throughput.
- **99.997% token reduction** on a million-event repetitive workload.
- **4.39× performance improvement** over the original implementation.
- **1 million unique identifiers** processed without template explosion.
- Persistent evidence storage with on-demand retrieval.

![Processing throughput](docs/assets/throughput.svg)

![High-cardinality performance](docs/assets/cardinality.svg)

![Token compression](docs/assets/compression.svg)

### Processing Benchmarks

Tested on AMD Ryzen 5 3550H using four workers.

| Events | Original | Optimized | Speedup |
| ------ | -------- | --------- | ------- |
| 10K    | 729/s    | 897/s     | 1.23×   |
| 100K   | 1,497/s  | 5,584/s   | 3.73×   |
| 1M     | 1,193/s  | 5,233/s   | 4.39×   |

### Compression Benchmarks

| Workload                   | Input Tokens | Output Tokens | Reduction |
| -------------------------- | ------------ | ------------- | --------- |
| 10K mixed logs             | 343,000      | 831           | 99.76%    |
| 100K repetitive logs       | 5,004,300    | 1,514         | 99.97%    |
| 1M repetitive logs         | 50,043,000   | 1,531         | 99.997%   |
| 1M unique identifiers      | 64.16M       | 668           | 99.999%   |
| 1M events, 120 templates   | 43.75M       | 4,086         | 99.991%   |
| 1M events, 1,000 templates | 38M          | 4,081         | 99.989%   |

### High-Cardinality Performance

| Workload                 | Events/sec | Templates Detected | Template Coverage |
| ------------------------ | ---------- | ------------------ | ----------------- |
| 1M unique identifiers    | 9,875      | 1                  | 100%              |
| 120 distinct templates   | 10,444     | 120                | 93.33%            |
| 1,000 distinct templates | 8,786      | 1,000              | 13%               |

All one million events were persisted in each high-cardinality test, including events
omitted from the initial summary. High-cardinality benchmark hardware should be confirmed
and documented prior to formal publication.

For detailed benchmark tables, fixture runs, Linux VM profiling, and reproduction commands,
see [benchmarks/README.md](benchmarks/README.md) and [docs/performance.md](docs/performance.md).

## Real-World LLM API Benchmark

### DeepSeek Flash — Raw Logs vs LogLens

Two API requests were executed using the same model, identical diagnostic instructions,
and 5,000 synthetic application log lines containing a controlled checkout service
incident. The responses were evaluated against independently verified ground truth.

### Token Consumption & Performance

| Metric | Raw Logs | LogLens | Improvement |
| --- | ---: | ---: | ---: |
| Input Tokens | 178,750 | 2,058 | **98.85%** |
| Output Tokens | 777 | 659 | 15.19% |
| Total Tokens | 179,527 | 2,717 | **98.49%** |
| API Response Time | 7.58s | 4.84s | **36.15%** |
| Local Processing | — | 5.06s | — |
| End-to-End Time | 7.58s | 9.89s | 30.47% slower |

```mermaid
xychart-beta horizontal
    title "API Input Token Consumption"
    x-axis ["Raw Logs", "LogLens"]
    y-axis "Tokens" 0 --> 180000
    bar [178750, 2058]
```

**86.86× smaller API input with the same likely root cause identified.**

### Diagnostic Evidence Retention

| Diagnostic Evidence | Ground Truth | Raw Logs | LogLens |
| --- | --- | --- | --- |
| Affected Endpoint | POST /checkout | ✅ | ✅ |
| HTTP Error | 503 | ✅ | ✅ |
| Affected Shard | east-b | ✅ | ✅ |
| Timeout | 1,500 ms | ✅ | ✅ |
| Failed Requests | 64 | ❌ 47 | ✅ 64 |
| Failure Rate | 6.4% | ❌ <5% | ✅ 6.4% |
| Configuration Change | 40 → 4 | ✅ | ✅ |
| Rollback | 4 → 40 | ✅ | ✅ |
| Incident Window | 14:04–14:05:30 | ✅ | ❌ Unknown |
| Failures During Spike | 60 | ❌ ~45 | ❌ Unknown |
| Post-Rollback Failures | 2 | ❌ None | ⚠️ Detected, unquantified |
| Likely Root Cause | Configuration regression | ✅ | ✅ |

### Key Findings

- **98.85% reduction** in API input tokens.
- **36.15% reduction** in API response time.
- Both approaches identified the likely root cause.
- Raw-input analysis undercounted failed requests by 26.6%.
- LogLens preserved exact aggregate failure counts and failure rates.
- Temporal aggregation lost the distribution required to reconstruct the incident spike.
- Local preprocessing increased overall execution time for this workload.

### Planned Improvements

| Priority | Capability | Objective |
| --- | --- | --- |
| P0 | Temporal Histograms | Preserve incident spikes and event distribution |
| P0 | Identifier Correlation | Reconstruct cross-service request flows |
| P0 | Anomaly Detection | Identify deviations from baseline |
| P0 | Processing Optimization | Reduce preprocessing latency |
| P1 | Configuration Correlation | Associate incidents with configuration changes |
| P1 | Recovery Detection | Identify recovery and residual failures |

> **Benchmark limitations**
>
> Results represent a single controlled synthetic incident using live API requests. They do
> not establish general diagnostic accuracy, production performance, or guaranteed cost
> savings. Additional workloads, repeated trials, and model comparisons are required.

## Example Output

10,000 log events compressed into 831 tokens:

```text
Events: 10000 | Templates: 5
Tokens: 343000 -> 831
Reduction: 99.8%

[E004] Query timeout after <*>ms code=DB_TIMEOUT
  Count: 1000 | Severity: ERROR
  Scope: services=database
  Duration: min=3000, max=3999, avg=3499.5

[E001] GET /products status=<*> latency=<*>ms
  Count: 5000 | Severity: INFO
  Scope: services=gateway
  Latency: min=12ms, max=58ms, avg=34.78ms
```

Retrieve original evidence when additional context is required:

```bash
loglens expand E004 --session SESSION_ID
```

For a reproducible end-to-end sample on the included fixture, run
`uv run python examples/quickstart.py`.

## Current Limitations

- Compression efficiency depends on template diversity.
- Strict token budgets may omit templates from the initial summary.
- Aggregate memory limits are currently best-effort.
- Diagnostic evidence recall and RCA accuracy remain under evaluation.
- Continuous window-based processing is not yet implemented.
- Phase 2–5 capabilities (reversible identifier aliasing, stack trace frame folding,
  correlation graph, baselines/anomaly detection, remote backend adapters) are not yet
  implemented.

Benchmarks are preliminary measurements. Token reduction does not imply lossless
compression or guaranteed diagnostic accuracy.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the pipeline diagram, module
boundaries, and architectural decisions.

## Development

```bash
uv run ruff format --check src tests benchmarks examples fixtures
uv run ruff check src tests benchmarks examples fixtures
uv run pytest
uv run python fixtures/generate_fixtures.py
uv run python benchmarks/generate_charts.py
```

## License

MIT — see [LICENSE](LICENSE).
