# LogLens

Deterministic, model-agnostic, token-efficient log compression engine for AI agents.

LogLens sits between existing log sources (files, `stdin`, Kubernetes/Docker log streams)
and LLM consumers. It performs deterministic compression locally with **no LLM inference,
no external AI APIs, and no GPU**, while preserving diagnostic evidence, parameter ranges,
temporal boundaries, and progressive access to the original redacted logs.

> **Status: Phase 1 (Working Compression Core)** — complete and verified. Phases 2-5
> (identifier aliasing, stack trace folding, correlation graph, anomaly detection,
> marginal-gain optimizer, external adapters/MCP server) are intentionally not yet implemented.

## Features (Phase 1)

- **Streaming ingestion & multiline grouping** (`src/loglens/ingestion/`): line-by-line
  bounded-memory reader for files and `stdin`, grouping Python tracebacks, Java
  `at ...` / `Caused by:` chains, and indented continuations with byte-offset tracking
  and SHA-256 source fingerprinting.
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
- **SQLite evidence store & progressive retrieval** (`src/loglens/evidence/`): creates
  local storage with `0700` directory / `0600` file permissions, batched writes, retention
  pruning, source-modification detection, byte-offset retrieval for files, and persisted
  redacted snapshots for `stdin`.
- **Pluggable tokenizers & hard budget enforcement** (`src/loglens/tokenizers/`,
  `src/loglens/optimizer/`): exact `o200k_base` and `cl100k_base` counts via `tiktoken`,
  plus an explicitly labeled approximate fallback (`approx`). Token counts apply to the
  final serialized output; if mandatory metadata exceeds `--budget`, LogLens raises a
  clear error instead of silently exceeding the budget.
- **Deterministic outputs** (`src/loglens/serialization/`): `llm`, `text`, and `json`
  formats with content-derived session IDs and zero wall-clock timestamps inside summaries.
  All CLI diagnostics go to `stderr` so `stdout` stays clean for piping.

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

# Machine-readable JSON output (clean stdout; diagnostics go to stderr)
uv run loglens analyze fixtures/structured_k8s.jsonl --format json

# Select tokenizer (o200k_base | cl100k_base | approx)
uv run loglens analyze fixtures/incident_app.log --tokenizer cl100k_base

# Progressive evidence retrieval with surrounding context
uv run loglens expand E001 --session ll-1316c53b3ac5 --context 2 --limit 10

# Inspect persisted session statistics or list sessions
uv run loglens stats --session ll-1316c53b3ac5
uv run loglens sessions

# Parallel processing with bounded memory target (best-effort MiB)
uv run loglens analyze application.log \
  --budget 4096 \
  --workers 4 \
  --batch-size 10000 \
  --memory-limit 1024

# Auto-select worker count based on available CPU cores
uv run loglens analyze application.log --workers auto

# Run measured benchmark on any file (reports per-stage timings, RSS, DB size, expand latency)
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

## Reproducible Example (Raw vs Compressed)

Run `uv run python examples/quickstart.py` to reproduce this output on
`fixtures/repetitive_db.log` (2,000 events, 238,933 bytes).

### Raw Log Sample (first 6 of 2,000 lines)

```text
2026-12-22T16:00:00.000Z ERROR svc-1: Redis connectivity error error_code=ECONNREFUSED host=redis-cache:6379 request_id=550e8400-e29b-41d4-a716-000000000000
2026-12-22T16:00:00.100Z ERROR svc-2: DB timeout after 2907ms request_id=550e8400-e29b-41d4-a716-000000000001 pool_active=19
2026-12-22T16:00:00.200Z ERROR svc-3: DB timeout after 2978ms request_id=550e8400-e29b-41d4-a716-000000000002 pool_active=19
2026-12-22T16:00:00.300Z ERROR svc-4: DB timeout after 3345ms request_id=550e8400-e29b-41d4-a716-000000000003 pool_active=18
2026-12-22T16:00:00.400Z ERROR svc-1: DB timeout after 2878ms request_id=550e8400-e29b-41d4-a716-000000000004 pool_active=19
2026-12-22T16:00:00.500Z INFO  config-mgr: Configuration changed from pool_timeout=1000ms to pool_timeout=3000ms
```

### Compressed Output (`--budget 1024`, `o200k_base`)

```text
# LogLens Summary (session=ll-1316c53b3ac5)
Source: repetitive_db.log (file) | Time: 2026-12-22T16:00:00+00:00 .. 2026-12-22T16:03:19.900000+00:00
Events: 2000 | Templates: 5 (shown=5, omitted_templates=0, omitted_events=0)
Tokens (o200k_base, exact): 100086 -> 879 (ratio=113.86x, reduction=99.1%, budget=1024)
Redaction: enabled (matches=0)
EvidenceNote: Counts, timestamps, templates, parameter ranges, and references are observed directly from ingested logs. Phase 1 does not infer causal relationships.
TokenizerNote: Counts apply to the serialized LogLens output only and do not guarantee total external LLM API request token consumption.

## Observed Events
[E001] Redis connectivity error error_code=ECONNREFUSED host=redis-cache:<*> request_id=<*> [ECONNREFUSED]
  Count: 20 | Severity: ERROR | Time: 2026-12-22T16:00:00+00:00 .. 2026-12-22T16:03:10+00:00
  Scope: services=svc-1 | hosts=redis-cache:6379
  Param error_code (enumeration): ECONNREFUSED(20)
  Param request_id (identifier): 550e8400-e29b-41d4-a716-000000000000(4), 550e8400-e29b-41d4-a716-000000000100(4), 550e8400-e29b-41d4-a716-000000000200(4), 550e8400-e29b-41d4-a716-000000000050(4) (+1 more)
  Requests: 550e8400-e29b-41d4-a716-000000000000, 550e8400-e29b-41d4-a716-000000000100, 550e8400-e29b-41d4-a716-000000000200, 550e8400-e29b-41d4-a716-000000000050
  Sample: Redis connectivity error error_code=ECONNREFUSED host=redis-cache:6379 request_id=550e8400-e29b-41d4-a716-000000000000
[E002] DB timeout after <*>ms request_id=<*> pool_active=<*>
  Count: 1600 | Severity: ERROR | Time: 2026-12-22T16:00:00.100000+00:00 .. 2026-12-22T16:03:19.900000+00:00
  Scope: services=svc-1,svc-2,svc-3,svc-4
[E003] Configuration changed from pool_timeout=<*>ms to pool_timeout=<*>ms [CONFIG_CHANGE]
  Count: 1 | Severity: INFO | Time: 2026-12-22T16:00:00.500000+00:00
  Scope: services=config-mgr
[E005] JWT validation failed: expired error_code=ERR_JWT_EXPIRED request_id=<*> [ERR_JWT_EXPIRED]
  Count: 80 | Severity: WARN | Time: 2026-12-22T16:00:02+00:00 .. 2026-12-22T16:03:18+00:00
  Scope: services=auth-svc
[E004] Healthcheck passed status=ok duration=<*>ms
  Count: 299 | Severity: INFO | Time: 2026-12-22T16:00:01+00:00 .. 2026-12-22T16:03:19.500000+00:00
  Scope: services=svc-2,svc-3,svc-4

Use `loglens expand <REF> --session ll-1316c53b3ac5` to retrieve originals.
```

## Measured Benchmarks (Phase 1)

Measured via `uv run python benchmarks/run_benchmarks.py` (`o200k_base`, exact tokenizer,
`--budget 2048`, `--format llm`, `--persist` disabled):

| Fixture | Size (bytes) | Events | Templates | Original Tokens | Compressed Tokens | Ratio | Reduction | Duration (ms) | Events/s | Peak Python Memory (MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `incident_app.log` | 25,144 | 116 | 15 | 8,683 | 2,042 | 4.25x | 76.5% | 2,384.43 | 48.6 | 41.11 |
| `structured_k8s.jsonl` | 57,735 | 180 | 5 | 20,938 | 1,283 | 16.32x | 93.9% | 3,179.59 | 56.6 | 41.11 |
| `repetitive_db.log` | 238,933 | 2,000 | 5 | 100,086 | 1,498 | 66.81x | 98.5% | 5,489.28 | 364.3 | 41.11 |

Notes:
- Peak Python memory (`tracemalloc`) is dominated by the one-time `tiktoken` `o200k_base`
  encoding vocabulary loaded in-process (~41 MB); per-event streaming state stays bounded.
- Tokenizer counts measure the serialized LogLens summary output only and do not guarantee
  total external LLM API request token consumption.
- No diagnostic-accuracy percentage is claimed; benchmarks report measured token reduction,
  throughput, and memory only.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the pipeline diagram and module
boundaries, and [docs/performance.md](docs/performance.md) for per-stage profiling,
parallelization architecture, and the full before/after benchmark matrix (100K events:
**161.21 s → 10.41 s / 9,608 events/s**, **15.5×** faster on Linux VM; 1M events:
**86.46 s / 11,567 events/s**, **4.5 ms** O(1) DB finalization).

## Known Limitations (Phase 1)

- **No reversible identifier aliasing yet**: raw request/trace IDs are still shown in L3
  samples/params (Phase 2).
- **No stack trace frame folding yet**: Phase 1 groups multiline Python/Java stack traces
  and shows a preview while keeping full redacted traces retrievable via `expand` (Phase 2).
- **No correlation graph, baselines, or statistical anomaly detection yet**: `--baseline`
  is accepted by the CLI as a Phase 3 stub and prints a notice to `stderr`.
- **Single-pass `tiktoken` overhead**: `tiktoken` encodes each raw event to compute exact
  `original_token_count` and loads its ~41 MB vocabulary; large high-throughput streams can
  opt into `--tokenizer approx` when approximate estimates are acceptable.
- **No direct remote log backend adapters yet** (Loki, Elasticsearch/OpenSearch, REST API,
  MCP server, Docker packaging are Phase 5).
- **Redaction relies on deterministic patterns and key names**: custom/domain-specific
  secret formats should be configured via `RedactionConfig.extra_patterns` /
  `extra_secret_keys`.

## Development

```bash
uv run ruff format --check src tests benchmarks examples fixtures
uv run ruff check src tests benchmarks examples fixtures
uv run pytest
uv run python fixtures/generate_fixtures.py
uv run python benchmarks/run_benchmarks.py
```

## License

MIT — see [LICENSE](LICENSE).
