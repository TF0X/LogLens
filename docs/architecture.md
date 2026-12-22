# LogLens Architecture (Phase 1 — Working Compression Core)

## Purpose

LogLens is a deterministic, model-agnostic compression layer between existing log sources
and AI debugging agents. It performs no LLM inference, calls no external APIs, and never
modifies the original log source.

## Phase 1 Processing Pipeline

```text
Input Sources (file / stdin)
    |
Streaming Ingestion (ingestion/)
  - Line-by-line generator, bounded multiline buffer (Python/Java/generic stack traces)
  - Tracks line numbers, byte offsets, source size/mtime/SHA-256 fingerprint
    |
Parsing (parsing/)
  - JSON / JSONL structured log parser
  - Plaintext parser (ISO/syslog timestamps, severity, key=value/logfmt, exception hints)
  - Preserves unrecognized fields in `extra` without silent loss
    |
Normalization & Redaction (normalization/, redaction.py)
  - Canonicalizes severity while keeping original label
  - Separates secret/PII redaction from future identifier mapping
  - Redacts before template mining, SQLite storage, and serialization
    |
Template Mining (templates/)
  - Replaceable `TemplateMiner` interface
  - `Drain3TemplateMiner` with semantic signature bucketing to prevent merging distinct
    error types or exception classes with similar phrasing
    |
Parameter Profiling (parameters/)
  - Bounded-memory per-parameter stats (numeric min/max/avg/p50/p95, distinct counts,
    top values, field-name/regex/type classification)
    |
Evidence Indexing (evidence/)
  - SQLite store (`0700` dir / `0600` file permissions)
  - Batched transactional writes for bounded memory
  - Source modification detection via SHA-256/size/mtime
  - Progressive retrieval (`expand`) with context lines, samples, stack traces, time windows
  - Configurable retention pruning
    |
Budget Optimization (optimizer/)
  - Replaceable `BudgetOptimizer` interface
  - Deterministic Phase 1 multi-resolution allocator (L0/L1/L2/L3)
  - Never drops events purely based on severity (INFO/DEBUG preserved when relevant)
  - Hard budget check against final serialized output (errors cleanly if metadata > budget)
    |
Serialization (serialization/)
  - `text`: compact human-readable output
  - `llm`: LLM-optimized structured text (observed facts vs inferred labels)
  - `json`: clean machine-readable JSON (diagnostics emitted only to stderr)
```

## Key Architectural Decisions

1. **Streaming with bounded memory**:
   Ingestion, parsing, normalization, redaction, mining, and SQLite persistence operate
   incrementally on each event. Only aggregated cluster summaries, bounded parameter
   reservoirs, and up to `max_samples_per_cluster` representative samples stay in RAM.
   Raw events are flushed to SQLite in fixed-size batches (default 500 events).

2. **Deterministic output by default**:
   When no explicit `session_id` is supplied, LogLens derives a deterministic session ID
   from the SHA-256 of the ingested stream plus canonical compression config. Serialized
   summaries contain event timestamps only (no wall-clock generation timestamps), and
   cluster ordering uses a deterministic tie-breaking key.

3. **Security & Redaction boundary**:
   All log content is treated as untrusted data. Redaction runs immediately after parsing
   and before Drain3 mining, SQLite storage, and output serialization. File-based reads
   on `expand` are re-redacted before returning to callers. Redaction is decoupled from
   reversible identifier mapping (Phase 2).

4. **Semantic separation in Drain3**:
   Drain3 merges structurally similar lines. To avoid collapsing distinct error types
   (for example `ConnectionTimeoutException` vs `NullPointerException`, or distinct
   `ERR_CODE` values), each event is assigned a semantic bucket key prior to mining, and
   each bucket maintains its own Drain3 template miner instance.

5. **Token budget accounting**:
   Token counts are computed against the exact final serialized string (including headers,
   metadata, references, warnings, and dictionaries). `tiktoken` (`o200k_base` / `cl100k_base`)
   is marked `is_exact = True`; the approximate fallback is marked `is_exact = False`.
   LogLens explicitly documents that tokenizer counts do not guarantee total LLM API
   request token consumption (system prompts, tool wrappers, and framing add overhead).

6. **Phase boundary**:
   Phase 1 intentionally excludes empty placeholder modules for later phases:
   - Phase 2: reversible identifier mapping, advanced parameter profiling, full stack trace folding
   - Phase 3: confidence-weighted correlation graph (NetworkX), baselines, statistical anomaly detection
   - Phase 4: full L0–L5 marginal-gain optimizer
   - Phase 5: Loki/Elasticsearch/OpenSearch adapters, REST API, MCP server, Docker packaging
