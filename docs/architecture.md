# LogLens Architecture (Phase 1 Core + Phase 2 Diagnostic Evidence Preservation)

## Purpose

LogLens is a deterministic, model-agnostic compression layer between existing log sources
and AI debugging agents. It performs no LLM inference, calls no external APIs, and never
modifies the original log source.

## Processing Pipeline

```text
Input Sources (file / stdin)
    |
Streaming Ingestion (ingestion/)
  - Line-by-line batched generator, bounded multiline buffer (Python/Java/generic stack traces)
  - Tracks line numbers, byte offsets, source size/mtime/SHA-256 fingerprint
    |
Parallel Stateless Stage (parallel.py, optional --workers N|auto)
  - Auto-selects single worker for files < 1 MiB to avoid spawn overhead
  - Parsing (parsing/): JSON/JSONL + plaintext, preserves unknown fields in `extra`
  - Normalization & Redaction (normalization/, redaction.py): runs before mining/storage
  - Token counting (tokenizers/): exact tiktoken (o200k_base / cl100k_base) or approx fallback
    |
Ordered Coordinator Aggregation
  - Template Mining (templates/): replaceable `TemplateMiner` + Drain3 with semantic bucketing
  - Parameter Profiling (parameters/): bounded-memory numeric/enum/config/id stats
  - [Phase 2, opt-in] Temporal Histograms & Recovery (temporal/)
      * UTC normalization, adaptive bucket coarsening (1s–1h), bounded bucket counts
      * Burst detection and conservative recovery state classification
  - [Phase 2, opt-in] Stack Trace Folding (stacktraces/)
      * Python/Java fingerprinting, duplicate frame elimination, app-frame prioritization
  - [Phase 2, opt-in] Identifier & Config-Change Correlation (correlation/)
      * Bounded session-scoped alias registry, cross-service flow graph (NetworkX)
      * SQLite-backed high-cardinality correlation and failed-request deduplication
      * Config-change extraction linked as temporal correlation (`Causality: Unverified`)
  - [Phase 2, opt-in] Statistical Anomaly Detection (anomaly/)
      * MAD, IQR, rolling average, percentile, and rate-of-change detectors
      * Optional `--baseline` log profile or provisional self-baseline (global session bounds)
      * Zero-variance and insufficient-evidence safe; Poisson concentration guard on self-baseline
    |
Evidence Indexing (evidence/)
  - SQLite store (schema v3, `0700` dir / `0600` file permissions on POSIX)
  - Immutable internal `storage_id` for O(1) session finalization (no mass record rewrites)
  - Additive `session_insights` table keyed by `storage_id` (legacy v2 sessions remain readable)
  - Batched WAL writes, source-modification detection, retention pruning
  - Progressive retrieval (`expand`, `timeline`, `correlate`, `anomalies`, `trace`, `compare`)
    |
Budget Optimization (optimizer/)
  - Replaceable `BudgetOptimizer` interface
  - Evidence-aware multi-resolution allocator (L0–L4 inline, L5 full evidence via `expand`)
  - Ranks clusters using anomaly strength, config changes, rare critical exceptions,
    cross-service correlations, temporal concentration, recovery events, severity, and frequency
  - Never drops events purely based on severity (INFO/DEBUG preserved when relevant)
  - Hard budget check against final serialized output (errors cleanly if metadata > budget)
    |
Serialization (serialization/)
  - `text`: compact human-readable output
  - `llm`: LLM-optimized structured text (observed facts vs statistical inferences)
  - `json`: clean machine-readable JSON (diagnostics emitted only to stderr)
```

## Key Architectural Decisions

1. **Streaming with bounded memory**:
   Ingestion, parsing, normalization, redaction, mining, and SQLite persistence operate
   incrementally in fixed-size batches. Only aggregated cluster summaries, bounded parameter
   reservoirs, bounded temporal histograms/alias caches, and up to `max_samples_per_cluster`
   representative samples stay in RAM.

2. **Opt-in Phase 2 features preserve Phase 1 throughput and determinism**:
   `TemporalConfig`, `CorrelationConfig`, `AnomalyConfig`, and `StackTraceConfig` all default
   to `enabled=False`. Session IDs incorporate SHA-256 of the input stream plus canonical
   config (including enabled Phase 2 flags and `baseline_fingerprint`). Serialized summaries
   contain event timestamps only and deterministic tie-breaking keys.

3. **Security & Redaction boundary**:
   All log content is treated as untrusted data. Redaction runs immediately after parsing
   and before Drain3 mining, SQLite storage, correlation, and output serialization. File-based
   reads on `expand` are re-redacted before returning to callers. Redaction is decoupled from
   session-scoped reversible identifier aliasing.

4. **Semantic separation in Drain3**:
   Drain3 merges structurally similar lines. To avoid collapsing distinct error types
   (for example `ConnectionTimeoutException` vs `NullPointerException`, or distinct
   `ERR_CODE` values), each event is assigned a semantic bucket key prior to mining, and
   each bucket maintains its own Drain3 template miner instance.

5. **Evidence integrity and non-causal language**:
   - Missing timestamps are tracked separately from histogram buckets and never fabricated.
   - Missing logs are never interpreted as recovery; recovery requires sustained observation.
   - Temporal correlation between config changes and anomalies is labeled `Temporal correlation`
     with `Causality: Unverified`.
   - High-cardinality identifier correlation falls back to SQLite to avoid unbounded dicts.
   - Self-baseline anomaly detection projects per-template timelines onto the global session
     window and requires elevated concentration/ratio to prevent Poisson-noise false positives.

6. **Token budget accounting**:
   Token counts are computed against the exact final serialized string (including headers,
   metadata, references, warnings, and dictionaries). `tiktoken` (`o200k_base` / `cl100k_base`)
   is marked `is_exact = True`; the approximate fallback is marked `is_exact = False`.
   LogLens explicitly documents that tokenizer counts do not guarantee total LLM API
   request token consumption (system prompts, tool wrappers, and framing add overhead).

7. **SQLite schema v3 & backward compatibility**:
   Schema v3 adds a `session_insights` table keyed by `storage_id` to persist temporal
   histograms, recovery state, correlations, anomalies, baseline metadata, config changes,
   and folded stack traces. Existing v2 sessions remain queryable and return empty Phase 2
   insights cleanly.

8. **Scope boundary**:
   Currently implemented: Phase 1 core, parallel processing & SQLite v2/v3 optimizations,
   and Phase 2 diagnostic evidence preservation (`temporal/`, `correlation/`, `anomaly/`,
   `stacktraces/`, L0–L5 progressive optimizer, diagnostic benchmark suite).
   Deferred to later phases: direct Loki/Elasticsearch/OpenSearch adapters, REST API,
   MCP server, continuous window-based streaming mode, and Docker packaging.

