"""Pydantic configuration models for LogLens."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

OutputFormat = Literal["llm", "text", "json"]
TokenizerName = Literal["o200k_base", "cl100k_base", "approx"]

# Files smaller than this threshold stay single-worker under `--workers auto`
# to avoid multiprocessing spawn overhead dominating runtime.
AUTO_MP_MIN_FILE_BYTES = 1_048_576  # 1 MiB


def resolve_worker_count(
    workers: int | Literal["auto"],
    *,
    file_size_bytes: int | None = None,
) -> int:
    """Resolve worker count (`auto` uses 1 worker for small files, else capped at 8)."""
    if workers == "auto":
        if file_size_bytes is not None and file_size_bytes < AUTO_MP_MIN_FILE_BYTES:
            return 1
        return max(1, min(os.cpu_count() or 1, 8))
    return max(1, int(workers))


class RedactionConfig(BaseModel):
    """Configurable secret and PII redaction rules."""

    enabled: bool = True
    redact_emails: bool = False
    redact_ips: bool = False
    placeholder: str = "[REDACTED]"
    extra_secret_keys: list[str] = Field(default_factory=list)
    extra_patterns: list[str] = Field(default_factory=list)


class IngestionConfig(BaseModel):
    """Streaming ingestion and multiline grouping settings."""

    max_multiline_lines: int = Field(default=200, ge=1, le=5000)
    max_event_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    max_line_bytes: int = Field(default=32_768, ge=1024, le=1_048_576)
    encoding: str = "utf-8"


class TemplateMinerConfig(BaseModel):
    """Configuration for the Drain3-backed template miner."""

    sim_th: float = Field(default=0.5, gt=0.0, lt=1.0)
    depth: int = Field(default=4, ge=2, le=10)
    max_children: int = Field(default=100, ge=10, le=1000)
    max_clusters_per_bucket: int = Field(default=512, ge=16, le=10_000)
    max_samples_per_cluster: int = Field(default=3, ge=1, le=20)
    max_tracked_param_values: int = Field(default=500, ge=10, le=10_000)
    max_numeric_reservoir: int = Field(default=512, ge=32, le=10_000)
    max_template_cache_entries: int = Field(default=16_384, ge=0, le=262_144)


class EvidenceStoreConfig(BaseModel):
    """SQLite evidence store, write buffering, and retention configuration."""

    db_path: Path | None = None
    batch_size: int = Field(default=5000, ge=1, le=100_000)
    max_sessions: int = Field(default=100, ge=1, le=10_000)
    max_db_bytes: int = Field(default=2 * 1024 * 1024 * 1024, ge=1_048_576)
    store_raw_for_files: bool = False
    max_stored_raw_bytes: int = Field(default=16_384, ge=512, le=262_144)
    sqlite_cache_mib: int = Field(default=32, ge=2, le=1024)
    # Disabled by default: benchmarks showed GIL contention hurt writer IO vs batched sync commits.
    use_writer_thread: bool = False
    write_queue_batches: int = Field(default=4, ge=2, le=64)


class PerformanceConfig(BaseModel):
    """Parallel execution and bounded-memory tuning.

    Note: `memory_limit_mib` is a **best-effort target**, not a hard OS-enforced
    memory kill limit. LogLens uses it to bound batch sizes, in-flight IPC queues,
    tokenizer/template LRU caches, and SQLite write buffers/page caches.
    """

    workers: int | Literal["auto"] = 1
    batch_size: int = Field(default=5000, ge=100, le=200_000)
    memory_limit_mib: int = Field(default=512, ge=64, le=65_536)
    max_in_flight_batches: int | None = Field(default=None, ge=1, le=64)
    tokenizer_cache_entries: int | None = Field(default=None, ge=0, le=500_000)
    start_method: Literal["spawn", "fork", "auto"] = "auto"

    def resolved_workers(self, *, file_size_bytes: int | None = None) -> int:
        return resolve_worker_count(self.workers, file_size_bytes=file_size_bytes)

    def resolved_max_in_flight(self, *, file_size_bytes: int | None = None) -> int:
        if self.max_in_flight_batches is not None:
            return self.max_in_flight_batches
        w = self.resolved_workers(file_size_bytes=file_size_bytes)
        if w <= 1:
            return 2
        mem_cap = max(2, min(16, self.memory_limit_mib // 128))
        return max(w, min(w * 2, mem_cap))

    def resolved_tokenizer_cache(self) -> int:
        if self.tokenizer_cache_entries is not None:
            return self.tokenizer_cache_entries
        if self.memory_limit_mib <= 256:
            return 4096
        if self.memory_limit_mib <= 512:
            return 16_384
        if self.memory_limit_mib <= 1024:
            return 32_768
        return 65_536

    def resolved_sqlite_cache_mib(self, requested: int) -> int:
        budget_share = max(8, min(256, self.memory_limit_mib // 8))
        return (
            min(requested, budget_share)
            if requested > budget_share
            else max(requested, budget_share)
        )


class TemporalConfig(BaseModel):
    """Per-template temporal histogram, burst, and recovery settings (Phase 2)."""

    enabled: bool = False
    max_buckets: int = Field(default=24, ge=4, le=128)
    burst_z_threshold: float = Field(default=2.0, gt=0.0, le=10.0)
    min_quiet_buckets: int = Field(default=2, ge=1, le=20)
    min_recovery_buckets: int = Field(default=2, ge=1, le=10)


class CorrelationConfig(BaseModel):
    """Identifier correlation and configuration-change association settings (Phase 2)."""

    enabled: bool = False
    max_cache_entries: int = Field(default=10_000, ge=64, le=200_000)
    config_window_seconds: int = Field(default=300, ge=1, le=86_400)
    max_relationships: int = Field(default=20, ge=1, le=100)
    max_config_changes: int = Field(default=20, ge=1, le=100)


class AnomalyConfig(BaseModel):
    """Deterministic statistical anomaly detection settings (Phase 2)."""

    enabled: bool = False
    baseline_path: Path | None = None
    baseline_fingerprint: str | None = None
    min_samples: int = Field(default=5, ge=2, le=1000)
    mad_threshold: float = Field(default=3.5, gt=0.0, le=20.0)
    iqr_multiplier: float = Field(default=1.5, gt=0.0, le=10.0)
    spike_ratio_threshold: float = Field(default=3.0, gt=1.0, le=100.0)
    latency_increase_ratio: float = Field(default=1.5, gt=1.0, le=20.0)
    error_rate_increase_pp: float = Field(default=5.0, gt=0.0, le=100.0)


class StackTraceConfig(BaseModel):
    """Stack trace fingerprinting and frame-folding settings (Phase 2)."""

    enabled: bool = False
    max_unique_traces_per_cluster: int = Field(default=32, ge=1, le=256)
    framework_prefixes: list[str] | None = None
    app_prefixes: list[str] = Field(default_factory=list)


class LogLensConfig(BaseModel):
    """Top-level configuration for a LogLens compression run."""

    token_budget: int = Field(default=4096, ge=1)
    tokenizer: TokenizerName = "o200k_base"
    output_format: OutputFormat = "llm"
    session_id: str | None = None
    persist_session: bool = True
    include_redacted_samples: bool = True
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    ingestion: IngestionConfig = Field(default_factory=IngestionConfig)
    templates: TemplateMinerConfig = Field(default_factory=TemplateMinerConfig)
    evidence: EvidenceStoreConfig = Field(default_factory=EvidenceStoreConfig)
    performance: PerformanceConfig = Field(default_factory=PerformanceConfig)
    temporal: TemporalConfig = Field(default_factory=TemporalConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    anomaly: AnomalyConfig = Field(default_factory=AnomalyConfig)
    stack_traces: StackTraceConfig = Field(default_factory=StackTraceConfig)

    def has_phase2_features(self) -> bool:
        return (
            self.temporal.enabled
            or self.correlation.enabled
            or self.anomaly.enabled
            or self.stack_traces.enabled
        )

    def canonical_dict(self) -> dict[str, object]:
        """Return a deterministic dictionary suitable for session-ID hashing.

        Preserves identical Phase 1 session IDs when all Phase 2 flags are off,
        and includes analysis-affecting Phase 2 config and baseline fingerprints
        whenever enabled.
        """
        data = self.model_dump(mode="json")
        data.pop("session_id", None)
        data.pop("persist_session", None)
        data.pop("performance", None)
        evidence = data.get("evidence")
        if isinstance(evidence, dict):
            evidence.pop("db_path", None)
            evidence.pop("batch_size", None)
            evidence.pop("sqlite_cache_mib", None)
            evidence.pop("use_writer_thread", None)
            evidence.pop("write_queue_batches", None)
        templates = data.get("templates")
        if isinstance(templates, dict):
            templates.pop("max_template_cache_entries", None)

        # Only include Phase 2 sections when enabled so Phase 1 session IDs stay stable.
        for key in ("temporal", "correlation", "anomaly", "stack_traces"):
            section = data.get(key)
            if isinstance(section, dict) and not section.get("enabled", False):
                data.pop(key, None)
        anom = data.get("anomaly")
        if isinstance(anom, dict):
            # Hash baseline by content fingerprint rather than ephemeral filesystem path.
            anom.pop("baseline_path", None)
        return data
