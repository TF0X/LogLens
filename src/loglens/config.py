"""Pydantic configuration models for LogLens."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

OutputFormat = Literal["llm", "text", "json"]
TokenizerName = Literal["o200k_base", "cl100k_base", "approx"]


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


class EvidenceStoreConfig(BaseModel):
    """SQLite evidence store and retention configuration."""

    db_path: Path | None = None
    batch_size: int = Field(default=500, ge=1, le=5000)
    max_sessions: int = Field(default=100, ge=1, le=10_000)
    max_db_bytes: int = Field(default=512 * 1024 * 1024, ge=1_048_576)
    store_raw_for_files: bool = False
    max_stored_raw_bytes: int = Field(default=16_384, ge=512, le=262_144)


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

    def canonical_dict(self) -> dict[str, object]:
        """Return a deterministic dictionary suitable for session-ID hashing."""
        data = self.model_dump(mode="json")
        data.pop("session_id", None)
        data.pop("persist_session", None)
        evidence = data.get("evidence")
        if isinstance(evidence, dict):
            evidence.pop("db_path", None)
        return data
