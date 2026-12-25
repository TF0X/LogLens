"""Pydantic data models for events, clusters, evidence, and compression results."""

from __future__ import annotations

from datetime import datetime
from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "UNKNOWN"]
ParameterCategory = Literal[
    "identifier",
    "enumeration",
    "configuration",
    "numeric",
    "timestamp",
    "unknown",
]


class DetailLevel(IntEnum):
    """Adaptive multi-resolution detail levels (L0-L5)."""

    L0_OMITTED = 0
    L1_REF_COUNT = 1
    L2_TEMPLATE_SUMMARY = 2
    L3_SAMPLES_AND_STATS = 3
    L4_DETAILED_CONTEXT = 4
    L5_FULL_ORIGINAL = 5


class RawLogRecord(BaseModel):
    """A single (possibly multiline) log record emitted by streaming ingestion."""

    seq: int
    raw_text: str
    line_start: int
    line_end: int
    byte_offset: int
    byte_length: int
    is_multiline: bool = False
    truncated: bool = False


class ParsedEvent(BaseModel):
    """Structured event produced after parsing, normalization, and redaction."""

    seq: int
    timestamp: datetime | None = None
    timestamp_raw: str | None = None
    severity: Severity = "UNKNOWN"
    severity_raw: str | None = None
    service: str | None = None
    host: str | None = None
    namespace: str | None = None
    pod: str | None = None
    container: str | None = None
    message: str = ""
    stack_trace: str | None = None
    exception_type: str | None = None
    error_code: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    request_id: str | None = None
    job_id: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)
    inline_params: dict[str, str] = Field(default_factory=dict)
    raw_redacted: str = ""
    line_start: int = 0
    line_end: int = 0
    byte_offset: int = 0
    byte_length: int = 0
    source_format: Literal["json", "plaintext", "malformed"] = "plaintext"
    warnings: list[str] = Field(default_factory=list)
    redaction_count: int = 0


from dataclasses import dataclass, field  # noqa: E402


@dataclass(slots=True)
class FastEvent:
    """Zero-overhead slotted event used on the hot ingestion/mining path.

    Mirrors `ParsedEvent` attributes identically while avoiding Pydantic's
    `model_construct` dict/set allocations (~15x faster per event on low-end CPUs).
    """

    seq: int
    timestamp: datetime | None = None
    timestamp_raw: str | None = None
    severity: Severity = "UNKNOWN"
    severity_raw: str | None = None
    service: str | None = None
    host: str | None = None
    namespace: str | None = None
    pod: str | None = None
    container: str | None = None
    message: str = ""
    stack_trace: str | None = None
    exception_type: str | None = None
    error_code: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    request_id: str | None = None
    job_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    inline_params: dict[str, str] = field(default_factory=dict)
    raw_redacted: str = ""
    line_start: int = 0
    line_end: int = 0
    byte_offset: int = 0
    byte_length: int = 0
    source_format: Literal["json", "plaintext", "malformed"] = "plaintext"
    warnings: list[str] = field(default_factory=list)
    redaction_count: int = 0


class NumericStats(BaseModel):
    """Summary statistics for a numeric parameter."""

    count: int
    min: float
    max: float
    avg: float
    p50: float | None = None
    p95: float | None = None
    std: float | None = None


class ParameterSummary(BaseModel):
    """Aggregated profile for a dynamic template parameter or structured field."""

    name: str
    category: ParameterCategory = "unknown"
    occurrence_count: int = 0
    distinct_count: int = 0
    distinct_is_exact: bool = True
    numeric: NumericStats | None = None
    top_values: list[tuple[str, int]] = Field(default_factory=list)
    sample_values: list[str] = Field(default_factory=list)
    unit: str | None = None
    has_changes: bool = False


class EventCluster(BaseModel):
    """Aggregated template cluster with stable evidence reference."""

    ref_id: str
    template: str
    semantic_signature: str
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    services: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    namespaces: list[str] = Field(default_factory=list)
    pods: list[str] = Field(default_factory=list)
    containers: list[str] = Field(default_factory=list)
    exception_type: str | None = None
    error_code: str | None = None
    has_stack_trace: bool = False
    parameters: list[ParameterSummary] = Field(default_factory=list)
    sample_seqs: list[int] = Field(default_factory=list)
    sample_messages: list[str] = Field(default_factory=list)
    sample_stack_traces: list[str] = Field(default_factory=list)
    request_ids_sample: list[str] = Field(default_factory=list)
    trace_ids_sample: list[str] = Field(default_factory=list)
    config_change_hint: bool = False
    detail_level: DetailLevel = DetailLevel.L3_SAMPLES_AND_STATS
    # Additive Phase 2 diagnostic fields (None/0 when disabled).
    temporal: dict[str, Any] | None = None
    stack_summary: dict[str, Any] | None = None
    anomaly_score: float = 0.0
    correlation_degree: int = 0
    has_recovery_event: bool = False


class TokenizerInfo(BaseModel):
    """Metadata describing the tokenizer used for counting."""

    name: str
    is_exact: bool
    note: str = (
        "Counts apply to the serialized LogLens output only and do not guarantee "
        "total external LLM API request token consumption."
    )


class CompressionMetadata(BaseModel):
    """Header/summary metadata included in compressed outputs and session records."""

    session_id: str
    source_type: Literal["file", "stdin", "iterable"]
    source_label: str
    time_range_start: str | None = None
    time_range_end: str | None = None
    original_event_count: int
    unique_template_count: int
    included_template_count: int
    omitted_template_count: int
    omitted_event_count: int
    original_token_count: int
    compressed_token_count: int
    token_budget: int
    compression_ratio: float
    token_reduction_pct: float
    tokenizer: TokenizerInfo
    redaction_enabled: bool
    redacted_matches: int = 0
    malformed_event_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    observed_facts_note: str = (
        "Counts, timestamps, templates, parameter ranges, and references are observed directly "
        "from ingested logs. Temporal correlations do not prove causation."
    )


class ExpandedEvent(BaseModel):
    """A single retrieved log event returned by progressive evidence expansion."""

    seq: int
    ref_id: str
    timestamp: str | None = None
    severity: Severity = "UNKNOWN"
    service: str | None = None
    message: str
    stack_trace: str | None = None
    raw_redacted: str
    line_start: int
    line_end: int
    is_context: bool = False
    source_status: Literal["stored", "file_offset", "file_modified_fallback"] = "stored"


class ExpandedEvidence(BaseModel):
    """Result of expanding an evidence reference such as E042."""

    session_id: str
    ref_id: str
    cluster: EventCluster
    events: list[ExpandedEvent]
    total_matching_events: int
    context_lines: int = 0
    source_modified: bool = False
    warnings: list[str] = Field(default_factory=list)


class SessionStats(BaseModel):
    """Persisted statistics for a completed analysis session."""

    session_id: str
    source_type: str
    source_label: str
    source_path: str | None = None
    source_modified: bool | None = None
    created_at: str
    time_range_start: str | None = None
    time_range_end: str | None = None
    original_event_count: int
    unique_template_count: int
    omitted_event_count: int
    original_token_count: int
    compressed_token_count: int
    compression_ratio: float
    tokenizer: TokenizerInfo
    redacted_matches: int = 0
    malformed_event_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    top_references: list[dict[str, Any]] = Field(default_factory=list)


class CompressionPayload(BaseModel):
    """Complete structured representation passed to serializers."""

    metadata: CompressionMetadata
    clusters: list[EventCluster]
    omitted_refs: list[tuple[str, int]] = Field(default_factory=list)
    expand_hint: str = "Use `loglens expand <REF> --session <SESSION_ID>` to retrieve originals."
    # Additive Phase 2 diagnostic sections (empty/None when disabled).
    relationships: list[dict[str, Any]] = Field(default_factory=list)
    anomalies: list[dict[str, Any]] = Field(default_factory=list)
    config_changes: list[dict[str, Any]] = Field(default_factory=list)
    stack_summaries: list[dict[str, Any]] = Field(default_factory=list)
    recovery: dict[str, Any] | None = None
    unique_failed_requests: int | None = None
    total_unique_requests: int | None = None
    baseline_info: dict[str, Any] | None = None
