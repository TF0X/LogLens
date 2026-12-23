"""Stable Python SDK for LogLens."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from loglens.config import (
    EvidenceStoreConfig,
    LogLensConfig,
    OutputFormat,
    PerformanceConfig,
    RedactionConfig,
    TokenizerName,
)
from loglens.evidence import EvidenceStore
from loglens.models import CompressionPayload, ExpandedEvidence, SessionStats
from loglens.pipeline import CompressionPipeline
from loglens.redaction import Redactor


@dataclass
class CompressionResult:
    """Result object returned by `loglens.compress()`."""

    session_id: str
    summary: str
    payload: CompressionPayload
    db_path: Path | None = None
    _redaction_config: RedactionConfig | None = None

    @property
    def token_count(self) -> int:
        return self.payload.metadata.compressed_token_count

    @property
    def original_token_count(self) -> int:
        return self.payload.metadata.original_token_count

    @property
    def compression_ratio(self) -> float:
        return self.payload.metadata.compression_ratio

    @property
    def token_reduction_pct(self) -> float:
        return self.payload.metadata.token_reduction_pct

    @property
    def event_count(self) -> int:
        return self.payload.metadata.original_event_count

    @property
    def template_count(self) -> int:
        return self.payload.metadata.unique_template_count

    def expand(
        self,
        ref_id: str,
        *,
        context: int = 0,
        limit: int = 20,
        since: str | None = None,
        until: str | None = None,
        samples_only: bool = False,
    ) -> ExpandedEvidence:
        """Retrieve original redacted evidence for an event reference (e.g. 'E001')."""
        if self.db_path is None:
            raise RuntimeError("Session was not persisted; set persist_session=True to expand.")
        with EvidenceStore(EvidenceStoreConfig(db_path=self.db_path)) as store:
            return store.expand(
                session_id=self.session_id,
                ref_id=ref_id,
                context=context,
                limit=limit,
                since=since,
                until=until,
                samples_only=samples_only,
                redactor=Redactor(self._redaction_config),
            )

    def stats(self) -> SessionStats:
        """Return persisted statistics for this analysis session."""
        if self.db_path is None:
            raise RuntimeError("Session was not persisted; set persist_session=True for stats.")
        with EvidenceStore(EvidenceStoreConfig(db_path=self.db_path)) as store:
            return store.get_session_stats(self.session_id)


def compress(
    source: str | Path | BinaryIO | Iterable[str],
    *,
    token_budget: int = 4096,
    tokenizer: TokenizerName = "o200k_base",
    output_format: OutputFormat = "llm",
    session_id: str | None = None,
    db_path: str | Path | None = None,
    persist_session: bool = True,
    redact: bool = True,
    workers: int | Literal["auto"] = 1,
    batch_size: int = 5000,
    memory_limit_mib: int = 512,
    max_in_flight_batches: int | None = None,
    db_batch_size: int = 5000,
    temporal: bool = False,
    correlate: bool = False,
    anomalies: bool = False,
    fold_stacktraces: bool = False,
    baseline: str | Path | None = None,
    config: LogLensConfig | None = None,
) -> CompressionResult:
    """Compress logs from a file path, stdin/binary stream, or line iterable.

    All existing Phase 1 arguments remain backward-compatible; parallel execution
    and Phase 2 diagnostic flags are optional keyword arguments.
    """
    from loglens.config import AnomalyConfig, CorrelationConfig, StackTraceConfig, TemporalConfig

    if config is not None:
        cfg = config.model_copy(deep=True)
    else:
        cfg = LogLensConfig(
            token_budget=token_budget,
            tokenizer=tokenizer,
            output_format=output_format,
            session_id=session_id,
            persist_session=persist_session,
            redaction=RedactionConfig(enabled=redact),
            evidence=EvidenceStoreConfig(
                db_path=Path(db_path) if db_path else None,
                batch_size=db_batch_size,
            ),
            performance=PerformanceConfig(
                workers=workers,
                batch_size=batch_size,
                memory_limit_mib=memory_limit_mib,
                max_in_flight_batches=max_in_flight_batches,
            ),
            temporal=TemporalConfig(enabled=temporal or anomalies),
            correlation=CorrelationConfig(enabled=correlate),
            anomaly=AnomalyConfig(
                enabled=anomalies or (baseline is not None),
                baseline_path=Path(baseline) if baseline else None,
            ),
            stack_traces=StackTraceConfig(enabled=fold_stacktraces),
        )

    pipeline = CompressionPipeline(config=cfg)
    if source == "-":
        out = pipeline.run_stdin()
    elif isinstance(source, (str, Path)):
        out = pipeline.run_file(source)
    elif hasattr(source, "readline"):
        out = pipeline.run_stdin(stdin_buffer=source)  # type: ignore[arg-type]
    else:
        out = pipeline.run_lines(source)

    return CompressionResult(
        session_id=out.session_id,
        summary=out.summary,
        payload=out.payload,
        db_path=out.db_path,
        _redaction_config=cfg.redaction,
    )


def expand(
    ref_id: str,
    *,
    session_id: str,
    context: int = 0,
    limit: int = 20,
    since: str | None = None,
    until: str | None = None,
    samples_only: bool = False,
    db_path: str | Path | None = None,
) -> ExpandedEvidence:
    """Retrieve original redacted evidence for a persisted session reference."""
    cfg = EvidenceStoreConfig(db_path=Path(db_path) if db_path else None)
    with EvidenceStore(cfg) as store:
        return store.expand(
            session_id=session_id,
            ref_id=ref_id,
            context=context,
            limit=limit,
            since=since,
            until=until,
            samples_only=samples_only,
        )
