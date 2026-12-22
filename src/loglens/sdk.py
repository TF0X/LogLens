"""Stable Python SDK for LogLens."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from loglens.config import (
    EvidenceStoreConfig,
    LogLensConfig,
    OutputFormat,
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
    config: LogLensConfig | None = None,
) -> CompressionResult:
    """Compress logs from a file path, stdin/binary stream, or line iterable.

    Args:
        source: Path to a log file, `"-"` for stdin, a binary stream, or an iterable of strings.
        token_budget: Maximum token budget for the final serialized output.
        tokenizer: `"o200k_base"`, `"cl100k_base"`, or `"approx"`.
        output_format: `"llm"`, `"text"`, or `"json"`.
        session_id: Optional explicit session ID (defaults to deterministic SHA-256 ID).
        db_path: Optional override path for the SQLite evidence store.
        persist_session: Persist session and evidence index for progressive retrieval.
        redact: Enable configurable secret/PII redaction.
        config: Optional full `LogLensConfig` override.
    """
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
            evidence=EvidenceStoreConfig(db_path=Path(db_path) if db_path else None),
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
