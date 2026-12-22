"""Core streaming compression pipeline orchestrator."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from loglens.config import LogLensConfig
from loglens.evidence import EvidenceStore
from loglens.ingestion import SourceMetadata, stream_file, stream_lines, stream_stdin
from loglens.models import CompressionMetadata, CompressionPayload, RawLogRecord
from loglens.normalization import normalize_and_redact
from loglens.optimizer import BudgetOptimizer, DeterministicBudgetOptimizer
from loglens.parsing import parse_record
from loglens.redaction import Redactor
from loglens.templates import Drain3TemplateMiner, TemplateMiner
from loglens.tokenizers import Tokenizer, get_tokenizer


@dataclass
class PipelineOutput:
    """Internal output returned by `CompressionPipeline.run`."""

    session_id: str
    summary: str
    payload: CompressionPayload
    db_path: Path | None


def _derive_session_id(stream_sha256: str, config: LogLensConfig) -> str:
    """Generate a deterministic session ID from input digest and canonical config."""
    hasher = hashlib.sha256()
    hasher.update(stream_sha256.encode("utf-8"))
    hasher.update(json.dumps(config.canonical_dict(), sort_keys=True, default=str).encode("utf-8"))
    return f"ll-{hasher.hexdigest()[:12]}"


class CompressionPipeline:
    """Streaming log compression pipeline with replaceable miner/tokenizer/optimizer."""

    def __init__(
        self,
        config: LogLensConfig | None = None,
        miner: TemplateMiner | None = None,
        tokenizer: Tokenizer | None = None,
        optimizer: BudgetOptimizer | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self.config = config or LogLensConfig()
        self.miner = miner or Drain3TemplateMiner(self.config.templates)
        self.tokenizer = tokenizer or get_tokenizer(self.config.tokenizer)
        self.optimizer = optimizer or DeterministicBudgetOptimizer()
        self.redactor = redactor or Redactor(self.config.redaction)

    def run_file(self, path: str | Path, base_dir: Path | None = None) -> PipelineOutput:
        records, source_meta = stream_file(path, self.config.ingestion, base_dir=base_dir)
        return self._execute(records, source_meta)

    def run_stdin(self, stdin_buffer: BinaryIO | None = None) -> PipelineOutput:
        records, source_meta = stream_stdin(self.config.ingestion, stdin_buffer=stdin_buffer)
        return self._execute(records, source_meta)

    def run_lines(self, lines: Iterable[str], label: str = "iterable") -> PipelineOutput:
        records, source_meta = stream_lines(lines, self.config.ingestion, label=label)
        return self._execute(records, source_meta)

    def _execute(
        self,
        records: Iterator[RawLogRecord],
        source_meta: SourceMetadata,
    ) -> PipelineOutput:
        persist = self.config.persist_session
        store: EvidenceStore | None = None
        staging_id = f"__staging_{uuid.uuid4().hex}"
        store_raw = (
            source_meta.source_type in ("stdin", "iterable")
            or self.config.evidence.store_raw_for_files
        )

        event_count = 0
        original_tokens = 0
        malformed_count = 0
        redacted_matches = 0
        time_start: str | None = None
        time_end: str | None = None
        warnings: list[str] = []
        warning_set: set[str] = set()

        def _add_warning(msg: str) -> None:
            if msg not in warning_set and len(warnings) < 20:
                warning_set.add(msg)
                warnings.append(msg)

        try:
            if persist:
                store = EvidenceStore(self.config.evidence)
                store.begin_session(
                    session_id=staging_id,
                    source_type=source_meta.source_type,
                    source_label=source_meta.source_label,
                    source_path=source_meta.source_path,
                    source_size=source_meta.source_size,
                    source_mtime_ns=source_meta.source_mtime_ns,
                    config_dict=self.config.canonical_dict(),
                )

            for record in records:
                # Accumulate raw token count incrementally without holding full log in RAM.
                original_tokens += self.tokenizer.count(record.raw_text + "\n")

                parsed = parse_record(record)
                event = normalize_and_redact(parsed, self.redactor)

                event_count += 1
                redacted_matches += event.redaction_count
                if event.source_format == "malformed":
                    malformed_count += 1
                for w in event.warnings:
                    if w == "malformed_json":
                        _add_warning(
                            "Encountered malformed JSON log line(s); preserved as plaintext."
                        )
                    elif w == "record_truncated":
                        _add_warning(
                            "One or more oversized records exceeded ingestion bounds "
                            "and were truncated."
                        )

                ts_iso = event.timestamp.isoformat() if event.timestamp else event.timestamp_raw
                if ts_iso:
                    if time_start is None or ts_iso < time_start:
                        time_start = ts_iso
                    if time_end is None or ts_iso > time_end:
                        time_end = ts_iso

                match = self.miner.ingest(event)

                if store is not None:
                    store.add_event(
                        session_id=staging_id,
                        event=event,
                        ref_id=match.ref_id,
                        store_raw=store_raw,
                    )

            if source_meta.truncated_records:
                _add_warning(
                    f"{source_meta.truncated_records} record(s) hit multiline/size limits."
                )

            session_id = (
                self.config.session_id
                if self.config.session_id
                else _derive_session_id(source_meta.sha256_hex, self.config)
            )

            clusters = self.miner.get_clusters()
            if event_count == 0:
                _add_warning("Input contained no log events.")

            base_metadata = CompressionMetadata(
                session_id=session_id,
                source_type=source_meta.source_type,  # type: ignore[arg-type]
                source_label=source_meta.source_label,
                time_range_start=time_start,
                time_range_end=time_end,
                original_event_count=event_count,
                unique_template_count=len(clusters),
                included_template_count=len(clusters),
                omitted_template_count=0,
                omitted_event_count=0,
                original_token_count=original_tokens,
                compressed_token_count=0,
                token_budget=self.config.token_budget,
                compression_ratio=0.0,
                token_reduction_pct=0.0,
                tokenizer=self.tokenizer.info(),
                redaction_enabled=self.config.redaction.enabled,
                redacted_matches=redacted_matches,
                malformed_event_count=malformed_count,
                warnings=warnings,
            )

            payload, summary = self.optimizer.optimize(
                metadata=base_metadata,
                clusters=clusters,
                token_budget=self.config.token_budget,
                tokenizer=self.tokenizer,
                output_format=self.config.output_format,
                include_samples=self.config.include_redacted_samples,
            )

            db_path: Path | None = None
            if store is not None:
                store.finalize_session(
                    metadata=payload.metadata,
                    clusters=payload.clusters,
                    source_sha256=source_meta.sha256_hex,
                    previous_session_id=staging_id,
                    config_dict=self.config.canonical_dict(),
                )
                db_path = store.db_path

            return PipelineOutput(
                session_id=session_id,
                summary=summary,
                payload=payload,
                db_path=db_path,
            )
        except Exception:
            if store is not None:
                try:
                    store.flush_events()
                    store._conn.execute("DELETE FROM sessions WHERE session_id = ?", (staging_id,))
                    store._conn.commit()
                except Exception:
                    pass
            raise
        finally:
            if store is not None:
                store.close()
