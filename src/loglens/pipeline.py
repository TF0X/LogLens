"""Core streaming compression pipeline with bounded multiprocessing & stage profiling."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import sys
import time
import uuid
from collections.abc import Iterable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from loglens.config import LogLensConfig
from loglens.evidence import EvidenceStore, EvidenceStoreBase
from loglens.ingestion import (
    RawTuple,
    SourceMetadata,
    stream_file_batches,
    stream_line_batches,
    stream_stdin_batches,
)
from loglens.models import CompressionMetadata, CompressionPayload, ParsedEvent
from loglens.normalization import normalize_and_redact
from loglens.optimizer import BudgetOptimizer, DeterministicBudgetOptimizer
from loglens.parallel import init_worker, process_raw_batch
from loglens.parsing.parser import parse_raw_tuple
from loglens.perf import sample_process_tree_hwm_mib
from loglens.redaction import Redactor
from loglens.templates import Drain3TemplateMiner, TemplateMiner
from loglens.tokenizers import Tokenizer, get_tokenizer


@dataclass
class PipelineOutput:
    """Output returned by `CompressionPipeline.run_*`."""

    session_id: str
    summary: str
    payload: CompressionPayload
    db_path: Path | None
    stage_timings_s: dict[str, float] = field(default_factory=dict)
    aggregate_peak_rss_mib: float = 0.0
    workers_used: int = 1


def _derive_session_id(stream_sha256: str, config: LogLensConfig) -> str:
    """Generate a deterministic session ID from input digest and canonical config."""
    hasher = hashlib.sha256()
    hasher.update(stream_sha256.encode("utf-8"))
    hasher.update(json.dumps(config.canonical_dict(), sort_keys=True, default=str).encode("utf-8"))
    return f"ll-{hasher.hexdigest()[:12]}"


def _choose_mp_context(start_method: str) -> multiprocessing.context.BaseContext:
    """Choose a cross-platform multiprocessing context (always spawn on Windows)."""
    if start_method == "spawn":
        return multiprocessing.get_context("spawn")
    if start_method == "fork":
        if sys.platform == "win32":
            return multiprocessing.get_context("spawn")
        return multiprocessing.get_context("fork")
    # Default `auto`: spawn on Windows/macOS for safety, spawn on Linux too so
    # behavior is identical cross-platform (and avoids fork-after-thread hazards).
    return multiprocessing.get_context("spawn")


def _tuple_to_event(item: tuple[Any, ...]) -> tuple[ParsedEvent, str, str]:
    """Reconstruct lightweight ParsedEvent + precomputed bucket/mask from worker tuple."""
    (
        seq,
        ts_iso,
        severity,
        service,
        host,
        namespace,
        pod,
        container,
        message,
        stack_trace,
        exception_type,
        error_code,
        trace_id,
        span_id,
        request_id,
        job_id,
        extra,
        inline_params,
        raw_store,
        line_start,
        line_end,
        byte_offset,
        byte_length,
        source_format,
        pre_bucket,
        pre_masked,
    ) = item
    ev = ParsedEvent.model_construct(
        seq=seq,
        timestamp=None,
        timestamp_raw=ts_iso,
        severity=severity,
        severity_raw=None,
        service=service,
        host=host,
        namespace=namespace,
        pod=pod,
        container=container,
        message=message,
        stack_trace=stack_trace,
        exception_type=exception_type,
        error_code=error_code,
        trace_id=trace_id,
        span_id=span_id,
        request_id=request_id,
        job_id=job_id,
        extra=extra,
        inline_params=inline_params,
        raw_redacted=raw_store or "",
        line_start=line_start,
        line_end=line_end,
        byte_offset=byte_offset,
        byte_length=byte_length,
        source_format=source_format,
        warnings=[],
        redaction_count=0,
    )
    return ev, pre_bucket, pre_masked


def _event_to_db_row(
    storage_id: int,
    event: ParsedEvent,
    ref_id: str,
    store_raw: bool,
    max_raw_bytes: int,
) -> tuple[Any, ...]:
    ts_val = event.timestamp.isoformat() if event.timestamp is not None else event.timestamp_raw
    extra_str = json.dumps(event.extra, sort_keys=True, default=str)[:4000] if event.extra else "{}"
    raw_val = event.raw_redacted[:max_raw_bytes] if store_raw else None
    stack_val = event.stack_trace[:max_raw_bytes] if event.stack_trace else None
    return (
        storage_id,
        event.seq,
        ref_id,
        ts_val,
        event.severity,
        event.service,
        event.host,
        event.namespace,
        event.pod,
        event.container,
        event.message[:2000],
        stack_val,
        event.trace_id,
        event.span_id,
        event.request_id,
        event.job_id,
        extra_str,
        raw_val,
        event.line_start,
        event.line_end,
        event.byte_offset,
        event.byte_length,
    )


class CompressionPipeline:
    """Streaming log compression pipeline with optional bounded multiprocessing."""

    def __init__(
        self,
        config: LogLensConfig | None = None,
        miner: TemplateMiner | None = None,
        tokenizer: Tokenizer | None = None,
        optimizer: BudgetOptimizer | None = None,
        redactor: Redactor | None = None,
        store: EvidenceStoreBase | None = None,
    ) -> None:
        self.config = config or LogLensConfig()
        self.miner = miner or Drain3TemplateMiner(self.config.templates)
        self.tokenizer = tokenizer or get_tokenizer(
            self.config.tokenizer,
            cache_max_entries=self.config.performance.resolved_tokenizer_cache(),
        )
        self.optimizer = optimizer or DeterministicBudgetOptimizer()
        self.redactor = redactor or Redactor(self.config.redaction)
        self._injected_store = store

    def run_file(self, path: str | Path, base_dir: Path | None = None) -> PipelineOutput:
        batch_size = self.config.performance.batch_size
        batches, source_meta = stream_file_batches(
            path, self.config.ingestion, batch_size=batch_size, base_dir=base_dir
        )
        return self._execute(batches, source_meta)

    def run_stdin(self, stdin_buffer: BinaryIO | None = None) -> PipelineOutput:
        batch_size = self.config.performance.batch_size
        batches, source_meta = stream_stdin_batches(
            self.config.ingestion, batch_size=batch_size, stdin_buffer=stdin_buffer
        )
        return self._execute(batches, source_meta)

    def run_lines(self, lines: Iterable[str], label: str = "iterable") -> PipelineOutput:
        batch_size = self.config.performance.batch_size
        batches, source_meta = stream_line_batches(
            lines, self.config.ingestion, batch_size=batch_size, label=label
        )
        return self._execute(batches, source_meta)

    def _create_store(self) -> EvidenceStoreBase:
        if self._injected_store is not None:
            return self._injected_store
        ev_cfg = self.config.evidence.model_copy(
            update={
                "sqlite_cache_mib": self.config.performance.resolved_sqlite_cache_mib(
                    self.config.evidence.sqlite_cache_mib
                )
            }
        )
        return EvidenceStore(ev_cfg)

    def _execute(
        self,
        batches: Iterator[list[RawTuple]],
        source_meta: SourceMetadata,
    ) -> PipelineOutput:
        persist = self.config.persist_session
        workers = self.config.performance.resolved_workers()
        store: EvidenceStoreBase | None = None
        staging_id = f"__staging_{uuid.uuid4().hex}"
        storage_id: int | None = None
        store_raw = (
            source_meta.source_type in ("stdin", "iterable")
            or self.config.evidence.store_raw_for_files
        )
        max_raw_bytes = self.config.evidence.max_stored_raw_bytes

        timings: dict[str, float] = {
            "ingestion_s": 0.0,
            "worker_cpu_s": 0.0,
            "tokenization_s": 0.0,
            "parse_norm_redact_s": 0.0,
            "mining_and_params_s": 0.0,
            "sqlite_enqueue_s": 0.0,
            "budget_and_serialize_s": 0.0,
            "session_finalize_s": 0.0,
        }

        event_count = 0
        original_tokens = 0
        malformed_count = 0
        redacted_matches = 0
        time_start: str | None = None
        time_end: str | None = None
        warnings: list[str] = []
        warning_set: set[str] = set()
        worker_pids: set[int] = set()
        peak_rss_mib = 0.0

        def _add_warning(msg: str) -> None:
            if msg not in warning_set and len(warnings) < 20:
                warning_set.add(msg)
                warnings.append(msg)

        def _record_event_warnings(wlist: list[str]) -> None:
            for w in wlist:
                if w == "malformed_json":
                    _add_warning("Encountered malformed JSON log line(s); preserved as plaintext.")
                elif w == "record_truncated":
                    _add_warning(
                        "One or more oversized records exceeded ingestion bounds "
                        "and were truncated."
                    )

        def _update_time(ts_iso: str | None) -> None:
            nonlocal time_start, time_end
            if ts_iso:
                if time_start is None or ts_iso < time_start:
                    time_start = ts_iso
                if time_end is None or ts_iso > time_end:
                    time_end = ts_iso

        try:
            if persist:
                store = self._create_store()
                storage_id = store.begin_session(
                    session_id=staging_id,
                    source_type=source_meta.source_type,
                    source_label=source_meta.source_label,
                    source_path=source_meta.source_path,
                    source_size=source_meta.source_size,
                    source_mtime_ns=source_meta.source_mtime_ns,
                    config_dict=self.config.canonical_dict(),
                )

            if workers <= 1:
                batch_iter = iter(batches)
                while True:
                    t0 = time.perf_counter()
                    try:
                        raw_batch = next(batch_iter)
                    except StopIteration:
                        timings["ingestion_s"] += time.perf_counter() - t0
                        break
                    timings["ingestion_s"] += time.perf_counter() - t0

                    t0 = time.perf_counter()
                    tok_counts = self.tokenizer.count_batch(
                        [item[1] + "\n" for item in raw_batch], use_cache=True
                    )
                    original_tokens += sum(tok_counts)
                    timings["tokenization_s"] += time.perf_counter() - t0

                    db_rows: list[tuple[Any, ...]] = []
                    for item in raw_batch:
                        seq, raw_text, ls, le, bo, bl, trunc = item
                        t0 = time.perf_counter()
                        parsed = parse_raw_tuple(seq, raw_text, ls, le, bo, bl, trunc)
                        ev = normalize_and_redact(parsed, self.redactor)
                        timings["parse_norm_redact_s"] += time.perf_counter() - t0

                        event_count += 1
                        redacted_matches += ev.redaction_count
                        if ev.source_format == "malformed":
                            malformed_count += 1
                        if ev.warnings:
                            _record_event_warnings(ev.warnings)

                        ts_iso = (
                            ev.timestamp.isoformat()
                            if ev.timestamp is not None
                            else ev.timestamp_raw
                        )
                        _update_time(ts_iso)

                        t0 = time.perf_counter()
                        match = self.miner.ingest(ev)
                        timings["mining_and_params_s"] += time.perf_counter() - t0

                        if store is not None and storage_id is not None:
                            db_rows.append(
                                _event_to_db_row(
                                    storage_id, ev, match.ref_id, store_raw, max_raw_bytes
                                )
                            )

                    if store is not None and db_rows:
                        t0 = time.perf_counter()
                        store.add_event_rows(db_rows)
                        timings["sqlite_enqueue_s"] += time.perf_counter() - t0
                peak_rss_mib = max(peak_rss_mib, sample_process_tree_hwm_mib())
            else:
                # Bounded multiprocessing with backpressure and strictly ordered draining.
                max_in_flight = self.config.performance.resolved_max_in_flight()
                ctx = _choose_mp_context(self.config.performance.start_method)
                tok_cache_entries = self.config.performance.resolved_tokenizer_cache()
                redaction_dict = self.config.redaction.model_dump(mode="json")

                template_dict = self.config.templates.model_dump(mode="json")

                executor = ProcessPoolExecutor(
                    max_workers=workers,
                    mp_context=ctx,
                    initializer=init_worker,
                    initargs=(
                        redaction_dict,
                        self.config.tokenizer,
                        tok_cache_entries,
                        store_raw,
                        max_raw_bytes,
                        template_dict,
                    ),
                )
                in_flight: dict[int, Future[Any]] = {}
                submit_idx = 0
                drain_idx = 0
                exhausted = False
                batch_iter = iter(batches)
                is_drain3 = isinstance(self.miner, Drain3TemplateMiner)

                try:
                    while not exhausted or in_flight:
                        # Fill bounded window while applying backpressure to reader.
                        while not exhausted and len(in_flight) < max_in_flight:
                            t0 = time.perf_counter()
                            try:
                                raw_batch = next(batch_iter)
                            except StopIteration:
                                exhausted = True
                                timings["ingestion_s"] += time.perf_counter() - t0
                                break
                            timings["ingestion_s"] += time.perf_counter() - t0
                            in_flight[submit_idx] = executor.submit(process_raw_batch, raw_batch)
                            submit_idx += 1

                        if drain_idx in in_flight:
                            t_wait = time.perf_counter()
                            fut = in_flight.pop(drain_idx)
                            (
                                w_pid,
                                b_events,
                                b_tokens,
                                b_malformed,
                                b_ts_start,
                                b_ts_end,
                                b_warnings,
                                b_payloads,
                                b_redactions,
                            ) = fut.result()
                            timings["worker_cpu_s"] += time.perf_counter() - t_wait
                            drain_idx += 1

                            worker_pids.add(w_pid)
                            event_count += b_events
                            original_tokens += b_tokens
                            malformed_count += b_malformed
                            redacted_matches += b_redactions
                            _update_time(b_ts_start)
                            _update_time(b_ts_end)
                            if b_warnings:
                                _record_event_warnings(b_warnings)

                            t_mine = time.perf_counter()
                            db_rows = []
                            for ev_tuple in b_payloads:
                                ev, pre_bucket, pre_masked = _tuple_to_event(ev_tuple)
                                if is_drain3:
                                    match = self.miner.ingest(
                                        ev, pre_masked=pre_masked, pre_bucket=pre_bucket
                                    )
                                else:
                                    match = self.miner.ingest(ev)
                                if store is not None and storage_id is not None:
                                    db_rows.append(
                                        _event_to_db_row(
                                            storage_id,
                                            ev,
                                            match.ref_id,
                                            store_raw,
                                            max_raw_bytes,
                                        )
                                    )
                            timings["mining_and_params_s"] += time.perf_counter() - t_mine

                            if store is not None and db_rows:
                                t_db = time.perf_counter()
                                store.add_event_rows(db_rows)
                                timings["sqlite_enqueue_s"] += time.perf_counter() - t_db

                            peak_rss_mib = max(
                                peak_rss_mib, sample_process_tree_hwm_mib(list(worker_pids))
                            )
                except BaseException:
                    for fut in in_flight.values():
                        fut.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)
                    raise
                else:
                    peak_rss_mib = max(peak_rss_mib, sample_process_tree_hwm_mib(list(worker_pids)))
                    executor.shutdown(wait=True)

            if source_meta.truncated_records:
                _add_warning(
                    f"{source_meta.truncated_records} record(s) hit multiline/size limits."
                )

            session_id = (
                self.config.session_id
                if self.config.session_id
                else _derive_session_id(source_meta.sha256_hex, self.config)
            )

            t0 = time.perf_counter()
            clusters = self.miner.get_clusters()
            timings["mining_and_params_s"] += time.perf_counter() - t0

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

            t0 = time.perf_counter()
            payload, summary = self.optimizer.optimize(
                metadata=base_metadata,
                clusters=clusters,
                token_budget=self.config.token_budget,
                tokenizer=self.tokenizer,
                output_format=self.config.output_format,
                include_samples=self.config.include_redacted_samples,
            )
            timings["budget_and_serialize_s"] += time.perf_counter() - t0

            db_path: Path | None = None
            if store is not None:
                t0 = time.perf_counter()
                store.finalize_session(
                    metadata=payload.metadata,
                    clusters=payload.clusters,
                    source_sha256=source_meta.sha256_hex,
                    previous_session_id=staging_id,
                    config_dict=self.config.canonical_dict(),
                    storage_id=storage_id,
                )
                timings["session_finalize_s"] += time.perf_counter() - t0
                if hasattr(store, "write_seconds"):
                    timings["sqlite_writer_io_s"] = round(float(store.write_seconds), 4)
                db_path = store.db_path

            return PipelineOutput(
                session_id=session_id,
                summary=summary,
                payload=payload,
                db_path=db_path,
                stage_timings_s={k: round(v, 4) for k, v in timings.items()},
                aggregate_peak_rss_mib=round(peak_rss_mib, 2),
                workers_used=workers,
            )
        except BaseException:
            if store is not None:
                store.abort_session(staging_id, storage_id=storage_id)
            raise
        finally:
            if store is not None:
                store.close()
