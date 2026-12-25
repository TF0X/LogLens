"""Core streaming compression pipeline with bounded multiprocessing & Phase 2 diagnostics."""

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

from loglens.anomaly import BaselineProfile, build_baseline_profile, detect_anomalies
from loglens.config import LogLensConfig
from loglens.correlation import (
    BoundedCorrelationAccumulator,
    correlate_config_changes_with_anomalies,
    extract_config_change,
)
from loglens.evidence import EvidenceStore, EvidenceStoreBase
from loglens.ingestion import (
    RawTuple,
    SourceMetadata,
    stream_file_batches,
    stream_line_batches,
    stream_stdin_batches,
)
from loglens.models import CompressionMetadata, CompressionPayload, FastEvent, ParsedEvent
from loglens.normalization import normalize_and_redact
from loglens.optimizer import BudgetOptimizer, DeterministicBudgetOptimizer
from loglens.parallel import init_worker, process_raw_batch
from loglens.parsing.parser import parse_raw_tuple
from loglens.perf import sample_process_tree_hwm_mib
from loglens.redaction import Redactor
from loglens.stacktraces import StackTraceAggregator
from loglens.templates import Drain3TemplateMiner, TemplateMiner
from loglens.temporal import (
    TemporalHistogram,
    analyze_histogram_bursts,
    detect_recovery,
    is_mitigation_message,
    normalize_timestamp_utc,
)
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
    return multiprocessing.get_context("spawn")


def _tuple_to_event(item: tuple[Any, ...]) -> tuple[ParsedEvent, str, str, float | None]:
    """Reconstruct lightweight ParsedEvent + precomputed bucket/mask/epoch from worker tuple."""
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
        ts_epoch,
    ) = item
    ev = FastEvent(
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
    return ev, pre_bucket, pre_masked, ts_epoch  # type: ignore[return-value]


def _event_to_db_row(
    storage_id: int,
    event: ParsedEvent | FastEvent,
    ref_id: str,
    store_raw: bool,
    max_raw_bytes: int,
    ts_iso: str | None = None,
) -> tuple[Any, ...]:
    ts_val = (
        ts_iso
        if ts_iso is not None
        else (event.timestamp.isoformat() if event.timestamp is not None else event.timestamp_raw)
    )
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


def _load_baseline_profile(
    baseline_path: Path,
    base_config: LogLensConfig,
    tokenizer: Tokenizer,
    redactor: Redactor,
) -> BaselineProfile:
    """Ingest a baseline log file without persisting it and build a `BaselineProfile`."""
    b_cfg = base_config.model_copy(
        deep=True,
        update={
            "persist_session": False,
        },
    )
    b_cfg.temporal.enabled = False
    b_cfg.correlation.enabled = False
    b_cfg.anomaly.enabled = False
    b_cfg.stack_traces.enabled = False
    b_cfg.anomaly.baseline_path = None
    b_cfg.anomaly.baseline_fingerprint = None

    b_pipe = CompressionPipeline(
        config=b_cfg,
        tokenizer=tokenizer,
        redactor=redactor,
    )
    out = b_pipe.run_file(baseline_path)
    meta = out.payload.metadata
    t_start = normalize_timestamp_utc(timestamp_raw=meta.time_range_start)
    t_end = normalize_timestamp_utc(timestamp_raw=meta.time_range_end)
    dur_s = max(0.0, (t_end - t_start)) if (t_start is not None and t_end is not None) else 0.0
    return build_baseline_profile(
        out.payload.clusters,
        total_events=meta.original_event_count,
        duration_seconds=dur_s,
        source_label=baseline_path.name,
        is_self_baseline=False,
    )


class CompressionPipeline:
    """Streaming log compression pipeline with bounded multiprocessing & Phase 2 analytics."""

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
        workers = self.config.performance.resolved_workers(file_size_bytes=source_meta.source_size)
        store: EvidenceStoreBase | None = None
        staging_id = f"__staging_{uuid.uuid4().hex}"
        storage_id: int | None = None
        store_raw = (
            source_meta.source_type in ("stdin", "iterable")
            or self.config.evidence.store_raw_for_files
        )
        max_raw_bytes = self.config.evidence.max_stored_raw_bytes

        # Phase 2 feature flags (all opt-in to retain full baseline throughput when off).
        do_temporal = self.config.temporal.enabled or self.config.anomaly.enabled
        do_corr = self.config.correlation.enabled
        do_anom = self.config.anomaly.enabled
        do_stack = self.config.stack_traces.enabled
        do_cfg_changes = do_corr or do_anom

        timings: dict[str, float] = {
            "ingestion_s": 0.0,
            "worker_cpu_s": 0.0,
            "tokenization_s": 0.0,
            "parse_norm_redact_s": 0.0,
            "mining_and_params_s": 0.0,
            "temporal_s": 0.0,
            "stacktrace_s": 0.0,
            "config_change_s": 0.0,
            "correlation_s": 0.0,
            "anomaly_s": 0.0,
            "sqlite_enqueue_s": 0.0,
            "budget_and_serialize_s": 0.0,
            "session_finalize_s": 0.0,
        }

        # Optional baseline loading before session ID derivation so fingerprint is hashed.
        baseline_profile: BaselineProfile | None = None
        effective_cfg = self.config
        if do_anom and self.config.anomaly.baseline_path is not None:
            t_b = time.perf_counter()
            baseline_profile = _load_baseline_profile(
                self.config.anomaly.baseline_path,
                self.config,
                self.tokenizer,
                self.redactor,
            )
            effective_cfg = self.config.model_copy(deep=True)
            effective_cfg.anomaly.baseline_fingerprint = baseline_profile.fingerprint
            timings["anomaly_s"] += time.perf_counter() - t_b

        # Bounded Phase 2 streaming accumulators.
        histograms: dict[str, TemporalHistogram] = {}
        err_hist = TemporalHistogram(max_buckets=self.config.temporal.max_buckets)
        activity_hist = TemporalHistogram(max_buckets=self.config.temporal.max_buckets)
        mitigation_epochs: list[float] = []
        recovery_refs: set[str] = set()
        config_change_events: list[dict[str, Any]] = []
        stack_agg = (
            StackTraceAggregator(
                max_unique_traces=self.config.stack_traces.max_unique_traces_per_cluster,
                framework_prefixes=(
                    tuple(self.config.stack_traces.framework_prefixes)
                    if self.config.stack_traces.framework_prefixes is not None
                    else None
                ),
                app_prefixes=tuple(self.config.stack_traces.app_prefixes),
            )
            if do_stack
            else None
        )
        mem_corr = (
            BoundedCorrelationAccumulator(max_ids=self.config.correlation.max_cache_entries)
            if (do_corr and not persist)
            else None
        )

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

        def _observe_phase2(
            ev: ParsedEvent | FastEvent,
            ref_id: str,
            ts_epoch: float | None = None,
            ts_iso: str | None = None,
            msg_lower: str | None = None,
        ) -> None:
            low = msg_lower
            if (do_temporal or do_cfg_changes) and low is None and ev.message:
                low = ev.message.lower()
            if do_temporal:
                t_tp = time.perf_counter()
                ep = (
                    ts_epoch
                    if ts_epoch is not None
                    else normalize_timestamp_utc(
                        timestamp=ev.timestamp, timestamp_raw=ev.timestamp_raw
                    )
                )
                hist = histograms.get(ref_id)
                if hist is None:
                    hist = TemporalHistogram(max_buckets=self.config.temporal.max_buckets)
                    histograms[ref_id] = hist
                hist.add(epoch_s=ep)
                activity_hist.add(epoch_s=ep)
                if ev.severity in ("ERROR", "FATAL"):
                    err_hist.add(epoch_s=ep)
                if is_mitigation_message(ev.message, text_lower=low):
                    recovery_refs.add(ref_id)
                    if ep is not None and len(mitigation_epochs) < 64:
                        mitigation_epochs.append(ep)
                timings["temporal_s"] += time.perf_counter() - t_tp

            if do_cfg_changes and len(config_change_events) < 200:
                t_cc = time.perf_counter()
                chg = extract_config_change(
                    message=ev.message,
                    timestamp_raw=ts_iso
                    if ts_iso is not None
                    else (
                        ev.timestamp.isoformat() if ev.timestamp is not None else ev.timestamp_raw
                    ),
                    service=ev.service,
                    ref_id=ref_id,
                    inline_params=ev.inline_params,
                    seq=ev.seq,
                    msg_lower=low,
                )
                if chg is not None:
                    config_change_events.append(chg)
                timings["config_change_s"] += time.perf_counter() - t_cc

            if stack_agg is not None and ev.stack_trace:
                t_st = time.perf_counter()
                stack_agg.add(ref_id, ev.stack_trace)
                timings["stacktrace_s"] += time.perf_counter() - t_st

            if mem_corr is not None:
                t_cr = time.perf_counter()
                mem_corr.add(
                    seq=ev.seq,
                    ref_id=ref_id,
                    service=ev.service,
                    severity=ev.severity,
                    message=ev.message,
                    error_code=ev.error_code,
                    exception_type=ev.exception_type,
                    request_id=ev.request_id,
                    trace_id=ev.trace_id,
                    span_id=ev.span_id,
                    job_id=ev.job_id,
                )
                timings["correlation_s"] += time.perf_counter() - t_cr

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
                    config_dict=effective_cfg.canonical_dict(),
                )

            if workers <= 1:
                batch_iter = iter(batches)
                any_p2 = do_temporal or do_cfg_changes or do_stack or (mem_corr is not None)
                is_drain3_1w = isinstance(self.miner, Drain3TemplateMiner)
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
                        msg_low = ev.message.lower() if (any_p2 or is_drain3_1w) else None

                        t0 = time.perf_counter()
                        if is_drain3_1w:
                            match = self.miner.ingest(ev, ts_iso=ts_iso, msg_lower=msg_low)  # type: ignore[call-arg]
                        else:
                            match = self.miner.ingest(ev)
                        timings["mining_and_params_s"] += time.perf_counter() - t0

                        if any_p2:
                            _observe_phase2(ev, match.ref_id, ts_iso=ts_iso, msg_lower=msg_low)

                        if store is not None and storage_id is not None:
                            db_rows.append(
                                _event_to_db_row(
                                    storage_id,
                                    ev,
                                    match.ref_id,
                                    store_raw,
                                    max_raw_bytes,
                                    ts_iso=ts_iso,
                                )
                            )

                    if store is not None and db_rows:
                        t0 = time.perf_counter()
                        store.add_event_rows(db_rows)
                        timings["sqlite_enqueue_s"] += time.perf_counter() - t0
                peak_rss_mib = max(peak_rss_mib, sample_process_tree_hwm_mib())
            else:
                max_in_flight = self.config.performance.resolved_max_in_flight(
                    file_size_bytes=source_meta.source_size
                )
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
                any_p2 = do_temporal or do_cfg_changes or do_stack or (mem_corr is not None)

                try:
                    while not exhausted or in_flight:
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

                            db_rows = []
                            for ev_tuple in b_payloads:
                                t_mine = time.perf_counter()
                                ev, pre_bucket, pre_masked, ts_epoch = _tuple_to_event(ev_tuple)
                                ts_iso = ev.timestamp_raw
                                if is_drain3:
                                    match = self.miner.ingest(
                                        ev,
                                        pre_masked=pre_masked,
                                        pre_bucket=pre_bucket,
                                        ts_iso=ts_iso,
                                    )
                                else:
                                    match = self.miner.ingest(ev)
                                timings["mining_and_params_s"] += time.perf_counter() - t_mine

                                if any_p2:
                                    _observe_phase2(
                                        ev, match.ref_id, ts_epoch=ts_epoch, ts_iso=ts_iso
                                    )

                                if store is not None and storage_id is not None:
                                    db_rows.append(
                                        _event_to_db_row(
                                            storage_id,
                                            ev,
                                            match.ref_id,
                                            store_raw,
                                            max_raw_bytes,
                                            ts_iso=ts_iso,
                                        )
                                    )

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
                effective_cfg.session_id
                if effective_cfg.session_id
                else _derive_session_id(source_meta.sha256_hex, effective_cfg)
            )

            t0 = time.perf_counter()
            clusters = self.miner.get_clusters()
            timings["mining_and_params_s"] += time.perf_counter() - t0

            if event_count == 0:
                _add_warning("Input contained no log events.")

            # Finalize Phase 2 insights & attach cluster signals for evidence-aware optimization.
            extra_sections: dict[str, Any] = {}
            temporal_by_ref: dict[str, dict[str, Any]] = {}
            recovery_summary: dict[str, Any] | None = None
            correlations_data: dict[str, Any] = {}
            anomalies_data: dict[str, Any] = {}
            linked_cfg_changes: list[dict[str, Any]] = []
            stack_summaries: list[dict[str, Any]] = []

            if do_temporal:
                t_tp = time.perf_counter()
                for c in clusters:
                    h = histograms.get(c.ref_id)
                    if h is not None:
                        burst = analyze_histogram_bursts(
                            h,
                            burst_z_threshold=self.config.temporal.burst_z_threshold,
                            min_quiet_buckets=self.config.temporal.min_quiet_buckets,
                        )
                        temporal_by_ref[c.ref_id] = burst
                        c.temporal = burst
                    if c.ref_id in recovery_refs:
                        c.has_recovery_event = True
                if err_hist.total_count > 0:
                    recovery_summary = detect_recovery(
                        err_hist,
                        activity_histogram=activity_hist,
                        mitigation_epochs=mitigation_epochs,
                        min_sustained_buckets=self.config.temporal.min_recovery_buckets,
                    )
                    extra_sections["recovery"] = recovery_summary
                timings["temporal_s"] += time.perf_counter() - t_tp

            if stack_agg is not None:
                t_st = time.perf_counter()
                stack_summaries = stack_agg.summaries()
                by_ref = {s["evidence_ref"]: s for s in stack_summaries}
                for c in clusters:
                    if c.ref_id in by_ref:
                        c.stack_summary = by_ref[c.ref_id]
                extra_sections["stack_summaries"] = stack_summaries
                timings["stacktrace_s"] += time.perf_counter() - t_st

            if do_corr:
                t_cr = time.perf_counter()
                if (
                    store is not None
                    and storage_id is not None
                    and hasattr(store, "compute_correlations")
                ):
                    cluster_meta = {c.ref_id: (c.error_code, c.exception_type) for c in clusters}
                    correlations_data = store.compute_correlations(
                        storage_id,
                        max_relationships=self.config.correlation.max_relationships,
                        cluster_meta=cluster_meta,
                    )
                elif mem_corr is not None:
                    correlations_data = mem_corr.summarize(
                        max_relationships=self.config.correlation.max_relationships
                    )
                deg_map = correlations_data.get("degree_by_ref", {})
                for c in clusters:
                    c.correlation_degree = int(deg_map.get(c.ref_id, 0))
                extra_sections["relationships"] = correlations_data.get("relationships", [])
                if "unique_failed_requests" in correlations_data:
                    extra_sections["unique_failed_requests"] = correlations_data[
                        "unique_failed_requests"
                    ]
                if "total_unique_requests" in correlations_data:
                    extra_sections["total_unique_requests"] = correlations_data[
                        "total_unique_requests"
                    ]
                timings["correlation_s"] += time.perf_counter() - t_cr

            if do_anom:
                t_an = time.perf_counter()
                dur_s = activity_hist.span_seconds()
                if dur_s <= 0 and time_start and time_end:
                    ts1 = normalize_timestamp_utc(timestamp_raw=time_start)
                    ts2 = normalize_timestamp_utc(timestamp_raw=time_end)
                    if ts1 is not None and ts2 is not None:
                        dur_s = max(0.0, ts2 - ts1)
                anomalies_data = detect_anomalies(
                    clusters,
                    histograms=histograms,
                    burst_summaries=temporal_by_ref,
                    baseline=baseline_profile,
                    error_histogram=err_hist,
                    total_events=event_count,
                    duration_seconds=dur_s,
                    session_start_epoch=activity_hist.first_epoch_s,
                    session_end_epoch=activity_hist.last_epoch_s,
                    config=self.config.anomaly,
                )
                anom_by_ref: dict[str, float] = {}
                for a in anomalies_data.get("anomalies", []):
                    for r in a.get("evidence_refs", []):
                        anom_by_ref[r] = max(anom_by_ref.get(r, 0.0), float(a["score"]))
                for c in clusters:
                    c.anomaly_score = anom_by_ref.get(c.ref_id, 0.0)
                extra_sections["anomalies"] = anomalies_data.get("anomalies", [])
                if baseline_profile is not None:
                    extra_sections["baseline_info"] = baseline_profile.to_dict()
                timings["anomaly_s"] += time.perf_counter() - t_an

            if do_cfg_changes and config_change_events:
                t_cc = time.perf_counter()
                linked_cfg_changes = correlate_config_changes_with_anomalies(
                    config_change_events,
                    anomalies_data.get("anomalies", []),
                    window_seconds=self.config.correlation.config_window_seconds,
                    max_results=self.config.correlation.max_config_changes,
                )
                extra_sections["config_changes"] = linked_cfg_changes
                timings["config_change_s"] += time.perf_counter() - t_cc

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
                token_budget=effective_cfg.token_budget,
                compression_ratio=0.0,
                token_reduction_pct=0.0,
                tokenizer=self.tokenizer.info(),
                redaction_enabled=effective_cfg.redaction.enabled,
                redacted_matches=redacted_matches,
                malformed_event_count=malformed_count,
                warnings=warnings,
            )

            t0 = time.perf_counter()
            payload, summary = self.optimizer.optimize(
                metadata=base_metadata,
                clusters=clusters,
                token_budget=effective_cfg.token_budget,
                tokenizer=self.tokenizer,
                output_format=effective_cfg.output_format,
                include_samples=effective_cfg.include_redacted_samples,
                extra_sections=extra_sections or None,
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
                    config_dict=effective_cfg.canonical_dict(),
                    storage_id=storage_id,
                )
                if (
                    temporal_by_ref
                    or correlations_data
                    or anomalies_data
                    or linked_cfg_changes
                    or recovery_summary
                    or stack_summaries
                ) and hasattr(store, "save_session_insights"):
                    store.save_session_insights(
                        session_id=session_id,
                        insights={
                            "temporal": temporal_by_ref,
                            "correlations": correlations_data,
                            "anomalies": anomalies_data,
                            "config_changes": linked_cfg_changes,
                            "recovery": recovery_summary or {},
                            "stack_summaries": stack_summaries,
                            "baseline": baseline_profile.to_dict() if baseline_profile else {},
                        },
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
