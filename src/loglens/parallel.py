"""Spawn-safe multiprocessing batch worker for stateless CPU-intensive stages.

Parallelizes parsing, normalization, redaction, batch token counting, AND
stateless Drain3 regex masking/semantic bucketing while keeping evolving Drain3
template aggregation and SQLite persistence strictly ordered on the coordinator.
"""

from __future__ import annotations

import os
from typing import Any

from drain3.masking import LogMasker

from loglens.config import RedactionConfig, TemplateMinerConfig
from loglens.normalization import normalize_and_redact
from loglens.parsing.parser import parse_raw_tuple
from loglens.redaction import Redactor
from loglens.templates.drain3_miner import _build_drain3_config, _extract_semantic_signature
from loglens.tokenizers import Tokenizer, get_tokenizer

# Per-worker state initialized once per process to eliminate repeated setup overhead.
_WORKER_REDACTOR: Redactor | None = None
_WORKER_TOKENIZER: Tokenizer | None = None
_WORKER_MASKER: LogMasker | None = None
_WORKER_STORE_RAW: bool = False
_WORKER_MAX_RAW_BYTES: int = 16_384


def init_worker(
    redaction_dict: dict[str, Any],
    tokenizer_name: str,
    tokenizer_cache_entries: int,
    store_raw: bool,
    max_stored_raw_bytes: int,
    template_config_dict: dict[str, Any] | None = None,
) -> int:
    """Initialize stateless worker resources once per spawned/forked process."""
    global _WORKER_REDACTOR, _WORKER_TOKENIZER, _WORKER_MASKER
    global _WORKER_STORE_RAW, _WORKER_MAX_RAW_BYTES
    _WORKER_REDACTOR = Redactor(RedactionConfig.model_validate(redaction_dict))
    _WORKER_TOKENIZER = get_tokenizer(tokenizer_name, cache_max_entries=tokenizer_cache_entries)
    tcfg = (
        TemplateMinerConfig.model_validate(template_config_dict)
        if template_config_dict
        else TemplateMinerConfig()
    )
    dcfg = _build_drain3_config(tcfg)
    _WORKER_MASKER = LogMasker(dcfg.masking_instructions, dcfg.mask_prefix, dcfg.mask_suffix)
    _WORKER_STORE_RAW = store_raw
    _WORKER_MAX_RAW_BYTES = max_stored_raw_bytes
    return os.getpid()


def process_raw_batch(
    raw_batch: list[tuple[int, str, int, int, int, int, bool]],
) -> tuple[
    int,
    int,
    int,
    int,
    str | None,
    str | None,
    list[str],
    list[tuple[Any, ...]],
    int,
]:
    """Process one bounded batch of raw log tuples inside a worker process."""
    assert _WORKER_REDACTOR is not None
    assert _WORKER_TOKENIZER is not None
    assert _WORKER_MASKER is not None

    redactor = _WORKER_REDACTOR
    tokenizer = _WORKER_TOKENIZER
    masker = _WORKER_MASKER
    mask_fn = masker.mask
    store_raw = _WORKER_STORE_RAW
    max_raw = _WORKER_MAX_RAW_BYTES

    raw_for_tok = [item[1] + "\n" for item in raw_batch]
    token_counts = tokenizer.count_batch(raw_for_tok, use_cache=True)
    total_tokens = sum(token_counts)

    malformed_count = 0
    redacted_matches = 0
    time_start: str | None = None
    time_end: str | None = None
    warning_set: set[str] = set()
    warnings: list[str] = []
    out_events: list[tuple[Any, ...]] = []

    for item in raw_batch:
        seq, raw_text, line_start, line_end, byte_offset, byte_length, truncated = item
        parsed = parse_raw_tuple(
            seq, raw_text, line_start, line_end, byte_offset, byte_length, truncated
        )
        ev = normalize_and_redact(parsed, redactor)

        redacted_matches += ev.redaction_count
        if ev.source_format == "malformed":
            malformed_count += 1
        for w in ev.warnings:
            if w not in warning_set and len(warnings) < 8:
                warning_set.add(w)
                warnings.append(w)

        ts_iso = ev.timestamp.isoformat() if ev.timestamp is not None else ev.timestamp_raw
        ts_epoch = ev.timestamp.timestamp() if ev.timestamp is not None else None
        if ts_iso:
            if time_start is None or ts_iso < time_start:
                time_start = ts_iso
            if time_end is None or ts_iso > time_end:
                time_end = ts_iso

        # Offload stateless Drain3 masking & semantic bucketing onto worker CPUs!
        msg = ev.message.strip() or ev.raw_redacted.strip()
        drain_input = msg[:1024]
        pre_bucket = _extract_semantic_signature(ev)
        pre_masked = mask_fn(drain_input)

        raw_store = ev.raw_redacted[:max_raw] if store_raw else None
        out_events.append(
            (
                ev.seq,
                ts_iso,
                ev.severity,
                ev.service,
                ev.host,
                ev.namespace,
                ev.pod,
                ev.container,
                ev.message,
                ev.stack_trace,
                ev.exception_type,
                ev.error_code,
                ev.trace_id,
                ev.span_id,
                ev.request_id,
                ev.job_id,
                ev.extra,
                ev.inline_params,
                raw_store,
                ev.line_start,
                ev.line_end,
                ev.byte_offset,
                ev.byte_length,
                ev.source_format,
                pre_bucket,
                pre_masked,
                ts_epoch,
            )
        )

    return (
        os.getpid(),
        len(raw_batch),
        total_tokens,
        malformed_count,
        time_start,
        time_end,
        warnings,
        out_events,
        redacted_matches,
    )
