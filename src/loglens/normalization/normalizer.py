"""Event normalization and pre-storage redaction."""

from __future__ import annotations

from loglens.models import ParsedEvent, Severity
from loglens.redaction import Redactor

_SEVERITY_MAP: dict[str, Severity] = {
    "trace": "TRACE",
    "trc": "TRACE",
    "debug": "DEBUG",
    "dbg": "DEBUG",
    "verbose": "DEBUG",
    "info": "INFO",
    "inf": "INFO",
    "information": "INFO",
    "notice": "INFO",
    "warn": "WARN",
    "warning": "WARN",
    "wrn": "WARN",
    "error": "ERROR",
    "err": "ERROR",
    "severe": "ERROR",
    "fail": "ERROR",
    "failed": "ERROR",
    "fatal": "FATAL",
    "crit": "FATAL",
    "critical": "FATAL",
    "emerg": "FATAL",
    "emergency": "FATAL",
    "alert": "FATAL",
    "panic": "FATAL",
}


def normalize_severity(raw: str | None) -> Severity:
    """Canonicalize heterogeneous severity labels to a stable set."""
    if not raw:
        return "UNKNOWN"
    cleaned = raw.strip().strip("[]():").lower()
    return _SEVERITY_MAP.get(cleaned, "UNKNOWN")


def normalize_and_redact(event: ParsedEvent, redactor: Redactor) -> ParsedEvent:
    """Normalize severity/whitespace and apply secret redaction before mining/storage.

    Skips redundant per-field regex sweeps when the full raw event line contains
    no built-in secret trigger and no custom secret keys/patterns are configured.
    """
    event.severity = normalize_severity(event.severity_raw)

    if not redactor.enabled:
        event.redaction_count = 0
        return event

    # Fast-path: check raw_redacted once. When clean and no extra secret keys exist,
    # substrings (message, stack_trace, inline_params, IDs) are provably clean too.
    if not redactor.might_contain_secret(event.raw_redacted) and not (
        redactor._has_extra_secret_keys and (event.extra or event.inline_params)
    ):
        event.redaction_count = 0
        return event

    total_redactions = 0

    event.message, cnt = redactor.redact_text(event.message)
    total_redactions += cnt

    if event.stack_trace:
        event.stack_trace, cnt = redactor.redact_text(event.stack_trace)
        total_redactions += cnt

    event.raw_redacted, cnt = redactor.redact_text(event.raw_redacted)
    total_redactions += cnt

    if event.extra:
        event.extra, cnt = redactor.redact_mapping(event.extra)
        total_redactions += cnt

    if event.inline_params:
        redacted_inline: dict[str, str] = {}
        for k, v in event.inline_params.items():
            red_v, cnt = redactor.redact_value(k, v)
            redacted_inline[k] = str(red_v)
            total_redactions += cnt
        event.inline_params = redacted_inline

    # Ensure ID fields themselves cannot smuggle bearer/JWT/secret values.
    for attr in ("trace_id", "span_id", "request_id", "job_id"):
        val = getattr(event, attr)
        if val is not None:
            red_v, cnt = redactor.redact_text(val)
            setattr(event, attr, red_v)
            total_redactions += cnt

    event.redaction_count = total_redactions
    return event
