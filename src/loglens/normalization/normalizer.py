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

    orig_raw = event.raw_redacted
    event.raw_redacted, cnt = redactor.redact_text(event.raw_redacted)
    total_redactions += cnt

    if event.extra:
        event.extra, cnt = redactor.redact_mapping(event.extra)
        total_redactions += cnt

    if event.inline_params:
        _safe_id_keys = frozenset({"request_id", "req_id", "trace_id", "span_id", "job_id"})
        raw_changed = event.raw_redacted != orig_raw
        redacted_inline: dict[str, str] = {}
        for k, v in event.inline_params.items():
            red_v, cnt = redactor.redact_value(k, v)
            s_val = str(red_v)
            # Close indirect leakage where structured/header redaction (e.g. Cookie: a=1; b=2
            # or connection_string=Server=db;User=sa) masked a sub-pair inside raw_redacted.
            if (
                raw_changed
                and cnt == 0
                and k.lower() not in _safe_id_keys
                and v
                and (f"{k}={v}" in orig_raw or f'{k}="{v}"' in orig_raw or f"{k}='{v}'" in orig_raw)
                and (
                    f"{k}={v}" not in event.raw_redacted
                    and f'{k}="{v}"' not in event.raw_redacted
                    and f"{k}='{v}'" not in event.raw_redacted
                )
            ):
                s_val = redactor.placeholder
                total_redactions += 1
            redacted_inline[k] = s_val
            total_redactions += cnt
        event.inline_params = redacted_inline

    # Ensure ID and metadata fields themselves cannot smuggle bearer/JWT/secret values.
    for attr in (
        "trace_id",
        "span_id",
        "request_id",
        "job_id",
        "service",
        "host",
        "namespace",
        "pod",
        "container",
        "exception_type",
        "error_code",
    ):
        val = getattr(event, attr)
        if val is not None:
            red_v, cnt = redactor.redact_text(val)
            setattr(event, attr, red_v)
            total_redactions += cnt

    event.redaction_count = total_redactions
    return event
