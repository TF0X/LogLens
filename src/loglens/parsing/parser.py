"""Parsing for JSON/JSONL and plaintext application logs with stack trace detection."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from loglens.models import ParsedEvent, RawLogRecord

# Standard field aliases for JSON log records.
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "ts", "time", "@timestamp", "datetime", "event_time", "asctime"),
    "severity": ("severity", "level", "lvl", "log_level", "loglevel", "severity_text", "prio"),
    "service": (
        "service",
        "service_name",
        "service.name",
        "app",
        "application",
        "component",
        "logger",
    ),
    "host": ("host", "hostname", "host.name", "node", "instance"),
    "namespace": ("namespace", "k8s.namespace.name", "kubernetes.namespace_name", "ns"),
    "pod": ("pod", "pod_name", "k8s.pod.name", "kubernetes.pod_name"),
    "container": ("container", "container_name", "k8s.container.name", "kubernetes.container_name"),
    "message": ("message", "msg", "log", "body", "event", "text"),
    "trace_id": ("trace_id", "traceId", "trace.id", "traceid", "dd.trace_id"),
    "span_id": ("span_id", "spanId", "span.id", "spanid", "dd.span_id"),
    "request_id": ("request_id", "requestId", "req_id", "reqId", "correlation_id", "x_request_id"),
    "job_id": ("job_id", "jobId", "run_id", "dag_run_id", "task_id"),
    "stack_trace": (
        "stack_trace",
        "stacktrace",
        "stack",
        "traceback",
        "exc_info",
        "exception.stacktrace",
    ),
    "exception_type": ("exception_type", "exception", "error_type", "err_type", "exception.type"),
    "error_code": ("error_code", "err_code", "code", "status_code", "http_status", "exit_code"),
}

_KNOWN_KEYS_LOWER: frozenset[str] = frozenset(
    alias.lower() for aliases in _FIELD_ALIASES.values() for alias in aliases
)

# Plaintext timestamp extraction patterns.
_ISO_TS_RE = re.compile(
    r"^(?:\[)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?:\])?\s*"
)
_SYSLOG_TS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?:(?P<host>[^\s:]+)\s+)?"
)

# Severity token near start of line.
_LEVEL_RE = re.compile(
    r"^(?:\[)?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRIT(?:ICAL)?|SEVERE|ALERT|EMERG(?:ENCY)?)(?:\])?(?:[:\s-]+)"
    r"|^level=(?P<kv_level>[A-Za-z]+)\s+",
    re.IGNORECASE,
)

# Service / logger prefix like `payment-service:` or `[auth-svc]` or `com.example.Foo:`
_SERVICE_PREFIX_RE = re.compile(
    r"^(?:\[(?P<bracket>[A-Za-z0-9_.:/-]{2,48})\]|(?P<plain>[A-Za-z][A-Za-z0-9_.-]{1,40}):)\s+"
)

# Inline key=value (logfmt-style) extraction.
_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,40})=(?P<val>"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;\]]+)"""
)

# Exception class detection (Python/Java/Go/JS common forms).
_EXCEPTION_RE = re.compile(
    r"\b(?P<exc>(?:[a-z][a-z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:Exception|Error|Fault|Throwable|Timeout))\b"
)
_ERROR_CODE_RE = re.compile(
    r"\b(?:error_code|err_code|code)=(?P<code>[A-Z0-9_:-]{2,32})\b|\b(?P<named>ERR_[A-Z0-9_]{2,24}|OOMKilled|CrashLoopBackOff|ImagePullBackOff|ECONNREFUSED|ETIMEDOUT)\b"
)

# Stack trace split inside a single multiline record.
_STACK_START_RE = re.compile(
    r"(?:^|\n)(?P<stack>(?:Traceback \(most recent call last\):|"
    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Throwable|Panic)\b:.*|"
    r"[\t ]+at [A-Za-z0-9_.$<>]+\([^)]*\)|"
    r"Caused by:).*)",
    re.DOTALL,
)

_CURRENT_YEAR = datetime.now(tz=UTC).year


def parse_timestamp(raw: str | None) -> datetime | None:
    """Best-effort timestamp parser for ISO-8601, epoch, and syslog formats."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    # Numeric epoch seconds or milliseconds
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        try:
            val = float(text)
            if val > 1e12:
                val /= 1000.0
            if 946_684_800 <= val <= 4_102_444_800:  # 2000..2100
                return datetime.fromtimestamp(val, tz=UTC)
        except (ValueError, OSError):
            return None

    normalized = text.replace(",", ".")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass

    for fmt in ("%b %d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(normalized, fmt)
            if fmt.startswith("%b"):
                dt = dt.replace(year=_CURRENT_YEAR)
            return dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _pick_field(payload: dict[str, Any], canonical: str) -> Any:
    lower_map = {k.lower(): k for k in payload}
    for alias in _FIELD_ALIASES[canonical]:
        real_key = lower_map.get(alias.lower())
        if real_key is not None and payload[real_key] not in (None, ""):
            return payload[real_key]
    return None


def _extract_inline_kv(text: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for match in _KV_RE.finditer(text):
        key = match.group("key")
        val = match.group("val")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        pairs[key] = val
    return pairs


def _extract_exception_type(message: str, stack_trace: str | None) -> str | None:
    if stack_trace:
        # Prefer the final raised Python exception or Java Caused by/header exception.
        lines = [ln.strip() for ln in stack_trace.splitlines() if ln.strip()]
        for line in reversed(lines):
            if line.startswith(("at ", "File ", "...", "Suppressed:")):
                continue
            m = _EXCEPTION_RE.search(line)
            if m:
                return m.group("exc").rsplit(".", 1)[-1]
    m = _EXCEPTION_RE.search(message)
    if m:
        return m.group("exc").rsplit(".", 1)[-1]
    return None


def _extract_error_code(message: str, inline: dict[str, str]) -> str | None:
    for key in ("error_code", "err_code", "code"):
        if key in inline:
            return inline[key]
    m = _ERROR_CODE_RE.search(message)
    if m:
        return m.group("code") or m.group("named")
    return None


def _parse_json_record(record: RawLogRecord) -> ParsedEvent | None:
    raw = record.raw_text
    first_line, _, rest = raw.partition("\n")
    stripped = first_line.lstrip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(first_line)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    warnings: list[str] = []
    if record.truncated:
        warnings.append("record_truncated")

    ts_raw_val = _pick_field(payload, "timestamp")
    ts_raw = str(ts_raw_val) if ts_raw_val is not None else None
    ts = parse_timestamp(ts_raw)
    if ts_raw and ts is None:
        warnings.append("unparsed_timestamp")

    sev_raw = _pick_field(payload, "severity")
    msg_val = _pick_field(payload, "message")
    message = str(msg_val) if msg_val is not None else ""

    stack_val = _pick_field(payload, "stack_trace")
    stack_trace = str(stack_val) if stack_val is not None else None
    if rest.strip():
        stack_trace = f"{stack_trace}\n{rest}" if stack_trace else rest

    # Extract nested kubernetes metadata if present.
    k8s = payload.get("kubernetes") if isinstance(payload.get("kubernetes"), dict) else {}

    def _str_or_none(val: Any) -> str | None:
        return str(val) if val not in (None, "") else None

    service = _str_or_none(_pick_field(payload, "service")) or _str_or_none(
        k8s.get("container_name")
    )
    host = _str_or_none(_pick_field(payload, "host")) or _str_or_none(k8s.get("host"))
    namespace = _str_or_none(_pick_field(payload, "namespace")) or _str_or_none(
        k8s.get("namespace_name")
    )
    pod = _str_or_none(_pick_field(payload, "pod")) or _str_or_none(k8s.get("pod_name"))
    container = _str_or_none(_pick_field(payload, "container")) or _str_or_none(
        k8s.get("container_name")
    )

    inline_params = _extract_inline_kv(message)
    exc_val = _pick_field(payload, "exception_type")
    exception_type = (
        str(exc_val).rsplit(".", 1)[-1]
        if exc_val not in (None, "")
        else _extract_exception_type(message, stack_trace)
    )
    err_val = _pick_field(payload, "error_code")
    error_code = (
        str(err_val) if err_val not in (None, "") else _extract_error_code(message, inline_params)
    )

    # Preserve all unrecognized fields so nothing is silently discarded.
    extra: dict[str, Any] = {k: v for k, v in payload.items() if k.lower() not in _KNOWN_KEYS_LOWER}
    # If the JSON had no `message` field, preserve the compact JSON representation as message.
    if not message:
        if extra:
            message = json.dumps(extra, sort_keys=True, default=str)
            warnings.append("missing_message_field")
        else:
            message = first_line

    # Promote common IDs from inline params if missing at top level.
    trace_id = _str_or_none(_pick_field(payload, "trace_id")) or inline_params.get("trace_id")
    span_id = _str_or_none(_pick_field(payload, "span_id")) or inline_params.get("span_id")
    request_id = _str_or_none(_pick_field(payload, "request_id")) or inline_params.get("request_id")
    job_id = _str_or_none(_pick_field(payload, "job_id")) or inline_params.get("job_id")

    return ParsedEvent(
        seq=record.seq,
        timestamp=ts,
        timestamp_raw=ts_raw,
        severity_raw=str(sev_raw) if sev_raw is not None else None,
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
        raw_redacted=raw,
        line_start=record.line_start,
        line_end=record.line_end,
        byte_offset=record.byte_offset,
        byte_length=record.byte_length,
        source_format="json",
        warnings=warnings,
    )


def _parse_plaintext_record(record: RawLogRecord) -> ParsedEvent:
    raw = record.raw_text
    warnings: list[str] = []
    if record.truncated:
        warnings.append("record_truncated")

    # Detect malformed JSON lines (starts with `{` and failed json.loads).
    first_line = raw.split("\n", 1)[0]
    is_malformed = first_line.lstrip().startswith("{")
    if is_malformed:
        warnings.append("malformed_json")

    working = raw
    ts_raw: str | None = None
    ts: datetime | None = None
    host: str | None = None

    iso_match = _ISO_TS_RE.match(working)
    if iso_match:
        ts_raw = iso_match.group("ts")
        ts = parse_timestamp(ts_raw)
        working = working[iso_match.end() :]
    else:
        syslog_match = _SYSLOG_TS_RE.match(working)
        if syslog_match:
            ts_raw = syslog_match.group("ts")
            ts = parse_timestamp(ts_raw)
            host = syslog_match.group("host")
            working = working[syslog_match.end() :]

    severity_raw: str | None = None
    level_match = _LEVEL_RE.match(working)
    if level_match:
        severity_raw = level_match.group("level") or level_match.group("kv_level")
        working = working[level_match.end() :]

    service: str | None = None
    if not is_malformed:
        svc_match = _SERVICE_PREFIX_RE.match(working)
        if svc_match:
            candidate = svc_match.group("bracket") or svc_match.group("plain")
            # Avoid capturing exception names like "ValueError:" as services.
            if candidate and not candidate.endswith(("Error", "Exception", "Fault", "Traceback")):
                service = candidate
                working = working[svc_match.end() :]

    # Separate stack trace block from headline message.
    stack_trace: str | None = None
    stack_match = _STACK_START_RE.search(working)
    if stack_match:
        head = working[: stack_match.start()].strip()
        stack_trace = stack_match.group("stack").strip()
        message = head if head else stack_trace.splitlines()[0]
    else:
        message = working.strip()

    if not message:
        message = raw.strip()
        is_malformed = True
        warnings.append("empty_message")

    inline_params = _extract_inline_kv(message)
    if not severity_raw and "level" in inline_params:
        severity_raw = inline_params["level"]
    if not service:
        service = inline_params.get("service") or inline_params.get("app")
    if not host:
        host = inline_params.get("host")

    namespace = inline_params.get("namespace") or inline_params.get("ns")
    pod = inline_params.get("pod")
    container = inline_params.get("container")
    trace_id = inline_params.get("trace_id") or inline_params.get("traceId")
    span_id = inline_params.get("span_id") or inline_params.get("spanId")
    request_id = (
        inline_params.get("request_id")
        or inline_params.get("req_id")
        or inline_params.get("requestId")
    )
    job_id = inline_params.get("job_id") or inline_params.get("run_id")

    exception_type = _extract_exception_type(message, stack_trace)
    error_code = _extract_error_code(message, inline_params)

    return ParsedEvent(
        seq=record.seq,
        timestamp=ts,
        timestamp_raw=ts_raw,
        severity_raw=severity_raw,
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
        inline_params=inline_params,
        raw_redacted=raw,
        line_start=record.line_start,
        line_end=record.line_end,
        byte_offset=record.byte_offset,
        byte_length=record.byte_length,
        source_format="malformed" if is_malformed else "plaintext",
        warnings=warnings,
    )


def parse_record(record: RawLogRecord) -> ParsedEvent:
    """Parse a raw log record as JSON/JSONL when possible, else plaintext."""
    json_event = _parse_json_record(record)
    if json_event is not None:
        return json_event
    return _parse_plaintext_record(record)
