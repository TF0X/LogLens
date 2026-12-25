"""Parsing for JSON/JSONL and plaintext application logs with fast hot-path construction."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from loglens.models import FastEvent, ParsedEvent, RawLogRecord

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
    "container": (
        "container",
        "container_name",
        "k8s.container.name",
        "kubernetes.container_name",
    ),
    "message": ("message", "msg", "log", "body", "event", "text"),
    "trace_id": ("trace_id", "traceId", "trace.id", "traceid", "dd.trace_id"),
    "span_id": ("span_id", "spanId", "span.id", "spanid", "dd.span_id"),
    "request_id": (
        "request_id",
        "requestId",
        "req_id",
        "reqId",
        "correlation_id",
        "x_request_id",
    ),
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

# Precomputed O(1) lowercase alias -> (canonical_name, priority_rank).
_ALIAS_PRIORITY: dict[str, tuple[str, int]] = {}
for _canonical, _aliases in _FIELD_ALIASES.items():
    for _rank, _alias in enumerate(_aliases):
        _ALIAS_PRIORITY[_alias.lower()] = (_canonical, _rank)

_KNOWN_KEYS_LOWER: frozenset[str] = frozenset(_ALIAS_PRIORITY.keys())

_ISO_TS_RE = re.compile(
    r"^(?:\[)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?:\])?\s*"
)
_SYSLOG_TS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?:(?P<host>[^\s:]+)\s+)?"
)
_LEVEL_RE = re.compile(
    r"^(?:\[)?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRIT(?:ICAL)?|SEVERE|ALERT|EMERG(?:ENCY)?)(?:\])?(?:[:\s-]+)"
    r"|^level=(?P<kv_level>[A-Za-z]+)\s+",
    re.IGNORECASE,
)
_SERVICE_PREFIX_RE = re.compile(
    r"^(?:\[(?P<bracket>[A-Za-z0-9_.:/-]{2,48})\]|(?P<plain>[A-Za-z][A-Za-z0-9_.-]{1,40}):)\s+"
)
_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,40})=(?P<val>"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;\]]+)"""
)
_EXCEPTION_RE = re.compile(
    r"\b(?P<exc>(?:[a-z][a-z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:Exception|Error|Fault|Throwable|Timeout))\b"
)
_ERROR_CODE_RE = re.compile(
    r"\b(?:error_code|err_code|code)=(?P<code>[A-Z0-9_:-]{2,32})\b|"
    r"\b(?P<named>ERR_[A-Z0-9_]{2,24}|OOMKilled|CrashLoopBackOff|ImagePullBackOff|ECONNREFUSED|ETIMEDOUT)\b"
)
_STACK_START_RE = re.compile(
    r"(?:^|\n)(?P<stack>(?:Traceback \(most recent call last\):|"
    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Throwable|Panic)\b:.*|"
    r"[\t ]+at [A-Za-z0-9_.$<>]+\([^)]*\)|"
    r"Caused by:).*)",
    re.DOTALL,
)
_EPOCH_RE = re.compile(r"^\d+(?:\.\d+)?$")
_CURRENT_YEAR = datetime.now(tz=UTC).year

# Cheap substring triggers before running heavier regexes.
_EXC_TRIGGERS = ("Exception", "Error", "Fault", "Throwable", "Timeout")
_ERR_CODE_TRIGGERS = (
    "code=",
    "ERR_",
    "OOMKilled",
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ECONNREFUSED",
    "ETIMEDOUT",
)


def parse_timestamp(raw: str | None) -> datetime | None:
    """Fast best-effort timestamp parser for ISO-8601, epoch, and syslog formats."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    # Fast path for standard ISO-8601 (Python 3.12 natively parses trailing 'Z').
    first = text[0]
    if first.isdigit():
        if len(text) >= 19 and text[4] == "-":
            normalized = text.replace(",", ".") if "," in text else text
            try:
                dt = datetime.fromisoformat(normalized)
                return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
            except ValueError:
                pass
        elif _EPOCH_RE.match(text):
            try:
                val = float(text)
                if val > 1e12:
                    val /= 1000.0
                if 946_684_800 <= val <= 4_102_444_800:
                    return datetime.fromtimestamp(val, tz=UTC)
            except (ValueError, OSError):
                return None

    for fmt in ("%b %d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if fmt.startswith("%b"):
                dt = dt.replace(year=_CURRENT_YEAR)
            return dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _extract_inline_kv(text: str) -> dict[str, str]:
    if "=" not in text:
        return {}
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
        lines = [ln.strip() for ln in stack_trace.splitlines() if ln.strip()]
        for line in reversed(lines):
            if line.startswith(("at ", "File ", "...", "Suppressed:")):
                continue
            for t in _EXC_TRIGGERS:
                if t in line:
                    m = _EXCEPTION_RE.search(line)
                    if m:
                        return m.group("exc").rsplit(".", 1)[-1]
                    break
    for t in _EXC_TRIGGERS:
        if t in message:
            m = _EXCEPTION_RE.search(message)
            if m:
                return m.group("exc").rsplit(".", 1)[-1]
            break
    return None


def _extract_error_code(message: str, inline: dict[str, str]) -> str | None:
    for key in ("error_code", "err_code", "code"):
        val = inline.get(key)
        if val is not None:
            return val
    for t in _ERR_CODE_TRIGGERS:
        if t in message:
            m = _ERROR_CODE_RE.search(message)
            if m:
                return m.group("code") or m.group("named")
            break
    return None


def _parse_json_fields(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Single-pass extraction of canonical fields and preserved unrecognized extras."""
    chosen: dict[str, Any] = {}
    chosen_rank: dict[str, int] = {}
    extra: dict[str, Any] = {}

    for k, v in payload.items():
        kl = k.lower()
        mapping = _ALIAS_PRIORITY.get(kl)
        if mapping is None:
            extra[k] = v
            continue
        canonical, rank = mapping
        if v not in (None, ""):
            prev_rank = chosen_rank.get(canonical)
            if prev_rank is None or rank < prev_rank:
                chosen[canonical] = v
                chosen_rank[canonical] = rank
    return chosen, extra


def _build_event(
    *,
    seq: int,
    timestamp: datetime | None,
    timestamp_raw: str | None,
    severity_raw: str | None,
    service: str | None,
    host: str | None,
    namespace: str | None,
    pod: str | None,
    container: str | None,
    message: str,
    stack_trace: str | None,
    exception_type: str | None,
    error_code: str | None,
    trace_id: str | None,
    span_id: str | None,
    request_id: str | None,
    job_id: str | None,
    extra: dict[str, Any],
    inline_params: dict[str, str],
    raw_redacted: str,
    line_start: int,
    line_end: int,
    byte_offset: int,
    byte_length: int,
    source_format: str,
    warnings: list[str],
) -> FastEvent:
    """Zero-overhead slotted event constructor for low-end / real-time CPU throughput."""
    return FastEvent(
        seq=seq,
        timestamp=timestamp,
        timestamp_raw=timestamp_raw,
        severity="UNKNOWN",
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
        extra=extra,
        inline_params=inline_params,
        raw_redacted=raw_redacted,
        line_start=line_start,
        line_end=line_end,
        byte_offset=byte_offset,
        byte_length=byte_length,
        source_format=source_format,  # type: ignore[arg-type]
        warnings=warnings,
        redaction_count=0,
    )


def _str_or_none(val: Any) -> str | None:
    return str(val) if val not in (None, "") else None


def parse_raw_tuple(
    seq: int,
    raw_text: str,
    line_start: int,
    line_end: int,
    byte_offset: int,
    byte_length: int,
    truncated: bool = False,
) -> ParsedEvent:
    """Parse raw record tuple directly without intermediate Pydantic wrapper allocation."""
    if raw_text and (raw_text[0] == "{" or raw_text.lstrip().startswith("{")):
        ev = _parse_json_raw(
            seq, raw_text, line_start, line_end, byte_offset, byte_length, truncated
        )
        if ev is not None:
            return ev
    return _parse_plaintext_raw(
        seq, raw_text, line_start, line_end, byte_offset, byte_length, truncated
    )


def _parse_json_raw(
    seq: int,
    raw: str,
    line_start: int,
    line_end: int,
    byte_offset: int,
    byte_length: int,
    truncated: bool,
) -> ParsedEvent | None:
    if "\n" in raw:
        first_line, _, rest = raw.partition("\n")
    else:
        first_line, rest = raw, ""
    try:
        payload = json.loads(first_line)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    warnings: list[str] = []
    if truncated:
        warnings.append("record_truncated")

    fields, extra = _parse_json_fields(payload)
    ts_raw_val = fields.get("timestamp")
    ts_raw = str(ts_raw_val) if ts_raw_val is not None else None
    ts = parse_timestamp(ts_raw)
    if ts_raw and ts is None:
        warnings.append("unparsed_timestamp")

    sev_raw = fields.get("severity")
    msg_val = fields.get("message")
    message = str(msg_val) if msg_val is not None else ""

    stack_val = fields.get("stack_trace")
    stack_trace = str(stack_val) if stack_val is not None else None
    if rest and rest.strip():
        stack_trace = f"{stack_trace}\n{rest}" if stack_trace else rest

    k8s = payload.get("kubernetes") if isinstance(payload.get("kubernetes"), dict) else {}
    service = _str_or_none(fields.get("service")) or _str_or_none(k8s.get("container_name"))
    host = _str_or_none(fields.get("host")) or _str_or_none(k8s.get("host"))
    namespace = _str_or_none(fields.get("namespace")) or _str_or_none(k8s.get("namespace_name"))
    pod = _str_or_none(fields.get("pod")) or _str_or_none(k8s.get("pod_name"))
    container = _str_or_none(fields.get("container")) or _str_or_none(k8s.get("container_name"))

    inline_params = _extract_inline_kv(message)
    exc_val = fields.get("exception_type")
    exception_type = (
        str(exc_val).rsplit(".", 1)[-1]
        if exc_val not in (None, "")
        else _extract_exception_type(message, stack_trace)
    )
    err_val = fields.get("error_code")
    error_code = (
        str(err_val) if err_val not in (None, "") else _extract_error_code(message, inline_params)
    )

    if not message:
        if extra:
            message = json.dumps(extra, sort_keys=True, default=str)
            warnings.append("missing_message_field")
        else:
            message = first_line

    trace_id = _str_or_none(fields.get("trace_id")) or inline_params.get("trace_id")
    span_id = _str_or_none(fields.get("span_id")) or inline_params.get("span_id")
    request_id = _str_or_none(fields.get("request_id")) or inline_params.get("request_id")
    job_id = _str_or_none(fields.get("job_id")) or inline_params.get("job_id")

    return _build_event(
        seq=seq,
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
        line_start=line_start,
        line_end=line_end,
        byte_offset=byte_offset,
        byte_length=byte_length,
        source_format="json",
        warnings=warnings,
    )


def _parse_plaintext_raw(
    seq: int,
    raw: str,
    line_start: int,
    line_end: int,
    byte_offset: int,
    byte_length: int,
    truncated: bool,
) -> ParsedEvent:
    warnings: list[str] = []
    if truncated:
        warnings.append("record_truncated")

    is_multiline = "\n" in raw
    first_line = raw.split("\n", 1)[0] if is_multiline else raw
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
            if candidate and not candidate.endswith(("Error", "Exception", "Fault", "Traceback")):
                service = candidate
                working = working[svc_match.end() :]

    stack_trace: str | None = None
    if is_multiline or "Traceback (" in working or "Caused by:" in working:
        stack_match = _STACK_START_RE.search(working)
        if stack_match:
            head = working[: stack_match.start()].strip()
            stack_trace = stack_match.group("stack").strip()
            message = head if head else stack_trace.splitlines()[0]
        else:
            message = working.strip()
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

    return _build_event(
        seq=seq,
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
        extra={},
        inline_params=inline_params,
        raw_redacted=raw,
        line_start=line_start,
        line_end=line_end,
        byte_offset=byte_offset,
        byte_length=byte_length,
        source_format="malformed" if is_malformed else "plaintext",
        warnings=warnings,
    )


def parse_record(record: RawLogRecord) -> ParsedEvent:
    """Parse a raw log record as JSON/JSONL when possible, else plaintext."""
    return parse_raw_tuple(
        seq=record.seq,
        raw_text=record.raw_text,
        line_start=record.line_start,
        line_end=record.line_end,
        byte_offset=record.byte_offset,
        byte_length=record.byte_length,
        truncated=record.truncated,
    )
