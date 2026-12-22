"""Tests for streaming ingestion, multiline grouping, and log parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from loglens.config import IngestionConfig
from loglens.exceptions import UnsafePathError
from loglens.ingestion import stream_lines, validate_file_path
from loglens.normalization import normalize_and_redact
from loglens.parsing import parse_record
from loglens.redaction import Redactor


def test_multiline_python_and_java_stack_traces() -> None:
    lines = [
        "2026-12-22T14:30:01Z ERROR payment-svc: Pool failed",
        "Traceback (most recent call last):",
        '  File "/app/pay.py", line 10, in charge',
        "    pool.acquire()",
        "PoolExhaustedException: no connections",
        "2026-12-22T14:30:02Z ERROR billing-svc: Invoice failed",
        "java.sql.SQLTransientConnectionException: timeout",
        "    at com.example.Billing.run(Billing.java:42)",
        "Caused by: java.net.SocketTimeoutException: Read timed out",
        "    at java.base/java.net.SocketInputStream.read(SocketInputStream.java:168)",
        "2026-12-22T14:30:03Z INFO  api-gw: Healthcheck ok",
    ]
    records, _meta = stream_lines(lines, IngestionConfig())
    parsed = [normalize_and_redact(parse_record(r), Redactor()) for r in records]
    assert len(parsed) == 3

    assert parsed[0].severity == "ERROR"
    assert parsed[0].service == "payment-svc"
    assert parsed[0].stack_trace is not None
    assert "PoolExhaustedException" in parsed[0].stack_trace
    assert parsed[0].exception_type == "PoolExhaustedException"

    assert parsed[1].severity == "ERROR"
    assert parsed[1].service == "billing-svc"
    assert parsed[1].stack_trace is not None
    assert "Caused by:" in parsed[1].stack_trace
    assert parsed[1].exception_type == "SocketTimeoutException"

    assert parsed[2].severity == "INFO"
    assert parsed[2].stack_trace is None


def test_json_parsing_preserves_unrecognized_fields() -> None:
    lines = [
        '{"@timestamp":"2026-12-22T14:00:00Z","lvl":"warning","app":"orders",'
        '"msg":"Slow query","custom_tenant":"acme","retry_budget":3,"region":"ap-south-1"}'
    ]
    records, _ = stream_lines(lines, IngestionConfig())
    ev = normalize_and_redact(parse_record(next(records)), Redactor())
    assert ev.source_format == "json"
    assert ev.severity == "WARN"
    assert ev.service == "orders"
    assert ev.message == "Slow query"
    assert ev.extra["custom_tenant"] == "acme"
    assert ev.extra["retry_budget"] == 3
    assert ev.extra["region"] == "ap-south-1"


def test_malformed_and_missing_timestamp_graceful() -> None:
    lines = [
        '{"timestamp":"2026-12-22T14:00:00Z","message":"broken json',
        "random line without timestamp or level",
        "CRITICAL kernel: Out of memory event",
        "notice worker: Cache warmed",
    ]
    records, _ = stream_lines(lines, IngestionConfig())
    evs = [normalize_and_redact(parse_record(r), Redactor()) for r in records]
    assert len(evs) == 4
    assert evs[0].source_format == "malformed"
    assert "malformed_json" in evs[0].warnings
    assert evs[1].timestamp is None
    assert evs[1].severity == "UNKNOWN"
    assert evs[2].severity == "FATAL"
    assert evs[3].severity == "INFO"


def test_validate_file_path_blocks_traversal(tmp_path: Path) -> None:
    base = tmp_path / "logs"
    base.mkdir()
    with pytest.raises(UnsafePathError):
        validate_file_path(base / ".." / "secret.txt", base_dir=base)
    with pytest.raises(UnsafePathError):
        validate_file_path("bad\x00path.log")
