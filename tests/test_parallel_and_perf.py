"""Regression tests for parallel execution, batch tokenization, O(1) storage_id, and fast redaction."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from loglens import LogLensConfig, compress
from loglens.cli import app
from loglens.config import EvidenceStoreConfig, PerformanceConfig, RedactionConfig
from loglens.evidence import EvidenceStore
from loglens.pipeline import CompressionPipeline
from loglens.redaction import Redactor
from loglens.tokenizers import get_tokenizer

runner = CliRunner()


def _write_mixed_log(path: Path, count: int = 600) -> None:
    lines: list[str] = []
    for i in range(count):
        ts = f"2026-12-22T14:{(i // 60) % 60:02d}:{i % 60:02d}.{(i * 7) % 1000:03d}Z"
        req = f"550e8400-e29b-41d4-a716-{i % 25:012d}"
        if i == 3:
            lines.append(
                f"{ts} INFO config-svc: Configuration changed from pool_max=50 to pool_max=5"
            )
        elif i % 37 == 0:
            lines.append(
                f"{ts} ERROR auth-svc: Login failed password=SecretPass_{i}! "
                f"aws_key=AKIAIOSFODNN7EXAMPLE request_id={req}"
            )
        elif i % 29 == 0:
            lines.append(f"{ts} ERROR payment-svc: Pool exhausted request_id={req}")
            lines.append("Traceback (most recent call last):")
            lines.append('  File "/app/pay.py", line 42, in charge')
            lines.append("    pool.acquire()")
            lines.append("PoolExhaustedException: no idle connections")
        elif i % 11 == 0:
            lines.append(
                json.dumps(
                    {
                        "timestamp": ts,
                        "level": "WARN",
                        "service": "api-gw",
                        "message": f"Slow query took {250 + i % 100}ms",
                        "request_id": req,
                        "db_secret": f"json-secret-{i}",
                    }
                )
            )
        elif i % 7 == 0:
            lines.append(
                f"{ts} ERROR session-svc: Redis connectivity error error_code=ECONNREFUSED request_id={req}"
            )
        else:
            lines.append(
                f"{ts} ERROR svc-{i % 3}: DB timeout after {3000 + (i % 500)}ms request_id={req}"
            )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_single_and_multi_worker_produce_identical_output(tmp_path: Path) -> None:
    log_file = tmp_path / "mixed.log"
    _write_mixed_log(log_file, count=650)

    r1 = compress(
        log_file,
        token_budget=2048,
        tokenizer="o200k_base",
        workers=1,
        batch_size=120,
        db_path=tmp_path / "w1.db",
    )
    r2 = compress(
        log_file,
        token_budget=2048,
        tokenizer="o200k_base",
        workers=2,
        batch_size=120,
        memory_limit_mib=256,
        db_path=tmp_path / "w2.db",
    )

    assert r1.session_id == r2.session_id
    assert r1.event_count == r2.event_count == 650
    assert r1.template_count == r2.template_count
    assert r1.original_token_count == r2.original_token_count
    assert r1.token_count == r2.token_count
    assert r1.summary == r2.summary

    # Verify ordering & zero secret leakage in both summaries and expanded evidence.
    assert "SecretPass_" not in r2.summary
    assert "AKIAIOSFODNN7EXAMPLE" not in r2.summary
    assert "json-secret-" not in r2.summary
    for cluster in r2.payload.clusters:
        ev = r2.expand(cluster.ref_id, limit=5)
        seqs = [e.seq for e in ev.events]
        assert seqs == sorted(seqs)
        for item in ev.events:
            assert "SecretPass_" not in item.raw_redacted
            assert "AKIAIOSFODNN7EXAMPLE" not in item.raw_redacted
            assert "json-secret-" not in item.raw_redacted

    # Verify exact event row count persisted in SQLite with no drops or duplicates.
    with sqlite3.connect(str(tmp_path / "w2.db")) as conn:
        total_rows = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        distinct_seqs = conn.execute("SELECT COUNT(DISTINCT seq) FROM events").fetchone()[0]
        staging_left = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE session_id LIKE '__staging_%'"
        ).fetchone()[0]
    assert total_rows == 650
    assert distinct_seqs == 650
    assert staging_left == 0


def test_tokenizer_batch_matches_single_exact(tmp_path: Path) -> None:
    samples = [
        "",
        "2026-12-22T14:00:00Z ERROR svc-1: DB timeout after 3000ms request_id=abc",
        "2026-12-22T14:00:00Z ERROR svc-1: DB timeout after 3000ms request_id=abc",
        "hello world 🌍 Unicode tokens!",
        '{"timestamp":"2026-12-22T14:00:01Z","msg":"ok","nested":{"a":1}}',
        "DB timeout after 3000ms",
    ]
    for name in ("o200k_base", "cl100k_base", "approx"):
        tok = get_tokenizer(name, cache_max_entries=3)
        expected = [tok.count(s) for s in samples]
        batched_cached = tok.count_batch(samples, use_cache=True)
        batched_uncached = tok.count_batch(samples, use_cache=False)
        assert batched_cached == expected, f"{name} cached mismatch"
        assert batched_uncached == expected, f"{name} uncached mismatch"
        assert tok.cache_stats()["size"] <= 3


def test_redactor_fast_prescreen_never_misses_secrets() -> None:
    redactor = Redactor(RedactionConfig(enabled=True, redact_emails=True, redact_ips=True))
    secret_lines = [
        "user=alice email=alice@example.com failed",
        "client connected from 10.20.30.40",
        "dsn=postgres://admin:S3cr3t!@db.local:5432/app",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "aws=AKIAIOSFODNN7EXAMPLE",
        "gh=ghp_1234567890abcdefghij12345",
        "pat=github_pat_1234567890abcdefghij12345",
        "api=sk-proj-fakeSecretApiKeyValue9876543210",
        "slack=xoxb-1234567890-abcdef123456",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456",
        "password=TopSecretValue!",
        '{"api_key":"nested-secret-value"}',
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----",
    ]
    for line in secret_lines:
        assert redactor.might_contain_secret(line), f"Fast prescreen missed: {line}"
        redacted, cnt = redactor.redact_text(line)
        assert cnt >= 1, f"Redactor did not redact: {line}"
        assert redacted != line


def test_sqlite_o1_storage_id_and_legacy_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Create legacy v1 schema table lacking `storage_id`.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, source_type TEXT NOT NULL)"
        )
        conn.commit()

    # Opening v2 EvidenceStore should cleanly migrate to schema v2 with storage_id.
    with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
        sid = store.begin_session("temp-1", "file", "test.log")
        assert isinstance(sid, int) and sid >= 1
        store.abort_session("temp-1", storage_id=sid)

    with sqlite3.connect(str(db_path)) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        assert "storage_id" in cols
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
        assert ver == 2


def test_aborted_run_cleans_up_staging_session(tmp_path: Path) -> None:
    log_file = tmp_path / "bad.log"
    log_file.write_text(
        "\n".join(f"2026-12-22T14:00:0{i % 9}Z ERROR svc: msg {i}" for i in range(20)) + "\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "abort.db"
    # Budget=5 triggers BudgetTooSmallError after events are buffered/written.
    cfg = LogLensConfig(
        token_budget=5,
        tokenizer="approx",
        evidence=EvidenceStoreConfig(db_path=db_path, batch_size=5),
        performance=PerformanceConfig(workers=1, batch_size=100),
    )
    from loglens import BudgetTooSmallError

    with pytest.raises(BudgetTooSmallError):
        CompressionPipeline(config=cfg).run_file(log_file)

    with sqlite3.connect(str(db_path)) as conn:
        remaining = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        events_left = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    assert remaining == 0
    assert events_left == 0


def test_cli_workers_auto_and_memory_flags(tmp_path: Path) -> None:
    log_file = tmp_path / "cli_par.log"
    _write_mixed_log(log_file, count=300)
    db_path = tmp_path / "cli_par.db"

    res = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--budget",
            "4096",
            "--workers",
            "auto",
            "--batch-size",
            "150",
            "--memory-limit",
            "256",
            "--db-batch-size",
            "150",
            "--tokenizer",
            "approx",
            "--format",
            "json",
            "--db-path",
            str(db_path),
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["metadata"]["original_event_count"] == 300
