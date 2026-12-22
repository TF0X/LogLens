"""Tests for Typer CLI commands, clean JSON stdout, and streaming memory behavior."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

from typer.testing import CliRunner

from loglens.cli import app
from loglens.config import LogLensConfig
from loglens.pipeline import CompressionPipeline

runner = CliRunner()


def test_cli_analyze_expand_stats_json_clean(tmp_path: Path) -> None:
    log_file = tmp_path / "sample.log"
    lines = [
        f"2026-12-22T14:00:{i % 60:02d}Z ERROR payment: DB timeout after {3000 + i * 10}ms request_id=r{i}"
        for i in range(30)
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db_path = tmp_path / "cli.db"

    res = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--budget",
            "2048",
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
    assert data["metadata"]["original_event_count"] == 30
    assert data["metadata"]["unique_template_count"] == 1
    session_id = data["metadata"]["session_id"]
    ref_id = data["clusters"][0]["ref_id"]

    exp = runner.invoke(
        app,
        [
            "expand",
            ref_id,
            "--session",
            session_id,
            "--limit",
            "3",
            "--format",
            "json",
            "--db-path",
            str(db_path),
        ],
    )
    assert exp.exit_code == 0, exp.output
    exp_data = json.loads(exp.stdout)
    assert exp_data["total_matching_events"] == 30
    assert len(exp_data["events"]) == 3

    st = runner.invoke(
        app,
        ["stats", "--session", session_id, "--format", "json", "--db-path", str(db_path)],
    )
    assert st.exit_code == 0, st.output
    assert json.loads(st.stdout)["session_id"] == session_id

    sess = runner.invoke(app, ["sessions", "--format", "json", "--db-path", str(db_path)])
    assert sess.exit_code == 0, sess.output
    assert len(json.loads(sess.stdout)) == 1


def test_cli_stdin_analyze(tmp_path: Path) -> None:
    db_path = tmp_path / "stdin_cli.db"
    payload = "\n".join(
        f"2026-12-22T14:00:{i % 60:02d}Z ERROR svc: Redis error ECONNREFUSED retry={i}"
        for i in range(15)
    )
    res = runner.invoke(
        app,
        [
            "analyze",
            "-",
            "--budget",
            "1024",
            "--tokenizer",
            "approx",
            "--db-path",
            str(db_path),
        ],
        input=payload + "\n",
    )
    assert res.exit_code == 0, res.output
    assert "LogLens Summary" in res.stdout
    assert "Events: 15" in res.stdout


def test_streaming_bounded_memory_large_input(tmp_path: Path) -> None:
    large_file = tmp_path / "large.log"
    row_count = 10_000
    with large_file.open("w", encoding="utf-8") as fh:
        for i in range(row_count):
            fh.write(
                f"2026-12-22T14:{(i // 60) % 60:02d}:{i % 60:02d}Z ERROR svc-{i % 4}: "
                f"DB timeout after {3000 + (i % 900)}ms request_id=550e8400-e29b-41d4-a716-{i:012d}\n"
            )
    raw_size_mb = large_file.stat().st_size / (1024 * 1024)
    cfg = LogLensConfig(tokenizer="approx", token_budget=2048, persist_session=False)

    tracemalloc.start()
    out = CompressionPipeline(config=cfg).run_file(large_file)
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert out.payload.metadata.original_event_count == row_count
    assert out.payload.metadata.unique_template_count <= 4
    assert out.payload.metadata.compression_ratio > 20.0
    # Ensure peak traced Python memory stays comfortably bounded for streaming.
    peak_mb = peak / (1024 * 1024)
    assert peak_mb < max(12.0, raw_size_mb * 10), f"Peak memory unexpectedly high: {peak_mb:.2f} MB"
