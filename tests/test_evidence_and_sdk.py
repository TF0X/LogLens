"""Tests for SQLite evidence indexing, progressive expansion, permissions, and retention."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from loglens import LogLensConfig, compress
from loglens.config import EvidenceStoreConfig
from loglens.evidence import EvidenceStore


def test_expand_context_time_window_and_permissions(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "\n".join(
            [
                "2026-12-22T14:00:00Z INFO app: step one",
                "2026-12-22T14:00:01Z ERROR app: DB timeout after 3100ms request_id=r1",
                "2026-12-22T14:00:02Z INFO app: step two",
                "2026-12-22T14:01:00Z ERROR app: DB timeout after 3200ms request_id=r2",
                "2026-12-22T14:01:01Z INFO app: step three",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "secure" / "sessions.db"
    res = compress(log_file, token_budget=2048, tokenizer="approx", db_path=db_path)

    # Check secure local storage permissions: exact POSIX modes on Linux/macOS,
    # and readable/writable regular file & directory checks on Windows (where
    # os.chmod only manages the read-only attribute).
    if os.name == "posix":
        file_mode = stat.S_IMODE(os.stat(db_path).st_mode)
        dir_mode = stat.S_IMODE(os.stat(db_path.parent).st_mode)
        assert file_mode == 0o600
        assert dir_mode == 0o700
    else:
        assert db_path.is_file()
        assert db_path.parent.is_dir()
        assert os.access(db_path, os.R_OK | os.W_OK)
        assert os.access(db_path.parent, os.R_OK | os.W_OK)

    timeout_cluster = next(c for c in res.payload.clusters if "timeout" in c.template)
    expanded = res.expand(timeout_cluster.ref_id, context=1)
    assert expanded.total_matching_events == 2
    assert any(e.is_context for e in expanded.events)
    assert any(e.source_status == "file_offset" for e in expanded.events)

    filtered = res.expand(
        timeout_cluster.ref_id,
        since="2026-12-22T14:00:30+00:00",
        until="2026-12-22T14:01:30+00:00",
    )
    assert filtered.total_matching_events == 1

    # Modify source file and verify modification detection warning.
    log_file.write_text(log_file.read_text(encoding="utf-8") + "extra line\n", encoding="utf-8")
    mod_expanded = res.expand(timeout_cluster.ref_id)
    assert mod_expanded.source_modified is True
    assert any("modified" in w.lower() for w in mod_expanded.warnings)


def test_retention_pruning(tmp_path: Path) -> None:
    db_path = tmp_path / "ret.db"
    cfg = LogLensConfig(
        tokenizer="approx",
        evidence=EvidenceStoreConfig(db_path=db_path, max_sessions=2),
    )
    for i in range(4):
        compress([f"2026-12-22T14:00:0{i}Z INFO svc: msg_{i}"], config=cfg)

    with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
        listed = store.list_sessions(limit=10)
    assert len(listed) == 2
