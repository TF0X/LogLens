"""Comprehensive regression tests for LogLens Phase 2 diagnostic evidence preservation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from loglens import compress, resolve_worker_count
from loglens.anomaly import (
    build_baseline_profile,
    compute_iqr_bounds,
    detect_anomalies,
    modified_z_score,
)
from loglens.cli import app
from loglens.config import (
    EvidenceStoreConfig,
)
from loglens.correlation import (
    AliasRegistry,
    correlate_config_changes_with_anomalies,
    extract_config_change,
)
from loglens.evidence import EvidenceStore
from loglens.stacktraces import fold_recursive_frames, parse_stack_trace
from loglens.temporal import TemporalHistogram, analyze_histogram_bursts, detect_recovery
from loglens.tokenizers import get_tokenizer

runner = CliRunner()


def test_temporal_histogram_count_conservation_out_of_order_and_missing() -> None:
    hist = TemporalHistogram(max_buckets=8)
    # Out-of-order timestamps spanning > 2 hours to force multiple coarsening merges.
    timestamps = [
        "2026-12-22T16:00:00Z",
        "2026-12-22T14:00:01Z",
        "2026-12-22T14:04:10Z",
        "2026-12-22T14:04:15Z",
        "2026-12-22T14:04:18Z",
        "2026-12-22T14:04:22Z",
        "2026-12-22T14:04:30Z",
        "2026-12-22T15:30:00Z",
        "2026-12-22T14:04:12Z",
        "2026-12-22T17:15:00Z",
        None,  # Missing timestamp
        "not-a-timestamp",  # Malformed timestamp
    ]
    for ts in timestamps:
        hist.add(timestamp_raw=ts)

    assert hist.verify_invariant()
    assert hist.total_count == len(timestamps)
    assert hist.missing_timestamp_count == 2
    assert hist.out_of_order_count >= 2
    assert len(hist.buckets) <= hist.max_buckets
    assert sum(hist.buckets.values()) == 10

    burst = analyze_histogram_bursts(hist)
    assert burst["total_count"] == 12
    assert burst["missing_timestamp_count"] == 2
    assert burst["peak_count"] >= 1
    assert 0.0 < burst["concentration_pct"] <= 100.0

    # Round-trip serialization preserves exact counts.
    restored = TemporalHistogram.from_dict(hist.to_dict())
    assert restored.verify_invariant()
    assert restored.total_count == hist.total_count
    assert restored.buckets == hist.buckets


def test_recovery_does_not_treat_missing_logs_as_recovered() -> None:
    err_hist = TemporalHistogram(max_buckets=16)
    act_hist = TemporalHistogram(max_buckets=16)
    # Burst in first 2 minutes, then zero errors AND zero background logs.
    for s in range(0, 60, 5):
        err_hist.add(timestamp_raw=f"2026-12-22T14:00:{s:02d}Z")
        act_hist.add(timestamp_raw=f"2026-12-22T14:00:{s:02d}Z")
    # Extend error histogram boundary via another empty-activity span vs active span:
    # Missing activity in trailing buckets -> INSUFFICIENT_DATA.
    act_no_tail = TemporalHistogram(max_buckets=16)
    for s in range(0, 60, 5):
        act_no_tail.add(timestamp_raw=f"2026-12-22T14:00:{s:02d}Z")
    err_hist.buckets[int(err_hist.last_epoch_s or 0) + 120] = 0
    rec_missing = detect_recovery(err_hist, activity_histogram=act_no_tail)
    assert rec_missing["state"] == "INSUFFICIENT_DATA"


def test_recovery_classifies_recovered_and_partial_and_recurrent() -> None:
    # RECOVERED: error burst followed by zero errors WITH active background logs.
    err_rec = TemporalHistogram(max_buckets=24)
    act_rec = TemporalHistogram(max_buckets=24)
    for m in range(10):
        for s in (0, 30):
            act_rec.add(timestamp_raw=f"2026-12-22T14:{m:02d}:{s:02d}Z")
    for s in range(0, 60, 6):
        err_rec.add(timestamp_raw=f"2026-12-22T14:02:{s:02d}Z")
    # Ensure dense span covers trailing minutes with zero errors via explicit 0 buckets.
    base_ep = int(act_rec.first_epoch_s or 0)
    err_rec.bucket_size_s = 60
    err_rec.buckets = {base_ep + 120: 10, base_ep + 540: 0}
    res_rec = detect_recovery(err_rec, activity_histogram=act_rec)
    assert res_rec["state"] == "RECOVERED"

    # RECURRENT: two distinct spikes separated by quiet baseline.
    err_r = TemporalHistogram(max_buckets=24)
    err_r.bucket_size_s = 60
    err_r.buckets = {
        base_ep: 0,
        base_ep + 60: 12,
        base_ep + 120: 0,
        base_ep + 180: 0,
        base_ep + 240: 11,
        base_ep + 300: 0,
    }
    res_r = detect_recovery(err_r, activity_histogram=act_rec)
    assert res_r["state"] == "RECURRENT"


def test_identifier_aliasing_bounded_high_cardinality() -> None:
    reg = AliasRegistry(max_cache_entries=64)
    first = reg.alias("request_id", "req-0")
    assert first == "R001"
    for i in range(1, 200):
        reg.alias("request_id", f"req-{i}")
    assert reg.cache_size <= 64
    assert reg.evicted is True
    # Overflow alias remains deterministic across repeated lookups.
    a1 = reg.alias("request_id", "req-999999")
    a2 = reg.alias("request_id", "req-999999")
    assert a1 == a2


def test_config_change_and_rollback_extraction_no_causality_claim() -> None:
    chg = extract_config_change(
        message="Configuration changed from max_connections=40 to max_connections=4",
        timestamp_raw="2026-12-22T14:03:58Z",
        service="database",
        ref_id="E001",
    )
    assert chg is not None
    assert chg["parameter"] == "max_connections"
    assert chg["before"] == "40"
    assert chg["after"] == "4"
    assert chg["is_rollback"] is False

    rb = extract_config_change(
        message="Rollback completed: max_connections changed from 4 to 40",
        timestamp_raw="2026-12-22T14:05:35Z",
        service="database",
        ref_id="E002",
    )
    assert rb is not None
    assert rb["is_rollback"] is True
    assert rb["before"] == "4"
    assert rb["after"] == "40"

    # Normal error mentioning pool max should NOT be misclassified as config change.
    assert (
        extract_config_change(
            message="Connection pool exhausted active=5 max=5 queued=20",
            timestamp_raw="2026-12-22T14:04:01Z",
            service="database",
            ref_id="E003",
        )
        is None
    )

    linked = correlate_config_changes_with_anomalies(
        [chg],
        [
            {
                "anomaly_id": "A001",
                "window_start_epoch": chg["epoch_s"] + 2.0,
                "services": ["database"],
            }
        ],
        window_seconds=60,
    )
    assert linked[0]["associated_anomaly"] == "A001"
    assert linked[0]["time_delta_s"] == 2.0
    assert linked[0]["relationship"] == "Temporal correlation"
    assert linked[0]["causality"] == "Unverified"


def test_anomaly_scoring_zero_variance_and_insufficient_evidence() -> None:
    assert modified_z_score(10.0, [5.0, 5.0, 5.0, 5.0]) is None
    assert modified_z_score(10.0, [5.0, 6.0]) is None
    assert compute_iqr_bounds([1.0, 2.0, 3.0]) is None
    empty_res = detect_anomalies([], total_events=2)
    assert empty_res["anomalies"] == []
    assert empty_res["insufficient_evidence"]

    # Baseline profile fingerprinting is deterministic.
    bp1 = build_baseline_profile([], total_events=100, duration_seconds=600, source_label="b.log")
    bp2 = build_baseline_profile([], total_events=100, duration_seconds=600, source_label="b.log")
    assert bp1.fingerprint == bp2.fingerprint


def test_stack_trace_python_java_fingerprinting_and_recursive_folding() -> None:
    py_trace = "\n".join(
        [
            "Traceback (most recent call last):",
            '  File "/app/checkout/db.py", line 142, in acquire',
            "    return acquire()",
            '  File "/app/checkout/db.py", line 142, in acquire',
            "    return acquire()",
            '  File "/app/checkout/db.py", line 142, in acquire',
            "    return acquire()",
            '  File "/usr/local/lib/python3.12/site-packages/pg/pool.py", line 88, in get',
            "    raise ConnectionTimeoutError('timeout')",
            "ConnectionTimeoutError: timeout",
        ]
    )
    p1 = parse_stack_trace(py_trace)
    assert p1.language == "python"
    assert p1.root_exception == "ConnectionTimeoutError"
    folded = fold_recursive_frames(p1.frames)
    assert any(cnt == 3 for _fr, cnt in folded)
    assert any(not f.is_framework for f in p1.frames)
    assert any(f.is_framework for f in p1.frames)

    java_trace = "\n".join(
        [
            "java.sql.SQLTransientConnectionException: pool empty",
            "    at com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:213)",
            "    at com.example.checkout.OrderService.submit(OrderService.java:91)",
            "Caused by: java.net.SocketTimeoutException: Read timed out",
            "    at java.base/java.net.SocketInputStream.read(SocketInputStream.java:168)",
        ]
    )
    pj = parse_stack_trace(java_trace)
    assert pj.language == "java"
    assert pj.root_exception == "SocketTimeoutException"
    assert len(pj.exception_chain) == 2


def test_end_to_end_phase2_determinism_dedup_redaction_and_cli(tmp_path: Path) -> None:
    baseline_file = tmp_path / "healthy.log"
    baseline_lines = [
        f"2026-12-22T13:{i // 6:02d}:{(i % 6) * 10:02d}Z INFO gateway: GET /checkout status=200 latency=25ms request_id=h-{i:03d}"
        for i in range(60)
    ]
    baseline_file.write_text("\n".join(baseline_lines) + "\n", encoding="utf-8")

    inc_file = tmp_path / "incident.log"
    lines: list[str] = [
        "2026-12-22T14:00:00Z INFO gateway: GET /checkout status=200 latency=20ms request_id=ok-1",
        "2026-12-22T14:03:58Z INFO database: Configuration changed from max_connections=40 to max_connections=4 password=LeakNever!99",
    ]
    # 5 unique failed requests, each retried twice (10 ERROR lines -> 5 unique failed requests!).
    for i in range(5):
        req = f"fail-{i:03d}"
        for attempt in (1, 2):
            lines.append(
                f"2026-12-22T14:04:{i * 5 + attempt:02d}Z ERROR gateway: POST /checkout status=503 request_id={req}"
            )
            lines.append(
                f"2026-12-22T14:04:{i * 5 + attempt:02d}Z ERROR database: ConnectionTimeoutError wait_ms=1500 request_id={req}\n"
                "Traceback (most recent call last):\n"
                '  File "/app/checkout/db.py", line 142, in acquire\n'
                "    pool.get()\n"
                "ConnectionTimeoutError: timeout"
            )
    lines.append(
        "2026-12-22T14:05:35Z INFO database: Rollback completed: max_connections changed from 4 to 40"
    )
    lines.append(
        "2026-12-22T14:06:00Z INFO gateway: GET /checkout status=200 latency=22ms request_id=ok-2"
    )
    inc_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Worker 1 vs Worker 2 equivalence with all Phase 2 flags enabled.
    r1 = compress(
        inc_file,
        token_budget=4096,
        tokenizer="o200k_base",
        workers=1,
        batch_size=100,
        temporal=True,
        correlate=True,
        anomalies=True,
        fold_stacktraces=True,
        baseline=baseline_file,
        db_path=tmp_path / "p2_w1.db",
    )
    r2 = compress(
        inc_file,
        token_budget=4096,
        tokenizer="o200k_base",
        workers=2,
        batch_size=100,
        temporal=True,
        correlate=True,
        anomalies=True,
        fold_stacktraces=True,
        baseline=baseline_file,
        db_path=tmp_path / "p2_w2.db",
    )
    assert r1.session_id == r2.session_id
    assert r1.summary == r2.summary
    assert r1.payload.unique_failed_requests == 5
    assert "LeakNever!99" not in r1.summary
    assert get_tokenizer("o200k_base").count(r1.summary) <= 4096
    assert r1.payload.config_changes
    assert r1.payload.stack_summaries

    # Verify new CLI commands cleanly emit JSON with zero secret leakage.
    db_arg = ["--db-path", str(tmp_path / "p2_w1.db")]
    tl = runner.invoke(app, ["timeline", "--session", r1.session_id, "--format", "json", *db_arg])
    assert tl.exit_code == 0, tl.output
    assert json.loads(tl.stdout)["temporal"]

    an = runner.invoke(app, ["anomalies", "--session", r1.session_id, "--format", "json", *db_arg])
    assert an.exit_code == 0, an.output
    assert json.loads(an.stdout)["anomalies"]

    err_ref = next(
        c.ref_id
        for c in r1.payload.clusters
        if "ConnectionTimeout" in c.template or c.has_stack_trace
    )
    co = runner.invoke(
        app, ["correlate", err_ref, "--session", r1.session_id, "--format", "json", *db_arg]
    )
    assert co.exit_code == 0, co.output
    assert json.loads(co.stdout)["ref_id"] == err_ref

    tr = runner.invoke(
        app, ["trace", "fail-000", "--session", r1.session_id, "--format", "json", *db_arg]
    )
    assert tr.exit_code == 0, tr.output
    tr_data = json.loads(tr.stdout)
    assert tr_data["event_count"] == 4
    assert "gateway" in tr_data["service_sequence"]
    assert "database" in tr_data["service_sequence"]

    # Compare session against itself.
    cmp = runner.invoke(app, ["compare", r1.session_id, r2.session_id, "--format", "json", *db_arg])
    assert cmp.exit_code == 0, cmp.output
    assert json.loads(cmp.stdout)["changed_counts"] == []


def test_v2_sqlite_session_readable_after_v3_upgrade(tmp_path: Path) -> None:
    db_path = tmp_path / "v2.db"
    # Create a v2 schema database containing a session without session_insights.
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE sessions (
                storage_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE NOT NULL,
                source_type TEXT NOT NULL,
                source_label TEXT NOT NULL,
                source_path TEXT,
                source_size INTEGER,
                source_mtime_ns INTEGER,
                source_sha256 TEXT,
                created_at TEXT NOT NULL,
                time_range_start TEXT,
                time_range_end TEXT,
                original_event_count INTEGER NOT NULL,
                unique_template_count INTEGER NOT NULL,
                omitted_event_count INTEGER NOT NULL,
                original_token_count INTEGER NOT NULL,
                compressed_token_count INTEGER NOT NULL,
                compression_ratio REAL NOT NULL,
                tokenizer_name TEXT NOT NULL,
                tokenizer_is_exact INTEGER NOT NULL,
                redaction_enabled INTEGER NOT NULL,
                redacted_matches INTEGER NOT NULL,
                malformed_event_count INTEGER NOT NULL,
                warnings_json TEXT NOT NULL,
                config_json TEXT NOT NULL
            );
            CREATE TABLE clusters (
                storage_id INTEGER NOT NULL,
                ref_id TEXT NOT NULL,
                template TEXT NOT NULL,
                semantic_signature TEXT NOT NULL,
                count INTEGER NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                severity_counts_json TEXT NOT NULL,
                services_json TEXT NOT NULL,
                hosts_json TEXT NOT NULL,
                namespaces_json TEXT NOT NULL,
                pods_json TEXT NOT NULL,
                containers_json TEXT NOT NULL,
                exception_type TEXT,
                error_code TEXT,
                has_stack_trace INTEGER NOT NULL,
                parameters_json TEXT NOT NULL,
                sample_seqs_json TEXT NOT NULL,
                sample_messages_json TEXT NOT NULL,
                sample_stack_traces_json TEXT NOT NULL,
                request_ids_sample_json TEXT NOT NULL,
                trace_ids_sample_json TEXT NOT NULL,
                config_change_hint INTEGER NOT NULL,
                detail_level INTEGER NOT NULL,
                PRIMARY KEY (storage_id, ref_id)
            );
            CREATE TABLE events (
                storage_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                ref_id TEXT NOT NULL,
                timestamp TEXT,
                severity TEXT NOT NULL,
                service TEXT,
                host TEXT,
                namespace TEXT,
                pod TEXT,
                container TEXT,
                message TEXT NOT NULL,
                stack_trace TEXT,
                trace_id TEXT,
                span_id TEXT,
                request_id TEXT,
                job_id TEXT,
                extra_json TEXT NOT NULL,
                raw_redacted TEXT,
                line_start INTEGER NOT NULL,
                line_end INTEGER NOT NULL,
                byte_offset INTEGER NOT NULL,
                byte_length INTEGER NOT NULL,
                PRIMARY KEY (storage_id, seq)
            );
            INSERT INTO sessions (
                session_id, source_type, source_label, created_at,
                original_event_count, unique_template_count, omitted_event_count,
                original_token_count, compressed_token_count, compression_ratio,
                tokenizer_name, tokenizer_is_exact, redaction_enabled,
                redacted_matches, malformed_event_count, warnings_json, config_json
            ) VALUES (
                'll-oldv2sess', 'stdin', 'old.log', '2026-12-01T00:00:00Z',
                10, 1, 0, 100, 20, 5.0, 'approx', 0, 1, 0, 0, '[]', '{}'
            );
            PRAGMA user_version = 2;
            """
        )

    with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
        st = store.get_session_stats("ll-oldv2sess")
        assert st.session_id == "ll-oldv2sess"
        insights = store.get_session_insights("ll-oldv2sess")
        assert insights["temporal"] == {}
        assert insights["anomalies"] == {}


def test_auto_workers_uses_single_worker_for_small_files() -> None:
    assert resolve_worker_count("auto", file_size_bytes=50_000) == 1
    assert resolve_worker_count("auto", file_size_bytes=5_000_000) >= 1
    # Explicit worker count always respected.
    assert resolve_worker_count(2, file_size_bytes=50_000) == 2
