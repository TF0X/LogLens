"""SQLite evidence index with immutable storage_id (O(1) finalization) and writer thread."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import sqlite3
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loglens.config import EvidenceStoreConfig
from loglens.evidence.base import EvidenceStoreBase
from loglens.exceptions import ReferenceNotFoundError, SessionNotFoundError
from loglens.ingestion.reader import is_file_modified, read_file_slice
from loglens.models import (
    CompressionMetadata,
    EventCluster,
    ExpandedEvent,
    ExpandedEvidence,
    ParsedEvent,
    SessionStats,
    TokenizerInfo,
)
from loglens.redaction import Redactor

_SCHEMA_VERSION = 3

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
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

CREATE TABLE IF NOT EXISTS clusters (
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
    PRIMARY KEY (storage_id, ref_id),
    FOREIGN KEY (storage_id) REFERENCES sessions(storage_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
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
    PRIMARY KEY (storage_id, seq),
    FOREIGN KEY (storage_id) REFERENCES sessions(storage_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_storage_ref ON events(storage_id, ref_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_storage_ts ON events(storage_id, timestamp);

CREATE TABLE IF NOT EXISTS session_insights (
    storage_id INTEGER PRIMARY KEY,
    temporal_json TEXT NOT NULL DEFAULT '{}',
    correlations_json TEXT NOT NULL DEFAULT '{}',
    anomalies_json TEXT NOT NULL DEFAULT '{}',
    config_changes_json TEXT NOT NULL DEFAULT '[]',
    recovery_json TEXT NOT NULL DEFAULT '{}',
    stack_summaries_json TEXT NOT NULL DEFAULT '[]',
    baseline_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (storage_id) REFERENCES sessions(storage_id) ON DELETE CASCADE
);
"""

_INSERT_EVENT_SQL = """
INSERT INTO events (
    storage_id, seq, ref_id, timestamp, severity, service, host,
    namespace, pod, container, message, stack_trace, trace_id, span_id,
    request_id, job_id, extra_json, raw_redacted,
    line_start, line_end, byte_offset, byte_length
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_SENTINEL = object()


def default_db_path() -> Path:
    """Resolve default SQLite database location."""
    env_path = os.environ.get("LOGLENS_DB_PATH")
    if env_path:
        return Path(env_path).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "loglens" / "sessions.db"


def _secure_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


def _secure_file(path: Path) -> None:
    if path.exists() and os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


def _configure_connection(conn: sqlite3.Connection, cache_mib: int) -> None:
    """Apply safe, high-throughput WAL settings without sacrificing crash recovery."""
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    # NORMAL in WAL mode is crash-safe against process crashes and avoids fsync per batch.
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    cache_kib = max(2048, cache_mib * 1024)
    conn.execute(f"PRAGMA cache_size = -{cache_kib};")
    conn.execute("PRAGMA busy_timeout = 30000;")


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Ensure schema v2 exists; migrate legacy v1 tables cleanly if empty/present."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='sessions'"
    ).fetchone()
    if row is not None:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        if "storage_id" not in cols:
            # Drop/recreate legacy v1 schema tables only when schema mismatch is detected.
            conn.executescript(
                """
                DROP TABLE IF EXISTS events;
                DROP TABLE IF EXISTS clusters;
                DROP TABLE IF EXISTS sessions;
                """
            )
    conn.executescript(_SCHEMA)
    conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION};")
    conn.commit()


class SQLiteEvidenceStore(EvidenceStoreBase):
    """SQLite-backed evidence store with O(1) session finalization.

    Uses an immutable internal `storage_id` integer primary key on `sessions`,
    `clusters`, and `events` so promoting a staging session to its deterministic
    public `session_id` updates exactly one row in `sessions` instead of
    rewriting millions of event rows and rebuilding B-tree indexes.
    """

    def __init__(self, config: EvidenceStoreConfig | None = None) -> None:
        self.config = config or EvidenceStoreConfig()
        self.db_path = (self.config.db_path or default_db_path()).expanduser()
        _secure_mkdir(self.db_path.parent)

        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        _configure_connection(self._conn, self.config.sqlite_cache_mib)
        _ensure_schema(self._conn)
        _secure_file(self.db_path)

        self._pending_events: list[tuple[Any, ...]] = []
        self._session_storage_map: dict[str, int] = {}
        self.write_seconds: float = 0.0
        self.rows_written: int = 0

        # Optional dedicated background writer thread with bounded queue & backpressure.
        self._writer_enabled = self.config.use_writer_thread
        self._writer_queue: queue.Queue[Any] | None = None
        self._writer_thread: threading.Thread | None = None
        self._writer_error: BaseException | None = None
        self._writer_conn: sqlite3.Connection | None = None

    def _start_writer_if_needed(self) -> None:
        if not self._writer_enabled or self._writer_thread is not None:
            return
        max_q = max(2, self.config.write_queue_batches)
        self._writer_queue = queue.Queue(maxsize=max_q)
        self._writer_error = None

        def _writer_loop() -> None:
            conn = sqlite3.connect(str(self.db_path))
            try:
                _configure_connection(conn, self.config.sqlite_cache_mib)
                assert self._writer_queue is not None
                while True:
                    item = self._writer_queue.get()
                    if item is _SENTINEL:
                        self._writer_queue.task_done()
                        break
                    try:
                        t0 = time.perf_counter()
                        conn.executemany(_INSERT_EVENT_SQL, item)
                        conn.commit()
                        self.write_seconds += time.perf_counter() - t0
                        self.rows_written += len(item)
                    except BaseException as exc:
                        with contextlib.suppress(Exception):
                            conn.rollback()
                        self._writer_error = exc
                    finally:
                        self._writer_queue.task_done()
            finally:
                conn.close()

        self._writer_thread = threading.Thread(
            target=_writer_loop,
            name="loglens-sqlite-writer",
            daemon=True,
        )
        self._writer_thread.start()

    def _check_writer_error(self) -> None:
        if self._writer_error is not None:
            err = self._writer_error
            self._writer_error = None
            raise RuntimeError(f"SQLite background writer failed: {err}") from err

    def _stop_writer(self) -> None:
        if self._writer_thread is None or self._writer_queue is None:
            return
        self._writer_queue.put(_SENTINEL)
        self._writer_thread.join()
        self._writer_thread = None
        self._writer_queue = None
        self._check_writer_error()

    def close(self) -> None:
        try:
            self.flush_events()
        finally:
            self._stop_writer()
            self._conn.close()

    def __enter__(self) -> SQLiteEvidenceStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def begin_session(
        self,
        session_id: str,
        source_type: str,
        source_label: str,
        source_path: str | None = None,
        source_size: int | None = None,
        source_mtime_ns: int | None = None,
        source_sha256: str | None = None,
        config_dict: dict[str, Any] | None = None,
    ) -> int:
        """Create a staging session row and return its immutable `storage_id`."""
        self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
        cur = self._conn.execute(
            """
            INSERT INTO sessions (
                session_id, source_type, source_label, source_path, source_size,
                source_mtime_ns, source_sha256, created_at,
                original_event_count, unique_template_count, omitted_event_count,
                original_token_count, compressed_token_count, compression_ratio,
                tokenizer_name, tokenizer_is_exact, redaction_enabled,
                redacted_matches, malformed_event_count, warnings_json, config_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0.0, 'o200k_base', 1, 1, 0, 0, '[]', ?)
            """,
            (
                session_id,
                source_type,
                source_label,
                source_path,
                source_size,
                source_mtime_ns,
                source_sha256,
                datetime.now(tz=UTC).isoformat(),
                json.dumps(config_dict or {}, sort_keys=True, default=str),
            ),
        )
        self._conn.commit()
        storage_id = int(cur.lastrowid)
        self._session_storage_map[session_id] = storage_id
        if self._writer_enabled:
            self._start_writer_if_needed()
        return storage_id

    def _resolve_storage_id(self, session_id: str | None, storage_id: int | None) -> int | None:
        if storage_id is not None:
            return storage_id
        if session_id is None:
            return None
        cached = self._session_storage_map.get(session_id)
        if cached is not None:
            return cached
        row = self._conn.execute(
            "SELECT storage_id FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            return None
        sid = int(row["storage_id"])
        self._session_storage_map[session_id] = sid
        return sid

    def add_event(
        self,
        session_id: str,
        event: ParsedEvent,
        ref_id: str,
        store_raw: bool = True,
        *,
        storage_id: int | None = None,
    ) -> None:
        """Buffer an event for batched insertion to keep memory bounded."""
        sid = self._resolve_storage_id(session_id, storage_id)
        if sid is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        raw_to_store: str | None = None
        if store_raw:
            raw_to_store = event.raw_redacted[: self.config.max_stored_raw_bytes]
        ts_val = event.timestamp.isoformat() if event.timestamp else event.timestamp_raw
        extra_str = (
            json.dumps(event.extra, sort_keys=True, default=str)[:4000] if event.extra else "{}"
        )
        self._pending_events.append(
            (
                sid,
                event.seq,
                ref_id,
                ts_val,
                event.severity,
                event.service,
                event.host,
                event.namespace,
                event.pod,
                event.container,
                event.message[:2000],
                event.stack_trace[: self.config.max_stored_raw_bytes]
                if event.stack_trace
                else None,
                event.trace_id,
                event.span_id,
                event.request_id,
                event.job_id,
                extra_str,
                raw_to_store,
                event.line_start,
                event.line_end,
                event.byte_offset,
                event.byte_length,
            )
        )
        if len(self._pending_events) >= self.config.batch_size:
            self.flush_events()

    def add_event_rows(self, rows: Sequence[tuple[Any, ...]]) -> None:
        """Append pre-formatted event tuples for batched writing."""
        if not rows:
            return
        self._pending_events.extend(rows)
        if len(self._pending_events) >= self.config.batch_size:
            self.flush_events()

    def flush_events(self) -> None:
        """Flush buffered events either to the dedicated writer thread or directly."""
        if not self._pending_events:
            if self._writer_queue is not None:
                self._writer_queue.join()
                self._check_writer_error()
            return

        batch = self._pending_events
        self._pending_events = []

        if self._writer_thread is not None and self._writer_queue is not None:
            self._check_writer_error()
            self._writer_queue.put(batch)
            return

        t0 = time.perf_counter()
        self._conn.executemany(_INSERT_EVENT_SQL, batch)
        self._conn.commit()
        self.write_seconds += time.perf_counter() - t0
        self.rows_written += len(batch)

    def _drain_writer(self) -> None:
        if self._pending_events:
            self.flush_events()
        if self._writer_queue is not None:
            self._writer_queue.join()
            self._check_writer_error()
        self._stop_writer()

    def finalize_session(
        self,
        metadata: CompressionMetadata,
        clusters: list[EventCluster],
        source_sha256: str | None = None,
        previous_session_id: str | None = None,
        config_dict: dict[str, Any] | None = None,
        *,
        storage_id: int | None = None,
    ) -> None:
        """Finalize session metadata and clusters in O(1) without rewriting event rows."""
        self._drain_writer()

        sid = self._resolve_storage_id(previous_session_id or metadata.session_id, storage_id)
        if sid is None:
            raise SessionNotFoundError(
                f"Staging session not found: {previous_session_id or metadata.session_id}"
            )

        # If a prior completed session already owns this deterministic public session_id,
        # remove the older row first (its events/clusters cascade cleanly).
        self._conn.execute(
            "DELETE FROM sessions WHERE session_id = ? AND storage_id != ?",
            (metadata.session_id, sid),
        )

        # O(1) single-row promotion! Zero event rows are rewritten or re-indexed.
        if config_dict is not None:
            self._conn.execute(
                """
                UPDATE sessions SET
                    session_id = ?,
                    source_sha256 = COALESCE(?, source_sha256),
                    time_range_start = ?,
                    time_range_end = ?,
                    original_event_count = ?,
                    unique_template_count = ?,
                    omitted_event_count = ?,
                    original_token_count = ?,
                    compressed_token_count = ?,
                    compression_ratio = ?,
                    tokenizer_name = ?,
                    tokenizer_is_exact = ?,
                    redaction_enabled = ?,
                    redacted_matches = ?,
                    malformed_event_count = ?,
                    warnings_json = ?,
                    config_json = ?
                WHERE storage_id = ?
                """,
                (
                    metadata.session_id,
                    source_sha256,
                    metadata.time_range_start,
                    metadata.time_range_end,
                    metadata.original_event_count,
                    metadata.unique_template_count,
                    metadata.omitted_event_count,
                    metadata.original_token_count,
                    metadata.compressed_token_count,
                    metadata.compression_ratio,
                    metadata.tokenizer.name,
                    1 if metadata.tokenizer.is_exact else 0,
                    1 if metadata.redaction_enabled else 0,
                    metadata.redacted_matches,
                    metadata.malformed_event_count,
                    json.dumps(metadata.warnings),
                    json.dumps(config_dict, sort_keys=True, default=str),
                    sid,
                ),
            )
        else:
            self._conn.execute(
                """
                UPDATE sessions SET
                    session_id = ?,
                    source_sha256 = COALESCE(?, source_sha256),
                    time_range_start = ?,
                    time_range_end = ?,
                    original_event_count = ?,
                    unique_template_count = ?,
                    omitted_event_count = ?,
                    original_token_count = ?,
                    compressed_token_count = ?,
                    compression_ratio = ?,
                    tokenizer_name = ?,
                    tokenizer_is_exact = ?,
                    redaction_enabled = ?,
                    redacted_matches = ?,
                    malformed_event_count = ?,
                    warnings_json = ?
                WHERE storage_id = ?
                """,
                (
                    metadata.session_id,
                    source_sha256,
                    metadata.time_range_start,
                    metadata.time_range_end,
                    metadata.original_event_count,
                    metadata.unique_template_count,
                    metadata.omitted_event_count,
                    metadata.original_token_count,
                    metadata.compressed_token_count,
                    metadata.compression_ratio,
                    metadata.tokenizer.name,
                    1 if metadata.tokenizer.is_exact else 0,
                    1 if metadata.redaction_enabled else 0,
                    metadata.redacted_matches,
                    metadata.malformed_event_count,
                    json.dumps(metadata.warnings),
                    sid,
                ),
            )

        self._conn.execute("DELETE FROM clusters WHERE storage_id = ?", (sid,))
        self._conn.executemany(
            """
            INSERT INTO clusters (
                storage_id, ref_id, template, semantic_signature, count,
                first_seen, last_seen, severity_counts_json, services_json,
                hosts_json, namespaces_json, pods_json, containers_json,
                exception_type, error_code, has_stack_trace, parameters_json,
                sample_seqs_json, sample_messages_json, sample_stack_traces_json,
                request_ids_sample_json, trace_ids_sample_json,
                config_change_hint, detail_level
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    sid,
                    c.ref_id,
                    c.template,
                    c.semantic_signature,
                    c.count,
                    c.first_seen,
                    c.last_seen,
                    json.dumps(c.severity_counts, sort_keys=True),
                    json.dumps(c.services),
                    json.dumps(c.hosts),
                    json.dumps(c.namespaces),
                    json.dumps(c.pods),
                    json.dumps(c.containers),
                    c.exception_type,
                    c.error_code,
                    1 if c.has_stack_trace else 0,
                    json.dumps([p.model_dump() for p in c.parameters]),
                    json.dumps(c.sample_seqs),
                    json.dumps(c.sample_messages),
                    json.dumps(c.sample_stack_traces),
                    json.dumps(c.request_ids_sample),
                    json.dumps(c.trace_ids_sample),
                    1 if c.config_change_hint else 0,
                    int(c.detail_level),
                )
                for c in clusters
            ],
        )
        self._conn.commit()
        if previous_session_id:
            self._session_storage_map.pop(previous_session_id, None)
        self._session_storage_map[metadata.session_id] = sid
        self.enforce_retention()

    def abort_session(
        self,
        session_id: str | None = None,
        *,
        storage_id: int | None = None,
    ) -> None:
        """Discard a staging session cleanly after an error or interrupt."""
        self._pending_events.clear()
        with contextlib.suppress(Exception):
            if self._writer_queue is not None:
                while True:
                    try:
                        self._writer_queue.get_nowait()
                        self._writer_queue.task_done()
                    except queue.Empty:
                        break
            self._stop_writer()

        with contextlib.suppress(Exception):
            if storage_id is not None:
                self._conn.execute("DELETE FROM sessions WHERE storage_id = ?", (storage_id,))
            elif session_id is not None:
                self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            self._conn.commit()
        if session_id:
            self._session_storage_map.pop(session_id, None)

    def enforce_retention(self) -> int:
        """Delete oldest sessions when exceeding configured session count or DB size."""
        deleted = 0
        rows = self._conn.execute(
            "SELECT storage_id FROM sessions ORDER BY created_at DESC, storage_id DESC"
        ).fetchall()
        if len(rows) > self.config.max_sessions:
            to_remove = [r["storage_id"] for r in rows[self.config.max_sessions :]]
            for sid in to_remove:
                self._conn.execute("DELETE FROM sessions WHERE storage_id = ?", (sid,))
                deleted += 1
            self._conn.commit()

        while self.db_path.exists() and self.db_path.stat().st_size > self.config.max_db_bytes:
            oldest = self._conn.execute(
                "SELECT storage_id FROM sessions ORDER BY created_at ASC, storage_id ASC LIMIT 1"
            ).fetchone()
            total = self._conn.execute("SELECT COUNT(*) AS cnt FROM sessions").fetchone()["cnt"]
            if oldest is None or total <= 1:
                break
            self._conn.execute("DELETE FROM sessions WHERE storage_id = ?", (oldest["storage_id"],))
            deleted += 1
            self._conn.commit()
        if deleted:
            self._conn.execute("VACUUM")
        return deleted

    def _row_to_cluster(self, row: sqlite3.Row) -> EventCluster:
        return EventCluster(
            ref_id=row["ref_id"],
            template=row["template"],
            semantic_signature=row["semantic_signature"],
            count=row["count"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            severity_counts=json.loads(row["severity_counts_json"]),
            services=json.loads(row["services_json"]),
            hosts=json.loads(row["hosts_json"]),
            namespaces=json.loads(row["namespaces_json"]),
            pods=json.loads(row["pods_json"]),
            containers=json.loads(row["containers_json"]),
            exception_type=row["exception_type"],
            error_code=row["error_code"],
            has_stack_trace=bool(row["has_stack_trace"]),
            parameters=json.loads(row["parameters_json"]),
            sample_seqs=json.loads(row["sample_seqs_json"]),
            sample_messages=json.loads(row["sample_messages_json"]),
            sample_stack_traces=json.loads(row["sample_stack_traces_json"]),
            request_ids_sample=json.loads(row["request_ids_sample_json"]),
            trace_ids_sample=json.loads(row["trace_ids_sample_json"]),
            config_change_hint=bool(row["config_change_hint"]),
            detail_level=row["detail_level"],
        )

    def _redactor_from_session(
        self, session_row: sqlite3.Row, override: Redactor | None
    ) -> Redactor:
        """Reconstruct session's RedactionConfig so expand/trace match ingestion redaction."""
        if override is not None:
            return override
        from loglens.config import RedactionConfig

        try:
            cfg_dict = json.loads(session_row["config_json"] or "{}")
            red_dict = cfg_dict.get("redaction")
            if isinstance(red_dict, dict):
                return Redactor(RedactionConfig.model_validate(red_dict))
        except (ValueError, TypeError):
            pass
        return Redactor(RedactionConfig(enabled=bool(session_row["redaction_enabled"])))

    def _materialize_raw(
        self,
        row: sqlite3.Row,
        session_row: sqlite3.Row,
        source_modified: bool,
        redactor: Redactor,
    ) -> tuple[str, str]:
        """Return (redacted_raw_text, source_status)."""
        stored = row["raw_redacted"]
        source_path = session_row["source_path"]
        should_redact = bool(session_row["redaction_enabled"]) or redactor.enabled
        if session_row["source_type"] == "file" and source_path and not source_modified:
            try:
                disk_text = read_file_slice(source_path, row["byte_offset"], row["byte_length"])
                if should_redact:
                    disk_text, _ = redactor.redact_text(disk_text)
                return disk_text, "file_offset"
            except OSError:
                pass
        if stored is not None:
            status = "file_modified_fallback" if source_modified else "stored"
            if should_redact:
                stored, _ = redactor.redact_text(stored)
            return stored, status
        fallback = row["message"]
        if row["stack_trace"]:
            fallback = f"{fallback}\n{row['stack_trace']}"
        if should_redact:
            fallback, _ = redactor.redact_text(fallback)
        return fallback, "file_modified_fallback" if source_modified else "stored"

    def expand(
        self,
        session_id: str,
        ref_id: str,
        context: int = 0,
        limit: int = 20,
        since: str | None = None,
        until: str | None = None,
        samples_only: bool = False,
        redactor: Redactor | None = None,
    ) -> ExpandedEvidence:
        """Retrieve original redacted evidence for a cluster reference."""
        srow = self._conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if srow is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        sid = int(srow["storage_id"])

        norm_ref = ref_id.strip().upper()
        crow = self._conn.execute(
            "SELECT * FROM clusters WHERE storage_id = ? AND ref_id = ?",
            (sid, norm_ref),
        ).fetchone()
        if crow is None:
            raise ReferenceNotFoundError(
                f"Reference '{norm_ref}' not found in session {session_id}"
            )

        cluster = self._row_to_cluster(crow)
        warnings: list[str] = []
        source_modified = False
        if srow["source_type"] == "file" and srow["source_path"]:
            try:
                source_modified = is_file_modified(
                    srow["source_path"],
                    srow["source_size"],
                    srow["source_mtime_ns"],
                    srow["source_sha256"],
                )
            except Exception:
                source_modified = True
            if source_modified:
                warnings.append(
                    "Original source file appears modified or unavailable; "
                    "serving indexed evidence snapshot."
                )

        where = ["storage_id = ?", "ref_id = ?"]
        params: list[Any] = [sid, norm_ref]
        if since:
            where.append("timestamp >= ?")
            params.append(since)
        if until:
            where.append("timestamp <= ?")
            params.append(until)

        total_matching = self._conn.execute(
            f"SELECT COUNT(*) AS cnt FROM events WHERE {' AND '.join(where)}",
            params,
        ).fetchone()["cnt"]

        if samples_only and cluster.sample_seqs:
            placeholders = ",".join("?" for _ in cluster.sample_seqs)
            match_rows = self._conn.execute(
                f"SELECT * FROM events WHERE storage_id = ? AND seq IN ({placeholders}) "
                "ORDER BY seq ASC",
                [sid, *cluster.sample_seqs],
            ).fetchall()
        else:
            match_rows = self._conn.execute(
                f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY seq ASC LIMIT ?",
                [*params, max(1, limit)],
            ).fetchall()

        seq_to_row: dict[int, sqlite3.Row] = {}
        matched_seqs: set[int] = set()
        for r in match_rows:
            seq_to_row[r["seq"]] = r
            matched_seqs.add(r["seq"])

        if context > 0 and matched_seqs:
            ctx_ranges = [(s - context, s + context) for s in sorted(matched_seqs)]
            merged: list[tuple[int, int]] = []
            for lo, hi in ctx_ranges:
                if merged and lo <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
                else:
                    merged.append((max(0, lo), hi))
            for lo, hi in merged:
                ctx_rows = self._conn.execute(
                    "SELECT * FROM events WHERE storage_id = ? AND seq BETWEEN ? AND ? "
                    "ORDER BY seq ASC",
                    (sid, lo, hi),
                ).fetchall()
                for cr in ctx_rows:
                    seq_to_row.setdefault(cr["seq"], cr)

        active_redactor = self._redactor_from_session(srow, redactor)
        should_redact = bool(srow["redaction_enabled"]) or active_redactor.enabled
        events: list[ExpandedEvent] = []
        for seq in sorted(seq_to_row):
            r = seq_to_row[seq]
            raw_text, status = self._materialize_raw(r, srow, source_modified, active_redactor)
            msg_out = r["message"]
            st_out = r["stack_trace"]
            if should_redact:
                msg_out, _ = active_redactor.redact_text(msg_out)
                if st_out:
                    st_out, _ = active_redactor.redact_text(st_out)
            events.append(
                ExpandedEvent(
                    seq=r["seq"],
                    ref_id=r["ref_id"],
                    timestamp=r["timestamp"],
                    severity=r["severity"],
                    service=r["service"],
                    message=msg_out,
                    stack_trace=st_out,
                    raw_redacted=raw_text,
                    line_start=r["line_start"],
                    line_end=r["line_end"],
                    is_context=(seq not in matched_seqs),
                    source_status=status,  # type: ignore[arg-type]
                )
            )

        return ExpandedEvidence(
            session_id=session_id,
            ref_id=norm_ref,
            cluster=cluster,
            events=events,
            total_matching_events=total_matching,
            context_lines=context,
            source_modified=source_modified,
            warnings=warnings,
        )

    def get_session_stats(self, session_id: str) -> SessionStats:
        """Retrieve stored statistics for a session."""
        srow = self._conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if srow is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        sid = int(srow["storage_id"])

        source_modified: bool | None = None
        if srow["source_type"] == "file" and srow["source_path"]:
            try:
                source_modified = is_file_modified(
                    srow["source_path"],
                    srow["source_size"],
                    srow["source_mtime_ns"],
                    srow["source_sha256"],
                )
            except Exception:
                source_modified = True

        top_clusters = self._conn.execute(
            """
            SELECT ref_id, template, count, severity_counts_json, detail_level
            FROM clusters WHERE storage_id = ?
            ORDER BY count DESC, ref_id ASC LIMIT 10
            """,
            (sid,),
        ).fetchall()

        return SessionStats(
            session_id=srow["session_id"],
            source_type=srow["source_type"],
            source_label=srow["source_label"],
            source_path=srow["source_path"],
            source_modified=source_modified,
            created_at=srow["created_at"],
            time_range_start=srow["time_range_start"],
            time_range_end=srow["time_range_end"],
            original_event_count=srow["original_event_count"],
            unique_template_count=srow["unique_template_count"],
            omitted_event_count=srow["omitted_event_count"],
            original_token_count=srow["original_token_count"],
            compressed_token_count=srow["compressed_token_count"],
            compression_ratio=srow["compression_ratio"],
            tokenizer=TokenizerInfo(
                name=srow["tokenizer_name"],
                is_exact=bool(srow["tokenizer_is_exact"]),
            ),
            redacted_matches=srow["redacted_matches"],
            malformed_event_count=srow["malformed_event_count"],
            warnings=json.loads(srow["warnings_json"]),
            top_references=[
                {
                    "ref_id": r["ref_id"],
                    "count": r["count"],
                    "template": r["template"],
                    "severities": json.loads(r["severity_counts_json"]),
                    "detail_level": f"L{r['detail_level']}",
                }
                for r in top_clusters
            ],
        )

    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent stored analysis sessions."""
        rows = self._conn.execute(
            """
            SELECT session_id, source_label, source_type, original_event_count,
                   unique_template_count, original_token_count,
                   compressed_token_count, compression_ratio, created_at
            FROM sessions
            ORDER BY created_at DESC, storage_id DESC
            LIMIT ?
            """,
            (max(1, limit),),
        ).fetchall()
        return [dict(r) for r in rows]

    def compute_correlations(
        self,
        storage_id: int,
        *,
        max_relationships: int = 20,
        cluster_meta: dict[str, tuple[str | None, str | None]] | None = None,
    ) -> dict[str, Any]:
        """Run indexed SQLite correlation analysis without loading all IDs into RAM."""
        from loglens.correlation.relationships import compute_correlations_from_sqlite

        self.flush_events()
        return compute_correlations_from_sqlite(
            self._conn,
            storage_id,
            max_relationships=max_relationships,
            cluster_meta=cluster_meta,
        )

    def save_session_insights(
        self,
        session_id: str,
        insights: dict[str, Any],
        *,
        storage_id: int | None = None,
    ) -> None:
        """Persist Phase 2 diagnostic insights keyed by immutable `storage_id`."""
        sid = self._resolve_storage_id(session_id, storage_id)
        if sid is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        self._conn.execute(
            """
            INSERT OR REPLACE INTO session_insights (
                storage_id, temporal_json, correlations_json, anomalies_json,
                config_changes_json, recovery_json, stack_summaries_json, baseline_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sid,
                json.dumps(insights.get("temporal", {}), sort_keys=True),
                json.dumps(insights.get("correlations", {}), sort_keys=True),
                json.dumps(insights.get("anomalies", {}), sort_keys=True),
                json.dumps(insights.get("config_changes", []), sort_keys=True),
                json.dumps(insights.get("recovery", {}), sort_keys=True),
                json.dumps(insights.get("stack_summaries", []), sort_keys=True),
                json.dumps(insights.get("baseline", {}), sort_keys=True),
            ),
        )
        self._conn.commit()

    def get_session_insights(self, session_id: str) -> dict[str, Any]:
        """Load Phase 2 insights (returns empty defaults cleanly for legacy v2 sessions)."""
        srow = self._conn.execute(
            "SELECT storage_id FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if srow is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        sid = int(srow["storage_id"])
        irow = self._conn.execute(
            "SELECT * FROM session_insights WHERE storage_id = ?", (sid,)
        ).fetchone()
        if irow is None:
            return {
                "session_id": session_id,
                "temporal": {},
                "correlations": {},
                "anomalies": {},
                "config_changes": [],
                "recovery": {},
                "stack_summaries": [],
                "baseline": {},
            }
        return {
            "session_id": session_id,
            "temporal": json.loads(irow["temporal_json"]),
            "correlations": json.loads(irow["correlations_json"]),
            "anomalies": json.loads(irow["anomalies_json"]),
            "config_changes": json.loads(irow["config_changes_json"]),
            "recovery": json.loads(irow["recovery_json"]),
            "stack_summaries": json.loads(irow["stack_summaries_json"]),
            "baseline": json.loads(irow["baseline_json"]),
        }

    def correlate_ref(self, session_id: str, ref_id: str) -> dict[str, Any]:
        """Return relationships, anomalies, config changes, and stack trace linked to `ref_id`."""
        insights = self.get_session_insights(session_id)
        norm_ref = ref_id.strip().upper()
        srow = self._conn.execute(
            "SELECT storage_id FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        assert srow is not None
        sid = int(srow["storage_id"])
        crow = self._conn.execute(
            "SELECT template, count FROM clusters WHERE storage_id = ? AND ref_id = ?",
            (sid, norm_ref),
        ).fetchone()
        if crow is None:
            raise ReferenceNotFoundError(
                f"Reference '{norm_ref}' not found in session {session_id}"
            )
        rels = [
            r
            for r in insights["correlations"].get("relationships", [])
            if norm_ref in r.get("related_events", [])
        ]
        anoms = [
            a
            for a in insights["anomalies"].get("anomalies", [])
            if a.get("template") == norm_ref or norm_ref in a.get("evidence_refs", [])
        ]
        anom_ids = {a["anomaly_id"] for a in anoms}
        cfgs = [
            ch
            for ch in insights["config_changes"]
            if ch.get("evidence_ref") == norm_ref or ch.get("associated_anomaly") in anom_ids
        ]
        stacks = [ss for ss in insights["stack_summaries"] if ss.get("evidence_ref") == norm_ref]
        return {
            "session_id": session_id,
            "ref_id": norm_ref,
            "template": crow["template"],
            "count": crow["count"],
            "temporal": insights["temporal"].get(norm_ref),
            "relationships": rels,
            "anomalies": anoms,
            "config_changes": cfgs,
            "stack_summaries": stacks,
        }

    def trace_identifier(
        self,
        session_id: str,
        identifier: str,
        *,
        limit: int = 200,
        redactor: Redactor | None = None,
    ) -> dict[str, Any]:
        """Reconstruct ordered redacted events sharing a request/trace/span/job ID."""
        srow = self._conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if srow is None:
            raise SessionNotFoundError(f"Session not found: {session_id}")
        sid = int(srow["storage_id"])
        source_modified = False
        if srow["source_type"] == "file" and srow["source_path"]:
            try:
                source_modified = is_file_modified(
                    srow["source_path"],
                    srow["source_size"],
                    srow["source_mtime_ns"],
                    srow["source_sha256"],
                )
            except Exception:
                source_modified = True

        rows = self._conn.execute(
            """
            SELECT * FROM events
            WHERE storage_id = ?
              AND (request_id = ? OR trace_id = ? OR span_id = ? OR job_id = ?)
            ORDER BY COALESCE(timestamp, '') ASC, seq ASC
            LIMIT ?
            """,
            (sid, identifier, identifier, identifier, identifier, max(1, limit)),
        ).fetchall()

        active_redactor = self._redactor_from_session(srow, redactor)
        should_redact = bool(srow["redaction_enabled"]) or active_redactor.enabled
        events: list[dict[str, Any]] = []
        services: list[str] = []
        refs: set[str] = set()
        for r in rows:
            raw_text, status = self._materialize_raw(r, srow, source_modified, active_redactor)
            msg_out = r["message"]
            if should_redact:
                msg_out, _ = active_redactor.redact_text(msg_out)
            if r["service"] and r["service"] not in services:
                services.append(r["service"])
            refs.add(r["ref_id"])
            events.append(
                {
                    "seq": r["seq"],
                    "ref_id": r["ref_id"],
                    "timestamp": r["timestamp"],
                    "severity": r["severity"],
                    "service": r["service"],
                    "message": msg_out,
                    "raw_redacted": raw_text,
                    "source_status": status,
                }
            )
        return {
            "session_id": session_id,
            "identifier": identifier,
            "event_count": len(events),
            "service_sequence": services,
            "related_events": sorted(refs),
            "events": events,
            "ordering_note": (
                "Events ordered by UTC timestamp then log sequence; "
                "order does not imply parent-child causality."
            ),
        }

    def compare_sessions(self, session_a: str, session_b: str) -> dict[str, Any]:
        """Compare two persisted sessions by template presence, counts, and anomalies."""
        sa = self.get_session_stats(session_a)
        sb = self.get_session_stats(session_b)

        def _load_clusters(sid_pub: str) -> dict[str, dict[str, Any]]:
            row = self._conn.execute(
                "SELECT storage_id FROM sessions WHERE session_id = ?", (sid_pub,)
            ).fetchone()
            assert row is not None
            crows = self._conn.execute(
                "SELECT ref_id, template, semantic_signature, count, severity_counts_json "
                "FROM clusters WHERE storage_id = ?",
                (int(row["storage_id"]),),
            ).fetchall()
            return {
                f"{r['semantic_signature']}||{r['template']}": {
                    "ref_id": r["ref_id"],
                    "template": r["template"],
                    "count": r["count"],
                    "severities": json.loads(r["severity_counts_json"]),
                }
                for r in crows
            }

        ca = _load_clusters(session_a)
        cb = _load_clusters(session_b)
        keys_a = set(ca)
        keys_b = set(cb)

        added = [cb[k] for k in sorted(keys_b - keys_a)]
        removed = [ca[k] for k in sorted(keys_a - keys_b)]
        changed = []
        for k in sorted(keys_a & keys_b):
            da, db = ca[k], cb[k]
            if da["count"] != db["count"]:
                changed.append(
                    {
                        "template": da["template"],
                        "count_a": da["count"],
                        "count_b": db["count"],
                        "delta": db["count"] - da["count"],
                    }
                )
        changed.sort(key=lambda x: -abs(x["delta"]))

        return {
            "session_a": session_a,
            "session_b": session_b,
            "events_a": sa.original_event_count,
            "events_b": sb.original_event_count,
            "templates_a": sa.unique_template_count,
            "templates_b": sb.unique_template_count,
            "new_in_b": added[:20],
            "absent_in_b": removed[:20],
            "changed_counts": changed[:20],
        }


# Backward-compatible public alias.
EvidenceStore = SQLiteEvidenceStore
