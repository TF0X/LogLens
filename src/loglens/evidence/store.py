"""SQLite evidence index for session metadata, clusters, and progressive retrieval."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loglens.config import EvidenceStoreConfig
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

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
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
    session_id TEXT NOT NULL,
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
    PRIMARY KEY (session_id, ref_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    session_id TEXT NOT NULL,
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
    PRIMARY KEY (session_id, seq),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_session_ref ON events(session_id, ref_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp);
"""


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
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)


def _secure_file(path: Path) -> None:
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


class EvidenceStore:
    """SQLite-backed evidence store with batched writes and progressive retrieval."""

    def __init__(self, config: EvidenceStoreConfig | None = None) -> None:
        self.config = config or EvidenceStoreConfig()
        self.db_path = (self.config.db_path or default_db_path()).expanduser()
        _secure_mkdir(self.db_path.parent)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        _secure_file(self.db_path)
        self._pending_events: list[tuple[Any, ...]] = []

    def close(self) -> None:
        self.flush_events()
        self._conn.close()

    def __enter__(self) -> EvidenceStore:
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
    ) -> None:
        """Create or replace a session placeholder before streaming events in."""
        # If re-running with the same deterministic session ID, cleanly replace old data.
        self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
        self._conn.execute(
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

    def add_event(
        self,
        session_id: str,
        event: ParsedEvent,
        ref_id: str,
        store_raw: bool = True,
    ) -> None:
        """Buffer an event for batched insertion to keep memory bounded."""
        raw_to_store: str | None = None
        if store_raw:
            raw_to_store = event.raw_redacted[: self.config.max_stored_raw_bytes]
        ts_val = event.timestamp.isoformat() if event.timestamp else event.timestamp_raw
        self._pending_events.append(
            (
                session_id,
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
                json.dumps(event.extra, sort_keys=True, default=str)[:4000],
                raw_to_store,
                event.line_start,
                event.line_end,
                event.byte_offset,
                event.byte_length,
            )
        )
        if len(self._pending_events) >= self.config.batch_size:
            self.flush_events()

    def flush_events(self) -> None:
        """Write buffered events to SQLite in a single transaction."""
        if not self._pending_events:
            return
        self._conn.executemany(
            """
            INSERT OR REPLACE INTO events (
                session_id, seq, ref_id, timestamp, severity, service, host,
                namespace, pod, container, message, stack_trace, trace_id, span_id,
                request_id, job_id, extra_json, raw_redacted,
                line_start, line_end, byte_offset, byte_length
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            self._pending_events,
        )
        self._conn.commit()
        self._pending_events.clear()

    def finalize_session(
        self,
        metadata: CompressionMetadata,
        clusters: list[EventCluster],
        source_sha256: str | None = None,
        previous_session_id: str | None = None,
        config_dict: dict[str, Any] | None = None,
    ) -> None:
        """Flush remaining events, store finalized clusters, update summary, prune retention."""
        self.flush_events()
        if previous_session_id and previous_session_id != metadata.session_id:
            # Replace any prior run with the same deterministic session ID.
            self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (metadata.session_id,))
            self._conn.execute(
                """
                INSERT INTO sessions (
                    session_id, source_type, source_label, source_path, source_size,
                    source_mtime_ns, source_sha256, created_at,
                    original_event_count, unique_template_count, omitted_event_count,
                    original_token_count, compressed_token_count, compression_ratio,
                    tokenizer_name, tokenizer_is_exact, redaction_enabled,
                    redacted_matches, malformed_event_count, warnings_json, config_json
                )
                SELECT
                    ?, source_type, source_label, source_path, source_size,
                    source_mtime_ns, source_sha256, created_at,
                    original_event_count, unique_template_count, omitted_event_count,
                    original_token_count, compressed_token_count, compression_ratio,
                    tokenizer_name, tokenizer_is_exact, redaction_enabled,
                    redacted_matches, malformed_event_count, warnings_json, ?
                FROM sessions WHERE session_id = ?
                """,
                (
                    metadata.session_id,
                    json.dumps(config_dict or {}, sort_keys=True, default=str),
                    previous_session_id,
                ),
            )
            self._conn.execute(
                "UPDATE events SET session_id = ? WHERE session_id = ?",
                (metadata.session_id, previous_session_id),
            )
            self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (previous_session_id,))

        self._conn.execute("DELETE FROM clusters WHERE session_id = ?", (metadata.session_id,))
        self._conn.executemany(
            """
            INSERT INTO clusters (
                session_id, ref_id, template, semantic_signature, count,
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
                    metadata.session_id,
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
        self._conn.execute(
            """
            UPDATE sessions SET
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
            WHERE session_id = ?
            """,
            (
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
                metadata.session_id,
            ),
        )
        self._conn.commit()
        self.enforce_retention()

    def enforce_retention(self) -> int:
        """Delete oldest sessions when exceeding configured session count or DB size."""
        deleted = 0
        rows = self._conn.execute(
            "SELECT session_id FROM sessions ORDER BY created_at DESC, session_id DESC"
        ).fetchall()
        if len(rows) > self.config.max_sessions:
            to_remove = [r["session_id"] for r in rows[self.config.max_sessions :]]
            for sid in to_remove:
                self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
                deleted += 1
            self._conn.commit()

        # Check approximate DB size; remove oldest until within limit (keep at least 1).
        while self.db_path.exists() and self.db_path.stat().st_size > self.config.max_db_bytes:
            oldest = self._conn.execute(
                "SELECT session_id FROM sessions ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            total = self._conn.execute("SELECT COUNT(*) AS cnt FROM sessions").fetchone()["cnt"]
            if oldest is None or total <= 1:
                break
            self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (oldest["session_id"],))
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
        if session_row["source_type"] == "file" and source_path and not source_modified:
            try:
                disk_text = read_file_slice(source_path, row["byte_offset"], row["byte_length"])
                if session_row["redaction_enabled"]:
                    disk_text, _ = redactor.redact_text(disk_text)
                return disk_text, "file_offset"
            except OSError:
                pass
        if stored is not None:
            status = "file_modified_fallback" if source_modified else "stored"
            if session_row["redaction_enabled"]:
                stored, _ = redactor.redact_text(stored)
            return stored, status
        fallback = row["message"]
        if row["stack_trace"]:
            fallback = f"{fallback}\n{row['stack_trace']}"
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

        norm_ref = ref_id.strip().upper()
        crow = self._conn.execute(
            "SELECT * FROM clusters WHERE session_id = ? AND ref_id = ?",
            (session_id, norm_ref),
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

        # Resolve matching events with optional time-window filtering.
        where = ["session_id = ?", "ref_id = ?"]
        params: list[Any] = [session_id, norm_ref]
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
                f"SELECT * FROM events WHERE session_id = ? AND seq IN ({placeholders}) "
                "ORDER BY seq ASC",
                [session_id, *cluster.sample_seqs],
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
            # Merge overlapping ranges to keep queries minimal.
            merged: list[tuple[int, int]] = []
            for lo, hi in ctx_ranges:
                if merged and lo <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
                else:
                    merged.append((max(0, lo), hi))
            for lo, hi in merged:
                ctx_rows = self._conn.execute(
                    "SELECT * FROM events WHERE session_id = ? AND seq BETWEEN ? AND ? "
                    "ORDER BY seq ASC",
                    (session_id, lo, hi),
                ).fetchall()
                for cr in ctx_rows:
                    seq_to_row.setdefault(cr["seq"], cr)

        active_redactor = redactor or Redactor()
        events: list[ExpandedEvent] = []
        for seq in sorted(seq_to_row):
            r = seq_to_row[seq]
            raw_text, status = self._materialize_raw(r, srow, source_modified, active_redactor)
            events.append(
                ExpandedEvent(
                    seq=r["seq"],
                    ref_id=r["ref_id"],
                    timestamp=r["timestamp"],
                    severity=r["severity"],
                    service=r["service"],
                    message=r["message"],
                    stack_trace=r["stack_trace"],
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
            FROM clusters WHERE session_id = ?
            ORDER BY count DESC, ref_id ASC LIMIT 10
            """,
            (session_id,),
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
            ORDER BY created_at DESC, session_id DESC
            LIMIT ?
            """,
            (max(1, limit),),
        ).fetchall()
        return [dict(r) for r in rows]
