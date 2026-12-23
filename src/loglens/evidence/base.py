"""Abstract EvidenceStore interface to decouple persistence from the pipeline.

Designed so SQLite remains the default backend while future backends (LMDB,
RocksDB, or compressed append-only chunk storage with forward/inverted/temporal
indexes) can implement the same contract.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from loglens.models import (
    CompressionMetadata,
    EventCluster,
    ExpandedEvidence,
    ParsedEvent,
    SessionStats,
)
from loglens.redaction import Redactor


class EvidenceStoreBase(ABC):
    """Contract for LogLens evidence storage backends."""

    db_path: Path

    @abstractmethod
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
        """Create a staging session and return its immutable internal storage ID."""

    @abstractmethod
    def add_event(
        self,
        session_id: str,
        event: ParsedEvent,
        ref_id: str,
        store_raw: bool = True,
        *,
        storage_id: int | None = None,
    ) -> None:
        """Buffer a single parsed event for persistence."""

    @abstractmethod
    def add_event_rows(self, rows: Sequence[tuple[Any, ...]]) -> None:
        """Enqueue pre-formatted event tuples for batched persistence."""

    @abstractmethod
    def flush_events(self) -> None:
        """Flush any buffered or queued event writes durably to the backend."""

    @abstractmethod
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
        """Promote a staging session to its final public session ID in O(1)."""

    @abstractmethod
    def abort_session(
        self,
        session_id: str | None = None,
        *,
        storage_id: int | None = None,
    ) -> None:
        """Discard a failed or interrupted staging session cleanly."""

    @abstractmethod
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
        """Retrieve redacted original evidence for a cluster reference."""

    @abstractmethod
    def get_session_stats(self, session_id: str) -> SessionStats:
        """Return stored statistics for a completed session."""

    @abstractmethod
    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        """List recent completed sessions."""

    @abstractmethod
    def enforce_retention(self) -> int:
        """Prune oldest sessions exceeding configured count or size limits."""

    @abstractmethod
    def close(self) -> None:
        """Flush pending writes and release backend resources."""
