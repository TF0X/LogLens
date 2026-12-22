"""Replaceable template miner interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from loglens.models import EventCluster, ParsedEvent


@dataclass(frozen=True)
class MiningMatch:
    """Result of assigning a parsed event to a template cluster."""

    ref_id: str
    template: str
    semantic_signature: str
    is_new_cluster: bool


class TemplateMiner(ABC):
    """Abstract interface for online log template mining."""

    @abstractmethod
    def ingest(self, event: ParsedEvent) -> MiningMatch:
        """Assign an event to an existing or new template cluster and update stats."""

    @abstractmethod
    def get_clusters(self) -> list[EventCluster]:
        """Return finalized `EventCluster` summaries ordered deterministically."""
