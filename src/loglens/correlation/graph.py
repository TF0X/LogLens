"""NetworkX confidence-weighted correlation graph over clustered events and services."""

from __future__ import annotations

from typing import Any

import networkx as nx

# Explicit identifier confidence weights (higher = stronger evidence of shared context).
RELATION_CONFIDENCE: dict[str, float] = {
    "trace_id": 0.95,
    "request_id": 0.90,
    "job_id": 0.85,
    "span_id": 0.80,
    "service_scope": 0.45,
}


class CorrelationGraph:
    """Bounded correlation graph over template clusters (`E001`, ...), never raw lines.

    Explicitly avoids inferring parent-child or causal edges from timestamps alone.
    """

    def __init__(self, max_nodes: int = 512) -> None:
        self.max_nodes = max(16, max_nodes)
        self.graph: nx.Graph = nx.Graph()

    def add_cluster_edge(
        self,
        ref_a: str,
        ref_b: str,
        *,
        shared_count: int,
        id_kind: str,
        services: list[str] | None = None,
        outcomes: list[str] | None = None,
    ) -> None:
        if ref_a == ref_b or shared_count <= 0:
            return
        if len(self.graph) >= self.max_nodes and (
            ref_a not in self.graph or ref_b not in self.graph
        ):
            return
        confidence = RELATION_CONFIDENCE.get(id_kind, 0.5)
        if self.graph.has_edge(ref_a, ref_b):
            edge = self.graph[ref_a][ref_b]
            edge["shared_count"] = max(int(edge["shared_count"]), shared_count)
            edge["confidence"] = max(float(edge["confidence"]), confidence)
            edge["id_kinds"] = sorted(set(edge["id_kinds"]) | {id_kind})
            if services:
                edge["services"] = sorted(set(edge["services"]) | set(services))[:8]
            if outcomes:
                edge["outcomes"] = sorted(set(edge["outcomes"]) | set(outcomes))[:5]
        else:
            self.graph.add_edge(
                ref_a,
                ref_b,
                shared_count=shared_count,
                confidence=confidence,
                id_kinds=[id_kind],
                services=sorted(set(services or []))[:8],
                outcomes=sorted(set(outcomes or []))[:5],
            )

    def neighbors(self, ref_id: str) -> list[dict[str, Any]]:
        if ref_id not in self.graph:
            return []
        out: list[dict[str, Any]] = []
        for nbr, data in self.graph[ref_id].items():
            out.append(
                {
                    "ref_id": nbr,
                    "shared_count": data["shared_count"],
                    "confidence": data["confidence"],
                    "id_kinds": data["id_kinds"],
                    "services": data["services"],
                    "outcomes": data["outcomes"],
                }
            )
        out.sort(key=lambda d: (-d["confidence"], -d["shared_count"], d["ref_id"]))
        return out

    def degree_map(self) -> dict[str, int]:
        return {node: int(deg) for node, deg in self.graph.degree()}

    def connected_groups(self, max_groups: int = 20) -> list[dict[str, Any]]:
        """Extract deterministic connected components summarizing cross-template relationships."""
        groups: list[dict[str, Any]] = []
        for comp in nx.connected_components(self.graph):
            if len(comp) < 2:
                continue
            nodes = sorted(comp)
            sub = self.graph.subgraph(nodes)
            max_shared = 0
            max_conf = 0.0
            services: set[str] = set()
            outcomes: set[str] = set()
            id_kinds: set[str] = set()
            for _u, _v, data in sub.edges(data=True):
                max_shared = max(max_shared, int(data["shared_count"]))
                max_conf = max(max_conf, float(data["confidence"]))
                services.update(data.get("services", []))
                outcomes.update(data.get("outcomes", []))
                id_kinds.update(data.get("id_kinds", []))
            groups.append(
                {
                    "related_events": nodes,
                    "shared_count": max_shared,
                    "confidence": round(max_conf, 2),
                    "id_kinds": sorted(id_kinds),
                    "services": sorted(services),
                    "outcomes": sorted(outcomes),
                }
            )
        groups.sort(key=lambda g: (-g["confidence"], -g["shared_count"], g["related_events"][0]))
        return groups[:max_groups]
