"""Cross-template, cross-service relationship building & failed-request deduplication.

Works in two bounded-memory modes:
1. **SQLite-backed mode** (default for persisted sessions): executes indexed SQL
   queries directly over `events` so high-cardinality streams with millions of
   `request_id`/`trace_id` values never bloat Python dictionaries.
2. **Bounded in-memory accumulator** (for unpersisted streams): tracks up to
   `max_cache_entries` distinct identifiers in RAM and marks overflow explicitly.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from typing import Any

from loglens.correlation.graph import CorrelationGraph
from loglens.correlation.identifiers import IdKind, classify_event_outcome

_ID_COLUMNS: tuple[IdKind, ...] = ("request_id", "trace_id", "span_id", "job_id")


def _order_services_by_first_seen(service_first_seq: dict[str, int]) -> list[str]:
    return [svc for svc, _seq in sorted(service_first_seq.items(), key=lambda kv: (kv[1], kv[0]))]


class BoundedCorrelationAccumulator:
    """Bounded in-memory fallback accumulator for unpersisted (`--no-persist`) runs."""

    def __init__(self, max_ids: int = 10_000) -> None:
        self.max_ids = max(64, max_ids)
        # Map (id_kind, raw_id) -> {"refs": set, "services": {svc: first_seq}, "outcomes": set}
        self._by_id: dict[tuple[IdKind, str], dict[str, Any]] = {}
        self._overflow = False
        self.failed_request_ids: set[str] = set()
        self.failed_trace_ids: set[str] = set()
        self.total_observed_ids: dict[IdKind, int] = {k: 0 for k in _ID_COLUMNS}

    def add(
        self,
        *,
        seq: int,
        ref_id: str,
        service: str | None,
        severity: str,
        message: str,
        error_code: str | None,
        exception_type: str | None,
        request_id: str | None,
        trace_id: str | None,
        span_id: str | None,
        job_id: str | None,
    ) -> None:
        is_fail, outcome = classify_event_outcome(severity, message, error_code, exception_type)
        id_map: dict[IdKind, str | None] = {
            "request_id": request_id,
            "trace_id": trace_id,
            "span_id": span_id,
            "job_id": job_id,
        }
        if is_fail:
            if request_id and len(self.failed_request_ids) < self.max_ids:
                self.failed_request_ids.add(request_id)
            if trace_id and len(self.failed_trace_ids) < self.max_ids:
                self.failed_trace_ids.add(trace_id)

        for kind, raw_val in id_map.items():
            if not raw_val:
                continue
            key = (kind, raw_val)
            entry = self._by_id.get(key)
            if entry is None:
                if len(self._by_id) >= self.max_ids:
                    self._overflow = True
                    continue
                entry = {"refs": set(), "services": {}, "outcomes": set()}
                self._by_id[key] = entry
                self.total_observed_ids[kind] += 1
            entry["refs"].add(ref_id)
            if service and service not in entry["services"] and len(entry["services"]) < 16:
                entry["services"][service] = seq
            if is_fail and outcome and len(entry["outcomes"]) < 5:
                entry["outcomes"].add(outcome)

    def summarize(self, max_relationships: int = 20) -> dict[str, Any]:
        graph = CorrelationGraph()
        pair_counts: Counter[tuple[str, str, IdKind]] = Counter()
        pair_outcomes: dict[tuple[str, str], set[str]] = {}
        group_stats: dict[tuple[tuple[str, ...], tuple[str, ...], IdKind], dict[str, Any]] = {}

        for (kind, _raw_id), entry in self._by_id.items():
            refs = sorted(entry["refs"])
            if len(refs) < 2 and len(entry["services"]) < 2:
                continue
            ordered_svcs = tuple(_order_services_by_first_seen(entry["services"]))
            outcomes = entry["outcomes"]
            for i in range(len(refs)):
                for j in range(i + 1, len(refs)):
                    pair_counts[(refs[i], refs[j], kind)] += 1
                    if outcomes:
                        pair_outcomes.setdefault((refs[i], refs[j]), set()).update(outcomes)
            gkey = (tuple(refs), ordered_svcs, kind)
            gs = group_stats.get(gkey)
            if gs is None:
                gs = {"shared_count": 0, "outcomes": Counter(), "sample_services": ordered_svcs}
                group_stats[gkey] = gs
            gs["shared_count"] += 1
            for out_lbl in outcomes:
                gs["outcomes"][out_lbl] += 1

        for (ra, rb, kind), cnt in pair_counts.items():
            graph.add_cluster_edge(
                ra,
                rb,
                shared_count=cnt,
                id_kind=kind,
                outcomes=sorted(pair_outcomes.get((ra, rb), set())),
            )

        relationships: list[dict[str, Any]] = []
        sorted_groups = sorted(
            group_stats.items(),
            key=lambda kv: (-kv[1]["shared_count"], kv[0][2], kv[0][0]),
        )
        for idx, ((refs, ordered_svcs, kind), gs) in enumerate(
            sorted_groups[:max_relationships], start=1
        ):
            top_outcome = gs["outcomes"].most_common(1)[0][0] if gs["outcomes"] else None
            relationships.append(
                {
                    "rel_id": f"R{idx:03d}",
                    "id_kind": kind,
                    "service_flow": list(ordered_svcs),
                    "related_events": list(refs),
                    "shared_count": gs["shared_count"],
                    "observed_outcome": top_outcome,
                    "relationship_note": (
                        "Observed via shared identifier; sequence reflects event ordering "
                        "only and does not assert causal parent-child dependency."
                    ),
                }
            )

        return {
            "relationships": relationships,
            "unique_failed_requests": len(self.failed_request_ids),
            "unique_failed_traces": len(self.failed_trace_ids),
            "total_unique_ids": dict(self.total_observed_ids),
            "degree_by_ref": graph.degree_map(),
            "overflow_truncated": self._overflow,
            "mode": "in_memory_bounded",
        }


def compute_correlations_from_sqlite(
    conn: sqlite3.Connection,
    storage_id: int,
    *,
    max_relationships: int = 20,
    max_groups_scanned: int = 100_000,
    cluster_meta: dict[str, tuple[str | None, str | None]] | None = None,
) -> dict[str, Any]:
    """Compute exact cross-template correlations and deduplicated failed requests via SQLite.

    Streams grouped identifier records from indexed SQLite queries so Python never
    retains millions of unique request/trace IDs in memory.
    """
    graph = CorrelationGraph()
    group_stats: dict[tuple[tuple[str, ...], tuple[str, ...], IdKind], dict[str, Any]] = {}
    total_unique_ids: dict[str, int] = {}

    if cluster_meta is None:
        crows = conn.execute(
            "SELECT ref_id, error_code, exception_type FROM clusters WHERE storage_id = ?",
            (storage_id,),
        ).fetchall()
        cluster_meta = {r[0]: (r[1], r[2]) for r in crows}

    unique_failed_requests = 0
    unique_failed_traces = 0
    total_unique_requests = 0

    pair_counts: Counter[tuple[str, str, IdKind]] = Counter()
    pair_outcomes: dict[tuple[str, str], set[str]] = {}
    truncated = False

    for kind in ("request_id", "trace_id", "job_id"):
        # Stream events grouped by identifier and classify with the EXACT same
        # classify_event_outcome(severity, message, error_code, exception_type) logic
        # used in BoundedCorrelationAccumulator.
        cur = conn.execute(
            f"""
            SELECT {kind}, ref_id, service, severity, message, timestamp, seq
            FROM events
            WHERE storage_id = ? AND {kind} IS NOT NULL AND {kind} != ''
            ORDER BY {kind} ASC, COALESCE(timestamp, '') ASC, seq ASC
            """,
            (storage_id,),
        )

        cur_id: str | None = None
        refs: set[str] = set()
        svcs: dict[str, int] = {}
        outcomes: set[str] = set()
        id_has_failure = False
        id_count = 0
        scanned = 0

        def _flush(
            _refs: set[str],
            _svcs: dict[str, int],
            _outcomes: set[str],
            _has_fail: bool,
            _kind: IdKind = kind,
        ) -> None:
            nonlocal scanned, truncated, unique_failed_requests, unique_failed_traces
            if _has_fail:
                if _kind == "request_id":
                    unique_failed_requests += 1
                elif _kind == "trace_id":
                    unique_failed_traces += 1
            if len(_refs) < 2 and len(_svcs) < 2:
                return
            if scanned >= max_groups_scanned:
                truncated = True
                return
            scanned += 1
            s_refs = tuple(sorted(_refs))
            ordered_svcs = tuple(_order_services_by_first_seen(_svcs))
            for i in range(len(s_refs)):
                for j in range(i + 1, len(s_refs)):
                    pair_counts[(s_refs[i], s_refs[j], _kind)] += 1
                    if _outcomes:
                        pair_outcomes.setdefault((s_refs[i], s_refs[j]), set()).update(_outcomes)
            gkey = (s_refs, ordered_svcs, _kind)
            gs = group_stats.get(gkey)
            if gs is None:
                if len(group_stats) >= 2000:
                    truncated = True
                    return
                gs = {"shared_count": 0, "outcomes": Counter()}
                group_stats[gkey] = gs
            gs["shared_count"] += 1
            for out_lbl in _outcomes:
                gs["outcomes"][out_lbl] += 1

        for row in cur:
            id_val, ref_id, service, severity, message, _ts, seq = row
            if id_val != cur_id:
                if cur_id is not None:
                    _flush(refs, svcs, outcomes, id_has_failure)
                cur_id = id_val
                id_count += 1
                refs = set()
                svcs = {}
                outcomes = set()
                id_has_failure = False
            refs.add(ref_id)
            if service and service not in svcs and len(svcs) < 16:
                svcs[service] = seq
            err_code, exc_type = cluster_meta.get(ref_id, (None, None))
            is_fail, out_lbl = classify_event_outcome(
                severity, message, error_code=err_code, exception_type=exc_type
            )
            if is_fail:
                id_has_failure = True
                if out_lbl and len(outcomes) < 5:
                    outcomes.add(out_lbl)
        if cur_id is not None:
            _flush(refs, svcs, outcomes, id_has_failure)

        total_unique_ids[kind] = id_count
        if kind == "request_id":
            total_unique_requests = id_count

    for (ra, rb, kind), cnt in pair_counts.items():
        graph.add_cluster_edge(
            ra,
            rb,
            shared_count=cnt,
            id_kind=kind,
            outcomes=sorted(pair_outcomes.get((ra, rb), set())),
        )

    relationships: list[dict[str, Any]] = []
    sorted_groups = sorted(
        group_stats.items(),
        key=lambda kv: (-kv[1]["shared_count"], kv[0][2], kv[0][0]),
    )
    for idx, ((s_refs, ordered_svcs, kind), gs) in enumerate(
        sorted_groups[:max_relationships], start=1
    ):
        top_outcome = gs["outcomes"].most_common(1)[0][0] if gs["outcomes"] else None
        relationships.append(
            {
                "rel_id": f"R{idx:03d}",
                "id_kind": kind,
                "service_flow": list(ordered_svcs),
                "related_events": list(s_refs),
                "shared_count": gs["shared_count"],
                "observed_outcome": top_outcome,
                "relationship_note": (
                    "Observed via shared identifier; sequence reflects timestamp/log ordering "
                    "only and does not infer causal parent-child dependency."
                ),
            }
        )

    return {
        "relationships": relationships,
        "unique_failed_requests": unique_failed_requests,
        "unique_failed_traces": unique_failed_traces,
        "total_unique_requests": total_unique_requests,
        "total_unique_ids": total_unique_ids,
        "degree_by_ref": graph.degree_map(),
        "overflow_truncated": truncated,
        "mode": "sqlite_indexed",
    }
