"""Evidence-aware token budget optimizer supporting progressive L0-L5 representations."""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from typing import Any

from loglens.config import OutputFormat
from loglens.exceptions import BudgetTooSmallError
from loglens.models import CompressionMetadata, CompressionPayload, DetailLevel, EventCluster
from loglens.serialization import serialize_payload
from loglens.tokenizers import Tokenizer


class BudgetOptimizer(ABC):
    """Abstract interface for adaptive detail-level selection under a token budget."""

    @abstractmethod
    def optimize(
        self,
        metadata: CompressionMetadata,
        clusters: list[EventCluster],
        token_budget: int,
        tokenizer: Tokenizer,
        output_format: OutputFormat,
        include_samples: bool = True,
        *,
        extra_sections: dict[str, Any] | None = None,
    ) -> tuple[CompressionPayload, str]:
        """Select detail levels and return `(final_payload, serialized_output)`."""


def score_cluster_priority(cluster: EventCluster) -> tuple[float, int, str]:
    """Deterministic diagnostic priority score.

    Considers:
    - Statistical anomaly strength
    - Configuration changes
    - Rare critical exceptions
    - Cross-service relationships & correlation graph degree
    - Temporal concentration (burstiness)
    - Recovery / mitigation events
    - Severity (without discarding INFO/DEBUG config or recovery clues)
    - Dampened log frequency (prevents repetitive high-volume spam from dominating)
    """
    score = 0.0
    fatal_cnt = cluster.severity_counts.get("FATAL", 0)
    err_cnt = cluster.severity_counts.get("ERROR", 0)
    warn_cnt = cluster.severity_counts.get("WARN", 0)

    if fatal_cnt:
        score += 100.0
    if err_cnt:
        score += 70.0
    if cluster.exception_type:
        score += 35.0
    if cluster.error_code:
        score += 25.0
    if cluster.has_stack_trace:
        score += 20.0
    if cluster.config_change_hint:
        score += 65.0
    if cluster.has_recovery_event:
        score += 50.0
    if any(p.has_changes for p in cluster.parameters):
        score += 30.0
    if warn_cnt:
        score += 30.0

    # Anomaly strength signal (0..100).
    if cluster.anomaly_score > 0:
        score += min(90.0, cluster.anomaly_score * 0.9)

    # Cross-service and correlation graph degree signals.
    if len(cluster.services) >= 2:
        score += min(24.0, len(cluster.services) * 5.0)
    if cluster.correlation_degree > 0:
        score += min(30.0, cluster.correlation_degree * 7.5)

    # Temporal concentration boost for bursty incident templates.
    if cluster.temporal:
        conc = float(cluster.temporal.get("concentration_pct") or 0.0)
        if conc >= 50.0:
            score += min(35.0, conc * 0.35)

    # Rare events can be high-signal (startup config, migration, one-off critical exception).
    if cluster.count == 1:
        score += 22.0
    elif cluster.count <= 3:
        score += 14.0

    # Dampened log frequency so high-volume repetitive events do not crowd out evidence.
    score += min(12.0, math.log10(max(1, cluster.count)) * 4.0)

    return (score, cluster.count, cluster.ref_id)


def _compute_ratio(original_tokens: int, compressed_tokens: int) -> tuple[float, float]:
    if original_tokens <= 0 or compressed_tokens <= 0:
        return (1.0 if original_tokens == compressed_tokens else 0.0), 0.0
    ratio = round(original_tokens / compressed_tokens, 2)
    reduction = round((1.0 - (compressed_tokens / original_tokens)) * 100.0, 1)
    return ratio, reduction


def _level_value_multiplier(level: DetailLevel) -> float:
    return {
        DetailLevel.L0_OMITTED: 0.0,
        DetailLevel.L1_REF_COUNT: 0.42,
        DetailLevel.L2_TEMPLATE_SUMMARY: 0.65,
        DetailLevel.L3_SAMPLES_AND_STATS: 0.85,
        DetailLevel.L4_DETAILED_CONTEXT: 1.0,
        DetailLevel.L5_FULL_ORIGINAL: 1.0,
    }.get(level, 0.0)


class DeterministicBudgetOptimizer(BudgetOptimizer):
    """Deterministic multi-resolution optimizer (L0-L4 in summary, L5 via expand).

    Uses marginal diagnostic value per token when Phase 2 signals are present,
    with binary-search downgrade fallback ensuring strict token-budget compliance.
    """

    def _build_payload(
        self,
        base_metadata: CompressionMetadata,
        clusters: list[EventCluster],
        output_format: OutputFormat,
        tokenizer: Tokenizer,
        include_samples: bool,
        token_budget: int,
        extra_sections: dict[str, Any] | None = None,
    ) -> tuple[CompressionPayload, str, int]:
        included = [c for c in clusters if c.detail_level > DetailLevel.L0_OMITTED]
        omitted = [c for c in clusters if c.detail_level == DetailLevel.L0_OMITTED]
        omitted_events = sum(c.count for c in omitted)

        meta = base_metadata.model_copy(
            update={
                "included_template_count": len(included),
                "omitted_template_count": len(omitted),
                "omitted_event_count": omitted_events,
                "token_budget": token_budget,
            }
        )
        sec = extra_sections or {}
        payload = CompressionPayload(
            metadata=meta,
            clusters=clusters,
            omitted_refs=[(c.ref_id, c.count) for c in omitted],
            relationships=sec.get("relationships", []),
            anomalies=sec.get("anomalies", []),
            config_changes=sec.get("config_changes", []),
            stack_summaries=sec.get("stack_summaries", []),
            recovery=sec.get("recovery"),
            unique_failed_requests=sec.get("unique_failed_requests"),
            total_unique_requests=sec.get("total_unique_requests"),
            baseline_info=sec.get("baseline_info"),
        )

        text = serialize_payload(
            payload, output_format=output_format, include_samples=include_samples
        )
        actual_tokens = tokenizer.count(text)
        for _ in range(3):
            ratio, reduction = _compute_ratio(meta.original_token_count, actual_tokens)
            payload.metadata.compressed_token_count = actual_tokens
            payload.metadata.compression_ratio = ratio
            payload.metadata.token_reduction_pct = reduction
            text = serialize_payload(
                payload, output_format=output_format, include_samples=include_samples
            )
            recounted = tokenizer.count(text)
            if recounted == actual_tokens:
                break
            actual_tokens = recounted
        return payload, text, actual_tokens

    def _estimate_cluster_level_tokens(
        self,
        cluster: EventCluster,
        level: DetailLevel,
        tokenizer: Tokenizer,
        include_samples: bool,
    ) -> int:
        from loglens.serialization.serializers import _render_cluster_llm

        if level == DetailLevel.L0_OMITTED:
            return 0
        tmp = cluster.model_copy(update={"detail_level": level})
        rendered = _render_cluster_llm(tmp, include_samples=include_samples)
        return max(1, tokenizer.count(rendered + "\n"))

    def optimize(
        self,
        metadata: CompressionMetadata,
        clusters: list[EventCluster],
        token_budget: int,
        tokenizer: Tokenizer,
        output_format: OutputFormat,
        include_samples: bool = True,
        *,
        extra_sections: dict[str, Any] | None = None,
    ) -> tuple[CompressionPayload, str]:
        scores = {c.ref_id: score_cluster_priority(c)[0] for c in clusters}
        ranked = sorted(
            [c.model_copy() for c in clusters],
            key=lambda c: (-scores[c.ref_id], c.first_seen or "", c.ref_id),
        )
        has_l4_data = any(c.temporal is not None or c.stack_summary is not None for c in ranked)
        max_level = (
            DetailLevel.L4_DETAILED_CONTEXT if has_l4_data else DetailLevel.L3_SAMPLES_AND_STATS
        )

        # 1. Verify mandatory metadata (plus any compact insight sections) fits.
        empty_clusters = [
            c.model_copy(update={"detail_level": DetailLevel.L0_OMITTED}) for c in ranked
        ]
        _min_payload, _min_text, min_tokens = self._build_payload(
            metadata,
            empty_clusters,
            output_format,
            tokenizer,
            include_samples,
            token_budget,
            extra_sections=extra_sections,
        )
        # If extra summary sections push minimal output over budget, gracefully trim
        # non-mandatory insight sections before raising BudgetTooSmallError.
        trimmed_sections = dict(extra_sections) if extra_sections else None
        if min_tokens > token_budget and trimmed_sections:
            for drop_key in (
                "stack_summaries",
                "relationships",
                "config_changes",
                "anomalies",
                "recovery",
            ):
                if trimmed_sections.get(drop_key):
                    trimmed_sections[drop_key] = [] if drop_key != "recovery" else None
                    _min_payload, _min_text, min_tokens = self._build_payload(
                        metadata,
                        empty_clusters,
                        output_format,
                        tokenizer,
                        include_samples,
                        token_budget,
                        extra_sections=trimmed_sections,
                    )
                    if min_tokens <= token_budget:
                        break

        if min_tokens > token_budget:
            raise BudgetTooSmallError(
                requested_budget=token_budget,
                minimum_required=min_tokens,
                tokenizer_name=tokenizer.name,
            )

        # 2. Try max detail level for all clusters first.
        for c in ranked:
            c.detail_level = max_level

        payload, text, tokens = self._build_payload(
            metadata,
            ranked,
            output_format,
            tokenizer,
            include_samples,
            token_budget,
            extra_sections=trimmed_sections,
        )
        if tokens <= token_budget:
            return payload, text

        # 3. For Phase 2 evidence-aware mode, allocate detail by marginal value per token
        #    starting from L0 and greedily upgrading highest value/token steps.
        if has_l4_data and len(ranked) <= 200:
            for c in ranked:
                c.detail_level = DetailLevel.L0_OMITTED
            remaining = token_budget - min_tokens
            # Precompute incremental token cost per (cluster_idx, target_level).
            cost_cache: dict[tuple[int, DetailLevel], int] = {}
            for idx, c in enumerate(ranked):
                prev_cost = 0
                for lvl in (
                    DetailLevel.L1_REF_COUNT,
                    DetailLevel.L2_TEMPLATE_SUMMARY,
                    DetailLevel.L3_SAMPLES_AND_STATS,
                    DetailLevel.L4_DETAILED_CONTEXT,
                ):
                    est = self._estimate_cluster_level_tokens(c, lvl, tokenizer, include_samples)
                    cost_cache[(idx, lvl)] = max(1, est - prev_cost)
                    prev_cost = max(prev_cost, est)

            # Build candidate upgrades ordered by marginal diagnostic value per token.
            order_levels = (
                DetailLevel.L1_REF_COUNT,
                DetailLevel.L2_TEMPLATE_SUMMARY,
                DetailLevel.L3_SAMPLES_AND_STATS,
                DetailLevel.L4_DETAILED_CONTEXT,
            )
            # First pass: maximize template coverage at L1 for high-priority clusters.
            est_used = 0
            for idx, c in enumerate(ranked):
                cost = cost_cache[(idx, DetailLevel.L1_REF_COUNT)]
                if est_used + cost <= remaining:
                    c.detail_level = DetailLevel.L1_REF_COUNT
                    est_used += cost

            # Subsequent upgrades: greedy marginal diagnostic value per token.
            candidates: list[tuple[float, float, int, DetailLevel, int]] = []
            for idx, c in enumerate(ranked):
                if c.detail_level == DetailLevel.L0_OMITTED:
                    continue
                val = max(1.0, scores[c.ref_id])
                prev_m = _level_value_multiplier(DetailLevel.L1_REF_COUNT)
                for lvl in order_levels[1:]:
                    cur_m = _level_value_multiplier(lvl)
                    cost = cost_cache[(idx, lvl)]
                    # Penalize upgrading pure noise templates beyond L2 slightly.
                    gain = val * (cur_m - prev_m)
                    density = gain / max(1, cost)
                    candidates.append((-density, -val, idx, lvl, cost))
                    prev_m = cur_m
            candidates.sort()

            for _neg_d, _neg_v, idx, lvl, cost in candidates:
                c = ranked[idx]
                if int(c.detail_level) != int(lvl) - 1:
                    continue
                if est_used + cost <= remaining:
                    c.detail_level = lvl
                    est_used += cost

            # Verify strictly against exact final serialized output (trim if rounding overflowed).
            payload, text, tokens = self._build_payload(
                metadata,
                ranked,
                output_format,
                tokenizer,
                include_samples,
                token_budget,
                extra_sections=trimmed_sections,
            )
            if tokens <= token_budget:
                return payload, text

        # 4. Exact binary-search downgrade safety pass across tiers (L4 -> L3 -> L2 -> L1 -> L0).
        n = len(ranked)
        tiers = (
            (
                DetailLevel.L3_SAMPLES_AND_STATS,
                DetailLevel.L2_TEMPLATE_SUMMARY,
                DetailLevel.L1_REF_COUNT,
                DetailLevel.L0_OMITTED,
            )
            if has_l4_data
            else (
                DetailLevel.L2_TEMPLATE_SUMMARY,
                DetailLevel.L1_REF_COUNT,
                DetailLevel.L0_OMITTED,
            )
        )
        for target_level in tiers:
            # Capture current state as upper tier for clusters above target_level.
            saved = [c.detail_level for c in ranked]

            def _apply_downgrades(
                k: int,
                _tgt: DetailLevel = target_level,
                _saved: list[DetailLevel] = saved,
            ) -> tuple[CompressionPayload, str, int]:
                for i in range(n):
                    if i >= n - k and _saved[i] > _tgt:
                        ranked[i].detail_level = _tgt
                    else:
                        ranked[i].detail_level = _saved[i]
                return self._build_payload(
                    metadata,
                    ranked,
                    output_format,
                    tokenizer,
                    include_samples,
                    token_budget,
                    extra_sections=trimmed_sections,
                )

            full_payload, full_text, full_tokens = _apply_downgrades(n)
            if full_tokens > token_budget:
                payload, text, tokens = full_payload, full_text, full_tokens
                continue

            lo, hi = 1, n
            best_payload, best_text = full_payload, full_text
            while lo <= hi:
                mid = (lo + hi) // 2
                cand_payload, cand_text, cand_tokens = _apply_downgrades(mid)
                if cand_tokens <= token_budget:
                    best_payload, best_text = cand_payload, cand_text
                    hi = mid - 1
                else:
                    lo = mid + 1
            return best_payload, best_text

        if tokens > token_budget:
            raise BudgetTooSmallError(
                requested_budget=token_budget,
                minimum_required=tokens,
                tokenizer_name=tokenizer.name,
            )
        return payload, text
