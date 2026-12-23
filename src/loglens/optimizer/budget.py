"""Replaceable token budget optimizer interface and Phase 1 deterministic allocator."""

from __future__ import annotations

from abc import ABC, abstractmethod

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
    ) -> tuple[CompressionPayload, str]:
        """Select detail levels and return `(final_payload, serialized_output)`."""


def score_cluster_priority(cluster: EventCluster) -> tuple[float, int, str]:
    """Deterministic diagnostic priority score.

    Does NOT discard events solely because severity is INFO or DEBUG:
    configuration changes, rare/novel templates, exceptions, and stack traces
    are all boosted.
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
        # Preserve config changes regardless of INFO/DEBUG severity.
        score += 65.0
    if any(p.has_changes for p in cluster.parameters):
        score += 30.0
    if warn_cnt:
        score += 30.0

    # Rare events can be high-signal (e.g., startup config, migration, one-off warning).
    if cluster.count == 1:
        score += 22.0
    elif cluster.count <= 3:
        score += 14.0

    # Moderate boost for multi-service impact.
    if len(cluster.services) >= 2:
        score += min(20.0, len(cluster.services) * 4.0)

    # Slight log-frequency term so dominant patterns stay visible.
    import math

    score += min(15.0, math.log10(max(1, cluster.count)) * 5.0)

    # Tie-break deterministically by first_seen (earlier first) then ref_id.
    return (score, cluster.count, cluster.ref_id)


def _compute_ratio(original_tokens: int, compressed_tokens: int) -> tuple[float, float]:
    if original_tokens <= 0 or compressed_tokens <= 0:
        return (1.0 if original_tokens == compressed_tokens else 0.0), 0.0
    ratio = round(original_tokens / compressed_tokens, 2)
    reduction = round((1.0 - (compressed_tokens / original_tokens)) * 100.0, 1)
    return ratio, reduction


class DeterministicBudgetOptimizer(BudgetOptimizer):
    """Phase 1 deterministic multi-resolution budget optimizer (L0-L3)."""

    def _build_payload(
        self,
        base_metadata: CompressionMetadata,
        clusters: list[EventCluster],
        output_format: OutputFormat,
        tokenizer: Tokenizer,
        include_samples: bool,
        token_budget: int,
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
        payload = CompressionPayload(
            metadata=meta,
            clusters=clusters,
            omitted_refs=[(c.ref_id, c.count) for c in omitted],
        )

        # Fixed-point pass so the embedded token count/ratio matches actual serialized text.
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

    def optimize(
        self,
        metadata: CompressionMetadata,
        clusters: list[EventCluster],
        token_budget: int,
        tokenizer: Tokenizer,
        output_format: OutputFormat,
        include_samples: bool = True,
    ) -> tuple[CompressionPayload, str]:
        # Order clusters deterministically by priority descending, then ref_id ascending.
        ranked = sorted(
            [c.model_copy() for c in clusters],
            key=lambda c: (-score_cluster_priority(c)[0], c.first_seen or "", c.ref_id),
        )

        # 1. Verify mandatory metadata fits within token_budget.
        empty_clusters = [
            c.model_copy(update={"detail_level": DetailLevel.L0_OMITTED}) for c in ranked
        ]
        _min_payload, _min_text, min_tokens = self._build_payload(
            metadata, empty_clusters, output_format, tokenizer, include_samples, token_budget
        )
        if min_tokens > token_budget:
            raise BudgetTooSmallError(
                requested_budget=token_budget,
                minimum_required=min_tokens,
                tokenizer_name=tokenizer.name,
            )

        # 2. Try full L3 detail for all clusters first.
        for c in ranked:
            c.detail_level = DetailLevel.L3_SAMPLES_AND_STATS

        payload, text, tokens = self._build_payload(
            metadata, ranked, output_format, tokenizer, include_samples, token_budget
        )
        if tokens <= token_budget:
            return payload, text

        # 3. Gracefully downgrade lowest-priority clusters L3 -> L2 -> L1 -> L0
        # using binary search within each tier so high-cardinality logs stay fast.
        n = len(ranked)
        for target_level in (
            DetailLevel.L2_TEMPLATE_SUMMARY,
            DetailLevel.L1_REF_COUNT,
            DetailLevel.L0_OMITTED,
        ):
            prev_level = DetailLevel(target_level + 1)

            def _apply_downgrades(
                k: int, _tgt: DetailLevel = target_level, _prv: DetailLevel = prev_level
            ) -> tuple[CompressionPayload, str, int]:
                for i in range(n):
                    ranked[i].detail_level = _tgt if i >= n - k else _prv
                return self._build_payload(
                    metadata, ranked, output_format, tokenizer, include_samples, token_budget
                )

            # First check if downgrading all K=n clusters to target_level fits.
            full_payload, full_text, full_tokens = _apply_downgrades(n)
            if full_tokens > token_budget:
                # Still over budget even with all clusters at target_level; continue to next tier.
                payload, text, tokens = full_payload, full_text, full_tokens
                continue

            # Binary search smallest k in [1, n] that fits within token_budget.
            lo, hi = 1, n
            best_payload, best_text, _ = full_payload, full_text, full_tokens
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
