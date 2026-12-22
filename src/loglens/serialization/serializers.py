"""Output serializers for LLM-optimized text, human-readable text, and JSON."""

from __future__ import annotations

import json

from loglens.config import OutputFormat
from loglens.models import CompressionPayload, DetailLevel, EventCluster, ParameterSummary


def _fmt_num(val: float) -> str:
    if val == int(val):
        return str(int(val))
    return f"{val:.2f}".rstrip("0").rstrip(".")


def _fmt_param(p: ParameterSummary) -> str:
    unit = p.unit or ""
    if p.numeric is not None:
        base = (
            f"{p.name}: min={_fmt_num(p.numeric.min)}{unit}, "
            f"max={_fmt_num(p.numeric.max)}{unit}, "
            f"avg={_fmt_num(p.numeric.avg)}{unit}"
        )
        if p.numeric.p95 is not None and p.numeric.count >= 5:
            base += f", p95={_fmt_num(p.numeric.p95)}{unit}"
        return base
    if p.category == "configuration" and p.top_values:
        vals = ", ".join(f"{v}({c})" for v, c in p.top_values[:4])
        changed = " [CHANGED]" if p.has_changes else ""
        return f"{p.name}{changed}: {vals}"
    if p.top_values:
        vals = ", ".join(f"{v}" if c == 1 else f"{v}({c})" for v, c in p.top_values[:4])
        suffix = f" (+{p.distinct_count - 4} more)" if p.distinct_count > 4 else ""
        return f"{p.name} ({p.category}): {vals}{suffix}"
    return f"{p.name} ({p.category}): distinct={p.distinct_count}"


def _fmt_time_range(start: str | None, end: str | None) -> str:
    if start and end:
        return start if start == end else f"{start} .. {end}"
    return start or end or "unavailable"


def _fmt_severity(severity_counts: dict[str, int]) -> str:
    if not severity_counts:
        return "UNKNOWN"
    return ",".join(
        f"{k}:{v}" if len(severity_counts) > 1 else k for k, v in severity_counts.items()
    )


def _render_cluster_llm(c: EventCluster, include_samples: bool) -> str:
    lines: list[str] = []
    header_tags: list[str] = []
    if c.exception_type:
        header_tags.append(c.exception_type)
    if c.error_code:
        header_tags.append(c.error_code)
    if c.config_change_hint:
        header_tags.append("CONFIG_CHANGE")
    if c.has_stack_trace:
        header_tags.append("STACKTRACE")
    tag_str = f" [{' | '.join(header_tags)}]" if header_tags else ""

    if c.detail_level <= DetailLevel.L1_REF_COUNT:
        return (
            f"[{c.ref_id}] ({c.count}x, {_fmt_severity(c.severity_counts)}) {c.template}{tag_str}"
        )

    lines.append(f"[{c.ref_id}] {c.template}{tag_str}")
    lines.append(
        f"  Count: {c.count} | Severity: {_fmt_severity(c.severity_counts)} "
        f"| Time: {_fmt_time_range(c.first_seen, c.last_seen)}"
    )
    scope_parts: list[str] = []
    if c.services:
        scope_parts.append(f"services={','.join(c.services[:5])}")
    if c.namespaces:
        scope_parts.append(f"ns={','.join(c.namespaces[:3])}")
    if c.pods:
        scope_parts.append(f"pods={','.join(c.pods[:4])}")
    if c.hosts and not c.pods:
        scope_parts.append(f"hosts={','.join(c.hosts[:4])}")
    if scope_parts:
        lines.append(f"  Scope: {' | '.join(scope_parts)}")

    if c.detail_level >= DetailLevel.L3_SAMPLES_AND_STATS:
        if c.parameters:
            for p in c.parameters[:5]:
                lines.append(f"  Param {_fmt_param(p)}")
        if c.request_ids_sample:
            lines.append(f"  Requests: {', '.join(c.request_ids_sample[:4])}")
        if c.trace_ids_sample:
            lines.append(f"  Traces: {', '.join(c.trace_ids_sample[:3])}")
        if include_samples and c.sample_messages:
            sample = c.sample_messages[0].replace("\n", " ")[:220]
            if sample != c.template:
                lines.append(f"  Sample: {sample}")
        if include_samples and c.sample_stack_traces:
            st_lines = [ln for ln in c.sample_stack_traces[0].splitlines() if ln.strip()]
            preview = " | ".join(st_lines[:3])
            if len(st_lines) > 3:
                preview += f" ... (+{len(st_lines) - 3} lines)"
            lines.append(f"  TracePreview: {preview[:260]}")

    return "\n".join(lines)


def serialize_llm(payload: CompressionPayload, include_samples: bool = True) -> str:
    """Serialize into concise LLM-optimized structured text."""
    m = payload.metadata
    tok_mode = "exact" if m.tokenizer.is_exact else "approx"
    lines = [
        f"# LogLens Summary (session={m.session_id})",
        (
            f"Source: {m.source_label} ({m.source_type}) "
            f"| Time: {_fmt_time_range(m.time_range_start, m.time_range_end)}"
        ),
        (
            f"Events: {m.original_event_count} | Templates: {m.unique_template_count} "
            f"(shown={m.included_template_count}, omitted_templates={m.omitted_template_count}, "
            f"omitted_events={m.omitted_event_count})"
        ),
        (
            f"Tokens ({m.tokenizer.name}, {tok_mode}): {m.original_token_count} -> "
            f"{m.compressed_token_count} (ratio={m.compression_ratio:.2f}x, "
            f"reduction={m.token_reduction_pct:.1f}%, budget={m.token_budget})"
        ),
    ]
    if m.redaction_enabled:
        lines.append(f"Redaction: enabled (matches={m.redacted_matches})")
    if m.warnings:
        lines.append(f"Warnings: {'; '.join(m.warnings)}")
    lines.append(f"EvidenceNote: {m.observed_facts_note}")
    lines.append(f"TokenizerNote: {m.tokenizer.note}")
    lines.append("")

    if payload.clusters:
        lines.append("## Observed Events")
        for cluster in payload.clusters:
            if cluster.detail_level == DetailLevel.L0_OMITTED:
                continue
            lines.append(_render_cluster_llm(cluster, include_samples=include_samples))

    if payload.omitted_refs:
        omitted_preview = ", ".join(f"{r}({cnt})" for r, cnt in payload.omitted_refs[:12])
        more = len(payload.omitted_refs) - 12
        if more > 0:
            omitted_preview += f", +{more} more"
        lines.append("")
        lines.append(f"Omitted (retrievable): {omitted_preview}")

    lines.append("")
    lines.append(payload.expand_hint.replace("<SESSION_ID>", m.session_id))
    return "\n".join(lines)


def serialize_text(payload: CompressionPayload, include_samples: bool = True) -> str:
    """Serialize into compact human-readable text."""
    m = payload.metadata
    tok_mode = "exact" if m.tokenizer.is_exact else "estimate"
    lines = [
        f"LogLens Analysis | Session: {m.session_id}",
        f"Source: {m.source_label} ({m.source_type})",
        f"Time range: {_fmt_time_range(m.time_range_start, m.time_range_end)}",
        (
            f"Counts: {m.original_event_count} events -> {m.unique_template_count} templates "
            f"({m.omitted_event_count} events omitted)"
        ),
        (
            f"Tokens: {m.original_token_count} -> {m.compressed_token_count} "
            f"({m.compression_ratio:.2f}x, -{m.token_reduction_pct:.1f}%) "
            f"[{m.tokenizer.name}, {tok_mode}, budget={m.token_budget}]"
        ),
    ]
    if m.warnings:
        lines.append(f"Warnings: {'; '.join(m.warnings)}")
    lines.append(f"Note: {m.observed_facts_note}")
    lines.append("-" * 60)

    for cluster in payload.clusters:
        if cluster.detail_level == DetailLevel.L0_OMITTED:
            continue
        lines.append(_render_cluster_llm(cluster, include_samples=include_samples))

    if payload.omitted_refs:
        omitted_str = ", ".join(f"{r} ({cnt}x)" for r, cnt in payload.omitted_refs[:10])
        if len(payload.omitted_refs) > 10:
            omitted_str += f", +{len(payload.omitted_refs) - 10} more"
        lines.append("-" * 60)
        lines.append(f"Omitted refs: {omitted_str}")

    lines.append(payload.expand_hint.replace("<SESSION_ID>", m.session_id))
    return "\n".join(lines)


def serialize_json(payload: CompressionPayload) -> str:
    """Serialize into deterministic machine-readable JSON."""
    data = payload.model_dump(mode="json")
    data["clusters"] = [
        c for c in data["clusters"] if c["detail_level"] != int(DetailLevel.L0_OMITTED)
    ]
    data["expand_hint"] = payload.expand_hint.replace("<SESSION_ID>", payload.metadata.session_id)
    return json.dumps(data, separators=(",", ":"), sort_keys=False)


def serialize_payload(
    payload: CompressionPayload,
    output_format: OutputFormat = "llm",
    include_samples: bool = True,
) -> str:
    """Dispatch payload serialization to the requested format."""
    if output_format == "json":
        return serialize_json(payload)
    if output_format == "text":
        return serialize_text(payload, include_samples=include_samples)
    return serialize_llm(payload, include_samples=include_samples)
