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


def _render_temporal_lines(temporal: dict[str, object]) -> list[str]:
    out: list[str] = []
    win = temporal.get("window_label")
    if win:
        out.append(f"  Window: {win}")
    peak_win = temporal.get("peak_window_label")
    peak_cnt = temporal.get("peak_count")
    conc = temporal.get("concentration_pct")
    if peak_win:
        out.append(f"  Peak: {peak_win} | PeakCount: {peak_cnt} | Concentration: {conc}%")
    b_lbl = temporal.get("bucket_label")
    timeline = temporal.get("timeline")
    if b_lbl and isinstance(timeline, list) and timeline:
        # Cap rendered timeline length concisely to stay token-efficient.
        tl_str = ",".join(str(x) for x in timeline[:24])
        suffix = ",..." if len(timeline) > 24 else ""
        out.append(f"  BucketSize: {b_lbl} | Timeline: [{tl_str}{suffix}]")
    missing = temporal.get("missing_timestamp_count")
    if isinstance(missing, int) and missing > 0:
        out.append(f"  MissingTimestamps: {missing}")
    return out


def _render_cluster_llm(c: EventCluster, include_samples: bool) -> str:
    lines: list[str] = []
    header_tags: list[str] = []
    if c.exception_type:
        header_tags.append(c.exception_type)
    if c.error_code:
        header_tags.append(c.error_code)
    if c.config_change_hint:
        header_tags.append("CONFIG_CHANGE")
    if c.has_recovery_event:
        header_tags.append("RECOVERY_EVENT")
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
        if include_samples and c.sample_stack_traces and c.stack_summary is None:
            st_lines = [ln for ln in c.sample_stack_traces[0].splitlines() if ln.strip()]
            preview = " | ".join(st_lines[:3])
            if len(st_lines) > 3:
                preview += f" ... (+{len(st_lines) - 3} lines)"
            lines.append(f"  TracePreview: {preview[:260]}")

    if c.detail_level >= DetailLevel.L4_DETAILED_CONTEXT:
        if c.temporal:
            lines.extend(_render_temporal_lines(c.temporal))
        if c.stack_summary:
            ss = c.stack_summary
            app_frames = ", ".join(ss.get("application_frames", [])[:2])
            lines.append(
                f"  Stack [{ss.get('stack_id')}]: {ss.get('root_exception')} "
                f"occ={ss.get('occurrences')} unique={ss.get('unique_traces')} "
                f"common_frames={ss.get('common_frames')} app={app_frames or '-'}"
            )

    return "\n".join(lines)


def _render_phase2_sections(payload: CompressionPayload) -> list[str]:
    lines: list[str] = []

    if payload.unique_failed_requests is not None:
        denom = payload.total_unique_requests
        if denom and denom > 0:
            rate = (payload.unique_failed_requests / denom) * 100.0
            lines.append(
                f"UniqueFailedRequests: {payload.unique_failed_requests} / {denom} ({rate:.2f}%)"
            )
        else:
            lines.append(f"UniqueFailedRequests: {payload.unique_failed_requests}")

    if payload.recovery:
        rec = payload.recovery
        lines.append(
            f"RecoveryState: {rec.get('state')} "
            f"(residual={rec.get('residual_failures', 0)}, "
            f"coverage={rec.get('coverage_observed', False)})"
        )

    if payload.anomalies:
        lines.append("")
        lines.append("## Statistical Anomalies")
        for a in payload.anomalies[:8]:
            parts = [f"[{a['anomaly_id']}] {a['title']}"]
            if a.get("template"):
                parts.append(f"Template={a['template']}")
            if a.get("baseline"):
                parts.append(f"Baseline={a['baseline']}")
            if a.get("observed"):
                parts.append(f"Observed={a['observed']}")
            if a.get("increase"):
                parts.append(f"Increase={a['increase']}")
            if a.get("window"):
                parts.append(f"Window={a['window']}")
            if a.get("evidence_refs"):
                parts.append(f"Evidence={','.join(a['evidence_refs'])}")
            lines.append(" | ".join(parts))

    if payload.config_changes:
        lines.append("")
        lines.append("## Configuration Changes")
        for ch in payload.config_changes[:8]:
            detail = ch.get("parameter") or ch.get("change_kind")
            diff = (
                f"{ch['before']} -> {ch['after']}"
                if ch.get("before") is not None and ch.get("after") is not None
                else ch.get("summary", "")[:90]
            )
            line = (
                f"[{ch['change_id']}] {detail}: {diff} | "
                f"Time={ch.get('time_hms') or ch.get('timestamp') or 'unknown'} | "
                f"Ref={ch.get('evidence_ref')}"
            )
            if ch.get("associated_anomaly"):
                line += (
                    f" | AssociatedAnomaly={ch['associated_anomaly']} "
                    f"Delta={ch.get('time_delta_s')}s "
                    f"Relationship=Temporal correlation Causality=Unverified"
                )
            lines.append(line)

    if payload.relationships:
        lines.append("")
        lines.append("## Identifier Correlations")
        for r in payload.relationships[:8]:
            flow = " -> ".join(r["service_flow"]) if r.get("service_flow") else "-"
            outcome = f" | Outcome={r['observed_outcome']}" if r.get("observed_outcome") else ""
            lines.append(
                f"[{r['rel_id']}] {flow} | Related={','.join(r['related_events'])} | "
                f"Shared({r['id_kind']})={r['shared_count']}{outcome}"
            )

    if payload.stack_summaries:
        lines.append("")
        lines.append("## Folded Stack Traces")
        for ss in payload.stack_summaries[:6]:
            app = ",".join(ss.get("application_frames", [])[:2]) or "-"
            lines.append(
                f"[{ss['stack_id']}] {ss['root_exception']} | "
                f"Occurrences={ss['occurrences']} | UniqueTraces={ss['unique_traces']} | "
                f"CommonFrames={ss['common_frames']} | AppFrame={app} | "
                f"Evidence={ss['evidence_ref']}"
            )

    return lines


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

    p2_lines = _render_phase2_sections(payload)
    if p2_lines:
        lines.append("")
        lines.extend(p2_lines)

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

    p2_lines = _render_phase2_sections(payload)
    if p2_lines:
        lines.append("-" * 60)
        lines.extend(p2_lines)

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
