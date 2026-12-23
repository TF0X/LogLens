"""Typer CLI for LogLens.

All diagnostics, warnings, and errors are written to stderr so stdout remains
clean for machine-readable output and AI-agent piping.
"""

from __future__ import annotations

import json
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Literal

import typer

from loglens.config import (
    AnomalyConfig,
    CorrelationConfig,
    EvidenceStoreConfig,
    LogLensConfig,
    OutputFormat,
    PerformanceConfig,
    RedactionConfig,
    StackTraceConfig,
    TemporalConfig,
    TokenizerName,
)
from loglens.evidence import EvidenceStore
from loglens.exceptions import LogLensError
from loglens.pipeline import CompressionPipeline

app = typer.Typer(
    name="loglens",
    help="Deterministic, token-efficient log compression engine for AI agents.",
    no_args_is_help=True,
)


def _err(message: str) -> None:
    typer.echo(message, err=True)


def _parse_workers(raw: str) -> int | Literal["auto"]:
    cleaned = raw.strip().lower()
    if cleaned == "auto":
        return "auto"
    try:
        val = int(cleaned)
    except ValueError as exc:
        raise typer.BadParameter("Expected a positive integer or 'auto'.") from exc
    if val < 1:
        raise typer.BadParameter("Worker count must be >= 1 or 'auto'.")
    return val


@app.command()
def analyze(
    source: str = typer.Argument(..., help="Log file path, or '-' to read from stdin."),
    budget: int = typer.Option(4096, "--budget", "-b", min=1, help="Target token budget."),
    tokenizer: TokenizerName = typer.Option(
        "o200k_base",
        "--tokenizer",
        "-t",
        help="Tokenizer: o200k_base, cl100k_base, or approx.",
    ),
    output_format: OutputFormat = typer.Option(
        "llm",
        "--format",
        "-f",
        help="Output format: llm, text, or json.",
    ),
    workers: str = typer.Option(
        "1",
        "--workers",
        "-w",
        help="Worker processes: positive integer or 'auto'.",
    ),
    batch_size: int = typer.Option(
        5000,
        "--batch-size",
        min=100,
        max=200_000,
        help="Raw log records per processing batch.",
    ),
    memory_limit: int = typer.Option(
        512,
        "--memory-limit",
        min=64,
        max=65_536,
        help="Best-effort target memory budget in MiB (bounds queues, caches, and SQLite buffer).",
    ),
    max_in_flight: int | None = typer.Option(
        None,
        "--max-in-flight",
        min=1,
        max=64,
        help="Max in-flight batches queued for workers (auto-tuned from memory limit if omitted).",
    ),
    db_batch_size: int = typer.Option(
        5000,
        "--db-batch-size",
        min=1,
        max=100_000,
        help="Events per SQLite transaction batch.",
    ),
    no_writer_thread: bool = typer.Option(
        False,
        "--no-writer-thread",
        help="Disable dedicated background SQLite writer thread.",
    ),
    temporal: bool = typer.Option(
        False,
        "--temporal",
        help="Enable per-template temporal histograms, burst detection, and recovery analysis.",
    ),
    correlate: bool = typer.Option(
        False,
        "--correlate",
        help="Enable cross-template identifier correlation, config links, and request dedup.",
    ),
    anomalies: bool = typer.Option(
        False,
        "--anomalies",
        help="Enable deterministic statistical anomaly detection (MAD/IQR/rate-of-change).",
    ),
    stacktraces: bool = typer.Option(
        False,
        "--stacktraces",
        help="Enable Python/Java stack trace fingerprinting and frame folding.",
    ),
    baseline: Path | None = typer.Option(
        None,
        "--baseline",
        help="Baseline log file for statistical anomaly detection.",
    ),
    session_id: str | None = typer.Option(
        None,
        "--session-id",
        help="Optional explicit session ID (defaults to deterministic digest ID).",
    ),
    db_path: Path | None = typer.Option(
        None,
        "--db-path",
        help="Override SQLite evidence store path.",
    ),
    no_redact: bool = typer.Option(
        False,
        "--no-redact",
        help="Disable secret/PII redaction (not recommended).",
    ),
    redact_emails: bool = typer.Option(
        False,
        "--redact-emails",
        help="Also redact email addresses.",
    ),
    redact_ips: bool = typer.Option(
        False,
        "--redact-ips",
        help="Also redact IPv4 addresses.",
    ),
    no_persist: bool = typer.Option(
        False,
        "--no-persist",
        help="Do not persist session metadata or evidence index.",
    ),
    store_raw: bool = typer.Option(
        False,
        "--store-raw",
        help="Also store redacted raw lines in SQLite for file inputs.",
    ),
) -> None:
    """Compress a log file or stdin stream under a configurable token budget."""
    parsed_workers = _parse_workers(workers)
    enable_anomalies = anomalies or (baseline is not None)
    cfg = LogLensConfig(
        token_budget=budget,
        tokenizer=tokenizer,
        output_format=output_format,
        session_id=session_id,
        persist_session=not no_persist,
        redaction=RedactionConfig(
            enabled=not no_redact,
            redact_emails=redact_emails,
            redact_ips=redact_ips,
        ),
        evidence=EvidenceStoreConfig(
            db_path=db_path,
            batch_size=db_batch_size,
            store_raw_for_files=store_raw,
            use_writer_thread=not no_writer_thread,
        ),
        performance=PerformanceConfig(
            workers=parsed_workers,
            batch_size=batch_size,
            memory_limit_mib=memory_limit,
            max_in_flight_batches=max_in_flight,
        ),
        temporal=TemporalConfig(enabled=temporal or enable_anomalies),
        correlation=CorrelationConfig(enabled=correlate),
        anomaly=AnomalyConfig(enabled=enable_anomalies, baseline_path=baseline),
        stack_traces=StackTraceConfig(enabled=stacktraces),
    )

    pipeline = CompressionPipeline(config=cfg)
    try:
        result = pipeline.run_stdin() if source == "-" else pipeline.run_file(source)
    except (LogLensError, FileNotFoundError, ValueError, RuntimeError) as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc
    except KeyboardInterrupt as exc:
        _err("Interrupted.")
        raise typer.Exit(code=130) from exc

    typer.echo(result.summary)


@app.command()
def expand(
    ref_id: str = typer.Argument(..., help="Event cluster reference ID (e.g. E001)."),
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    context: int = typer.Option(
        0, "--context", "-c", min=0, max=200, help="Surrounding events before/after each match."
    ),
    limit: int = typer.Option(20, "--limit", "-n", min=1, max=500, help="Max matching events."),
    since: str | None = typer.Option(None, "--since", help="Filter events timestamp >= ISO value."),
    until: str | None = typer.Option(None, "--until", help="Filter events timestamp <= ISO value."),
    samples_only: bool = typer.Option(
        False, "--samples-only", help="Return only stored representative sample events."
    ),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Retrieve original (redacted) log evidence for an event reference."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            evidence = store.expand(
                session_id=session,
                ref_id=ref_id,
                context=context,
                limit=limit,
                since=since,
                until=until,
                samples_only=samples_only,
            )
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(json.dumps(evidence.model_dump(mode="json"), indent=2))
        return

    typer.echo(
        f"# Evidence {evidence.ref_id} (session={evidence.session_id}) | "
        f"Template: {evidence.cluster.template}"
    )
    typer.echo(
        f"Matching events: {evidence.total_matching_events} | "
        f"Showing: {len(evidence.events)} (context={evidence.context_lines})"
    )
    for w in evidence.warnings:
        _err(f"Warning: {w}")
    typer.echo("-" * 60)
    for ev in evidence.events:
        marker = "CTX" if ev.is_context else ev.ref_id
        ts = ev.timestamp or "-"
        svc = ev.service or "-"
        typer.echo(
            f"[{marker}] seq={ev.seq} lines={ev.line_start}-{ev.line_end} "
            f"ts={ts} sev={ev.severity} svc={svc} src={ev.source_status}"
        )
        typer.echo(ev.raw_redacted)


@app.command()
def timeline(
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Display per-template temporal histograms, burst windows, and recovery status."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            insights = store.get_session_insights(session)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(
            json.dumps(
                {
                    "session_id": session,
                    "temporal": insights["temporal"],
                    "recovery": insights["recovery"],
                },
                indent=2,
            )
        )
        return

    typer.echo(f"# Timeline (session={session})")
    rec = insights["recovery"]
    if rec:
        typer.echo(
            f"RecoveryState: {rec.get('state')} | "
            f"Residual: {rec.get('residual_failures', 0)} | "
            f"Reason: {rec.get('reason', '')}"
        )
    if not insights["temporal"]:
        typer.echo("No temporal data stored (re-run analyze with --temporal).")
        return
    for ref_id in sorted(insights["temporal"]):
        t = insights["temporal"][ref_id]
        typer.echo(
            f"[{ref_id}] count={t.get('total_count')} window={t.get('window_label')} "
            f"peak={t.get('peak_window_label') or '-'} "
            f"peak_count={t.get('peak_count', 0)} "
            f"conc={t.get('concentration_pct', 0)}% "
            f"bucket={t.get('bucket_label')} "
            f"timeline={t.get('timeline', [])}"
        )


@app.command()
def correlate(
    ref_id: str = typer.Argument(..., help="Event cluster reference ID (e.g. E004)."),
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Display relationships, anomalies, config changes, and stack traces for a reference."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            data = store.correlate_ref(session, ref_id)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(json.dumps(data, indent=2))
        return

    typer.echo(
        f"# Correlations for {data['ref_id']} (session={session}) | "
        f"count={data['count']} | {data['template']}"
    )
    if data["relationships"]:
        for r in data["relationships"]:
            flow = " -> ".join(r.get("service_flow", [])) or "-"
            typer.echo(
                f"  [{r['rel_id']}] {flow} | Related={','.join(r['related_events'])} "
                f"| Shared({r['id_kind']})={r['shared_count']}"
            )
    else:
        typer.echo("  No identifier relationships stored (re-run analyze with --correlate).")
    for a in data["anomalies"]:
        typer.echo(
            f"  [{a['anomaly_id']}] {a['title']} | Baseline={a.get('baseline')} "
            f"| Observed={a.get('observed')} | Window={a.get('window')}"
        )
    for ch in data["config_changes"]:
        typer.echo(
            f"  [{ch['change_id']}] {ch.get('parameter') or ch.get('change_kind')} "
            f"{ch.get('before')} -> {ch.get('after')} "
            f"({ch.get('relationship')}, Causality: {ch.get('causality')})"
        )


@app.command()
def anomalies(
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Display detected statistical anomalies for a persisted session."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            insights = store.get_session_insights(session)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    anom_data = insights["anomalies"]
    if output_format == "json":
        typer.echo(
            json.dumps(
                {
                    "session_id": session,
                    "anomalies": anom_data.get("anomalies", []),
                    "baseline": insights["baseline"] or anom_data.get("baseline"),
                    "insufficient_evidence": anom_data.get("insufficient_evidence", []),
                    "mode": anom_data.get("mode"),
                },
                indent=2,
            )
        )
        return

    typer.echo(f"# Anomalies (session={session}, mode={anom_data.get('mode') or 'none'})")
    items = anom_data.get("anomalies", [])
    if not items:
        typer.echo("No anomalies detected (or re-run analyze with --anomalies).")
        return
    for a in items:
        typer.echo(
            f"[{a['anomaly_id']}] {a['title']} | Template={a.get('template')} | "
            f"Baseline={a.get('baseline')} | Observed={a.get('observed')} | "
            f"Increase={a.get('increase')} | Window={a.get('window')}"
        )


@app.command()
def trace(
    identifier: str = typer.Argument(..., help="Request ID, trace ID, span ID, or job ID."),
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    limit: int = typer.Option(200, "--limit", "-n", min=1, max=2000),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Reconstruct ordered redacted events sharing a request/trace/span/job ID."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            data = store.trace_identifier(session, identifier, limit=limit)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(json.dumps(data, indent=2))
        return

    flow = " -> ".join(data["service_sequence"]) or "-"
    typer.echo(
        f"# Trace {identifier} (session={session}) | Events={data['event_count']} | Flow: {flow}"
    )
    typer.echo(f"Note: {data['ordering_note']}")
    for ev in data["events"]:
        typer.echo(
            f"[{ev['ref_id']}] seq={ev['seq']} ts={ev['timestamp'] or '-'} "
            f"sev={ev['severity']} svc={ev['service'] or '-'} {ev['message']}"
        )


@app.command()
def compare(
    session_a: str = typer.Argument(..., help="First session ID (baseline/before)."),
    session_b: str = typer.Argument(..., help="Second session ID (target/after)."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Compare templates and event counts between two persisted sessions."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            diff = store.compare_sessions(session_a, session_b)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(json.dumps(diff, indent=2))
        return

    typer.echo(
        f"# Compare {session_a} -> {session_b} | "
        f"Events: {diff['events_a']} -> {diff['events_b']} | "
        f"Templates: {diff['templates_a']} -> {diff['templates_b']}"
    )
    if diff["new_in_b"]:
        typer.echo("New templates in B:")
        for item in diff["new_in_b"][:10]:
            typer.echo(f"  + [{item['ref_id']}] ({item['count']}x) {item['template']}")
    if diff["absent_in_b"]:
        typer.echo("Absent in B:")
        for item in diff["absent_in_b"][:10]:
            typer.echo(f"  - [{item['ref_id']}] ({item['count']}x) {item['template']}")
    if diff["changed_counts"]:
        typer.echo("Changed counts:")
        for item in diff["changed_counts"][:10]:
            typer.echo(
                f"  ~ {item['template']} ({item['count_a']} -> {item['count_b']}, "
                f"delta={item['delta']:+d})"
            )


@app.command()
def stats(
    session: str = typer.Option(..., "--session", "-s", help="Analysis session ID."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Display stored compression statistics for an analysis session."""
    try:
        with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
            st = store.get_session_stats(session)
    except LogLensError as exc:
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc

    if output_format == "json":
        typer.echo(json.dumps(st.model_dump(mode="json"), indent=2))
        return

    tok_mode = "exact" if st.tokenizer.is_exact else "estimate"
    typer.echo(f"Session: {st.session_id}")
    typer.echo(f"Source: {st.source_label} ({st.source_type})")
    if st.source_path:
        typer.echo(f"Path: {st.source_path} (modified={st.source_modified})")
    typer.echo(f"Time range: {st.time_range_start or '-'} .. {st.time_range_end or '-'}")
    typer.echo(
        f"Events: {st.original_event_count} | Templates: {st.unique_template_count} | "
        f"Omitted events: {st.omitted_event_count}"
    )
    typer.echo(
        f"Tokens ({st.tokenizer.name}, {tok_mode}): {st.original_token_count} -> "
        f"{st.compressed_token_count} (ratio={st.compression_ratio:.2f}x)"
    )
    typer.echo(f"Redacted matches: {st.redacted_matches} | Malformed: {st.malformed_event_count}")
    if st.warnings:
        typer.echo(f"Warnings: {'; '.join(st.warnings)}")
    if st.top_references:
        typer.echo("Top references:")
        for ref in st.top_references:
            typer.echo(
                f"  [{ref['ref_id']}] {ref['count']}x ({ref['detail_level']}) {ref['template']}"
            )


@app.command()
def sessions(
    limit: int = typer.Option(20, "--limit", "-n", min=1, max=200, help="Max sessions to list."),
    output_format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """List recent persisted analysis sessions."""
    with EvidenceStore(EvidenceStoreConfig(db_path=db_path)) as store:
        rows = store.list_sessions(limit=limit)

    if output_format == "json":
        typer.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        typer.echo("No sessions stored.")
        return
    for r in rows:
        typer.echo(
            f"{r['session_id']} | {r['source_label']} ({r['source_type']}) | "
            f"{r['original_event_count']} events -> {r['unique_template_count']} templates | "
            f"{r['original_token_count']} -> {r['compressed_token_count']} tok "
            f"({r['compression_ratio']:.2f}x)"
        )


@app.command()
def benchmark(
    source: str = typer.Argument(..., help="Log file path to benchmark."),
    budget: int = typer.Option(4096, "--budget", "-b", min=1, help="Token budget."),
    tokenizer: TokenizerName = typer.Option("o200k_base", "--tokenizer", "-t"),
    output_format: OutputFormat = typer.Option("llm", "--format", "-f"),
    workers: str = typer.Option("1", "--workers", "-w", help="Workers: int or 'auto'."),
    batch_size: int = typer.Option(5000, "--batch-size", min=100, max=200_000),
    memory_limit: int = typer.Option(512, "--memory-limit", min=64, max=65_536),
    db_batch_size: int = typer.Option(5000, "--db-batch-size", min=1, max=100_000),
    temporal: bool = typer.Option(False, "--temporal"),
    correlate: bool = typer.Option(False, "--correlate"),
    anomalies: bool = typer.Option(False, "--anomalies"),
    stacktraces: bool = typer.Option(False, "--stacktraces"),
    baseline: Path | None = typer.Option(None, "--baseline"),
    no_writer_thread: bool = typer.Option(False, "--no-writer-thread"),
    json_out: bool = typer.Option(False, "--json", help="Emit benchmark metrics as JSON."),
    persist: bool = typer.Option(False, "--persist", help="Persist SQLite evidence store."),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Measure throughput, stage timings, memory, DB size, and retrieval latency."""
    parsed_workers = _parse_workers(workers)
    enable_anomalies = anomalies or (baseline is not None)
    cfg = LogLensConfig(
        token_budget=budget,
        tokenizer=tokenizer,
        output_format=output_format,
        persist_session=persist,
        evidence=EvidenceStoreConfig(
            db_path=db_path,
            batch_size=db_batch_size,
            use_writer_thread=not no_writer_thread,
        ),
        performance=PerformanceConfig(
            workers=parsed_workers,
            batch_size=batch_size,
            memory_limit_mib=memory_limit,
        ),
        temporal=TemporalConfig(enabled=temporal or enable_anomalies),
        correlation=CorrelationConfig(enabled=correlate),
        anomaly=AnomalyConfig(enabled=enable_anomalies, baseline_path=baseline),
        stack_traces=StackTraceConfig(enabled=stacktraces),
    )

    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        out = CompressionPipeline(config=cfg).run_file(source)
    except (LogLensError, FileNotFoundError, ValueError, RuntimeError) as exc:
        tracemalloc.stop()
        _err(f"Error: {exc}")
        raise typer.Exit(code=1) from exc
    elapsed_s = time.perf_counter() - t0
    _current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    m = out.payload.metadata
    src_bytes = Path(source).stat().st_size

    db_size_mib = 0.0
    expand_latency_ms: float | None = None
    if persist and out.db_path is not None and out.db_path.exists():
        db_size_mib = round(out.db_path.stat().st_size / (1024 * 1024), 2)
        if out.payload.clusters:
            t_exp = time.perf_counter()
            with EvidenceStore(EvidenceStoreConfig(db_path=out.db_path)) as store:
                store.expand(out.session_id, out.payload.clusters[0].ref_id, limit=5)
            expand_latency_ms = round((time.perf_counter() - t_exp) * 1000.0, 2)

    metrics = {
        "source": str(Path(source).name),
        "source_bytes": src_bytes,
        "workers": out.workers_used,
        "batch_size": batch_size,
        "memory_limit_mib": memory_limit,
        "db_batch_size": db_batch_size,
        "writer_thread": not no_writer_thread,
        "phase2_flags": {
            "temporal": temporal or enable_anomalies,
            "correlate": correlate,
            "anomalies": enable_anomalies,
            "stacktraces": stacktraces,
        },
        "tokenizer": m.tokenizer.name,
        "tokenizer_is_exact": m.tokenizer.is_exact,
        "token_budget": m.token_budget,
        "output_format": output_format,
        "events": m.original_event_count,
        "templates": m.unique_template_count,
        "omitted_events": m.omitted_event_count,
        "original_tokens": m.original_token_count,
        "compressed_tokens": m.compressed_token_count,
        "compression_ratio": m.compression_ratio,
        "token_reduction_pct": m.token_reduction_pct,
        "duration_ms": round(elapsed_s * 1000.0, 2),
        "events_per_sec": round(m.original_event_count / max(elapsed_s, 1e-6), 1),
        "peak_python_memory_mb": round(peak_bytes / (1024 * 1024), 2),
        "aggregate_peak_rss_mib": out.aggregate_peak_rss_mib,
        "db_size_mib": db_size_mib,
        "expand_latency_ms": expand_latency_ms,
        "stage_timings_s": out.stage_timings_s,
    }

    if json_out:
        typer.echo(json.dumps(metrics, indent=2))
        return

    tok_mode = "exact" if m.tokenizer.is_exact else "approx"
    typer.echo(
        f"Benchmark: {metrics['source']} ({src_bytes:,} bytes, "
        f"workers={out.workers_used}, batch={batch_size}, mem_target={memory_limit} MiB)"
    )
    typer.echo(f"  Tokenizer: {m.tokenizer.name} ({tok_mode}) | Format: {output_format}")
    typer.echo(f"  Events: {m.original_event_count:,} -> Templates: {m.unique_template_count:,}")
    typer.echo(
        f"  Tokens: {m.original_token_count:,} -> {m.compressed_token_count:,} "
        f"(ratio={m.compression_ratio:.2f}x, reduction={m.token_reduction_pct:.1f}%, "
        f"budget={m.token_budget:,})"
    )
    typer.echo(
        f"  Duration: {metrics['duration_ms']:.2f} ms ({metrics['events_per_sec']:,.1f} events/s)"
    )
    typer.echo(
        f"  Peak Python memory (tracemalloc): {metrics['peak_python_memory_mb']:.2f} MB | "
        f"Aggregate RSS HWM: {metrics['aggregate_peak_rss_mib']:.2f} MiB"
    )
    if persist:
        typer.echo(
            f"  DB size: {db_size_mib:.2f} MiB | "
            f"Finalize: {out.stage_timings_s.get('session_finalize_s', 0.0) * 1000:.2f} ms | "
            f"Expand latency: {expand_latency_ms} ms"
        )
    if out.stage_timings_s:
        typer.echo(
            "  Stages (s): " + ", ".join(f"{k}={v:.3f}" for k, v in out.stage_timings_s.items())
        )


if __name__ == "__main__":
    app(prog_name="loglens")
    sys.exit(0)
