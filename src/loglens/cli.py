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

import typer

from loglens.config import (
    EvidenceStoreConfig,
    LogLensConfig,
    OutputFormat,
    RedactionConfig,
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
    baseline: Path | None = typer.Option(
        None,
        "--baseline",
        help="Reserved for Phase 3 historical baseline comparison.",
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
    if baseline is not None:
        _err("Note: --baseline analysis is planned for Phase 3 and is not yet active in Phase 1.")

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
            store_raw_for_files=store_raw,
        ),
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
    json_out: bool = typer.Option(False, "--json", help="Emit benchmark metrics as JSON."),
    persist: bool = typer.Option(False, "--persist", help="Persist SQLite evidence store."),
    db_path: Path | None = typer.Option(None, "--db-path", help="Override SQLite DB path."),
) -> None:
    """Measure token reduction, processing duration, and peak Python memory usage."""
    cfg = LogLensConfig(
        token_budget=budget,
        tokenizer=tokenizer,
        output_format=output_format,
        persist_session=persist,
        evidence=EvidenceStoreConfig(db_path=db_path),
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
    metrics = {
        "source": str(Path(source).name),
        "source_bytes": src_bytes,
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
    }

    if json_out:
        typer.echo(json.dumps(metrics, indent=2))
        return

    tok_mode = "exact" if m.tokenizer.is_exact else "approx"
    typer.echo(f"Benchmark: {metrics['source']} ({src_bytes:,} bytes)")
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
    typer.echo(f"  Peak Python memory (tracemalloc): {metrics['peak_python_memory_mb']:.2f} MB")


if __name__ == "__main__":
    app(prog_name="loglens")
    sys.exit(0)
