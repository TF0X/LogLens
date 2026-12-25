"""Stack trace folding, recursive frame compression, and cross-occurrence aggregation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from loglens.stacktraces.fingerprint import ParsedStackTrace, StackFrame, parse_stack_trace


def fold_recursive_frames(frames: tuple[StackFrame, ...]) -> list[tuple[StackFrame, int]]:
    """Collapse consecutive duplicate/recursive frames into `(frame, repeat_count)`."""
    if not frames:
        return []
    folded: list[tuple[StackFrame, int]] = []
    cur = frames[0]
    cnt = 1
    for fr in frames[1:]:
        if fr.file == cur.file and fr.symbol == cur.symbol:
            cnt += 1
        else:
            folded.append((cur, cnt))
            cur = fr
            cnt = 1
    folded.append((cur, cnt))
    return folded


def _short_location(frame: StackFrame) -> str:
    # Keep last 2 path components for concise readable application frame display.
    norm = frame.file.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    short = "/".join(parts[-2:]) if len(parts) >= 2 else (parts[-1] if parts else frame.file)
    return f"{short}:{frame.line}" if frame.line else short


@dataclass
class _TraceGroup:
    ref_id: str
    root_exception: str
    exception_chain: tuple[str, ...]
    occurrences: int = 0
    fingerprints: Counter[str] = field(default_factory=Counter)
    frame_sig_counts: Counter[tuple[str, str]] = field(default_factory=Counter)
    app_frames: Counter[str] = field(default_factory=Counter)
    framework_frame_total: int = 0
    max_recursive_fold: int = 0
    sample_trace: ParsedStackTrace | None = None


class StackTraceAggregator:
    """Aggregates stack traces per cluster with bounded memory and common-frame folding."""

    def __init__(
        self,
        *,
        max_unique_traces: int = 32,
        framework_prefixes: tuple[str, ...] | None = None,
        app_prefixes: tuple[str, ...] = (),
    ) -> None:
        self.max_unique_traces = max(1, max_unique_traces)
        self.framework_prefixes = framework_prefixes
        self.app_prefixes = app_prefixes
        self._groups: dict[str, _TraceGroup] = {}

    def add(self, ref_id: str, stack_trace: str) -> ParsedStackTrace:
        if self.framework_prefixes is not None:
            parsed = parse_stack_trace(
                stack_trace,
                framework_prefixes=self.framework_prefixes,
                app_prefixes=self.app_prefixes,
            )
        else:
            parsed = parse_stack_trace(stack_trace, app_prefixes=self.app_prefixes)

        grp = self._groups.get(ref_id)
        if grp is None:
            grp = _TraceGroup(
                ref_id=ref_id,
                root_exception=parsed.root_exception,
                exception_chain=parsed.exception_chain,
                sample_trace=parsed,
            )
            self._groups[ref_id] = grp
        grp.occurrences += 1

        if parsed.fingerprint in grp.fingerprints or len(grp.fingerprints) < self.max_unique_traces:
            grp.fingerprints[parsed.fingerprint] += 1

        if len(parsed.exception_chain) > len(grp.exception_chain):
            grp.exception_chain = parsed.exception_chain
            grp.root_exception = parsed.root_exception

        folded = fold_recursive_frames(parsed.frames)
        for fr, rep in folded:
            if rep > 1:
                grp.max_recursive_fold = max(grp.max_recursive_fold, rep)
            if fr.is_framework:
                grp.framework_frame_total += 1
            else:
                grp.app_frames[_short_location(fr)] += 1
            if grp.occurrences <= 20:
                grp.frame_sig_counts[(fr.file, fr.symbol)] += 1

        return parsed

    def summaries(self) -> list[dict[str, Any]]:
        """Return compact deterministic folded stack trace summaries (`[S001]`, ...)."""
        out: list[dict[str, Any]] = []
        for idx, ref_id in enumerate(sorted(self._groups.keys()), start=1):
            grp = self._groups[ref_id]
            sample_count = min(grp.occurrences, 20)
            common_frames = (
                sum(1 for _sig, c in grp.frame_sig_counts.items() if c >= sample_count)
                if sample_count > 0
                else 0
            )
            top_app = [loc for loc, _c in grp.app_frames.most_common(3)]
            avg_fw = (
                round(grp.framework_frame_total / grp.occurrences) if grp.occurrences > 0 else 0
            )
            out.append(
                {
                    "stack_id": f"S{idx:03d}",
                    "evidence_ref": ref_id,
                    "root_exception": grp.root_exception,
                    "exception_chain": list(grp.exception_chain),
                    "occurrences": grp.occurrences,
                    "unique_traces": len(grp.fingerprints),
                    "common_frames": common_frames,
                    "omitted_framework_frames": avg_fw,
                    "recursive_fold_max": grp.max_recursive_fold,
                    "application_frames": top_app,
                }
            )
        return out
