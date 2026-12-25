"""Python and Java stack trace parsing and deterministic fingerprinting."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_PY_FRAME_RE = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<func>\S+)')
_JAVA_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<symbol>[A-Za-z0-9_.$<>]+)\((?P<file>[^):]+)(?::(?P<line>\d+))?\)"
)
_EXC_LINE_RE = re.compile(
    r"^(?:Caused by:\s*)?(?P<exc>(?:[a-z][a-z0-9_]*\.)*"
    r"[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Throwable|Panic))\b(?::\s*(?P<msg>.*))?$"
)
_DEFAULT_FRAMEWORK_PREFIXES = (
    "/usr/lib/",
    "/usr/local/lib/",
    "site-packages/",
    "dist-packages/",
    "<frozen ",
    "java.",
    "javax.",
    "jdk.",
    "sun.",
    "org.springframework.",
    "org.apache.",
    "io.netty.",
    "com.zaxxer.hikari.",
    "okhttp3.",
)


@dataclass(frozen=True)
class StackFrame:
    """Parsed Python or Java stack frame."""

    file: str
    line: str | None
    symbol: str
    is_framework: bool


@dataclass(frozen=True)
class ParsedStackTrace:
    """Structured representation of a Python or Java stack trace."""

    language: str  # "python", "java", or "generic"
    exception_chain: tuple[str, ...]
    root_exception: str
    frames: tuple[StackFrame, ...]
    fingerprint: str


def is_framework_frame(
    file_path: str,
    symbol: str,
    framework_prefixes: tuple[str, ...] = _DEFAULT_FRAMEWORK_PREFIXES,
    app_prefixes: tuple[str, ...] = (),
) -> bool:
    """Classify a frame as framework vs application using configurable prefixes."""
    combined = f"{file_path} {symbol}"
    if app_prefixes and any(p in combined for p in app_prefixes):
        return False
    return any(p in file_path or symbol.startswith(p) for p in framework_prefixes)


def parse_stack_trace(
    stack_trace: str,
    *,
    framework_prefixes: tuple[str, ...] = _DEFAULT_FRAMEWORK_PREFIXES,
    app_prefixes: tuple[str, ...] = (),
) -> ParsedStackTrace:
    """Parse Python or Java stack trace text into normalized frames & SHA-256 fingerprint."""
    lines = [ln.rstrip() for ln in stack_trace.splitlines() if ln.strip()]
    frames: list[StackFrame] = []
    exc_chain: list[str] = []
    language = "generic"

    for ln in lines:
        if ln.startswith("Traceback (most recent call last):"):
            language = "python"
            continue
        pm = _PY_FRAME_RE.match(ln)
        if pm:
            language = "python"
            fp = pm.group("file")
            sym = pm.group("func")
            frames.append(
                StackFrame(
                    file=fp,
                    line=pm.group("line"),
                    symbol=sym,
                    is_framework=is_framework_frame(fp, sym, framework_prefixes, app_prefixes),
                )
            )
            continue
        jm = _JAVA_FRAME_RE.match(ln)
        if jm:
            language = "java"
            sym = jm.group("symbol")
            fp = jm.group("file")
            frames.append(
                StackFrame(
                    file=fp,
                    line=jm.group("line"),
                    symbol=sym,
                    is_framework=is_framework_frame(fp, sym, framework_prefixes, app_prefixes),
                )
            )
            continue
        em = _EXC_LINE_RE.match(ln.strip())
        if em:
            exc_name = em.group("exc").rsplit(".", 1)[-1]
            if exc_name not in exc_chain:
                exc_chain.append(exc_name)

    root_exc = (
        exc_chain[-1] if exc_chain else (lines[-1].split(":", 1)[0][:64] if lines else "Exception")
    )
    if not exc_chain:
        exc_chain.append(root_exc)

    # Normalize fingerprint across line-number/path-prefix differences while preserving
    # exception chain + key application symbols.
    fp_parts = [language, "->".join(exc_chain)]
    key_frames = [f for f in frames if not f.is_framework] or frames
    for fr in key_frames[:8]:
        short_file = fr.file.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        fp_parts.append(f"{short_file}:{fr.symbol}")
    digest = hashlib.sha256("|".join(fp_parts).encode("utf-8")).hexdigest()[:12]

    return ParsedStackTrace(
        language=language,
        exception_chain=tuple(exc_chain),
        root_exception=root_exc,
        frames=tuple(frames),
        fingerprint=digest,
    )
