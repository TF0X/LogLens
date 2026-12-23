"""Streaming log ingestion with multiline grouping and source fingerprinting."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from loglens.config import IngestionConfig
from loglens.exceptions import UnsafePathError
from loglens.models import RawLogRecord

# Patterns that clearly indicate a NEW top-level log record.
_NEW_RECORD_RE = re.compile(
    r"^(?:"
    r"\{.*\}?\s*$"  # JSON line start
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"  # ISO / RFC3339 timestamp
    r"|\d{2}/\d{2}/\d{4}[ T]\d{2}:\d{2}:\d{2}"  # Slash date timestamp
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"  # Syslog timestamp
    r"|\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRIT(?:ICAL)?|SEVERE)\]?[\s:\]]"
    r")"
)

# Patterns that clearly belong to the previous record (stack traces & continuations).
_CONTINUATION_RE = re.compile(
    r"^(?:"
    r"[\t ]+\S"  # Indented continuation / stack frame
    r"|Traceback \(most recent call last\):"
    r"|Caused by:"
    r"|Suppressed:"
    r"|The above exception was the direct cause"
    r"|During handling of the above exception"
    r"|\.\.\. \d+ more"
    r"|at [A-Za-z0-9_.$<>]+\([^)]*\)"
    r"|File \"[^\"]+\", line \d+"
    r"|[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Fault|Throwable|Panic)\b(?::|\s|$)"
    r"|goroutine \d+ \["
    r")"
)

# A standalone exception line is only a continuation if the previous line already
# started a traceback or ended with a colon/exception indicator.
_TRACEBACK_HEADER_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|"
    r"(?:Error|Exception|Fault|Throwable)\b(?::|\s|$)|"
    r"Caused by:|"
    r"at [A-Za-z0-9_.$<>]+\([^)]*\)|"
    r"File \"[^\"]+\", line \d+)"
)


def validate_file_path(raw_path: str | Path, base_dir: Path | None = None) -> Path:
    """Validate and resolve a file path safely against null bytes and traversal."""
    path_str = str(raw_path)
    if "\x00" in path_str:
        raise UnsafePathError("File path contains null byte.")
    path = Path(path_str).expanduser()
    resolved = path.resolve(strict=False)
    if base_dir is not None:
        base_resolved = base_dir.resolve(strict=True)
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise UnsafePathError(
                f"Path '{raw_path}' escapes allowed base directory '{base_dir}'."
            ) from exc
    return resolved


@dataclass
class SourceMetadata:
    """Fingerprint and metadata captured incrementally during ingestion."""

    source_type: str  # "file", "stdin", "iterable"
    source_label: str
    source_path: str | None = None
    source_size: int | None = None
    source_mtime_ns: int | None = None
    sha256_hex: str = ""
    total_lines: int = 0
    total_bytes: int = 0
    truncated_records: int = 0


def _is_continuation_line(line: str, buffer_lines: list[str]) -> bool:
    """Decide whether `line` continues the currently buffered multiline record."""
    if not line.strip():
        # Preserve blank lines only inside an active stack trace buffer.
        return bool(buffer_lines and _TRACEBACK_HEADER_RE.search(buffer_lines[-1]))

    stripped = line.lstrip()
    if stripped.startswith("{") and not line.startswith((" ", "\t")):
        return False

    if line.startswith((" ", "\t")):
        return True

    if (
        stripped.startswith("Traceback (most recent call last):")
        or stripped.startswith("Caused by:")
        or stripped.startswith("Suppressed:")
        or stripped.startswith("The above exception was the direct cause")
        or stripped.startswith("During handling of the above exception")
        or (stripped.startswith("... ") and " more" in stripped)
    ):
        return True

    if _NEW_RECORD_RE.match(line):
        return False

    # Bare Python/Java exception summary line following a log entry or traceback frame.
    if _CONTINUATION_RE.match(line) and buffer_lines:
        prev = buffer_lines[-1]
        if (
            prev.startswith((" ", "\t"))
            or _TRACEBACK_HEADER_RE.search(prev)
            or prev.rstrip().endswith(":")
            or re.match(
                r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Throwable|Panic)\b:",
                stripped,
            )
            or (
                re.match(
                    r"^[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Throwable|Panic)\b:",
                    stripped,
                )
                and len(buffer_lines) == 1
            )
        ):
            return True

    return False


def _flush_record(
    seq: int,
    buf_lines: list[str],
    line_start: int,
    line_end: int,
    byte_offset: int,
    byte_length: int,
    truncated: bool,
) -> RawLogRecord:
    raw_text = "".join(buf_lines).rstrip("\r\n")
    return RawLogRecord(
        seq=seq,
        raw_text=raw_text,
        line_start=line_start,
        line_end=line_end,
        byte_offset=byte_offset,
        byte_length=byte_length,
        is_multiline=(line_end > line_start),
        truncated=truncated,
    )


def stream_binary_source(
    stream: BinaryIO,
    config: IngestionConfig,
    metadata: SourceMetadata,
) -> Iterator[RawLogRecord]:
    """Stream raw bytes line-by-line into grouped `RawLogRecord` items.

    Maintains bounded memory by capping both line length and multiline record size.
    """
    hasher = hashlib.sha256()
    buf_lines: list[str] = []
    buf_bytes = 0
    buf_line_start = 0
    buf_line_end = 0
    buf_byte_offset = 0
    buf_byte_length = 0
    buf_truncated = False

    seq = 0
    line_no = 0
    byte_pos = 0

    while True:
        raw_line = stream.readline(config.max_line_bytes)
        if not raw_line:
            break

        line_truncated = False
        if not raw_line.endswith(b"\n") and len(raw_line) == config.max_line_bytes:
            # Consume remainder of overly long line in chunks so memory stays bounded.
            line_truncated = True
            hasher.update(raw_line)
            byte_pos += len(raw_line)
            while True:
                extra = stream.readline(config.max_line_bytes)
                if not extra:
                    break
                hasher.update(extra)
                byte_pos += len(extra)
                if extra.endswith(b"\n"):
                    break
            raw_len = byte_pos - (metadata.total_bytes)
        else:
            hasher.update(raw_line)
            byte_pos += len(raw_line)
            raw_len = len(raw_line)

        metadata.total_bytes = byte_pos
        line_no += 1
        metadata.total_lines = line_no

        decoded = raw_line.decode(config.encoding, errors="replace")

        # Skip pure empty lines between records.
        if not decoded.strip() and not buf_lines:
            continue

        line_start_offset = byte_pos - raw_len
        if buf_lines:
            should_continue = (
                not line_truncated
                and len(buf_lines) < config.max_multiline_lines
                and (buf_bytes + len(raw_line)) <= config.max_event_bytes
                and _is_continuation_line(decoded, buf_lines)
            )
            if should_continue:
                buf_lines.append(decoded)
                buf_bytes += len(raw_line)
                buf_line_end = line_no
                buf_byte_length += raw_len
                continue

            if (
                line_truncated or len(buf_lines) >= config.max_multiline_lines
            ) and _is_continuation_line(decoded, buf_lines):
                buf_truncated = True
            if buf_truncated:
                metadata.truncated_records += 1

            yield _flush_record(
                seq=seq,
                buf_lines=buf_lines,
                line_start=buf_line_start,
                line_end=buf_line_end,
                byte_offset=buf_byte_offset,
                byte_length=buf_byte_length,
                truncated=buf_truncated,
            )
            seq += 1
            buf_lines = []
            buf_bytes = 0
            buf_truncated = False

        if not decoded.strip():
            continue

        buf_lines = [decoded]
        buf_bytes = len(raw_line)
        buf_line_start = line_no
        buf_line_end = line_no
        buf_byte_offset = line_start_offset
        buf_byte_length = raw_len
        buf_truncated = line_truncated

    if buf_lines:
        if buf_truncated:
            metadata.truncated_records += 1
        yield _flush_record(
            seq=seq,
            buf_lines=buf_lines,
            line_start=buf_line_start,
            line_end=buf_line_end,
            byte_offset=buf_byte_offset,
            byte_length=buf_byte_length,
            truncated=buf_truncated,
        )

    metadata.sha256_hex = hasher.hexdigest()


def stream_file(
    path: str | Path,
    config: IngestionConfig,
    base_dir: Path | None = None,
) -> tuple[Iterator[RawLogRecord], SourceMetadata]:
    """Open a log file read-only and return a streaming record iterator + metadata."""
    resolved = validate_file_path(path, base_dir=base_dir)
    if not resolved.exists():
        raise FileNotFoundError(f"Log file not found: {resolved}")
    if not resolved.is_file():
        raise UnsafePathError(f"Source path is not a regular file: {resolved}")
    stat = resolved.stat()
    metadata = SourceMetadata(
        source_type="file",
        source_label=resolved.name,
        source_path=str(resolved),
        source_size=stat.st_size,
        source_mtime_ns=stat.st_mtime_ns,
    )

    def _iter() -> Iterator[RawLogRecord]:
        with resolved.open("rb") as fh:
            yield from stream_binary_source(fh, config, metadata)

    return _iter(), metadata


def stream_stdin(
    config: IngestionConfig,
    stdin_buffer: BinaryIO | None = None,
) -> tuple[Iterator[RawLogRecord], SourceMetadata]:
    """Stream records from stdin binary buffer."""
    import sys

    stream = stdin_buffer if stdin_buffer is not None else sys.stdin.buffer
    metadata = SourceMetadata(
        source_type="stdin",
        source_label="stdin",
    )

    def _iter() -> Iterator[RawLogRecord]:
        yield from stream_binary_source(stream, config, metadata)

    return _iter(), metadata


def stream_lines(
    lines: Iterable[str],
    config: IngestionConfig,
    label: str = "iterable",
) -> tuple[Iterator[RawLogRecord], SourceMetadata]:
    """Stream records from an in-memory iterable of log lines."""
    metadata = SourceMetadata(
        source_type="iterable",
        source_label=label,
    )

    def _iter() -> Iterator[RawLogRecord]:
        hasher = hashlib.sha256()
        buf_lines: list[str] = []
        buf_bytes = 0
        buf_line_start = 0
        buf_line_end = 0
        buf_byte_offset = 0
        buf_byte_length = 0
        buf_truncated = False
        seq = 0
        line_no = 0
        byte_pos = 0

        for raw_str in lines:
            text = raw_str if raw_str.endswith("\n") else raw_str + "\n"
            encoded = text.encode(config.encoding, errors="replace")
            if len(encoded) > config.max_line_bytes:
                encoded = encoded[: config.max_line_bytes]
                text = encoded.decode(config.encoding, errors="replace")
                line_truncated = True
            else:
                line_truncated = False

            hasher.update(encoded)
            line_start_offset = byte_pos
            byte_pos += len(encoded)
            metadata.total_bytes = byte_pos
            line_no += 1
            metadata.total_lines = line_no

            if not text.strip() and not buf_lines:
                continue

            if buf_lines:
                should_continue = (
                    not line_truncated
                    and len(buf_lines) < config.max_multiline_lines
                    and (buf_bytes + len(encoded)) <= config.max_event_bytes
                    and _is_continuation_line(text, buf_lines)
                )
                if should_continue:
                    buf_lines.append(text)
                    buf_bytes += len(encoded)
                    buf_line_end = line_no
                    buf_byte_length += len(encoded)
                    continue

                if buf_truncated:
                    metadata.truncated_records += 1
                yield _flush_record(
                    seq=seq,
                    buf_lines=buf_lines,
                    line_start=buf_line_start,
                    line_end=buf_line_end,
                    byte_offset=buf_byte_offset,
                    byte_length=buf_byte_length,
                    truncated=buf_truncated,
                )
                seq += 1
                buf_lines = []
                buf_bytes = 0
                buf_truncated = False

            if not text.strip():
                continue

            buf_lines = [text]
            buf_bytes = len(encoded)
            buf_line_start = line_no
            buf_line_end = line_no
            buf_byte_offset = line_start_offset
            buf_byte_length = len(encoded)
            buf_truncated = line_truncated

        if buf_lines:
            if buf_truncated:
                metadata.truncated_records += 1
            yield _flush_record(
                seq=seq,
                buf_lines=buf_lines,
                line_start=buf_line_start,
                line_end=buf_line_end,
                byte_offset=buf_byte_offset,
                byte_length=buf_byte_length,
                truncated=buf_truncated,
            )

        metadata.sha256_hex = hasher.hexdigest()

    return _iter(), metadata


def compute_file_fingerprint(path: str | Path) -> tuple[int, int, str]:
    """Compute (size, mtime_ns, sha256_hex) for a file via bounded streaming reads."""
    resolved = validate_file_path(path)
    stat = resolved.stat()
    hasher = hashlib.sha256()
    with resolved.open("rb") as fh:
        while chunk := fh.read(65_536):
            hasher.update(chunk)
    return stat.st_size, stat.st_mtime_ns, hasher.hexdigest()


def read_file_slice(path: str | Path, byte_offset: int, byte_length: int) -> str:
    """Safely read a single indexed byte slice from a log file."""
    resolved = validate_file_path(path)
    if byte_offset < 0 or byte_length < 0:
        raise UnsafePathError("Invalid negative byte offset or length.")
    capped_length = min(byte_length, 262_144)
    with resolved.open("rb") as fh:
        fh.seek(byte_offset)
        data = fh.read(capped_length)
    return data.decode("utf-8", errors="replace").rstrip("\r\n")


def is_file_modified(
    path: str | Path,
    expected_size: int | None,
    expected_mtime_ns: int | None,
    expected_sha256: str | None,
) -> bool:
    """Check whether a source file has changed since indexing."""
    resolved = validate_file_path(path)
    if not resolved.exists() or not resolved.is_file():
        return True
    stat = resolved.stat()
    if expected_size is not None and stat.st_size != expected_size:
        return True
    if expected_mtime_ns is not None and stat.st_mtime_ns != expected_mtime_ns:
        return not os.environ.get("LOGLENS_IGNORE_MTIME")
    if expected_sha256:
        _, _, current_sha = compute_file_fingerprint(resolved)
        return current_sha != expected_sha256
    return False


RawTuple = tuple[int, str, int, int, int, int, bool]


def stream_binary_batches(
    stream: BinaryIO,
    config: IngestionConfig,
    metadata: SourceMetadata,
    batch_size: int = 5000,
) -> Iterator[list[RawTuple]]:
    """Stream grouped raw log tuples in bounded batches for high-throughput processing.

    Updates `metadata.sha256_hex` incrementally using chunked hashing per batch to
    avoid per-line Python hashlib call overhead.
    """
    hasher = hashlib.sha256()
    hash_buf: list[bytes] = []
    batch: list[RawTuple] = []

    buf_lines: list[str] = []
    buf_bytes = 0
    buf_line_start = 0
    buf_line_end = 0
    buf_byte_offset = 0
    buf_byte_length = 0
    buf_truncated = False

    seq = 0
    line_no = 0
    byte_pos = 0
    max_line = config.max_line_bytes
    max_multi = config.max_multiline_lines
    max_event = config.max_event_bytes
    enc = config.encoding

    while True:
        raw_line = stream.readline(max_line)
        if not raw_line:
            break

        line_truncated = False
        if not raw_line.endswith(b"\n") and len(raw_line) == max_line:
            line_truncated = True
            hash_buf.append(raw_line)
            byte_pos += len(raw_line)
            while True:
                extra = stream.readline(max_line)
                if not extra:
                    break
                hash_buf.append(extra)
                byte_pos += len(extra)
                if extra.endswith(b"\n"):
                    break
            raw_len = byte_pos - metadata.total_bytes
        else:
            hash_buf.append(raw_line)
            byte_pos += len(raw_line)
            raw_len = len(raw_line)

        metadata.total_bytes = byte_pos
        line_no += 1
        metadata.total_lines = line_no

        decoded = raw_line.decode(enc, errors="replace")
        if not decoded.strip() and not buf_lines:
            continue

        line_start_offset = byte_pos - raw_len
        if buf_lines:
            should_continue = (
                not line_truncated
                and len(buf_lines) < max_multi
                and (buf_bytes + len(raw_line)) <= max_event
                and _is_continuation_line(decoded, buf_lines)
            )
            if should_continue:
                buf_lines.append(decoded)
                buf_bytes += len(raw_line)
                buf_line_end = line_no
                buf_byte_length += raw_len
                continue

            if (line_truncated or len(buf_lines) >= max_multi) and _is_continuation_line(
                decoded, buf_lines
            ):
                buf_truncated = True
            if buf_truncated:
                metadata.truncated_records += 1

            raw_text = (
                buf_lines[0].rstrip("\r\n")
                if len(buf_lines) == 1
                else "".join(buf_lines).rstrip("\r\n")
            )
            batch.append(
                (
                    seq,
                    raw_text,
                    buf_line_start,
                    buf_line_end,
                    buf_byte_offset,
                    buf_byte_length,
                    buf_truncated,
                )
            )
            seq += 1
            buf_lines = []
            buf_bytes = 0
            buf_truncated = False

            if len(batch) >= batch_size:
                hasher.update(b"".join(hash_buf))
                hash_buf.clear()
                yield batch
                batch = []

        if not decoded.strip():
            continue

        buf_lines = [decoded]
        buf_bytes = len(raw_line)
        buf_line_start = line_no
        buf_line_end = line_no
        buf_byte_offset = line_start_offset
        buf_byte_length = raw_len
        buf_truncated = line_truncated

    if buf_lines:
        if buf_truncated:
            metadata.truncated_records += 1
        raw_text = (
            buf_lines[0].rstrip("\r\n")
            if len(buf_lines) == 1
            else "".join(buf_lines).rstrip("\r\n")
        )
        batch.append(
            (
                seq,
                raw_text,
                buf_line_start,
                buf_line_end,
                buf_byte_offset,
                buf_byte_length,
                buf_truncated,
            )
        )

    if hash_buf:
        hasher.update(b"".join(hash_buf))
        hash_buf.clear()
    metadata.sha256_hex = hasher.hexdigest()

    if batch:
        yield batch


def stream_file_batches(
    path: str | Path,
    config: IngestionConfig,
    batch_size: int = 5000,
    base_dir: Path | None = None,
) -> tuple[Iterator[list[RawTuple]], SourceMetadata]:
    """Open a log file read-only and yield bounded batches of raw tuples."""
    resolved = validate_file_path(path, base_dir=base_dir)
    if not resolved.exists():
        raise FileNotFoundError(f"Log file not found: {resolved}")
    if not resolved.is_file():
        raise UnsafePathError(f"Source path is not a regular file: {resolved}")
    stat = resolved.stat()
    metadata = SourceMetadata(
        source_type="file",
        source_label=resolved.name,
        source_path=str(resolved),
        source_size=stat.st_size,
        source_mtime_ns=stat.st_mtime_ns,
    )

    def _iter() -> Iterator[list[RawTuple]]:
        with resolved.open("rb", buffering=1024 * 1024) as fh:
            yield from stream_binary_batches(fh, config, metadata, batch_size=batch_size)

    return _iter(), metadata


def stream_stdin_batches(
    config: IngestionConfig,
    batch_size: int = 5000,
    stdin_buffer: BinaryIO | None = None,
) -> tuple[Iterator[list[RawTuple]], SourceMetadata]:
    """Stream bounded batches of raw tuples from stdin."""
    import sys

    stream = stdin_buffer if stdin_buffer is not None else sys.stdin.buffer
    metadata = SourceMetadata(source_type="stdin", source_label="stdin")

    def _iter() -> Iterator[list[RawTuple]]:
        yield from stream_binary_batches(stream, config, metadata, batch_size=batch_size)

    return _iter(), metadata


def stream_line_batches(
    lines: Iterable[str],
    config: IngestionConfig,
    batch_size: int = 5000,
    label: str = "iterable",
) -> tuple[Iterator[list[RawTuple]], SourceMetadata]:
    """Stream bounded batches of raw tuples from an in-memory iterable of strings."""
    records, metadata = stream_lines(lines, config, label=label)

    def _iter() -> Iterator[list[RawTuple]]:
        batch: list[RawTuple] = []
        for rec in records:
            batch.append(
                (
                    rec.seq,
                    rec.raw_text,
                    rec.line_start,
                    rec.line_end,
                    rec.byte_offset,
                    rec.byte_length,
                    rec.truncated,
                )
            )
            if len(batch) >= batch_size:
                yield batch
                batch = []
        if batch:
            yield batch

    return _iter(), metadata
