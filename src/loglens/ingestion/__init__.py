"""Ingestion package."""

from loglens.ingestion.reader import (
    RawTuple,
    SourceMetadata,
    compute_file_fingerprint,
    is_file_modified,
    read_file_slice,
    stream_file,
    stream_file_batches,
    stream_line_batches,
    stream_lines,
    stream_stdin,
    stream_stdin_batches,
    validate_file_path,
)

__all__ = [
    "RawTuple",
    "SourceMetadata",
    "compute_file_fingerprint",
    "is_file_modified",
    "read_file_slice",
    "stream_file",
    "stream_file_batches",
    "stream_line_batches",
    "stream_lines",
    "stream_stdin",
    "stream_stdin_batches",
    "validate_file_path",
]
