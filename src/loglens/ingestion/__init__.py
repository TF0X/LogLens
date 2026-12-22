"""Ingestion package."""

from loglens.ingestion.reader import (
    SourceMetadata,
    compute_file_fingerprint,
    is_file_modified,
    read_file_slice,
    stream_file,
    stream_lines,
    stream_stdin,
    validate_file_path,
)

__all__ = [
    "SourceMetadata",
    "compute_file_fingerprint",
    "is_file_modified",
    "read_file_slice",
    "stream_file",
    "stream_lines",
    "stream_stdin",
    "validate_file_path",
]
