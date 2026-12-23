"""Adaptive UTC timestamp normalization and time-window bucket helpers."""

from __future__ import annotations

from datetime import UTC, datetime

from loglens.parsing.parser import parse_timestamp

# Supported adaptive bucket resolutions in seconds.
INTERVAL_LADDER_S: tuple[int, ...] = (1, 5, 15, 30, 60, 300, 900, 3600)

_INTERVAL_LABELS: dict[int, str] = {
    1: "1s",
    5: "5s",
    15: "15s",
    30: "30s",
    60: "1m",
    300: "5m",
    900: "15m",
    3600: "1h",
}


def format_interval(seconds: int) -> str:
    """Format a bucket duration in compact human form (e.g. '15s', '5m', '2h')."""
    if seconds in _INTERVAL_LABELS:
        return _INTERVAL_LABELS[seconds]
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def next_bucket_size(current_s: int) -> int:
    """Advance to the next coarser interval size on the ladder (doubling beyond 1h)."""
    for candidate in INTERVAL_LADDER_S:
        if candidate > current_s:
            return candidate
    return current_s * 2


def select_bucket_size(span_seconds: float, max_buckets: int = 24) -> int:
    """Choose the finest supported interval that covers `span_seconds` within `max_buckets`."""
    effective_max = max(2, max_buckets)
    if span_seconds <= 0:
        return INTERVAL_LADDER_S[0]
    needed = span_seconds / max(1, effective_max - 1)
    for candidate in INTERVAL_LADDER_S:
        if candidate >= needed:
            return candidate
    size = INTERVAL_LADDER_S[-1]
    while size < needed:
        size *= 2
    return size


def normalize_timestamp_utc(
    timestamp: datetime | None = None,
    timestamp_raw: str | None = None,
) -> float | None:
    """Normalize a datetime or raw timestamp string to UTC epoch seconds.

    Returns `None` when no valid timestamp is available (missing or malformed).
    """
    dt = timestamp
    if dt is None and timestamp_raw:
        dt = parse_timestamp(timestamp_raw)
    if dt is None:
        return None
    dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return dt.timestamp()


def floor_bucket(epoch_s: float, bucket_size_s: int) -> int:
    """Return the integer UTC epoch start of the bucket containing `epoch_s`."""
    return int(epoch_s // bucket_size_s) * bucket_size_s


def format_utc_hms(epoch_s: float) -> str:
    """Format epoch seconds as compact UTC HH:MM:SS."""
    return datetime.fromtimestamp(epoch_s, tz=UTC).strftime("%H:%M:%S")


def format_utc_iso(epoch_s: float) -> str:
    """Format epoch seconds as compact UTC ISO-8601 string."""
    return datetime.fromtimestamp(epoch_s, tz=UTC).isoformat().replace("+00:00", "Z")


def format_window(start_epoch_s: float | None, end_epoch_s: float | None) -> str:
    """Format a UTC window concisely (uses HH:MM:SS when within the same UTC day)."""
    if start_epoch_s is None and end_epoch_s is None:
        return "unknown"
    if start_epoch_s is None or end_epoch_s is None:
        val = start_epoch_s if start_epoch_s is not None else end_epoch_s
        assert val is not None
        return format_utc_hms(val)
    d1 = datetime.fromtimestamp(start_epoch_s, tz=UTC)
    d2 = datetime.fromtimestamp(end_epoch_s, tz=UTC)
    if d1.date() == d2.date():
        return f"{d1.strftime('%H:%M:%S')} - {d2.strftime('%H:%M:%S')}"
    return f"{d1.strftime('%Y-%m-%dT%H:%M:%SZ')} - {d2.strftime('%Y-%m-%dT%H:%M:%SZ')}"
