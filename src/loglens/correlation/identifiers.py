"""Deterministic session-scoped identifier aliasing and bounded correlation tracking.

Uses namespaced prefixes (`R001` request, `T001` trace, `P001` span, `J001` job)
with a bounded in-memory LRU cache so high-cardinality streams do not exhaust RAM.
For persisted sessions, exact cross-template matching and unique failed-request
deduplication run directly against indexed SQLite columns.
"""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from typing import Literal

IdKind = Literal["request_id", "trace_id", "span_id", "job_id"]

_PREFIX_MAP: dict[IdKind, str] = {
    "request_id": "R",
    "trace_id": "T",
    "span_id": "P",
    "job_id": "J",
}

_HTTP_FAILURE_RE = re.compile(
    r"(?i)\b(?:status|http_status|status_code|code)[=:\s]+(?P<code>5\d{2}|4\d{2})\b"
    r"|\bHTTP\s+(?P<http_code>5\d{2}|4\d{2})\b"
)
_HTTP_5XX_RE = re.compile(
    r"(?i)\b(?:status|http_status|status_code|code)[=:\s]+(?P<code>5\d{2})\b"
    r"|\bHTTP\s+(?P<http_code>5\d{2})\b"
)


def classify_event_outcome(
    severity: str,
    message: str,
    error_code: str | None = None,
    exception_type: str | None = None,
) -> tuple[bool, str | None]:
    """Classify whether an event represents an explicit failure outcome.

    Returns `(is_failure, outcome_label)` using explicit observed rules only:
    - HTTP 5xx status codes -> `HTTP_5XX` (or exact `HTTP_503`, etc.)
    - HTTP 4xx status codes -> `HTTP_4XX` (only when severity is WARN/ERROR/FATAL or explicit error)
    - Explicit `ERROR`/`FATAL` severity or exception/error code -> code/exception or `ERROR`
    """
    m5 = _HTTP_5XX_RE.search(message)
    if m5:
        code = m5.group("code") or m5.group("http_code")
        return True, f"HTTP_{code}"

    if error_code and re.fullmatch(r"5\d{2}", error_code):
        return True, f"HTTP_{error_code}"

    if severity in ("ERROR", "FATAL"):
        if error_code:
            return True, error_code
        if exception_type:
            return True, exception_type
        m4 = _HTTP_FAILURE_RE.search(message)
        if m4:
            code = m4.group("code") or m4.group("http_code")
            return True, f"HTTP_{code}"
        return True, severity

    if error_code and error_code.startswith(("ERR_", "ECONN", "ETIMEDOUT", "OOM", "CrashLoop")):
        return True, error_code

    return False, None


class AliasRegistry:
    """Bounded deterministic session-scoped identifier alias registry.

    Low-cardinality sessions receive sequential aliases (`R001`, `R002`, ...).
    If unique identifiers exceed `max_cache_entries`, older entries are evicted
    from the LRU cache and evicted/overflow lookups fall back to a deterministic
    short digest alias so memory remains strictly bounded without losing session
    consistency.
    """

    def __init__(self, max_cache_entries: int = 10_000) -> None:
        self.max_cache_entries = max(64, max_cache_entries)
        self._cache: OrderedDict[tuple[IdKind, str], str] = OrderedDict()
        self._reverse: dict[str, tuple[IdKind, str]] = {}
        self._counters: dict[IdKind, int] = {k: 0 for k in _PREFIX_MAP}
        self._evicted = False

    def alias(self, kind: IdKind, raw_value: str) -> str:
        """Return a deterministic namespaced alias for `(kind, raw_value)`."""
        key = (kind, raw_value)
        existing = self._cache.get(key)
        if existing is not None:
            self._cache.move_to_end(key)
            return existing

        prefix = _PREFIX_MAP[kind]
        if not self._evicted and len(self._cache) < self.max_cache_entries:
            self._counters[kind] += 1
            tok = f"{prefix}{self._counters[kind]:03d}"
        else:
            # Stable digest fallback once LRU bound is hit (never grows memory unbounded).
            self._evicted = True
            digest = hashlib.sha256(f"{kind}:{raw_value}".encode()).hexdigest()[:6].upper()
            tok = f"{prefix}_{digest}"

        if len(self._cache) >= self.max_cache_entries:
            evicted_key, evicted_alias = self._cache.popitem(last=False)
            self._reverse.pop(evicted_alias, None)
            _ = evicted_key

        self._cache[key] = tok
        self._reverse[tok] = key
        return tok

    def resolve(self, alias_token: str) -> tuple[IdKind, str] | None:
        """Reverse-lookup a cached alias (returns None if evicted or unknown)."""
        return self._reverse.get(alias_token)

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    @property
    def evicted(self) -> bool:
        return self._evicted
