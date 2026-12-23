"""Pluggable tokenizer interface with batch encoding and bounded LRU caching."""

from __future__ import annotations

import math
import re
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import Sequence

from loglens.models import TokenizerInfo

_APPROX_SPLIT_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


class Tokenizer(ABC):
    """Abstract interface for counting tokens in text."""

    name: str
    is_exact: bool

    @abstractmethod
    def count(self, text: str) -> int:
        """Return exact (or estimated, if `not is_exact`) token count for `text`."""

    def count_batch(self, texts: Sequence[str], *, use_cache: bool = True) -> list[int]:
        """Count tokens for a batch of strings, preserving order and exact semantics."""
        return [self.count(t) for t in texts]

    def cache_stats(self) -> dict[str, int]:
        """Return optional cache telemetry (hits, misses, size)."""
        return {"hits": 0, "misses": 0, "size": 0}

    def info(self) -> TokenizerInfo:
        return TokenizerInfo(name=self.name, is_exact=self.is_exact)


class _BoundedTokenCache:
    """Bounded cache mapping exact text strings to integer token counts.

    Automatically pauses cache churn during streaming scans with near-zero hit
    rates (e.g., unique timestamps/UUIDs on every line) and resumes on reuse.
    """

    def __init__(self, max_entries: int = 16_384) -> None:
        self.max_entries = max(0, max_entries)
        self._data: OrderedDict[str, int] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self._consecutive_misses = 0
        self._skip_remaining = 0

    def get(self, text: str) -> int | None:
        if self.max_entries == 0:
            return None
        val = self._data.get(text)
        if val is not None:
            self.hits += 1
            self._consecutive_misses = 0
            self._skip_remaining = 0
            return val
        self.misses += 1
        self._consecutive_misses += 1
        return None

    def should_store(self, text: str) -> bool:
        if self.max_entries == 0 or len(text) > 1024:
            return False
        if self._skip_remaining > 0:
            self._skip_remaining -= 1
            return False
        if self._consecutive_misses >= 256 and self.hits * 20 < self.misses:
            # Low hit rate (<5%): skip storing for next 256 misses before probing again.
            self._skip_remaining = 256
            return False
        return True

    def put(self, text: str, count: int) -> None:
        if not self.should_store(text):
            return
        if len(self._data) >= self.max_entries:
            self._data.popitem(last=False)
        self._data[text] = count

    def stats(self) -> dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}


class ApproximateTokenizer(Tokenizer):
    """Deterministic fallback heuristic tokenizer (explicitly marked non-exact)."""

    name = "approx"
    is_exact = False

    def __init__(self, cache_max_entries: int = 16_384) -> None:
        self._cache = _BoundedTokenCache(cache_max_entries)

    def _compute(self, text: str) -> int:
        if not text:
            return 0
        char_est = math.ceil(len(text) / 4.0)
        piece_est = len(_APPROX_SPLIT_RE.findall(text))
        return max(1, round(0.55 * char_est + 0.45 * piece_est))

    def count(self, text: str) -> int:
        if not text:
            return 0
        cached = self._cache.get(text)
        if cached is not None:
            return cached
        val = self._compute(text)
        self._cache.put(text, val)
        return val

    def count_batch(self, texts: Sequence[str], *, use_cache: bool = True) -> list[int]:
        if not use_cache:
            return [self._compute(t) for t in texts]
        return [self.count(t) for t in texts]

    def cache_stats(self) -> dict[str, int]:
        return self._cache.stats()


class TiktokenTokenizer(Tokenizer):
    """Exact tokenizer backed by OpenAI's tiktoken encodings with adaptive LRU cache."""

    is_exact = True

    def __init__(
        self,
        encoding_name: str = "o200k_base",
        cache_max_entries: int = 16_384,
    ) -> None:
        import tiktoken

        self.name = encoding_name
        self._encoding = tiktoken.get_encoding(encoding_name)
        self._encode = self._encoding.encode
        self._cache = _BoundedTokenCache(cache_max_entries)

    def count(self, text: str) -> int:
        """Exact token count (used directly for final budget enforcement)."""
        if not text:
            return 0
        return len(self._encode(text, disallowed_special=()))

    def count_batch(self, texts: Sequence[str], *, use_cache: bool = True) -> list[int]:
        """Exact batch token counting avoiding `encode_batch` thread overhead on log lines."""
        encode = self._encode
        if not use_cache or self._cache.max_entries == 0:
            return [len(encode(t, disallowed_special=())) if t else 0 for t in texts]

        cache = self._cache
        data = cache._data
        results = [0] * len(texts)
        for idx, text in enumerate(texts):
            if not text:
                continue
            cached = data.get(text)
            if cached is not None:
                cache.hits += 1
                cache._consecutive_misses = 0
                cache._skip_remaining = 0
                results[idx] = cached
                continue
            cache.misses += 1
            cache._consecutive_misses += 1
            cnt = len(encode(text, disallowed_special=()))
            results[idx] = cnt
            cache.put(text, cnt)
        return results

    def cache_stats(self) -> dict[str, int]:
        return self._cache.stats()


def get_tokenizer(
    name: str = "o200k_base",
    *,
    cache_max_entries: int = 16_384,
) -> Tokenizer:
    """Instantiate a tokenizer by name (`o200k_base`, `cl100k_base`, or `approx`)."""
    if name == "approx":
        return ApproximateTokenizer(cache_max_entries=cache_max_entries)
    if name in ("o200k_base", "cl100k_base"):
        return TiktokenTokenizer(name, cache_max_entries=cache_max_entries)
    raise ValueError(
        f"Unsupported tokenizer '{name}'. Expected one of: o200k_base, cl100k_base, approx."
    )
