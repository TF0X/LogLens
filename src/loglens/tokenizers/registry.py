"""Pluggable tokenizer interface and implementations."""

from __future__ import annotations

import math
import re
from abc import ABC, abstractmethod

from loglens.models import TokenizerInfo

_APPROX_SPLIT_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


class Tokenizer(ABC):
    """Abstract interface for counting tokens in text."""

    name: str
    is_exact: bool

    @abstractmethod
    def count(self, text: str) -> int:
        """Return token count for `text`."""

    def info(self) -> TokenizerInfo:
        return TokenizerInfo(name=self.name, is_exact=self.is_exact)


class ApproximateTokenizer(Tokenizer):
    """Deterministic fallback heuristic tokenizer (explicitly marked non-exact)."""

    name = "approx"
    is_exact = False

    def count(self, text: str) -> int:
        if not text:
            return 0
        # Blend word/punctuation count with char estimate for UUIDs and paths.
        char_est = math.ceil(len(text) / 4.0)
        piece_est = len(_APPROX_SPLIT_RE.findall(text))
        return max(1, round(0.55 * char_est + 0.45 * piece_est))


class TiktokenTokenizer(Tokenizer):
    """Exact tokenizer backed by OpenAI's tiktoken encodings."""

    is_exact = True

    def __init__(self, encoding_name: str = "o200k_base") -> None:
        import tiktoken

        self.name = encoding_name
        self._encoding = tiktoken.get_encoding(encoding_name)

    def count(self, text: str) -> int:
        if not text:
            return 0
        return len(self._encoding.encode(text, disallowed_special=()))


def get_tokenizer(name: str = "o200k_base") -> Tokenizer:
    """Instantiate a tokenizer by name (`o200k_base`, `cl100k_base`, or `approx`)."""
    if name == "approx":
        return ApproximateTokenizer()
    if name in ("o200k_base", "cl100k_base"):
        return TiktokenTokenizer(name)
    raise ValueError(
        f"Unsupported tokenizer '{name}'. Expected one of: o200k_base, cl100k_base, approx."
    )
