"""Configurable secret and PII redaction engine with exact fast-path pre-screening.

Redaction is intentionally separate from identifier mapping so that sensitive
values are never exposed in templates, summaries, stored evidence, or expansion
endpoints by default.
"""

from __future__ import annotations

import json
import re
from typing import Any

from loglens.config import RedactionConfig

_DEFAULT_SECRET_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "x-api-key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "token",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "private_key",
        "aws_secret_access_key",
        "aws_session_token",
        "session_secret",
        "db_password",
        "database_password",
        "connection_string",
        "dsn",
        "bearer",
        "credential",
        "credentials",
        "signature",
        "hmac",
    }
)

_SECRET_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_api_key",
    "_apikey",
    "_access_token",
    "_refresh_token",
    "_auth_token",
    "_token",
)


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


class Redactor:
    """Applies deterministic regex and field-name secret redaction.

    Uses an exact single-pass trigger regex (`_quick_scan_re`) so clean lines
    bypass the full multi-regex sweep with zero change in redaction output.
    """

    def __init__(self, config: RedactionConfig | None = None) -> None:
        self.config = config or RedactionConfig()
        self.enabled = self.config.enabled
        self.placeholder = self.config.placeholder

        extra_keys = {_normalize_key(k) for k in self.config.extra_secret_keys}
        self._has_extra_secret_keys = bool(extra_keys)
        self._secret_keys = _DEFAULT_SECRET_KEY_NAMES | extra_keys

        self._patterns: list[tuple[str, re.Pattern[str], str]] = [
            (
                "private_key_block",
                re.compile(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
                    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
                ),
                self.placeholder,
            ),
            (
                "jwt",
                re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
                f"{self.placeholder}:JWT",
            ),
            (
                "bearer_token",
                re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{12,}"),
                rf"\1 {self.placeholder}",
            ),
            (
                "basic_auth_header",
                re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{12,}"),
                rf"\1 {self.placeholder}",
            ),
            (
                "aws_access_key",
                re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
                f"{self.placeholder}:AWS_KEY",
            ),
            (
                "github_token",
                re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
                f"{self.placeholder}:GH_TOKEN",
            ),
            (
                "github_pat",
                re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
                f"{self.placeholder}:GH_PAT",
            ),
            (
                "openai_like_key",
                re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
                f"{self.placeholder}:API_KEY",
            ),
            (
                "slack_token",
                re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
                f"{self.placeholder}:SLACK_TOKEN",
            ),
            (
                "url_credentials",
                re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s/]+)(@)"),
                rf"\1{self.placeholder}\3",
            ),
            (
                "kv_secret",
                re.compile(
                    r"""(?i)(["']?(?:[A-Za-z0-9_.-]*_)?(?:password|passwd|pwd|secret|client_secret|"""
                    r"""api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|"""
                    r"""id[_-]?token|session[_-]?secret|authorization|cookie)["']?)"""
                    r"""(\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;&}\]]+)"""
                ),
                rf'\1\2"{self.placeholder}"',
            ),
        ]

        quick_parts = [
            "PRIVATE KEY",
            "eyJ",
            "bearer",
            "basic",
            "AKIA",
            "ASIA",
            "AROA",
            "AIDA",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "sk-",
            "xox",
            "://",
            "password",
            "passwd",
            "pwd",
            "secret",
            "api_key",
            "api-key",
            "apikey",
            "token",
            "authorization",
            "cookie",
        ]

        if self.config.redact_emails:
            self._patterns.append(
                (
                    "email",
                    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
                    f"{self.placeholder}:EMAIL",
                )
            )
            quick_parts.append("@")
        if self.config.redact_ips:
            self._patterns.append(
                (
                    "ipv4",
                    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
                    f"{self.placeholder}:IP",
                )
            )
            quick_parts.append(r"\d+\.\d+\.\d+\.\d+")

        for idx, custom in enumerate(self.config.extra_patterns):
            self._patterns.append((f"custom_{idx}", re.compile(custom), self.placeholder))

        # Only enable fast-skip when no arbitrary user regexes are configured.
        self._quick_scan_re: re.Pattern[str] | None = (
            re.compile("|".join(quick_parts), re.IGNORECASE)
            if not self.config.extra_patterns
            else None
        )
        # Keep compiled kv_secret pattern reference handy.
        self._kv_pattern = self._patterns[10][1]

    def might_contain_secret(self, text: str) -> bool:
        """Return False only if no built-in secret pattern can possibly match `text`."""
        if not self.enabled or not text:
            return False
        if self._quick_scan_re is None:
            return True
        return self._quick_scan_re.search(text) is not None

    def is_secret_key(self, key: str) -> bool:
        norm = _normalize_key(key)
        if norm in self._secret_keys:
            return True
        return any(norm.endswith(suffix) for suffix in _SECRET_SUFFIXES)

    def redact_text(self, text: str) -> tuple[str, int]:
        """Redact secrets in arbitrary text. Returns (redacted_text, replacement_count)."""
        if not self.enabled or not text:
            return text, 0

        # Exact fast-path: skip JSON parse and all 12+ regexes when no trigger exists.
        if self._quick_scan_re is not None and self._quick_scan_re.search(text) is None:
            return text, 0

        # If the text is a single JSON object, redact structurally so nested/quoted keys
        # (including extra_secret_keys) are masked cleanly without breaking JSON syntax.
        stripped = text.lstrip()
        if stripped.startswith("{") and "\n" not in text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                redacted_obj, cnt = self.redact_mapping(parsed)
                if cnt > 0:
                    return json.dumps(redacted_obj, separators=(",", ":")), cnt
                return text, 0

        total = 0
        result = text
        placeholder = self.placeholder
        for name, pattern, replacement in self._patterns:
            if name == "kv_secret":

                def _sub_kv(match: re.Match[str], _ph: str = placeholder) -> str:
                    nonlocal total
                    key_tok = match.group(1)
                    sep = match.group(2)
                    full = match.group(0)
                    val_tok = full[len(key_tok) + len(sep) :]
                    trailing = match.string[match.end() : match.end() + 1]
                    if _ph in val_tok or (val_tok + trailing).startswith(_ph):
                        return full
                    total += 1
                    if val_tok.startswith('"') and val_tok.endswith('"'):
                        return f'{key_tok}{sep}"{_ph}"'
                    if val_tok.startswith("'") and val_tok.endswith("'"):
                        return f"{key_tok}{sep}'{_ph}'"
                    return f"{key_tok}{sep}{_ph}"

                result = pattern.sub(_sub_kv, result)
            else:
                result, count = pattern.subn(replacement, result)
                total += count
        return result, total

    def redact_value(self, key: str, value: Any) -> tuple[Any, int]:
        """Redact a structured field value using both key-name and regex rules."""
        if not self.enabled:
            return value, 0
        if self.is_secret_key(key) and value not in (None, ""):
            if isinstance(value, str) and value.startswith(self.placeholder):
                return value, 0
            return self.placeholder, 1
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            total = 0
            out = []
            for item in value:
                redacted_item, cnt = self.redact_value(key, item)
                out.append(redacted_item)
                total += cnt
            return out, total
        return value, 0

    def redact_mapping(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Recursively redact a dictionary without mutating the original."""
        if not self.enabled:
            return dict(data), 0
        total = 0
        out: dict[str, Any] = {}
        for key, value in data.items():
            redacted_val, cnt = self.redact_value(key, value)
            out[key] = redacted_val
            total += cnt
        return out, total
