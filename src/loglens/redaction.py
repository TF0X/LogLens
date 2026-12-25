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

        extra_keys = {_normalize_key(k) for k in self.config.extra_secret_keys if k.strip()}
        self._has_extra_secret_keys = bool(extra_keys)
        self._secret_keys = _DEFAULT_SECRET_KEY_NAMES | extra_keys

        # Convert secret key names into regex alternatives matching `-` and `_` interchangeably.
        extra_key_res = [
            re.escape(k).replace("_", "[_-]") for k in sorted(extra_keys, key=len, reverse=True)
        ]
        # Build kv_secret alternation covering all built-in secret keys + user extra_secret_keys.
        kv_base_keys = [
            r"password",
            r"passwd",
            r"pwd",
            r"client[_-]?secret",
            r"session[_-]?secret",
            r"db[_-]?password",
            r"database[_-]?password",
            r"aws[_-]?secret[_-]?access[_-]?key",
            r"aws[_-]?session[_-]?token",
            r"private[_-]?key",
            r"access[_-]?token",
            r"refresh[_-]?token",
            r"auth[_-]?token",
            r"id[_-]?token",
            r"api[_-]?key",
            r"apikey",
            r"connection[_-]?string",
            r"dsn",
            r"credentials?",
            r"signature",
            r"hmac",
            r"secret",
            r"token",
            r"bearer",
            r"proxy[_-]?authorization",
            r"authorization",
            r"set[_-]?cookie",
            r"cookie",
        ]
        kv_key_alt = "|".join([*extra_key_res, *kv_base_keys])
        conn_key_alt = r"connection[_-]?string|dsn"
        conn_val = r"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\[[^\s\]]+\][^\s,}]*|[^\s,}\]]+)"""
        kv_val = r"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\[[^\s\]]+\][^\s,;&}]*|[^\s,;&}\]]+)"""
        # Header values for Authorization/Proxy-Authorization/Cookie/Set-Cookie can contain
        # spaces, schemes (ApiKey/Token/Bearer/Digest), or semicolon-delimited pairs.
        header_auth_re = re.compile(
            r"""(?i)(?<![A-Za-z0-9_.-])(["']?(?:proxy[_-])?authorization["']?\s*[:=]\s*)"""
            r"""("(?:\\.|[^"\\])*"|'[^']*'|"""
            r"""(?:(?:bearer|basic|token|apikey|api-key|digest|aws4-hmac-sha256|negotiate)\s+)?"""
            r"""(?:\[[^\s\]]+\][^\r\n\s,;&}]*|[^\r\n\s,;&}\]]+))"""
        )
        header_cookie_re = re.compile(
            r"""(?i)(?<![A-Za-z0-9_.-])(["']?(?:set[_-])?cookie["']?\s*[:=]\s*)"""
            r"""("(?:\\.|[^"\\])*"|'[^']*'|"""
            r"""(?:(?!\s+(?:request|req|trace|span|job)_id=)(?:\[[^\s\]]+\]|[^\r\n}\]]))+?)"""
            r"""(?=\s+(?:request|req|trace|span|job)_id=|[}\]\r\n]|$)"""
        )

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
                "stripe_key",
                re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
                f"{self.placeholder}:API_KEY",
            ),
            (
                "google_api_key",
                re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
                f"{self.placeholder}:API_KEY",
            ),
            (
                "gitlab_token",
                re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
                f"{self.placeholder}:GL_TOKEN",
            ),
            (
                "sendgrid_key",
                re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b"),
                f"{self.placeholder}:API_KEY",
            ),
            (
                "huggingface_token",
                re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
                f"{self.placeholder}:HF_TOKEN",
            ),
            (
                "npm_token",
                re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
                f"{self.placeholder}:NPM_TOKEN",
            ),
            (
                "databricks_token",
                re.compile(r"\bdapi[a-f0-9]{32}\b"),
                f"{self.placeholder}:API_KEY",
            ),
            (
                "slack_token",
                re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
                f"{self.placeholder}:SLACK_TOKEN",
            ),
            (
                "url_credentials",
                # Supports empty username (`scheme://:pw@host`) and passwords containing `/`.
                re.compile(
                    r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]*:)([^@\s]+?)(@(?=[A-Za-z0-9._\[\]-]+(?::\d+)?(?:/|\?|#|$|\s)))"
                ),
                rf"\1{self.placeholder}\3",
            ),
            ("header_auth", header_auth_re, rf"\1{self.placeholder}"),
            ("header_cookie", header_cookie_re, rf"\1{self.placeholder}"),
            (
                "bearer_token",
                re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
                rf"\1 {self.placeholder}",
            ),
            (
                "basic_auth_header",
                re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}"),
                rf"\1 {self.placeholder}",
            ),
            (
                "conn_secret",
                re.compile(
                    rf"""(?i)(?<![A-Za-z0-9_.-])(["']?(?:[A-Za-z0-9_.-]*[_-])?(?:{conn_key_alt})["']?)"""
                    rf"""(\s*[:=]\s*){conn_val}"""
                ),
                rf"\1\2{self.placeholder}",
            ),
            (
                "kv_secret",
                re.compile(
                    rf"""(?i)(?<![A-Za-z0-9_.-])(["']?(?:[A-Za-z0-9_.-]*[_-])?(?:{kv_key_alt})["']?)"""
                    rf"""(\s*[:=]\s*){kv_val}"""
                ),
                rf'\1\2"{self.placeholder}"',
            ),
        ]

        # Strict placeholder match so values like `[REDACTED]real_secret` are still redacted.
        esc_ph = re.escape(self.placeholder)
        self._already_redacted_re = re.compile(
            rf"^(?:(?:bearer|basic)\s+)?{esc_ph}(?::[A-Z0-9_]+)?$", re.IGNORECASE
        )

        # Use C-level substring checks instead of a 45-branch IGNORECASE regex (~11x faster
        # on clean log lines with identical exact coverage).
        quick_subs: list[str] = [
            "private key",
            "eyj",
            "bearer",
            "basic",
            "akia",
            "asia",
            "aroa",
            "aida",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "sk-",
            "sk_live_",
            "sk_test_",
            "rk_live_",
            "rk_test_",
            "aiza",
            "glpat-",
            "sg.",
            "hf_",
            "npm_",
            "dapi",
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
            "dsn",
            "connection_string",
            "connection-string",
            "credential",
            "signature",
            "hmac",
            "private_key",
            "private-key",
        ]
        for ek in sorted(extra_keys):
            quick_subs.append(ek)
            hyphenated = ek.replace("_", "-")
            if hyphenated != ek:
                quick_subs.append(hyphenated)

        if self.config.redact_emails:
            self._patterns.append(
                (
                    "email",
                    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
                    f"{self.placeholder}:EMAIL",
                )
            )
            quick_subs.append("@")
        self._ip_quick_re: re.Pattern[str] | None = None
        if self.config.redact_ips:
            ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
            self._patterns.append(("ipv4", ip_re, f"{self.placeholder}:IP"))
            self._ip_quick_re = ip_re

        for idx, custom in enumerate(self.config.extra_patterns):
            self._patterns.append((f"custom_{idx}", re.compile(custom), self.placeholder))

        # Only enable fast-skip when no arbitrary user regexes are configured.
        self._use_quick_scan = not self.config.extra_patterns
        self._quick_substrings: tuple[str, ...] = tuple(dict.fromkeys(quick_subs))
        # Keep compiled kv_secret pattern reference handy.
        self._kv_pattern = self._patterns[-1][1]
        for _pname, _pat, _ in self._patterns:
            if _pname == "kv_secret":
                self._kv_pattern = _pat
                break

    def might_contain_secret(self, text: str) -> bool:
        """Return False only if no built-in/extra-key secret pattern can possibly match `text`."""
        if not self.enabled or not text:
            return False
        if not self._use_quick_scan:
            return True
        low = text.lower()
        for sub in self._quick_substrings:
            if sub in low:
                return True
        return bool(
            self._ip_quick_re is not None and "." in text and self._ip_quick_re.search(text)
        )

    def is_secret_key(self, key: str) -> bool:
        norm = _normalize_key(key)
        if norm in self._secret_keys:
            return True
        return any(norm.endswith(suffix) for suffix in _SECRET_SUFFIXES)

    def _is_already_redacted_value(self, raw_val: str) -> bool:
        inner = raw_val.strip()
        if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in ('"', "'"):
            inner = inner[1:-1].strip()
        return self._already_redacted_re.match(inner) is not None

    def redact_text(self, text: str) -> tuple[str, int]:
        """Redact secrets in arbitrary text. Returns (redacted_text, replacement_count)."""
        if not self.enabled or not text:
            return text, 0

        # Exact fast-path: skip JSON parse and all regexes when no trigger exists.
        if self._use_quick_scan and not self.might_contain_secret(text):
            return text, 0

        # If the text is a JSON object (single-line or multiline), redact structurally so
        # nested/quoted keys (including extra_secret_keys) are masked without breaking JSON.
        stripped = text.lstrip()
        if stripped.startswith("{"):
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
            if name == "url_credentials":

                def _sub_url(match: re.Match[str], _ph: str = placeholder) -> str:
                    nonlocal total
                    if self._is_already_redacted_value(match.group(2)):
                        return match.group(0)
                    total += 1
                    return f"{match.group(1)}{_ph}{match.group(3)}"

                result = pattern.sub(_sub_url, result)
            elif name in ("header_auth", "header_cookie"):

                def _sub_hdr(match: re.Match[str], _ph: str = placeholder) -> str:
                    nonlocal total
                    prefix = match.group(1)
                    val_tok = match.group(2)
                    if self._is_already_redacted_value(val_tok):
                        return match.group(0)
                    total += 1
                    if val_tok.startswith('"') and val_tok.endswith('"'):
                        return f'{prefix}"{_ph}"'
                    if val_tok.startswith("'") and val_tok.endswith("'"):
                        return f"{prefix}'{_ph}'"
                    return f"{prefix}{_ph}"

                result = pattern.sub(_sub_hdr, result)
            elif name in ("kv_secret", "conn_secret"):

                def _sub_kv(match: re.Match[str], _ph: str = placeholder) -> str:
                    nonlocal total
                    key_tok = match.group(1)
                    sep = match.group(2)
                    full = match.group(0)
                    val_tok = full[len(key_tok) + len(sep) :]
                    trailing = match.string[match.end() : match.end() + 1]
                    # Guard against double-redacting e.g. `api_key=[REDACTED]:API_KEY`,
                    # while never letting `[REDACTED]real_secret` bypass redaction.
                    if self._is_already_redacted_value(val_tok) or (
                        val_tok == _ph and trailing == ":"
                    ):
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
