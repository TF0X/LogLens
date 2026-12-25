"""Configuration change detection and temporal association with anomalies.

Explicitly marks every link as `Relationship: Temporal correlation` and
`Causality: Unverified` — never claiming causation from temporal proximity alone.
"""

from __future__ import annotations

import re
from typing import Any

from loglens.temporal.windows import format_utc_hms, format_utc_iso, normalize_timestamp_utc

# Patterns covering config updates, env changes, deployments, versions, limits,
# connection pools, rollbacks, and restarts.
_CHANGE_KIND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "rollback",
        re.compile(r"(?i)\b(?:rollback|rolled\s+back|reverted|reverting)\b"),
    ),
    (
        "deployment",
        re.compile(r"(?i)\b(?:deploy(?:ed|ment|ing)?|release[d]?|rollout|canary|promoted)\b"),
    ),
    (
        "restart",
        re.compile(r"(?i)\b(?:restart(?:ed|ing)?|pod\s+restarted|reboot(?:ed)?|reloading)\b"),
    ),
    (
        "pool_change",
        re.compile(
            r"(?i)\b(?:pool[_\s]?(?:size|max|min|timeout|limit)|max_connections|min_connections|"
            r"db_pool\w*|db_max_conns)\b"
        ),
    ),
    (
        "resource_limit",
        re.compile(
            r"(?i)\b(?:memory_limit|cpu_limit|mem_limit|oom_limit|rate_limit|"
            r"timeout_ms|request_timeout|limit\s+changed)\b"
        ),
    ),
    (
        "env_change",
        re.compile(r"(?i)\b(?:env(?:ironment)?\s+(?:var|variable|change|updated)|setenv)\b"),
    ),
    (
        "version_change",
        re.compile(r"(?i)\b(?:version\s+(?:changed|updated)|image\s+updated|upgraded\s+from)\b"),
    ),
    (
        "config_update",
        re.compile(
            r"(?i)\b(?:config(?:uration)?\s+(?:change|changed|updated|reload(?:ed)?)|"
            r"setting\s+(?:changed|updated)|feature\s+flag)\b"
        ),
    ),
)

# Before/after extraction forms:
# 1) "changed from key=40 to key=4"
_KV_FROM_TO_RE = re.compile(
    r"(?i)(?:changed|updated|rolled\s+back|reverted)\s+from\s+"
    r"(?P<k1>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?P<v1>[^\s,;]+)\s+"
    r"to\s+(?:(?P<k2>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*)?(?P<v2>[^\s,;]+)"
)
# 2) "max_connections changed from 40 to 4" / "max_connections: 40 -> 4"
_PARAM_FROM_TO_RE = re.compile(
    r"(?i)(?P<param>[A-Za-z_][A-Za-z0-9_.-]{1,40})\s*(?:[:=]\s*|\s+(?:changed|updated|reverted)\s+from\s+)"
    r"(?P<before>[A-Za-z0-9_.:/-]+)\s*(?:->|→|\s+to\s+)\s*(?P<after>[A-Za-z0-9_.:/-]+)"
)
# 3) "from 40 to 4" fallback when parameter appears elsewhere
_PLAIN_FROM_TO_RE = re.compile(
    r"(?i)\bfrom\s+(?P<before>[A-Za-z0-9_.:/-]+)\s+to\s+(?P<after>[A-Za-z0-9_.:/-]+)"
)
# 4) Explicit key=value for before/after/old/new
_OLD_NEW_KEYS = ("old", "prev", "previous", "before", "from")
_NEW_KEYS = ("new", "after", "to", "current")
_PARAM_KEYS = ("param", "parameter", "key", "setting", "config_key", "env")

_FAST_TRIGGERS = (
    "changed",
    "updated",
    "rollback",
    "rolled back",
    "revert",
    "deploy",
    "rollout",
    "canary",
    "restart",
    "reboot",
    "reload",
    "setenv",
    "upgraded",
    "set to",
    "feature flag",
    "->",
    "→",
)


def extract_config_change(
    *,
    message: str,
    timestamp_raw: str | None,
    service: str | None,
    ref_id: str,
    inline_params: dict[str, str] | None = None,
    seq: int = 0,
    msg_lower: str | None = None,
) -> dict[str, Any] | None:
    """Detect whether a log event represents a configuration/deployment/rollback change."""
    if not message:
        return None
    low = msg_lower if msg_lower is not None else message.lower()
    matched_trigger = False
    for t in _FAST_TRIGGERS:
        if t in low:
            matched_trigger = True
            break
    if not matched_trigger:
        return None

    change_kind: str | None = None
    for kind, pattern in _CHANGE_KIND_PATTERNS:
        if pattern.search(message):
            change_kind = kind
            break
    if change_kind is None:
        return None

    # Require change semantics for pure resource/pool mentions (avoid false positives on
    # normal errors like "Connection pool exhausted max=5").
    if change_kind in ("pool_change", "resource_limit") and not re.search(
        r"(?i)\b(?:changed|updated|set\s+to|from\s+\S+\s+to|->|→|rollback|reverted|reload|loaded)\b",
        message,
    ):
        return None

    param_name: str | None = None
    before_val: str | None = None
    after_val: str | None = None

    kv_m = _KV_FROM_TO_RE.search(message)
    if kv_m:
        param_name = kv_m.group("k1")
        before_val = kv_m.group("v1")
        after_val = kv_m.group("v2")
    else:
        p_m = _PARAM_FROM_TO_RE.search(message)
        if p_m:
            candidate = p_m.group("param")
            if candidate.lower() not in ("changed", "updated", "from", "config", "configuration"):
                param_name = candidate
                before_val = p_m.group("before")
                after_val = p_m.group("after")
        if param_name is None:
            inline = inline_params or {}
            for pk in _PARAM_KEYS:
                if pk in inline:
                    param_name = inline[pk]
                    break
            for ok in _OLD_NEW_KEYS:
                if ok in inline:
                    before_val = inline[ok]
                    break
            for nk in _NEW_KEYS:
                if nk in inline:
                    after_val = inline[nk]
                    break
            if before_val is None and after_val is None:
                plain_m = _PLAIN_FROM_TO_RE.search(message)
                if plain_m:
                    before_val = plain_m.group("before")
                    after_val = plain_m.group("after")

    epoch_s = normalize_timestamp_utc(timestamp_raw=timestamp_raw)
    return {
        "seq": seq,
        "change_kind": change_kind,
        "parameter": param_name,
        "before": before_val,
        "after": after_val,
        "timestamp": format_utc_iso(epoch_s) if epoch_s is not None else timestamp_raw,
        "time_hms": format_utc_hms(epoch_s) if epoch_s is not None else None,
        "epoch_s": epoch_s,
        "service": service,
        "evidence_ref": ref_id,
        "summary": message[:240],
        "is_rollback": change_kind == "rollback",
    }


def correlate_config_changes_with_anomalies(
    changes: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    *,
    window_seconds: int = 300,
    max_results: int = 25,
) -> list[dict[str, Any]]:
    """Link configuration changes to subsequent anomalies within `window_seconds`.

    Strictly labels every association as `Temporal correlation` with
    `Causality: Unverified`.
    """
    ordered = sorted(
        changes,
        key=lambda c: (c.get("epoch_s") is None, c.get("epoch_s") or 0.0, c.get("seq", 0)),
    )
    results: list[dict[str, Any]] = []
    for idx, chg in enumerate(ordered[:max_results], start=1):
        rec = dict(chg)
        rec["change_id"] = f"C{idx:03d}"
        rec["associated_anomaly"] = None
        rec["time_delta_s"] = None
        rec["relationship"] = "Observed change"
        rec["causality"] = "Unverified"

        c_epoch = chg.get("epoch_s")
        c_svc = chg.get("service")
        best_anom: dict[str, Any] | None = None
        best_key: tuple[int, float, str] | None = None

        if c_epoch is not None and anomalies:
            for anom in anomalies:
                a_start = anom.get("window_start_epoch")
                if a_start is None:
                    continue
                delta = a_start - c_epoch
                if delta < 0 or delta > window_seconds:
                    continue
                a_svcs = anom.get("services") or []
                same_svc = 0 if (c_svc and a_svcs and c_svc in a_svcs) else 1
                key = (same_svc, float(delta), str(anom.get("anomaly_id", "")))
                if best_key is None or key < best_key:
                    best_key = key
                    best_anom = anom

        if best_anom is not None and best_key is not None:
            rec["associated_anomaly"] = best_anom["anomaly_id"]
            rec["time_delta_s"] = round(best_key[1], 2)
            rec["relationship"] = "Temporal correlation"
            rec["causality"] = "Unverified"

        results.append(rec)
    return results
