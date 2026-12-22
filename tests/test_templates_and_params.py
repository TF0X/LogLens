"""Tests for Drain3 template mining, semantic separation, and parameter profiling."""

from __future__ import annotations

from pathlib import Path

from loglens import compress


def test_repetitive_db_timeouts_compressed_with_stats(tmp_path: Path) -> None:
    lines = [
        "2026-12-22T14:00:01Z ERROR payment-svc: DB timeout after 3000ms request_id=abc",
        "2026-12-22T14:00:02Z ERROR payment-svc: DB timeout after 4000ms request_id=xyz",
        "2026-12-22T14:00:03Z ERROR payment-svc: DB timeout after 3500ms request_id=def",
    ]
    result = compress(lines, token_budget=2048, tokenizer="approx", db_path=tmp_path / "db.sqlite")
    assert result.event_count == 3
    assert result.template_count == 1
    cluster = result.payload.clusters[0]
    assert cluster.count == 3
    assert "timeout after <*>ms" in cluster.template
    dur_params = [p for p in cluster.parameters if p.name == "duration" and p.numeric is not None]
    assert dur_params, f"Expected duration numeric stats in {cluster.parameters}"
    assert dur_params[0].numeric.min == 3000.0
    assert dur_params[0].numeric.max == 4000.0
    assert dur_params[0].numeric.avg == 3500.0
    assert set(cluster.request_ids_sample) == {"abc", "xyz", "def"}


def test_distinct_errors_are_not_merged(tmp_path: Path) -> None:
    lines = [
        "2026-12-22T14:00:01Z ERROR auth-svc: Request failed due to AuthenticationError user=alice",
        "2026-12-22T14:00:02Z ERROR auth-svc: Request failed due to AuthorizationError user=alice",
        "2026-12-22T14:00:03Z WARN auth-svc: JWT validation failed: expired error_code=ERR_JWT_EXPIRED",
        "2026-12-22T14:00:04Z WARN auth-svc: JWT validation failed: invalid signature error_code=ERR_JWT_SIG",
    ]
    result = compress(lines, token_budget=2048, tokenizer="approx", db_path=tmp_path / "sep.sqlite")
    assert result.event_count == 4
    assert result.template_count == 4


def test_info_config_change_not_discarded_under_tight_budget(tmp_path: Path) -> None:
    lines = [
        "2026-12-22T14:00:00Z INFO config-svc: Configuration changed from db_pool_max=50 to db_pool_max=5"
    ]
    for i in range(40):
        lines.append(
            f"2026-12-22T14:00:{i % 60:02d}Z ERROR svc-{i % 5}: Noise event type_{i} detail=alpha_{i}"
        )
    result = compress(lines, token_budget=550, tokenizer="approx", db_path=tmp_path / "cfg.sqlite")
    # Config change logged at INFO should still appear in included templates.
    included_cfg = [
        c for c in result.payload.clusters if c.config_change_hint and int(c.detail_level) > 0
    ]
    assert included_cfg, "INFO configuration change should be preserved under tight budget"
    assert "Configuration changed" in result.summary
