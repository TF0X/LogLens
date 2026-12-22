"""Tests for token budget enforcement, tokenizer reporting, and determinism."""

from __future__ import annotations

from pathlib import Path

import pytest

from loglens import BudgetTooSmallError, compress
from loglens.tokenizers import get_tokenizer


def _repetitive_lines(count: int = 80) -> list[str]:
    return [
        f"2026-12-22T14:00:{i % 60:02d}Z ERROR svc-{i % 3}: DB timeout after {3000 + i}ms request_id=req-{i:04d}"
        for i in range(count)
    ]


def test_budget_too_small_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(BudgetTooSmallError) as exc_info:
        compress(
            _repetitive_lines(10),
            token_budget=15,
            tokenizer="approx",
            db_path=tmp_path / "b.sqlite",
        )
    assert exc_info.value.minimum_required > 15
    assert exc_info.value.requested_budget == 15


def test_exact_tokenizers_respect_budget(tmp_path: Path) -> None:
    lines = _repetitive_lines(120)
    # Also add variety so optimizer actually has to downgrade/omit under tight budget.
    for i in range(25):
        lines.append(
            f"2026-12-22T14:05:{i:02d}Z WARN worker: Unique operational warning code=W{i:03d} item=job_{i}"
        )
    for tok_name in ("o200k_base", "cl100k_base"):
        tok = get_tokenizer(tok_name)
        budget = 450
        res = compress(
            lines,
            token_budget=budget,
            tokenizer=tok_name,  # type: ignore[arg-type]
            db_path=tmp_path / f"{tok_name}.sqlite",
        )
        assert res.payload.metadata.tokenizer.is_exact is True
        actual = tok.count(res.summary)
        assert actual <= budget, f"{tok_name}: actual={actual} > budget={budget}"
        assert res.token_count == actual


def test_approx_tokenizer_marked_non_exact(tmp_path: Path) -> None:
    res = compress(
        _repetitive_lines(15),
        token_budget=1024,
        tokenizer="approx",
        db_path=tmp_path / "approx.sqlite",
    )
    assert res.payload.metadata.tokenizer.is_exact is False
    assert "approx" in res.summary


def test_deterministic_output(tmp_path: Path) -> None:
    lines = _repetitive_lines(50)
    db = tmp_path / "det.sqlite"
    r1 = compress(lines, token_budget=1024, tokenizer="approx", db_path=db)
    r2 = compress(lines, token_budget=1024, tokenizer="approx", db_path=db)
    assert r1.session_id == r2.session_id
    assert r1.summary == r2.summary
    assert r1.compression_ratio == r2.compression_ratio
