"""Tests verifying secrets never leak into summaries or evidence expansion."""

from __future__ import annotations

from pathlib import Path

from loglens import compress

SECRETS = [
    "SuperSecretDbPass!99",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.fakeSig987654321",
    "sk-proj-fakeSecretApiKeyValue9876543210",
    "AKIAIOSFODNN7EXAMPLE",
    "TopSecretUserPass!",
    "do-not-expose-json-secret",
]


def test_secrets_redacted_in_summary_and_expand_for_file(tmp_path: Path) -> None:
    log_file = tmp_path / "secrets.log"
    log_file.write_text(
        "\n".join(
            [
                "2026-12-22T14:00:00Z INFO app: dsn=postgres://user:SuperSecretDbPass!99@db:5432/prod",
                "2026-12-22T14:00:01Z WARN auth: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.fakeSig987654321",
                "2026-12-22T14:00:02Z ERROR api: failed api_key=sk-proj-fakeSecretApiKeyValue9876543210",
                "2026-12-22T14:00:03Z ERROR s3: bad key AKIAIOSFODNN7EXAMPLE",
                "2026-12-22T14:00:04Z ERROR login: failed user=alice password=TopSecretUserPass!",
                '{"timestamp":"2026-12-22T14:00:05Z","level":"ERROR","message":"db fail","db_secret":"do-not-expose-json-secret"}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "test.db"
    result = compress(log_file, token_budget=4096, tokenizer="approx", db_path=db_path)

    for secret in SECRETS:
        assert secret not in result.summary, f"Secret leaked in summary: {secret}"

    for cluster in result.payload.clusters:
        expanded = result.expand(cluster.ref_id)
        for ev in expanded.events:
            for secret in SECRETS:
                assert secret not in ev.raw_redacted, f"Secret leaked in expand: {secret}"
                assert secret not in ev.message, f"Secret leaked in message: {secret}"


def test_secrets_redacted_for_stdin_iterable(tmp_path: Path) -> None:
    lines = [
        "2026-12-22T14:00:00Z ERROR login: failed password=TopSecretUserPass!",
        "2026-12-22T14:00:01Z ERROR s3: bad key AKIAIOSFODNN7EXAMPLE",
    ]
    db_path = tmp_path / "stdin.db"
    result = compress(lines, token_budget=4096, tokenizer="approx", db_path=db_path)
    assert "TopSecretUserPass!" not in result.summary
    assert "AKIAIOSFODNN7EXAMPLE" not in result.summary
    for c in result.payload.clusters:
        ev_text = "\n".join(e.raw_redacted for e in result.expand(c.ref_id).events)
        assert "TopSecretUserPass!" not in ev_text
        assert "AKIAIOSFODNN7EXAMPLE" not in ev_text
