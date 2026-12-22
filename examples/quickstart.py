"""Reproducible LogLens Python SDK example comparing raw vs compressed output."""

from __future__ import annotations

from pathlib import Path

from loglens import compress

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "fixtures" / "repetitive_db.log"


def main() -> None:
    raw_lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    print("=== RAW LOG SAMPLE (first 6 of", len(raw_lines), "lines) ===")
    for line in raw_lines[:6]:
        print(line)
    print()

    result = compress(
        source=FIXTURE,
        token_budget=1024,
        tokenizer="o200k_base",
        persist_session=True,
    )
    print("=== COMPRESSED LOGLENS OUTPUT ===")
    print(result.summary)
    print()

    first_ref = result.payload.clusters[0].ref_id
    evidence = result.expand(first_ref, limit=2)
    print(
        f"=== EXPANDED EVIDENCE ({first_ref}, showing {len(evidence.events)} "
        f"of {evidence.total_matching_events}) ==="
    )
    for ev in evidence.events:
        print(ev.raw_redacted)


if __name__ == "__main__":
    main()
