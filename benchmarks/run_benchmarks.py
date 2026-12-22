"""Reproducible benchmark suite for LogLens Phase 1 fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = [
    ("incident_app.log", 2048),
    ("structured_k8s.jsonl", 2048),
    ("repetitive_db.log", 2048),
]


def main() -> None:
    results = []
    for name, budget in FIXTURES:
        fixture_path = ROOT / "fixtures" / name
        if not fixture_path.exists():
            continue
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "loglens.cli",
                "benchmark",
                str(fixture_path),
                "--budget",
                str(budget),
                "--tokenizer",
                "o200k_base",
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        results.append(json.loads(proc.stdout))

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
