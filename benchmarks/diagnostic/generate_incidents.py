"""Deterministic generator for 12 synthetic diagnostic incident scenarios.

Ground truth files are written strictly separately under `ground_truth/` and are
never read by the LogLens compression engine.
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SCENARIOS_DIR = BASE_DIR / "scenarios"
GROUND_TRUTH_DIR = BASE_DIR / "ground_truth"


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _write_scenario(
    name: str,
    lines: list[str],
    gt: dict,
) -> None:
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
    GROUND_TRUTH_DIR.mkdir(parents=True, exist_ok=True)
    (SCENARIOS_DIR / f"{name}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (GROUND_TRUTH_DIR / f"{name}.json").write_text(
        json.dumps(gt, indent=2) + "\n", encoding="utf-8"
    )


def _add_noise(
    lines: list[str],
    rng: random.Random,
    base: datetime,
    duration_s: int,
    count: int = 240,
    include_missing_ts: bool = True,
) -> None:
    for i in range(count):
        t = rng.uniform(0, duration_s)
        req = f"bg-{i:05d}"
        if include_missing_ts and i == count // 3:
            lines.append(f"INFO api-gateway: Healthcheck ok status=200 request_id={req}")
            continue
        if i % 30 == 0:
            lines.append(
                f"{_iso(base, t)} WARN cache-svc: Cache miss ratio elevated "
                f"pct={rng.randint(15, 25)}% request_id={req}"
            )
        else:
            lines.append(
                f"{_iso(base, t)} INFO api-gateway: GET /health status=200 "
                f"latency={rng.randint(5, 28)}ms request_id={req}"
            )


def _build_scenario(idx: int, name: str, rng: random.Random) -> None:
    # Randomize incident start time deterministically per scenario.
    hour = rng.randint(0, 20)
    minute = rng.randint(0, 40)
    base = datetime(2026, 12, 20, hour, minute, 0, tzinfo=UTC)
    duration_s = 600  # 10-minute window
    inc_start = rng.randint(180, 260)
    inc_end = inc_start + 90

    lines: list[str] = []
    _add_noise(lines, rng, base, duration_s, count=240)

    # Misleading unrelated config change well outside the incident service/window.
    lines.append(
        f"{_iso(base, 20)} INFO docs-svc: Configuration changed from theme=light to theme=dark"
    )

    gt: dict = {
        "scenario": name,
        "has_incident": name != "healthy_workload",
        "incident_window_start": None,
        "incident_window_end": None,
        "unique_failed_requests": 0,
        "expected_keywords": [],
        "has_config_change": False,
        "expected_config_param": None,
        "expected_config_before": None,
        "expected_config_after": None,
        "has_rollback": False,
        "expects_correlation": False,
        "expected_recovery": "INSUFFICIENT_DATA",
    }

    if name == "healthy_workload":
        for i in range(60):
            t = rng.uniform(0, duration_s)
            lines.append(
                f"{_iso(base, t)} INFO checkout: POST /cart status=200 "
                f"latency={rng.randint(15, 45)}ms request_id=ok-{i:04d}"
            )
        _write_scenario(name, lines, gt)
        return

    gt["incident_window_start"] = _iso(base, inc_start)
    gt["incident_window_end"] = _iso(base, inc_end)

    if name == "db_pool_exhaustion":
        gt.update(
            {
                "unique_failed_requests": 32,
                "expected_keywords": ["PoolExhaustedException", "pool"],
                "has_config_change": True,
                "expected_config_param": "max_connections",
                "expected_config_before": "40",
                "expected_config_after": "4",
                "has_rollback": True,
                "expected_recovery": "PARTIAL_RECOVERY",
            }
        )
        lines.append(
            f"{_iso(base, inc_start - 3)} INFO database: Configuration changed "
            "from max_connections=40 to max_connections=4"
        )
        for i in range(32):
            req = f"db-req-{i:04d}"
            t = inc_start + (i / 32) * 85
            # Duplicate retry with same request_id to test deduplication!
            for attempt in (1, 2):
                lines.append(
                    f"{_iso(base, t + attempt * 0.2)} ERROR database: Connection pool exhausted "
                    f"wait_ms={rng.randint(1500, 3200)} request_id={req}\n"
                    "Traceback (most recent call last):\n"
                    '  File "/app/checkout/db.py", line 142, in acquire\n'
                    "    return pool.get_conn(timeout=1.5)\n"
                    "PoolExhaustedException: no idle connections"
                )
        lines.append(
            f"{_iso(base, inc_end + 5)} INFO database: Rollback completed: "
            "max_connections changed from 4 to 40"
        )
        # Two post-rollback residual failures
        for r in range(2):
            lines.append(
                f"{_iso(base, inc_end + 25 + r * 10)} ERROR database: "
                f"Connection pool exhausted wait_ms=1600 request_id=db-res-{r}"
            )
        gt["unique_failed_requests"] = 34

    elif name == "k8s_crashloop":
        gt.update(
            {
                "unique_failed_requests": 24,
                "expected_keywords": ["CrashLoopBackOff"],
                "expected_recovery": "ONGOING",
            }
        )
        gt["incident_window_end"] = _iso(base, duration_s)
        span = max(90.0, duration_s - inc_start)
        for i in range(24):
            t = inc_start + (i / 23) * (span - 2.0)
            lines.append(
                f"{_iso(base, t)} ERROR kubelet: Back-off restarting failed container "
                f"error_code=CrashLoopBackOff pod=billing-{i % 2} request_id=k8s-cl-{i:03d}"
            )

    elif name == "oomkilled":
        gt.update(
            {
                "unique_failed_requests": 21,
                "expected_keywords": ["OOMKilled"],
                "expected_recovery": "PARTIAL_RECOVERY",
            }
        )
        for i in range(18):
            t = inc_start + (i / 18) * 80
            lines.append(
                f"{_iso(base, t)} FATAL kubelet: Container terminated "
                f"error_code=OOMKilled exit_code=137 pod=worker-{i % 3} request_id=oom-{i:03d}"
            )
        # Low-rate trailing residual OOMs after peak (genuinely partial recovery, not full stop).
        for r in range(3):
            t = inc_end + 80 + r * ((duration_s - inc_end - 90) / 2.0)
            lines.append(
                f"{_iso(base, t)} FATAL kubelet: Container terminated "
                f"error_code=OOMKilled exit_code=137 pod=worker-{r % 3} request_id=oom-res-{r:03d}"
            )

    elif name == "dns_failure":
        gt.update(
            {
                "unique_failed_requests": 28,
                "expected_keywords": ["dns"],
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(28):
            t = inc_start + (i / 28) * 75
            lines.append(
                f"{_iso(base, t)} ERROR orders-svc: DNS resolution failed for "
                f"payments.internal error_code=EAI_AGAIN request_id=dns-{i:03d}"
            )

    elif name == "auth_expired":
        gt.update(
            {
                "unique_failed_requests": 30,
                "expected_keywords": ["ERR_JWT_EXPIRED"],
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(30):
            t = inc_start + (i / 30) * 80
            lines.append(
                f"{_iso(base, t)} ERROR auth-svc: JWT validation failed: expired "
                f"error_code=ERR_JWT_EXPIRED status=401 request_id=jwt-{i:03d}"
            )

    elif name == "redis_connectivity":
        gt.update(
            {
                "unique_failed_requests": 25,
                "expected_keywords": ["ECONNREFUSED", "Redis"],
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(25):
            t = inc_start + (i / 25) * 80
            lines.append(
                f"{_iso(base, t)} ERROR session-svc: Redis connectivity error "
                f"error_code=ECONNREFUSED host=redis-01:6379 request_id=red-{i:03d}"
            )

    elif name == "deployment_regression":
        gt.update(
            {
                "unique_failed_requests": 42,
                "expected_keywords": ["503", "timeout"],
                "has_config_change": True,
                "expected_config_param": "pool_timeout",
                "expected_config_before": "5000",
                "expected_config_after": "250",
                "has_rollback": True,
                "expected_recovery": "PARTIAL_RECOVERY",
            }
        )
        lines.append(
            f"{_iso(base, inc_start - 2)} INFO checkout: Deployment rollout "
            "pool_timeout changed from 5000 to 250"
        )
        for i in range(40):
            t = inc_start + (i / 40) * 85
            req = f"dep-{i:04d}"
            # Retry for same request_id
            lines.append(
                f"{_iso(base, t)} ERROR checkout: POST /checkout failed status=503 "
                f"timeout after 250ms request_id={req}"
            )
            if i % 4 == 0:
                lines.append(
                    f"{_iso(base, t + 0.1)} ERROR checkout: POST /checkout failed status=503 "
                    f"timeout after 250ms request_id={req}"
                )
        lines.append(
            f"{_iso(base, inc_end + 4)} INFO checkout: Rollback completed "
            "pool_timeout changed from 250 to 5000"
        )
        for r in range(2):
            lines.append(
                f"{_iso(base, inc_end + 30 + r * 5)} ERROR checkout: POST /checkout failed "
                f"status=503 timeout after 250ms request_id=dep-res-{r}"
            )

    elif name == "rate_limiting":
        gt.update(
            {
                "unique_failed_requests": 35,
                "expected_keywords": ["rate limit", "429"],
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(35):
            t = inc_start + (i / 35) * 70
            lines.append(
                f"{_iso(base, t)} ERROR gateway: Upstream rate limit exceeded "
                f"status=429 error_code=ERR_RATE_LIMIT request_id=rl-{i:03d}"
            )

    elif name == "network_timeout":
        gt.update(
            {
                "unique_failed_requests": 22,
                "expected_keywords": ["timeout"],
                "expected_recovery": "RECURRENT",
            }
        )
        # Two bursts simulating recurrent incident
        for i in range(11):
            t = inc_start + i * 2.0
            lines.append(
                f"{_iso(base, t)} ERROR search-svc: Network timeout after 3000ms "
                f"error_code=ETIMEDOUT request_id=net-a-{i:03d}"
            )
        for i in range(11):
            t = inc_start + 180 + i * 2.0
            lines.append(
                f"{_iso(base, t)} ERROR search-svc: Network timeout after 3000ms "
                f"error_code=ETIMEDOUT request_id=net-b-{i:03d}"
            )

    elif name == "cascading_failure":
        gt.update(
            {
                "unique_failed_requests": 30,
                "expected_keywords": ["503", "timeout"],
                "expects_correlation": True,
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(30):
            req = f"casc-{i:04d}"
            t = inc_start + (i / 30) * 80
            lines.append(
                f"{_iso(base, t)} ERROR gateway: POST /checkout status=503 request_id={req}"
            )
            lines.append(
                f"{_iso(base, t + 0.05)} ERROR checkout: Upstream payment timeout "
                f"after 1500ms request_id={req}"
            )
            lines.append(
                f"{_iso(base, t + 0.1)} ERROR database: Query timeout after 1500ms "
                f"error_code=DB_TIMEOUT request_id={req}"
            )

    elif name == "overlapping_incidents":
        gt.update(
            {
                "unique_failed_requests": 40,
                "expected_keywords": ["Redis", "ERR_JWT_EXPIRED"],
                "expected_recovery": "RECOVERED",
            }
        )
        for i in range(20):
            t = inc_start + (i / 20) * 80
            lines.append(
                f"{_iso(base, t)} ERROR session-svc: Redis connectivity error "
                f"error_code=ECONNREFUSED request_id=ov-r-{i:03d}"
            )
            lines.append(
                f"{_iso(base, t + 5)} ERROR auth-svc: JWT validation failed: expired "
                f"error_code=ERR_JWT_EXPIRED request_id=ov-j-{i:03d}"
            )

    # Deliberately shuffle a small slice to simulate out-of-order ingestion.
    if len(lines) > 20:
        subset = lines[5:15]
        rng.shuffle(subset)
        lines[5:15] = subset

    _write_scenario(name, lines, gt)


SCENARIO_NAMES: tuple[str, ...] = (
    "db_pool_exhaustion",
    "k8s_crashloop",
    "oomkilled",
    "dns_failure",
    "auth_expired",
    "redis_connectivity",
    "deployment_regression",
    "rate_limiting",
    "network_timeout",
    "cascading_failure",
    "overlapping_incidents",
    "healthy_workload",
)


def generate_all(seed: int = 2026) -> list[str]:
    """Generate all 12 scenarios deterministically."""
    for idx, name in enumerate(SCENARIO_NAMES):
        _build_scenario(idx, name, random.Random(seed + idx * 17))
    return list(SCENARIO_NAMES)


if __name__ == "__main__":
    names = generate_all()
    print(
        f"Generated {len(names)} scenarios in {SCENARIOS_DIR} (ground truth in {GROUND_TRUTH_DIR})"
    )
