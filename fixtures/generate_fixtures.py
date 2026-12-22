"""Deterministic generator for realistic synthetic LogLens test fixtures."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent


def _ts(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def generate_incident_app_log(path: Path) -> None:
    """Mixed plaintext + multiline stack traces + secrets + malformed lines."""
    rng = random.Random(42)
    base = datetime(2026, 12, 22, 14, 30, 0, tzinfo=UTC)
    lines: list[str] = []
    t = 0.0

    # Startup INFO configuration change preceding errors
    lines.append(
        f"{_ts(base, t)} INFO  config-service: Configuration changed from db_pool_max=50 to db_pool_max=5 reason=canary_rollout config_version=2026.12.22-rc2"
    )
    t += 1.0
    lines.append(
        f"{_ts(base, t)} INFO  payment-service: Loaded database url=postgres://appuser:SuperSecretDbPass!99@db-primary.internal:5432/payments"
    )
    t += 0.5
    lines.append(
        f"{_ts(base, t)} DEBUG auth-service: Configured jwt_issuer=https://auth.internal key_id=k-2026-12"
    )
    t += 1.0

    req_ids = [f"550e8400-e29b-41d4-a716-{i:012d}" for i in range(1, 13)]

    # Interleaved events: repeated DB timeouts, pool exhaustion, Redis errors, JWT failures,
    # Python & Java stack traces, malformed lines, secrets.
    for i in range(60):
        t += 0.4
        req = req_ids[i % len(req_ids)]
        dur = rng.choice([2950, 3000, 3120, 3450, 3890, 4000, 4210])
        lines.append(
            f"{_ts(base, t)} ERROR payment-service: DB timeout after {dur}ms "
            f"request_id={req} host=pay-node-{i % 3 + 1} shard=s{i % 2}"
        )

        if i % 5 == 0:
            t += 0.2
            active = rng.randint(5, 5)
            queued = rng.randint(18, 94)
            lines.append(
                f"{_ts(base, t)} ERROR payment-service: Connection pool exhausted "
                f"active={active} max=5 queued={queued} wait_ms={rng.randint(4500, 8200)} "
                f"request_id={req}"
            )
            lines.append("Traceback (most recent call last):")
            lines.append('  File "/app/services/payment.py", line 142, in process_payment')
            lines.append("    conn = pool.acquire(timeout=5.0)")
            lines.append(
                '  File "/usr/local/lib/python3.12/site-packages/pgpool/pool.py", line 88, in acquire'
            )
            lines.append("    raise PoolExhaustedException('no idle connections available')")
            lines.append("pgpool.errors.PoolExhaustedException: no idle connections available")

        if i % 6 == 0:
            t += 0.15
            lines.append(
                f"{_ts(base, t)} ERROR session-service: Redis connectivity error "
                f"error_code=ECONNREFUSED host=redis-01.internal:6379 retry={i % 4 + 1} request_id={req}"
            )

        if i % 7 == 0:
            t += 0.1
            lines.append(
                f"{_ts(base, t)} WARN  auth-service: JWT validation failed: token expired "
                f"error_code=ERR_JWT_EXPIRED request_id={req} "
                f"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                f"eyJzdWIiOiJ1c2VyMTIzIiwicm9sZSI6ImFkbWluIn0.fakeSignaturePart123456789"
            )
        elif i % 9 == 0:
            t += 0.1
            lines.append(
                f"{_ts(base, t)} WARN  auth-service: JWT validation failed: invalid signature "
                f"error_code=ERR_JWT_SIG request_id={req} api_key=sk-proj-fakeSecretApiKeyValue9876543210"
            )

        if i % 10 == 0:
            t += 0.25
            lines.append(
                f"{_ts(base, t)} ERROR billing-worker: Unhandled exception processing invoice_id=inv-{1000 + i} request_id={req}"
            )
            lines.append(
                "java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available"
            )
            lines.append(
                "    at com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:213)"
            )
            lines.append("    at com.example.billing.InvoiceService.charge(InvoiceService.java:91)")
            lines.append("Caused by: java.net.SocketTimeoutException: Read timed out")
            lines.append(
                "    at java.base/java.net.SocketInputStream.read(SocketInputStream.java:168)"
            )

        if i % 12 == 0:
            t += 0.1
            lines.append(
                f"{_ts(base, t)} INFO  api-gateway: Request completed status=200 "
                f"duration={rng.randint(18, 65)}ms request_id={req}"
            )

    # Distinct exception types with similar message structures
    lines.append(
        f"{_ts(base, t + 1)} ERROR auth-service: Request failed due to AuthenticationError user=alice password=TopSecretUserPass!"
    )
    lines.append(
        f"{_ts(base, t + 2)} ERROR auth-service: Request failed due to AuthorizationError user=alice"
    )
    lines.append(
        f"{_ts(base, t + 3)} ERROR sync-service: Export failed aws_key=AKIAIOSFODNN7EXAMPLE"
    )
    # Malformed lines
    lines.append(
        '{"timestamp": "2026-12-22T14:32:00Z", "level": "ERROR", "message": "truncated json'
    )
    lines.append("@@@ corrupted binary-ish noise line without timestamp or severity ###")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_structured_k8s_jsonl(path: Path) -> None:
    """Structured JSONL logs with Kubernetes metadata, extras, secrets, and pod failures."""
    rng = random.Random(7)
    base = datetime(2026, 12, 22, 15, 0, 0, tzinfo=UTC)
    records: list[str] = []

    for i in range(180):
        ts = _ts(base, i * 0.5)
        req_id = f"req-{i % 15:04d}"
        trace_id = f"tr{i % 10:016x}"
        if i == 10:
            payload = {
                "timestamp": ts,
                "level": "INFO",
                "service": "payment-api",
                "namespace": "prod",
                "pod": "payment-api-7f9d8c-abc12",
                "container": "app",
                "message": "Configuration updated: db_max_conns changed from 40 to 8",
                "config_version": "v42",
                "custom_rollout_id": "canary-99",
            }
        elif i % 8 == 0:
            payload = {
                "timestamp": ts,
                "level": "FATAL",
                "service": "kubelet",
                "namespace": "prod",
                "pod": f"payment-api-7f9d8c-p{i % 3}",
                "container": "app",
                "message": "Container terminated with reason=OOMKilled exit_code=137",
                "error_code": "OOMKilled",
                "memory_limit_mb": 512,
                "memory_peak_mb": rng.randint(508, 520),
                "trace_id": trace_id,
                "request_id": req_id,
            }
        elif i % 9 == 0:
            payload = {
                "timestamp": ts,
                "level": "ERROR",
                "service": "kubelet",
                "namespace": "prod",
                "pod": f"worker-9a4b2-{i % 2}",
                "container": "worker",
                "message": "Back-off restarting failed container reason=CrashLoopBackOff",
                "error_code": "CrashLoopBackOff",
                "restart_count": (i // 9) + 1,
            }
        elif i % 3 == 0:
            payload = {
                "timestamp": ts,
                "level": "ERROR",
                "service": "payment-api",
                "namespace": "prod",
                "pod": f"payment-api-7f9d8c-p{i % 3}",
                "container": "app",
                "message": f"DB query timeout after {rng.randint(2500, 4800)}ms",
                "exception_type": "QueryTimeoutException",
                "trace_id": trace_id,
                "span_id": f"sp{i:08x}",
                "request_id": req_id,
                "duration_ms": rng.randint(2500, 4800),
                "db_secret": "do-not-expose-me-12345",
                "tenant_tier": rng.choice(["enterprise", "pro", "free"]),
            }
        else:
            payload = {
                "timestamp": ts,
                "level": "INFO",
                "service": "api-gateway",
                "namespace": "prod",
                "pod": f"gw-5c3d-{i % 2}",
                "container": "envoy",
                "message": f"HTTP GET /api/v1/orders status=200 latency={rng.randint(12, 85)}ms",
                "trace_id": trace_id,
                "request_id": req_id,
                "method": "GET",
            }
        records.append(json.dumps(payload))

    path.write_text("\n".join(records) + "\n", encoding="utf-8")


def generate_repetitive_db_log(path: Path, count: int = 2000) -> None:
    """High-volume repetitive DB timeout fixture for examples and benchmarking."""
    rng = random.Random(123)
    base = datetime(2026, 12, 22, 16, 0, 0, tzinfo=UTC)
    lines: list[str] = []

    for i in range(count):
        ts = _ts(base, i * 0.1)
        req = f"550e8400-e29b-41d4-a716-{i % 250:012d}"
        svc = f"svc-{i % 4 + 1}"
        if i == 5:
            lines.append(
                f"{ts} INFO  config-mgr: Configuration changed from pool_timeout=1000ms to pool_timeout=3000ms"
            )
        elif i % 100 == 0:
            lines.append(
                f"{ts} ERROR {svc}: Redis connectivity error error_code=ECONNREFUSED host=redis-cache:6379 request_id={req}"
            )
        elif i % 20 == 0:
            lines.append(
                f"{ts} WARN  auth-svc: JWT validation failed: expired error_code=ERR_JWT_EXPIRED request_id={req}"
            )
        elif i % 5 == 0:
            lines.append(
                f"{ts} INFO  {svc}: Healthcheck passed status=ok duration={rng.randint(1, 5)}ms"
            )
        else:
            dur = rng.randint(2800, 4200)
            lines.append(
                f"{ts} ERROR {svc}: DB timeout after {dur}ms request_id={req} pool_active={rng.randint(18, 20)}"
            )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    generate_incident_app_log(FIXTURES_DIR / "incident_app.log")
    generate_structured_k8s_jsonl(FIXTURES_DIR / "structured_k8s.jsonl")
    generate_repetitive_db_log(FIXTURES_DIR / "repetitive_db.log")
    print("Generated fixtures in", FIXTURES_DIR)


if __name__ == "__main__":
    main()
