"""Phase 2.1 correctness, reliability, and security regression tests."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from loglens.config import (
    AnomalyConfig,
    CorrelationConfig,
    EvidenceStoreConfig,
    LogLensConfig,
    RedactionConfig,
    TemporalConfig,
)
from loglens.evidence import EvidenceStore
from loglens.normalization import normalize_and_redact
from loglens.parsing.parser import parse_raw_tuple
from loglens.pipeline import CompressionPipeline
from loglens.redaction import Redactor
from loglens.temporal import TemporalHistogram, detect_recovery

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks" / "diagnostic"))
from metrics import evaluate_scenario_result


def _ts(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_redactor_closes_all_known_leak_paths_and_is_idempotent() -> None:
    r = Redactor()
    cases = [
        ("token=supersecretvalue123", "supersecretvalue123"),
        ("x-api-key: sk-live-secret-99999", "sk-live-secret-99999"),
        ("X-Auth-Token: myauthtokenvalue", "myauthtokenvalue"),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: ApiKey mycustomkey98765", "mycustomkey98765"),
        ("Authorization: Bearer abc123", "abc123"),
        ("Cookie: session=secret123; csrf=csrfsecret456; prefs=dark", "csrfsecret456"),
        ("Set-Cookie: sid=topsecret; HttpOnly; Secure", "topsecret"),
        ("dsn=secret_dsn_token_123", "secret_dsn_token_123"),
        ("connection_string=Server=db;Pwd=mypass", "Server=db"),
        ("hmac=deadbeefcafebabe", "deadbeefcafebabe"),
        ("signature=0123456789abcdef", "0123456789abcdef"),
        ("postgres://:onlypass123@db.internal:5432/app", "onlypass123"),
        ("postgres://admin:pa/ssword@db.internal:5432/app", "pa/ssword"),
        (
            '2026-01-01 INFO app: {"api_key":"mysecret","x-api-key":"xsecret","token":"toksecret"}',
            "toksecret",
        ),
        ("stripe_key=sk_live_1234567890abcdef1234", "sk_live_1234567890abcdef1234"),
        (
            "google_key=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345678",
            "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345678",
        ),
        ("gitlab_tok=glpat-abcdefghijklmnopqrst", "glpat-abcdefghijklmnopqrst"),
        ("db-password=mypw123", "mypw123"),
        ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
        ("aws_session_token=AQoDYXdzEJr1234567890", "AQoDYXdzEJr1234567890"),
        ("private_key=abc123def456", "abc123def456"),
        ("credentials=user:superpw", "superpw"),
        ("password=[REDACTED]real_secret_suffix", "real_secret_suffix"),
        ("api_key=sk-proj-fakeSecretApiKeyValue9876543210", "fakeSecretApiKeyValue9876543210"),
    ]
    for raw, secret in cases:
        assert r.might_contain_secret(raw), f"Prescreen missed: {raw}"
        out1, cnt1 = r.redact_text(raw)
        assert cnt1 >= 1, f"Did not redact: {raw}"
        assert secret not in out1, f"Secret leaked: {secret!r} in {out1!r}"
        out2, cnt2 = r.redact_text(out1)
        assert out2 == out1 and cnt2 == 0, f"Not idempotent: {out1!r} -> {out2!r} (cnt2={cnt2})"


def test_redaction_end_to_end_expand_trace_inline_and_extra_keys(tmp_path: Path) -> None:
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    sec_file = tmp_path / "sec.log"
    sec_file.write_text(
        "\n".join(
            [
                f"{_ts(base, 1)} INFO auth: login tenant_pin=987654321 email=alice@example.com request_id=s-1",
                f"{_ts(base, 2)} ERROR gw: Authorization: ApiKey my_custom_secret_key_88 Cookie: sid=abc; csrf=zzz999 request_id=s-1",
                f"{_ts(base, 3)} ERROR db: dsn=postgres://:pwOnly@db:5432/prod token=bareTokVal777 request_id=s-2",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Also verify metadata smuggling / indirect inline_params redaction directly.
    raw_cookie = (
        f"{_ts(base, 2)} ERROR gw: Authorization: ApiKey my_custom_secret_key_88 "
        "Cookie: sid=abc; csrf=zzz999 request_id=s-1"
    )
    r = Redactor(
        RedactionConfig(enabled=True, redact_emails=True, extra_secret_keys=["tenant_pin"])
    )
    ev = normalize_and_redact(parse_raw_tuple(0, raw_cookie, 1, 1, 0, len(raw_cookie), False), r)
    assert ev.inline_params.get("csrf") != "zzz999"
    assert ev.inline_params.get("request_id") == "s-1"

    sec_db = tmp_path / "sec.db"
    sec_out = CompressionPipeline(
        config=LogLensConfig(
            token_budget=4096,
            tokenizer="approx",
            persist_session=True,
            evidence=EvidenceStoreConfig(db_path=sec_db),
            redaction=RedactionConfig(
                enabled=True, redact_emails=True, extra_secret_keys=["tenant_pin"]
            ),
            correlation=CorrelationConfig(enabled=True),
        )
    ).run_file(sec_file)

    secrets = [
        "987654321",
        "alice@example.com",
        "my_custom_secret_key_88",
        "zzz999",
        "pwOnly",
        "bareTokVal777",
    ]
    with EvidenceStore(EvidenceStoreConfig(db_path=sec_db)) as st:
        dump = sec_out.summary
        for c in sec_out.payload.clusters:
            ex = st.expand(sec_out.session_id, c.ref_id)
            dump += "\n" + "\n".join(e.raw_redacted + " " + e.message for e in ex.events)
        tr = st.trace_identifier(sec_out.session_id, "s-1")
        dump += "\n" + json.dumps(tr)
        assert tr["event_count"] == 2
        for secret in secrets:
            assert secret not in dump, f"Secret leaked in end-to-end output: {secret}"


def test_failed_request_counting_sqlite_and_memory_parity(tmp_path: Path) -> None:
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    lines = [
        f"{_ts(base, 1)} INFO worker: processed 500 items request_id=ok-500",
        f"{_ts(base, 2)} INFO worker: batch status=50 complete request_id=ok-50",
        f"{_ts(base, 3)} INFO worker: latency=503ms complete request_id=ok-lat503",
        f"{_ts(base, 4)} WARN gw: upstream returned status=503 request_id=fail-1",
        f"{_ts(base, 5)} ERROR gw: upstream retry failed status=503 request_id=fail-1",
        f"{_ts(base, 6)} ERROR api: http_status=502 bad gateway request_id=fail-2",
        '{"timestamp":"2026-12-25T10:00:07Z","level":"WARN","service":"auth",'
        '"message":"token rejected","error_code":"ERR_JWT_EXPIRED","request_id":"fail-3"}',
        f"{_ts(base, 8)} ERROR db: ConnectionTimeoutError wait_ms=1500 request_id=fail-4",
        f"{_ts(base, 9)} INFO gw: GET /health status=200 request_id=ok-200",
        f"{_ts(base, 10)} FATAL worker: crash request_id=fail-5",
    ]
    p_mem = CompressionPipeline(
        config=LogLensConfig(
            token_budget=4096,
            tokenizer="approx",
            persist_session=False,
            correlation=CorrelationConfig(enabled=True),
        )
    ).run_lines(lines, label="parity")
    p_db = CompressionPipeline(
        config=LogLensConfig(
            token_budget=4096,
            tokenizer="approx",
            persist_session=True,
            evidence=EvidenceStoreConfig(db_path=tmp_path / "parity.db"),
            correlation=CorrelationConfig(enabled=True),
        )
    ).run_lines(lines, label="parity")
    assert p_mem.payload.unique_failed_requests == 5
    assert p_db.payload.unique_failed_requests == 5


def test_recovery_8_regression_cases() -> None:
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)

    def make_hists(
        err_pts: list[int], act_pts: list[int]
    ) -> tuple[TemporalHistogram, TemporalHistogram]:
        eh, ah = TemporalHistogram(max_buckets=24), TemporalHistogram(max_buckets=24)
        for t in err_pts:
            eh.add(timestamp_raw=_ts(base, t))
        for t in act_pts:
            ah.add(timestamp_raw=_ts(base, t))
        return eh, ah

    full_act = list(range(0, 600, 15))
    eh_m, ah_m = make_hists([120 + i * 3 for i in range(12)], list(range(0, 200, 15)))
    eh_m.last_epoch_s = base.timestamp() + 590

    cases = [
        ("full_recovery", [180 + i * 4 for i in range(15)], full_act, None, "RECOVERED"),
        ("ongoing_tail_spike", [500 + i * 5 for i in range(20)], full_act, None, "ONGOING"),
        ("ongoing_sustained", [240 + i * 15 for i in range(24)], full_act, None, "ONGOING"),
        (
            "partial_declining_tail",
            [180 + i * 3 for i in range(20)] + [400, 560],
            full_act,
            None,
            "PARTIAL_RECOVERY",
        ),
        (
            "partial_post_mitigation",
            [180 + i * 3 for i in range(20)] + [310, 330],
            full_act,
            [base.timestamp() + 290],
            "PARTIAL_RECOVERY",
        ),
        (
            "recurrent_second_taller",
            [120 + i * 3 for i in range(10)] + [360 + i * 2 for i in range(15)],
            full_act,
            None,
            "RECURRENT",
        ),
        (
            "recurrent_last_bucket",
            [120 + i * 3 for i in range(10)] + [575 + i * 2 for i in range(10)],
            full_act,
            None,
            "RECURRENT",
        ),
    ]
    for name, ep, ap, mits, expected in cases:
        eh, ah = make_hists(ep, ap)
        got = detect_recovery(eh, activity_histogram=ah, mitigation_epochs=mits)["state"]
        assert got == expected, f"{name}: expected {expected}, got {got}"

    assert detect_recovery(eh_m, activity_histogram=ah_m)["state"] == "INSUFFICIENT_DATA", (
        "missing_logs_silence must not report recovery"
    )


def test_anomaly_detection_recall_and_heavy_tail_precision() -> None:
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    rng = random.Random(42)

    def bg(n: int = 200, dur: int = 600) -> list[str]:
        return [
            f"{_ts(base, rng.uniform(0, dur))} INFO gw: GET /ok status=200 "
            f"latency={int(15 + rng.expovariate(1 / 15))}ms request_id=bg-{i}"
            for i in range(n)
        ]

    split = bg()
    for k in range(4):
        for j in range(3):
            split.append(
                f"{_ts(base, 305 + k * 3 + j * 2)} ERROR svc{k}: "
                f"FailureKind{k}Exception boom request_id=sp-{k}-{j}"
            )
    step = bg() + [
        f"{_ts(base, 240 + i * 8)} ERROR db: Query failed timeout request_id=st-{i}"
        for i in range(45)
    ]
    short_fatal = bg() + [
        f"{_ts(base, 400 + j * 3)} FATAL worker: OOMKilled exit_code=137 request_id=fm-{j}"
        for j in range(3)
    ]
    healthy_gc = [
        *bg(250),
        f"{_ts(base, 120)} INFO gw: GET /ok status=200 latency=420ms request_id=gc-1",
        f"{_ts(base, 480)} INFO gw: GET /ok status=200 latency=390ms request_id=gc-2",
    ]

    cfg = LogLensConfig(
        token_budget=4096,
        tokenizer="approx",
        persist_session=False,
        temporal=TemporalConfig(enabled=True),
        anomaly=AnomalyConfig(enabled=True),
    )
    for label, lines in (("split", split), ("step", step), ("short_fatal", short_fatal)):
        out = CompressionPipeline(config=cfg).run_lines(lines, label=label)
        assert out.payload.anomalies, f"Missed incident: {label}"
        assert all(a.get("window_end_epoch") is not None for a in out.payload.anomalies)

    gc_out = CompressionPipeline(config=cfg).run_lines(healthy_gc, label="healthy_gc")
    assert gc_out.payload.anomalies == [], f"False positive on GC tail: {gc_out.payload.anomalies}"


def test_benchmark_metrics_catches_spurious_fp_and_missing_window() -> None:
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    gt = {
        "scenario": "multi_check",
        "has_incident": True,
        "incident_windows": [
            {"start": _ts(base, 100), "end": _ts(base, 160)},
            {"start": _ts(base, 400), "end": _ts(base, 460)},
        ],
        "unique_failed_requests": 5,
        "expected_keywords": [],
        "expected_recovery": "RECURRENT",
    }
    payload = {
        "metadata": {"unique_template_count": 2, "included_template_count": 2},
        "clusters": [],
        "unique_failed_requests": 4,
        "recovery": {"state": "ONGOING"},
        "anomalies": [
            {
                "window_start_epoch": (base + timedelta(seconds=105)).timestamp(),
                "window_end_epoch": (base + timedelta(seconds=155)).timestamp(),
            },
            {
                "window_start_epoch": (base + timedelta(seconds=260)).timestamp(),
                "window_end_epoch": (base + timedelta(seconds=290)).timestamp(),
            },
        ],
    }
    res = evaluate_scenario_result("", payload, gt)
    assert res["anomaly_tp"] == 1
    assert res["anomaly_fp"] == 1
    assert res["anomaly_fn"] == 1
    assert res["failed_request_exact"] is False
    assert res["recovery_correct"] is False


def test_fast_mask_message_matches_drain3_logmasker() -> None:
    from drain3.masking import LogMasker

    from loglens.config import TemplateMinerConfig
    from loglens.templates.drain3_miner import _build_drain3_config, fast_mask_message

    dcfg = _build_drain3_config(TemplateMinerConfig())
    masker = LogMasker(dcfg.masking_instructions, dcfg.mask_prefix, dcfg.mask_suffix)
    samples = [
        "DB timeout after 3000ms request_id=abc-123",
        "POST /checkout status=503 latency=1500ms req_id=r42 trace_id=t9 span_id=s1 job_id=j7",
        "UUID 550e8400-e29b-41d4-a716-446655440000 and aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "Hex 0xdeadbeef and abcdefabcdefabcdef and 0123456789abcdef0123",
        "IP 10.0.1.5:8080 ts 2026-12-25T10:00:00.123Z size=512kb pct=99.5%",
        "Plain message with no numbers",
        "",
    ]
    for s in samples:
        assert fast_mask_message(s) == masker.mask(s), f"Mismatch for {s!r}"
