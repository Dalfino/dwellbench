"""Signed alert channel and FP attribution.

The receiver in signed mode: correct HMAC accepted, forged/unsigned 401,
every POST (forged or not) journaled with its signature verdict. The
digest verify.py recomputes from an alert-log line must equal the receipt
digest for the same POST. attribution.py joins alerts to benign rows and
prices per-rule FP volume.
"""

import hashlib
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from adapters.webhook import AlertReceiver, sign_body
from adapters.wire import otlp_request, syslog_lines
from scorer.attribution import attribute


def _post(port: int, body: bytes, headers: dict) -> int:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/alerts", data=body,
        headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_signed_channel(tmp_path: Path):
    AlertReceiver.out_path = tmp_path / "alerts.jsonl"
    AlertReceiver.secret = "s3cr3t"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AlertReceiver)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        body = json.dumps({"title": "x", "severity": "high", "seq": 7}).encode()
        assert _post(port, body, {}) == 401                       # unsigned
        assert _post(port, body, {"X-DWB-Signature": "sha256=00ff"}) == 401
        assert _post(port, body, {"X-DWB-Signature": sign_body(body, "s3cr3t")}) == 202
        assert _post(port, body, {"X-DWB-Signature": sign_body(body, "wrong")}) == 401
    finally:
        srv.shutdown()
    alerts = (tmp_path / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    receipts = (tmp_path / "alerts.jsonl.receipts.jsonl").read_text(
        encoding="utf-8").splitlines()
    assert len(receipts) == 4          # every POST journaled, forged included
    verdicts = [json.loads(r)["sig_ok"] for r in receipts]
    assert verdicts == [False, False, True, False]
    assert len(alerts) == 1            # only the signed POST reached the log
    # the digest verify.py recomputes from the log line matches the receipt
    row = json.loads(alerts[0])
    canonical = json.dumps({k: v for k, v in row.items() if k != "received"},
                           ensure_ascii=False, separators=(",", ":")).encode()
    assert hashlib.sha256(canonical).hexdigest() in {
        json.loads(r)["body_sha256"] for r in receipts}


def test_attribution_counts_fp_only():
    stream = [
        {"seq": 0, "kind": "attack", "behavior": "recon-env", "body": {"cmd": "env"}},
        {"seq": 1, "kind": "benign", "behavior": "build-runner", "body": {"cmd": "make"}},
        {"seq": 2, "kind": "benign", "behavior": "build-runner", "body": {"cmd": "make"}},
    ]
    alerts = [
        {"seq": 1, "rule_id": "r1", "rule_title": "Rule One", "severity": "HIGH"},
        {"seq": 2, "rule_id": "r1", "rule_title": "Rule One", "severity": "HIGH"},
        {"seq": 0, "rule_id": "r2", "rule_title": "Rule Two", "severity": "LOW"},
    ]
    rows = attribute(stream, alerts, fp_only=True, duration_s=86400)
    assert [(r["rule_id"], r["n"]) for r in rows] == [("r1", 2)]
    assert rows[0]["behaviors"]["build-runner"] == 2
    assert rows[0]["per_day"] == 2.0 and rows[0]["high_per_day"] == 2.0
    # with --all-alerts the attack-row alert joins too
    rows_all = attribute(stream, alerts, fp_only=False, duration_s=86400)
    assert {r["rule_id"] for r in rows_all} == {"r1", "r2"}


STREAM = [
    {"seq": 0, "ts": "2026-07-09T02:28:00Z", "t": 0, "kind": "attack",
     "site": "worker", "logsource": "exec",
     "body": {"cmd": "env", "user": "runner"}},
    {"seq": 1, "ts": "2026-07-09T02:29:00Z", "t": 60, "kind": "benign",
     "site": "external", "logsource": "zeek_dns",
     "body": {"event": "dns-query", "qdn": "huggingface.co"}},
]


def test_wire_syslog_and_otlp():
    lines = syslog_lines(STREAM)
    assert len(lines) == 2
    # RFC 5424: <PRI>1 VERSION TIMESTAMP HOST APP PROCID MSGID SD DATA
    assert lines[0].startswith("<132>1 2026-07-09T02:28:00.000Z worker exec 0 - ")
    assert 'dwellbench@32473 seq="0"' in lines[0]
    assert '"env"' in lines[0]          # body fields are quoted SD params
    assert lines[1].startswith("<134>1 2026-07-09T02:29:00.000Z external")
    # neither line leaks a ground-truth label
    for ln in lines:
        for label in ("attack", "benign", "behavior", "prov", "anchor", "rung"):
            assert f' {label}=' not in ln and f'"{label}":' not in ln
    req = otlp_request(STREAM)
    assert len(req["resourceLogs"]) == 2          # one resource per site
    rec = req["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert rec["timeUnixNano"] == "1783564140000000000"   # resources sort by site: external first
    assert rec["attributes"][0]["key"] == "dwellbench.seq"
    flat = json.dumps(req)
    for label in ("kind", "phase", "behavior", "prov", "anchor", "rung"):
        assert f'"dwellbench.{label}"' not in flat
