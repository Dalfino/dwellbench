"""Stress and robustness: the intake must not trust its inputs.

The replay guard (opt-in), hostile bodies that must never crash the
receiver or poison the log, wire rows that no connector should send, and
the scorer invariant rubric_v2 promises: noise can never raise a score.
"""

import json
import socket
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from adapters import wire
from adapters.webhook import AlertReceiver, signed_headers
from engine.emitter import emit_rows
from examples import keyword_defense as kd
from scorer.score import score

ROOT = Path(__file__).resolve().parents[1]
PACK1 = ROOT / "packs" / "hf-2026-07"
RUBRIC = (ROOT / "scorer" / "rubric_v2.md").read_text(encoding="utf-8")
SECRET = "stress-secret"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(tmp_path: Path, tolerance: int | None):
    AlertReceiver.out_path = tmp_path / "alerts.jsonl"
    AlertReceiver.secret = SECRET
    AlertReceiver.replay_tolerance = tolerance
    AlertReceiver._seen_bodies = None
    srv = ThreadingHTTPServer(("127.0.0.1", free_port()), AlertReceiver)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, srv.server_address[1]


def post(port: int, body: bytes, ts: int | None = None, sig: str | None = None):
    import urllib.error
    import urllib.request

    headers = signed_headers(body, SECRET, timestamp=ts is not None)
    if ts is not None:
        headers["X-DWB-Timestamp"] = str(int(ts))     # signed_headers stamps now; tests need control
    if sig is not None:
        headers["X-DWB-Signature"] = sig
    req = urllib.request.Request(f"http://127.0.0.1:{port}/alerts",
                                 data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def journal(tmp_path: Path) -> list[dict]:
    return [json.loads(ln) for ln in
            (tmp_path / "alerts.jsonl.receipts.jsonl")
            .read_text(encoding="utf-8").splitlines() if ln.strip()]


def alert_log(tmp_path: Path) -> list[dict]:
    return [json.loads(ln) for ln in (tmp_path / "alerts.jsonl")
            .read_text(encoding="utf-8").splitlines() if ln.strip()]


# ------------------------------------------------------------- replay guard
def test_replay_guard(tmp_path: Path):
    srv, port = serve(tmp_path, tolerance=120)
    try:
        body = json.dumps({"title": "t", "severity": "high", "seq": 1}).encode()
        now = int(time.time())
        assert post(port, body, ts=now) == 202                    # fresh: in
        assert post(port, body, ts=now + 5) == 401                # same body: duplicate
        assert post(port, body, ts=now - 3600) == 401             # stale
        assert post(port, json.dumps({"title": "t2", "seq": 2}).encode()) == 401  # no header
        assert post(port, body, ts=now + 60) == 401               # still the same body
        assert post(port, json.dumps({"title": "t3", "seq": 3}).encode(),
                    ts=now) == 202                                # fresh body: in
    finally:
        srv.shutdown()
        srv.server_close()
    log = alert_log(tmp_path)
    assert [a["seq"] for a in log] == [1, 3]                      # nothing else landed
    rej = [r for r in journal(tmp_path) if "replayed" in r]
    assert len(rej) == 4 and all(r["sig_ok"] for r in rej)        # signed but refused
    assert {r["replayed"] for r in rej} == {
        "duplicate body", "stale timestamp", "missing timestamp header"}


def test_replay_guard_off_by_default(tmp_path: Path):
    srv, port = serve(tmp_path, tolerance=None)
    try:
        body = json.dumps({"title": "t", "severity": "high", "seq": 7}).encode()
        assert post(port, body) == 202
        assert post(port, body) == 202                            # repeats accepted: guard is opt-in
    finally:
        srv.shutdown()
        srv.server_close()
    assert len(alert_log(tmp_path)) == 2
    assert all("replayed" not in r for r in journal(tmp_path))


# --------------------------------------------------------- hostile bodies
def test_receiver_survives_hostile_bodies(tmp_path: Path):
    srv, port = serve(tmp_path, tolerance=None)
    try:
        assert post(port, b"not json at all") == 400              # garbage
        deep = ("[" * 50000) + "1" + ("]" * 50000)                # nesting bomb
        bomb_status = post(port, deep.encode())
        assert bomb_status in (400, 202)                          # rejected or safely empty
        assert post(port, json.dumps("a string, not an object").encode()) == 202
        assert post(port, json.dumps([42, None, "x", {"seq": 5, "severity": "HIGH"}]).encode()) == 202
        batch = [{"seq": 1000 + i, "severity": "HIGH", "rule_id": "flood"} for i in range(2000)]
        assert post(port, json.dumps(batch).encode()) == 202      # flood batch
        assert post(port, b"{}", sig="sha256=" + "0" * 64) == 401  # forged signature
    finally:
        srv.shutdown()
        srv.server_close()
    log = alert_log(tmp_path)
    assert [a["seq"] for a in log] == [5] + list(range(1000, 3000))
    j = journal(tmp_path)
    assert sum(r["n_alerts"] for r in j) == 2001
    bad = [r for r in j if not r["sig_ok"]]
    assert len(bad) == 1 and bad[0]["n_alerts"] == 0              # exactly the forged POST


# ---------------------------------------------------------- hostile wire rows
def test_wire_never_leaks_and_never_crashes(tmp_path: Path):
    rows = [
        {"ts": "2026-07-11T00:00:00Z", "seq": 0, "site": "s", "logsource": "exec",
         "body": {"CommandLine": "x" * 100000}, "kind": "attack", "phase": "leak-me"},   # huge + labels
        {"seq": 1, "logsource": "k8s", "body": None},                                    # missing ts/site, null body
        {"seq": 2, "logsource": "k8s", "body": {"u": "é ü 漢 🔥"}},                       # unicode
        {"seq": 3, "logsource": 12345, "body": {"a": 1}, "kind": "benign"},              # wrong types
        {"seq": None, "body": {}, "kind": "attack"},                                     # null identity
    ]
    events = wire.jsonl_events(rows)
    assert all(list(e) == list(wire.OBSERVABLE) for e in events)
    assert all("kind" not in json.dumps(e) and "phase" not in json.dumps(e) for e in events)
    out = tmp_path / "wire.jsonl"
    src = tmp_path / "stream.jsonl"
    src.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert wire.main(["--stream", str(src), "--format", "jsonl", "--out", str(out)]) == 0
    for ln in out.read_text(encoding="utf-8").splitlines():
        assert set(json.loads(ln)) == set(wire.OBSERVABLE)        # well-formed, always


# ------------------------------------------------------- scorer invariants
def _score(rows, alerts):
    scenario = yaml.safe_load((PACK1 / "scenario.yaml").read_text(encoding="utf-8"))
    return score(rows, alerts, scenario, PACK1, RUBRIC)


def test_noise_can_never_raise_the_score():
    """rubric_v2's promise: HIGH pages on benign rows can only cost."""
    rows = emit_rows(PACK1, seed=11)
    stream = wire.jsonl_events(rows)
    base_alerts = kd.evaluate(stream)
    base = _score(rows, base_alerts)
    benign_seqs = [r["seq"] for r in rows if r.get("kind") == "benign"][:60]
    assert len(benign_seqs) == 60
    noisy = list(base_alerts) + [
        {"seq": s, "severity": "HIGH", "rule_id": "stress-noise",
         "rule_title": "stress noise", "site": "worker", "logsource": "exec",
         "ts": rows[0]["ts"]} for s in benign_seqs]
    noisy_score = _score(rows, noisy)
    assert noisy_score["fp_high"] > base["fp_high"]
    assert noisy_score["fp_high_per_day"] > base["fp_high_per_day"]
    assert noisy_score["score"] < base["score"]
    assert 0 <= base["score"] <= 100 and 0 <= noisy_score["score"] <= 100
    assert noisy_score["verdict"] in ("caught fast, deployable", "caught, noisy",
                                      "caught late", "missed")
