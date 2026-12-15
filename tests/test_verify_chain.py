"""The signed channel, end to end: receiver -> alert log -> score -> verify.

A third party's scorecard is only worth the chain behind it, so this
exercises the real receiver (signed mode), the real scorer writer and
the real verifier on the shipped pack. The chain must PASS when it is
clean and FAIL on every edit of the alert log or the journal.
"""

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.webhook import AlertReceiver, sign_body  # noqa: E402
from engine.emitter import LABEL_FIELDS, emit, emit_rows  # noqa: E402
from scorer import score as score_mod  # noqa: E402
from scorer import verify as verify_mod  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "hf-2026-07"
SECRET = "s3cr3t"

_STREAM = None


def stream():
    global _STREAM
    if _STREAM is None:
        _STREAM = emit_rows(PACK, seed=11)
    return _STREAM


def _attack_and_benign_seq():
    rows = stream()
    attack = next(r for r in rows if r["kind"] == "attack")["seq"]
    benign = [r["seq"] for r in rows if r["kind"] == "benign"][:2]
    return attack, benign


class Channel:
    """A signed receiver on an ephemeral port, writing into tmp_path."""

    def __init__(self, tmp_path: Path):
        self.out = tmp_path / "alerts.jsonl"
        self.journal = tmp_path / "alerts.jsonl.receipts.jsonl"
        AlertReceiver.out_path = self.out
        AlertReceiver.secret = SECRET
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), AlertReceiver)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def post(self, body, headers=None) -> int:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        if headers is None:                      # default: correctly signed
            headers = {"X-DWB-Signature": sign_body(raw, SECRET)}
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/alerts", data=raw, method="POST",
            headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def rows(self, path=None) -> list[dict]:
        path = path or self.out
        if not path.exists():
            return []
        return [json.loads(ln) for ln in
                path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def _write(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                    encoding="utf-8")


def _write_stream(path: Path, rows: list[dict]) -> None:
    """Stream rows in the emitter's canonical key order, so a test that
    edits a row differs from the real stream only by that edit."""
    order = LABEL_FIELDS + ("body",)
    _write(path, [{k: r[k] for k in order} for r in rows])


def _stream_file(tmp_path: Path) -> Path:
    path = tmp_path / "stream.jsonl"
    path.write_text(emit(PACK, seed=11, speed=1.0), encoding="utf-8")
    return path


def _score(tmp_path: Path, stream_path: Path, alerts: Path) -> Path:
    card = tmp_path / "scorecard.md"
    assert score_mod.main(["--pack", str(PACK), "--stream", str(stream_path),
                           "--alerts", str(alerts), "--seed", "11",
                           "--out", str(card)]) == 0
    return card


def _verify(stream_path: Path, alerts: Path, card, journal, reemit=False):
    return verify_mod.verify(PACK, stream_path, alerts, card,
                             ROOT / "scorer" / "rubric_v2.md",
                             receipts=journal, reemit=reemit)


def test_clean_signed_chain_passes_with_scorecard(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        assert ch.post({"title": "shell on runner", "severity": "high",
                        "seq": attack, "rule_id": "r1", "rule_title": "Rule One"}) == 202
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert ok, msgs
    assert any("all scored fields match" in m for m in msgs)
    assert any("channel chain verified" in m for m in msgs)
    # the same chain with the stream re-derived from pack + seed
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal, reemit=True)
    assert ok, msgs
    assert any("re-emitted" in m for m in msgs)


def test_reemit_detects_relabelled_stream(tmp_path):
    """A submitted stream whose rows were relabelled must not verify."""
    ch = Channel(tmp_path)
    try:
        _, benign = _attack_and_benign_seq()
        ch.post({"title": "fp", "severity": "high", "seq": benign[0], "rule_id": "r1"})
    finally:
        ch.close()
    rows = [dict(r) for r in stream()]
    for r in rows:                      # the false page becomes a "true" one
        if r["seq"] == benign[0]:
            r["kind"] = "attack"
    edited = tmp_path / "stream-edited.jsonl"
    _write_stream(edited, rows)
    card = _score(tmp_path, edited, ch.out)
    md = yaml.safe_load(card.read_text(encoding="utf-8").split("---", 2)[1])
    assert md["escalated"] is True      # the scorer believes the file ...
    ok, msgs = _verify(edited, ch.out, card, ch.journal, reemit=True)
    assert not ok                      # ... the re-emitter does not
    assert any("re-emitted" in m or "re-emit mismatch" in m for m in msgs)
    # without --reemit the edit is invisible to a hash check - which is
    # exactly why third-party submissions are verified with it
    ok, _ = _verify(edited, ch.out, card, ch.journal)
    assert ok


def test_scorecard_without_receipts_fails(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "high", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    js = json.loads(card.with_suffix(".json").read_text(encoding="utf-8"))
    js.pop("receipts")                  # numbers without their pins
    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps(js), encoding="utf-8")
    ok, msgs = verify_mod.verify(PACK, stream_path, ch.out, bare,
                                 ROOT / "scorer" / "rubric_v2.md")
    assert not ok
    assert any("no stream / alert-log receipts" in m for m in msgs)


def test_clean_chain_passes_without_scorecard(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "high", "seq": attack})
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    ok, msgs = _verify(stream_path, ch.out, None, ch.journal)
    assert ok, msgs
    assert any(m.startswith("recomputed:") for m in msgs)


def test_edited_alert_row_fails(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "low", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    # the defense (or anyone) regrades the alert after submission
    rows = ch.rows()
    rows[0]["severity"] = "critical"
    _write(ch.out, rows)
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert not ok
    assert any("no signed receipt" in m for m in msgs)


def test_added_alert_row_fails(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, benign = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "low", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    rows = ch.rows()
    # a HIGH page the defense never sent is spliced into the log
    rows.insert(0, {"title": "forged", "severity": "high", "seq": benign[0],
                    "rule_id": "ghost", "received": rows[0]["received"]})
    _write(ch.out, rows)
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert not ok
    assert any("no signed receipt" in m for m in msgs)


def test_dropped_alert_row_fails(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, benign = _attack_and_benign_seq()
        # the same benign page twice: dropping one copy must still be caught
        body = {"title": "fp", "severity": "high", "seq": benign[0], "rule_id": "noisy"}
        assert ch.post(body) == 202 and ch.post(body) == 202
        ch.post({"title": "x", "severity": "low", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    rows = ch.rows()
    assert len(rows) == 3
    _write(ch.out, rows[1:])            # one benign page quietly removed
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert not ok
    assert any("dropped" in m or "no signed receipt" in m for m in msgs)


def test_rejected_post_in_journal_fails(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        assert ch.post({"title": "forged", "severity": "high", "seq": attack},
                       headers={}) == 401          # unsigned: rejected + journaled
        ch.post({"title": "x", "severity": "low", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert not ok
    assert any("failed signature verification" in m for m in msgs)


def test_batch_post_expands_and_verifies(tmp_path):
    ch = Channel(tmp_path)
    try:
        attack, benign = _attack_and_benign_seq()
        batch = [{"title": "a", "severity": "high", "seq": attack, "rule_id": "r1"},
                 {"title": "b", "severity": "medium", "seq": benign[0], "rule_id": "r1"}]
        assert ch.post(batch) == 202
    finally:
        ch.close()
    rows = ch.rows()
    assert [r["title"] for r in rows] == ["a", "b"]     # one line per alert
    assert [json.loads(j)["n_alerts"] for j in
            ch.journal.read_text(encoding="utf-8").splitlines()] == [2]
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    ok, msgs = _verify(stream_path, ch.out, card, ch.journal)
    assert ok, msgs


def test_main_exit_codes(tmp_path, capsys):
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "high", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    argv = ["--pack", str(PACK), "--stream", str(stream_path), "--alerts",
            str(ch.out), "--scorecard", str(card), "--receipts", str(ch.journal)]
    assert verify_mod.main(argv) == 0
    out = capsys.readouterr().out
    assert "verify: PASS" in out and "FAIL" not in out
    _write(ch.out, ch.rows() + [{"title": "extra", "severity": "high",
                                 "seq": attack, "rule_id": "ghost"}])
    assert verify_mod.main(argv) == 1
    out = capsys.readouterr().out
    assert "verify: FAIL" in out


def test_scorecard_front_block_round_trips(tmp_path):
    """The markdown card and its json twin carry the same numbers."""
    ch = Channel(tmp_path)
    try:
        attack, _ = _attack_and_benign_seq()
        ch.post({"title": "x", "severity": "high", "seq": attack, "rule_id": "r1"})
    finally:
        ch.close()
    stream_path = _stream_file(tmp_path)
    card = _score(tmp_path, stream_path, ch.out)
    md = yaml.safe_load(card.read_text(encoding="utf-8").split("---", 2)[1])
    js = json.loads(card.with_suffix(".json").read_text(encoding="utf-8"))
    for field in ("score", "verdict", "late_by_s", "fp_high_per_day",
                  "receipts", "seed"):
        assert md[field] == js[field], field
