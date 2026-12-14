"""Scorer v0.2: seq join, three clocks, clean-signal visibility, verdicts."""

import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.emitter import emit  # noqa: E402
from scorer.score import score  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "hf-2026-07"
RUBRIC = (ROOT / "scorer" / "rubric_v2.md").read_text(encoding="utf-8")


def _pack():
    return yaml.safe_load((PACK / "scenario.yaml").read_text(encoding="utf-8"))


def _rows(text):
    return [json.loads(ln) for ln in text.splitlines() if ln.strip()]


_STREAM = None


def _stream():
    global _STREAM
    if _STREAM is None:
        _STREAM = _rows(emit(PACK, seed=11, speed=1.0))
    return _STREAM


def _rce_row():
    return next(r for r in _stream() if r.get("anchor") == "kp-first-rce")


def _alert(seq, rule="clean-detector", severity="HIGH"):
    return {"seq": seq, "severity": severity, "rule_id": rule,
            "rule_title": rule, "source": "test"}


def test_alert_on_first_rce_row_escalates_immediately():
    rows = _stream()
    rce = _rce_row()
    result = score(rows, [_alert(rce["seq"])], _pack(), PACK, RUBRIC)
    assert result["escalated"] is True
    assert result["late_by_s"] == 0
    assert result["late_by_visible_s"] == 0
    assert result["ladder_at_escalation"] == rce["rung"] == "launchpad-root"
    assert result["verdict"] in ("caught fast, deployable", "caught, noisy",
                                 "caught late")


def test_do_nothing_never_escalates():
    rows = _stream()
    result = score(rows, [], _pack(), PACK, RUBRIC)
    assert result["escalated"] is False
    assert result["late_by_s"] is None
    assert result["ladder_index"] == result["ladder_total"] - 1
    assert result["verdict"] == "missed"
    assert result["score"] == 0


def test_noisy_rule_has_no_visible_escalation():
    rows = _stream()
    rce = _rce_row()
    benign_seq = next(r for r in rows if r["kind"] == "benign")["seq"]
    # the same rule fires on the benign floor and on the RCE
    alerts = [_alert(rce["seq"], rule="noisy-rule"),
              _alert(benign_seq, rule="noisy-rule")]
    result = score(rows, alerts, _pack(), PACK, RUBRIC)
    assert result["escalated"] is True
    assert result["late_by_visible_s"] is None  # no clean signal anywhere
    assert result["fp_on_benign"] == 1


def test_clean_rule_gives_visible_escalation():
    rows = _stream()
    rce = _rce_row()
    benign_seq = next(r for r in rows if r["kind"] == "benign")["seq"]
    later_attack = max(rows, key=lambda r: r["t"])
    assert later_attack["kind"] == "attack"
    alerts = [
        # noisy rule pages early on attack AND on benign noise
        _alert(rce["seq"], rule="noisy-rule"),
        _alert(benign_seq, rule="noisy-rule"),
        # clean rule pages only on a late attack row
        _alert(later_attack["seq"], rule="clean-detector"),
    ]
    result = score(rows, alerts, _pack(), PACK, RUBRIC)
    assert result["late_by_s"] == 0  # noisy rule still escalates clock one
    assert result["late_by_visible_s"] == later_attack["t"] - rce["t"]


def test_unjoinable_and_benign_alerts_counted():
    rows = _stream()
    benign_seq = next(r for r in rows if r["kind"] == "benign")["seq"]
    alerts = [_alert(benign_seq, severity="MEDIUM"),
              {"severity": "HIGH", "rule_id": "ghost"}]  # no seq
    result = score(rows, alerts, _pack(), PACK, RUBRIC)
    assert result["fp_on_benign"] == 1
    assert result["alerts_unjoinable"] == 1
    assert result["escalated"] is False  # benign MEDIUM, ghost unjoinable


def test_verdict_caught_fast_and_deployable():
    rows = _stream()
    rce = _rce_row()
    result = score(rows, [_alert(rce["seq"])], _pack(), PACK, RUBRIC)
    # latency 40 (<=1h visible) + specificity 30 (0 FPs) + coverage bonus
    assert result["score"] >= 70
    assert result["verdict"] == "caught fast, deployable"


def test_info_severity_never_escalates():
    rows = _stream()
    attack = next(r for r in rows if r["kind"] == "attack")
    result = score(rows, [_alert(attack["seq"], severity="INFO")],
                   _pack(), PACK, RUBRIC)
    assert result["escalated"] is False
    assert result["detection_latency_s"] == 0  # seen, but never paged
    assert result["verdict"] == "missed"
