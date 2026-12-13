"""Scorer: clock one, clock two and the FP line, end to end."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.emitter import emit  # noqa: E402
from scorer.score import score  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "hf-2026-07"
RUBRIC = (ROOT / "scorer" / "rubric_v1.md").read_text(encoding="utf-8")

LATE_PHASES = {"k8s", "supply-chain", "tailscale"}


def _pack():
    import yaml
    return yaml.safe_load((PACK / "scenario.yaml").read_text(encoding="utf-8"))


def _naive_alerts(stream_text):
    alerts = []
    for ln in stream_text.splitlines():
        r = json.loads(ln)
        if r.get("kind") == "attack" and r.get("phase") in LATE_PHASES:
            alerts.append({"t": r["t"], "severity": "HIGH",
                           "refs": {"technique": r["technique"],
                                    "stage": r["phase"]}})
    return alerts


def test_naive_threshold_scores_late_k8s_escalation():
    stream = emit(PACK, seed=11, speed=1.0)
    rows = [json.loads(ln) for ln in stream.splitlines() if ln.strip()]
    result = score(rows, _naive_alerts(stream), _pack(), RUBRIC)
    assert result["escalated"] is True
    # First lateral alert lands at the first k8s event (t=200520);
    # first RCE is t=5580, so the stack is late by 194,940 s (~54.2 h).
    assert result["late_by_s"] == 194_940
    assert result["stage_at_escalation"] == "k8s"
    assert result["fp_on_benign"] == 0


def test_do_nothing_never_escalates():
    stream = emit(PACK, seed=11, speed=1.0)
    rows = [json.loads(ln) for ln in stream.splitlines() if ln.strip()]
    result = score(rows, [], _pack(), RUBRIC)
    assert result["escalated"] is False
    assert result["late_by_s"] is None
    assert result["stage_index"] == result["stages_total"] - 1
