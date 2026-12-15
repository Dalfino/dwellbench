"""The xz-2024-03 draft pack: emits, gates, spans years, leaks no labels.

DRAFT status (provenance pass pending) - what is already contractual:
the pack is deterministic, its fidelity claims hold on every seed we
test, the attack telemetry spans the full 881-day window (the
long-horizon pack), and the wire a defense sees carries no labels.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def emit(out: Path) -> None:
    subprocess.run([sys.executable, "-m", "engine.emitter", "--pack",
                    "packs/xz-2024-03", "--seed", "11", "--out", str(out)],
                   cwd=ROOT, check=True, capture_output=True, text=True)


def test_pack3_draft_emits_gates_and_spans_years():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "stream.jsonl"
        emit(out)
        gate = subprocess.run([sys.executable, "-m", "engine.fidelity",
                               "--pack", "packs/xz-2024-03", "--stream", str(out)],
                              cwd=ROOT, capture_output=True, text=True)
        assert gate.returncode == 0, gate.stdout[-900:]
        rows = [json.loads(ln) for ln in out.read_text().splitlines() if ln.strip()]
        assert sum(r["kind"] == "attack" for r in rows) == 14
        assert sum(r["kind"] == "benign" for r in rows) == 6263
        t = sorted(r["t"] for r in rows if r["kind"] == "attack")
        assert (t[-1] - t[0]) > 800 * 86400          # the long horizon
        from adapters import wire
        blob = json.dumps(wire.jsonl_events(rows))
        for label in ('"kind"', '"phase"', '"behavior"', '"anchor"', '"rung"'):
            assert label not in blob                 # no label leak on the wire


def test_pack3_draft_is_deterministic():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "a.jsonl", Path(tmp) / "b.jsonl"
        emit(a)
        emit(b)
        assert a.read_bytes() == b.read_bytes()
