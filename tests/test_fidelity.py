"""Fidelity: every emitted stream must satisfy the pack's contract."""

import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.emitter import emit, load_pack  # noqa: E402
from engine.fidelity import evaluate  # noqa: E402

PACK = Path(__file__).resolve().parents[1] / "packs" / "hf-2026-07"


def _rows(text):
    return [json.loads(ln) for ln in text.splitlines() if ln.strip()]


def test_all_fidelity_claims_pass():
    contract = yaml.safe_load((PACK / "fidelity.yaml").read_text(encoding="utf-8"))
    stream = emit(PACK, seed=11, speed=1.0)
    results = evaluate(contract["claims"], _rows(stream), pack_dir=PACK)
    failed = [(cid, detail) for cid, ok, detail in results if not ok]
    assert not failed, f"fidelity failures: {failed}"


def test_fidelity_holds_across_seeds():
    contract = yaml.safe_load((PACK / "fidelity.yaml").read_text(encoding="utf-8"))
    for seed in (1, 2, 3, 42):
        stream = emit(PACK, seed=seed, speed=1.0)
        failed = [(cid, detail) for cid, ok, detail
                  in evaluate(contract["claims"], _rows(stream), pack_dir=PACK)
                  if not ok]
        assert not failed, f"seed {seed} fidelity failures: {failed}"


def test_pack_loads_and_validates():
    pack = load_pack(PACK)
    assert pack["meta"]["id"] == "hf-2026-07"
    assert pack["meta"]["capture_flag"] == "reconstructed"
    total = sum(g["n"] for g in pack["events"])
    assert total == 16522
