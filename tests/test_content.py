"""Pack content: lint, render stability, ladder pinning, schema of rows."""

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.behaviors import Content, render  # noqa: E402
from engine.emitter import LABEL_FIELDS, emit, load_pack  # noqa: E402
from engine.emitter import window_start as pack_window_start  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "hf-2026-07"


def test_content_lints_and_loads():
    content = Content(PACK)
    assert len(content.attack) == 94
    assert len(content.benign["behaviors"]) >= 60
    assert len(content.ladder) == 13
    assert len(content.keypoints) >= 25


def test_every_behavior_renders_many_times():
    content = Content(PACK).resolve(
        pack_window_start(load_pack(PACK)), random.Random(7))
    rng = random.Random(7)
    for beh in content.attack + content.benign["behaviors"]:
        for _ in range(200):
            body = render(beh, rng, content)
            assert isinstance(body, dict)
            for key, val in body.items():
                assert isinstance(key, str) and isinstance(val, (str, int, float, list, bool)), \
                    f"{beh['id']}: bad body field {key!r}"
            if "CommandLine" in body:
                assert isinstance(body["CommandLine"], str), beh["id"]


def test_ladder_rungs_all_pinned_by_keypoints():
    content = Content(PACK)
    pinned = set()
    for kp in content.keypoints:
        beh = content.by_id.get(kp["behavior"])
        if beh and beh.get("rung"):
            pinned.add(beh["rung"])
    missing = [r["id"] for r in content.ladder if r["id"] not in pinned]
    assert not missing, f"rungs without pinning keypoint: {missing}"


def _rows(text):
    return [json.loads(ln) for ln in text.splitlines() if ln.strip()]


def test_stream_schema_and_label_leak():
    # NOTE: kubernetes audit events legitimately carry their own "kind"
    # ("Event"); the leak check excludes format-native collisions and the
    # adapter only ever writes body fields below the label level.
    leak_ok = {"kind"}
    rows = _rows(emit(PACK, seed=11, speed=1.0))
    assert rows
    for r in rows[:2000]:
        assert set(r.keys()) == set(LABEL_FIELDS) | {"body"}
        assert r["kind"] in ("attack", "benign")
        leaked = set(r["body"].keys()) & (set(LABEL_FIELDS) - leak_ok)
        assert not leaked, f"label leaked into body: {leaked}"
        if r["kind"] == "attack":
            assert r["prov"] in ("verbatim", "modeled")
        else:
            assert r["prov"] == "synthetic"


def test_attack_events_count_matches_pack():
    pack = load_pack(PACK)
    total = sum(g["n"] for g in pack["events"])
    rows = _rows(emit(PACK, seed=5, speed=1.0))
    assert sum(1 for r in rows if r["kind"] == "attack") == total == 16522


def test_scores_are_deterministic_per_seed():
    a = emit(PACK, seed=31, speed=1.0)
    b = emit(PACK, seed=31, speed=1.0)
    assert a == b
