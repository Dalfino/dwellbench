"""Timing variants: the same published facts under another cadence."""

import json
from collections import Counter
from pathlib import Path

import pytest
import yaml

from engine.emitter import PackError, emit, load_pack
from engine.fidelity import evaluate
from tools.variant import derive

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "openai-2026-07"
PROBES = ("anchored-front-v1", "anchored-back-v1", "anchored-sessions-v1",
          "anchored-jitter-burst-v1")
CONTENT = ("behaviors.yaml", "attack.yaml", "benign.yaml", "fidelity.yaml")


def rows_of(pack_dir, seed=11):
    text = emit(pack_dir, seed, 1.0)
    return text, [json.loads(ln) for ln in text.splitlines() if ln.strip()]


def claims_of(pack_dir):
    return yaml.safe_load((pack_dir / "fidelity.yaml").read_text(encoding="utf-8"))["claims"]


def gate(pack_dir, seed):
    return [(cid, d) for cid, ok, d in evaluate(claims_of(pack_dir), rows_of(pack_dir, seed)[1],
                                                pack_dir) if not ok]


@pytest.fixture(scope="module")
def sessions(tmp_path_factory):
    return derive(PACK, "anchored-sessions-v1", "sessions",
                  tmp_path_factory.mktemp("variants"))


def test_variant_is_a_sibling_pack_with_identical_content(sessions):
    pack = load_pack(sessions)
    assert sessions.name == pack["meta"]["id"] == "openai-2026-07-sessions"
    assert pack["timing_model"] == "anchored-sessions-v1"
    assert "timing variant" in pack["meta"]["title"]
    for name in CONTENT:
        assert (sessions / name).read_bytes() == (PACK / name).read_bytes()
    header = (sessions / "scenario.yaml").read_text(encoding="utf-8").splitlines()[0]
    assert header.startswith("# GENERATED VARIANT of openai-2026-07")
    manifest = json.loads((sessions / "variant.json").read_text(encoding="utf-8"))
    assert manifest["variant_of"] == "openai-2026-07"
    assert manifest["timing_model"] == "anchored-sessions-v1"
    assert len(manifest["source"]) == 5 and all(len(v) == 64 for v in manifest["source"].values())


def test_variant_stream_passes_the_base_fidelity_contract(sessions):
    assert gate(sessions, 11) == [] and gate(sessions, 5) == []


def test_variant_changes_only_the_cadence(sessions):
    base_text, base = rows_of(PACK)
    var_text, var = rows_of(sessions)
    assert base_text != var_text                       # it is a different stream
    assert len(base) == len(var)
    phase = lambda rows: Counter(r["phase"] for r in rows if r["kind"] == "attack")  # noqa: E731
    assert phase(base) == phase(var)                   # same phase totals
    anchors = lambda rows: sorted((r["anchor"], r["t"]) for r in rows  # noqa: E731
                                  if r["kind"] == "attack" and r["anchor"])
    assert anchors(base) == anchors(var)               # dated keypoints untouched
    ends = lambda rows: {p: (min(r["t"] for r in rows if r["phase"] == p),  # noqa: E731
                             max(r["t"] for r in rows if r["phase"] == p))
                         for p in phase(rows)}
    assert ends(base) == ends(var)                     # first/last-seen offsets pinned
    benign = lambda rows: Counter((r["t"], json.dumps(r["body"], sort_keys=True))  # noqa: E731
                                  for r in rows if r["kind"] == "benign")
    assert benign(base) == benign(var)                 # the benign floor is the same hum


def test_variant_is_deterministic(sessions):
    assert rows_of(sessions, 11)[0] == rows_of(sessions, 11)[0]
    assert rows_of(sessions, 11)[0] != rows_of(sessions, 23)[0]


def test_every_probe_model_derives_and_gates(tmp_path):
    cadences = set()
    for i, model in enumerate(PROBES):
        out = derive(PACK, model, f"probe{i}", tmp_path)
        pack = load_pack(out)
        assert pack["timing_model"] == model and pack["meta"]["id"] == f"openai-2026-07-probe{i}"
        assert gate(out, 7) == []
        _, rows = rows_of(out, 7)
        cadences.add(json.dumps(sorted(r["t"] for r in rows
                                       if r["kind"] == "attack" and not r["anchor"])))
    _, base_rows = rows_of(PACK, 7)
    base = json.dumps(sorted(r["t"] for r in base_rows
                             if r["kind"] == "attack" and not r["anchor"]))
    assert len(cadences) == len(PROBES) and base not in cadences   # four new cadences


def test_bad_input_is_refused(tmp_path):
    with pytest.raises(SystemExit, match="unknown timing model"):
        derive(PACK, "anchored-turbo-v1", "turbo", tmp_path)
    with pytest.raises(SystemExit, match="suffix"):
        derive(PACK, "anchored-front-v1", "Front Load", tmp_path)
    once = derive(PACK, "anchored-front-v1", "front", tmp_path)
    with pytest.raises(SystemExit, match="already is"):
        derive(once, "anchored-front-v1", "front", tmp_path)


def test_a_pack_naming_an_unknown_model_does_not_load(tmp_path, monkeypatch):
    broken = tmp_path / "broken"
    broken.mkdir()
    for name in ("behaviors.yaml", "attack.yaml", "benign.yaml"):
        (broken / name).write_bytes((PACK / name).read_bytes())
    scenario = (PACK / "scenario.yaml").read_text(encoding="utf-8").replace(
        "timing_model: anchored-jitter-v1", "timing_model: anchored-jiter-v1")
    (broken / "scenario.yaml").write_text(scenario, encoding="utf-8")
    (broken.parent / "_schema").mkdir()
    for name in ("pack.schema.json", "stream.schema.json"):
        (broken.parent / "_schema" / name).write_bytes(
            (PACK.parent / "_schema" / name).read_bytes())
    with pytest.raises(PackError, match="unknown timing_model"):
        load_pack(broken)


def test_shakedown_runs_on_a_variant(sessions, tmp_path):
    from tools import shakedown
    out = tmp_path / "sweep"
    assert shakedown.main(["--pack", str(sessions), "--packages", "", "--seeds", "11",
                           "--controls", "--out", str(out)]) == 0
    text = (out / "leaderboard.md").read_text(encoding="utf-8")
    assert text.count("| openai-2026-07-sessions |") == 3      # three controls
    sweep = json.loads((out / "sweep.json").read_text(encoding="utf-8"))
    assert sweep["timing_model"] == "anchored-sessions-v1" and sweep["verify_failed"] == []
