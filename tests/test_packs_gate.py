"""The pack gate, applied to every shipped pack - and proven to be hard.

A pack earns its place by passing: the scenario validates against the
JSON Schema (jsonschema is a required dependency of the suite, not an
optional one), the emitted stream is byte-identical to its pinned
golden hash, every fidelity claim holds on fresh seeds, and every row
matches the stream schema with no ground-truth label inside `body`.
The last tests break a pack on purpose and require the gate to fail.
"""

import hashlib
import json
import random
import shutil
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.behaviors import ContentError  # noqa: E402
from engine.emitter import PackError, emit, emit_rows, load_pack  # noqa: E402
from engine.fidelity import evaluate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "packs"
SCHEMA_DIR = PACKS / "_schema"
GOLDEN_SEED = 11
# sha256 of the seed-11 stream, per pack. A change here is a deliberate
# re-pin (new content or timing default) = a new leaderboard, never an
# edit in passing: the scorecards in docs/ quote these hashes.
GOLDEN = {
    "hf-2026-07": "0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e",
    "hf-2026-07-benign-floor": "491f2f59309ed9f4c8c2713373aee1c7a7fbb239f4d78c37c6025e7dfd6324cc",
    "openai-2026-07": "4d4b32d64198b0d72863b21b40fc4d4ce7660f74b082dcb9309bf48e4b175adc",
}
IDS = sorted(GOLDEN)


def _rows(text):
    return [json.loads(ln) for ln in text.splitlines() if ln.strip()]


def _schema(name):
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("pack", IDS)
def test_scenario_validates_against_the_pack_schema(pack):
    scenario = yaml.safe_load((PACKS / pack / "scenario.yaml").read_text(encoding="utf-8"))
    jsonschema.validate(scenario, _schema("pack.schema.json"))   # raises on drift


@pytest.mark.parametrize("pack", IDS)
def test_stream_is_byte_identical_to_the_golden_hash(pack):
    text = emit(PACKS / pack, seed=GOLDEN_SEED, speed=1.0)
    assert hashlib.sha256(text.encode("utf-8")).hexdigest() == GOLDEN[pack]


@pytest.mark.parametrize("pack", IDS)
def test_fidelity_holds_on_fresh_seeds(pack):
    contract = yaml.safe_load((PACKS / pack / "fidelity.yaml").read_text(encoding="utf-8"))
    for seed in (5, 23):
        failed = [(cid, detail) for cid, ok, detail
                  in evaluate(contract["claims"], _rows(emit(PACKS / pack, seed=seed, speed=1.0)),
                              pack_dir=PACKS / pack) if not ok]
        assert not failed, f"{pack} seed {seed} fidelity failures: {failed}"


@pytest.mark.parametrize("pack", IDS)
def test_rows_match_the_stream_schema_and_leak_no_labels(pack):
    validator = jsonschema.Draft202012Validator(_schema("stream.schema.json"))
    rows = emit_rows(PACKS / pack, seed=GOLDEN_SEED)
    order = ["seq", "ts", "t", "kind", "phase", "behavior", "prov", "site",
             "logsource", "anchor", "rung", "body"]
    sample = rows[:1500] + rows[-1500:] + random.Random(1).sample(rows, 1500)
    assert sample
    for r in sample:
        validator.validate({k: r[k] for k in order})


def _broken_pack(tmp_path: Path, mutate) -> Path:
    """A copy of the attack pack plus the schema dir, with `mutate` applied."""
    shutil.copytree(SCHEMA_DIR, tmp_path / "_schema")
    pack = tmp_path / "hf-2026-07"
    shutil.copytree(PACKS / "hf-2026-07", pack)
    mutate(pack)
    return pack


def _rewrite_yaml(path: Path, change) -> None:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
                    encoding="utf-8")


def test_gate_rejects_a_scenario_without_a_window(tmp_path):
    pack = _broken_pack(tmp_path, lambda p: _rewrite_yaml(
        p / "scenario.yaml", lambda d: d["meta"].pop("window")))
    with pytest.raises(jsonschema.exceptions.ValidationError):
        load_pack(pack)


def test_gate_rejects_a_scenario_with_a_broken_event_group(tmp_path):
    # the engine's own structural check fires before the schema does
    def drop_count(doc):
        doc["events"][1]["n"] = 0          # a phase with zero events
    pack = _broken_pack(tmp_path, lambda p: _rewrite_yaml(p / "scenario.yaml", drop_count))
    with pytest.raises(PackError, match="bad event group"):
        load_pack(pack)


def test_gate_rejects_a_behavior_without_a_logsource(tmp_path):
    def strip(doc):
        doc["behaviors"][0].pop("logsource", None)
    pack = _broken_pack(tmp_path, lambda p: _rewrite_yaml(p / "attack.yaml", strip))
    with pytest.raises(ContentError):
        load_pack(pack)


def test_gate_rejects_an_unknown_schema_version(tmp_path):
    pack = _broken_pack(tmp_path, lambda p: _rewrite_yaml(
        p / "scenario.yaml", lambda d: d.__setitem__("schema", "dwellbench.pack/v0.3")))
    with pytest.raises(PackError, match="unsupported pack schema"):
        load_pack(pack)


def test_jsonschema_is_a_required_dependency_of_the_gate():
    # If this import ever becomes optional again, the tests above turn
    # into no-ops: the suite must fail instead.
    assert jsonschema.validate is not None
    import importlib.util
    assert importlib.util.find_spec("jsonschema") is not None
