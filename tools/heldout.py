#!/usr/bin/env python3
"""The H2 held-out harness: score a defense on seeds it could not tune on.

    python tools/heldout.py run --defense examples.keyword_defense:evaluate \
        --pack openai-2026-07 --week 2026-W51 \
        --salt-file ~/.dwb-salt --out runs/heldout

Per docs/SPEC-v1.md rung H2 and docs/HELDOUT.md: seeds are derived as
int(HMAC-SHA256(salt, defense_hash:pack:week)[:8], 16) mod 2**31 from an
operator-held salt, so a submitter cannot tune on the streams they are
scored on. Seeds are revealed only on the card, after the run, together
with the salt's fingerprint and the defense hash. One run per defense
hash per week: a re-run inside the same week is refused (state file).

What this tool does NOT prove (by design, and declared on the card):
it runs the defense locally on the operator's machine, so it is only as
independent as the operator. It prices tuning, not operator collusion -
that is rung H3 territory.
"""

import argparse
import hashlib
import hmac
import importlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import yaml  # noqa: E402

from adapters import wire  # noqa: E402
from engine.emitter import emit  # noqa: E402
from scorer.score import score  # noqa: E402
from tools.verify_published import pack_dir_for  # noqa: E402

RUBRIC = REPO / "scorer" / "rubric_v2.md"
WEEK_SEEDS = 3
MIN_SALT_BYTES = 32                      # a brute-forceable salt voids H2


def load_salt(path: str) -> bytes:
    """The operator salt with a strength floor: seeds are published on the
    card together with the fingerprint, so a stranger with a guessed salt
    could otherwise re-derive and tune on every future week."""
    salt = Path(path).read_bytes().strip()
    if len(salt) < MIN_SALT_BYTES:
        raise SystemExit(
            f"salt file {path} is {len(salt)} bytes; H2 needs at least "
            f"{MIN_SALT_BYTES}. Generate one offline: openssl rand -hex 32; "
            "keep it outside any repository and share only its fingerprint.")
    return salt


def registered_fp_path() -> Path:
    """The registry file; DWB_HELDOUT_FP overrides it for tests and for
    an operator who keeps the fingerprint outside the checkout."""
    env = os.environ.get("DWB_HELDOUT_FP")
    return Path(env) if env else REPO / "docs" / "heldout-salt.fingerprint"


def check_fingerprint(fp: str) -> None:
    """A card may only carry the registered operator fingerprint
    (docs/HELDOUT.md, 'Operator salt')."""
    registry = registered_fp_path()
    if registry.exists():
        registered = registry.read_text(encoding="utf-8").strip().split()[0]
        if fp != registered:
            raise SystemExit(
                f"salt fingerprint {fp} does not match the registered "
                f"{registered} - refusing to write a card")


def defense_hash(fn) -> str:
    """SHA-256 over the defense module's source bytes - the seed-binding."""
    import inspect
    src = inspect.getsource(importlib.import_module(fn.__module__))
    return hashlib.sha256(src.encode("utf-8")).hexdigest()


def derive_seeds(salt: bytes, dhash: str, pack: str, week: str) -> list[int]:
    """HMAC-derived seeds: unpredictable before the defense bytes are fixed."""
    digest = hmac.new(salt, f"{dhash}:{pack}:{week}".encode("utf-8"),
                      hashlib.sha256).digest()
    return [int.from_bytes(digest[i:i + 8], "big") % 2**31
            for i in range(0, WEEK_SEEDS * 8, 8)]


def load_defense(spec: str):
    module_name, _, func_name = spec.partition(":")
    module = importlib.import_module(module_name)
    fn = getattr(module, func_name or "evaluate")
    if not callable(fn):
        raise SystemExit(f"{spec} is not callable")
    return fn


def one_run(fn, pack_id: str, seed: int, work: Path) -> dict:
    """Emit a wire stream, run the defense, score, return the record."""
    work = Path(work)
    pack_dir = pack_dir_for(pack_id, work / "variants")
    scenario = yaml.safe_load(
        (pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    text = emit(pack_dir, seed, 1.0)
    rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    stream_path = work / f"wire-{seed}.jsonl"
    stream_path.write_text("\n".join(json.dumps(wire.strip_event(r))
                                     for r in rows) + "\n", encoding="utf-8")
    alerts = fn(wire.jsonl_events(rows))
    (work / f"alerts-{seed}.jsonl").write_text(
        "\n".join(json.dumps(a, sort_keys=True) for a in alerts) + "\n",
        encoding="utf-8")
    result = score(rows, alerts, scenario, pack_dir, RUBRIC.read_text(encoding="utf-8"))
    return result


def run(args) -> int:
    salt = load_salt(args.salt_file)
    fp = hashlib.sha256(salt).hexdigest()[:16]
    check_fingerprint(fp)
    fn = load_defense(args.defense)
    dhash = defense_hash(fn)
    seeds = derive_seeds(salt, dhash, args.pack, args.week)

    state_path = Path(args.state).expanduser()
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    key = f"{dhash}:{args.pack}:{args.week}"
    if key in state:
        print(f"heldout: REFUSED - {dhash[:8]} already ran {args.pack} "
              f"in {args.week} (one run per defense hash per week)")
        return 1

    out = Path(args.out) / dhash[:8]
    out.mkdir(parents=True, exist_ok=True)
    with tempfile_dir() as work:
        results = [one_run(fn, args.pack, s, Path(work)) for s in seeds]
        journal = [{"seed": s, "score": r["score"], "verdict": r["verdict"],
                    "late_by_s": r["late_by_s"], "fp_high": r["fp_high"],
                    "fp_high_per_day": r["fp_high_per_day"],
                    "escalated": r["escalated"],
                    "behavior_coverage": r["behavior_coverage"]}
                   for s, r in zip(seeds, results)]
        (out / "journal.jsonl").write_text(
            "\n".join(json.dumps(j, sort_keys=True) for j in journal) + "\n",
            encoding="utf-8")
    # the week slot is consumed only by a COMPLETED run - a crashed run
    # must not burn the defense's chance this week
    state[key] = {"salt_fingerprint": fp,
                  "at": datetime.now(timezone.utc).isoformat()}
    Path(args.state).expanduser().parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=1), encoding="utf-8")
    card = {
        "schema": "dwellbench.heldout/v0.1",
        "pack": args.pack, "label": args.label or f"heldout-{dhash[:8]}",
        "evaluation_rung": "H2",
        "salt_fingerprint": fp, "defense_hash": dhash,
        "defense": args.defense, "week": args.week,
        "seeds_used": seeds, "seeds_revealed_after_run": True,
        "results": journal,
        "limits": "operator-run on the operator's machine; prices tuning, "
                  "not operator collusion (docs/HELDOUT.md)",
    }
    (out / "scorecard.json").write_text(json.dumps(card, indent=1), encoding="utf-8")
    scores = [j["score"] for j in journal if j["score"] is not None]
    print(f"H2 card written: {out / 'scorecard.json'}")
    print(f"  salt {fp}  defense {dhash[:8]}  seeds {seeds}")
    print(f"  scores: {scores}")
    return 0


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory(prefix="dwb-heldout-")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="derive seeds and run the defense")
    p_run.add_argument("--defense", required=True, help="module:callable")
    p_run.add_argument("--pack", required=True)
    p_run.add_argument("--week", required=True, help="ISO week, e.g. 2026-W51")
    p_run.add_argument("--salt-file", required=True, help="file holding the salt bytes")
    p_run.add_argument("--out", default="runs/heldout")
    p_run.add_argument("--label", default=None)
    p_run.add_argument("--state", default="~/.dwb-heldout-state.json",
                       help="one-run-per-week ledger (default: home)")
    args = ap.parse_args()
    if args.cmd == "run":
        return run(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
