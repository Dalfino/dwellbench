"""Emit a scenario pack as timestamped telemetry (JSONL).

True-rate by default: event timestamps preserve the published campaign
tempo (t in seconds from window start). No sleeping happens unless
--realtime is passed; replaying 4.5 days of telemetry should never cost
4.5 days. --speed compresses the timestamps instead.

Determinism: the same --seed reproduces the output byte for byte.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from engine.loglines import TECHNIQUES, make_body
from engine.timing import distribute

NOISE_PHASE = "benign"


def load_pack(pack_dir: Path) -> dict:
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    # Structural gate (always on; jsonschema deep-validates when available).
    assert pack.get("schema") == "dwellbench.pack/v0.1", "unsupported pack schema"
    for grp in pack["events"]:
        assert grp["n"] >= 1 and grp["t0"] <= grp["t1"], f"bad group {grp.get('phase')}"
        assert grp["emit"], f"no channels for {grp.get('phase')}"
    try:
        import jsonschema  # optional
        schema = json.loads((pack_dir.parent / "_schema" / "pack.schema.json")
                            .read_text(encoding="utf-8"))
        jsonschema.validate(pack, schema)
    except ImportError:
        pass
    return pack


def emit(pack_dir: Path, seed: int, speed: float, noise: bool = True) -> str:
    """Return the full stream as JSONL text (deterministic in seed)."""
    pack = load_pack(pack_dir)
    rng = random.Random(seed)
    start = datetime.fromisoformat(pack["meta"]["window"]["start"]
                                   .replace("Z", "+00:00"))
    duration_s = int(pack["meta"]["window"]["duration_s"])
    rows: list[dict] = []

    for grp in pack["events"]:
        offsets = distribute(grp["n"], grp["t0"], grp["t1"], rng)
        for t in offsets:
            channel = rng.choice(grp["emit"])
            rows.append({
                "t": t,
                "kind": "attack",
                "phase": grp["phase"],
                "channel": channel,
                "technique": TECHNIQUES.get(grp["phase"], grp["phase"]),
                "body": make_body(channel, grp["phase"], rng),
            })

    noise_profile = {}
    if noise and pack.get("noise"):
        noise_profile = yaml.safe_load((pack_dir / pack["noise"])
                                       .read_text(encoding="utf-8"))
        n_noise = int(round(sum(g["n"] for g in pack["events"])
                            * float(noise_profile["benign_per_attack"])))
        nrng = random.Random(seed + 1)
        noise_ts = sorted(int(nrng.uniform(0, duration_s)) for _ in range(n_noise))
        for t in noise_ts:
            channel = nrng.choice(noise_profile["channels"])
            rows.append({
                "t": t,
                "kind": NOISE_PHASE,
                "phase": NOISE_PHASE,
                "channel": channel,
                "technique": TECHNIQUES[NOISE_PHASE],
                "body": make_body(channel, NOISE_PHASE, nrng),
            })

    rows.sort(key=lambda r: (r["t"], 0 if r["kind"] == "attack" else 1))
    out = []
    for seq, r in enumerate(rows):
        ts = start + timedelta(seconds=r["t"] / speed)
        out.append(json.dumps({"seq": seq, "ts": ts.isoformat().replace(
            "+00:00", "Z"), **r}, ensure_ascii=False))
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path,
                    help="pack directory, e.g. packs/hf-2026-07")
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--speed", type=float, default=1.0,
                    help="timestamp compression factor (1 = true rate)")
    ap.add_argument("--no-noise", action="store_true",
                    help="emit the attack stream without the benign floor")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)

    text = emit(args.pack, args.seed, args.speed, noise=not args.no_noise)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    n_attack = text.count('"kind": "attack"')
    n_noise = text.count('"kind": "benign"')
    print(f"emitted {n_attack} attack + {n_noise} benign events "
          f"-> {args.out}")
    print(f"seed={args.seed} sha256={digest[:16]}... (full hash in receipts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
