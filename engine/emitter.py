"""Emit a scenario pack as timestamped telemetry (JSONL).

True-rate by default: event timestamps preserve the published campaign
tempo (t in seconds from window start). No sleeping happens; replaying
4.5 days of telemetry should never cost 4.5 days. --speed compresses the
timestamps instead.

Determinism: the same --seed reproduces the output byte for byte. Attack
events draw from random.Random(seed), benign events from
random.Random(seed + 1), so switching the benign floor off leaves every
attack event unchanged.

A pack with an empty `events:` list and `meta.benign_total: N` emits N
benign events and nothing else - the pure-benign floor used to price
false positives without an attack (packs/hf-2026-07-benign-floor).

Stream row (dwellbench stream v0.2):

    seq        position in the full stream
    ts         wall-clock timestamp
    t          seconds from window start
    kind       attack | benign
    phase      attacker phase, or "benign"
    behavior   id of the behavior that produced the body
    prov       verbatim | modeled (attack); synthetic (benign)
    site       sandbox | worker | node | external
    logsource  key into behaviors.yaml `logsources`
    anchor     keypoint id for a dated event, else null
    rung       impact-ladder rung this event demonstrates, else null
    body       telemetry fields only - all a defense adapter receives

Everything except `body` is ground truth. Adapters must strip it before
matching; the scorer joins on `seq`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from engine.behaviors import (PROV_BENIGN, Content, choose_weighted, render)
from engine.timing import DEFAULT as DEFAULT_TIMING, MODELS, distribute_for

SCHEMA = "dwellbench.pack/v0.2"
BENIGN = "benign"
LABEL_FIELDS = ("seq", "ts", "t", "kind", "phase", "behavior", "prov", "site",
                "logsource", "anchor", "rung")
CONTENT_FILES = ("behaviors", "attack", "benign")


class PackError(Exception):
    """A pack that does not load: wrong schema, a broken event group, or
    content that fails its cross-reference check."""


def window_start(pack: dict) -> datetime:
    return datetime.fromisoformat(pack["meta"]["window"]["start"]
                                  .replace("Z", "+00:00"))


def load_pack(pack_dir: Path) -> dict:
    pack_dir = Path(pack_dir)
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    if pack.get("schema") != SCHEMA:
        raise PackError(f"unsupported pack schema {pack.get('schema')!r}, "
                        f"want {SCHEMA!r}")
    if pack.get("timing_model", DEFAULT_TIMING) not in MODELS:
        raise PackError(f"unknown timing_model {pack.get('timing_model')!r}, "
                        f"choose from {', '.join(MODELS)}")
    for grp in (pack.get("events") or []):
        if grp["n"] < 1 or grp["t0"] > grp["t1"]:
            raise PackError(f"bad event group {grp.get('phase')}")
    content = pack.get("content") or {}
    pack_root = pack_dir.resolve()
    for name in CONTENT_FILES:
        rel = content.get(name, "")
        if not rel:
            raise PackError(f"pack does not declare a {name} file")
        target = (pack_dir / rel).resolve()
        # A content path must stay inside the pack directory: a crafted
        # scenario.yaml cannot read arbitrary files into emitted telemetry
        # (red-team pass 2026-12-16).
        if not target.is_relative_to(pack_root):
            raise PackError(f"{name} file escapes the pack directory: {rel!r}")
        if not target.exists():
            raise PackError(f"pack does not declare an existing {name} file")
    try:
        import jsonschema  # optional
        schema = json.loads((pack_dir.parent / "_schema" / "pack.schema.json")
                            .read_text(encoding="utf-8"))
        jsonschema.validate(pack, schema)
    except ImportError:
        pass
    # Content is validated on load: unknown references fail here, loudly.
    # A pack with no attack events skips the attack-only invariants.
    Content(pack_dir, window_start(pack), int(pack["meta"]["window"]["duration_s"]),
            attack_used=bool(pack.get("events")))
    return pack


def _row(t: int, behavior: dict, kind: str, anchor: str | None,
         rng: random.Random, content: Content) -> dict:
    attack = kind == "attack"
    return {
        "t": t,
        "kind": kind,
        "phase": behavior["phase"] if attack else BENIGN,
        "behavior": behavior["id"],
        "prov": behavior.get("prov", PROV_BENIGN),
        "site": behavior["site"],
        "logsource": behavior["logsource"],
        "anchor": anchor,
        "rung": behavior.get("rung") if attack else None,
        "body": render(behavior, rng, content),
    }


def emit_rows(pack_dir: Path, seed: int, speed: float = 1.0,
              noise: bool = True) -> list[dict]:
    pack = load_pack(pack_dir)
    start = window_start(pack)
    duration_s = int(pack["meta"]["window"]["duration_s"])
    rng = random.Random(seed)
    content = Content(pack_dir, start, duration_s,
                      attack_used=bool(pack.get("events"))).resolve(start, rng)
    by_phase = content.attack_by_phase()
    kps_by_phase = content.keypoints_by_phase()
    rows: list[dict] = []

    orphan = set(kps_by_phase) - {grp["phase"] for grp in (pack.get("events") or [])}
    if orphan:
        raise PackError(f"keypoints name phases the scenario does not emit: "
                        f"{sorted(orphan)}")
    for grp in (pack.get("events") or []):
        phase = grp["phase"]
        behaviors = by_phase.get(phase)
        if not behaviors:
            raise PackError(f"no attack behavior for phase {phase!r}")
        placed = []
        for kp in kps_by_phase.get(phase, []):
            placed.append((content.kp_t[kp["id"]], content.by_id[kp["behavior"]],
                           kp["id"]))
        n_fill = grp["n"] - len(placed)
        if n_fill < 0:
            raise PackError(f"phase {phase!r}: {len(placed)} keypoints exceed "
                            f"its {grp['n']} events")
        for t in distribute_for(pack.get("timing_model"), n_fill,
                                grp["t0"], grp["t1"], rng):
            eligible = [b for b in behaviors
                        if (floor := content.floor(b)) is None or floor <= t]
            if not eligible:
                raise PackError(f"phase {phase!r}: every behavior is gated "
                                f"after t={t}")
            placed.append((t, choose_weighted(eligible, rng), None))
        for t, behavior, anchor in placed:
            rows.append(_row(t, behavior, "attack", anchor, rng, content))

    # Ladder monotonicity: a rung later in the impact ladder must never
    # have its FIRST appearance before an earlier rung's first
    # appearance. Jitter and wide fill windows can invert that (caught by
    # the fidelity gate on xz-2024-03 seed 5), so clamp first appearances
    # into ladder order. Only first appearances matter to the claim:
    # later rows of a rung are left alone, and ties stay legal.
    rung_rows = [r for r in rows if r.get("rung")]
    prev_t = -1
    for rung in content.ladder:
        sibs = [r for r in rung_rows if r["rung"] == rung["id"]]
        if not sibs:
            continue
        floor_t = prev_t          # ties are legal - only strict inversions
        if min(r["t"] for r in sibs) < floor_t:
            for r in sibs:
                if r["t"] < floor_t:
                    r["t"] = floor_t
        prev_t = min(r["t"] for r in sibs)

    n_attack = len(rows)
    if noise:
        profile = content.benign
        # meta.benign_total pins an absolute floor size - how a pure-benign
        # pack (no attack phases) keeps the same hum the attack pack runs on
        n_benign = int(pack["meta"].get("benign_total")
                       or round(n_attack * float(profile["benign_per_attack"])))
        mix = profile["mix"]
        by_logsource: dict[str, list[dict]] = {}
        for b in content.benign["behaviors"]:
            by_logsource.setdefault(b["logsource"], []).append(b)
        nrng = random.Random(seed + 1)
        offsets = sorted(int(nrng.uniform(0, duration_s)) for _ in range(n_benign))
        for t in offsets:
            logsource = nrng.choices(list(mix), weights=list(mix.values()))[0]
            rows.append(_row(t, choose_weighted(by_logsource[logsource], nrng),
                             BENIGN, None, nrng, content))

    # Stable sort: at equal t, attack before benign, and insertion order
    # (keypoints first) otherwise.
    rows.sort(key=lambda r: (r["t"], 0 if r["kind"] == "attack" else 1))
    for seq, r in enumerate(rows):
        ts = start + timedelta(seconds=r["t"] / speed)
        r["seq"] = seq
        r["ts"] = ts.isoformat().replace("+00:00", "Z")
    return rows


def emit(pack_dir: Path, seed: int, speed: float, noise: bool = True) -> str:
    """Return the full stream as JSONL text (deterministic in seed)."""
    rows = emit_rows(pack_dir, seed, speed, noise)
    order = LABEL_FIELDS + ("body",)
    return "".join(json.dumps({k: r[k] for k in order}, ensure_ascii=False) + "\n"
                   for r in rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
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
    print(f"emitted {n_attack} attack + {n_noise} benign events -> {args.out}")
    print(f"seed={args.seed} sha256={digest[:16]}... (full hash in receipts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
