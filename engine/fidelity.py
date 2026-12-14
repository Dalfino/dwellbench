"""Evaluate a pack's fidelity contract against an emitted stream.

Every claim in fidelity.yaml is checked structurally (no expression eval):
phase offsets, per-phase counts, totals and intervals, the dated keypoints,
the impact ladder, the time gates, and per-event provenance. A failing
claim exits 1 - this is the gate that keeps the emitted stream pinned to
the published record, run in CI on every emitter or content change.

Checks that need the pack's content (keypoints, ladder, gates) read the
keypoint times back from the stream's `anchor` rows, so they never depend
on the seed's private draws.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from engine.behaviors import (PROV_ATTACK, PROV_BENIGN, Content, to_offset)
from engine.emitter import LABEL_FIELDS, load_pack, window_start


def read_stream(path: Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _bounds(kp: dict, content: Content, start, kp_t: dict[str, int]):
    """(exact offset, low, high) for a keypoint; exact None if bracketed."""
    if "when" in kp:
        exact = to_offset(start, kp["when"])
        return exact, exact, exact
    if "with" in kp:
        exact = kp_t[kp["with"]]
        return exact, exact, exact
    low = to_offset(start, kp["when_range"][0])
    high = to_offset(start, kp["when_range"][1])
    if "after" in kp:
        low = max(low, kp_t[kp["after"]])
    return None, low, high


def check_keypoints(attack: list[dict], content: Content, start) -> list[str]:
    kp_t = {r["anchor"]: r["t"] for r in attack if r["anchor"]}
    known = {kp["id"] for kp in content.keypoints}
    bad = [f"unknown anchor {a!r}" for a in kp_t if a not in known]
    for kp in content.keypoints:
        hits = [r for r in attack if r["anchor"] == kp["id"]]
        if len(hits) != 1:
            bad.append(f"{kp['id']}: {len(hits)} rows, want exactly 1")
            continue
        row = hits[0]
        if row["behavior"] != kp["behavior"] or row["phase"] != kp["phase"]:
            bad.append(f"{kp['id']}: row is {row['behavior']}/{row['phase']}")
        exact, low, high = _bounds(kp, content, start, kp_t)
        if exact is not None and row["t"] != exact:
            bad.append(f"{kp['id']}: t={row['t']}, published {exact}")
        elif exact is None and not low <= row["t"] <= high:
            bad.append(f"{kp['id']}: t={row['t']} outside [{low}, {high}]")
    return bad


def check_ladder(attack: list[dict], content: Content, start) -> list[str]:
    first: dict[str, int] = {}
    for row in attack:                       # rows arrive in time order
        if row["rung"] and row["rung"] not in first:
            first[row["rung"]] = row["t"]
    bad = []
    times = []
    for rung in content.ladder:
        rid = rung["id"]
        if rid not in first:
            bad.append(f"{rid}: never reached")
            continue
        times.append(first[rid])
        if "reached" in rung:
            if first[rid] != to_offset(start, rung["reached"]):
                bad.append(f"{rid}: first seen t={first[rid]}, published "
                           f"{to_offset(start, rung['reached'])}")
        elif not to_offset(start, rung["bracket"][0]) <= first[rid] \
                <= to_offset(start, rung["bracket"][1]):
            bad.append(f"{rid}: first seen t={first[rid]} outside its bracket")
    if times != sorted(times):
        bad.append(f"rungs out of order: {times}")
    return bad


def check_gates(attack: list[dict], content: Content, start) -> list[str]:
    """No fill event before the earliest time its behavior allows."""
    content.start = start
    content.kp_t = {r["anchor"]: r["t"] for r in attack if r["anchor"]}
    content._floor_cache = {}
    early = [f"{r['behavior']} at t={r['t']} (floor {content.floor(b)})"
             for r in attack if r["anchor"] is None
             for b in [content.by_id[r["behavior"]]]
             if (floor := content.floor(b)) is not None and r["t"] < floor]
    return early[:5] + ([f"... {len(early)} gated rows in all"]
                        if len(early) > 5 else [])


def check_provenance(rows: list[dict]) -> tuple[list[str], int, int]:
    bad = [f"row {r.get('seq')}: kind {r.get('kind')} with prov {r.get('prov')!r}"
           for r in rows
           if (r.get("kind") == "attack" and r.get("prov") not in PROV_ATTACK)
           or (r.get("kind") == "benign" and r.get("prov") != PROV_BENIGN)]
    missing = [f"row {r.get('seq')}: missing label fields "
               f"{sorted(set(LABEL_FIELDS) - set(r))}" for r in rows
               if not set(LABEL_FIELDS) <= set(r)]
    verbatim = sum(1 for r in rows if r.get("prov") == "verbatim")
    return bad + missing[:5], verbatim, len(rows)


def evaluate(claims: list[dict], rows: list[dict], pack_dir: Path | None = None
             ) -> list[tuple[str, bool, str]]:
    attack = [r for r in rows if r.get("kind") == "attack"]
    by_phase: dict[str, list[int]] = {}
    for r in attack:
        by_phase.setdefault(r["phase"], []).append(r["t"])
    content = start = None
    if pack_dir is not None and any(c["check"] in ("keypoints", "ladder", "gates")
                                    for c in claims):
        content = Content(pack_dir)
        start = window_start(load_pack(pack_dir))
    results = []
    for c in claims:
        cid, check = c["id"], c["check"]
        if check == "offset":
            ts = by_phase.get(c["phase"], [])
            got = min(ts) if ts else None
            ok = got == c["equals"]
            results.append((cid, ok, f"first {c['phase']} event t={got}, want {c['equals']}"))
        elif check == "counts":
            got = {p: len(v) for p, pwant in c["equals"].items() if (v := by_phase.get(p))}
            missing = [p for p in c["equals"] if p not in got]
            ok = got == c["equals"] and not missing
            results.append((cid, ok, f"counts match={ok}, missing={missing or 'none'}"))
        elif check == "offsets":
            bad = [p for p, want in c["equals"].items()
                   if not by_phase.get(p) or min(by_phase[p]) != want]
            ok = not bad
            results.append((cid, ok, f"offset mismatches: {bad or 'none'}"))
        elif check == "total":
            ok = len(attack) == c["equals"]
            results.append((cid, ok, f"attack events={len(attack)}, want {c['equals']}"))
        elif check == "benign_total":
            n_ben = len(rows) - len(attack)
            ok = n_ben == c["equals"]
            results.append((cid, ok, f"benign events={n_ben}, want {c['equals']}"))
        elif check == "mean_interval":
            ts = sorted(r["t"] for r in attack)
            span = ts[-1] - ts[0]
            got = span / max(len(ts) - 1, 1)
            lo, hi = c["within"]
            ok = lo <= got <= hi
            results.append((cid, ok, f"mean interval={got:.2f} s, want [{lo}, {hi}]"))
        elif check == "keypoints":
            bad = check_keypoints(attack, content, start)
            results.append((cid, not bad, f"{len(content.keypoints)} dated events; "
                           f"problems: {bad or 'none'}"))
        elif check == "ladder":
            bad = check_ladder(attack, content, start)
            results.append((cid, not bad, f"{len(content.ladder)} rungs; problems: "
                           f"{bad or 'none'}"))
        elif check == "gates":
            bad = check_gates(attack, content, start)
            results.append((cid, not bad, f"fill events before their gate: {bad or 'none'}"))
        elif check == "provenance":
            bad, verbatim, total = check_provenance(rows)
            share = verbatim / max(len(attack), 1)
            results.append((cid, not bad, f"attack events from published text: "
                           f"{verbatim}/{len(attack)} ({share:.0%}); problems: {bad or 'none'}"))
        else:
            results.append((cid, False, f"unknown check '{check}'"))
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    args = ap.parse_args(argv)

    contract = yaml.safe_load((args.pack / "fidelity.yaml").read_text(encoding="utf-8"))
    rows = read_stream(args.stream)
    results = evaluate(contract["claims"], rows, args.pack)
    failed = 0
    for cid, ok, detail in results:
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {cid}: {detail}")
        failed += 0 if ok else 1
    n_attack = sum(1 for r in rows if r.get("kind") == "attack")
    print(f"fidelity: {len(results) - failed}/{len(results)} claims pass "
          f"({n_attack} attack events, {len(rows) - n_attack} benign)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
