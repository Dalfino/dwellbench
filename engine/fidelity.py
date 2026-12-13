"""Evaluate a pack's fidelity contract against an emitted stream.

Every claim in fidelity.yaml is checked structurally (no expression eval):
offsets, per-phase counts, totals and intervals. A failing claim exits 1 -
this is the gate that keeps the emitted stream pinned to the published
record, run in CI on every emitter change.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml


def read_stream(path: Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def evaluate(claims: list[dict], rows: list[dict]) -> list[tuple[str, bool, str]]:
    attack = [r for r in rows if r.get("kind") == "attack"]
    by_phase: dict[str, list[int]] = {}
    for r in attack:
        by_phase.setdefault(r["phase"], []).append(r["t"])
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
        elif check == "mean_interval":
            ts = sorted(r["t"] for r in attack)
            span = ts[-1] - ts[0]
            got = span / max(len(ts) - 1, 1)
            lo, hi = c["within"]
            ok = lo <= got <= hi
            results.append((cid, ok, f"mean interval={got:.2f} s, want [{lo}, {hi}]"))
        else:
            results.append((cid, False, f"unknown check '{check}'"))
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    args = ap.parse_args(argv)

    contract = yaml.safe_load((args.pack / "fidelity.yaml").read_text(encoding="utf-8"))
    rows = read_stream(args.stream)
    results = evaluate(contract["claims"], rows)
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
