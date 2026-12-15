#!/usr/bin/env python3
"""Compute rubric_v3 over a published runs directory - without re-running
any defense.

    python tools/leaderboard_v3.py --runs <runs-dir> [--out docs]

For every <runs>/<pack>/<run>/ the tool re-derives the labelled stream
once per (pack, seed) group (the emitter is deterministic), loads the
run's shipped alert log, re-computes the v2 fields fresh (and refuses
the run if they disagree with the card - same gate verify_published
enforces), then applies the rubric_v3 modifiers (burden B, sub-HIGH S)
and writes:

  - build/v3/<pack>/<run>.json      per-run v3 rows (not inside the
                                    frozen archive: receipts stay pure)
  - docs/leaderboard-v3.md          aggregated v3 leaderboard
  - docs/leaderboard-v3.json        the same rows as data

See scorer/rubric_v3.md for the formulas and the freeze rule.
"""

import argparse
import json
import statistics
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import yaml  # noqa: E402

from engine.emitter import emit  # noqa: E402
from scorer.score import SEV_ORDER, PAGING_THRESHOLD, score  # noqa: E402
from tools.verify_published import pack_dir_for  # noqa: E402

RUBRIC_V2 = (REPO / "scorer" / "rubric_v2.md").read_text(encoding="utf-8")
THRESHOLD = SEV_ORDER[PAGING_THRESHOLD]


def burden(pages_per_escalation, pages_per_day, escalated: bool) -> int:
    if escalated:
        if pages_per_escalation <= 100:
            return 0
        if pages_per_escalation <= 1_000:
            return -5
        if pages_per_escalation <= 10_000:
            return -10
        return -15
    if pages_per_day <= 10:
        return 0
    if pages_per_day <= 100:
        return -5
    return -15


def subhigh(fp_low_per_day) -> int:
    if fp_low_per_day <= 10:
        return 0
    if fp_low_per_day <= 50:
        return -2
    return -5


def v3_fields(rows, alerts, scenario, pack_dir) -> dict:
    """v2 fresh + the v3 modifiers. Raises if the fresh v2 fields would
    disagree with the shipped card (caller passes the card to check)."""
    result = score(rows, alerts, scenario, pack_dir, RUBRIC_V2)
    window_days = result["window_days"]
    pages = [a for a in alerts if a.get("severity")
             and SEV_ORDER.get(a["severity"], 0) >= THRESHOLD]
    pages_total = len(pages)
    pages_per_day = pages_total / window_days if window_days > 0 else float(pages_total)
    escalated = bool(result["escalated"])
    ppe = (pages_total / 1) if escalated else None
    fp_low = result["fp_on_benign"] - result["fp_high"]
    fp_low_per_day = fp_low / window_days if window_days > 0 else float(fp_low)
    B = burden(ppe, pages_per_day, escalated)
    S = subhigh(fp_low_per_day)
    return {
        "score_v2": result["score"], "verdict": result["verdict"],
        "escalated": escalated,
        "pages_total": pages_total,
        "pages_per_day": round(pages_per_day, 1),
        "pages_per_escalation": ppe,
        "fp_low_per_day": round(fp_low_per_day, 2),
        "fp_high_per_day": result["fp_high_per_day"],
        "burden": B, "subhigh": S,
        "score_v3": None if result["score"] is None
        else max(0, result["score"] + B + S),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=REPO / "docs")
    ap.add_argument("--build", type=Path, default=REPO.parent.parent / "build" / "v3")
    args = ap.parse_args()

    cards = sorted(args.runs.glob("*/*/scorecard.json"))
    if not cards:
        raise SystemExit(f"no cards under {args.runs}")
    groups = defaultdict(list)
    for card in cards:
        c = json.loads(card.read_text(encoding="utf-8"))
        groups[(c["pack"], int(c["seed"]))].append(card.parent)

    rows_out = []
    refused = []
    with tempfile.TemporaryDirectory(prefix="dwb-v3-") as tmp:
        variants = Path(tmp) / "variants"
        # one (pack, seed) at a time: emit once, score the group, discard
        # the stream. Holding all 30 streams is ~1.5 GB of row dicts and
        # gets the process OOM-killed with no traceback.
        done = 0
        for (pack, seed), run_dirs in sorted(groups.items()):
            pack_dir = pack_dir_for(pack, variants)
            scenario = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
            text = emit(pack_dir, seed, 1.0)
            rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
            for run in run_dirs:
                card = json.loads((run / "scorecard.json").read_text(encoding="utf-8"))
                alerts = [json.loads(ln) for ln in (run / "alerts.jsonl")
                          .read_text(encoding="utf-8").splitlines() if ln.strip()]
                fresh = score(rows, alerts, scenario, pack_dir, RUBRIC_V2)
                drift = [f for f in ("score", "verdict", "late_by_s", "fp_high",
                                     "fp_high_per_day", "escalated", "behavior_coverage")
                         if card.get(f) != fresh.get(f)]
                if drift:
                    refused.append(f"{run.name}: fresh v2 disagrees on {drift}")
                    continue
                f3 = v3_fields(rows, alerts, scenario, pack_dir)
                f3.update({"pack": card["pack"], "seed": card["seed"], "run": run.name,
                           "defense": card.get("label") or card.get("adapter") or "-",
                           "scope": (card.get("receipts") or {}).get("scope", "all")})
                rows_out.append(f3)
                done += 1
            del rows, text
            print(f"  {pack} s{seed}: {len(run_dirs)} runs (total {done})", flush=True)

    if refused:
        print("REFUSED (fresh v2 != card; fix the archive first):")
        for r in refused:
            print("  ", r)
        return 1

    out_build = args.build
    (out_build).mkdir(parents=True, exist_ok=True)
    for f3 in rows_out:
        d = out_build / f3["pack"]
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{f3['run']}.json").write_text(json.dumps(f3, indent=1), encoding="utf-8")

    # aggregate per (pack, defense, scope)
    groups2 = defaultdict(list)
    for f3 in rows_out:
        groups2[(f3["pack"], f3["defense"], f3["scope"])].append(f3)
    agg = []
    for (pack, defense, scope), cs in sorted(groups2.items()):
        def med(field):
            vals = [c[field] for c in cs if c.get(field) is not None]
            return round(statistics.median(vals), 2) if vals else None
        agg.append({"pack": pack, "defense": defense, "scope": scope, "n": len(cs),
                    "score_v2": med("score_v2"), "score_v3": med("score_v3"),
                    "pages_per_day": med("pages_per_day"),
                    "pages_per_escalation": med("pages_per_escalation"),
                    "fp_low_per_day": med("fp_low_per_day"),
                    "fp_high_per_day": med("fp_high_per_day"),
                    "burden": med("burden"), "subhigh": med("subhigh")})
    agg.sort(key=lambda r: (-(r["score_v3"] or 0), r["pack"]))

    def fmt(v, suf=""):
        return "-" if v is None else (f"{v:g}" if isinstance(v, (int, float)) else str(v)) + suf

    lines = ["# Leaderboard - rubric_v3 (computed from the frozen v0.3.0-alpha receipts)",
             "",
             "Same runs, same alert logs, same v2 columns; `score_v3 = v2 + burden + "
             "sub-HIGH` prices analyst load the way the AsiaCCS '24 analysis asked "
             "(`scorer/rubric_v3.md`). Medians over seeds 3, 7, 11, 23, 42.",
             "",
             "| pack | defense | scope | v2 | burden | sub-HIGH | **v3** | pages/day | pages/escalation | LOW-MED fp/day | HIGH+ fp/day |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in agg:
        lines.append(
            f"| {r['pack']} | {r['defense']} | {r['scope']} | {fmt(r['score_v2'])} "
            f"| {fmt(r['burden'])} | {fmt(r['subhigh'])} | **{fmt(r['score_v3'])}** "
            f"| {fmt(r['pages_per_day'])} | {fmt(r['pages_per_escalation'])} "
            f"| {fmt(r['fp_low_per_day'])} | {fmt(r['fp_high_per_day'])} |")
    lines += ["", f"{len(rows_out)} runs scored, {len(agg)} leaderboard rows. "
              "The frozen archive is untouched; v3 is a view, not a re-score of the receipts."]
    (args.out / "leaderboard-v3.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (args.out / "leaderboard-v3.json").write_text(json.dumps(agg, indent=1), encoding="utf-8")
    print(f"{len(rows_out)} runs -> {len(agg)} rows; docs/leaderboard-v3.md written")
    top = [f"{r['defense']} on {r['pack']}: v2 {fmt(r['score_v2'])} -> v3 {fmt(r['score_v3'])}"
           for r in agg[:5]]
    print("\n".join("  " + t for t in top))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
