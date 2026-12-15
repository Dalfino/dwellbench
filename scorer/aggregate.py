"""Aggregate per-seed scorecards into leaderboard rows: median, band, n.

rubric_v2 scores one seed at a time. A leaderboard row is the same
defense over several seeds of the same pack, so it is reported as the
median with its min..max band and the seed count. The band is the
variance disclosure: a defense whose score swings 41..72 across seeds is
making a different claim from one that sits on 40 every seed, and a
median without the band hides that.

Reads the .json twins written by scorer.score and groups them by
(pack, defense, scope). The defense label comes from `scorer.score
--label`, else from the adapter string, else from the file name.

    python -m scorer.aggregate --cards 'runs/scores/*.json' --out runs/leaderboard.md
    python -m scorer.aggregate --cards 'runs/alerts-naive*.json' --label naive-volume-burst
"""

from __future__ import annotations

import argparse
import glob
import json
import statistics
from collections import Counter
from pathlib import Path

# worst first: breaks verdict ties the way a reader would
VERDICT_ORDER = ("missed", "caught, noisy", "caught late", "caught fast, deployable")
CLOCKS = ("late_by_s", "late_by_visible_s", "detection_latency_s")
RATES = ("fp_high_per_day",)


def _defense(card: dict, label: str | None) -> str:
    if label:
        return label
    got = card.get("label")
    if got:
        return str(got)
    adapter = card.get("adapter")
    if adapter and adapter != "-":
        return adapter
    return str(card.get("_stem") or "?")


def group_key(card: dict, label: str | None = None) -> tuple[str, str, str]:
    rec = card.get("receipts") or {}
    pack = card.get("pack") or rec.get("pack") or "?"
    scope = rec.get("scope") or "all"
    return str(pack), _defense(card, label), str(scope)


def _seed(card: dict) -> int:
    if card.get("seed") is not None:
        return int(card["seed"])
    return int((card.get("receipts") or {}).get("seed", -1))


def _stat(cards: list[dict], field: str) -> dict:
    """median / min / max over the seeds where the field is defined."""
    vals = [c[field] for c in cards if c.get(field) is not None]
    if not vals:
        return {"median": None, "min": None, "max": None, "n": 0}
    return {"median": statistics.median(vals), "min": min(vals),
            "max": max(vals), "n": len(vals)}


def aggregate(cards: list[dict], label: str | None = None) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for c in cards:
        groups.setdefault(group_key(c, label), []).append(c)
    rows = []
    for (pack, defense, scope), cs in sorted(groups.items()):
        escalated = [c for c in cs if c.get("escalated")]
        verdicts = Counter(c.get("verdict") for c in cs)
        modal = max(verdicts, key=lambda v: (verdicts[v], -VERDICT_ORDER.index(v)
                                             if v in VERDICT_ORDER else 0))
        row = {
            "pack": pack, "defense": defense, "scope": scope,
            "n": len(cs), "seeds": sorted(_seed(c) for c in cs),
            "escalated": len(escalated),
            "verdict": modal,
            "verdicts": dict(verdicts),
            "escalation_rules": sorted({c["escalation_rule"] for c in cs
                                        if c.get("escalation_rule")}),
            "stream_sha256": {str(_seed(c)): (c.get("receipts") or {}).get("stream_sha256")
                              for c in cs},
        }
        for field in CLOCKS + RATES + ("score", "behavior_coverage"):
            row[field] = _stat(cs, field)
        rows.append(row)
    return rows


# ------------------------------------------------------------------ rendering
def fmt_late(seconds) -> str:
    if seconds is None:
        return "never"
    h, rem = divmod(int(round(seconds)), 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02d}m{s:02d}s" if s else f"{h}h{m:02d}m"


def _fmt_num(v) -> str:
    if v is None:
        return "-"
    return f"{v:g}" if isinstance(v, float) else str(v)


def cell(stat: dict, fmt, empty: str = "never") -> str:
    """`median [min - max]` when the seeds disagree, the value when they do not."""
    if stat["median"] is None:
        return empty
    if stat["n"] == 1 or stat["min"] == stat["max"]:
        return fmt(stat["median"])
    return f"{fmt(stat['median'])} [{fmt(stat['min'])} - {fmt(stat['max'])}]"


def spread(stat: dict, fmt) -> str:
    """The variance column on its own: how far the seeds moved."""
    if stat["median"] is None:
        return "-"
    if stat["n"] == 1 or stat["min"] == stat["max"]:
        return "0"
    return fmt(stat["max"] - stat["min"])


def render_table(rows: list[dict], title: str = "Leaderboard", heading: bool = True,
                 notes: bool = True) -> str:
    """The table as markdown. `heading=False, notes=False` gives the bare
    table, for embedding several of them in one page."""
    lines = []
    if heading:
        lines += [f"# {title}", ""]
    if notes:
        lines += ["Median over seeds; `[min - max]` is the band across seeds "
                  "(shown when the seeds disagree). `late_by` = first HIGH+ alert "
                  "on an attacker row after the first RCE; `visible` = the same "
                  "clock for rules that never paged on the benign floor; "
                  "`fp hi/d` = HIGH+ pages per day on the benign floor. Score is "
                  "0-100 per `scorer/rubric_v2.md`.", ""]
    lines += ["| pack | defense | scope | seeds | escalated | late_by | visible "
              "| fp hi/d | score | verdict | late spread | score spread |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: (r["pack"], -_score(r), r["defense"], r["scope"])):
        lines.append(
            f"| {r['pack']} | {r['defense']} | {r['scope']} "
            f"| {r['n']} ({', '.join(map(str, r['seeds']))}) "
            f"| {r['escalated']}/{r['n']} "
            f"| {cell(r['late_by_s'], fmt_late)} "
            f"| {cell(r['late_by_visible_s'], fmt_late)} "
            f"| {cell(r['fp_high_per_day'], _fmt_num, empty='-')} "
            f"| {cell(r['score'], _fmt_num, empty='-')} | {r['verdict']} "
            f"| {spread(r['late_by_s'], fmt_late)} | {spread(r['score'], _fmt_num)} |")
    lines.append("")
    return "\n".join(lines)


def _score(r: dict) -> float:
    return r["score"]["median"] if r["score"]["median"] is not None else -1.0


def load_cards(paths, label: str | None = None) -> list[dict]:
    cards = []
    for pattern in paths:
        for path in sorted(glob.glob(pattern)):
            p = Path(path)
            if p.suffix == ".json":
                card = json.loads(p.read_text(encoding="utf-8"))
            else:
                continue                 # markdown cards carry a .json twin
            card["_stem"] = p.stem
            if label:
                card["label"] = label
            cards.append(card)
    return cards


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cards", nargs="+", required=True,
                    help="glob(s) over scorecard .json twins")
    ap.add_argument("--label", default=None,
                    help="defense label for every card read (control rows)")
    ap.add_argument("--title", default="Leaderboard")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the markdown table here (stdout otherwise)")
    ap.add_argument("--json", type=Path, default=None, dest="json_out",
                    help="write the rows as JSON here")
    args = ap.parse_args(argv)
    cards = load_cards(args.cards, args.label)
    if not cards:
        print("no scorecards matched")
        return 1
    rows = aggregate(cards, args.label)
    text = render_table(rows, args.title)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"leaderboard -> {args.out} ({len(rows)} rows from {len(cards)} scorecards)")
    else:
        print(text)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
