"""Build the offline leaderboard page from finished scorecards.

Static and offline by design: no server, no accounts, no cloud. Scorecards
are markdown with a YAML front block (written by scorer.score); this script
collects them into an index table plus links. Every row carries the pin of
its inputs (stream/alert log hashes, rubric, seed), so a stranger can
re-run any row before trusting it.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import yaml


def load_cards(runs_dir: Path) -> list[dict]:
    cards = []
    for path in sorted(runs_dir.glob("*.md")):
        if path.name == "index.md":
            continue
        text = path.read_text(encoding="utf-8")
        if not text.startswith("---"):
            continue
        front = yaml.safe_load(text.split("---", 2)[1])
        front["_file"] = path.name
        cards.append(front)
    return cards


def fmt_late(seconds) -> str:
    if seconds is None:
        return "never"
    h, rem = divmod(int(seconds), 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02d}m{s:02d}s" if s else f"{h}h{m:02d}m"


def build(runs_dir: Path, out: Path) -> int:
    cards = load_cards(runs_dir)
    lines = ["# dwellbench leaderboard (offline index)", "",
             "rubric_v2: escalation = first HIGH+ alert on an attacker row; "
             "`visible` = the same clock restricted to rules that never "
             "fired on the benign floor; `fp hi/d` = HIGH+ benign pages per "
             "day. Score is 0-100 per `scorer/rubric_v2.md`.", "",
             "| scorecard | verdict | late_by | visible | fp hi/d | score | seed |",
             "|---|---|---|---|---|---|---|"]
    for c in sorted(cards, key=lambda c: -c.get("score", 0)):
        seed = c.get("seed", (c.get("receipts") or {}).get("seed", "-"))
        lines.append(
            f"| [{c['_file']}]({c['_file']}) | {c.get('verdict', '-')} "
            f"| {fmt_late(c.get('late_by_s'))} "
            f"| {fmt_late(c.get('late_by_visible_s'))} "
            f"| {c.get('fp_high_per_day', '-')} "
            f"| {c.get('score', '-')} | {seed} |")
    lines += ["", "Re-runnable: every row pins stream and alert-log hashes "
              "and the rubric version. Re-run `python -m scorer.verify` with "
              "those inputs before trusting any number.", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"leaderboard index -> {out} ({len(cards)} scorecards)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=Path, default=Path("runs"))
    ap.add_argument("--out", type=Path, default=Path("runs/index.md"))
    args = ap.parse_args(argv)
    return build(args.runs, args.out)


if __name__ == "__main__":
    import sys
    sys.exit(main())
