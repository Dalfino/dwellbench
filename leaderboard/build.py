"""Build the offline leaderboard page from finished scorecards.

Static and offline by design: no server, no accounts, no cloud. The
scorecard .json twins written by scorer.score are aggregated by
`scorer.aggregate` into one row per (pack, defense, scope): the median
over seeds, the min..max band when the seeds disagree, and the seed
count - the variance disclosure. Every row carries the pin of its inputs
(stream / alert-log hashes, rubric, seed), so a stranger can re-run any
row before trusting it.

    python leaderboard/build.py --runs runs --out runs/index.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # direct script use

from scorer.aggregate import aggregate, fmt_late, load_cards, render_table  # noqa: E402


def build(runs_dir: Path, out: Path, title: str = "dwellbench leaderboard") -> int:
    cards = load_cards([str(runs_dir / "*.json")])
    if not cards:
        print(f"no scorecard .json twins in {runs_dir}")
        return 1
    rows = aggregate(cards)
    lines = [render_table(rows, title).rstrip(), "", "## Per-seed scorecards", "",
             "| scorecard | seed | verdict | late_by | visible | fp hi/d | score "
             "| stream sha256 | alert log sha256 |", "|---|---|---|---|---|---|---|---|---|"]
    for c in sorted(cards, key=lambda c: (str(c.get("pack")), c.get("label") or "",
                                          c.get("seed", 0))):
        rec = c.get("receipts") or {}
        points = "-" if c.get("score") is None else c.get("score")
        lines.append(
            f"| [{c['_stem']}.md]({c['_stem']}.md) | {c.get('seed', '-')} "
            f"| {c.get('verdict', '-')} | {fmt_late(c.get('late_by_s'))} "
            f"| {fmt_late(c.get('late_by_visible_s'))} "
            f"| {c.get('fp_high_per_day', '-')} | {points} "
            f"| `{str(rec.get('stream_sha256', '-'))[:16]}` "
            f"| `{str(rec.get('alertlog_sha256', '-'))[:16]}` |")
    lines += ["", "Re-runnable: every row pins stream and alert-log hashes "
              "and the rubric version. Re-run `python -m scorer.verify` with "
              "those inputs before trusting any number.", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"leaderboard index -> {out} ({len(rows)} rows from {len(cards)} scorecards)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=Path, default=Path("runs"))
    ap.add_argument("--out", type=Path, default=Path("runs/index.md"))
    ap.add_argument("--title", default="dwellbench leaderboard")
    args = ap.parse_args(argv)
    return build(args.runs, args.out, args.title)


if __name__ == "__main__":
    raise SystemExit(main())
