#!/usr/bin/env python3
"""One-file HTML report of the published leaderboard.

    python tools/report_html.py [--cards docs/scorecards/*/*.json] [--out report.html]

Everything is inline (no JS, no fonts, no images fetched): the two
aggregate tables, verdict distributions and the receipts promise. The
file is responsive (viewport meta, fluid widths, scrollable tables) so
it reads the same on a phone and a desktop.
"""

import argparse
import html
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from scorer.aggregate import aggregate, fmt_late, load_cards  # noqa: E402

CSS = """
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
       margin: 0; padding: clamp(0.8rem, 3vw, 2.5rem); line-height: 1.5;
       background: #fafafa; color: #1a1a1a; }
main { max-width: 68rem; margin: 0 auto; }
h1 { font-size: clamp(1.5rem, 5vw, 2.4rem); margin: 0 0 .3rem; }
h2 { font-size: clamp(1.15rem, 3.5vw, 1.5rem); margin-top: 2rem; }
p.lede { font-size: clamp(0.95rem, 2.5vw, 1.1rem); color: #444; }
.tablewrap { overflow-x: auto; border: 1px solid #ddd; border-radius: 8px;
             background: #fff; }
table { border-collapse: collapse; width: 100%; font-size: .86rem; }
th, td { padding: .45rem .6rem; text-align: left; border-bottom: 1px solid #eee;
         white-space: nowrap; }
th { background: #f0f0f0; position: sticky; top: 0; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
.verdict-deployable { color: #1a7f37; font-weight: 600; }
.verdict-noisy { color: #9a6700; font-weight: 600; }
.verdict-late { color: #bc4c00; font-weight: 600; }
.verdict-missed { color: #cf222e; font-weight: 600; }
code { font-size: .8rem; background: #f0f0f0; padding: 0 .25rem;
       border-radius: 3px; }
footer { margin-top: 2.5rem; color: #666; font-size: .8rem; }
@media (prefers-color-scheme: dark) {
  body { background: #111; color: #eee; } .tablewrap { background: #1b1b1b;
  border-color: #333; } th { background: #222; } td { border-color: #2a2a2a; }
  code { background: #2a2a2a; } p.lede { color: #bbb; } footer { color: #999; }
}
"""


def esc(v) -> str:
    return html.escape(str(v))


def verdict_class(verdict: str) -> str:
    if "deployable" in verdict:
        return "verdict-deployable"
    if "noisy" in verdict:
        return "verdict-noisy"
    if "late" in verdict:
        return "verdict-late"
    return "verdict-missed"


def stat_cell(stat: dict, fmt) -> str:
    v = stat.get("median")
    if v is None:
        return "<td class='num'>-</td>"
    band = "" if stat["min"] == stat["max"] else \
        f"<br><small>{fmt(stat['min'])}–{fmt(stat['max'])}</small>"
    return f"<td class='num'>{fmt(v)}{band}</td>"


def table(rows: list[dict], title: str) -> str:
    head = ("<tr><th>pack</th><th>defense</th><th>scope</th><th>seeds</th>"
            "<th>escalated</th><th>late_by</th><th>visible</th>"
            "<th>HIGH+/day</th><th>score</th><th>verdict</th></tr>")
    body = []
    for r in rows:
        body.append(
            f"<tr><td>{esc(r['pack'])}</td><td>{esc(r['defense'])}</td>"
            f"<td>{esc(r['scope'])}</td><td>{r['n']}</td>"
            f"<td class='num'>{r['escalated']}/{r['n']}</td>"
            f"{stat_cell(r['late_by_s'], fmt_late)}"
            f"{stat_cell(r['late_by_visible_s'], fmt_late)}"
            f"{stat_cell(r['fp_high_per_day'], lambda v: f'{v:g}')}"
            f"{stat_cell(r['score'], lambda v: f'{v:g}')}"
            f"<td class='{verdict_class(r['verdict'])}'>{esc(r['verdict'])}</td></tr>")
    return f"<h2>{esc(title)}</h2><div class='tablewrap'><table>{head}{''.join(body)}</table></div>"


def detail(cards: list[dict]) -> str:
    by = {}
    for c in cards:
        by.setdefault((c["pack"], c.get("label") or c.get("adapter") or "-"), []).append(c)
    parts = []
    for (pack, defense), cs in sorted(by.items()):
        scores = [c["score"] for c in cs if c.get("score") is not None]
        verdicts = Counter(c["verdict"] for c in cs)
        dist = ", ".join(f"{v} ×{n}" for v, n in verdicts.most_common())
        parts.append(f"<li><b>{esc(pack)} · {esc(defense)}</b> — {len(cs)} cards; "
                     f"scores {esc(sorted(scores) or 'n/a')}; verdicts: {esc(dist)}"
                     f"</li>")
    return ("<h2>Every published card</h2><ul>" + "".join(parts) + "</ul>")


def v3_table(path: Path) -> str:
    """The rubric_v3 view, when it has been computed (leaderboard-v3.json)."""
    if not path.exists():
        return ""
    rows = json.loads(path.read_text(encoding="utf-8"))
    head = ("<tr><th>pack</th><th>defense</th><th>scope</th><th>v2</th>"
            "<th>burden</th><th>sub-HIGH</th><th>v3</th>"
            "<th>pages/day</th><th>pages/escalation</th></tr>")
    body = []
    for r in rows:
        def cell(v):
            return "<td class='num'>-</td>" if v is None else \
                f"<td class='num'>{v:g}</td>"
        v3c = ("<td class='num'><b>-</b></td>" if r["score_v3"] is None
               else f"<td class='num'><b>{r['score_v3']:g}</b></td>")
        body.append(
            f"<tr><td>{esc(r['pack'])}</td><td>{esc(r['defense'])}</td>"
            f"<td>{esc(r['scope'])}</td>{cell(r['score_v2'])}"
            f"{cell(r['burden'])}{cell(r['subhigh'])}{v3c}"
            f"{cell(r['pages_per_day'])}{cell(r['pages_per_escalation'])}</tr>")
    return ("<h2>rubric_v3 — the same runs, with analyst load priced</h2>"
            f"<div class='tablewrap'><table>{head}{''.join(body)}</table></div>"
            "<p class='lede'>score_v3 = score_v2 + burden (pages per escalation) "
            "+ sub-HIGH modifier, computed from the frozen receipts. See "
            "<code>scorer/rubric_v3.md</code> and <code>docs/META-ANALYSIS.md</code>.</p>")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cards", default=str(REPO / "docs" / "scorecards" / "*" / "*.json"))
    ap.add_argument("--out", type=Path, default=REPO / "docs" / "report.html")
    args = ap.parse_args()
    pattern = Path(args.cards)
    if pattern.is_absolute() and pattern.is_relative_to(REPO):
        pattern = pattern.relative_to(REPO)
    cards = load_cards(sorted(str(p) for p in REPO.glob(str(pattern))))
    rows = aggregate(cards)
    main_packs = [r for r in rows if not any(
        r["pack"].endswith(s) for s in ("-front", "-back", "-sessions"))]
    variants = [r for r in rows if r not in main_packs]
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dwellbench leaderboard report</title><style>{CSS}</style></head>
<body><main>
<h1>dwellbench — the leaderboard, as one file</h1>
<p class="lede">{len(cards)} published scorecards, {len(rows)} leaderboard rows.
Every number re-derives offline from the alert log its card pins
(<code>python tools/verify_published.py --runs runs</code>). late_by =
first HIGH+ alert on an attacker row after the first RCE; visible = the
same clock for defenses that never page on the benign floor; HIGH+/day
is the noise price on the benign floor. Score 0–100 per
<code>scorer/rubric_v2.md</code>.</p>
{table(main_packs, 'Packs')}
{table(variants, 'Timing variants of hf-2026-07')}
{v3_table(REPO / 'docs' / 'leaderboard-v3.json')}
{detail(cards)}
<footer>Built by <code>tools/report_html.py</code> from the scorecards'
YAML front matter — medians over seeds, min–max bands under the medians.
rubric_v2 does not price raw alert volume (rubric_v3 does, as a view);
read <code>docs/SUBMIT.md</code> before quoting a 99.</footer>
</main></body></html>
"""
    args.out.write_text(doc, encoding="utf-8")
    print(f"{args.out} ({args.out.stat().st_size / 1024:.0f} KB, "
          f"{len(cards)} cards, {len(rows)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
