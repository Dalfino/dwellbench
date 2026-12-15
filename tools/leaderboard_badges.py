#!/usr/bin/env python3
"""Wear your late_by: shields-style SVG badges from the published cards.

    python tools/leaderboard_badges.py [--out docs/assets]

Every leaderboard row (median over seeds 3, 7, 11, 23, 42) becomes two
badges: detection latency (`late_by`, the rubric's clean-signal clock)
and noise (`HIGH+ pages per day` on the benign floor where the row has
one). The SVGs are hand-rolled - no network, no font-fetching - and the
numbers come from `scorer.aggregate` over `docs/scorecards/*/*.json`,
the same cards the leaderboard table is built from.
"""

import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from scorer.aggregate import aggregate, fmt_late, load_cards  # noqa: E402

MONO = "font-family='Menlo,Consolas,DejaVu Sans Mono,monospace'"


def esc(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace("'", "&#39;"))


def badge(label: str, value: str, color: str) -> str:
    """A two-cell shields-style SVG. Widths derive from character counts."""
    lw, vw = 8 + 7.1 * len(label), 8 + 7.1 * len(value)
    w = round(lw + vw)
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' width='{w}' height='20' "
        f"role='img' aria-label='{esc(label)}: {esc(value)}'>"
        f"<title>{esc(label)}: {esc(value)}</title>"
        f"<linearGradient id='s' x2='0' y2='100%'>"
        f"<stop offset='0' stop-color='#bbb' stop-opacity='.1'/>"
        f"<stop offset='1' stop-opacity='.1'/></linearGradient>"
        f"<clipPath id='r'><rect width='{w}' height='20' rx='3'/></clipPath>"
        f"<g clip-path='url(#r)'>"
        f"<rect width='{lw}' height='20' fill='#555'/>"
        f"<rect x='{lw}' width='{vw}' height='20' fill='#{color}'/>"
        f"<rect width='{w}' height='20' fill='url(#s)'/></g>"
        f"<g fill='#fff' text-anchor='middle' {MONO} font-size='11'>"
        f"<text x='{lw / 2:.0f}' y='14'>{esc(label)}</text>"
        f"<text x='{lw + vw / 2:.0f}' y='14'>{esc(value)}</text></g></svg>\n")


def latency_color(seconds) -> str:
    if seconds is None:
        return "9f9f9f"
    if seconds <= 0:
        return "4c1"      # escalated before the first RCE, or instantly
    if seconds <= 3600:
        return "97ca00"
    if seconds <= 6 * 3600:
        return "dfb317"
    return "e05d44"


def noise_color(per_day) -> str:
    if per_day is None:
        return "9f9f9f"
    if per_day <= 2:
        return "4c1"
    if per_day <= 20:
        return "dfb317"
    return "e05d44"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=REPO / "docs" / "assets")
    ap.add_argument("--cards", default=str(REPO / "docs" / "scorecards" / "*" / "*.json"))
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    pattern = Path(args.cards)
    if pattern.is_absolute() and pattern.is_relative_to(REPO):
        pattern = pattern.relative_to(REPO)
    cards = load_cards(sorted(str(p) for p in REPO.glob(str(pattern))))
    rows = aggregate(cards)
    n = 0
    for r in rows:
        slug = re.sub(r"[^a-z0-9-]+", "-", str(r["defense"]).lower()).strip("-")
        pack_slug = re.sub(r"[^a-z0-9-]+", "-", str(r["pack"]).lower())
        visible = (r["late_by_visible_s"] or {}).get("median")
        late = (r["late_by_s"] or {}).get("median")
        clock = visible if visible is not None else late
        color = latency_color(clock)
        text = fmt_late(clock) if clock is not None else "never"
        (args.out / f"badge-{pack_slug}-{slug}-lateby.svg").write_text(
            badge("dwellbench late_by", text, color), encoding="utf-8")
        fp = (r["fp_high_per_day"] or {}).get("median")
        if fp is not None:
            (args.out / f"badge-{pack_slug}-{slug}-fp.svg").write_text(
                badge("HIGH+ pages/day", f"{fp:g}", noise_color(fp)), encoding="utf-8")
        n += 1
    print(f"{n} rows -> {len(list(args.out.glob('badge-*.svg')))} badges in {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
