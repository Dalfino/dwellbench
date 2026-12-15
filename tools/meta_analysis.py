#!/usr/bin/env python3
"""What the 210 published cards say collectively: three charts.

    python tools/meta_analysis.py [--cards docs/scorecards] [--out docs/assets]

1. late_by distribution per defense family on pack 1 (escalated runs),
   including the three timing variants - what latency costs under
   different cadences.
2. The noise-vs-quality frontier: HIGH+ benign pages/day against
   score_v2 for every leaderboard row - the empty upper-left corner is
   the challenge the bench poses.
3. The rubric_v3 shift: v2 -> v3 for the rows where it moves.

Charts are English-only, deterministic, and written under docs/assets/.
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.font_manager as fm  # noqa: E402
for f in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
          "/usr/share/fonts/truetype/chinese/NotoSansSC-Regular.ttf"):
    if Path(f).exists():
        fm.fontManager.addfont(f)
import matplotlib.pyplot as plt  # noqa: E402
plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Noto Sans SC"]
plt.rcParams["axes.unicode_minus"] = False

FAMILY_COLORS = {"sigma-core": "#7fb3d5", "sigma-core-plus": "#f5b041",
                 "sigma-core-plus-plus": "#e74c3c", "naive-volume-burst": "#95a5a6",
                 "reference-keyword (pack-informed)": "#27ae60"}


def family(label: str) -> str:
    for k in FAMILY_COLORS:
        if label.startswith(k):
            return k
    return label


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cards", type=Path, default=REPO / "docs" / "scorecards")
    ap.add_argument("--out", type=Path, default=REPO / "docs" / "assets")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    cards = []
    for p in sorted(args.cards.glob("*/*.json")):
        cards.append(json.loads(p.read_text(encoding="utf-8")))

    # ---- 1. late_by distribution (pack 1 family + variants, escalated only)
    fig, ax = plt.subplots(figsize=(9, 5.2), constrained_layout=True)
    groups = defaultdict(list)
    for c in cards:
        if c["pack"] == "hf-2026-07-benign-floor" or not c.get("escalated"):
            continue
        if c.get("late_by_s") is None:
            continue
        groups[(family(c.get("label") or c.get("adapter") or "-"), c["pack"])].append(
            c["late_by_s"])
    order = sorted(groups, key=lambda k: (k[0], k[1]))
    data = [[h / 3600 for h in groups[k]] for k in order]
    bp = ax.boxplot(data, vert=False, patch_artist=True, showfliers=True,
                    flierprops=dict(marker=".", markersize=3))
    for patch, k in zip(bp["boxes"], order):
        patch.set_facecolor(FAMILY_COLORS.get(k[0], "#bbb"))
        patch.set_alpha(0.75)
    ax.set_yticklabels([f"{k[0]}\n{k[1].replace('hf-2026-07', 'p1')}" for k in order],
                       fontsize=7)
    ax.set_xlabel("late_by (hours) - first HIGH+ alert on an attacker row after first RCE")
    ax.set_title("How late is detection? pack 1 + timing variants, escalated runs only")
    ax.axvline(0, color="#27ae60", lw=1, ls="--")
    fig.savefig(args.out / "meta-lateby.png", dpi=150)

    # ---- 2. the frontier: HIGH+ benign fp/day vs score_v2
    fig, ax = plt.subplots(figsize=(9, 5.6), constrained_layout=True)
    seen = set()
    for c in cards:
        if c["pack"] == "hf-2026-07-benign-floor" or c.get("score") is None:
            continue
        fam = family(c.get("label") or c.get("adapter") or "-")
        x, y = c.get("fp_high_per_day", 0), c["score"]
        var = c["pack"] != "hf-2026-07" and c["pack"] != "openai-2026-07"
        ax.scatter(x, y, s=26, alpha=0.65,
                   color=FAMILY_COLORS.get(fam, "#888"),
                   marker="^" if var else "o")
        if fam not in seen and c["pack"] == "hf-2026-07":
            seen.add(fam)
            ax.annotate(fam.replace(" (pack-informed)", "*"), (x, y),
                        textcoords="offset points", xytext=(6, 4), fontsize=7)
    ax.set_xlabel("HIGH+ false positives per day on benign rows")
    ax.set_ylabel("score_v2")
    ax.set_title("The frontier: noise price vs quality (o packs, ^ timing variants)")
    ax.set_xscale("symlog", linthresh=1)
    fig.savefig(args.out / "meta-frontier.png", dpi=150)

    # ---- 3. v2 -> v3 shift
    v3 = json.loads((REPO / "docs" / "leaderboard-v3.json").read_text(encoding="utf-8"))
    fig, ax = plt.subplots(figsize=(9, 5.6), constrained_layout=True)
    rows = [r for r in v3 if r["score_v2"] is not None and r["score_v3"] is not None
            and r["score_v2"] != r["score_v3"]]
    rows.sort(key=lambda r: r["score_v3"])
    names = [f"{r['defense']}\n{r['pack'].replace('hf-2026-07', 'p1')}" for r in rows]
    y = range(len(rows))
    ax.barh(list(y), [r["score_v2"] for r in rows], height=0.62,
            color="#d5dbdb", label="score_v2")
    ax.barh(list(y), [r["score_v3"] for r in rows], height=0.62,
            color=[FAMILY_COLORS.get(family(r["defense"]), "#888") for r in rows],
            label="score_v3 (volume-priced)")
    for i, r in enumerate(rows):
        ax.text(r["score_v2"] + 1, i, f"-{r['score_v2'] - r['score_v3']}",
                va="center", fontsize=7, color="#555")
    ax.set_yticks(list(y))
    ax.set_yticklabels(names, fontsize=7)
    ax.set_xlabel("score (0-100)")
    ax.set_title("rubric_v3: the same runs, with analyst load priced")
    ax.legend(loc="lower right", fontsize=8)
    fig.savefig(args.out / "meta-v3-shift.png", dpi=150)

    for name in ("meta-lateby.png", "meta-frontier.png", "meta-v3-shift.png"):
        p = args.out / name
        print(f"{p} ({p.stat().st_size / 1024:.0f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
