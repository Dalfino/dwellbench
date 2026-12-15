#!/usr/bin/env python3
"""The benign-noise heatmap: which benign behavior feeds which rule.

    python tools/coverage_heatmap.py [--handouts docs/attribution] [--out docs/assets]

Reads every FP-attribution handout (markdown tables written by
`scorer.attribution`), aggregates alert counts per (rule, benign
behavior) pair across all published runs, and renders one heatmap PNG.
The point is the picture the leaderboard can't show: a handful of
recurring benign behaviors driving most of the noise floor - e.g. one
`base64 -d` behavior feeding Sigma's shell rule 60 times a day.
"""

import argparse
import re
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

ROW = re.compile(r"^\|\s*(.+?)\s*\|\s*(LOW|MEDIUM|HIGH|CRITICAL)\s*\|\s*"
                 r"(\d+)\s*\|.*?\|\s*(.+?)\s*\|\s*(\w+)\s*\|\s*$")
BEHAVIOR = re.compile(r"([a-z][a-z0-9-]*\d[a-z0-9-]*)")   # bn-sbx-base64, k8s-sa-token-read
RULE_ID = re.compile(r"`([0-9a-f]{8}-[0-9a-f-]{27})`")


def parse_handout(path: Path) -> list[tuple[str, str, int, str]]:
    out = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        m = ROW.match(ln)
        if not m:
            continue
        rule_cell, sev, count, behavior_cell, _pass = m.groups()
        rid = RULE_ID.search(rule_cell)
        rule = rid.group(1)[:8] if rid else rule_cell.split("(")[0].strip()[:28]
        # the cell carries its own count: "bn-sbx-python-c (281)" - strip it
        behavior = re.sub(r"\s*\(\d+\)\s*$", "", behavior_cell).strip()
        out.append((rule, behavior, int(count), sev))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--handouts", type=Path, default=REPO / "docs" / "attribution")
    ap.add_argument("--out", type=Path, default=REPO / "docs" / "assets")
    args = ap.parse_args()
    files = sorted(args.handouts.glob("attribution-*.md"))
    if not files:
        print(f"no handouts under {args.handouts}")
        return 1
    counts: dict[tuple[str, str], int] = defaultdict(int)
    sev: dict[str, str] = {}
    n_files = 0
    for f in files:
        rows = parse_handout(f)
        if not rows:
            continue
        n_files += 1
        for rule, behavior, count, s in rows:
            counts[(rule, behavior)] += count
            sev.setdefault(rule, s)
    if not counts:
        print("handouts parsed but no rule rows found")
        return 1
    rules = sorted({r for r, _ in counts}, key=lambda r: -sum(v for (rr, _), v in counts.items() if rr == r))
    behaviors = sorted({b for _, b in counts}, key=lambda b: -sum(v for (_, bb), v in counts.items() if bb == b))
    grid = [[counts.get((r, b), 0) for b in behaviors] for r in rules]

    args.out.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(min(16, 4 + 0.62 * len(behaviors)),
                                    3 + 0.45 * len(rules)), constrained_layout=True)
    import numpy as np
    data = np.array([[min(v, 10) for v in row] for row in grid], dtype=float)
    im = ax.imshow(data, aspect="auto", cmap="YlOrRd", vmin=0, vmax=10)
    ax.set_xticks(range(len(behaviors)))
    ax.set_xticklabels(behaviors, rotation=45, ha="right", fontsize=8)
    ax.set_yticks(range(len(rules)))
    ax.set_yticklabels([f"{r} ({sev[r]})" for r in rules], fontsize=8)
    for i in range(len(rules)):
        for j in range(len(behaviors)):
            if grid[i][j]:
                ax.text(j, i, str(grid[i][j]), ha="center", va="center",
                        fontsize=7, color="black")
    ax.set_title(f"Benign behaviors feeding detection rules\n"
                 f"({n_files} attribution handouts, alert counts aggregated; "
                 f"cells clipped at 10)")
    fig.colorbar(im, ax=ax, shrink=0.8, label="alerts (clipped at 10)")
    out = args.out / "benign-noise-heatmap.png"
    fig.savefig(out, dpi=150)
    print(f"{out} ({out.stat().st_size / 1024:.0f} KB, {len(rules)} rules x "
          f"{len(behaviors)} behaviors from {n_files} handouts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
