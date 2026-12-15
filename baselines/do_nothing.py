"""Control row: a defense that does nothing.

Escalation never fires; the campaign runs to completion. Every leaderboard
table ships this row so every other number has a floor to be compared to -
a benchmark without controls reads as marketing.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("", encoding="utf-8")
    n = sum(1 for _ in args.stream.open(encoding="utf-8"))
    print(f"do-nothing control: {n} events consumed, 0 alerts raised")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
