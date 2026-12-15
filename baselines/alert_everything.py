"""Control row: alert on every event, severity INFO.

Bounds the scoring model from the other side: perfect recall (every attack
row alerted) with the paging threshold set so low that nothing ever pages.
Escalation never fires because INFO < HIGH - the rubric's paging
threshold is part of what a defense must get right.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with args.out.open("w", encoding="utf-8") as out:
        with args.stream.open(encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                out.write(json.dumps({
                    "t": r["t"], "seq": r["seq"],
                    "severity": "INFO",
                    "rule_id": "alert-everything",
                    "rule_title": "every event",
                    "source": "baseline/alert_everything",
                }, ensure_ascii=False) + "\n")
                n += 1
    print(f"alert-everything control: {n} INFO alerts (none reach HIGH)")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
