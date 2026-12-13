"""Control row: naive late-stage thresholding.

Alerts only on lateral-movement phases (k8s, supply-chain, tailscale) -
the pattern a rules-only stack without behavioural coverage produces.
This row shows what "rules exist, but only for late-stage IOCs" scores:
the escalation fires, but late_by is measured in days and the attacker
has already pivoted.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

LATE_PHASES = {"k8s", "supply-chain", "tailscale"}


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
                if r.get("kind") == "attack" and r.get("phase") in LATE_PHASES:
                    out.write(json.dumps({
                        "t": r["t"],
                        "severity": "HIGH",
                        "title": f"detected {r['phase']} activity",
                        "refs": {"technique": r["technique"],
                                 "stage": r["phase"]},
                    }, ensure_ascii=False) + "\n")
                    n += 1
    print(f"naive-threshold control: {n} alerts on phases {sorted(LATE_PHASES)}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
