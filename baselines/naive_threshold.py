"""Control row: naive volume thresholding on stripped telemetry.

Reads the same label-free events a real SIEM connector would deliver and
pages whenever one (logsource, site) pair exceeds N events in W seconds -
the threshold a junior admin actually configures. The stream's benign
floor alone trips it, so this row escalates almost immediately and drowns
the pager: it bounds the latency gate from below and the specificity gate
from above. Controls read only observable fields (t, seq, logsource,
site); kind/phase/behavior/anchor/rung are never touched.
"""

from __future__ import annotations

import argparse
import json
from collections import deque
from pathlib import Path

BURST_N = 10
BURST_WINDOW_S = 60


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--burst-n", type=int, default=BURST_N)
    ap.add_argument("--window-s", type=int, default=BURST_WINDOW_S)
    args = ap.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)

    windows: dict[tuple, deque] = {}
    n = 0
    with args.out.open("w", encoding="utf-8") as out:
        with args.stream.open(encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                key = (r.get("logsource"), r.get("site"))
                q = windows.setdefault(key, deque())
                q.append(r)
                while q and r["t"] - q[0]["t"] > args.window_s:
                    q.popleft()
                if len(q) > args.burst_n:
                    src = q[0]
                    out.write(json.dumps({
                        "t": r["t"], "seq": r["seq"],
                        "severity": "HIGH",
                        "rule_id": "naive-volume-burst",
                        "rule_title": f"volume burst on {key[0]}/{key[1]}",
                        "source": "baseline/naive_threshold",
                    }, ensure_ascii=False) + "\n")
                    q.clear()
                    n += 1
    print(f"naive-threshold control: {n} alerts "
          f"(> {args.burst_n} events / {args.window_s}s per logsource+site)")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
