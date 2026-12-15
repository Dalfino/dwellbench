#!/usr/bin/env python3
"""The fidelity gate as one command: emit every pack on every seed and
check every claim. CI runs this (`.github/workflows/fidelity.yml`); you
can run it locally before touching the emitter.

    python tools/fidelity_gate.py --packs hf-2026-07 --seeds 1-42
    python tools/fidelity_gate.py --packs hf-2026-07-front --seeds 3,7,11,23,42

Streams are emitted into a temp directory and deleted; the gate is about
the claims, not the files. Exits nonzero on the first failed claim.
"""

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from tools.shakedown import emit_streams  # noqa: E402


def seeds_arg(value: str) -> list[int]:
    out: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.extend(range(int(lo), int(hi) + 1))
        elif part:
            out.append(int(part))
    if not out:
        raise argparse.ArgumentTypeError("no seeds given")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--packs", nargs="+", required=True)
    ap.add_argument("--seeds", type=seeds_arg, default=seeds_arg("1-42"))
    args = ap.parse_args()
    n_checked = 0
    for pack in args.packs:
        pack_dir = REPO / "packs" / pack
        if not pack_dir.exists():
            print(f"fidelity gate: no such pack {pack}")
            return 1
        tmp = Path(tempfile.mkdtemp(prefix="dwb-gate-"))
        try:
            streams = emit_streams(pack_dir, args.seeds, tmp)
            n_checked += len(streams)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"fidelity gate PASSED: {len(args.packs)} packs x {len(args.seeds)} seeds "
          f"= {n_checked} streams, every claim held")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
