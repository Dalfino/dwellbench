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
    with tempfile.TemporaryDirectory(prefix="dwb-gate-") as work:
        work = Path(work)
        # Timing variants (hf-2026-07-front, ...) are derived packs, not
        # directories under packs/ - resolve them through the same
        # machinery verify_published uses, or the CI gate can never see them.
        from tools.verify_published import pack_dir_for
        for pack in args.packs:
            try:
                pack_dir = pack_dir_for(pack, work / "variants")
            except SystemExit as exc:
                print(f"fidelity gate: {exc}")
                return 1
            tmp = work / "streams"
            tmp.mkdir(parents=True, exist_ok=True)
            streams = emit_streams(pack_dir, args.seeds, tmp)
            n_checked += len(streams)
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"fidelity gate PASSED: {len(args.packs)} packs x {len(args.seeds)} seeds "
          f"= {n_checked} streams, every claim held")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
