"""Verify every published scorecard offline, from a release run archive.

    python tools/verify_published.py --runs runs

`runs/` is the extracted release archive (`dwellbench-<version>-runs.tar.xz`):
one directory per run holding the scorecard (`.md` + `.json`), the defense's
alert log, the adapter manifest (Sigma) and the receiver's receipts journal
where the defense paged the signed webhook. For each card this tool

  1. re-derives the stream from the pack and the card's seed and requires
     the hash to match (what `scorer.verify --reemit` does),
  2. recomputes every scored field from the published alert log,
  3. checks the signed-channel chain where a receipts journal exists.

No sigma-cli and no network are needed: the question is whether the
published numbers follow from the published logs. Timing-variant packs
(`hf-2026-07-front`) are derived on the fly with tools/variant.py.

Exits 0 only when every card passes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.emitter import emit  # noqa: E402
from scorer import verify as verify_mod  # noqa: E402
from tools.variant import derive  # noqa: E402

VARIANT_TIMING = {"front": "anchored-front-v1", "back": "anchored-back-v1",
                  "sessions": "anchored-sessions-v1", "burst": "anchored-jitter-burst-v1"}
RUBRIC = ROOT / "scorer" / "rubric_v2.md"
PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def valid_pack_id(pack_id: str) -> bool:
    """No separators, no leading dot: a pack id can never path-traverse
    out of packs/ or a variants work dir (red-team pass 2026-12-16)."""
    return bool(PACK_ID_RE.match(pack_id))


def clean_text(value: object, limit: int = 200) -> str:
    """Control characters (ANSI terminal escapes) stripped, length capped -
    a published card never gets to redraw the verifier's terminal."""
    return _CTRL_RE.sub("", str(value))[:limit]


def pack_dir_for(pack_id: str, work: Path) -> Path:
    """A shipped pack, or a timing variant derived into `work`."""
    if not valid_pack_id(pack_id):
        raise SystemExit(f"invalid pack id {pack_id!r}")
    own = ROOT / "packs" / pack_id
    if (own / "scenario.yaml").exists():
        return own
    for base in sorted((p.name for p in (ROOT / "packs").iterdir() if p.is_dir()),
                       key=len, reverse=True):
        suffix = pack_id[len(base) + 1:] if pack_id.startswith(base + "-") else None
        if suffix in VARIANT_TIMING:
            return derive(ROOT / "packs" / base, VARIANT_TIMING[suffix], suffix,
                          work / "variants")
    raise SystemExit(f"unknown pack {pack_id!r}")


def _verify_group(job: tuple) -> tuple[bool, list[str]]:
    """Every card of one (pack, seed): one re-emitted stream, N verifications."""
    run_dirs, variants_root = job
    first = json.loads((run_dirs[0] / "scorecard.json").read_text(encoding="utf-8"))
    pack_dir = pack_dir_for(first["pack"], variants_root)
    failed, lines = [], []
    with tempfile.TemporaryDirectory(prefix="dwb-verify-") as tmp:
        stream = Path(tmp) / "stream.jsonl"
        stream.write_text(emit(pack_dir, int(first["seed"]), 1.0), encoding="utf-8")
        for run in run_dirs:
            card = json.loads((run / "scorecard.json").read_text(encoding="utf-8"))
            receipts = run / "alerts.jsonl.receipts.jsonl"
            ok, msgs = verify_mod.verify(
                pack_dir, stream, run / "alerts.jsonl", run / "scorecard.json", RUBRIC,
                receipts=receipts if receipts.exists() else None, reemit=True)
            who = (f"{clean_text(card['pack'])} "
                   f"{clean_text(card.get('label') or card.get('adapter'))} "
                   f"{(card.get('receipts') or {}).get('scope', 'all')} s{card['seed']}")
            points = "n/a" if card.get("score") is None else card["score"]
            lines.append(f"{'PASS' if ok else 'FAIL'}  {who}: score={points} "
                         f"verdict={card.get('verdict')}"
                         + ("  [signed receipts]" if receipts.exists() else ""))
            if not ok:
                failed.append(who)
                lines += [f"      {m}" for m in msgs]
    return not failed, lines


def verify_runs(runs: Path, workers: int | None = None) -> tuple[int, int]:
    """Returns (cards checked, cards that failed)."""
    cards = sorted(runs.glob("*/*/scorecard.json"))
    if not cards:
        raise SystemExit(f"no <runs>/<pack>/<run>/scorecard.json under {runs}")
    groups: dict[tuple, list[Path]] = {}
    for card in cards:
        c = json.loads(card.read_text(encoding="utf-8"))
        groups.setdefault((c["pack"], int(c["seed"])), []).append(card.parent)
    # each timing variant is derived once, up front, before the workers read it
    with tempfile.TemporaryDirectory(prefix="dwb-verify-") as variants:
        for pack_id in sorted({p for p, _ in groups}):
            pack_dir_for(pack_id, Path(variants))
        jobs = [(sorted(dirs), Path(variants)) for _, dirs in sorted(groups.items())]
        workers = max(1, min(workers or 8, os.cpu_count() or 1, len(jobs)))
        n_failed, n_groups = 0, 0
        with ProcessPoolExecutor(workers) as pool:
            for ok, lines in pool.map(_verify_group, jobs):
                n_groups += 1
                if not ok:
                    n_failed += sum(1 for ln in lines if ln.startswith("FAIL"))
                print("\n".join(lines), flush=True)
    return len(cards), n_failed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", required=True, type=Path,
                    help="extracted run archive: <runs>/<pack>/<run>/scorecard.json")
    ap.add_argument("--workers", type=int, default=None,
                    help="parallel (pack, seed) groups; default: up to 8 CPUs")
    args = ap.parse_args(argv)
    start = time.time()
    n, failed = verify_runs(args.runs, args.workers)
    took = f"{time.time() - start:.0f}s"
    if failed:
        print(f"\n{n} cards checked in {took}: {failed} FAILED - do not quote these numbers")
        return 1
    print(f"\n{n} cards verified in {took}: every published number follows from the "
          f"published alert logs and the re-emitted streams")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
