"""Verify a scorecard: recompute every number from the pinned inputs.

Re-loads the stream and alert log, recomputes the score with the same
rubric, and compares every scored field against a scorecard.json (the
twin written by scorer.score). Exits 0 only when the input hashes still
match the receipts and every scored field matches.

With --receipts the signed-channel chain is checked too: every scored
alert must be a row the receiver admitted under a valid HMAC, the same
number of times - so an alert log that was edited, added to or pruned
after submission fails. With --reemit the stream itself is re-derived
from the pack and seed and must hash to the receipt: the stream a
third party submits is then known to be the emitter's output, not a
hand-edited file.

    python -m scorer.verify --pack packs/hf-2026-07 \\
        --stream runs/stream.jsonl --alerts runs/alerts.jsonl \\
        --scorecard runs/foo.json --receipts runs/alerts.jsonl.receipts.jsonl

Exit 0 = PASS. The returned list holds problems when it fails and the
list of things that checked out when it passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import yaml

from scorer.receipts import sha256_file, sha256_text
from scorer.score import score

SCORED_FIELDS = ("escalated", "late_by_s", "late_by_visible_s",
                 "detection_latency_s", "fp_on_benign", "fp_high",
                 "fp_high_per_day", "score", "verdict",
                 "behavior_coverage", "ladder_at_escalation")
MAX_INPUT_BYTES = 64 * 1024 * 1024       # parse-bomb guard for untrusted inputs


def _check_size(path: Path, what: str) -> None:
    size = Path(path).stat().st_size
    if size > MAX_INPUT_BYTES:
        raise SystemExit(f"{what} {path} is {size:,} bytes - over the "
                         f"{MAX_INPUT_BYTES:,}-byte parse guard; refusing")


def _load_card(scorecard_path: Path) -> dict:
    """Scorecards are markdown with a YAML front block; accept both."""
    _check_size(scorecard_path, "scorecard")
    text = scorecard_path.read_text(encoding="utf-8")
    if text.startswith("---"):
        return yaml.safe_load(text.split("---", 2)[1]) or {}
    return json.loads(text)


def read_jsonl(path: Path) -> list:
    _check_size(path, "input")
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def row_digest(alert: dict) -> str:
    """Digest of an alert-log row without the receiver's stamp - the same
    canonical body the receiver digested at POST time."""
    body = {k: v for k, v in alert.items() if k != "received"}
    return hashlib.sha256(json.dumps(
        body, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def check_chain(alerts_rows: list, receipts: Path) -> list[str]:
    """The signed-channel chain. Returns the list of problems (empty = the
    scored alert log is exactly what the authenticated defense sent)."""
    problems = []
    journ = read_jsonl(receipts)
    ok_receipts = [r for r in journ if r.get("sig_ok")]
    unsigned = len(journ) - len(ok_receipts)
    if unsigned:
        problems.append(f"{unsigned} POSTs in the journal failed "
                        f"signature verification")
    # multiset, not set: two identical pages then one deleted is an edit
    signed: Counter = Counter()
    for r in ok_receipts:
        for digest in r.get("alerts_sha256") or [r.get("body_sha256")]:
            if digest:
                signed[digest] += 1
    scored: Counter = Counter()
    no_receipt = []
    for i, a in enumerate(alerts_rows):
        if not isinstance(a, dict):
            problems.append(f"alert row {i} is not an alert object")
            continue
        digest = row_digest(a)
        scored[digest] += 1
        if signed[digest] == 0:
            no_receipt.append(i)
    if no_receipt:
        problems.append(f"{len(no_receipt)} alert rows have no signed "
                        f"receipt (rows {no_receipt[:5]})")
    dropped = signed - scored
    if dropped:
        problems.append(f"{sum(dropped.values())} signed alerts are "
                        f"missing from the alert log (dropped)")
    return problems


def verify(pack_dir: Path, stream: Path, alerts: Path,
           scorecard_path: Path | None, rubric: Path,
           receipts: Path | None = None, reemit: bool = False
           ) -> tuple[bool, list[str]]:
    problems, checked = [], []
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    rubric_text = rubric.read_text(encoding="utf-8")
    stream_rows = read_jsonl(stream)
    alerts_rows = read_jsonl(alerts)

    card = _load_card(scorecard_path) if scorecard_path is not None else {}
    rec = card.get("receipts") or {}

    if reemit:
        # the submitted stream must be what the emitter produces for this
        # pack and seed - nobody can relabel rows and re-hash the file
        from engine.emitter import emit
        fresh_stream = sha256_text(emit(pack_dir, int(rec.get("seed", 11)), 1.0))
        if fresh_stream != sha256_file(stream):
            problems.append("stream is not the emitter's output for this "
                            "pack and seed (re-emit mismatch)")
        else:
            checked.append(f"stream re-emitted from {pack_dir.name} seed "
                           f"{rec.get('seed', 11)}: hash matches")

    fresh = score(stream_rows, alerts_rows, pack, pack_dir, rubric_text)

    if receipts is not None:
        chain = check_chain(alerts_rows, receipts)
        problems += chain
        if not chain:
            checked.append(f"channel chain verified: {len(alerts_rows)} "
                           f"alerts against signed receipts")

    if scorecard_path is None:
        ok = not problems
        return ok, (problems if not ok else checked) + [
            f"recomputed: score={fresh['score']} verdict={fresh['verdict']} "
            f"late_by_s={fresh['late_by_s']} fp_high_per_day={fresh['fp_high_per_day']}"]

    if not rec.get("stream_sha256") or not rec.get("alertlog_sha256"):
        problems.append("scorecard carries no stream / alert-log receipts")
    else:
        if sha256_file(stream) != rec["stream_sha256"]:
            problems.append("stream hash mismatch vs receipts")
        if sha256_file(alerts) != rec["alertlog_sha256"]:
            problems.append("alert log hash mismatch vs receipts")
        if not problems:
            checked.append("stream and alert-log hashes match the receipts")
    mismatched = [f for f in SCORED_FIELDS if card.get(f) != fresh.get(f)]
    for field in mismatched:
        problems.append(f"{field}: card={card.get(field)!r} "
                        f"recomputed={fresh.get(field)!r}")
    if mismatched:
        problems.append(f"{len(mismatched)} scored fields differ")
    else:
        checked.append("all scored fields match the recomputation")
    ok = not problems
    return ok, problems if not ok else checked


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--rubric", type=Path, default=Path("scorer/rubric_v2.md"))
    ap.add_argument("--scorecard", type=Path, default=None,
                    help="the .json twin (or markdown card) written by scorer.score")
    ap.add_argument("--receipts", type=Path, default=None,
                    help="receiver journal (<alert log>.receipts.jsonl) - "
                         "verify the signed-channel chain")
    ap.add_argument("--reemit", action="store_true",
                    help="re-emit the stream from pack + seed and require "
                         "the hash to match (true-rate, full-floor streams)")
    args = ap.parse_args(argv)
    ok, msgs = verify(args.pack, args.stream, args.alerts, args.scorecard,
                      args.rubric, receipts=args.receipts, reemit=args.reemit)
    for m in msgs:
        print(f"  {'OK  ' if ok else 'FAIL'} {m}")
    print(f"verify: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
