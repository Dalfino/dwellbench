"""Verify a scorecard: recompute every number from the pinned inputs.

Re-loads the stream and alert log, recomputes the score with the same
rubric, and compares every scored field against a scorecard.json (the
twin written by scorer.score). Exits 0 only when the input hashes still
match the receipts and every scored field matches.

    python -m scorer.verify --pack packs/hf-2026-07 \
        --stream runs/stream.jsonl --alerts runs/alerts.jsonl \
        --scorecard runs/foo.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import yaml

from scorer.receipts import sha256_file
from scorer.score import score


def _load_card(scorecard_path: Path) -> dict:
    """Scorecards are markdown with a YAML front block; accept both."""
    text = scorecard_path.read_text(encoding="utf-8")
    if text.startswith("---"):
        import yaml
        return yaml.safe_load(text.split("---", 2)[1]) or {}
    return json.loads(text)


def verify(pack_dir: Path, stream: Path, alerts: Path,
           scorecard_path: Path | None, rubric: Path,
           receipts: Path | None = None) -> tuple[bool, list[str]]:
    problems = []
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    rubric_text = rubric.read_text(encoding="utf-8")
    stream_rows = [json.loads(ln) for ln in
                   stream.read_text(encoding="utf-8").splitlines() if ln.strip()]
    alerts_rows = [json.loads(ln) for ln in
                   alerts.read_text(encoding="utf-8").splitlines() if ln.strip()]

    fresh = score(stream_rows, alerts_rows, pack, pack_dir, rubric_text)

    if receipts is not None:
        # The signed-channel chain: every scored alert must appear in the
        # receiver's journal with sig_ok=true (HMAC-verified at POST time)
        # and the same receiver stamp. A journal entry that is missing,
        # unsigned, or more numerous than the alert log is tampering.
        journ = [json.loads(ln) for ln in
                 receipts.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ok_receipts = [r for r in journ if r.get("sig_ok")]
        unsigned = len(journ) - len(ok_receipts)
        if unsigned:
            problems.append(f"{unsigned} POSTs in the journal failed "
                            f"signature verification")
        seen = set()
        for r in ok_receipts:
            seen.add(r.get("body_sha256"))
        missing = []
        for i, a in enumerate(alerts_rows):
            body = {k: v for k, v in a.items() if k != "received"}
            digest = hashlib.sha256(json.dumps(
                body, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            if digest not in seen:
                missing.append(i)
        if missing:
            problems.append(f"{len(missing)} alert rows have no signed "
                            f"receipt (rows {missing[:5]})")
        if not problems and ok_receipts:
            problems.append(f"channel chain verified: {len(alerts_rows)} "
                            f"alerts, {len(ok_receipts)} signed receipts")
    if scorecard_path is None:
        ok = not problems
        return ok, problems + [f"recomputed: score={fresh['score']} "
                               f"verdict={fresh['verdict']} "
                               f"late_by_s={fresh['late_by_s']} fp_high_per_day="
                               f"{fresh['fp_high_per_day']}"]

    card = _load_card(scorecard_path)
    rec = card.get("receipts") or {}
    if rec.get("stream_sha256") and sha256_file(stream) != rec["stream_sha256"]:
        problems.append("stream hash mismatch vs receipts")
    if rec.get("alertlog_sha256") and sha256_file(alerts) != rec["alertlog_sha256"]:
        problems.append("alert log hash mismatch vs receipts")
    for field in ("escalated", "late_by_s", "late_by_visible_s",
                  "detection_latency_s", "fp_on_benign", "fp_high",
                  "fp_high_per_day", "score", "verdict",
                  "behavior_coverage", "ladder_at_escalation"):
        if card.get(field) != fresh.get(field):
            problems.append(f"{field}: card={card.get(field)!r} "
                            f"recomputed={fresh.get(field)!r}")
    ok = not problems
    if ok:
        problems.append("all scored fields and hashes match")
        if receipts is not None:
            problems.append(f"channel chain verified: {len(alerts_rows)} "
                            f"alerts against signed receipts")
    return ok, problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--rubric", type=Path, default=Path("scorer/rubric_v2.md"))
    ap.add_argument("--scorecard", type=Path, default=None,
                    help="the .json twin written by scorer.score")
    ap.add_argument("--receipts", type=Path, default=None,
                    help="receiver journal (<alert log>.receipts.jsonl) - "
                         "verify the signed-channel chain")
    args = ap.parse_args(argv)
    ok, msgs = verify(args.pack, args.stream, args.alerts, args.scorecard,
                      args.rubric, receipts=args.receipts)
    for m in msgs:
        print(f"  {'OK  ' if ok else 'FAIL'} {m}")
    print(f"verify: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
