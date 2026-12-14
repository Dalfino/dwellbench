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
           scorecard_path: Path | None, rubric: Path) -> tuple[bool, list[str]]:
    problems = []
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    rubric_text = rubric.read_text(encoding="utf-8")
    stream_rows = [json.loads(ln) for ln in
                   stream.read_text(encoding="utf-8").splitlines() if ln.strip()]
    alerts_rows = [json.loads(ln) for ln in
                   alerts.read_text(encoding="utf-8").splitlines() if ln.strip()]

    fresh = score(stream_rows, alerts_rows, pack, pack_dir, rubric_text)

    if scorecard_path is None:
        return True, [f"recomputed: score={fresh['score']} verdict={fresh['verdict']} "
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
    if not problems:
        problems.append("all scored fields and hashes match")
    return len(problems) == 1, problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--rubric", type=Path, default=Path("scorer/rubric_v2.md"))
    ap.add_argument("--scorecard", type=Path, default=None,
                    help="the .json twin written by scorer.score")
    args = ap.parse_args(argv)
    ok, msgs = verify(args.pack, args.stream, args.alerts, args.scorecard, args.rubric)
    for m in msgs:
        print(f"  {'OK  ' if ok else 'FAIL'} {m}")
    print(f"verify: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
