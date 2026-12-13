"""Score a defense's alert log against an emitted stream.

Pure function of three inputs - event stream, alert log, rubric - with no
hidden state and no network access. Clock one stops at the first alert
that meets the escalation contract (severity >= threshold, delivered to
the scorer); clock two reads attacker progress at that moment.

Every scorecard embeds the SHA-256 of all inputs: recompute it with
scorer/receipts.py before trusting it.
"""

from __future__ import annotations

import argparse
import bisect
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from scorer.receipts import receipt, sha256_text

SEVERITY = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
FP_MATCH_WINDOW_S = 5


def _alert_t(alert: dict, window_start: datetime) -> int | None:
    """Offset of an alert: explicit 't' (offline baselines) or server
    'received' timestamp (webhook path, true-rate runs only)."""
    if "t" in alert:
        return int(alert["t"])
    if "received" in alert:
        ts = datetime.fromisoformat(alert["received"].replace("Z", "+00:00"))
        return int((ts - window_start).total_seconds())
    return None


def score(stream_rows: list[dict], alerts_rows: list[dict], pack: dict,
          rubric_text: str) -> dict:
    attack = [r for r in stream_rows if r.get("kind") == "attack"]
    benign = [r for r in stream_rows if r.get("kind") == "benign"]
    stages = pack["stages"]
    stage_index = {p: i for i, p in enumerate(stages)}

    rce_t0 = min(g["t0"] for g in pack["events"] if g["phase"] == "rce")
    window_start = datetime.fromisoformat(
        pack["meta"]["window"]["start"].replace("Z", "+00:00"))
    threshold = SEVERITY.index("HIGH")  # rubric_v1 paging threshold

    qualifying = []
    for a in alerts_rows:
        sev = SEVERITY.index(str(a.get("severity", "INFO")).upper())
        t = _alert_t(a, window_start)
        if t is not None and sev >= threshold:
            qualifying.append(t)
    escalated = bool(qualifying)
    escalation_t = min(qualifying) if escalated else None

    if escalated:
        reached = [stage_index[r["phase"]] for r in attack
                   if r["t"] <= escalation_t and r["phase"] in stage_index]
        stage_at = max(reached) if reached else 0
        late_by = escalation_t - rce_t0
    else:
        stage_at = len(stages) - 1
        late_by = None

    # False positives: alerts that land on benign automation, not attack.
    attack_ts = sorted(r["t"] for r in attack)
    fp = 0
    for a in alerts_rows:
        t = _alert_t(a, window_start)
        if t is None:
            continue
        lo, hi = t - FP_MATCH_WINDOW_S, t + FP_MATCH_WINDOW_S
        i = bisect.bisect_left(attack_ts, lo)
        near_attack = i < len(attack_ts) and attack_ts[i] <= hi
        if not near_attack:
            fp += 1

    return {
        "pack": pack["meta"]["id"],
        "escalated": escalated,
        "escalation_t": escalation_t,
        "late_by_s": late_by,
        "stage_at_escalation": stages[stage_at],
        "stage_index": stage_at,
        "stages_total": len(stages),
        "alerts_total": len(alerts_rows),
        "fp_on_benign": fp,
        "attack_events": len(attack),
        "benign_events": len(benign),
        "rubric_sha256": sha256_text(rubric_text),
    }


def human_late(seconds: int | None) -> str:
    if seconds is None:
        return "never (no escalation met the contract)"
    h, rem = divmod(int(seconds), 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m:02d}m {s:02d}s"


def scorecard(result: dict, receipts: dict) -> str:
    front = {**result, "seed": receipts["seed"], "receipts": receipts}
    lines = ["---", yaml.safe_dump(front, sort_keys=False).rstrip(), "---", "",
             "# dwellbench scorecard", "",
             f"- pack: {result['pack']}",
             f"- escalated: {result['escalated']}",
             f"- late_by: {human_late(result['late_by_s'])}",
             f"- stage at escalation: {result['stage_at_escalation']} "
             f"({result['stage_index'] + 1}/{result['stages_total']})",
             f"- false positives on benign floor: {result['fp_on_benign']} "
             f"of {result['alerts_total']} alerts", "",
             "## Receipts", "",
             f"- stream sha256: `{receipts['stream_sha256']}`",
             f"- alert log sha256: `{receipts['alertlog_sha256']}`",
             f"- rubric: `{receipts['rubric']}`",
             f"- seed: {receipts['seed']}", "",
             "Re-score with `python -m scorer.score` using these pinned "
             "inputs; if the hashes match, the numbers must match.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--rubric", type=Path,
                    default=Path("scorer/rubric_v1.md"))
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)

    pack = yaml.safe_load((args.pack / "scenario.yaml").read_text(encoding="utf-8"))
    stream_rows = [json.loads(ln) for ln in
                   args.stream.read_text(encoding="utf-8").splitlines() if ln.strip()]
    alerts_rows = [json.loads(ln) for ln in
                   args.alerts.read_text(encoding="utf-8").splitlines() if ln.strip()]
    rubric_text = args.rubric.read_text(encoding="utf-8")

    result = score(stream_rows, alerts_rows, pack, rubric_text)
    rec = receipt(args.stream, args.alerts, args.rubric, args.pack, args.seed)
    card = scorecard(result, rec)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(card, encoding="utf-8")
    print(f"scorecard -> {args.out}")
    print(f"  escalated: {result['escalated']}")
    print(f"  late_by:   {human_late(result['late_by_s'])}")
    print(f"  stage at escalation: {result['stage_at_escalation']} "
          f"({result['stage_index'] + 1}/{result['stages_total']})")
    print(f"  fp_on_benign: {result['fp_on_benign']}/{result['alerts_total']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
