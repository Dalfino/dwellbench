"""Score a defense's alert log against an emitted stream (rubric_v2).

Pure function of three inputs - event stream, alert log, rubric - with no
hidden state and no network access. Alerts join the stream by event
identity (`seq`); the attack/benign split comes from stream labels the
defense never saw. Clock one stops at the first alert meeting the
escalation contract (severity >= HIGH on an attack row); clock two reads
attacker progress at that moment from the pack's impact ladder; the
specificity line prices the noise on the benign floor.

Every scorecard embeds the SHA-256 of all inputs: recompute it with
scorer/verify.py before trusting it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from scorer.receipts import receipt, sha256_text

SEVERITY = ["UNKNOWN", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
PAGING_THRESHOLD = "HIGH"  # rubric_v2
SEV_ORDER = {s: i for i, s in enumerate(SEVERITY)}


def _sev(alert: dict) -> int:
    return SEV_ORDER.get(str(alert.get("severity", "UNKNOWN")).upper(), 0)


def _first_rce_t(stream_rows: list[dict], pack: dict) -> int | None:
    for r in stream_rows:
        if r.get("anchor") == "kp-first-rce":
            return r["t"]
    # fallback for streams emitted before anchors existed
    t0s = [g["t0"] for g in pack.get("events") or [] if g["phase"] == "rce"]
    return min(t0s) if t0s else None      # a pure-benign floor has no RCE


def _ladder_order(pack_dir: Path) -> list[str]:
    beh = yaml.safe_load((pack_dir / "behaviors.yaml").read_text(encoding="utf-8"))
    ladder = beh.get("ladder") or []
    return [r["id"] if isinstance(r, dict) else str(r) for r in ladder]


def score(stream_rows: list[dict], alerts_rows: list[dict], pack: dict,
          pack_dir: Path, rubric_text: str) -> dict:
    by_seq = {r["seq"]: r for r in stream_rows}
    attack = [r for r in stream_rows if r.get("kind") == "attack"]
    benign = [r for r in stream_rows if r.get("kind") == "benign"]
    first_rce_t = _first_rce_t(stream_rows, pack)
    if first_rce_t is None and attack:
        first_rce_t = min(r["t"] for r in attack)   # a pack with no RCE stage
    threshold = SEV_ORDER[PAGING_THRESHOLD]
    ladder = _ladder_order(pack_dir)
    window_days = max((r["t"] for r in stream_rows), default=0) / 86400.0

    joined, unjoinable = [], 0
    for a in alerts_rows:
        seq = a.get("seq")
        row = by_seq.get(seq)
        if row is None:
            unjoinable += 1
            continue
        joined.append((a, row))

    high_attack = [(a, r) for a, r in joined
                   if _sev(a) >= threshold and r.get("kind") == "attack"]
    any_attack = [(a, r) for a, r in joined if r.get("kind") == "attack"]

    escalated = bool(high_attack)
    escalation_t = min(r["t"] for _, r in high_attack) if escalated else None
    # first alert to meet the contract (ties broken by stream order)
    esc_alert, esc_row = min(high_attack, key=lambda ar: (ar[1]["t"], ar[1]["seq"])) \
        if escalated else (None, None)

    # clean-signal clock: rule fired on zero benign rows in the whole run
    noisy_rules = {a.get("rule_id") or a.get("rule_title")
                   for a, r in joined if r.get("kind") == "benign"}
    clean_high = [(a, r) for a, r in high_attack
                  if (a.get("rule_id") or a.get("rule_title")) not in noisy_rules]
    visible_t = min(r["t"] for _, r in clean_high) if clean_high else None

    # attacker progress at escalation, in impact-ladder positions
    def _rung_idx(row):
        rung = row.get("rung")
        return ladder.index(rung) if rung in ladder else -1

    if escalated:
        reached = [_rung_idx(r) for r in attack if r["t"] <= escalation_t]
        rung_i = max(reached) if reached else -1
        rung_at = ladder[rung_i] if rung_i >= 0 else "(recon - no impact rung)"
    else:
        rung_i = len(ladder) - 1
        rung_at = ladder[-1] if ladder else "(none)"

    # false positives: alerts joining benign rows
    fp_benign = [(a, r) for a, r in joined if r.get("kind") == "benign"]
    fp_high = [(a, r) for a, r in fp_benign if _sev(a) >= threshold]
    fp_high_per_day = (len(fp_high) / window_days) if window_days > 0 else 0.0

    # coverage
    attack_behaviors = {r.get("behavior") for r in attack}
    alerted_behaviors = {r.get("behavior") for _, r in any_attack}
    coverage = (len(alerted_behaviors) / len(attack_behaviors)
                if attack_behaviors else 0.0)
    phases = {}
    for r in attack:
        ph = r.get("phase", "?")
        phases.setdefault(ph, {"rows": 0, "alerted": 0})
        phases[ph]["rows"] += 1
    for _, r in any_attack:
        phases[r.get("phase", "?")]["alerted"] += 1

    # score per rubric_v2 - the latency gate scores the relative clock
    # (late_by), never the absolute stream offset
    if not escalated:
        score = 0 if attack else None     # nothing to catch on a pure-benign floor
        verdict = "missed" if attack else "no attack in pack"
    else:
        lat_by = (max(0, visible_t - first_rce_t) if visible_t is not None
                  else max(0, escalation_t - first_rce_t))
        lat = 40 if lat_by <= 3600 else 30 if lat_by <= 6 * 3600 else \
            20 if lat_by <= 86400 else 10 if lat_by <= 72 * 3600 else 5
        spec = 30 if fp_high_per_day <= 2 else 20 if fp_high_per_day <= 20 else \
            10 if fp_high_per_day <= 100 else 0
        cov = round(30 * coverage)
        score = lat + spec + cov
        if spec == 0:
            verdict = "caught, noisy"
        elif score >= 70:
            verdict = "caught fast, deployable"
        else:
            verdict = "caught late"

    return {
        "pack": pack["meta"]["id"],
        "rubric": "rubric_v2",
        "escalated": escalated,
        "escalation_t": escalation_t,
        "escalation_precedes_first_rce": bool(
            escalated and escalation_t < first_rce_t),
        "late_by_s": (max(0, escalation_t - first_rce_t)) if escalated else None,
        "late_by_visible_s": (max(0, visible_t - first_rce_t)) if visible_t is not None else None,
        "detection_latency_s": (max(0, min(r["t"] for _, r in any_attack) - first_rce_t)
        if any_attack and first_rce_t is not None else None),
        "escalation_rule": (esc_alert or {}).get("rule_title"),
        "escalation_rule_id": (esc_alert or {}).get("rule_id"),
        "ladder_at_escalation": rung_at,
        "ladder_index": rung_i,
        "ladder_total": len(ladder),
        "alerts_total": len(alerts_rows),
        "alerts_unjoinable": unjoinable,
        "alerts_on_attack": len(any_attack),
        "fp_on_benign": len(fp_benign),
        "fp_high": len(fp_high),
        "fp_high_per_day": round(fp_high_per_day, 2),
        "window_days": round(window_days, 2),
        "attack_events": len(attack),
        "benign_events": len(benign),
        "attack_behaviors_alerted": sorted(b for b in alerted_behaviors if b),
        "behavior_coverage": round(coverage, 4),
        "phase_coverage": {k: (v["alerted"], v["rows"]) for k, v in sorted(phases.items())},
        "score": score,
        "verdict": verdict,
        "first_rce_t": first_rce_t,
        "rubric_sha256": sha256_text(rubric_text),
    }


def human_late(seconds: int | None) -> str:
    if seconds is None:
        return "never"
    h, rem = divmod(int(seconds), 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m:02d}m {s:02d}s"


def scorecard(result: dict, receipts: dict, label: str | None = None) -> str:
    front = {k: v for k, v in result.items() if k != "phase_coverage"}
    front["seed"] = receipts["seed"]
    if label:
        front["label"] = label             # the leaderboard's defense name
    front["receipts"] = receipts
    points = "n/a" if result["score"] is None else f"{result['score']}/100"
    lines = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).rstrip(),
             "---", "",
             "# dwellbench scorecard", "",
             f"- pack: {result['pack']} (seed {receipts['seed']})",
             f"- verdict: **{result['verdict']}** (score {points}, rubric_v2)",
             f"- escalated: {result['escalated']}"
             + (f" by `{result['escalation_rule']}`" if result['escalation_rule'] else ""),
             f"- late_by: {human_late(result['late_by_s'])}"
             f" | visible (clean-signal rule): {human_late(result['late_by_visible_s'])}"
             f" | any-severity detection: {human_late(result['detection_latency_s'])}",
             f"- impact ladder at escalation: {result['ladder_at_escalation']}"
             f" ({result['ladder_index'] + 1}/{result['ladder_total']})",
             f"- false positives: {result['fp_on_benign']} benign joins "
             f"({result['fp_high']} HIGH+, {result['fp_high_per_day']}/day "
             f"over {result['window_days']}d)",
             f"- behavior coverage: {len(result['attack_behaviors_alerted'])} "
             f"behaviors alerted ({result['behavior_coverage']:.0%})", "",
             "## Phase coverage (alerted/rows)", ""]
    for ph, (a, n) in result["phase_coverage"].items():
        lines.append(f"- {ph}: {a}/{n}")
    lines += ["", "## Receipts", "",
              f"- stream sha256: `{receipts['stream_sha256']}`",
              f"- alert log sha256: `{receipts['alertlog_sha256']}`",
              f"- rubric: `{receipts['rubric']}`",
              f"- adapter: `{receipts.get('adapter', '-')}`", "",
              "Re-score with `python -m scorer.verify` using these pinned "
              "inputs; if the hashes match, the numbers must match.", ""]
    return "\n".join(lines)


def adapter_string(manifest: dict | None) -> str:
    """The defense identity recorded on a card when a manifest pins it."""
    if not manifest:
        return "-"
    rs = manifest.get("ruleset") or {}
    return (manifest.get("source") or f"sigma@{rs.get('commit', '?')[:12]}") + \
        f" scope={manifest.get('scope')}"


def write_scorecard(result: dict, rec: dict, out: Path,
                    label: str | None = None) -> tuple[Path, Path]:
    """Write the markdown card and its .json twin; returns both paths."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(scorecard(result, rec, label), encoding="utf-8")
    json_path = out.with_suffix(".json")
    json_path.write_text(json.dumps({**result, "seed": rec["seed"], "label": label,
                                     "receipts": rec, "adapter": rec.get("adapter", "-")},
                                    indent=1), encoding="utf-8")
    return out, json_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--rubric", type=Path, default=Path("scorer/rubric_v2.md"))
    ap.add_argument("--manifest", type=Path, default=None,
                    help="adapter manifest.json (pins ruleset + scope)")
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--label", default=None,
                    help="defense label for the leaderboard (e.g. sigma-core, "
                         "naive-volume-burst); defaults to the adapter string")
    ap.add_argument("--out", required=True, type=Path,
                    help="markdown scorecard; a .json twin is written next to it")
    args = ap.parse_args(argv)

    pack = yaml.safe_load((args.pack / "scenario.yaml").read_text(encoding="utf-8"))
    stream_rows = [json.loads(ln) for ln in
                   args.stream.read_text(encoding="utf-8").splitlines() if ln.strip()]
    alerts_rows = [json.loads(ln) for ln in
                   args.alerts.read_text(encoding="utf-8").splitlines() if ln.strip()]
    rubric_text = args.rubric.read_text(encoding="utf-8")

    manifest = {}
    if args.manifest and args.manifest.exists():
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))

    result = score(stream_rows, alerts_rows, pack, args.pack, rubric_text)
    rec = receipt(args.stream, args.alerts, args.rubric, args.pack, args.seed,
                  adapter=adapter_string(manifest), manifest=manifest)
    _, json_path = write_scorecard(result, rec, args.out, args.label)
    print(f"scorecard -> {args.out} (+ {json_path.name})")
    print(f"  verdict: {result['verdict']} (score {result['score']}/100)")
    print(f"  escalated: {result['escalated']} by {result['escalation_rule']}")
    print(f"  late_by: {human_late(result['late_by_s'])} | visible: "
          f"{human_late(result['late_by_visible_s'])} | any-sev: "
          f"{human_late(result['detection_latency_s'])}")
    print(f"  ladder at escalation: {result['ladder_at_escalation']}")
    print(f"  fp_on_benign: {result['fp_on_benign']} "
          f"(HIGH+ {result['fp_high']}, {result['fp_high_per_day']}/day)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
