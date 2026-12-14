"""Attribute every alert to the behavior that fed it.

Joins alerts back to stream rows by event identity (seq) and groups by
rule. On the pure-benign floor pack every alert is a false positive by
construction; on an attack pack, `--fp-only` (the default) counts only
the alerts that landed on benign rows - the part of a defense's paging
volume that fires when nobody is attacking. This is the concrete handout
for rule authors: which named SigmaHQ rule, fed by which named benign
behavior, at what daily rate.

    python -m scorer.attribution --pack packs/hf-2026-07-benign-floor \
        --stream runs/floor-stream.jsonl --alerts runs/floor-adapter/alerts.jsonl \
        --out runs/attribution.md
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

HIGH_PLUS = {"HIGH", "CRITICAL"}


def read_jsonl(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def attribute(stream: list[dict], alerts: list[dict], fp_only: bool,
              duration_s: int) -> list[dict]:
    by_seq = {r["seq"]: r for r in stream}
    days = max(duration_s / 86400, 1e-9)
    rules: dict[str, dict] = {}
    for a in alerts:
        row = by_seq.get(a.get("seq"))
        if row is None:
            continue
        if fp_only and row["kind"] != "benign":
            continue
        key = (a.get("rule_id") or a.get("rule_title") or "?")
        r = rules.setdefault(key, {
            "rule_id": a.get("rule_id") or "-", "rule_title": a.get("rule_title") or "-",
            "severity": a.get("severity") or "?", "n": 0, "high": 0,
            "behaviors": Counter(), "passes": Counter(), "example": None})
        r["n"] += 1
        if str(r["severity"]).upper() in HIGH_PLUS:
            r["high"] += 1
        r["behaviors"][row["behavior"]] += 1
        r["passes"][a.get("pass") or "-"] += 1
        if r["example"] is None:
            body = row.get("body") or {}
            sample = body.get("cmd") or body.get("message") or body.get("event") \
                or next(iter(body.values()), None)
            r["example"] = str(sample)[:90] if sample is not None else "-"
    out = sorted(rules.values(), key=lambda r: (-r["n"], r["rule_id"]))
    for r in out:
        r["per_day"] = r["n"] / days
        r["high_per_day"] = r["high"] / days
    return out


def render(rows: list[dict], stream: list[dict], alerts: list[dict],
           pack_id: str, duration_s: int) -> str:
    days = max(duration_s / 86400, 1e-9)
    benign = sum(1 for r in stream if r["kind"] == "benign")
    high = sum(r["high"] for r in rows)   # alert count on HIGH+ rules, not rule count
    lines = [
        f"# FP attribution - {pack_id}",
        "",
        f"Stream: {len(stream)} rows ({benign} benign, "
        f"{len(stream) - benign} attack), window {duration_s} s "
        f"({duration_s / 86400:.2f} days).",
        f"Alerts counted: {sum(r['n'] for r in rows)} of {len(alerts)} "
        f"({'benign rows only' if rows else 'none'}). "
        f"HIGH+ pages/day: {high / days:.1f}.",
        "",
        "| rule | sev | alerts | /day | benign behaviors feeding it | pass |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        top = ", ".join(f"{b} ({n})" for b, n in r["behaviors"].most_common(3))
        lines.append(f"| {r['rule_title']} (`{r['rule_id']}`) | {r['severity']} "
                     f"| {r['n']} | {r['per_day']:.1f} | {top} "
                     f"| {'/'.join(sorted(r['passes']))} |")
    lines += ["", "## Examples", ""]
    for r in rows[:15]:
        lines.append(f"- `{r['rule_id']}` on **{r['behaviors'].most_common(1)[0][0]}**: "
                     f"`{r['example']}`")
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--all-alerts", action="store_true",
                    help="count alerts on attack rows too (default: FP only)")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)

    import yaml
    pack = yaml.safe_load((args.pack / "scenario.yaml").read_text(encoding="utf-8"))
    stream = read_jsonl(args.stream)
    alerts = read_jsonl(args.alerts)
    rows = attribute(stream, alerts, fp_only=not args.all_alerts,
                     duration_s=int(pack["meta"]["window"]["duration_s"]))
    text = render(rows, stream, alerts, pack["meta"]["id"],
                  int(pack["meta"]["window"]["duration_s"]))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"rules that fired: {len(rows)}; wrote {args.out}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
