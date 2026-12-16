#!/usr/bin/env python3
"""Bring your own defense: emit -> wire -> your rules -> score -> verify.

    python tools/submit.py --defense mypkg.mymodule:evaluate \
        --pack openai-2026-07 --seed 11 --label "my defense" \
        --out runs/my-defense [--webhook URL --secret SECRET] [--tolerance SECONDS]

The defense is any callable `module:func` that takes the label-free wire
rows (ts, seq, site, logsource, body) and returns alert dicts with at
least `seq` and `severity` (see `examples/keyword_defense.py:evaluate`
for the shape, and `docs/SUBMIT.md` for the rules of the game). Alerts
are stamped by the receiver when posted through the webhook; locally
they keep the defense's shape. The card this writes carries your label
and the rubric's verdict - "confess your late_by" in one command.

Offline mode (no --webhook) writes alerts.jsonl and the scorecard
without a receipts journal; with a webhook the signed chain is checked
exactly like a real submission, and `--tolerance` opts the receiver and
sender into the replay guard together.
"""

import argparse
import importlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from adapters import wire  # noqa: E402
from adapters.webhook import signed_headers  # noqa: E402
from engine.emitter import emit, emit_rows  # noqa: E402
from scorer import score as score_mod  # noqa: E402
from scorer import verify as verify_mod  # noqa: E402
from scorer.score import score  # noqa: E402

BATCH = 50


def load_defense(spec: str):
    module_name, _, func_name = spec.partition(":")
    module = importlib.import_module(module_name)
    fn = getattr(module, func_name or "evaluate")
    rows_probe = [{"ts": "2026-07-11T00:00:00Z", "seq": 0, "site": "s",
                   "logsource": "exec", "body": {}}]
    if not callable(fn):
        raise SystemExit(f"{spec} is not callable")
    fn(rows_probe)                       # it must accept label-free rows
    return fn


def post(port_url: str, body: bytes, secret: str, timestamp: bool) -> None:
    req = urllib.request.Request(
        port_url, data=body,
        headers=signed_headers(body, secret, timestamp=timestamp), method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 202:
            raise SystemExit(f"webhook returned {resp.status}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--defense", required=True, help="module:callable")
    ap.add_argument("--pack", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--webhook", default=None)
    ap.add_argument("--secret", default=None)
    ap.add_argument("--tolerance", type=int, default=None,
                    help="replay guard on the sender side (needs --secret)")
    args = ap.parse_args()
    if bool(args.webhook) != bool(args.secret):
        ap.error("--webhook and --secret go together")
    from scorer.receipts import sanitize_text
    label = sanitize_text(args.label)
    if not label:
        ap.error("--label needs at least one printable character")

    # a shipped pack, or a timing variant derived on demand (same
    # resolver the CI gate and the heldout harness use)
    from tools.verify_published import pack_dir_for
    try:
        pack_dir = pack_dir_for(args.pack, REPO / "build")
    except SystemExit:
        raise SystemExit(f"no such pack: {args.pack}")
    import yaml
    scenario = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    rubric = (REPO / "scorer" / "rubric_v2.md").read_text(encoding="utf-8")

    defense = load_defense(args.defense)
    args.out.mkdir(parents=True, exist_ok=True)

    # 1. the labelled stream stays in the out dir for provenance...
    stream_path = args.out / "stream.jsonl"
    stream_path.write_text(emit(pack_dir, args.seed, 1.0), encoding="utf-8")
    rows = emit_rows(pack_dir, seed=args.seed)
    # ...what the defense sees is the stripped wire
    events = wire.jsonl_events(rows)
    wire_path = args.out / "stream.wire.jsonl"
    wire_path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n"
                                 for e in events), encoding="utf-8")

    # 2. your defense, on your machine, sees only the wire
    alerts = defense(events)
    alerts = [a for a in alerts if isinstance(a, dict)]
    if args.webhook:
        for i in range(0, len(alerts), BATCH):
            batch = alerts[i:i + BATCH]
            post(args.webhook, json.dumps(batch, ensure_ascii=False).encode(),
                 args.secret, timestamp=args.tolerance is not None)
        print(f"posted {len(alerts)} alerts in "
              f"{(len(alerts) + BATCH - 1) // BATCH} signed batches")
    alerts_path = args.out / "alerts.jsonl"
    alerts_path.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n"
                                   for a in alerts), encoding="utf-8")

    # 3. score with a label, then hold the card against its own receipts
    result = score(rows, alerts, scenario, pack_dir, rubric)
    receipts = {"label": label, "pack": args.pack, "seed": args.seed,
                "rubric": "rubric_v2.md@"
                          + __import__("hashlib").sha256(rubric.encode()).hexdigest()[:12],
                "adapter": args.defense,
                "stream_sha256":
                verify_mod.sha256_file(stream_path) if hasattr(verify_mod, "sha256_file")
                else __import__("hashlib").sha256(stream_path.read_bytes()).hexdigest(),
                "alertlog_sha256": __import__("hashlib").sha256(
                    alerts_path.read_bytes()).hexdigest()}
    card = score_mod.scorecard(result, receipts, label)
    (args.out / "scorecard.md").write_text(card, encoding="utf-8")
    (args.out / "scorecard.json").write_text(
        json.dumps({**result, "label": label, "pack": args.pack,
                    "seed": args.seed, "receipts": receipts}, indent=1),
        encoding="utf-8")

    journal = args.out / "alerts.jsonl.receipts.jsonl"
    if journal.exists():
        ok, msgs = verify_mod.verify(pack_dir, stream_path, alerts_path,
                                     args.out / "scorecard.json", rubric,
                                     receipts=journal, reemit=True)
        print("verify:", "PASS" if ok else "FAIL",
              "" if ok else " | ".join(msgs[-3:]))
        if not ok:
            return 1

    late = result.get("late_by_visible_s", result.get("late_by_s"))
    print(f"{label} on {args.pack} seed {args.seed}: "
          f"score {result['score']}, verdict {result['verdict']}, "
          f"late_by {late} s, HIGH+ fp/day {result['fp_high_per_day']}, "
          f"coverage {result['behavior_coverage']}")
    print("confess it: publish the scorecard and the alert log - "
          "docs/SUBMIT.md explains what it can and cannot prove")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
