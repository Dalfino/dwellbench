#!/usr/bin/env sh
# Submit the reference BYO defense for one seed, end to end, through the
# real intake path:
#
#   emit -> fidelity gate -> strip labels -> signed webhook -> defense
#   pages -> score with a label -> verify against the receiver's receipts
#
# Nothing leaves this machine. A throwaway HMAC secret is generated per
# run and never printed. Usage:
#
#     sh examples/submit_reference.sh [seed] [pack_dir] [out_dir] [port]
#
# The two files a submission consists of are left in <out_dir>:
# scorecard.md and scorecard.json. See docs/SUBMIT.md.
set -eu
cd "$(dirname "$0")/.."
SEED="${1:-11}"
PACK="${2:-packs/hf-2026-07}"
OUT="${3:-runs/byo-s$SEED}"
PORT="${4:-8766}"
LABEL="reference-keyword (pack-informed)"

mkdir -p "$OUT"
# stale pages would break the receipt chain: the receiver appends
rm -f "$OUT/alerts.jsonl" "$OUT/alerts.jsonl.receipts.jsonl"

python3 -m engine.emitter --pack "$PACK" --seed "$SEED" --out "$OUT/stream.jsonl"
python3 -m engine.fidelity --pack "$PACK" --stream "$OUT/stream.jsonl"
python3 -m adapters.wire --stream "$OUT/stream.jsonl" --format jsonl --out "$OUT/stream.wire.jsonl"

DWB_WEBHOOK_SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
export DWB_WEBHOOK_SECRET
python3 -m adapters.webhook --port "$PORT" --out "$OUT/alerts.jsonl" &
RECEIVER=$!
trap 'kill $RECEIVER 2>/dev/null || true' EXIT INT TERM
python3 - "$PORT" <<'PY'
import sys, time, urllib.request
for _ in range(100):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/healthz", timeout=1).read()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("webhook receiver did not come up")
PY

# the defense only ever sees the label-free wire stream
python3 examples/keyword_defense.py --stream "$OUT/stream.wire.jsonl" \
    --webhook "http://127.0.0.1:$PORT/alerts" --out "$OUT/alerts-sent.jsonl"

kill "$RECEIVER" 2>/dev/null || true
wait "$RECEIVER" 2>/dev/null || true
trap - EXIT INT TERM
unset DWB_WEBHOOK_SECRET

python3 -m scorer.score --pack "$PACK" --stream "$OUT/stream.jsonl" \
    --alerts "$OUT/alerts.jsonl" --seed "$SEED" --label "$LABEL" \
    --out "$OUT/scorecard.md"
python3 -m scorer.verify --pack "$PACK" --stream "$OUT/stream.jsonl" \
    --alerts "$OUT/alerts.jsonl" --scorecard "$OUT/scorecard.json" \
    --receipts "$OUT/alerts.jsonl.receipts.jsonl" --reemit
