#!/usr/bin/env sh
# Pure-benign floor: emit 4.5 days of the same hum with zero attack events,
# run a SigmaHQ package over it, and attribute every page to the benign
# behavior that fed it. Nothing here was ever attacked - a page is wrong.
#
#   sh demo-benign.sh [package] [seed]     # after: sh demo-sigma.sh bootstrap
set -e
PKG=${1:-core}
SEED=${2:-11}
DWB=${DWB_HOME:-.dwb}
SIGMA_BIN=${DWB_SIGMA_BIN:-$DWB/venv/bin/sigma}
RULES=$DWB/rulesets/pkg-$PKG

test -x "$SIGMA_BIN" || { echo "sigma CLI not found - run: sh demo-sigma.sh bootstrap"; exit 1; }
if [ ! -f "$RULES/manifest.json" ]; then
    echo "rules for $PKG missing - run: sh demo-sigma.sh $PKG $SEED first"
    exit 1
fi

mkdir -p runs
python3 -m engine.emitter --pack packs/hf-2026-07-benign-floor --seed "$SEED" --out runs/floor-stream.jsonl
python3 -m engine.fidelity --pack packs/hf-2026-07-benign-floor --stream runs/floor-stream.jsonl
python3 -m adapters.inproc_sigma --pack packs/hf-2026-07-benign-floor --stream runs/floor-stream.jsonl \
    --rules "$RULES" --sigma-bin "$SIGMA_BIN" --scope all --out runs/floor-adapter-$PKG
python3 -m scorer.attribution --pack packs/hf-2026-07-benign-floor \
    --stream runs/floor-stream.jsonl --alerts runs/floor-adapter-$PKG/alerts.jsonl \
    --out runs/floor-attribution-$PKG-s$SEED.md
echo; echo "=== floor FP report ($PKG, seed $SEED) ==="
cat runs/floor-attribution-$PKG-s$SEED.md
