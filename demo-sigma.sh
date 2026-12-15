#!/usr/bin/env sh
# Real-stack demo: emit -> SigmaHQ package via sigma-cli -> scorecard.
# Downloads the pinned SigmaHQ rules on first run; nothing else leaves
# this machine.
#
# Bootstrap (once, ~30 s):
#   sh demo-sigma.sh bootstrap
# then:
#   sh demo-sigma.sh [package] [seed]      # e.g. sh demo-sigma.sh core 11
#
# Or bring your own sigma-cli (>=4.2.0):
#   DWB_SIGMA_BIN=/path/to/venv/bin/sigma sh demo-sigma.sh core 11
set -e
PKG=${1:-core}
SEED=${2:-11}
DWB=${DWB_HOME:-.dwb}

if [ "$PKG" = "bootstrap" ]; then
    python3 -m venv "$DWB/venv"
    "$DWB/venv/bin/pip" install -q "sigma-cli==4.2.0"
    "$DWB/venv/bin/sigma" version
    echo "bootstrap done -> $DWB/venv/bin/sigma"
    exit 0
fi

SIGMA_BIN=${DWB_SIGMA_BIN:-$DWB/venv/bin/sigma}
RULES=$DWB/rulesets/pkg-$PKG

test -x "$SIGMA_BIN" || { echo "sigma CLI not found at $SIGMA_BIN - run: sh demo-sigma.sh bootstrap"; exit 1; }
if [ ! -f "$RULES/manifest.json" ]; then
    python3 -m adapters.sigma_ruleset fetch --dest "$DWB/rulesets/sigma-97a340da810a1dc0a0f937caf462c912a9923528"
    python3 -m adapters.sigma_ruleset select --src "$DWB/rulesets/sigma-97a340da810a1dc0a0f937caf462c912a9923528/rules" --package "$PKG" --out "$RULES"
fi

mkdir -p runs
python3 -m engine.emitter --pack packs/hf-2026-07 --seed "$SEED" --out runs/stream.jsonl
python3 -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl
python3 -m adapters.inproc_sigma --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --rules "$RULES" --sigma-bin "$SIGMA_BIN" --scope all --out runs/adapter-$PKG
python3 -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/adapter-$PKG/alerts.jsonl --manifest runs/adapter-$PKG/manifest.json \
    --seed "$SEED" --label "sigma-$PKG" --out runs/scorecard-sigma-$PKG.md
echo; echo "=== sigma $PKG scorecard (seed $SEED) ==="
cat runs/scorecard-sigma-$PKG.md
