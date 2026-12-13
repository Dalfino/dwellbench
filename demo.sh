#!/usr/bin/env sh
# dwellbench demo loop: emit -> control rows -> scorecards -> index.
# Runs offline in seconds; nothing leaves this machine.
set -e

python3 -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
python3 -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl
python3 baselines/do_nothing.py --stream runs/stream.jsonl --out runs/alerts-do-nothing.jsonl
python3 baselines/naive_threshold.py --stream runs/stream.jsonl --out runs/alerts-naive.jsonl
python3 -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/alerts-naive.jsonl --seed 11 --out runs/scorecard-naive-threshold.md
python3 -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/alerts-do-nothing.jsonl --seed 11 --out runs/scorecard-do-nothing.md
python3 leaderboard/build.py --runs runs --out runs/index.md
echo; echo "=== naive-threshold control row ==="
cat runs/scorecard-naive-threshold.md
