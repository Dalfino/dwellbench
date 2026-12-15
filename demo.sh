#!/usr/bin/env sh
# dwellbench demo loop: emit -> fidelity gate -> controls -> scorecards -> index.
# Runs offline in seconds; nothing leaves this machine. The Sigma adapter
# needs the pinned venv - run sh demo-sigma.sh for the real-stack row.
set -e

mkdir -p runs
python3 -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
python3 -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl
python3 baselines/do_nothing.py --stream runs/stream.jsonl --out runs/alerts-do-nothing.jsonl
python3 baselines/naive_threshold.py --stream runs/stream.jsonl --out runs/alerts-naive.jsonl
python3 baselines/alert_everything.py --stream runs/stream.jsonl --out runs/alerts-everything.jsonl
score() {  # $1 = baseline file id, $2 = leaderboard label
    python3 -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
        --alerts runs/alerts-$1.jsonl --seed 11 --label "$2" \
        --out runs/scorecard-$1.md >/dev/null
}
score do-nothing do-nothing
score naive naive-volume-burst
score everything alert-everything
python3 -m leaderboard.build --runs runs --out runs/index.md
echo; echo "=== leaderboard ==="
cat runs/index.md
echo; echo "=== naive-threshold control row ==="
cat runs/scorecard-naive.md
