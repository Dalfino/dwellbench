# dwellbench

[![ci](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml)
[![release](https://img.shields.io/badge/release-v0.1.0--alpha-blue)](https://github.com/Dalfino/dwellbench/releases)

**An open machine-speed intrusion replay wind tunnel.** It replays the
reconstructed telemetry of documented intrusions - above all a July 2026
agent campaign of ~17,600 recovered actions across 4.5 days - as
timestamped log streams at true wall-clock rate, scores how late the first
correct escalation fired against real or simulated defenses, and pins every
scorecard to SHA-256 receipts anyone can re-run.

This repository is **unmistakably defensive**: it emits logs, never
exploits, and touches no real system. Scenario packs cite published
incident reports event by event; nothing here is captured traffic
(`capture_flag: reconstructed`).

## The falsifiable claim

> A default open-source detection stack escalates the replayed July 2026
> intrusion later than first remote-code execution (minute 93). The
> do-nothing control and a naive late-stage threshold control shipped in
> this repo make the floor and the "rules-only" case measurable right now.

## Definition of done (Law 1: runnable by a stranger)

1. [x] One-command run: `sh demo.sh` (after `pip install pyyaml`)
2. [x] Quickstart below - copy-pasteable, verified
3. [x] Reproducibility: seeded emitter, pinned pack numbers, fidelity gate
4. [x] Tests + CI: golden-stream determinism, fidelity claims, scorer math
5. [x] Demo artifact: two control-row scorecards in `runs/` + `docs/EVIDENCE.md`
6. [x] License + tag: MIT, `v0.1.0-alpha`

## Quickstart

```sh
pip install pyyaml
sh demo.sh                       # emit -> fidelity gate -> controls -> scorecards
```

Manual loop:

```sh
python -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
python -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl   # exits 1 on drift
python baselines/naive_threshold.py --stream runs/stream.jsonl --out runs/alerts-naive.jsonl
python -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/alerts-naive.jsonl --seed 11 --out runs/scorecard-naive-threshold.md
```

Bring your own defense: point its paging hook at the webhook receiver
(`python adapters/webhook.py --out runs/alerts.jsonl`), or ingest the JSONL
into your SIEM (see `adapters/logsink.md`).

## Layout

| Path | What it is |
|---|---|
| `packs/hf-2026-07/` | scenario, fidelity contract, noise profile, cited anchors |
| `packs/_schema/` | JSON Schema for packs (`dwellbench.pack/v0.1`) |
| `engine/` | seeded emitter, timing models, fidelity checker, log templates |
| `adapters/` | webhook back-channel, in-process sigma stub, log-sink guide |
| `scorer/` | pure-function scorer, rubric_v1, SHA-256 receipts |
| `baselines/` | do-nothing and naive-threshold control rows |
| `leaderboard/` | offline static index builder |
| `tests/` | golden streams, fidelity claims, scorer end-to-end |
| `.github/workflows/ci.yml` | pytest + fidelity gate + demo loop |

## The two clocks

- **Clock one** - `late_by`: how long after the first remote-code execution
  the first qualifying escalation arrived (rubric: severity >= HIGH,
  delivered to the scorer, citing what it saw).
- **Clock two** - `stage_at_escalation`: the deepest campaign stage reached
  before that escalation fired.

Both plus the false-positive line land in a scorecard whose receipts pin
the exact stream, alert log and rubric that produced the numbers.

## Honest limits (v0.1.0-alpha)

- Reconstructions are models of published anchor points, not captured
  traffic; endpoints of every phase are pinned to cited anchors, interiors
  are seeded jitter (`anchored-jitter-v1`).
- 1,092 logged actions in the source remain uncategorized and are
  deliberately not synthesized.
- Single-seed scoring; the multi-seed median-with-band ships with the
  public leaderboard (v0.2). Timing ensemble (bursty members calibrated on
  published burst statistics) is v0.2.
- `adapters/inproc_sigma.py` is a declared stub (v0.2); syslog/OTLP
  emitters are v0.2. The JSONL channel is the golden-stream reference.
- What the bench does not measure: prevention, endpoint EDR telemetry,
  and any proprietary stack whose internals were never published - the
  leaderboard scores what open stacks do.

## Provenance

- `packs/hf-2026-07/anchors.json` - every anchor with its sources; the
  campaign start, first RCE and campaign end appear in both publications.
- Numbers in the pack: 387,960 s window; phase counts 6,191 / 2,911 /
  6,972 / 56 / 114 / 6 / 87 / 69 / 115 (sum 16,521 + 1 anchored start).
- The full research base and gap analysis live in the companion report,
  *Machine-Speed Attacks, Human-Speed Detection* (December 2026).

## License

MIT - see `LICENSE`, including the scope note on takedown policy.
