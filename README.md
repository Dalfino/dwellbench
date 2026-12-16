# dwellbench

<p align="center">
  <img src="docs/assets/banner.png" width="100%"
       alt="dwellbench - a receipted replay benchmark for machine-speed intrusion detection; three clocks: attacker dwell 4.5 days, first escalation 1-7 h late, verification one command">
</p>

[![ci](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml)
[![fidelity](https://github.com/Dalfino/dwellbench/actions/workflows/fidelity.yml/badge.svg)](https://github.com/Dalfino/dwellbench/actions/workflows/fidelity.yml)

**An open machine-speed intrusion replay wind tunnel.** It replays the
reconstructed telemetry of documented intrusions - above all a July 2026
agent campaign of ~17,600 recovered actions across 4.5 days - as
timestamped log streams at true wall-clock rate, runs real detection
stacks over them, scores how late the first correct escalation fired and
what noise it cost, and pins every scorecard to SHA-256 receipts anyone
can re-run.

This repository is **unmistakably defensive**: it emits logs, never
exploits, and touches no real system. Scenario packs cite published
incident reports event by event; nothing here is captured traffic
(`capture_flag: reconstructed`).

## The falsifiable claim, first data

> Out-of-the-box open-source detection stacks escalate the replayed July
> 2026 intrusion late, and only by paging through noise.

First measured numbers (medians over 5 seeds; full table and per-seed
bands in `docs/M3_SIGMA_SHAKEDOWN.md`, ruleset pinned to SigmaHQ
`97a340da`, sigma-cli 4.2.0):

| defense | verdict | late_by | HIGH+ false pages/day | score |
|---|---|---|---|---|
| SigmaHQ **core** (1,373 rules) via `sigma match` | caught late | 2h 05m | 60 | 40/100 |
| SigmaHQ **core-plus** (2,634 rules) | caught late | 2h 05m | 60 | 42/100 |
| SigmaHQ **core-plus-plus** (2,862 rules) | caught, noisy | 1h 56m | 117 | 34/100 |
| naive volume-threshold control (in repo) | caught late | 3h 35m | 1.6 | 61/100 |
| do-nothing control | missed | never | 0 | 0/100 |

- The only core-package rule that fires is a generic shell-keyword rule;
  the platform-side TTPs (IMDS reads, service-account token theft, STS
  identity replay) have **zero** SigmaHQ coverage at any selectivity
  level - verified against the full checkout, not just the package. In
  platform scope the only out-of-the-box matches are the k8s CI
  hard negatives firing on benign syncs (868 MEDIUM alerts, seed 11).
- **No rule that fires is a clean signal**: every rule that detected
  attack events also fired on the benign floor, so the
  clean-signal clock (`late_by_visible`) never starts.
- The pack's benign floor is deliberately built from the intrusion's own
  backdrop; seven benign behaviors fire named SigmaHQ rules on every
  sync (verified against the pinned ruleset, see
  `packs/hf-2026-07/benign.yaml`).

## The result, in two pictures

![How late is the page, and what does it cost in noise](assets/three-clocks.png)

![What SigmaHQ sees on this intrusion](assets/coverage-heatmap.png)

Numbers behind both: `docs/M3_SIGMA_SHAKEDOWN.md` (attack), `docs/BENIGN_FLOOR.md` (false positives on a never-attacked platform: 59.9 HIGH+ pages/day, all from one rule).

## The leaderboard (v0.3.0-alpha)

210 scorecards - three packs, five seeds (3, 7, 11, 23, 42), three
SigmaHQ packages in two scopes, three controls, a reference defense and
three timing variants - are published in `docs/scorecards/` with the
alert log behind every number. `docs/leaderboard.md` is rebuilt from
those cards only, and the release archive verifies offline:

```sh
tar -xf dwellbench-v0.3.0-alpha-runs.tar.xz
python tools/verify_published.py --runs runs     # 210 cards, no sigma-cli, no network
```

| pack | defense | escalated | late_by | HIGH+ per day on benign rows | score |
|---|---|---|---|---|---|
| hf-2026-07 | SigmaHQ core | 5/5 | 2h05m29s | 59.9 | 40 |
| hf-2026-07 | naive volume-burst control | 5/5 | 3h35m00s | 1.56 | 61 [41 - 72] |
| hf-2026-07 | reference defense (pack-informed) | 5/5 | 7 s | 0 | 99 |
| openai-2026-07 | every SigmaHQ package | 0/5 | never | 4.0 - 7.5 | 0 |
| openai-2026-07 | reference defense (pack-informed) | 5/5 | 0 s | 0 | 76 [75 - 76] |

The reference defense's rules were written from the packs' own published
quotes and tuned on the benign floor in-sample. It is an upper bound for
a defender who read the report, **not** comparable with out-of-the-box
rules (`docs/SUBMIT.md`), and its 99 is quiet only where rubric_v2
looks: it still emits about 23,000 alerts per seed.

Two packs ship: `packs/hf-2026-07` (the HF timeline's 16,522-event
volume model) and `packs/openai-2026-07` (the OpenAI report's recovered
chain - 1,520 events, 54/54 verbatim quotes, 14-rung ladder). Pack 2's
headline: SigmaHQ core produces **zero alerts on the July 11-13
escalation itself** - k8s audit, GitHub audit, CloudTrail and
Artifactory steps are structurally unseen (`docs/PACK2.md`).

## Definition of done (Law 1: runnable by a stranger)

1. [x] One-command offline run: `sh demo.sh` (after `pip install pyyaml`)
2. [x] One-command real-stack run: `sh demo-sigma.sh bootstrap` then `sh demo-sigma.sh core 11`
3. [x] Reproducibility: seeded emitter, pinned pack numbers, fidelity gate (10 claims), re-fetchable sources (`fetch_sources.py`)
4. [x] Tests + CI: golden streams, multi-seed fidelity, scorer math,
   adapter units, the signed receipt chain, variants, aggregation, submission
5. [x] Real-stack scorecards with receipts (tool versions + ruleset pin in every manifest): `docs/M3_SIGMA_SHAKEDOWN.md`
6. [x] License + tag: MIT, `v0.2.0-alpha` and `v0.3.0-alpha` tagged;
   both released on GitHub with assets (2026-12-15)

## Quickstart

```sh
pip install pyyaml
sh demo.sh                       # emit -> fidelity gate -> controls -> scorecards
```

Real stack (sigma-cli in a pinned venv, bootstrapped for you):

```sh
sh demo-sigma.sh bootstrap       # once: .dwb/venv with sigma-cli 4.2.0
sh demo-sigma.sh core 11         # emit -> SigmaHQ core -> scorecard
sh demo-benign.sh core 11        # the FP floor: 4.5 days, zero attacks
sh examples/submit_reference.sh 11 # the full third-party intake, signed webhook included
```

Wire formats for real ingestion (RFC 5424 syslog, OTLP logs export):

```sh
python -m adapters.wire --stream runs/stream.jsonl --format syslog --out runs/syslog.txt
python -m adapters.wire --stream runs/stream.jsonl --format otlp  --out runs/otlp.json
```

Manual loop:

```sh
python -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
python -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl   # exits 1 on drift
python3 -m adapters.inproc_sigma --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --rules /path/to/pkg-core --sigma-bin /path/to/venv/bin/sigma --scope all --out runs/adapter
python -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/adapter/alerts.jsonl --manifest runs/adapter/manifest.json \
    --seed 11 --out runs/scorecard-sigma-core.md
python -m scorer.verify --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/adapter/alerts.jsonl --scorecard runs/scorecard-sigma-core.json
```

Bring your own defense: hand it the label-free wire stream
(`python -m adapters.wire --stream runs/stream.jsonl --format jsonl`),
point its paging hook at the signed webhook receiver (every POST carries
`X-DWB-Signature`; include the `seq` of the stream row to win a clock),
score with `scorer.score --label`, and verify with
`scorer.verify --receipts --reemit`. Step by step in `docs/SUBMIT.md`,
the channel contract in `docs/CONTRACT.md`, SIEM ingestion in
`adapters/logsink.md`.

## How a score is made

1. **Emit** - the pack expands into 16,522 attack + 33,044 benign events
   (seeded, true-rate, keypoints pinned to published timestamps; every
   attack line's text is verified against the source snapshot by
   `engine/provenance.py`).
2. **Detect** - a defense sees label-free telemetry: `{"ts", **body}` per
   event, split per logsource. The Sigma adapter declares the correct
   logsource per pass (process_creation, auditd transcode, kubernetes
   audit, CloudTrail, GitHub audit, zeek dns/http), pre-filters the rule
   set with sigma-cli's own containment rule, and joins matches back by
   event line.
3. **Score** - rubric_v2 (`scorer/rubric_v2.md`): the escalation is the
   first severity>=HIGH alert on an attacker row (joined by event
   identity); `late_by` prices the delay, `late_by_visible` only credits
   rules that never fired on the benign floor, `fp_high_per_day` prices
   the noise, coverage credits breadth. Score 0-100, verdict string,
   SHA-256 receipts.

## Layout

| Path | What it is |
|---|---|
| `packs/hf-2026-07/` | scenario, behaviors/attack/benign content, fidelity contract (10 claims) |
| `packs/_schema/` | JSON Schema for packs (`dwellbench.pack/v0.2`) |
| `engine/` | seeded emitter, behavior renderer, fidelity checker, provenance verifier |
| `adapters/` | real sigma-cli runner, webhook back-channel, log-sink guide |
| `scorer/` | rubric_v2, seq-join scorer, verify script, SHA-256 receipts |
| `baselines/` | do-nothing, naive volume burst, alert-everything controls |
| `leaderboard/` | offline static index builder |
| `docs/leaderboard.md`, `docs/scorecards/` | the leaderboard and the 210 cards it is built from |
| `docs/leaderboard-v3.md`, `scorer/rubric_v3.md` | rubric_v3: the same runs with analyst load priced (volume meter) |
| `docs/SUBMIT.md`, `docs/CONTRACT.md` | third-party intake and the signed event-identity contract |
| `docs/SPEC-v1.md` | the open replay-benchmark standard: pack/wire/receipts/scoring conformance ladder |
| `docs/META-ANALYSIS.md` | what the 210 cards say collectively, with charts |
| `action.yml`, `docs/ACTION.md` | dwellbench as a GitHub Action for any detection repo |
| `tools/` | `shakedown.py` (multi-seed sweeps), `variant.py` (timing variants), `verify_published.py`, `fidelity_gate.py` (the CI gate), `submit.py` (BYO defense in one command), `leaderboard_v3.py` (the v3 view), `meta_analysis.py`, `leaderboard_badges.py`, `coverage_heatmap.py`, `report_html.py` |
| `examples/` | the frozen reference defense and its end-to-end submission script |
| `docs/attribution/` | per-rule false-positive handouts: rule, benign behavior, rate |
| `docs/RESEARCH_LANDSCAPE.md`, `docs/SWOT.md` | the sources behind the niche and the position audit |
| `docs/THREAT_MODEL.md`, `SECURITY.md` | what the receipts protect and how to report a hole |
| `docs/assets/` | SVG badges per leaderboard row and the benign-noise heatmap |
| `tests/` | content lint/render, stream schema + label-leak, multi-seed fidelity, scorer, adapter units, hostile-input stress |
| `.github/workflows/ci.yml` | pytest + offline demo loop |
| `.github/workflows/fidelity.yml` | the 42-seed fidelity gate over all packs |

## The three clocks

- **`late_by`** - how long after the first remote-code execution (minute
  93, verbatim anchor) the first HIGH+ escalation on an attack event fired.
- **`late_by_visible`** - the same clock restricted to clean-signal rules
  (zero benign pages in the run): noise delays real escalation.
- **`ladder_at_escalation`** - the deepest rung of the 13-rung impact
  ladder reached before escalation. No escalation = the final rung.

## Honest limits (v0.3.0-alpha)

- Reconstructions are models of published anchor points, not captured
  traffic; every keypoint is pinned to a published timestamp (verbatim or
  bracketed), interiors are seeded; 3,376 attack events per seed carry
  text published verbatim, the rest are modeled in the published format.
- The auditd pass transcodes each exec row into SYSCALL, EXECVE, PATH
  and CWD records; file-watch PATH and AVC records are not modeled.
- Stream logsources without a SigmaHQ pass (`app`, `ts`, `mongo`,
  `hfapi`, `broker`, `harness`, and `artifactory` in pack 2) are
  counted as unmapped in every adapter manifest, never silently dropped.
  The list is derived from the stream; before v0.3.0-alpha a hard-coded
  list let pack 2's Artifactory rows vanish uncounted.
- rubric_v2 does not price alert volume on attacker rows, nor any alert
  below HIGH on benign rows. A defense can buy a high score with
  MEDIUM noise; read `alerts_total` and `fp_on_benign` on every card.
- A self-run scorecard cannot prove a defense did not peek at labels:
  the packs and the leaderboard seeds are public. Third-party cards are
  claims with evidence until the defense is run through
  `tools/shakedown.py --defense`.
- Severity is whatever the ruleset says; dwellbench never regrades.
- What the bench does not measure: prevention, endpoint EDR telemetry,
  and any proprietary stack whose internals were never published.

## Provenance

- `packs/hf-2026-07/behaviors.yaml` - keypoints and ladder, each tied to
  published timestamps; `engine/provenance.py` verifies every `quote:`
  against the source texts, which anyone can download with
  `python fetch_sources.py sources` (digests in `docs/EVIDENCE.md`).
- Numbers in the pack: 387,960 s window; phase counts 6,191 / 2,911 /
  6,972 / 56 / 114 / 6 / 87 / 69 / 115 (sum 16,521 + 1 anchored start).
- The full research base and gap analysis live in the companion report,
  *Machine-Speed Attacks, Human-Speed Detection* (December 2026).

## License

MIT - see `LICENSE`, including the scope note on takedown policy.
