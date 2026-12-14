# dwellbench

[![ci](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Dalfino/dwellbench/actions/workflows/ci.yml)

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
4. [x] Tests + CI: 24 tests - golden streams, multi-seed fidelity, scorer math, adapter units
5. [x] Real-stack scorecards with receipts (tool versions + ruleset pin in every manifest): `docs/M3_SIGMA_SHAKEDOWN.md`
6. [x] License + tag: MIT, `v0.2.0-alpha`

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

Bring your own defense: point its paging hook at the webhook receiver
(`python adapters/webhook.py --out runs/alerts.jsonl`; include the `seq`
of the stream row to win a clock), or ingest the JSONL into your SIEM
(see `adapters/logsink.md`).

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
| `tests/` | content lint/render, stream schema + label-leak, multi-seed fidelity, scorer, adapter units |
| `.github/workflows/ci.yml` | pytest + fidelity gate + offline demo loop |

## The three clocks

- **`late_by`** - how long after the first remote-code execution (minute
  93, verbatim anchor) the first HIGH+ escalation on an attack event fired.
- **`late_by_visible`** - the same clock restricted to clean-signal rules
  (zero benign pages in the run): noise delays real escalation.
- **`ladder_at_escalation`** - the deepest rung of the 13-rung impact
  ladder reached before escalation. No escalation = the final rung.

## Honest limits (v0.2.0-alpha)

- Reconstructions are models of published anchor points, not captured
  traffic; every keypoint is pinned to a published timestamp (verbatim or
  bracketed), interiors are seeded; 3,376 attack events per seed carry
  text published verbatim, the rest are modeled in the published format.
- The auditd pass emits SYSCALL+EXECVE records only - PATH/AVC audit
  records are not modeled.
- Six stream logsources (`app`, `ts`, `mongo`, `hfapi`, `broker`,
  `harness`) have no SigmaHQ logsource; they are counted as unmapped in
  every adapter manifest, never silently dropped.
- Webhook alerts without `seq` count as volume but win no clock (v0.3
  adds a signed event-identity contract).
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
