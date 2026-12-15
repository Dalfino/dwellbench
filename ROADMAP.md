# ROADMAP - milestone journey and ideas checklist

Sequencing law this project follows: **artifact -> proof -> audience ->
product -> service -> company**. Never skip a rung; every milestone below
has a receipt (a number, a file, or a CI gate), never a vibe.

## Milestone journey

| # | Milestone | Status | Receipt |
|---|---|---|---|
| M0 | Research & gap analysis: 2026 machine-speed attacks, GitHub/HF inventory | **done** | companion report v1.1 (+ PDF), December 2026 |
| M1 | Concept hardening: adoption, practicality, fidelity rounds folded into the proposal | **done** | report ch10-11 + Appendix F sketches |
| M2 | v0.1.0-alpha scaffold: runnable loop, pack, scorer, controls, tests, CI | **done** | `docs/EVIDENCE.md`: fidelity gate, pytest, control-row scorecards with SHA-256 receipts |
| M3 | First proof: real SigmaHQ packages scored through `sigma match` across seeds/scopes | **done** | `docs/M3_SIGMA_SHAKEDOWN.md`: 5 seeds x 3 packages x 2 scopes + controls, all scorecards receipt-pinned |
| M4 | Audience: tagged release + launch post | **in progress** | launch post draft in `docs/LAUNCH_POST.md` (never published without the owner's explicit go) |
| M5 | v0.2 hardening: stream v0.2 with provenance + impact ladder, rubric_v2, verify script, sigma adapter, multi-seed variance | **done** | CHANGELOG v0.2.0-alpha; 24 tests; fidelity 10/10 on 42 seeds |
| M5b | v0.3.0-alpha: verifiable leaderboard (210 receipted cards + offline run archive), submission protocol, timing-robustness sweep | **published 2026-12-15** | `docs/leaderboard.md`, `dwellbench-v0.3.0-alpha-runs.tar.xz`, `docs/SUBMIT.md`, `docs/TIMING_ROBUSTNESS.md`; GitHub release with the archive |
| M5c | v0.4.0-alpha: replay guard + hostile-input stress tests, fidelity CI gate, threat model, research landscape + SWOT, BYO-defense CLI, badges/heatmap/HTML report | **published 2026-12-15** | CHANGELOG v0.4.0-alpha; `tests/test_stress.py`; `tools/submit.py`; GitHub release with the source zip |
| M6 | Community: external packs and scorecards accepted via the fidelity gate | later | leaderboard with non-owner rows |

## Publish (M4)

The repo is already on GitHub (`Dalfino/dwellbench`). Every release is
a tag + zip + the shakedown doc; the launch post ships only as a draft file
until the owner says "publish".

v0.3.0-alpha was published on 2026-12-15: pushed to `main`, tagged, and
released on GitHub with the runs archive. The token that pushed it went
through a chat session - treat it as burned and rotate it (token
hygiene notes are in `SECURITY.md`).

## Ideas checklist

### Shipped in v0.3.0-alpha

- [x] Webhook event-identity contract (signed `seq`, server-side receipt):
  `adapters/webhook.py`, `docs/CONTRACT.md`
- [x] Syslog (RFC 5424) and OpenTelemetry OTLP emitters: `adapters/wire.py`
- [x] Per-rule FP attribution view (which benign behaviors feed which
  rules): `scorer/attribution.py`, 35 handouts in `docs/attribution/`
- [x] Verifiable leaderboard: 210 receipted cards, offline run archive
  (`tools/verify_published.py`), submission protocol (`docs/SUBMIT.md`),
  timing-robustness sweep (`docs/TIMING_ROBUSTNESS.md`)

### Shipped in v0.4.0-alpha

- [x] CI split: `ci.yml` (tests) + `fidelity.yml` (42-seed gate over
  all packs via `tools/fidelity_gate.py`), badges in the README
- [x] Replay guard on the signed webhook (opt-in), hostile-input stress
  tests, `SECURITY.md` + `docs/THREAT_MODEL.md`
- [x] Research positioning: `docs/RESEARCH_LANDSCAPE.md`, `docs/SWOT.md`
- [x] `tools/submit.py` (BYO defense in one command), SVG badges,
  benign-noise heatmap, one-file HTML leaderboard report

### Shipped in the v0.5.0 wave (unreleased)

- [x] rubric_v3: volume + sub-HIGH pricing as an additive view over the
  frozen receipts (`scorer/rubric_v3.md`, `docs/leaderboard-v3.md`);
  SPEC conformance level C2
- [x] SPEC-v1 draft: the open replay-benchmark standard with the
  conformance ladder (`docs/SPEC-v1.md`)
- [x] dwellbench as a GitHub Action (`action.yml`, `docs/ACTION.md`),
  smoke-tested against the public release zip
- [x] Meta-analysis charts + `docs/META-ANALYSIS.md`; v3 table in the
  HTML report

### v0.5 candidates (next)

- [ ] rubric_v4: price sub-HIGH noise on *attacker* rows; consider a
  pages-per-day ceiling gate
- [ ] Maintainer-run submissions: leaderboard seeds held back or salted,
  so a self-run card cannot be tuned on the seeds it is scored on
  (SPEC rungs H2/H3)
- [ ] Bursty timing-ensemble member calibrated on published burst
  statistics (the opt-in probe `anchored-jitter-burst-v1` exists; it is
  not scored in the published sweeps)
- [ ] Auditd file-watch PATH and AVC records (the exec-row transcode
  ships SYSCALL, EXECVE, PATH and CWD)
- [ ] Hard jsonschema gate in CI (currently optional dependency)
- [x] Publish v0.3.0-alpha: pushed, tagged and released on GitHub on
  2026-12-15 with the runs archive (v0.4.0-alpha carries the source zip)

### Pack expansion

- [x] Pack #2 from a second published intrusion (same anchor discipline):
  `packs/openai-2026-07`, 14 rungs (`docs/PACK2.md`)
- [x] Pure-benign pack: zero attack events, the false-positive torture
  test: `packs/hf-2026-07-benign-floor` (`docs/BENIGN_FLOOR.md`)
- [x] Long-horizon pack: dwell measured in years, not days - the
  xz-2024-03 DRAFT (881-day supply-chain campaign as developer
  telemetry; emits + passes its own fidelity gate; provenance pass
  pending) (`docs/PACK3_CANDIDATES.md`, `packs/xz-2024-03/PACK-STATUS.md`)
- [x] Pack variant tool: same anchors, different timing model seeds:
  `tools/variant.py`; front, back and sessions cadences
  (`docs/TIMING_ROBUSTNESS.md`)

### Adoption (from the report's ch10 plan)

- [x] Lead the launch post with the first measured numbers (drafted, unpublished)
- [ ] One-page factsheet with the three-clocks graphic for social
- [ ] Pitch rule-pack maintainers with the in-process adapter (zero infra for them)
- [x] "Confess your late_by" framing: invite teams to publish their own
  scorecards - submission protocol and worked example in `docs/SUBMIT.md`;
  no outreach sent yet
- [ ] CI badge + fidelity-passing badge in the README

### Fidelity & reputation (ch11 discipline)

- [x] Scorecard verifier: `python -m scorer.verify` recomputes receipts, says PASS/FAIL
- [x] Multi-seed median + band on every shakedown row
- [x] Variance disclosure column on the public leaderboard page:
  every row carries a `[min - max]` band across seeds
  (`docs/leaderboard.md`, offline until the repo is pushed)
- [ ] Third-party pack review checklist for M6 acceptance

## What the bench deliberately does not chase

Prevention, proprietary stacks with unpublished internals, and any metric
that cannot be pinned to a receipt. Depth over breadth; the moat is the
fidelity gate, not feature count.
