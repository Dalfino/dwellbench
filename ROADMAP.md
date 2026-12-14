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
| M6 | Community: external packs and scorecards accepted via the fidelity gate | later | leaderboard with non-owner rows |

## Publish (M4)

The repo is already on GitHub (`Dalfino/dwellbench`). Every release is a
tag + zip + the shakedown doc; the launch post ships only as a draft file
until the owner says "publish".

## Ideas checklist

### v0.3 candidates (next)

- [ ] Webhook event-identity contract (signed `seq`, server-side receipt)
- [ ] Syslog (RFC 5424) and OpenTelemetry OTLP emitters
- [ ] Bursty timing-ensemble member calibrated on published burst statistics
- [ ] Auditd PATH/AVC transcode (file-audit rules)
- [ ] Per-rule FP attribution view (which benign behaviors feed which rules)
- [ ] Hard jsonschema gate in CI (currently optional dependency)

### Pack expansion

- [ ] Pack #2 from a second published intrusion (same anchor discipline)
- [ ] Pure-benign pack: zero attack events, the false-positive torture test
- [ ] Long-horizon pack: dwell measured in weeks, not days
- [ ] Pack variant tool: same anchors, different timing model seeds

### Adoption (from the report's ch10 plan)

- [x] Lead the launch post with the first measured numbers (drafted, unpublished)
- [ ] One-page factsheet with the three-clocks graphic for social
- [ ] Pitch rule-pack maintainers with the in-process adapter (zero infra for them)
- [ ] "Confess your late_by" framing: invite teams to publish their own scorecards
- [ ] CI badge + fidelity-passing badge in the README

### Fidelity & reputation (ch11 discipline)

- [x] Scorecard verifier: `python -m scorer.verify` recomputes receipts, says PASS/FAIL
- [x] Multi-seed median + band on every shakedown row
- [ ] Variance disclosure column on the public leaderboard page
- [ ] Third-party pack review checklist for M6 acceptance

## What the bench deliberately does not chase

Prevention, proprietary stacks with unpublished internals, and any metric
that cannot be pinned to a receipt. Depth over breadth; the moat is the
fidelity gate, not feature count.
