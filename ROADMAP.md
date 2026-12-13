# ROADMAP - milestone journey and ideas checklist

Sequencing law this project follows: **artifact -> proof -> audience ->
product -> service -> company**. Never skip a rung; every milestone below
has a receipt (a number, a file, or a CI gate), never a vibe.

## Milestone journey

| # | Milestone | Status | Receipt |
|---|---|---|---|
| M0 | Research & gap analysis: 2026 machine-speed attacks, GitHub/HF inventory | **done** | companion report v1.1 (+ PDF), December 2026 |
| M1 | Concept hardening: adoption, practicality, fidelity rounds folded into the proposal | **done** | report ch10-11 + Appendix F sketches |
| M2 | v0.1.0-alpha scaffold: runnable loop, pack, scorer, controls, tests, CI | **done** | `docs/EVIDENCE.md`: fidelity 6/6, pytest 7/7, two control-row scorecards with SHA-256 receipts |
| M3 | First proof: score a real open stack (Sigma out-of-the-box on a free SIEM) and publish the first honest headline number | **next** | first real scorecard next to the control rows |
| M4 | Audience: public GitHub repo + tagged release + CI badge + launch post | **repo live** (github.com/Dalfino/dwellbench, v0.1.0-alpha release, CI badge) - launch post pending | release + receipts in docs/EVIDENCE.md |
| M5 | v0.2.0: ship the declared stubs (multi-seed variance, bursty ensemble, syslog/OTLP, in-process sigma) | planned | changelog v0.2.0 |
| M6 | Community: external packs and scorecards accepted via the fidelity gate | later | leaderboard with non-owner rows |

## Publish (M4) - executed 2026-12-13 (repo: github.com/Dalfino/dwellbench)

```sh
cd dwellbench
git init -b main && git add -A && git commit -m "dwellbench v0.1.0-alpha"
gh repo create dwellbench --public --source . --push
git tag v0.1.0-alpha && git push origin v0.1.0-alpha
gh release create v0.1.0-alpha --title "v0.1.0-alpha" --notes "First public scaffold. See docs/EVIDENCE.md for receipts."
```

## Ideas checklist

### v0.2 stubs (declared in README - ship these first)

- [ ] Multi-seed variance: score N seeds, publish median + band on every row
- [ ] Bursty timing-ensemble member calibrated on published burst statistics
- [ ] Syslog (RFC 5424) and OpenTelemetry OTLP emitters
- [ ] `adapters/inproc_sigma.py` implementation (sigma-cli in-process)
- [ ] Re-basing rule for webhook alerts from `--speed` compressed runs

### Pack expansion

- [ ] Pack #2 from a second published intrusion (same anchor discipline)
- [ ] Pure-benign pack: zero attack events, the false-positive torture test
- [ ] Long-horizon pack: dwell measured in weeks, not days
- [ ] Pack variant tool: same anchors, different timing model seeds

### Adoption (from the report's ch10 plan)

- [ ] Launch post: "the do-nothing control beats your stack" - lead with the control-row numbers
- [ ] One-page factsheet with the two-clocks graphic for social
- [ ] Pitch rule-pack maintainers with the in-process adapter (zero infra for them)
- [ ] "Confess your late_by" framing: invite teams to publish their own scorecards
- [x] CI badge + fidelity-passing badge in the README

### Fidelity & reputation (ch11 discipline)

- [ ] Hard jsonschema gate in CI (currently optional dependency)
- [ ] Scorecard verifier: standalone script that recomputes receipts and says PASS/FORGED
- [ ] Variance disclosure column on the leaderboard (needs multi-seed first)
- [ ] Third-party pack review checklist for M6 acceptance

## What the bench deliberately does not chase

Prevention, proprietary stacks with unpublished internals, and any metric
that cannot be pinned to a receipt. Depth over breadth; the moat is the
fidelity gate, not feature count.
