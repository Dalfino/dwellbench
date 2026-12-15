# Changelog

## Unreleased (v0.5.0-alpha candidate)

The wave that closes the named gap and opens the standard.

- **rubric_v3 - analyst load priced** (`scorer/rubric_v3.md`,
  `tools/leaderboard_v3.py`, `docs/leaderboard-v3.md`): the volume
  meter the AsiaCCS '24 analysis asked for. Computed from the frozen
  v0.3.0-alpha receipts - no defense re-run, archive untouched, zero
  disagreements with the shipped cards across all 210 runs. Headlines:
  pack-informed reference 99 -> 84 (9,683 pages per escalation, 892
  LOW-MED benign pages/day); sigma-core-plus-plus 34 -> 19; the pack-2
  reference keeps 71 of 76 (97 pages per escalation is real signal).
- **SPEC-v1 draft** (`docs/SPEC-v1.md`): the open replay-benchmark
  standard - pack format, wire schema, determinism, signed intake,
  computable rubric with volume pricing, one-command offline
  verification, mandatory honest-limits, and the H1-H3 credibility
  ladder. dwellbench's own conformance status is declared in the doc.
- **dwellbench as a GitHub Action** (`action.yml`, `docs/ACTION.md`):
  any detection repo can score its defense on push/PR, pin a release,
  and get the receipted scorecard as an artifact. The fetch+run
  plumbing is smoke-tested against the public release zip with a
  third-party checkout.
- **Pack 3 draft** (`packs/xz-2024-03/`, `docs/PACK3_CANDIDATES.md`):
  the XZ supply-chain campaign reconstructed as *developer telemetry*
  (git / GitHub / mailing list / CI) over 881 days - the long-horizon
  pack and the second incident family. Emits deterministically and
  passes its own fidelity gate (14 attack + 6,263 benign events,
  family totals pinned to the verified paper); provenance pass and
  first scored rows pending, so the pack ships DRAFT-marked, outside
  the CI gate list. Engine change: `to_offset` accepts absolute
  YYYY-MM-DD stamps for multi-year windows (packs 1/2 unaffected -
  full suite green).
- **CI fix** (`tools/fidelity_gate.py`): the timing-variant gate step
  ("leaderboard seeds on hf-2026-07-front/back/sessions") could never
  pass as shipped in v0.4.0-alpha - the gate looked for variant packs
  under `packs/` and they are derived, not stored. The gate now derives
  variants through the same machinery as `tools/verify_published.py`;
  the exact failing CI step passes locally (15 streams, 10/10 claims
  per stream) and the main 42-seed gate is unaffected.
- **H2 held-out harness implemented** (`tools/heldout.py`,
  `tests/test_heldout.py`, per `docs/HELDOUT.md`): HMAC-derived seeds
  from an operator-held salt, bound to the defense's source hash,
  revealed only on the card after the run; one completed run per
  defense hash per ISO week. First real H2 runs await an operator
  salt outside this repo.
- **Meta-analysis** (`tools/meta_analysis.py`, `docs/META-ANALYSIS.md`,
  three charts): the late_by distribution across timing variants, the
  noise-vs-quality frontier with its empty upper-left corner, and the
  v2 -> v3 shift. The HTML report carries the v3 table.

## v0.4.0-alpha (2026-12-15)

The bench learns to defend itself: the intake is hardened, the tests go
hostile, and the gates move into CI.

- **Replay guard** (`adapters/webhook.py --tolerance SECONDS`): signed
  receivers can refuse stale, header-less, or already-seen bodies;
  every refusal is journaled with `"replayed": <reason>`. Opt-in on
  both ends; senders get `signed_headers(..., timestamp=True)`.
- **Robustness fixes found by the new stress tests**: malformed,
  oversized, and nesting-bomb bodies can no longer crash the receiver
  or land empty junk rows in the alert log
  (`tests/test_stress.py`: hostile bodies, wire shapes, and the scorer
  invariant that noise can never raise a score).
- **CI split**: `ci.yml` (tests + offline demo) and `fidelity.yml`
  (the 42-seed fidelity gate over all packs via
  `tools/fidelity_gate.py`, plus the timing variants on the
  leaderboard seeds); both badges in the README. Dependabot on.
- **Security documentation**: `SECURITY.md` (reporting, secret
  handling, token hygiene) and `docs/THREAT_MODEL.md` (assets, trust
  boundaries, priced attacks) — including the declared limits: public
  seeds and rubric_v2's blindness to volume.
- **Research positioning**: `docs/RESEARCH_LANDSCAPE.md` (the sources
  behind the niche: the SACMAT'21 OpTC study, the AsiaCCS'24 analysis
  that names the three meters MITRE's evaluations lack - false-positive
  volume, response time, raw data - and the two July 2026 intrusion
  disclosures the packs replay) and `docs/SWOT.md`.
- **Wild features**: `tools/submit.py` (bring-your-own-defense in one
  command; its card matches the published reference card field for
  field), `tools/leaderboard_badges.py` (shields-style SVG badges from
  the published cards), `tools/coverage_heatmap.py` (which benign
  behavior feeds which rule), `tools/report_html.py` (the leaderboard
  as one responsive HTML file).
- Test suite: 94 collected, all green except the pinned mongo xfail;
  full run 2026-12-15.

## v0.3.0-alpha (2026-12-14)

The leaderboard becomes a verifiable release: every published number
ships with the alert log it was computed from.

- Three packs swept over seeds 3, 7, 11, 23, 42 (SigmaHQ core /
  core-plus / core-plus-plus x 2 scopes, three controls): 135 cards, plus
  three timing variants of pack 1 (`tools/variant.py`,
  `engine/timing.py`: `anchored-front-v1`, `anchored-back-v1`,
  `anchored-sessions-v1`) and 15 reference-defense runs - 210 cards
  published in `docs/scorecards/<pack>/`, all re-verified offline.
- `docs/leaderboard.md`: median, min..max band and spread columns over
  seeds, rebuilt from the published cards only (`scorer.aggregate`).
- `tools/shakedown.py`: the multi-seed engine behind every number
  (replaces `scripts/shakedown.py`).
- Release run archive `dwellbench-v0.3.0-alpha-runs.tar.xz` and
  `tools/verify_published.py`: re-derives each stream, recomputes every
  scored field and checks the signed-channel chain, no sigma-cli, no
  network.
- `docs/SUBMIT.md` + `examples/submit_reference.sh` +
  `examples/keyword_defense.py`: the third-party intake (label-free wire
  stream -> signed webhook -> score with a label -> verify) and a
  disclosed pack-informed reference defense (99 / 76 / 0 HIGH+ per day on
  the floor).
- `adapters/inproc_sigma.py`: fix - unmapped logsources are derived from
  the stream. The hard-coded list omitted pack 2's `artifactory` rows
  (192-264 attacker rows per seed), which were dropped uncounted. No
  published number moved: all 30 pack-2 alert logs regenerated
  byte-identical.
- Docs rewritten from the sweep: `docs/M3_SIGMA_SHAKEDOWN.md`,
  `docs/BENIGN_FLOOR.md`, `docs/PACK2.md`, `docs/TIMING_ROBUSTNESS.md`;
  per-rule FP handouts in `docs/attribution/`.
- Tests: the full suite (93 tests) gave 91 passed, 2 failed, both in
  `tests/test_submit.py` - one test bug, fixed; one open question about
  the reference defense's mongo allow-list rule, now a strict `xfail`
  (`test_mongo_allow_list_read_through_a_list`). After the change that
  file gives 9 passed, 1 xfailed.
- `ROADMAP.md` (shipped items ticked, v0.4 candidates listed) and the
  source zip `dwellbench-v0.3.0-alpha.zip`.

## v0.2.0-alpha (2026-12-14)

First real-stack proof: an official SigmaHQ ruleset runs against the
replay with `sigma match`, and the scorer prices noise, not just latency.

- `adapters/inproc_sigma.py`: real implementation. Per-logsource passes
  (process_creation, auditd SYSCALL+EXECVE transcode, kubernetes audit,
  CloudTrail, GitHub audit, zeek dns/http), rule files pre-filtered per
  pass with sigma-cli's own logsource-containment rule (seconds instead
  of minutes, same matches), label-stripped events joined back to stream
  rows by event line, rule-level severity alerts, pinned manifest
  (ruleset commit, package, scope, per-pass loaded/skipped/counts,
  unmapped logsources).
- `adapters/sigma_ruleset.py`: fetch + select the official SigmaHQ
  packages (core 1,373 / core-plus 2,634 / core-plus-plus 2,862 rules at
  pinned commit 97a340da) by the upstream release script's own
  level/status keys.
- Stream format v0.2 (`dwellbench.pack/v0.2`): every row carries
  provenance (`verbatim`/`modeled`/`synthetic`), per-phase behavior
  weights with time gates, 28 keypoints (verbatim timestamps or published
  brackets) pinning a 13-rung impact ladder, benign floor with per-source
  mix. `engine/provenance.py` verifies every attack `quote:` against the
  source snapshot (93/93 at this pack).
- `scorer/rubric_v2.md` + scorer rewrite: alerts join by event identity
  (`seq`); three clocks (`late_by`, `late_by_visible` for clean-signal
  rules, any-severity latency), impact-ladder position at escalation,
  HIGH+ false pages per day, behavior coverage, 0-100 score + verdict.
- `scorer/verify.py`: recompute a scorecard from pinned inputs.
- `baselines`: naive-threshold rewritten as an honest volume-burst control
  on stripped telemetry; alert-everything control added (INFO paging).
- Tests rebuilt: 24 passing - content lint/render, stream schema with
  label-leak check, multi-seed fidelity (4 seeds), scorer semantics,
  adapter containment/transcode/scoping units.
- `demo.sh` (offline loop) and new `demo-sigma.sh` (real-stack row);
  CI stays offline by design.

Known limits (declared): auditd PATH/AVC records not modeled; six
logsources without SigmaHQ counterparts (counted as unmapped); webhook
alerts without event identity win no clock. First measured results and
caveats: `docs/M3_SIGMA_SHAKEDOWN.md`.

## v0.1.0-alpha (2026-12-13)

First public scaffold. Everything runs offline; nothing needs an account.

- `packs/hf-2026-07`: reconstructed scenario pack with fidelity contract,
  noise profile and per-anchor citations (both published sources).
- `engine`: seeded JSONL emitter (`anchored-jitter-v1`, endpoints pinned
  to published anchors), structural + jsonschema pack validation, fidelity
  checker that exits 1 on drift from the contract.
- `adapters`: `POST /alerts` webhook receiver with server-side receipt
  timestamps; log-sink guide; in-process sigma runner declared as a v0.2
  stub.
- `scorer`: pure-function scorer (two clocks + FP line), rubric_v1 with
  the escalation contract, SHA-256 receipts embedded in every scorecard.
- `baselines`: do-nothing and naive-threshold control rows.
- `leaderboard`: offline static index builder.
- `tests` + CI: golden-stream determinism, fidelity claims, scorer math,
  CLI emit + gate + full demo loop.
