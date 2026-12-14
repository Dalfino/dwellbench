# Changelog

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
