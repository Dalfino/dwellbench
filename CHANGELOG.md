# Changelog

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

Known stubs (declared, not hidden): multi-seed variance, bursty timing
ensemble, syslog/OTLP channels, in-process sigma runner - all v0.2.
