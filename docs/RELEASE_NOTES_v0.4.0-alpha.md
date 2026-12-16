# dwellbench v0.4.0-alpha - release notes

The bench learns to defend itself: the intake is hardened, the tests go
hostile, the gates move into CI, and the position gets receipts.

## What is new

- **Red-team pass** (2026-12-16): eight findings from a hostile review
  of the tooling itself, fixed and pinned by
  `tests/test_redteam.py` - pack-id and pack-content path traversal,
  an unbounded webhook body read, weak-salt acceptance in the H2
  harness, unenforced salt fingerprint, terminal-escape and parse-bomb
  guards, and CI token permissions with actions pinned by commit SHA.
  The full table lives in `docs/THREAT_MODEL.md`; the posture and the
  disclosure policy in `SECURITY.md`.
- **Replay guard** (opt-in, both ends): `adapters/webhook.py
  --tolerance SECONDS` refuses POSTs without a fresh `X-DWB-Timestamp`
  and bodies the receiver has seen before; every refusal is journaled
  with `"replayed": <reason>`. Senders opt in per POST with
  `adapters.webhook.signed_headers(..., timestamp=True)`. Default
  behavior is unchanged, so existing receipts and journals verify
  byte-for-byte.
- **Hostile-input stress tests** (`tests/test_stress.py`): nesting
  bombs, flood batches, forged signatures and wire rows no connector
  should send. They found and fixed two real robustness holes: a
  deeply-nested body could crash the receiver, and an empty JSON
  object could land a junk row in the alert log.
- **Scorer invariant, tested**: noise can never raise a score - 60 HIGH
  pages on benign rows strictly drop the reference defense's 99.
- **CI split**: `ci.yml` (suite + offline demo) and `fidelity.yml` -
  the 42-seed fidelity gate over all packs plus the leaderboard seeds
  on the timing variants, via `tools/fidelity_gate.py`. Badges in the
  README; Dependabot on.
- **Security documentation**: `SECURITY.md` (reporting, secret and
  token hygiene) and `docs/THREAT_MODEL.md` (assets, trust boundaries,
  priced attacks, declared limits).
- **Position with receipts**: `docs/RESEARCH_LANDSCAPE.md` (five
  sources opened and verified: the SACMAT'21 OpTC study; the AsiaCCS'24
  analysis that names the three meters MITRE's evaluations lack -
  false-positive volume, response time, raw data; the two July 2026
  intrusion disclosures the packs replay) and `docs/SWOT.md`.
- **Tools for participation**: `tools/submit.py` (bring your own
  defense in one command; run against the reference defense its card
  matches the published card field for field), shields-style SVG
  badges from the published cards, the benign-noise heatmap, and the
  leaderboard as one responsive HTML file.

## Tests

99 collected: 98 passed, 1 xfailed in 320 s on 2026-12-15. The xfail is
the pinned open question about the reference defense's mongo
allow-list rule (`tests/test_submit.py`); fixing it means re-scoring
the five reference cards.

## v0.3.0-alpha vs v0.4.0-alpha

`v0.3.0-alpha` is the scoreboard milestone: 210 receipted cards and the
run archive. `v0.4.0-alpha` changes the tooling and the docs, not the
published numbers - every v0.3.0-alpha card verifies unchanged.

## Verify

```sh
python -m pytest -q                                  # the suite
python tools/fidelity_gate.py --packs hf-2026-07 --seeds 1-42
tar -xf dwellbench-v0.3.0-alpha-runs.tar.xz && python tools/verify_published.py --runs runs
```
