# dwellbench v0.4.1-alpha - release notes

The tooling gets the same treatment it gives the packs: a hostile
review, with every finding fixed and pinned by a test.

## What is new

- **Red-team pass** (2026-12-16): eight findings from attacking the
  repo itself - pack-id and pack-content path traversal, an unbounded
  webhook body read, weak-salt acceptance in the H2 harness, an
  unenforced salt fingerprint, terminal-escape injection from card
  labels, parse bombs on the verifier, and CI running with default
  token permissions and tag-pinned actions. All fixed; the full table
  with severities is `docs/THREAT_MODEL.md` ("Red-team pass").
- **H2 salt contract enforced, not just documented**:
  `tools/heldout.py` refuses salt files under 32 bytes
  (`openssl rand -hex 32` is the recipe) and refuses to write a card
  whose fingerprint differs from the registered one
  (`docs/heldout-salt.fingerprint`). `DWB_HELDOUT_FP` moves the
  registry for tests and for operators who keep it outside the
  checkout.
- **SECURITY.md** now carries the hardening posture alongside the
  existing disclosure policy and secret-handling rules.
- **tests/test_redteam.py**: 28 adversarial tests; the suite stands at
  129 passed, 1 strict xfail.

## Upgrade notes

No pack, stream, scorecard or receipt changed: every published number
verifies byte-for-byte, as always. Run
`python tools/verify_published.py --runs runs` against any archive
made before this release - it still passes, which is the point.
