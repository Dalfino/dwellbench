# Held-out evaluation: the H2/H3 harness design

SPEC-v1 (`docs/SPEC-v1.md`) defines rung H1 (all seeds public - a
self-run card is a claim with evidence) and rungs H2/H3 (operator-run
evaluation on seeds the submitter could not tune on). This document is
the design for `tools/heldout.py`, the harness that makes H2 real.
It is deliberately written before it is built: the salt protocol is
the kind of thing that must be right the first time.

## Why the public leaderboard is not enough

The packs and the leaderboard seeds (3, 7, 11, 23, 42) are public. A
defense can be tuned until it looks perfect on exactly those streams -
the scorecard would still be true, but it would be true only there.
rubric_v3 prices the noise bill but cannot price *tuning*. Only
secrets the submitter did not have can do that.

## The salt protocol (H2)

1. The operator generates one long-term salt:
   `openssl rand -hex 32`, stored **outside** the repo (vault, private
   gist, offline). The repo carries only its fingerprint
   (`sha256(salt)[:16]`) so the public can verify which salt was used.
2. For a submission, the operator derives the seeds:

       seed_i = int(HMAC-SHA256(salt, defense_hash + ":" + pack + ":"
                                + iso_week)[:8], 16) mod 2**31

   where `defense_hash = sha256(defense_source_bytes)`. Properties:
   - the submitter cannot predict the seeds before their defense's
     bytes are fixed and submitted;
   - the seeds are bound to the exact defense bytes - editing the
     defense re-rolls the seeds, so "seed shopping" by version
     ping-pong is expensive;
   - the ISO-week bucket rotates the streams weekly, so a defense is
     re-proven on fresh material as long as it stays on the board.
3. Seeds are revealed **after** the run, on the card, together with
   the salt fingerprint and the defense hash. Anyone can later verify
   the derivation given the salt (which the operator commits to
   releasing if the salt is ever retired).

## The run (H2)

```
python tools/heldout.py run --defense pkg.mod:evaluate \
    --pack openai-2026-07 --week 2026-W51 \
    --salt-file ~/.dwb-salt --out runs/heldout/<hash8>
```

The harness: derives seeds, starts a signed receiver on the operator's
clock (replay guard on), runs the defense against the wire streams
with the same intake as a normal submission, scores with a label,
marks the card `evaluation_rung: H2`, and writes the journal. Nothing
in the scoring path changes - only the seed provenance and the rung.

## The stronger run (H3)

Same, plus the operator runs the defense inside their own harness
(process isolation, no source access by the defense beyond the wire
files, resource caps) and publishes the full journal + receipts. The
card carries `evaluation_rung: H3` and a link to the journal.

## Anti-gaming rules

- One H2 run per `defense_hash` per ISO week (the harness logs the
  hash); re-runs within a week are refused.
- The defense bytes are hashed as submitted; the published card links
  the hash. If the defense later changes, it is a new defense.
- The operator's own reference rows are run under the same protocol,
  on the same week bucket - no exceptions, or the rung means nothing.
- What remains out of scope, declared: operator integrity itself (the
  salt must actually be secret), and side channels a determined
  submitter might probe (timing of the weekly rotation is public by
  design).

## Operator salt (registered 2026-12-15)

An operator salt has been generated (openssl rand -hex 32) and is held
OUTSIDE this repository; the repo records only its SHA-256 fingerprint:

    salt fingerprint: fe032df21ec8ac61

The fingerprint lets a stranger verify a card claims the same salt,
without revealing the seeds before they are derived. First H2 runs can
now be produced with tools/heldout.py. Since the hardening pass
(2026-12-16) the harness enforces both sides of this contract itself:
`load_salt` refuses salt files under 32 bytes, and `check_fingerprint`
refuses to write a card whose fingerprint differs from the registered
one in `docs/heldout-salt.fingerprint`.

## First H2 runs (2026-W51, completed)

Two cards, salt fe032df21ec8ac61, seeds derived as
HMAC(salt, defense_hash:pack:week) and revealed only after the run:

| card | defense (hash) | pack | seeds | scores |
|---|---|---|---|---|
| [heldout-660a73a0-xz-2024-03](scorecards/heldout-660a73a0-xz-2024-03-2026-W51.json) | contributor-analytics (660a73a0) | xz-2024-03 | 57126234, 1376262226, 1044311722 | **84, 84, 84** |
| [heldout-f72b6d97-hf-2026-07](scorecards/heldout-f72b6d97-hf-2026-07-2026-W51.json) | pack-informed keyword (f72b6d97) | hf-2026-07 | 530148404, 1201538769, 114569980 | **99, 98, 99** |

Both defenses were tuned/smoked on other seeds; these three came from
the operator salt. The contributor-analytics defense holds its mean
(83.8 on the leaderboard seeds -> 84 on held-out seeds); the keyword
reference holds 98-99. Limits (also printed on each card): operator-run
on the operator's machine - prices tuning, not collusion.

## Status

Implemented (v0.5 wave): `tools/heldout.py` with `run` - HMAC seed
derivation, defense-hash binding, salt fingerprint on the card, seeds
revealed after the run, one COMPLETED run per defense hash per week
(a crashed run does not burn the slot), journal + H2-marked card.
Tested in `tests/test_heldout.py` (derivation recomputed independently
in the test, refusal enforced, weekly rotation proven). Still open:
the operator runbook page and the leaderboard `rung` column.
