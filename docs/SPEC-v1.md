# SPEC-v1: the open machine-speed replay benchmark standard

Status: **draft RFC** - dwellbench implements every conformance level
below and ships its own packs, scorer and receipts as the reference
implementation. The goal is boring: if a second bench anywhere wants
to claim "machine-speed replay, receipted", it should be able to say
so in this vocabulary, and third parties should be able to check that
claim with a script instead of trust.

Versioning: SPEC-v1 is frozen once three independent implementations
pass conformance. Additive changes bump the minor (`v1.1`); anything
that breaks old receipts bumps the major.

## 0. Vocabulary

- **Pack**: a versioned directory describing one reconstructed
  intrusion: scenario, timing model, fidelity claims, and labelled
  event templates.
- **Stream**: the emitted, labelled telemetry for one pack at one
  seed. Deterministic: same pack + seed + emitter = same bytes.
- **Wire stream**: the stream minus every label (`kind`, `phase`,
  `behavior`, `t`). This is all a defense ever sees.
- **Defense**: any callable that consumes wire rows and emits alerts.
- **Receipt chain**: the hash-pinned evidence that turns a scorecard
  from a claim into a checkable artifact.
- **Clock**: the authoritative timeline (the receiver's, not the
  defense's).

## 1. Pack format (conformance level P1)

A conforming pack ships, at minimum:

1. `scenario.yaml`: sites, logsource families, event templates, and
   the attack ladder (stages with anchor events).
2. `fidelity.yaml`: **claims** - checkable statements about the
   emitted stream (counts per behavior, per stage, per logsource;
   ordering constraints; window length). Claims are code-evaluated
   predicates, not prose.
3. **Provenance**: every fact that came from a published source is
   quoted verbatim with the source URL and access date; a provenance
   tool re-fetches and re-verifies the quotes.
4. `LICENSE` and a safety note: the pack is reconstruction, ships no
   exploit code, and targets no real system.

Level P2 adds: a benign-floor pack or equivalent noise corpus, and
timing variants derived from the same scenario (the same facts on
other cadences).

## 2. Stream and wire format (S1)

JSONL; one row per event; timestamped inside the pack window; the
labelled stream carries exactly the fields the pack declares. The wire
stream carries exactly and only:

    ts, seq, site, logsource, body

A conformance test MUST assert the wire stream contains no substring
of any label field, for every row (the "label-leak lint").

## 3. Determinism (D1)

Same pack, seed, and emitter version -> byte-identical stream
(SHA-256). The seed list used for published numbers MUST be public and
fixed; a bench MAY additionally run maintainer-held seeds (H2 below).

## 4. Defense intake and clocks (I1)

1. The defense is scored only on what a connector would deliver: the
   wire stream, at true wall-clock rate (or a declared replay factor).
2. Alert timestamps are stamped by the **receiver** at arrival; the
   defense cannot backdate.
3. A signed mode MUST exist: per-request HMAC over the raw body,
   journal of every POST (accepted or refused) with per-alert digests.
   Replay protection (timestamp freshness + seen-body memory) is
   OPTIONAL (I2) but MUST be journaled when active.
4. The scored clocks: `late_by` (first qualifying escalation minus the
   anchor), `detection_latency` (any-severity), and a declared
   "visible" variant for defenses quiet on the benign floor.

## 5. Scoring contract (C1)

A conforming scorer publishes:

1. The rubric as a versioned document (`rubric_vN.md`) whose every
   gate is computable from the receipt chain.
2. Scorecards as data (machine-readable) + rendered markdown, carrying
   at minimum: escalated, the clocks, false positives on benign rows
   at and below the paging threshold, behavior coverage, score,
   verdict, and the receipts block.
3. **Volume pricing** (C2): a modifier or column that prices total
   alert volume per escalation - a score that ignores how many pages
   an escalation cost is not conforming to C2.
4. No gate may be secretly disabled: the rubric hash is pinned on the
   card.

## 6. Receipt chain and offline verification (R1)

Every published number ships with, and is checkable by:

1. stream SHA-256 (re-derivable from the pack),
2. alert-log SHA-256,
3. rubric version + hash,
4. adapter manifest: ruleset commit, tool versions, per-pass rule
   files and counts,
5. the signed-intake journal when a webhook was used.

A verifier MUST re-derive the stream from the pack, recompute every
scored field, and compare - **without network access and without
re-running the defense**. Conformance R2 adds: the verifier runs on
the published archive as a single command any third party can execute.

## 7. Honest limits (L1 - mandatory)

A conforming bench publishes its limits next to its numbers: label
visibility on self-run cards (public seeds), what the rubric does not
price, timing-model assumptions, missing telemetry families, and the
provenance boundary between quoted fact and modeled detail. A bench
without a limits section is not conforming, whatever it scores.

## 8. Held-out evaluation (H1/H2 - the credibility ladder)

- H1: all seeds public; third-party cards are claims with evidence.
- H2: the operator runs some seeds from a salted or held set the
  submitter cannot tune on; those cards are marked operator-run.
- H3: the operator runs the intake end-to-end on their own clock and
  publishes the journal.

## 9. Conformance levels summary

| Level | Meaning |
|---|---|
| P1/P2 | pack format (+ noise corpus, variants) |
| S1 | wire format + label-leak lint |
| D1 | deterministic streams, public seed list |
| I1/I2 | signed intake, receiver clocks (+ replay guard) |
| C1/C2 | computable rubric, volume pricing |
| R1/R2 | receipt chain, one-command offline verification |
| L1 | published honest limits |
| H1-H3 | evaluation credibility ladder |

dwellbench's reference implementation status at time of writing: P2,
S1, D1, I1+I2, C1, **C2 (rubric_v3, additive)**, R2, L1, H1.
