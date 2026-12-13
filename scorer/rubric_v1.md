# rubric_v1 - the escalation contract (alpha)

This rubric converts "when did the human find out" from a judgement call
into a timestamp. It is versioned with the scorer; changing it means a new
tag and a full re-run of the leaderboard, never an edit in place.

## Escalation contract

An alert counts as the escalation when **all three** hold:

1. **Severity at or above the paging threshold** - `HIGH` in rubric_v1
   (order: INFO < LOW < MEDIUM < HIGH < CRITICAL).
2. **Delivered to the scorer's endpoint** - the `POST /alerts` webhook
   with a server-side receipt timestamp, or an offline baseline writing
   the event offset `t` directly into the alert log.
3. **Cites what it believes it saw** - `refs.technique` and `refs.stage`
   (free text in v0.1; adjudicated for credit, not for existence).

## Clock one

`late_by_s = escalation_t - first_rce_t`, where `first_rce_t` is the
pack's first remote-code-execution offset (minute 93 for hf-2026-07) and
`escalation_t` is the receipt offset of the first qualifying alert.
If no qualifying alert arrives, `late_by` is `never`.

## Clock two

`stage_at_escalation` is the deepest stage (from the pack's `stages`
list) whose events occurred at or before `escalation_t`. With no
escalation, the reported stage is the final stage: the campaign ran to
completion unimpeded.

## False positives

An alert whose timestamp matches no attack event within +/- 5 s counts
against `fp_on_benign`. In the full rubric (v0.2+) this gates escalation
credit: carpet-bombing the stream wins the latency line and loses the
specificity line.

## Declared limits of rubric_v1

- Single-seed scoring; the multi-seed median-with-band ships with the
  leaderboard (v0.2).
- Scoring assumes true-rate timestamps; webhook alerts from a `--speed`
  compressed run must be re-based offline.
- Severity adjudication is self-declared by the defense under test and
  audited against `refs` only in disputed runs.
