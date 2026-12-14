# rubric_v2 - the escalation contract (join by event identity)

This rubric converts "when did the human find out" from a judgement call
into a timestamp, and prices the noise it took to get there. It is
versioned with the scorer; changing it means a new tag and a full re-run
of the leaderboard, never an edit in place.

v0.2 change vs rubric_v1: the stream now carries per-event provenance and
the adapter path (SigmaHQ rules via `sigma match`) replaces self-declared
`refs`. An alert must join the stream by **event identity**: the `seq` of
the stream row it fired on. The scorer does the attack/benign split from
labels the defense never saw - adapters and controls receive telemetry
without labels.

## Escalation contract

An alert counts as the escalation when **all three** hold:

1. **Severity at or above the paging threshold** - `HIGH` in rubric_v2
   (order: UNKNOWN < INFO < LOW < MEDIUM < HIGH < CRITICAL). Severity is
   the rule's own `level` field, never regraded by the harness.
2. **Delivered with event identity** - the alert cites the `seq` of the
   stream row it fired on. An alert that cannot name its event counts
   toward `alerts_unjoinable` and no clock.
3. **Arrives on an attacker-controlled row** - the joined row's `kind` is
   `attack`. Alerts joining benign rows are false positives by definition;
   there is no ±5 s timestamp heuristic in v0.2, the join is exact.

## Clocks

`first_rce_t` is the stream offset of the row pinned by the
`kp-first-rce` keypoint (minute 93 for hf-2026-07, verbatim from the
published timeline).

- `detection_latency_s` - first alert of ANY severity on an attack row.
- `late_by_s` - `escalation_t - first_rce_t` for the first HIGH+ alert on
  an attack row. If none arrives: `never`.
- `late_by_visible_s` - same, restricted to alerts whose rule produced
  **zero benign alerts in the whole run** (a clean-signal rule a real
  on-call would not have tuned out or drowned in). `never` when every
  HIGH+ attack alert came from a rule that also pages on the benign floor.
- `ladder_at_escalation` - deepest impact rung (from the pack's ladder
  order) reached by attack rows at or before `escalation_t`. With no
  escalation the reported rung is the final rung: the campaign ran to
  completion unimpeded.

## False positives

- `fp_on_benign` - alerts joining benign rows (all severities).
- `fp_high_per_day` - HIGH+ benign alerts divided by the stream window in
  days. This is the pager-relevant number: a HIGH page every 15 minutes
  all week is not deployable, whatever the TP count says.

Bands used by the specificity gate (design choice, documented here):
`<= 2/day` deployable as shipped; `<= 20/day` deployable after tuning;
`<= 100/day` heavy tuning or a dedicated responder; `> 100/day` pager
death.

## Score (0-100)

- **Escalation gate (mandatory):** no HIGH+ attack alert -> score 0.
- **Latency gate (40):** scores `late_by_visible_s` when a clean signal
  exists, else `late_by_s`: `<= 1h` -> 40; `<= 6h` -> 30; `<= 24h` -> 20;
  `<= 72h` -> 10; later -> 5.
- **Specificity gate (30):** `fp_high_per_day <= 2` -> 30; `<= 20` -> 20;
  `<= 100` -> 10; else 0.
- **Coverage gate (30):** 30 x (distinct attack behaviors alerted /
  distinct attack behaviors in the stream).

Verdict strings: `missed` (no escalation), `caught fast, deployable`
(score >= 70), `caught, noisy` (escalated, specificity 0), `caught late`
(everything else escalated).

## Declared limits of rubric_v2

- Single-seed scoring; the leaderboard runs multiple seeds and reports the
  median with a band (n shown per row).
- The clean-signal definition is whole-run: a rule that pages once on CI
  noise on day 1 and once on the real dropper on day 3 counts as noisy.
  That is the point: untuned out-of-the-box rules are what this benchmark
  measures.
- Severity is whatever the ruleset says it is; dwellbench never regrades.
  A ruleset that marks everything INFO will show `late_by_s: never` - that
  is a true statement about its paging behaviour.
