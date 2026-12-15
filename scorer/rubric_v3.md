# rubric_v3 - pricing analyst load

rubric_v2 prices three things: how fast you escalate (40), how quiet
you are on benign rows at HIGH+ (30), and how much of the attack
ladder you see (30). What it does NOT price is volume - the reference
defense scores 99 while paging about 23,000 times per seed, and the
AsiaCCS '24 analysis of MITRE's evaluations names exactly this hole
("false positive alarm volume" has no meter there, and none here at
v2). rubric_v3 adds two modifiers computed from the same receipt
chain. Nothing in v2 changes; v2 columns and verdicts stay exactly as
published. v3 is additive, monotone, and boring on purpose.

## Definitions (all from the receipt chain: labelled stream + alert log)

- `window_days`: stream window in days (`window_days` on the v2 card).
- `pages_total`: alerts with `severity >= HIGH` (the paging threshold),
  on any row.
- `pages_per_day` = `pages_total / window_days`.
- `pages_per_escalation` = `pages_total / 1` for a run whose defense
  escalated (one qualifying escalation closes the clock); undefined if
  the run never escalated.
- `fp_low_per_day`: alerts joined to benign rows with
  `severity < HIGH`, per day. v2's `fp_high_per_day` is the HIGH+ part
  of the same joins.

## The burden modifier B (0 .. -15)

An escalated run:

| pages_per_escalation | B |
|---|---|
| <= 100 | 0 |
| <= 1,000 | -5 |
| <= 10,000 | -10 |
| > 10,000 | -15 |

A run that never escalated (already scored 0 on latency):

| pages_per_day | B |
|---|---|
| <= 10 | 0 |
| <= 100 | -5 |
| > 100 | -15 |

Rationale: one analyst-worthy escalation that costs a hundred pages is
a good day; ten thousand pages per incident is a denial-of-service on
your own shift. The thresholds are round on purpose - this rubric is a
public contract, not a fitted model.

## The sub-HIGH modifier S (0 .. -5)

| fp_low_per_day | S |
|---|---|
| <= 10 | 0 |
| <= 50 | -2 |
| > 50 | -5 |

v2 ignores everything below HIGH on benign rows; triage still reads
those. Priced gently (max -5) because sub-HIGH noise is cheaper to
digest, but not free.

## The score

    score_v3 = max(0, score_v2 + B + S)

Verdicts stay v2 verdicts. `score_v3` ships as a new column
(`docs/leaderboard-v3.md`), computed from the frozen v0.3.0-alpha run
archive - the archive itself is not modified; the receipts format does
not change. Any defense can improve `score_v3` the honest ways: fewer
benign-row pages, fewer sub-HIGH pages, and escalations that land
early with a high-signal rule - the same ways a real SOC gets quieter.

## Worked examples (medians over seeds 3,7,11,23,42; computed in docs/leaderboard-v3.md)

- **The pack-informed reference defense on hf-2026-07** (v2 99):
  ~2,157 pages/day for exactly one escalation = 9,683 pages per
  escalation -> B -10; 892 LOW-MEDIUM benign pages/day -> S -5
  -> **score_v3 84**. Still first; no longer unpriced.
- **The pack-informed reference defense on openai-2026-07** (v2 76):
  97 pages per escalation -> B 0; 63 LOW-MEDIUM benign pages/day
  -> S -5 -> **score_v3 71**. High-signal detection keeps its price.
- **SigmaHQ core-plus-plus on hf-2026-07** (v2 34): 2,182 pages per
  escalation -> B -10; 193 LOW-MEDIUM benign pages/day -> S -5
  -> **score_v3 19**. Late AND loud is now priced twice.
- **A quiet burst control** (naive-volume-burst, v2 61): 15 pages per
  escalation -> B 0; no benign pages -> S 0 -> **score_v3 61**. v3
  does not punish a defense for being efficient.

v3 does not attempt to flip rankings - the best detector in the data
stays the best. It prices the bill that comes with the badge, which is
the meter both MITRE's evaluation and rubric_v2 left out.
