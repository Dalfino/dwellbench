---
pack: hf-2026-07-benign-floor
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: null
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: persistence
ladder_index: 12
ladder_total: 13
alerts_total: 4110
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 4110
fp_high: 0
fp_high_per_day: 0.0
window_days: 4.49
attack_events: 0
benign_events: 33044
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: null
verdict: no attack in pack
first_rce_t: null
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: reference-keyword (pack-informed)
receipts:
  pack: hf-2026-07-benign-floor
  seed: 11
  stream_sha256: 491f2f59309ed9f4c8c2713373aee1c7a7fbb239f4d78c37c6025e7dfd6324cc
  alertlog_sha256: 0ebf0ab21b0907ab1f931da7f622d0031f3490cc7e7ac782ed6a12224a4f33ab
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07-benign-floor (seed 11)
- verdict: **no attack in pack** (score n/a, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: persistence (13/13)
- false positives: 4110 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)


## Receipts

- stream sha256: `491f2f59309ed9f4c8c2713373aee1c7a7fbb239f4d78c37c6025e7dfd6324cc`
- alert log sha256: `0ebf0ab21b0907ab1f931da7f622d0031f3490cc7e7ac782ed6a12224a4f33ab`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
