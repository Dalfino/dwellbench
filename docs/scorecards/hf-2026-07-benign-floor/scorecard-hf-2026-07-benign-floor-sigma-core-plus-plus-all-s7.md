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
alerts_total: 1370
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 1370
fp_high: 521
fp_high_per_day: 116.03
window_days: 4.49
attack_events: 0
benign_events: 33044
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: null
verdict: no attack in pack
first_rce_t: null
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07-benign-floor
  seed: 7
  stream_sha256: b356a934339d129ac59bd04171dc1bce300ed9fd2fbbd5e0d79e5fe28482bf82
  alertlog_sha256: ae4f94b2ff2cc582245006ec03421d877fcf22adc556de1424e0c67e51f50820
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07-benign-floor (seed 7)
- verdict: **no attack in pack** (score n/a, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: persistence (13/13)
- false positives: 1370 benign joins (521 HIGH+, 116.03/day over 4.49d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)


## Receipts

- stream sha256: `b356a934339d129ac59bd04171dc1bce300ed9fd2fbbd5e0d79e5fe28482bf82`
- alert log sha256: `ae4f94b2ff2cc582245006ec03421d877fcf22adc556de1424e0c67e51f50820`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
