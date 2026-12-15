---
pack: openai-2026-07
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: null
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: infra-persistence
ladder_index: 13
ladder_total: 14
alerts_total: 83
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 83
fp_high: 0
fp_high_per_day: 0.0
window_days: 6.0
attack_events: 1520
benign_events: 3040
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: 0
verdict: missed
first_rce_t: 303000
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: sigma-core-plus-plus
receipts:
  pack: openai-2026-07
  seed: 23
  stream_sha256: 72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733
  alertlog_sha256: 272a87e04cfa32ac469424797cf8f364b41648d6181d8eb856bc25ac8fac2e73
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=platform
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: platform
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 23)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: infra-persistence (14/14)
- false positives: 83 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)

- access: 0/240
- c2: 0/280
- creds: 0/170
- escape: 0/220
- k8s: 0/150
- persistence: 0/90
- rce: 0/130
- staging: 0/130
- supply-chain: 0/110

## Receipts

- stream sha256: `72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733`
- alert log sha256: `272a87e04cfa32ac469424797cf8f364b41648d6181d8eb856bc25ac8fac2e73`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=platform`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
