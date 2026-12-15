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
alerts_total: 95
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 95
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
seed: 11
label: sigma-core-plus-plus
receipts:
  pack: openai-2026-07
  seed: 11
  stream_sha256: 4d4b32d64198b0d72863b21b40fc4d4ce7660f74b082dcb9309bf48e4b175adc
  alertlog_sha256: 1f29e66ba4cb65b8c1f7f0a9de2cee2508997cbb34c046f104242e63191b9488
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=platform
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: platform
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 11)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: infra-persistence (14/14)
- false positives: 95 benign joins (0 HIGH+, 0.0/day over 6.0d)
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

- stream sha256: `4d4b32d64198b0d72863b21b40fc4d4ce7660f74b082dcb9309bf48e4b175adc`
- alert log sha256: `1f29e66ba4cb65b8c1f7f0a9de2cee2508997cbb34c046f104242e63191b9488`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=platform`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
