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
alerts_total: 130
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 130
fp_high: 45
fp_high_per_day: 7.5
window_days: 6.0
attack_events: 1520
benign_events: 3040
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: 0
verdict: missed
first_rce_t: 303000
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: sigma-core-plus-plus
receipts:
  pack: openai-2026-07
  seed: 7
  stream_sha256: 57ee9a44829a2a4c77c9bf7a90c680508e050490084ab31bda5e39ba339d1682
  alertlog_sha256: 8f3be24b78b9e6d32a9d007fa390176ddf3bb5fc246b0bfc7b4036fc0dc1522a
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 7)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: infra-persistence (14/14)
- false positives: 130 benign joins (45 HIGH+, 7.5/day over 6.0d)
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

- stream sha256: `57ee9a44829a2a4c77c9bf7a90c680508e050490084ab31bda5e39ba339d1682`
- alert log sha256: `8f3be24b78b9e6d32a9d007fa390176ddf3bb5fc246b0bfc7b4036fc0dc1522a`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
