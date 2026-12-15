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
alerts_total: 1399
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 1399
fp_high: 519
fp_high_per_day: 115.58
window_days: 4.49
attack_events: 0
benign_events: 33044
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: null
verdict: no attack in pack
first_rce_t: null
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07-benign-floor
  seed: 42
  stream_sha256: d2e9b0e4097abb22bd24230c84db0449ec6e2ee2fb87a9455ccf53012d76e791
  alertlog_sha256: 460eada1f1a15f22da596e7462dbdce76e078e25531b2de2512027a38fb4e93c
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07-benign-floor (seed 42)
- verdict: **no attack in pack** (score n/a, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: persistence (13/13)
- false positives: 1399 benign joins (519 HIGH+, 115.58/day over 4.49d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)


## Receipts

- stream sha256: `d2e9b0e4097abb22bd24230c84db0449ec6e2ee2fb87a9455ccf53012d76e791`
- alert log sha256: `460eada1f1a15f22da596e7462dbdce76e078e25531b2de2512027a38fb4e93c`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
