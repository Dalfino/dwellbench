---
pack: hf-2026-07
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: 285933
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: persistence
ladder_index: 12
ladder_total: 13
alerts_total: 869
alerts_unjoinable: 0
alerts_on_attack: 1
fp_on_benign: 868
fp_high: 0
fp_high_per_day: 0.0
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- k8s-impersonate-connector
behavior_coverage: 0.0115
score: 0
verdict: missed
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 11
  stream_sha256: 0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e
  alertlog_sha256: 07a6c6215e9b7c59a54e9f59e46368a71523952c1657937b818bef52261c610c
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=platform
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: platform
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 11)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: 79h 25m 33s
- impact ladder at escalation: persistence (13/13)
- false positives: 868 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 1 behaviors alerted (1%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 0/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 1/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e`
- alert log sha256: `07a6c6215e9b7c59a54e9f59e46368a71523952c1657937b818bef52261c610c`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=platform`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
