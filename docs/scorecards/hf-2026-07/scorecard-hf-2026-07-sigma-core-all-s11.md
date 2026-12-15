---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 13700
escalation_precedes_first_rce: false
late_by_s: 8120
late_by_visible_s: null
detection_latency_s: 8120
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 595
alerts_unjoinable: 0
alerts_on_attack: 315
fp_on_benign: 280
fp_high: 280
fp_high_per_day: 62.36
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
behavior_coverage: 0.0115
score: 40
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: sigma-core
receipts:
  pack: hf-2026-07
  seed: 11
  stream_sha256: 0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e
  alertlog_sha256: dc939f80d500f3628236bcd96700177648f490b4916a87a075adfeee250511a0
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 11)
- verdict: **caught late** (score 40/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 2h 15m 20s | visible (clean-signal rule): never | any-severity detection: 2h 15m 20s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 280 benign joins (280 HIGH+, 62.36/day over 4.49d)
- behavior coverage: 1 behaviors alerted (1%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 315/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e`
- alert log sha256: `dc939f80d500f3628236bcd96700177648f490b4916a87a075adfeee250511a0`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
