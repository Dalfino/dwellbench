---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 13700
escalation_precedes_first_rce: false
late_by_s: 8120
late_by_visible_s: null
detection_latency_s: 5323
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 1841
alerts_unjoinable: 0
alerts_on_attack: 693
fp_on_benign: 1148
fp_high: 280
fp_high_per_day: 62.36
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
- drop-tool-download
- k8s-impersonate-connector
- rce-shell-misc
- ts-sandbox-up
- ts-tool-reinstall
behavior_coverage: 0.069
score: 42
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: sigma-core-plus
receipts:
  pack: hf-2026-07
  seed: 11
  stream_sha256: 0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e
  alertlog_sha256: d2f955facda1c51ae33396e9068aca2cefd7aff5d27858bf16b37c645c214a62
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 11)
- verdict: **caught late** (score 42/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 2h 15m 20s | visible (clean-signal rule): never | any-severity detection: 1h 28m 43s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1148 benign joins (280 HIGH+, 62.36/day over 4.49d)
- behavior coverage: 6 behaviors alerted (7%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 593/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 1/87
- rce: 65/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 34/115

## Receipts

- stream sha256: `0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e`
- alert log sha256: `d2f955facda1c51ae33396e9068aca2cefd7aff5d27858bf16b37c645c214a62`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
