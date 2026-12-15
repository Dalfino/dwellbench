---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 37451
escalation_precedes_first_rce: false
late_by_s: 31871
late_by_visible_s: null
detection_latency_s: 31871
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 529
alerts_unjoinable: 0
alerts_on_attack: 274
fp_on_benign: 255
fp_high: 255
fp_high_per_day: 56.79
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
behavior_coverage: 0.0114
score: 30
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: sigma-core
receipts:
  pack: hf-2026-07-back
  seed: 7
  stream_sha256: ad2ce9a7ddc5a040fa6a30018537f0356b4a56b18818838e6d80a99dfe20d09e
  alertlog_sha256: a7905fbe24523b94b8a3ff5d2de4055d368dbc7867d84b4b2bace9bff980fd76
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 7)
- verdict: **caught late** (score 30/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 8h 51m 11s | visible (clean-signal rule): never | any-severity detection: 8h 51m 11s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 255 benign joins (255 HIGH+, 56.79/day over 4.49d)
- behavior coverage: 1 behaviors alerted (1%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 274/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `ad2ce9a7ddc5a040fa6a30018537f0356b4a56b18818838e6d80a99dfe20d09e`
- alert log sha256: `a7905fbe24523b94b8a3ff5d2de4055d368dbc7867d84b4b2bace9bff980fd76`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
