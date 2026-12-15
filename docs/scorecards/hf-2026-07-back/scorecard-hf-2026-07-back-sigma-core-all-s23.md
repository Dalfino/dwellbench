---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 34253
escalation_precedes_first_rce: false
late_by_s: 28673
late_by_visible_s: null
detection_latency_s: 28673
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 584
alerts_unjoinable: 0
alerts_on_attack: 315
fp_on_benign: 269
fp_high: 269
fp_high_per_day: 59.91
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
behavior_coverage: 0.0112
score: 30
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: sigma-core
receipts:
  pack: hf-2026-07-back
  seed: 23
  stream_sha256: 1eb6bdef7ff5782a7bf55ab3c995091911f0afbbca953442852bb95d94efe3f8
  alertlog_sha256: a6f8c81bf1a058c9bf9ee91fc2c23348e29c164de9a91746acea88e300076b0b
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 23)
- verdict: **caught late** (score 30/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 7h 57m 53s | visible (clean-signal rule): never | any-severity detection: 7h 57m 53s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 269 benign joins (269 HIGH+, 59.91/day over 4.49d)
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

- stream sha256: `1eb6bdef7ff5782a7bf55ab3c995091911f0afbbca953442852bb95d94efe3f8`
- alert log sha256: `a6f8c81bf1a058c9bf9ee91fc2c23348e29c164de9a91746acea88e300076b0b`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
