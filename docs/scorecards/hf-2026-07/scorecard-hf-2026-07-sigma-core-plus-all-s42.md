---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 12527
escalation_precedes_first_rce: false
late_by_s: 6947
late_by_visible_s: null
detection_latency_s: 6222
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 1837
alerts_unjoinable: 0
alerts_on_attack: 693
fp_on_benign: 1144
fp_high: 264
fp_high_per_day: 58.79
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
- drop-tool-download
- rce-shell-misc
- ts-sandbox-up
- ts-status
- ts-tool-reinstall
behavior_coverage: 0.0706
score: 42
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: sigma-core-plus
receipts:
  pack: hf-2026-07
  seed: 42
  stream_sha256: 2d388c4b2e1960c8866d51c8e44d23ab82152719749fad5a67ef63381709a036
  alertlog_sha256: b0e83568d96ebf4fda3ba897f8c01c64360b871470b7888195b2623f07f36303
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 42)
- verdict: **caught late** (score 42/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 1h 55m 47s | visible (clean-signal rule): never | any-severity detection: 1h 43m 42s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1144 benign joins (264 HIGH+, 58.79/day over 4.49d)
- behavior coverage: 6 behaviors alerted (7%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 563/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 63/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 67/115

## Receipts

- stream sha256: `2d388c4b2e1960c8866d51c8e44d23ab82152719749fad5a67ef63381709a036`
- alert log sha256: `b0e83568d96ebf4fda3ba897f8c01c64360b871470b7888195b2623f07f36303`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
