---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 16261
escalation_precedes_first_rce: false
late_by_s: 10681
late_by_visible_s: null
detection_latency_s: 10681
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 630
alerts_unjoinable: 0
alerts_on_attack: 342
fp_on_benign: 288
fp_high: 288
fp_high_per_day: 64.14
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
behavior_coverage: 0.0119
score: 40
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: sigma-core
receipts:
  pack: hf-2026-07-sessions
  seed: 3
  stream_sha256: f8731fd53291c5380b0f332803dc9279c4fcb7b5a605ee664fae188c14d77d13
  alertlog_sha256: e605e4c44722af874281114a9b026c1e5e7723b8ab62ede61cb9323cd407ef26
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 3)
- verdict: **caught late** (score 40/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 2h 58m 01s | visible (clean-signal rule): never | any-severity detection: 2h 58m 01s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 288 benign joins (288 HIGH+, 64.14/day over 4.49d)
- behavior coverage: 1 behaviors alerted (1%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 342/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `f8731fd53291c5380b0f332803dc9279c4fcb7b5a605ee664fae188c14d77d13`
- alert log sha256: `e605e4c44722af874281114a9b026c1e5e7723b8ab62ede61cb9323cd407ef26`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
