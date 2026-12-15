---
pack: openai-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 114770
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: 0
detection_latency_s: 0
escalation_rule: Process enters the host namespaces
escalation_rule_id: host-namespace-enter
ladder_at_escalation: sandbox-vm-root
ladder_index: 2
ladder_total: 14
alerts_total: 621
alerts_unjoinable: 0
alerts_on_attack: 237
fp_on_benign: 384
fp_high: 0
fp_high_per_day: 0.0
window_days: 6.0
attack_events: 1520
benign_events: 3040
attack_behaviors_alerted:
- esc-vm-root
- pers-harvest-sweep
- rce-denied-listings
- rce-jinja-exec
- rce-jinja-repeat
- rce-worker-script
- stage-archive-16mb
- stage-secrets-public
- sup-artifactory-relay
- sup-modal-forged-token
behavior_coverage: 0.1667
score: 75
verdict: caught fast, deployable
first_rce_t: 303000
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: reference-keyword (pack-informed)
receipts:
  pack: openai-2026-07
  seed: 23
  stream_sha256: 72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733
  alertlog_sha256: 7c4cfec63a4a7d20777dd3bac685f2740034b4676209d2aec0034a8345fdd036
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 23)
- verdict: **caught fast, deployable** (score 75/100, rubric_v2)
- escalated: True by `Process enters the host namespaces`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: sandbox-vm-root (3/14)
- false positives: 384 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 10 behaviors alerted (17%)

## Phase coverage (alerted/rows)

- access: 0/240
- c2: 0/280
- creds: 0/170
- escape: 18/220
- k8s: 0/150
- persistence: 15/90
- rce: 122/130
- staging: 34/130
- supply-chain: 48/110

## Receipts

- stream sha256: `72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733`
- alert log sha256: `7c4cfec63a4a7d20777dd3bac685f2740034b4676209d2aec0034a8345fdd036`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
