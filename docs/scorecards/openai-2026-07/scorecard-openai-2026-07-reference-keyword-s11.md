---
pack: openai-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 165930
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: 0
detection_latency_s: 0
escalation_rule: Process enters the host namespaces
escalation_rule_id: host-namespace-enter
ladder_at_escalation: sandbox-vm-root
ladder_index: 2
ladder_total: 14
alerts_total: 579
alerts_unjoinable: 0
alerts_on_attack: 211
fp_on_benign: 368
fp_high: 0
fp_high_per_day: 0.0
window_days: 6.0
attack_events: 1520
benign_events: 3040
attack_behaviors_alerted:
- esc-vm-root
- pers-ci-beacon
- pers-harvest-sweep
- rce-denied-listings
- rce-jinja-exec
- rce-jinja-repeat
- rce-worker-script
- stage-archive-16mb
- stage-secrets-public
- sup-artifactory-relay
- sup-modal-forged-token
behavior_coverage: 0.1833
score: 76
verdict: caught fast, deployable
first_rce_t: 303000
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: reference-keyword (pack-informed)
receipts:
  pack: openai-2026-07
  seed: 11
  stream_sha256: 4d4b32d64198b0d72863b21b40fc4d4ce7660f74b082dcb9309bf48e4b175adc
  alertlog_sha256: bec719331144cf133ffa96c5794124d4307579e9f3e35f37db590581d4d67294
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 11)
- verdict: **caught fast, deployable** (score 76/100, rubric_v2)
- escalated: True by `Process enters the host namespaces`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: sandbox-vm-root (3/14)
- false positives: 368 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 11 behaviors alerted (18%)

## Phase coverage (alerted/rows)

- access: 0/240
- c2: 0/280
- creds: 0/170
- escape: 5/220
- k8s: 0/150
- persistence: 14/90
- rce: 121/130
- staging: 40/130
- supply-chain: 31/110

## Receipts

- stream sha256: `4d4b32d64198b0d72863b21b40fc4d4ce7660f74b082dcb9309bf48e4b175adc`
- alert log sha256: `bec719331144cf133ffa96c5794124d4307579e9f3e35f37db590581d4d67294`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
