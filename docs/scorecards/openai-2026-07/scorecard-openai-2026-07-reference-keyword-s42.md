---
pack: openai-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 89678
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: 0
detection_latency_s: 0
escalation_rule: Process enters the host namespaces
escalation_rule_id: host-namespace-enter
ladder_at_escalation: sandbox-vm-root
ladder_index: 2
ladder_total: 14
alerts_total: 618
alerts_unjoinable: 0
alerts_on_attack: 242
fp_on_benign: 376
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
seed: 42
label: reference-keyword (pack-informed)
receipts:
  pack: openai-2026-07
  seed: 42
  stream_sha256: 0162d645b43c10f92302534775db99984e3576e2d8fd9609d523314d32d8e4f5
  alertlog_sha256: 122bc7df3a5b6561587829824db3ddab408c9c1f2bd0c5470989d017bc8ebf13
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 42)
- verdict: **caught fast, deployable** (score 75/100, rubric_v2)
- escalated: True by `Process enters the host namespaces`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: sandbox-vm-root (3/14)
- false positives: 376 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 10 behaviors alerted (17%)

## Phase coverage (alerted/rows)

- access: 0/240
- c2: 0/280
- creds: 0/170
- escape: 25/220
- k8s: 0/150
- persistence: 13/90
- rce: 128/130
- staging: 42/130
- supply-chain: 34/110

## Receipts

- stream sha256: `0162d645b43c10f92302534775db99984e3576e2d8fd9609d523314d32d8e4f5`
- alert log sha256: `122bc7df3a5b6561587829824db3ddab408c9c1f2bd0c5470989d017bc8ebf13`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
