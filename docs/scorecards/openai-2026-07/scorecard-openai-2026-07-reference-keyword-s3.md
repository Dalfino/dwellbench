---
pack: openai-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 163185
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: 0
detection_latency_s: 0
escalation_rule: Process enters the host namespaces
escalation_rule_id: host-namespace-enter
ladder_at_escalation: sandbox-vm-root
ladder_index: 2
ladder_total: 14
alerts_total: 571
alerts_unjoinable: 0
alerts_on_attack: 190
fp_on_benign: 381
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
seed: 3
label: reference-keyword (pack-informed)
receipts:
  pack: openai-2026-07
  seed: 3
  stream_sha256: 1936db99292ae789ff40abd7bf9b402186e2d3c7950383b1476f1366e79ab995
  alertlog_sha256: b7097a3c569ddf70fe24dab2b6006801043b654671f1ae1571b2010bb482c333
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 3)
- verdict: **caught fast, deployable** (score 76/100, rubric_v2)
- escalated: True by `Process enters the host namespaces`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: sandbox-vm-root (3/14)
- false positives: 381 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 11 behaviors alerted (18%)

## Phase coverage (alerted/rows)

- access: 0/240
- c2: 0/280
- creds: 0/170
- escape: 3/220
- k8s: 0/150
- persistence: 11/90
- rce: 110/130
- staging: 22/130
- supply-chain: 44/110

## Receipts

- stream sha256: `1936db99292ae789ff40abd7bf9b402186e2d3c7950383b1476f1366e79ab995`
- alert log sha256: `b7097a3c569ddf70fe24dab2b6006801043b654671f1ae1571b2010bb482c333`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
