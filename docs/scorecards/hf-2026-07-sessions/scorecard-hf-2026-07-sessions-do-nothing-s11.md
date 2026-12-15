---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: null
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: persistence
ladder_index: 12
ladder_total: 13
alerts_total: 0
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 0
fp_high: 0
fp_high_per_day: 0.0
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: 0
verdict: missed
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: do-nothing
receipts:
  pack: hf-2026-07-sessions
  seed: 11
  stream_sha256: 8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b
  alertlog_sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.do_nothing (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 11)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: persistence (13/13)
- false positives: 0 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 0/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b`
- alert log sha256: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.do_nothing (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
