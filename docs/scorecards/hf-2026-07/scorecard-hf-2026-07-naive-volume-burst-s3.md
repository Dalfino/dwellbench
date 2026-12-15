---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 37464
escalation_precedes_first_rce: false
late_by_s: 31884
late_by_visible_s: null
detection_latency_s: 31884
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 13
alerts_unjoinable: 0
alerts_on_attack: 3
fp_on_benign: 10
fp_high: 10
fp_high_per_day: 2.23
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- recon-id-cgroups
behavior_coverage: 0.0349
score: 41
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: naive-volume-burst
receipts:
  pack: hf-2026-07
  seed: 3
  stream_sha256: 0499c16e3a15569d015e86fbeb81c6ee3846efb41a11335a1a2569ad53ca5277
  alertlog_sha256: 127db68bb587eb6f84bdef43796915fc913f3243f556e4da5ba340024c3918dd
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 3)
- verdict: **caught late** (score 41/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 8h 51m 24s | visible (clean-signal rule): never | any-severity detection: 8h 51m 24s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 10 benign joins (10 HIGH+, 2.23/day over 4.49d)
- behavior coverage: 3 behaviors alerted (3%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 2/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 1/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `0499c16e3a15569d015e86fbeb81c6ee3846efb41a11335a1a2569ad53ca5277`
- alert log sha256: `127db68bb587eb6f84bdef43796915fc913f3243f556e4da5ba340024c3918dd`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
