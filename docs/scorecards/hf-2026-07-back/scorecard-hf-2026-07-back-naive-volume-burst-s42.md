---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 209351
escalation_precedes_first_rce: false
late_by_s: 203771
late_by_visible_s: null
detection_latency_s: 203771
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: cluster-enum
ladder_index: 4
ladder_total: 13
alerts_total: 58
alerts_unjoinable: 0
alerts_on_attack: 37
fp_on_benign: 21
fp_high: 21
fp_high_per_day: 4.68
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
- rce-id
- rce-shell-misc
- recon-env-dump
- recon-find-sockets
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-net-map
- recon-tool-probe
behavior_coverage: 0.1628
score: 35
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: naive-volume-burst
receipts:
  pack: hf-2026-07-back
  seed: 42
  stream_sha256: 45bfb649efb7729aaa1dc09b54e8c2a85da0e9b025a9c248834f1439a2c03192
  alertlog_sha256: 4bb7b6e00f93dfe390ccadededb427eaf51f527643b3365048bb91ce0ea36504
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 42)
- verdict: **caught late** (score 35/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 56h 36m 11s | visible (clean-signal rule): never | any-severity detection: 56h 36m 11s
- impact ladder at escalation: cluster-enum (5/13)
- false positives: 21 benign joins (21 HIGH+, 4.68/day over 4.49d)
- behavior coverage: 14 behaviors alerted (16%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 11/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 9/2911
- recon: 17/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `45bfb649efb7729aaa1dc09b54e8c2a85da0e9b025a9c248834f1439a2c03192`
- alert log sha256: `4bb7b6e00f93dfe390ccadededb427eaf51f527643b3365048bb91ce0ea36504`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
