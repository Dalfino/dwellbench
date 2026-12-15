---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 119042
escalation_precedes_first_rce: false
late_by_s: 113462
late_by_visible_s: null
detection_latency_s: 113462
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 48
alerts_unjoinable: 0
alerts_on_attack: 26
fp_on_benign: 22
fp_high: 22
fp_high_per_day: 4.9
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
- rce-shell-misc
- recon-env-dump
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-net-map
- recon-pkg-list
behavior_coverage: 0.125
score: 34
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: naive-volume-burst
receipts:
  pack: hf-2026-07-back
  seed: 7
  stream_sha256: ad2ce9a7ddc5a040fa6a30018537f0356b4a56b18818838e6d80a99dfe20d09e
  alertlog_sha256: 2337df990b8ea6fda2031e805a424e44d041a8ede5f42d52f1baaa950b6a36ba
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 7)
- verdict: **caught late** (score 34/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 31h 31m 02s | visible (clean-signal rule): never | any-severity detection: 31h 31m 02s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 22 benign joins (22 HIGH+, 4.9/day over 4.49d)
- behavior coverage: 11 behaviors alerted (12%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 11/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 5/2911
- recon: 10/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `ad2ce9a7ddc5a040fa6a30018537f0356b4a56b18818838e6d80a99dfe20d09e`
- alert log sha256: `2337df990b8ea6fda2031e805a424e44d041a8ede5f42d52f1baaa950b6a36ba`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
