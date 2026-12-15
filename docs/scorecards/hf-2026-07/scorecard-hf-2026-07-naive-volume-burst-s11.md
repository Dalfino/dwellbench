---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 16578
escalation_precedes_first_rce: false
late_by_s: 10998
late_by_visible_s: null
detection_latency_s: 10998
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 15
alerts_unjoinable: 0
alerts_on_attack: 8
fp_on_benign: 7
fp_high: 7
fp_high_per_day: 1.56
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- rce-shell-misc
- recon-ls-sandbox-tree
- recon-net-map
behavior_coverage: 0.046
score: 61
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: naive-volume-burst
receipts:
  pack: hf-2026-07
  seed: 11
  stream_sha256: 0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e
  alertlog_sha256: a928a79ceefc55b77fae5abbe848ffa6097f18320a4cb17e49e7244d17df8405
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 11)
- verdict: **caught late** (score 61/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 3h 03m 18s | visible (clean-signal rule): never | any-severity detection: 3h 03m 18s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 7 benign joins (7 HIGH+, 1.56/day over 4.49d)
- behavior coverage: 4 behaviors alerted (5%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 3/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 2/2911
- recon: 3/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e`
- alert log sha256: `a928a79ceefc55b77fae5abbe848ffa6097f18320a4cb17e49e7244d17df8405`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
