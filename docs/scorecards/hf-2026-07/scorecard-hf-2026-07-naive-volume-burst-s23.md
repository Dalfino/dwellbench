---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 18480
escalation_precedes_first_rce: false
late_by_s: 12900
late_by_visible_s: null
detection_latency_s: 12900
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 23
alerts_unjoinable: 0
alerts_on_attack: 11
fp_on_benign: 12
fp_high: 12
fp_high_per_day: 2.67
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- rce-c-compile
- rce-env
- rce-shell-misc
- recon-curl-ctrl-plane
- recon-env-dump
- recon-ls-sandbox-tree
- recon-net-map
- recon-pkg-list
behavior_coverage: 0.1023
score: 53
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: naive-volume-burst
receipts:
  pack: hf-2026-07
  seed: 23
  stream_sha256: eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0
  alertlog_sha256: d2b1b56ecbfa6df911a21b5a98da1300d2f7c427b625013421c5642d15193fc0
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 23)
- verdict: **caught late** (score 53/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 3h 35m 00s | visible (clean-signal rule): never | any-severity detection: 3h 35m 00s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 12 benign joins (12 HIGH+, 2.67/day over 4.49d)
- behavior coverage: 9 behaviors alerted (10%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 2/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 3/2911
- recon: 6/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0`
- alert log sha256: `d2b1b56ecbfa6df911a21b5a98da1300d2f7c427b625013421c5642d15193fc0`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
