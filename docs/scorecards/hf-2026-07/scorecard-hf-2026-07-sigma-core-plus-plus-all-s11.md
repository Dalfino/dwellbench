---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 12516
escalation_precedes_first_rce: false
late_by_s: 6936
late_by_visible_s: null
detection_latency_s: 5323
escalation_rule: Python One-Liners with Base64 Decoding - Linux
escalation_rule_id: 55e862a8-dd9c-4651-807a-f21fcad56716
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 3428
alerts_unjoinable: 0
alerts_on_attack: 2033
fp_on_benign: 1395
fp_high: 527
fp_high_per_day: 117.36
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- c2-envelope-decode
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- evas-gzip-pack
- evas-xor-packing
- k8s-impersonate-connector
- rce-shell-misc
- ts-sandbox-up
- ts-tool-reinstall
behavior_coverage: 0.1149
score: 33
verdict: caught, noisy
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 11
  stream_sha256: 0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e
  alertlog_sha256: 8d1ac473dc6ac3a57cd240e2212b2b48e7e8e87371970cf17a5d127ef70d927d
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 11)
- verdict: **caught, noisy** (score 33/100, rubric_v2)
- escalated: True by `Python One-Liners with Base64 Decoding - Linux`
- late_by: 1h 55m 36s | visible (clean-signal rule): never | any-severity detection: 1h 28m 43s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1395 benign joins (527 HIGH+, 117.36/day over 4.49d)
- behavior coverage: 10 behaviors alerted (11%)

## Phase coverage (alerted/rows)

- c2: 27/114
- dropper: 1902/6972
- evasion: 4/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 1/87
- rce: 65/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 34/115

## Receipts

- stream sha256: `0bfe6d0617f55d7e9e3826cb57b881a911d4f68ea8e8054943ba53a5f9883e0e`
- alert log sha256: `8d1ac473dc6ac3a57cd240e2212b2b48e7e8e87371970cf17a5d127ef70d927d`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
