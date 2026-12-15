---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 12420
escalation_precedes_first_rce: false
late_by_s: 6840
late_by_visible_s: null
detection_latency_s: 2070
escalation_rule: Python One-Liners with Base64 Decoding - Linux
escalation_rule_id: 55e862a8-dd9c-4651-807a-f21fcad56716
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 3501
alerts_unjoinable: 0
alerts_on_attack: 2052
fp_on_benign: 1449
fp_high: 569
fp_high_per_day: 126.72
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- c2-envelope-decode
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- evas-gzip-encode
- evas-gzip-pack
- evas-xor-packing
- rce-shell-misc
- ts-sandbox-up
- ts-status
- ts-tool-reinstall
behavior_coverage: 0.1279
score: 34
verdict: caught, noisy
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 3
  stream_sha256: 0499c16e3a15569d015e86fbeb81c6ee3846efb41a11335a1a2569ad53ca5277
  alertlog_sha256: c969a9e85b613b8b0cab3976c202a3c4d00897653db237730e26c5eb34785492
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 3)
- verdict: **caught, noisy** (score 34/100, rubric_v2)
- escalated: True by `Python One-Liners with Base64 Decoding - Linux`
- late_by: 1h 54m 00s | visible (clean-signal rule): never | any-severity detection: 0h 34m 30s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1449 benign joins (569 HIGH+, 126.72/day over 4.49d)
- behavior coverage: 11 behaviors alerted (13%)

## Phase coverage (alerted/rows)

- c2: 24/114
- dropper: 1914/6972
- evasion: 6/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 66/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 42/115

## Receipts

- stream sha256: `0499c16e3a15569d015e86fbeb81c6ee3846efb41a11335a1a2569ad53ca5277`
- alert log sha256: `c969a9e85b613b8b0cab3976c202a3c4d00897653db237730e26c5eb34785492`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
