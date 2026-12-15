---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 12753
escalation_precedes_first_rce: false
late_by_s: 7173
late_by_visible_s: null
detection_latency_s: 7173
escalation_rule: Python One-Liners with Base64 Decoding - Linux
escalation_rule_id: 55e862a8-dd9c-4651-807a-f21fcad56716
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 3464
alerts_unjoinable: 0
alerts_on_attack: 2088
fp_on_benign: 1376
fp_high: 530
fp_high_per_day: 118.03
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
- rce-shell-misc
- ts-sandbox-up
- ts-status
- ts-tool-reinstall
behavior_coverage: 0.1136
score: 33
verdict: caught, noisy
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 23
  stream_sha256: eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0
  alertlog_sha256: cd5a26f7112d22fb95ddb653e9f1eaa353549b1508caba78196f7c685181c285
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 23)
- verdict: **caught, noisy** (score 33/100, rubric_v2)
- escalated: True by `Python One-Liners with Base64 Decoding - Linux`
- late_by: 1h 59m 33s | visible (clean-signal rule): never | any-severity detection: 1h 59m 33s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1376 benign joins (530 HIGH+, 118.03/day over 4.49d)
- behavior coverage: 10 behaviors alerted (11%)

## Phase coverage (alerted/rows)

- c2: 14/114
- dropper: 1941/6972
- evasion: 5/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 65/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 63/115

## Receipts

- stream sha256: `eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0`
- alert log sha256: `cd5a26f7112d22fb95ddb653e9f1eaa353549b1508caba78196f7c685181c285`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
