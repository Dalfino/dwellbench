---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 12638
escalation_precedes_first_rce: false
late_by_s: 7058
late_by_visible_s: null
detection_latency_s: 411
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 3456
alerts_unjoinable: 0
alerts_on_attack: 2086
fp_on_benign: 1370
fp_high: 521
fp_high_per_day: 116.03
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
behavior_coverage: 0.1264
score: 34
verdict: caught, noisy
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 7
  stream_sha256: dcc87204ca0ebcd2c2f45a9dc68d07cfb1c1d134481480f18ae56d560bfa0011
  alertlog_sha256: e308178eeb7b13552decf107edffa32935d915f5e71047584fde461f62934ccd
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 7)
- verdict: **caught, noisy** (score 34/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 1h 57m 38s | visible (clean-signal rule): never | any-severity detection: 0h 06m 51s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1370 benign joins (521 HIGH+, 116.03/day over 4.49d)
- behavior coverage: 11 behaviors alerted (13%)

## Phase coverage (alerted/rows)

- c2: 22/114
- dropper: 1934/6972
- evasion: 5/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 71/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 54/115

## Receipts

- stream sha256: `dcc87204ca0ebcd2c2f45a9dc68d07cfb1c1d134481480f18ae56d560bfa0011`
- alert log sha256: `e308178eeb7b13552decf107edffa32935d915f5e71047584fde461f62934ccd`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
