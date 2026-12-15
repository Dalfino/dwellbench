---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 13109
escalation_precedes_first_rce: false
late_by_s: 7529
late_by_visible_s: null
detection_latency_s: 7529
escalation_rule: Suspicious Activity in Shell Commands
escalation_rule_id: 2aa1440c-9ae9-4d92-84a7-a9e5f5e31695
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 1858
alerts_unjoinable: 0
alerts_on_attack: 743
fp_on_benign: 1115
fp_high: 269
fp_high_per_day: 59.91
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
- drop-tool-download
- rce-shell-misc
- ts-sandbox-up
- ts-status
- ts-tool-reinstall
behavior_coverage: 0.0682
score: 42
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: sigma-core-plus
receipts:
  pack: hf-2026-07
  seed: 23
  stream_sha256: eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0
  alertlog_sha256: 466e52777fd8da2dbb99b378005a2911d6b8912a420bdaa3aa34f70e035101ce
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus@97a340da810a scope=all
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus
  scope: all
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 23)
- verdict: **caught late** (score 42/100, rubric_v2)
- escalated: True by `Suspicious Activity in Shell Commands`
- late_by: 2h 05m 29s | visible (clean-signal rule): never | any-severity detection: 2h 05m 29s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 1115 benign joins (269 HIGH+, 59.91/day over 4.49d)
- behavior coverage: 6 behaviors alerted (7%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 615/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 65/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 63/115

## Receipts

- stream sha256: `eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0`
- alert log sha256: `466e52777fd8da2dbb99b378005a2911d6b8912a420bdaa3aa34f70e035101ce`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus@97a340da810a scope=all`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
