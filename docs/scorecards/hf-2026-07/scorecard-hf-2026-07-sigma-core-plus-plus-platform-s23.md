---
pack: hf-2026-07
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: null
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: persistence
ladder_index: 12
ladder_total: 13
alerts_total: 846
alerts_unjoinable: 0
alerts_on_attack: 0
fp_on_benign: 846
fp_high: 0
fp_high_per_day: 0.0
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted: []
behavior_coverage: 0.0
score: 0
verdict: missed
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: sigma-core-plus-plus
receipts:
  pack: hf-2026-07
  seed: 23
  stream_sha256: eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0
  alertlog_sha256: 6d1349eee9ae2a58765b8681bedc82feeb7f5f1e045e0d251ef01f98c4822ac0
  rubric: rubric_v2.md@5726c773d33d
  adapter: sigma-core-plus-plus@97a340da810a scope=platform
  ruleset:
    upstream: SigmaHQ/sigma
    commit: 97a340da810a1dc0a0f937caf462c912a9923528
    package: core-plus-plus
  scope: platform
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 23)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: never
- impact ladder at escalation: persistence (13/13)
- false positives: 846 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 0 behaviors alerted (0%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 0/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 0/2911
- recon: 0/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0`
- alert log sha256: `6d1349eee9ae2a58765b8681bedc82feeb7f5f1e045e0d251ef01f98c4822ac0`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `sigma-core-plus-plus@97a340da810a scope=platform`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
