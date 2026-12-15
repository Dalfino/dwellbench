---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 8934
escalation_precedes_first_rce: false
late_by_s: 3354
late_by_visible_s: null
detection_latency_s: 3354
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 13
alerts_unjoinable: 0
alerts_on_attack: 6
fp_on_benign: 7
fp_high: 7
fp_high_per_day: 1.56
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-constructor-exec
- recon-env-dump
- recon-id-cgroups
- recon-net-map
behavior_coverage: 0.0706
score: 72
verdict: caught fast, deployable
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: naive-volume-burst
receipts:
  pack: hf-2026-07
  seed: 42
  stream_sha256: 2d388c4b2e1960c8866d51c8e44d23ab82152719749fad5a67ef63381709a036
  alertlog_sha256: 97b8b7ccd95f0768d31eedfd20b84f013461a577ca830149c62a65169c1cb1d4
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 42)
- verdict: **caught fast, deployable** (score 72/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 0h 55m 54s | visible (clean-signal rule): never | any-severity detection: 0h 55m 54s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 7 benign joins (7 HIGH+, 1.56/day over 4.49d)
- behavior coverage: 6 behaviors alerted (7%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 2/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 1/2911
- recon: 3/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `2d388c4b2e1960c8866d51c8e44d23ab82152719749fad5a67ef63381709a036`
- alert log sha256: `97b8b7ccd95f0768d31eedfd20b84f013461a577ca830149c62a65169c1cb1d4`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
