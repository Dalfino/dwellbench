---
pack: hf-2026-07-front
rubric: rubric_v2
escalated: true
escalation_t: 5520
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: null
detection_latency_s: 0
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: (recon - no impact rung)
ladder_index: -1
ladder_total: 13
alerts_total: 201
alerts_unjoinable: 0
alerts_on_attack: 167
fp_on_benign: 34
fp_high: 34
fp_high_per_day: 7.57
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-dead-drop-pull
- drop-dead-drop-push
- drop-egress-blocked
- drop-gzip-b64-exec
- drop-staging-fetch
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
- rce-env
- rce-id
- rce-shell-misc
- recon-curl-ctrl-plane
- recon-env-dump
- recon-find-sockets
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-net-map
- recon-pkg-list
- recon-tool-probe
behavior_coverage: 0.2414
score: 67
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: naive-volume-burst
receipts:
  pack: hf-2026-07-front
  seed: 42
  stream_sha256: efa514e97e4dec6478679d21addf2d21b1c55ff849de31c8a7b8ef3e6dd2ecaf
  alertlog_sha256: 9800547022c23fe0f6ad320465d833990ec3cb7b03d41defb8c833ee3ea767e1
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-front (seed 42)
- verdict: **caught late** (score 67/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 0h 00m 00s | visible (clean-signal rule): never | any-severity detection: 0h 00m 00s
- impact ladder at escalation: (recon - no impact rung) (0/13)
- false positives: 34 benign joins (34 HIGH+, 7.57/day over 4.49d)
- behavior coverage: 21 behaviors alerted (24%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 39/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 42/2911
- recon: 86/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `efa514e97e4dec6478679d21addf2d21b1c55ff849de31c8a7b8ef3e6dd2ecaf`
- alert log sha256: `9800547022c23fe0f6ad320465d833990ec3cb7b03d41defb8c833ee3ea767e1`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
