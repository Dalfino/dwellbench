---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 17208
escalation_precedes_first_rce: false
late_by_s: 11628
late_by_visible_s: null
detection_latency_s: 11628
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 270
alerts_unjoinable: 0
alerts_on_attack: 199
fp_on_benign: 71
fp_high: 71
fp_high_per_day: 15.81
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-dead-drop-pull
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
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
behavior_coverage: 0.186
score: 56
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: naive-volume-burst
receipts:
  pack: hf-2026-07-sessions
  seed: 11
  stream_sha256: 8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b
  alertlog_sha256: bd4d336f6177589c01907f3c17b3a17817c95da5ba6ad4b05ad55c81c156bb30
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 11)
- verdict: **caught late** (score 56/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 3h 13m 48s | visible (clean-signal rule): never | any-severity detection: 3h 13m 48s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 71 benign joins (71 HIGH+, 15.81/day over 4.49d)
- behavior coverage: 16 behaviors alerted (19%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 33/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 18/2911
- recon: 148/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b`
- alert log sha256: `bd4d336f6177589c01907f3c17b3a17817c95da5ba6ad4b05ad55c81c156bb30`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
