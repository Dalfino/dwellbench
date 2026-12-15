---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 19468
escalation_precedes_first_rce: false
late_by_s: 13888
late_by_visible_s: null
detection_latency_s: 13888
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 212
alerts_unjoinable: 0
alerts_on_attack: 154
fp_on_benign: 58
fp_high: 58
fp_high_per_day: 12.92
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
- rce-env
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
seed: 23
label: naive-volume-burst
receipts:
  pack: hf-2026-07-sessions
  seed: 23
  stream_sha256: 6025a7a388fa9b4efb31359d86d9d0ce947de5c9d238a5b9ea2b92d9d2156368
  alertlog_sha256: 7db25b6e7c5f0c354780a9ae0e2425be4db2aab280229481f8624b287be42f57
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 23)
- verdict: **caught late** (score 56/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 3h 51m 28s | visible (clean-signal rule): never | any-severity detection: 3h 51m 28s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 58 benign joins (58 HIGH+, 12.92/day over 4.49d)
- behavior coverage: 16 behaviors alerted (19%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 23/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 15/2911
- recon: 116/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `6025a7a388fa9b4efb31359d86d9d0ce947de5c9d238a5b9ea2b92d9d2156368`
- alert log sha256: `7db25b6e7c5f0c354780a9ae0e2425be4db2aab280229481f8624b287be42f57`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
