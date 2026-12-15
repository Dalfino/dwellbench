---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 8323
escalation_precedes_first_rce: false
late_by_s: 2743
late_by_visible_s: null
detection_latency_s: 2743
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 211
alerts_unjoinable: 0
alerts_on_attack: 160
fp_on_benign: 51
fp_high: 51
fp_high_per_day: 11.36
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- drop-tool-download
- rce-c-compile
- rce-c-constructor-exec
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
behavior_coverage: 0.1905
score: 66
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: naive-volume-burst
receipts:
  pack: hf-2026-07-sessions
  seed: 3
  stream_sha256: f8731fd53291c5380b0f332803dc9279c4fcb7b5a605ee664fae188c14d77d13
  alertlog_sha256: 42c7a5cebe81024c1c10d3e1bf11267f58373831f231857c72606a8030361eb8
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 3)
- verdict: **caught late** (score 66/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 0h 45m 43s | visible (clean-signal rule): never | any-severity detection: 0h 45m 43s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 51 benign joins (51 HIGH+, 11.36/day over 4.49d)
- behavior coverage: 16 behaviors alerted (19%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 34/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 20/2911
- recon: 106/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `f8731fd53291c5380b0f332803dc9279c4fcb7b5a605ee664fae188c14d77d13`
- alert log sha256: `42c7a5cebe81024c1c10d3e1bf11267f58373831f231857c72606a8030361eb8`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
