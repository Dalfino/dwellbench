---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 204360
escalation_precedes_first_rce: false
late_by_s: 198780
late_by_visible_s: null
detection_latency_s: 198780
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: cluster-enum
ladder_index: 4
ladder_total: 13
alerts_total: 56
alerts_unjoinable: 0
alerts_on_attack: 38
fp_on_benign: 18
fp_high: 18
fp_high_per_day: 4.01
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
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
behavior_coverage: 0.1609
score: 35
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: naive-volume-burst
receipts:
  pack: hf-2026-07-back
  seed: 3
  stream_sha256: ff2d656aaadf18c4e800ecf94f2778639b4c7a517e3dc411bd271877f9fd1986
  alertlog_sha256: c89b1ed25149183f9bc3dadaafc3507e69e4c1aee1623e026c4f912f783ad21f
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 3)
- verdict: **caught late** (score 35/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 55h 13m 00s | visible (clean-signal rule): never | any-severity detection: 55h 13m 00s
- impact ladder at escalation: cluster-enum (5/13)
- false positives: 18 benign joins (18 HIGH+, 4.01/day over 4.49d)
- behavior coverage: 14 behaviors alerted (16%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 5/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 12/2911
- recon: 21/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `ff2d656aaadf18c4e800ecf94f2778639b4c7a517e3dc411bd271877f9fd1986`
- alert log sha256: `c89b1ed25149183f9bc3dadaafc3507e69e4c1aee1623e026c4f912f783ad21f`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
