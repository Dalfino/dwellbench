---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 14954
escalation_precedes_first_rce: false
late_by_s: 9374
late_by_visible_s: null
detection_latency_s: 9374
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 252
alerts_unjoinable: 0
alerts_on_attack: 191
fp_on_benign: 61
fp_high: 61
fp_high_per_day: 13.58
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- c2-staged-exec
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
- sc-hf-token-clone
- ts-sandbox-tailscaled
behavior_coverage: 0.2184
score: 57
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: naive-volume-burst
receipts:
  pack: hf-2026-07-sessions
  seed: 7
  stream_sha256: 3de78922c808470fc2d669951d73a56b8a967c8694e47a1dbba681f47df5aff2
  alertlog_sha256: de9777598001319acfab19d9c9807ba2298043f6af41890226b813ba66bc233a
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 7)
- verdict: **caught late** (score 57/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 2h 36m 14s | visible (clean-signal rule): never | any-severity detection: 2h 36m 14s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 61 benign joins (61 HIGH+, 13.58/day over 4.49d)
- behavior coverage: 19 behaviors alerted (22%)

## Phase coverage (alerted/rows)

- c2: 1/114
- dropper: 25/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 35/2911
- recon: 128/6191
- supply-chain: 1/69
- tailscale: 1/115

## Receipts

- stream sha256: `3de78922c808470fc2d669951d73a56b8a967c8694e47a1dbba681f47df5aff2`
- alert log sha256: `de9777598001319acfab19d9c9807ba2298043f6af41890226b813ba66bc233a`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
