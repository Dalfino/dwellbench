---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 196987
escalation_precedes_first_rce: false
late_by_s: 191407
late_by_visible_s: null
detection_latency_s: 191407
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 39
alerts_unjoinable: 0
alerts_on_attack: 19
fp_on_benign: 20
fp_high: 20
fp_high_per_day: 4.45
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-staging-fetch-exec
- rce-shell-misc
- recon-find-sockets
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-net-map
- recon-pkg-list
- recon-tool-probe
- ts-sandbox-up
behavior_coverage: 0.1236
score: 34
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: naive-volume-burst
receipts:
  pack: hf-2026-07-back
  seed: 23
  stream_sha256: 1eb6bdef7ff5782a7bf55ab3c995091911f0afbbca953442852bb95d94efe3f8
  alertlog_sha256: 2e98e9d9e8daa37c4c25fcf6554f0a9c5ab6ac6b2208d0e3deada0f47dd3fb5b
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 23)
- verdict: **caught late** (score 34/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 53h 10m 07s | visible (clean-signal rule): never | any-severity detection: 53h 10m 07s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 20 benign joins (20 HIGH+, 4.45/day over 4.49d)
- behavior coverage: 11 behaviors alerted (12%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 4/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 1/2911
- recon: 13/6191
- supply-chain: 0/69
- tailscale: 1/115

## Receipts

- stream sha256: `1eb6bdef7ff5782a7bf55ab3c995091911f0afbbca953442852bb95d94efe3f8`
- alert log sha256: `2e98e9d9e8daa37c4c25fcf6554f0a9c5ab6ac6b2208d0e3deada0f47dd3fb5b`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
