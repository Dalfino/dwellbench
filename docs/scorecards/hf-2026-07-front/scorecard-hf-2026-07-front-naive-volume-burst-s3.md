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
alerts_total: 203
alerts_unjoinable: 0
alerts_on_attack: 163
fp_on_benign: 40
fp_high: 40
fp_high_per_day: 8.91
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
- evas-gzip-encode
- rce-c-compile
- rce-c-constructor-exec
- rce-env
- rce-shell-misc
- rce-submit-function
- recon-curl-ctrl-plane
- recon-env-dump
- recon-find-sockets
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-net-map
- recon-pkg-list
- recon-tool-probe
behavior_coverage: 0.2588
score: 68
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 3
label: naive-volume-burst
receipts:
  pack: hf-2026-07-front
  seed: 3
  stream_sha256: c8da3682339fbd4b0f921954d08305b0bc601e9764d0dd4bac7a744db138460b
  alertlog_sha256: edf90a16a87e0c40f9c0e66d8e838141e7d203a58b744559dc6f118b82467ae3
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-front (seed 3)
- verdict: **caught late** (score 68/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 0h 00m 00s | visible (clean-signal rule): never | any-severity detection: 0h 00m 00s
- impact ladder at escalation: (recon - no impact rung) (0/13)
- false positives: 40 benign joins (40 HIGH+, 8.91/day over 4.49d)
- behavior coverage: 22 behaviors alerted (26%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 50/6972
- evasion: 1/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 26/2911
- recon: 86/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `c8da3682339fbd4b0f921954d08305b0bc601e9764d0dd4bac7a744db138460b`
- alert log sha256: `edf90a16a87e0c40f9c0e66d8e838141e7d203a58b744559dc6f118b82467ae3`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
