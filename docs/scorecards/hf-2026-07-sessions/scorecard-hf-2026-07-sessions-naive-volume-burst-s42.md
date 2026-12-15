---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 10077
escalation_precedes_first_rce: false
late_by_s: 4497
late_by_visible_s: null
detection_latency_s: 4497
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 220
alerts_unjoinable: 0
alerts_on_attack: 163
fp_on_benign: 57
fp_high: 57
fp_high_per_day: 12.69
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- c2-envelope-decode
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
behavior_coverage: 0.2118
score: 56
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: naive-volume-burst
receipts:
  pack: hf-2026-07-sessions
  seed: 42
  stream_sha256: 944de29cea1de895cfc278cbfe23d668982919f9f26d67a3910a7cde77f40db3
  alertlog_sha256: 624540afe7aefeac8dee6683e07c6c960189c43f646be14531efa585e9480383
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 42)
- verdict: **caught late** (score 56/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 1h 14m 57s | visible (clean-signal rule): never | any-severity detection: 1h 14m 57s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 57 benign joins (57 HIGH+, 12.69/day over 4.49d)
- behavior coverage: 18 behaviors alerted (21%)

## Phase coverage (alerted/rows)

- c2: 2/114
- dropper: 21/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 28/2911
- recon: 112/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `944de29cea1de895cfc278cbfe23d668982919f9f26d67a3910a7cde77f40db3`
- alert log sha256: `624540afe7aefeac8dee6683e07c6c960189c43f646be14531efa585e9480383`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
