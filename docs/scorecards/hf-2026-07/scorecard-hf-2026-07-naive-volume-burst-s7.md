---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 24893
escalation_precedes_first_rce: false
late_by_s: 19313
late_by_visible_s: null
detection_latency_s: 19313
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 17
alerts_unjoinable: 0
alerts_on_attack: 11
fp_on_benign: 6
fp_high: 6
fp_high_per_day: 1.34
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- drop-gzip-b64-exec
- drop-tool-download
- rce-shell-misc
- recon-env-dump
- recon-find-sockets
- recon-id-cgroups
- recon-net-map
- recon-pkg-list
behavior_coverage: 0.092
score: 63
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 7
label: naive-volume-burst
receipts:
  pack: hf-2026-07
  seed: 7
  stream_sha256: dcc87204ca0ebcd2c2f45a9dc68d07cfb1c1d134481480f18ae56d560bfa0011
  alertlog_sha256: 903dc147b8d0b07bc4b11bd5bad2434719d01d5c6c64c1784d85bcd940a53014
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 7)
- verdict: **caught late** (score 63/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 5h 21m 53s | visible (clean-signal rule): never | any-severity detection: 5h 21m 53s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 6 benign joins (6 HIGH+, 1.34/day over 4.49d)
- behavior coverage: 8 behaviors alerted (9%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 2/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 2/2911
- recon: 7/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `dcc87204ca0ebcd2c2f45a9dc68d07cfb1c1d134481480f18ae56d560bfa0011`
- alert log sha256: `903dc147b8d0b07bc4b11bd5bad2434719d01d5c6c64c1784d85bcd940a53014`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
