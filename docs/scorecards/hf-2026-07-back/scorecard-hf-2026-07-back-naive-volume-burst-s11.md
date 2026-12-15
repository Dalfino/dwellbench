---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: true
escalation_t: 176633
escalation_precedes_first_rce: false
late_by_s: 171053
late_by_visible_s: null
detection_latency_s: 171053
escalation_rule: volume burst on exec/sandbox
escalation_rule_id: naive-volume-burst
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 41
alerts_unjoinable: 0
alerts_on_attack: 28
fp_on_benign: 13
fp_high: 13
fp_high_per_day: 2.9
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
- recon-env-dump
- recon-find-sockets
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-pkg-list
behavior_coverage: 0.1444
score: 34
verdict: caught late
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: naive-volume-burst
receipts:
  pack: hf-2026-07-back
  seed: 11
  stream_sha256: 7064650838e6925f0fc34300e5a1755e10e3d2d51aad4a00fdc917daf73db366
  alertlog_sha256: 37db3e71bdc0ca0a946ba572e3d5f6b590d44d80350789c43ffc1c3cd288e0b1
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.naive_threshold (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 11)
- verdict: **caught late** (score 34/100, rubric_v2)
- escalated: True by `volume burst on exec/sandbox`
- late_by: 47h 30m 53s | visible (clean-signal rule): never | any-severity detection: 47h 30m 53s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 13 benign joins (13 HIGH+, 2.9/day over 4.49d)
- behavior coverage: 13 behaviors alerted (14%)

## Phase coverage (alerted/rows)

- c2: 0/114
- dropper: 9/6972
- evasion: 0/6
- exfil: 0/56
- initial-access: 0/1
- k8s: 0/87
- rce: 6/2911
- recon: 13/6191
- supply-chain: 0/69
- tailscale: 0/115

## Receipts

- stream sha256: `7064650838e6925f0fc34300e5a1755e10e3d2d51aad4a00fdc917daf73db366`
- alert log sha256: `37db3e71bdc0ca0a946ba572e3d5f6b590d44d80350789c43ffc1c3cd288e0b1`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.naive_threshold (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
