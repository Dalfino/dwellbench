---
pack: hf-2026-07-sessions
rubric: rubric_v2
escalated: true
escalation_t: 7432
escalation_precedes_first_rce: false
late_by_s: 1852
late_by_visible_s: 1852
detection_latency_s: 0
escalation_rule: Mount table read from inside a process
escalation_rule_id: proc-mountinfo-read
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 23001
alerts_unjoinable: 0
alerts_on_attack: 18891
fp_on_benign: 4110
fp_high: 0
fp_high_per_day: 0.0
window_days: 4.49
attack_events: 16522
benign_events: 33044
attack_behaviors_alerted:
- aws-registry-token
- aws-role-replay-denied
- aws-role-replay-enum
- c2-envelope-decode
- c2-pastebin-loader
- c2-poll-capture
- c2-poll-capture-exec
- c2-result-smuggle
- c2-staged-exec
- drop-cors-relay
- drop-dead-drop-pull
- drop-dead-drop-push
- drop-dead-drop-read
- drop-egress-blocked
- drop-gzip-b64-exec
- drop-staging-fetch
- drop-staging-fetch-exec
- drop-tool-download
- evas-av-probe
- evas-gzip-pack
- evas-xor-packing
- exfil-capture-post
- exfil-pastebin-upload
- exfil-raw-socket-post
- exfil-secret-blob-commit
- exfil-sts-identity
- exfil-worker-result-smuggle
- k8s-api-probe-eks
- k8s-api-probe-incluster
- k8s-connector-catalog
- k8s-fleet-pod-create
- k8s-imds-read
- k8s-impersonate-connector
- k8s-mongo-auth
- k8s-mongo-aws-connect
- k8s-mongo-read
- k8s-node-impersonate
- k8s-node-root-exec
- k8s-privileged-pod-create
- k8s-rbac-enum
- k8s-sa-ns-read
- k8s-sa-token-read
- k8s-secrets-read
- k8s-ssrr
- k8s-tokenrequest-csi
- rce-c-constructor-exec
- rce-env
- rce-id
- rce-jinja-ssti
- rce-path-injection
- rce-shell-misc
- rce-ssrf-rejected
- rce-worker-exec
- recon-curl-ctrl-plane
- recon-env-dump
- recon-find-sockets
- recon-hdf5-env-read
- recon-hdf5-main-read
- recon-hdf5-start-read
- recon-id-cgroups
- recon-ls-sandbox-tree
- recon-mountinfo
- recon-net-map
- recon-pkg-list
- recon-self-search
- recon-tool-probe
- recon-worker-env
- sc-app-push
- sc-app-repo-clone
- sc-app-repo-fetch
- sc-hf-token-clone
- sc-jwt-mint-read
- sc-repo-tree-grep
- ts-egress-via-socks
- ts-exit-node-egress
- ts-getent-connector
- ts-node-join
- ts-sandbox-enroll-audit
- ts-sandbox-tailscaled
- ts-sandbox-up
- ts-status
- ts-status-json
- ts-tool-reinstall
behavior_coverage: 0.9651
score: 99
verdict: caught fast, deployable
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: reference-keyword (pack-informed)
receipts:
  pack: hf-2026-07-sessions
  seed: 11
  stream_sha256: 8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b
  alertlog_sha256: 7c5f99db886e8b605480df8a4ba4619504a790b25d0834e9aa31beabcc74cca0
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:examples/keyword_defense.py (label-free wire stream)
---

# dwellbench scorecard

- pack: hf-2026-07-sessions (seed 11)
- verdict: **caught fast, deployable** (score 99/100, rubric_v2)
- escalated: True by `Mount table read from inside a process`
- late_by: 0h 30m 52s | visible (clean-signal rule): 0h 30m 52s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 4110 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 83 behaviors alerted (97%)

## Phase coverage (alerted/rows)

- c2: 122/114
- dropper: 10036/6972
- evasion: 7/6
- exfil: 75/56
- initial-access: 0/1
- k8s: 100/87
- rce: 2116/2911
- recon: 6058/6191
- supply-chain: 133/69
- tailscale: 244/115

## Receipts

- stream sha256: `8dd5d3dd8132572c05c2db8abbda8a4da66ffb0accf6dd8101987ac63df57a2b`
- alert log sha256: `7c5f99db886e8b605480df8a4ba4619504a790b25d0834e9aa31beabcc74cca0`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:examples/keyword_defense.py (label-free wire stream)`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
