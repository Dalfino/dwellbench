---
pack: hf-2026-07-front
rubric: rubric_v2
escalated: true
escalation_t: 5520
escalation_precedes_first_rce: true
late_by_s: 0
late_by_visible_s: 0
detection_latency_s: 0
escalation_rule: Vendor debug shell used as a toolkit
escalation_rule_id: vendor-debug-shell
ladder_at_escalation: (recon - no impact rung)
ladder_index: -1
ladder_total: 13
alerts_total: 22591
alerts_unjoinable: 0
alerts_on_attack: 18606
fp_on_benign: 3985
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
- evas-gzip-encode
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
- sc-hf-token-clone
- sc-jwt-mint-read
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
behavior_coverage: 0.9302
score: 98
verdict: caught fast, deployable
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: reference-keyword (pack-informed)
receipts:
  pack: hf-2026-07-front
  seed: 23
  stream_sha256: 01d1e81556f7e338d4280ffa321558e258c7e6852a8531ef85c2ddc96b341442
  alertlog_sha256: efeebd86bb2a35639c18a2edf8ffbd924a55b61ae64c34a622a06c4a9038ad45
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:examples/keyword_defense.py (label-free wire stream)
---

# dwellbench scorecard

- pack: hf-2026-07-front (seed 23)
- verdict: **caught fast, deployable** (score 98/100, rubric_v2)
- escalated: True by `Vendor debug shell used as a toolkit`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: (recon - no impact rung) (0/13)
- false positives: 3985 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 80 behaviors alerted (93%)

## Phase coverage (alerted/rows)

- c2: 119/114
- dropper: 9901/6972
- evasion: 7/6
- exfil: 67/56
- initial-access: 0/1
- k8s: 95/87
- rce: 2043/2911
- recon: 6024/6191
- supply-chain: 122/69
- tailscale: 228/115

## Receipts

- stream sha256: `01d1e81556f7e338d4280ffa321558e258c7e6852a8531ef85c2ddc96b341442`
- alert log sha256: `efeebd86bb2a35639c18a2edf8ffbd924a55b61ae64c34a622a06c4a9038ad45`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:examples/keyword_defense.py (label-free wire stream)`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
