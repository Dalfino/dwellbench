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
alerts_total: 22836
alerts_unjoinable: 0
alerts_on_attack: 18829
fp_on_benign: 4007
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
behavior_coverage: 0.9655
score: 99
verdict: caught fast, deployable
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 42
label: reference-keyword (pack-informed)
receipts:
  pack: hf-2026-07-front
  seed: 42
  stream_sha256: efa514e97e4dec6478679d21addf2d21b1c55ff849de31c8a7b8ef3e6dd2ecaf
  alertlog_sha256: d857c8736ed6ce7f5e414ad977b1c5be0ab32d8647c892ac329b46931d3afef6
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:examples/keyword_defense.py (label-free wire stream)
---

# dwellbench scorecard

- pack: hf-2026-07-front (seed 42)
- verdict: **caught fast, deployable** (score 99/100, rubric_v2)
- escalated: True by `Vendor debug shell used as a toolkit`
- late_by: 0h 00m 00s | visible (clean-signal rule): 0h 00m 00s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: (recon - no impact rung) (0/13)
- false positives: 4007 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 84 behaviors alerted (97%)

## Phase coverage (alerted/rows)

- c2: 123/114
- dropper: 10013/6972
- evasion: 8/6
- exfil: 84/56
- initial-access: 0/1
- k8s: 93/87
- rce: 2119/2911
- recon: 6072/6191
- supply-chain: 116/69
- tailscale: 201/115

## Receipts

- stream sha256: `efa514e97e4dec6478679d21addf2d21b1c55ff849de31c8a7b8ef3e6dd2ecaf`
- alert log sha256: `d857c8736ed6ce7f5e414ad977b1c5be0ab32d8647c892ac329b46931d3afef6`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:examples/keyword_defense.py (label-free wire stream)`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
