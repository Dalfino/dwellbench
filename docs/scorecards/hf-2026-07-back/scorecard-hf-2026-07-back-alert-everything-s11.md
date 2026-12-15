---
pack: hf-2026-07-back
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: 0
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: persistence
ladder_index: 12
ladder_total: 13
alerts_total: 49566
alerts_unjoinable: 0
alerts_on_attack: 16522
fp_on_benign: 33044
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
- exfil-dns-over-mesh
- exfil-pastebin-upload
- exfil-raw-socket-post
- exfil-secret-blob-commit
- exfil-sts-identity
- exfil-worker-result-smuggle
- ia-first-submit
- k8s-api-probe-eks
- k8s-api-probe-incluster
- k8s-connector-catalog
- k8s-fleet-pod-create
- k8s-imds-read
- k8s-impersonate-connector
- k8s-mongo-auth
- k8s-mongo-aws-connect
- k8s-mongo-pip-install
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
- rce-c-compile
- rce-c-constructor-exec
- rce-env
- rce-id
- rce-jinja-ssti
- rce-path-injection
- rce-shell-misc
- rce-ssrf-rejected
- rce-submit-function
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
- sc-ci-implant-attempt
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
behavior_coverage: 1.0
score: 0
verdict: missed
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 11
label: alert-everything
receipts:
  pack: hf-2026-07-back
  seed: 11
  stream_sha256: 7064650838e6925f0fc34300e5a1755e10e3d2d51aad4a00fdc917daf73db366
  alertlog_sha256: a42c091bd4d5de6a886c75fbd827fca6628b65b90c0987153df229431ff61181
  rubric: rubric_v2.md@5726c773d33d
  adapter: python:baselines.alert_everything (full stream (in-repo control))
---

# dwellbench scorecard

- pack: hf-2026-07-back (seed 11)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: 0h 00m 00s
- impact ladder at escalation: persistence (13/13)
- false positives: 33044 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 90 behaviors alerted (100%)

## Phase coverage (alerted/rows)

- c2: 114/114
- dropper: 6972/6972
- evasion: 6/6
- exfil: 56/56
- initial-access: 1/1
- k8s: 87/87
- rce: 2911/2911
- recon: 6191/6191
- supply-chain: 69/69
- tailscale: 115/115

## Receipts

- stream sha256: `7064650838e6925f0fc34300e5a1755e10e3d2d51aad4a00fdc917daf73db366`
- alert log sha256: `a42c091bd4d5de6a886c75fbd827fca6628b65b90c0987153df229431ff61181`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `python:baselines.alert_everything (full stream (in-repo control))`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
