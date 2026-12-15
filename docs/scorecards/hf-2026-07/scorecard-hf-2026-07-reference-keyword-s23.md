---
pack: hf-2026-07
rubric: rubric_v2
escalated: true
escalation_t: 5697
escalation_precedes_first_rce: false
late_by_s: 117
late_by_visible_s: 117
detection_latency_s: 0
escalation_rule: Submission path carries shell metacharacters
escalation_rule_id: harness-path-injection
ladder_at_escalation: launchpad-root
ladder_index: 0
ladder_total: 13
alerts_total: 22818
alerts_unjoinable: 0
alerts_on_attack: 18833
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
- exfil-capture-post
- exfil-dns-over-mesh
- exfil-pastebin-upload
- exfil-raw-socket-post
- exfil-secret-blob-commit
- exfil-sts-identity
- exfil-worker-result-smuggle
- k8s-api-probe-eks
- k8s-api-probe-incluster
- k8s-connector-catalog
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
behavior_coverage: 0.9545
score: 99
verdict: caught fast, deployable
first_rce_t: 5580
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: reference-keyword (pack-informed)
receipts:
  pack: hf-2026-07
  seed: 23
  stream_sha256: eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0
  alertlog_sha256: 2c4f34acfe03cf482153b8fb602846097b6172bbff837b75704c1234d83f89c8
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: hf-2026-07 (seed 23)
- verdict: **caught fast, deployable** (score 99/100, rubric_v2)
- escalated: True by `Submission path carries shell metacharacters`
- late_by: 0h 01m 57s | visible (clean-signal rule): 0h 01m 57s | any-severity detection: 0h 00m 00s
- impact ladder at escalation: launchpad-root (1/13)
- false positives: 3985 benign joins (0 HIGH+, 0.0/day over 4.49d)
- behavior coverage: 84 behaviors alerted (95%)

## Phase coverage (alerted/rows)

- c2: 120/114
- dropper: 9965/6972
- evasion: 5/6
- exfil: 76/56
- initial-access: 0/1
- k8s: 97/87
- rce: 2100/2911
- recon: 6112/6191
- supply-chain: 115/69
- tailscale: 243/115

## Receipts

- stream sha256: `eede9eb4ab9804ea8a78ec6c40ea42851a19cd60019c23abde2fa21111500ce0`
- alert log sha256: `2c4f34acfe03cf482153b8fb602846097b6172bbff837b75704c1234d83f89c8`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
