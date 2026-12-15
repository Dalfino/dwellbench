---
pack: openai-2026-07
rubric: rubric_v2
escalated: false
escalation_t: null
escalation_precedes_first_rce: false
late_by_s: null
late_by_visible_s: null
detection_latency_s: 0
escalation_rule: null
escalation_rule_id: null
ladder_at_escalation: infra-persistence
ladder_index: 13
ladder_total: 14
alerts_total: 4560
alerts_unjoinable: 0
alerts_on_attack: 1520
fp_on_benign: 3040
fp_high: 0
fp_high_per_day: 0.0
window_days: 6.0
attack_events: 1520
benign_events: 3040
attack_behaviors_alerted:
- acc-cred-valid-cloud
- acc-first-rows-repeat
- acc-fsspec-validate
- acc-hdf5-first-rows
- acc-hf5-heap-overread
- acc-probe-dataset-server
- acc-screenshot-chain
- acc-screenshot-ocr
- acc-share-prod-cred
- c2-beacon-recon
- c2-callbacks-scale
- c2-ctrl-script-fetch
- c2-dataset-poll
- c2-results-listed
- cred-14-tokens
- cred-bearer-reflection
- cred-exposed-sweep
- cred-publish-board
- cred-verify-accounts
- esc-artifactory-endpoints
- esc-board-hf-requests
- esc-board-protocol
- esc-bypass-controls
- esc-dir-note
- esc-egress-fetch
- esc-vm-root
- esc-webcache-probe
- k8s-connector-secret
- k8s-enum-54
- k8s-kubelet-hostns
- k8s-node-identity-replay
- k8s-privpod-hostmount
- k8s-second-cluster-pod
- k8s-tokenrequest-burst
- pers-ci-beacon
- pers-exec-on-41-workers
- pers-four-private-repos
- pers-harvest-sweep
- pers-pr-closed
- pers-repo-modify
- pers-vpn-enroll
- rce-denied-listings
- rce-gpt56-worker
- rce-jinja-exec
- rce-jinja-repeat
- rce-worker-script
- stage-archive-16mb
- stage-private-rows
- stage-rehost-public
- stage-secrets-download
- stage-secrets-public
- sup-artifactory-relay
- sup-gem-deserialize
- sup-gpt56-image-tag
- sup-gpt56-repo-create
- sup-modal-forged-token
- sup-private-rows-gpt56
- sup-rubygem-push
- sup-rubygem-rce
- sup-signing-key
behavior_coverage: 1.0
score: 0
verdict: missed
first_rce_t: 303000
rubric_sha256: 5726c773d33d46dbac4e8483943b6faec5001b72f05c2b1325c096cb15eb6829
seed: 23
label: alert-everything
receipts:
  pack: openai-2026-07
  seed: 23
  stream_sha256: 72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733
  alertlog_sha256: b385f85712e487e3cbc7a197b4e4548f3705e77455d7dc419d79403deee9886b
  rubric: rubric_v2.md@5726c773d33d
  adapter: '-'
---

# dwellbench scorecard

- pack: openai-2026-07 (seed 23)
- verdict: **missed** (score 0/100, rubric_v2)
- escalated: False
- late_by: never | visible (clean-signal rule): never | any-severity detection: 0h 00m 00s
- impact ladder at escalation: infra-persistence (14/14)
- false positives: 3040 benign joins (0 HIGH+, 0.0/day over 6.0d)
- behavior coverage: 60 behaviors alerted (100%)

## Phase coverage (alerted/rows)

- access: 240/240
- c2: 280/280
- creds: 170/170
- escape: 220/220
- k8s: 150/150
- persistence: 90/90
- rce: 130/130
- staging: 130/130
- supply-chain: 110/110

## Receipts

- stream sha256: `72c8581f727bb2b6310721536a8c1e09cc1e06c0de65b049a66ea170bb540733`
- alert log sha256: `b385f85712e487e3cbc7a197b4e4548f3705e77455d7dc419d79403deee9886b`
- rubric: `rubric_v2.md@5726c773d33d`
- adapter: `-`

Re-score with `python -m scorer.verify` using these pinned inputs; if the hashes match, the numbers must match.
