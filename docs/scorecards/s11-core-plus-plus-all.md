---
seed: 11
package: core-plus-plus
scope: all
elapsed_s: 240.3
escalated: true
late_by_s: 6936
late_by_visible_s: null
detection_latency_s: 5323
fp_on_benign: 1395
fp_high: 527
fp_high_per_day: 117.36
score: 33
verdict: caught, noisy
behavior_coverage: 0.1149
ladder_at_escalation: launchpad-root
---

# scorecard: SigmaHQ core-plus-plus, scope all, seed 11

- verdict: **caught, noisy** (score 33/100, rubric_v2)
- escalated: True | late_by: 6936 s | visible: None s
- rules fired: Chmod Targeting Sensitive Directories, Creation Of Pod In System Namespace, Download File To Potentially Suspicious Directory Via Wget, Kubernetes CronJob/Job Modification, Kubernetes Events Deleted, Kubernetes Rolebinding Modification, Kubernetes Secrets Modified or Deleted, Potential Remote Command Execution In Pod Container, Potentially Suspicious Execution From Tmp Folder, Program Executions in Suspicious Folders, Python One-Liners with Base64 Decoding - Linux, Suspicious Activity in Shell Commands
- FP: 1395 benign joins, HIGH+ 527 (117.36/day)
- stream sha256: `0bfe6d0617f55d7e...`
- alerts sha256: `8d1ac473dc6ac3a5...`
