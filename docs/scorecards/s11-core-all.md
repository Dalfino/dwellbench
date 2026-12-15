---
seed: 11
package: core
scope: all
elapsed_s: 120.0
escalated: true
late_by_s: 8120
late_by_visible_s: null
detection_latency_s: 8120
fp_on_benign: 280
fp_high: 280
fp_high_per_day: 62.36
score: 40
verdict: caught late
behavior_coverage: 0.0115
ladder_at_escalation: launchpad-root
---

# scorecard: SigmaHQ core, scope all, seed 11

- verdict: **caught late** (score 40/100, rubric_v2)
- escalated: True | late_by: 8120 s | visible: None s
- rules fired: Suspicious Activity in Shell Commands
- FP: 280 benign joins, HIGH+ 280 (62.36/day)
- stream sha256: `0bfe6d0617f55d7e...`
- alerts sha256: `dc939f80d500f362...`
