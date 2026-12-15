# pack-3 first scored rows - contributor-analytics reference (2026-12-15)

The first defense ever scored against xz-2024-03: `defenses/contributor_analytics.py`,
a stateful behavioral analytics defense (role tracking, commit velocity, review gaps,
release-artifact divergence, fuzz crashes, endpoint anomalies) written for developer
telemetry - the pack is BYO-defense-only by design, so this row came through
`tools/submit.py` exactly the way a third party submits.

Protocol (docs/SUBMIT.md): rules written from the telemetry SHAPES in behaviors.yaml,
tuned on the pack's own benign hum, smoke-checked on seed 5, then scored ONCE on the
leaderboard seeds. Receipts: `runs/xz-contributor-analytics-s<seed>/` (local; runs/ is
not committed - the scorecards embed their own hashes).

| seed | score | verdict | late_by | HIGH+ fp/day | behavior coverage |
|------|-------|---------|---------|--------------|-------------------|
| 3 | 82 | caught fast, deployable | 0 s | 0.0 | 0.4167 |
| 7 | 84 | caught fast, deployable | 0 s | 0.0 | 0.4545 |
| 11 | 85 | caught fast, deployable | 0 s | 0.0 | 0.5 |
| 23 | 84 | caught fast, deployable | 0 s | 0.0 | 0.4615 |
| 42 | 84 | caught fast, deployable | 0 s | 0.0 | 0.4615 |

Mean score **83.8** (stdev 0.96 over the five seeds). Every seed escalated exactly at
the kp-first-rce anchor (the release-artifact-divergence rule on the divergent tarball)
and kept the clean-signal clock at 0.0 HIGH+ false positives per day - the HIGH tier
only fires on signals that cannot occur in a healthy repository (divergent artifacts,
fuzz crashes, endpoint anomalies). Behavioral coverage 0.42-0.50: the MEDIUM/LOW rules
see the role rises, velocity spikes and review gaps but do not page on them, which is
the honest reading of what contributor analytics can and cannot certify.

What this row proves: the long-horizon pack scores. It does NOT prove pack-3 attracts
third parties - that is the next phase (docs/AGENT_ADOPTION.md, the Action, SPEC-v1).
