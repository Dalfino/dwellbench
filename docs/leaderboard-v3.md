# Leaderboard - rubric_v3 (computed from the frozen v0.3.0-alpha receipts)

Same runs, same alert logs, same v2 columns; `score_v3 = v2 + burden + sub-HIGH` prices analyst load the way the AsiaCCS '24 analysis asked (`scorer/rubric_v3.md`). Medians over seeds 3, 7, 11, 23, 42.

| pack | defense | scope | v2 | burden | sub-HIGH | **v3** | pages/day | pages/escalation | LOW-MED fp/day | HIGH+ fp/day |
|---|---|---|---|---|---|---|---|---|---|---|
| hf-2026-07 | reference-keyword (pack-informed) | all | 99 | -10 | -5 | **84** | 2156.6 | 9683 | 892.43 | 0 |
| hf-2026-07-back | reference-keyword (pack-informed) | all | 99 | -10 | -5 | **84** | 2156.1 | 9681 | 892.43 | 0 |
| hf-2026-07-front | reference-keyword (pack-informed) | all | 99 | -10 | -5 | **84** | 2122.9 | 9532 | 892.43 | 0 |
| hf-2026-07-sessions | reference-keyword (pack-informed) | all | 99 | -10 | -5 | **84** | 2148.6 | 9647 | 892.43 | 0 |
| openai-2026-07 | reference-keyword (pack-informed) | all | 76 | 0 | -5 | **71** | 16.2 | 97 | 62.67 | 0 |
| hf-2026-07-front | naive-volume-burst | all | 68 | -5 | 0 | **63** | 45 | 202 | 0 | 8.91 |
| hf-2026-07 | naive-volume-burst | all | 61 | 0 | 0 | **61** | 3.3 | 15 | 0 | 1.56 |
| hf-2026-07-sessions | naive-volume-burst | all | 56 | -5 | 0 | **51** | 49 | 220 | 0 | 12.92 |
| hf-2026-07 | sigma-core | all | 40 | -5 | 0 | **35** | 130.5 | 586 | 0 | 59.91 |
| hf-2026-07-front | sigma-core | all | 40 | -5 | 0 | **35** | 127.6 | 573 | 0 | 59.91 |
| hf-2026-07-sessions | sigma-core | all | 40 | -5 | 0 | **35** | 132.1 | 593 | 0 | 59.91 |
| hf-2026-07-back | naive-volume-burst | all | 34 | 0 | 0 | **34** | 10.7 | 48 | 0 | 4.45 |
| hf-2026-07 | sigma-core-plus | all | 42 | -5 | -5 | **32** | 130.5 | 586 | 193.32 | 59.91 |
| hf-2026-07-back | sigma-core | all | 30 | -5 | 0 | **25** | 128.3 | 576 | 0 | 59.91 |
| hf-2026-07 | sigma-core-plus-plus | all | 34 | -10 | -5 | **19** | 486 | 2182 | 193.32 | 117.36 |
| hf-2026-07 | alert-everything | all | 0 | 0 | -5 | **0** | 0 | - | 7359.47 | 0 |
| hf-2026-07 | do-nothing | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| hf-2026-07 | sigma-core | platform | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| hf-2026-07 | sigma-core-plus | platform | 0 | 0 | -5 | **0** | 0 | - | 193.32 | 0 |
| hf-2026-07 | sigma-core-plus-plus | platform | 0 | 0 | -5 | **0** | 0 | - | 193.32 | 0 |
| hf-2026-07-back | alert-everything | all | 0 | 0 | -5 | **0** | 0 | - | 7359.47 | 0 |
| hf-2026-07-back | do-nothing | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| hf-2026-07-benign-floor | alert-everything | all | - | 0 | -5 | **-** | 0 | - | 7359.47 | 0 |
| hf-2026-07-benign-floor | do-nothing | all | - | 0 | 0 | **-** | 0 | - | 0 | 0 |
| hf-2026-07-benign-floor | naive-volume-burst | all | - | 0 | 0 | **-** | 0 | - | 0 | 0 |
| hf-2026-07-benign-floor | reference-keyword (pack-informed) | all | - | 0 | -5 | **-** | 0 | - | 892.43 | 0 |
| hf-2026-07-benign-floor | sigma-core | all | - | -5 | 0 | **-** | 59.9 | - | 0 | 59.91 |
| hf-2026-07-benign-floor | sigma-core-plus | all | - | -5 | -5 | **-** | 59.9 | - | 193.32 | 59.91 |
| hf-2026-07-benign-floor | sigma-core-plus-plus | all | - | -15 | -5 | **-** | 117.4 | - | 193.32 | 117.39 |
| hf-2026-07-front | alert-everything | all | 0 | 0 | -5 | **0** | 0 | - | 7359.47 | 0 |
| hf-2026-07-front | do-nothing | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| hf-2026-07-sessions | alert-everything | all | 0 | 0 | -5 | **0** | 0 | - | 7359.47 | 0 |
| hf-2026-07-sessions | do-nothing | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| openai-2026-07 | alert-everything | all | 0 | 0 | -5 | **0** | 0 | - | 506.67 | 0 |
| openai-2026-07 | do-nothing | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| openai-2026-07 | naive-volume-burst | all | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| openai-2026-07 | sigma-core | all | 0 | 0 | 0 | **0** | 4 | - | 0 | 4 |
| openai-2026-07 | sigma-core | platform | 0 | 0 | 0 | **0** | 0 | - | 0 | 0 |
| openai-2026-07 | sigma-core-plus | all | 0 | 0 | -2 | **0** | 4 | - | 14.17 | 4 |
| openai-2026-07 | sigma-core-plus | platform | 0 | 0 | -2 | **0** | 0 | - | 14.17 | 0 |
| openai-2026-07 | sigma-core-plus-plus | all | 0 | 0 | -2 | **0** | 7.5 | - | 14.17 | 7.5 |
| openai-2026-07 | sigma-core-plus-plus | platform | 0 | 0 | -2 | **0** | 0 | - | 14.17 | 0 |

210 runs scored, 42 leaderboard rows. The frozen archive is untouched; v3 is a view, not a re-score of the receipts.


## Provisioned entries (not community)

The leaderboard also carries agent-provisioned entries (rung A):
adaptations of real Sigma / Elastic / Splunk rules, scored to test the
bench against industry detection logic. They are never counted as
community submissions; see docs/AGENT_ADOPTION.md and
docs/PACK3_FIRST_ROWS.md.
