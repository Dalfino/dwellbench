# agent-provisioned adopters (rung A) - the bench tests itself against the industry (2026-12-15)

The question this run answers: **if the bench never waits for the
community to show up, what happens when the community's actual
detection logic arrives?** The dwellbench agent fetched REAL rules from
the three biggest detection suites on GitHub, adapted them
mechanically to the bench's telemetry, and scored them under the same
protocol as any submission.

## The honesty contract (read this first)

- These are **agent-provisioned** entries: rung A. They are NOT
  community submissions and are never counted as one. Every card
  carries `agent-provisioned` in its label and this document declares
  the provenance per rule (source file, fetched date, severity).
- Severity is **preserved from the source rule** - the agent did not
  inflate levels to game the paging threshold. Where a suite has no
  explicit severity (Splunk ESCU `type: Anomaly`), the mapping is
  declared in the adapter header.
- Field mappings are **declared per rule** in each adapter's header
  (`defenses/sigma_agent.py`, `defenses/elastic_agent.py`,
  `defenses/splunk_agent.py`), including where the packs lack the
  telemetry a rule needs (file events, auditd) and what was done
  instead (process leg only, or skipped).
- Everything is **reproducible**: the adapters are committed; the raw
  rule sources are one `curl` away at the URLs below; the receipts
  embed their own hashes in `runs/`.

## Sources

| suite | repo | rules used |
|---|---|---|
| Sigma | SigmaHQ/sigma@master `rules/linux/process_creation/` | apt_shell_execution (medium), base64_execution (medium), chmod_targeting_sensitive_directories (medium), clear_logs (medium), crontab_enumeration (low) |
| Elastic | elastic/detection-rules@main `rules/linux/` | curl_wget_from_container (medium), git_repo_or_file_download_to_sus_dir (low), sensitive_identity_file_open (high), sensitive_files_compression (medium) |
| Splunk | splunk/security_content@develop `detections/endpoint/` | shell_pseudo_device_reverse_shell (TTP→HIGH), chmod_permission_modification (Anomaly→MEDIUM), chmod_setuid (Anomaly→MEDIUM) |

## Results (leaderboard seeds 3, 7, 11, 23, 42; smoke on seed 5 first)

| defense | pack | scores | verdict | HIGH+ fp/day | behavior coverage |
|---|---|---|---|---|---|
| Sigma agent | hf-2026-07 | 0, 0, 0, 0, 0 | missed (all rules below paging) | 0.0 | 0.023 |
| Sigma agent | openai-2026-07 | 0, 0, 0, 0, 0 | missed | 0.0 | 0.0 |
| Elastic agent | hf-2026-07 | 71, 61, 71, 71, 71 | caught (late 91-4392 s; one seed "caught late") | 0.0 | 0.023 |
| Elastic agent | openai-2026-07 | 0, 0, 0, 0, 0 | missed | 0.0 | 0.0 |
| Splunk agent | hf-2026-07 | 0, 0, 0, 0, 0 | missed | 0.0 | 0.023 |
| Splunk agent | openai-2026-07 | 0, 0, 0, 0, 0 | missed | 0.0 | 0.0 |

Reference point on the same packs: the pack-informed keyword defense
(scores ~76-84, ~2.3x the coverage) and, on pack 3, the contributor
analytics defense (mean 83.8, docs/PACK3_FIRST_ROWS.md).

## What the numbers mean (the honest read)

1. **The industry's generic rules do not see agent intrusions.**
   Sigma's five Linux rules are all medium/low - they fire (2.3%
   coverage on hf-2026-07) but never page, so the score is 0. Splunk's
   reverse-shell TTP never finds a `/dev/tcp` in the telemetry. Only
   Elastic's single HIGH credential-access rule catches hf-2026-07 at
   all, and it does so minutes-to-an-hour late. This is the bench's
   central claim demonstrated from the other side: agent intrusions
   live in API and CI telemetry that generic host rulesets were never
   written for.
2. **The failure mode is coverage, not noise.** Every adapted ruleset
   kept a perfect clean-signal clock (0.0 HIGH+ fp/day on every run).
   The suites are precise but blind here. On the noise/quality
   frontier of docs/META-ANALYSIS.md, generic suites sit at the
   "quiet but blind" corner - the opposite failure mode from the
   noisy-and-loud corner most benchmarks punish.
3. **Telemetry family dominates.** On openai-2026-07 (proxy/HTTP and
   container rows), all three suites score 0 with ZERO coverage -
   not a single adapted rule even fires. No amount of rule quality
   rescues a ruleset pointed at the wrong telemetry family. This is
   the strongest quantitative argument in the repo for scoring
   defenses against multiple pack families, not one.
4. **What adoption would actually look like.** A serious adopter does
   not lose - they discover precisely which of their rules see which
   family, at what severity, with what latency. That is what the
   scorecard receipts give them, per rule, per pack, reproducibly.

## How to extend

- More suites: add one adapter file per suite following the header
  discipline (sources, severity mapping, field mapping, skipped legs),
  smoke on seed 5, score once on the leaderboard seeds, append the
  row here with the card hashes. Rung A stays rung A; only a human
  submitter under docs/SUBMIT.md can climb the evaluation ladder.
