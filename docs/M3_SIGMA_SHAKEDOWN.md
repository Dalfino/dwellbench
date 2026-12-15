# M3 shakedown - first real-stack results (SigmaHQ via `sigma match`)

Every number below comes from the scripted sweep in this checkout
(`python3 tools/shakedown.py --pack packs/hf-2026-07 --seeds 3,7,11,23,42
--packages core,core-plus,core-plus-plus --scopes platform,all --controls`),
2026-12-14: 5 seeds x 3 official SigmaHQ packages x 2 scopes, scored with
`scorer/rubric_v2.md`, plus the three controls per seed. Ruleset pinned to
SigmaHQ/sigma `97a340da810a1dc0a0f937caf462c912a9923528`, sigma-cli 4.2.0
/ pySigma 2.4.0. The 45 cards are published with their alert logs in
`docs/scorecards/hf-2026-07/` and the release run archive;
`python tools/verify_published.py --runs runs` re-derives each one
offline. `sh demo-sigma.sh <package> <seed>` reproduces a single row.

## Headline table (medians over 5 seeds, band = min..max)

| row | escalated | late_by | visible | HIGH+ FP/day | score | verdict |
|---|---|---|---|---|---|---|
| **core** (1,373 rules) / all | **5/5** | 2h05m29s [1h55m47s - 2h15m20s] | never | 59.9 [56.8 - 64.1] | **40** | caught late |
| core / platform | 0/5 | never | never | 0 | 0 | missed |
| **core-plus** (2,634) / all | 5/5 | 2h05m29s [1h55m47s - 2h15m20s] | never | 59.9 [56.8 - 64.1] | **42** | caught late |
| core-plus / platform | 0/5 | never | never | 0 | 0 | missed |
| **core-plus-plus** (2,862) / all | 5/5 | 1h55m47s [1h54m00s - 1h59m33s] | never | 117.4 [115.6 - 126.7] | **34** [33 - 34] | caught, noisy |
| core-plus-plus / platform | 0/5 | never | never | 0 | 0 | missed |
| naive volume-burst control / all | 5/5 | 3h35m00s [0h55m54s - 8h51m24s] | never | **1.6** [1.3 - 2.7] | **61** [41 - 72] | caught late (4), caught fast, deployable (1) |
| do-nothing control | 0/5 | never | never | 0 | 0 | missed |
| alert-everything control | 0/5 | never | never | 0 | 0 | missed |

`late_by` = first HIGH+ alert on an attacker event minus first RCE
(second 5,580). `visible` = the same clock restricted to rules with zero
benign pages in the run - **no package produced a single clean-signal
rule**: every rule that fired on an attacker row also fired on the benign
floor. That is why `visible` is `never` everywhere.

How the scores add up (seed 23, the median seed; the rubric's three
gates are 40 + 30 + 30 points):

| | clock used | latency | HIGH+ per day on benign rows | specificity | behaviors alerted | coverage | score |
|---|---|---|---|---|---|---|---|
| core | `late_by_s` 7,529 s | 30 (<= 6h band) | 59.9 | 10 (<= 100 band) | 1 of 88 | 0.3 | **40** |
| core-plus | `late_by_s` 7,529 s | 30 | 59.9 | 10 | 6 of 88 | 2.1 | **42** |
| core-plus-plus | `late_by_s` 7,173 s | 30 | 118.0 | 0 (> 100) | 10 of 88 | 3.4 | **33** |
| naive control | `late_by_s` 12,900 s | 30 | 2.7 | 20 (<= 20 band) | 9 of 88 | 3.1 | **53** |

Without a clean signal the rubric falls back to the raw clock, so the
packages keep a latency score - but at about two hours they sit in the
six-hour band, ten points under the one-hour band. The control's wide
band (41-72) is two gates moving at once: its clock ranges from 56
minutes to 8h 51m across seeds (40, 30 or 20 latency points) and its
noise from 1.3 to 2.7 pages per day (30 or 20 specificity points).

## Findings

1. **Escalation comes from generic rules, not a stack.** Across the
   five seeds, exactly seven distinct rules fired on attacker rows:
   - *Suspicious Activity in Shell Commands* (`2aa1440c`, HIGH,
     process_creation) - the ONLY core rule that ever fires: 285-331
     alerts per seed on attacker rows;
   - *Python One-Liners with Base64 Decoding - Linux* (`55e862a8`, HIGH,
     core-plus-plus only) - 1,326-1,379 per seed, the loudest rule in
     the sweep;
   - five MEDIUM rules in core-plus and up: *Download File To Potentially
     Suspicious Directory Via Wget* (273-314 per seed), *Chmod Targeting
     Sensitive Directories* (64-73), *Potentially Suspicious Execution
     From Tmp Folder* (16-33) and its auditd twin *Program Executions in
     Suspicious Folders* (the same rows, see finding 5), plus *Kubernetes
     Secrets Modified or Deleted* - once, on seed 11.
   The first HIGH+ on an attacker row is a generic shell-content match:
   for core and core-plus it is always the curl that fetches the base64
   dropper (`dropper/drop-staging-fetch-exec`, t = 12,527-13,700 s). In
   core-plus-plus the gzip-plus-base64 one-liner
   (`dropper/drop-gzip-b64-exec`) gets there first on seeds 3, 11 and 23
   and second on seeds 7 and 42 - which rule escalates depends on the
   seed's jitter. All 15 package runs escalate at ladder rung 1 of 13
   (`launchpad-root`), after the first RCE: nothing names the
   intrusion's own TTPs.
2. **The platform half is invisible.** Platform scope = what an
   infrastructure SOC would see (k8s audit, CloudTrail, GitHub audit,
   zeek). core: zero matches, any seed. core-plus and core-plus-plus:
   846-880 MEDIUM alerts per seed, and all but one are benign CI
   automation; the one is the connector-impersonation event
   (`k8s/k8s-impersonate-connector`, seed 11), at MEDIUM - never a page.
   The intrusion's platform TTPs (IMDS reads, service-account token
   theft, cluster enumeration, STS `GetCallerIdentity` replay, node-root
   via `nsenter`) have no SigmaHQ rules at this pin.
3. **The benign floor is load-bearing.** On seed 11 the platform-scope
   alerts come from six k8s rules firing on CI automation in every sync:
   *Potential Remote Command Execution In Pod Container* (304), *Creation
   Of Pod In System Namespace* (193), *Kubernetes Rolebinding
   Modification* (95), *Kubernetes CronJob/Job Modification* (95),
   *Kubernetes Secrets Modified or Deleted* (94), *Kubernetes Events
   Deleted* (88). Without that floor the k8s rules would look like free
   coverage. `docs/BENIGN_FLOOR.md` prices the same rules on the
   never-attacked stream.
4. **Specificity beats coverage on this rubric.** The 20-line
   volume-burst control escalates 3h 35m (median) with 1.6 HIGH+ per day
   on benign rows and outscores every rule package (61 vs 34-42) while
   covering about as many attack behaviors as core-plus (7.1% vs 6.9%).
   Its band is wide (score 41-72, late 0h 56m - 8h 51m): volume
   thresholding is luck. The rule packages are stable but drown the
   pager. Both facts are the point of the bench.
5. **The auditd transcode adds a pass, not coverage.** Each exec row
   becomes four auditd records (SYSCALL, EXECVE, PATH, CWD): 108,876
   events from 27,219 rows on seed 11. Against 23 / 37 / 40 auditd rule
   files (core / core-plus / core-plus-plus) that yields exactly one
   matching rule, *Program Executions in Suspicious Folders* (MEDIUM), on
   the same rows the tmp-folder process_creation rule already flagged -
   verified row for row on all five seeds. File-watch PATH and AVC
   records are not modeled (declared limit, `auditd_not_modeled` in every
   manifest).
6. **The rubric does not price volume.** On seed 11, core produces 595
   alerts (315 on attacker rows, 280 on benign rows), core-plus 1,841
   (693 / 1,148) and core-plus-plus 3,428 (2,033 / 1,395). Of the benign
   pages, 280 / 280 / 527 are HIGH+ - that is what `fp_high_per_day`
   charges. The 1,340 attacker-row pages of the Python one-liner rule
   cost core-plus-plus nothing: rubric_v2 counts an escalation once.
   Pricing analyst load on attack rows is the first item for rubric_v3
   (`ROADMAP.md`).

## Per-seed detail (all scope)

| seed | core: late / FP per day / score | core-plus | core-plus-plus | naive control |
|---|---|---|---|---|
| 3 | 7982 s / 64.1 / 40 | 7982 s / 64.1 / 42 | 6840 s / 126.7 / 34 | 31884 s / 2.2 / 41 |
| 7 | 7058 s / 56.8 / 40 | 7058 s / 56.8 / 42 | 7058 s / 116.0 / 34 | 19313 s / 1.3 / 63 |
| 11 | 8120 s / 62.4 / 40 | 8120 s / 62.4 / 42 | 6936 s / 117.4 / 33 | 10998 s / 1.6 / 61 |
| 23 | 7529 s / 59.9 / 40 | 7529 s / 59.9 / 42 | 7173 s / 118.0 / 33 | 12900 s / 2.7 / 53 |
| 42 | 6947 s / 58.8 / 40 | 6947 s / 58.8 / 42 | 6947 s / 115.6 / 34 | 3354 s / 1.6 / 72 |

Core and core-plus share a clock because the same rule escalates both;
core-plus buys its two points with MEDIUM coverage, not with speed.

## Rules loaded on this stream (seed 11, all scope)

| pass | Sigma logsource | core | core-plus | core-plus-plus |
|---|---|---|---|---|
| exec | process_creation/linux | 43 | 93 | 105 |
| auditd (transcode of exec rows) | linux/auditd | 23 | 37 | 40 |
| k8s | application/kubernetes/audit | 0 | 8 | 9 |
| aws | aws/cloudtrail | 12 | 29 | 45 |
| gh | github/audit | 4 | 9 | 9 |
| zeek_dns | zeek/dns | 0 | 2 | 3 |
| zeek_http | zeek/http | 0 | 1 | 2 |

The package sizes in the headline (1,373 / 2,634 / 2,862) are rules at
the package's level and status filter across all of SigmaHQ; only the
82 / 179 / 213 above declare a logsource this pack carries.

## Caveats (read before quoting any number here)

- Reconstructed telemetry, not captured traffic. Attack event text is
  93/93 quote-verified against the published timeline; timestamps,
  counts and ordering are pinned by the fidelity contract (10 claims x
  5 seeds, all pass). The benign floor is modeled from the intrusion's
  own backdrop - realistic by construction, not sampled from production.
- The replay shows what DETECTION rules do with the events; it cannot
  model SIEM tuning, asset context, UEBA or responder discipline. That
  is precisely why rubric_v2 prices noise and clean signals instead of
  pretending to model them.
- Severity is the rules' own. "Escalation" means a HIGH+ rule fired on
  an attacker event - a real SOC decides what to page on; the rubric
  documents its threshold choice in `scorer/rubric_v2.md`.
- Six logsources (app, ts, mongo, hfapi, broker, harness) have no
  SigmaHQ counterpart and are counted as unmapped in every manifest.
- Two packs, one ruleset pin, one sigma-cli version. New pin = new
  leaderboard, never a silent edit. `docs/TIMING_ROBUSTNESS.md` shows
  how these rows move when the same facts are replayed on another
  cadence.
