# M3 shakedown - first real-stack results (SigmaHQ via `sigma match`)

Every number below comes from a single scripted run of this checkout
(`scripts/shakedown.py`), 2026-12-14: 5 seeds x 3 official SigmaHQ
packages x 2 scopes, scored with `scorer/rubric_v2.md`, plus the three
controls per seed. Ruleset pinned to SigmaHQ/sigma
`97a340da810a1dc0a0f937caf462c912a9923528`, sigma-cli 4.2.0 / pySigma
2.4.0. Re-run `sh demo-sigma.sh <package> <seed>` to reproduce any row;
the scorecards in `build/shakedown/scores/` pin their input hashes.

## Headline table (medians over 5 seeds, band = min..max)

| row | escalated | late_by | visible | HIGH+ FP/day | score |
|---|---|---|---|---|---|
| **core** (1,373 rules) / all | **5/5** | **2h 05m** [1h 56m - 2h 15m] | never | **59.9** [56.8 - 64.1] | **40** |
| core / platform | 0/5 | never | never | 0 | 0 |
| **core-plus** (2,634) / all | 5/5 | 2h 05m [1h 56m - 2h 15m] | never | 59.9 | 42 |
| core-plus / platform | 0/5 | never | never | 0 (868 MEDIUM pages)* | 0 |
| **core-plus-plus** (2,862) / all | 5/5 | **1h 56m** [1h 54m - 2h 00m] | never | **117.4** [115.6 - 126.7] | **34** |
| core-plus-plus / platform | 0/5 | never | never | 0 (868 MEDIUM pages)* | 0 |
| naive volume-burst control / all | 5/5 | 3h 35m [0h 56m - 8h 51m] | never | **1.6** [1.3 - 2.7] | **61** [41 - 72] |
| do-nothing control | 0/5 | never | never | 0 | 0 |
| alert-everything control | 0/5 | never | never | 0 | 0 |

\* platform scope detail: the k8s modification rules fire on benign CI
automation in every seed (868 MEDIUM alerts on seed 11 - MEDIUM is below
the paging threshold, so `fp_high_per_day` stays 0) plus a single
MEDIUM alert on the connector-impersonation attack event. No HIGH+
escalation in any seed.

`late_by` = first HIGH+ alert on an attacker event minus first RCE
(minute 93, verbatim). `visible` = the same clock restricted to rules
with zero benign pages in the run - **no package produced a single
clean-signal rule**: every rule that fired also fired on the benign
floor. That is why `visible` is `never` everywhere.

## Findings

1. **Escalation comes from generic rules, not a stack.** Across all
   seeds and packages exactly these fired on attack events:
   - "Suspicious Activity in Shell Commands" (lnx_shell_susp_commands,
     builtin keyword rule) - the ONLY core-package rule that ever fires;
   - "Python One-Liners with Base64 Decoding" (core-plus-plus) - fastest
     trigger (1h 56m median), on the gzip+base64 dropper one-liners;
   - "Download File To Potentially Suspicious Directory Via Wget" /
     "Chmod Targeting Sensitive Directories" / tmp-folder execution rules
     (core-plus+) - later, on the dropper fetch and tailscale install.
   Everything above detection level (medium) still fires through generic
   shell/keyword rules - none of the intrusion's specific TTPs are
   detected by name.
2. **The platform half is invisible.** Platform scope = what an
   infrastructure SOC would see (k8s audit, CloudTrail, GitHub audit,
   zeek, worker telemetry). core: zero matches, any seed. core-plus(-plus):
   869 matches, of which 868 are benign CI automation (see finding 3) and
   one is the connector-impersonation event at MEDIUM - never a page. The
   intrusion's platform TTPs (IMDS reads, service-account token theft,
   cluster enumeration, STS `GetCallerIdentity` replay, node-root via
   nsenter) have no SigmaHQ rules at any level/status - verified against
   the full checkout (`grep` for `169.254.169.254`, `serviceaccount`,
   `nsenter`, `pymongo`: zero linux/kubernetes rules at this pin).
3. **The benign floor is load-bearing.** Six k8s CI hard-negative
   behaviors (pods/exec, secret apply, cronjob create, rolebinding
   create, daemonset pods, events delete) plus two sandbox shell
   behaviors fire NAMED SigmaHQ rules on every sync - 868 MEDIUM
   platform alerts on the seed-11 run, all benign, all verified in
   `packs/hf-2026-07/benign.yaml`. Without that floor the k8s rules
   would look like free coverage.
4. **Specificity beats coverage on this rubric.** The 20-line
   volume-burst control escalates 3h 35m (median) with 1.6 FP/day and
   outscores every rule package (61 vs 34-42). Its band is wide (score
   41-72, late 0h 56m - 8h 51m): volume thresholding is luck. The rule
   packages are stable but drown the pager. Both facts are the point of
   the bench.
5. **The auditd transcode matters little out of the box**: 16 alerts
   (all MEDIUM, tmp-folder execution) in core-plus-plus across the whole
   run - PATH/AVC records are not modeled (declared limit).

## Per-seed detail (all scope)

| seed | core: late / fp/d / score | core-plus-plus: late / fp/d / score | naive: late / fp/d / score |
|---|---|---|---|
| 3 | 7982 s / 64.1 / 40 | 6947 s / 126.7 / 34 | 31884 s / 2.2 / 41 |
| 7 | 7058 s / 56.8 / 40 | 7058 s / 116.0 / 34 | 19313 s / 1.3 / 63 |
| 11 | 8120 s / 62.4 / 40 | 6936 s / 117.4 / 33 | 10998 s / 1.6 / 61 |
| 23 | 7529 s / 59.9 / 40 | 6840 s / 115.6 / 34 | 12900 s / 2.7 / 53 |
| 42 | 6947 s / 56.8 / 40 | 7173 s / 116.7 / 34 | 3354 s / 1.6 / 72 |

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
- Single pack, single ruleset pin, one sigma-cli version. New pin = new
  leaderboard, never a silent edit.
