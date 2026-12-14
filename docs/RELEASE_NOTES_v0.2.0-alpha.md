Release notes for v0.2.0-alpha (paste into `gh release create v0.2.0-alpha --notes-file`)

# dwellbench v0.2.0-alpha - the first real-stack proof

An official SigmaHQ ruleset now runs against the replay with `sigma match`,
and the scorer prices noise, not just latency. Highlights:

## New

- **Real Sigma adapter** (`adapters/inproc_sigma.py`): seven label-stripped
  passes (process_creation, auditd SYSCALL+EXECVE transcode, kubernetes
  audit, CloudTrail, GitHub audit, zeek dns/http), per-pass rule
  pre-filtering with sigma-cli's own logsource-containment rule (seconds
  not minutes, same matches), event-identity join back to stream rows,
  rule-level severity alerts, pinned per-run manifest.
- **Official package selection** (`adapters/sigma_ruleset.py`): core
  (1,373) / core-plus (2,634) / core-plus-plus (2,862) rules at pinned
  SigmaHQ commit 97a340da, selected by the upstream release script's own
  level/status keys.
- **Stream v0.2**: per-row provenance (verbatim / modeled / synthetic),
  28 keypoints pinning a 13-rung impact ladder, time gates, benign mix;
  `engine/provenance.py` verifies 93/93 attack quotes, and
  `fetch_sources.py` lets anyone re-fetch the cited publications and
  re-run the check against freshly downloaded copies (digests in
  `docs/EVIDENCE.md`).
- **rubric_v2** (`scorer/rubric_v2.md` + scorer rewrite): alerts join by
  event identity (`seq`); three clocks (`late_by`, clean-signal
  `late_by_visible`, any-severity latency), impact-ladder position at
  escalation, HIGH+ false pages/day, behavior coverage, 0-100 score +
  verdict; `scorer/verify.py` recomputes any scorecard from its hashes.
- **Controls**: naive volume-burst rewritten on stripped telemetry;
  alert-everything (INFO paging) added; do-nothing unchanged.
- **24 tests**, multi-seed fidelity, `demo.sh` (offline) +
  `demo-sigma.sh` (real stack); CI stays offline by design.

## First measured results (medians over 5 seeds, rubric_v2)

| defense | late_by | HIGH+ FP/day | score |
|---|---|---|---|
| SigmaHQ core / all scope | 2h 05m | 60 | 40/100 |
| SigmaHQ core-plus / all | 2h 05m | 60 | 42/100 |
| SigmaHQ core-plus-plus / all | 1h 56m | 117 | 34/100 |
| any package / platform scope | never | 0 | 0 |
| naive volume-burst control | 3h 35m | 1.6 | 61 |
| do-nothing control | never | 0 | 0 |

- No package produced a single clean-signal rule: everything that fired
  on attack events also fired on the benign floor.
- Platform-side TTPs (IMDS, service-account tokens, STS replay, nsenter)
  have zero SigmaHQ coverage at any level/status.
- Details, per-seed bands and caveats: `docs/M3_SIGMA_SHAKEDOWN.md`.

## Verify

```sh
sh demo-sigma.sh bootstrap          # once: pinned sigma-cli 4.2.0 venv
sh demo-sigma.sh core 11            # emit -> SigmaHQ core -> scorecard
python -m scorer.verify --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/adapter-core/alerts.jsonl --scorecard runs/scorecard-sigma-core.md
```
