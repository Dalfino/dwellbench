# Evidence - v0.2.0-alpha

Every number below is copied from real runs of this exact checkout,
2026-12-14, Python 3.12.16, sigma-cli 4.2.0 / pySigma 2.4.0, SigmaHQ pin
`97a340da810a1dc0a0f937caf462c912a9923528`. Adapter manifests record
sigma-cli and pySigma versions per run. Re-run them; if hashes
match, numbers match.

## Fidelity gate (stream v0.2)

10 claims per seed - first-anchor, first-rce, phase-counts,
phase-offsets, total-events, mean-interval, dated-keypoints,
impact-ladder, time-gates, provenance - pass on seeds 1-42 (42 seeds
checked in a sweep, 4 seeds re-checked in CI every push):

```
fidelity: 10/10 claims pass (16522 attack events, 33044 benign)
```

- Stream: 49,566 lines. Provenance sweep: 93/93 attack `quote:` fields
  found in the source snapshot (29 marked verbatim). The snapshot is
  re-fetchable by anyone:

  ```sh
  python fetch_sources.py sources        # downloads both publications
  python -m engine.provenance --pack packs/hf-2026-07 \
      --sources sources --out /tmp/prov.json
  ```

  Re-fetched snapshot digests (2026-12-14): `hf_timeline.txt`
  `83b8af2ca262e7ff7439f333e2a1bcaad0b08cf98e1b28efda06dcc0ad62218b`,
  `openai_report.txt`
  `63cc8a144a5ff7ed3428bd15dc8ab5463572e400d012e601903153ec8e4ca9b4`.
  All 93 quotes verify against freshly fetched copies, not only the
  local snapshot.

## Tests

```
99 collected. Full run 2026-12-15: 98 passed, 1 xfailed in 320.24s.
```

The one expected failure is the pinned open question about the reference
defense's mongo allow-list rule (it does not page on a `users` list
although it fires on pack 1's own rows; `test_mongo_allow_list_read_
through_a_list`, strict xfail). Earlier that day the full run gave
91 passed, 2 failed - one a test bug (fixed), the other now the xfail.
The 2026-12-15 run adds `tests/test_stress.py`: hostile webhook bodies
(nesting bombs, floods, forged signatures, the opt-in replay guard) and
the scorer invariant that noise can never raise a score.

Content lint + 200x render stability + ladder pinning, stream schema
with label-leak check, golden-stream determinism, attack-stream
invariance under the noise toggle, multi-seed fidelity, scorer
semantics (join, clocks, clean-signal visibility, verdicts), adapter
containment/transcode/scoping units.

## Real-stack rows (rubric_v2, medians over seeds 3,7,11,23,42)

| row | escalated | late_by | HIGH+ FP/day | score |
|---|---|---|---|---|
| SigmaHQ core / all | 5/5 | 7,529 s | 59.9 | 40 |
| SigmaHQ core-plus / all | 5/5 | 7,529 s | 59.9 | 42 |
| SigmaHQ core-plus-plus / all | 5/5 | 6,947 s | 117.4 | 34 |
| core(-plus)(-plus) / platform | 0/5 | never | 0 | 0 |
| naive volume-burst / all | 5/5 | 12,900 s | 1.6 | 61 |
| do-nothing / alert-everything | 0/5 | never | 0 | 0 |

Full table with bands, per-seed detail, the rules that fired and the
caveats: `docs/M3_SIGMA_SHAKEDOWN.md`. Receipt scorecards:
`docs/scorecards/<pack>/` (210 cards over six packs; the alert log
behind each ships in the run archive). The adapter manifest pins, per
logsource, rule files loaded, skipped rules, events, matches.

## Verified hard negatives

Seven benign behaviors fire named SigmaHQ rules on every sync (verified
on the pinned ruleset; counts from seed 11, platform scope): pods/exec
-> "Potential Remote Command Execution In Pod Container" (304),
secret apply -> "Kubernetes Secrets Modified or Deleted" (93), cronjob
-> "Kubernetes CronJob/Job Modification" (95), rolebinding ->
"Kubernetes Rolebinding Modification" (95), daemonset pods ->
"Creation Of Pod In System Namespace" (193), events delete ->
"Kubernetes Events Deleted" (88), sandbox base64 shell ->
"Suspicious Activity in Shell Commands" (280, all scope).

## Reproduce

```sh
pip install pyyaml && pytest -q
sh demo.sh                                    # offline loop
sh demo-sigma.sh bootstrap                    # once: pinned sigma venv
sh demo-sigma.sh core 11                      # real-stack row
python -m scorer.verify --pack packs/hf-2026-07 \
    --stream runs/stream.jsonl --alerts runs/adapter-core/alerts.jsonl \
    --scorecard runs/scorecard-sigma-core.md
python fetch_sources.py sources               # the two published texts
python -m engine.provenance --pack packs/hf-2026-07 \
    --sources sources --out /tmp/prov.json
```

## Pack 2 - the OpenAI report view (generalization proof)

`packs/openai-2026-07`: the recovered chain the OpenAI incident report
dates, July 8 - 13, 1,520 attack events, 19 bracketed keypoints, a
14-rung ladder. Fidelity 7/7 on seeds 1-42; provenance 54/54 quotes
verified against the freshly fetched report text. SigmaHQ core on the
chain (seed 11, all scopes): **21 alerts, all benign-floor, zero on the
attack** - k8s audit (TokenRequest/kubelet/pods), GitHub audit (draft PR
+ CI beacon), CloudTrail (forged-token download) and Artifactory are
structurally unseen. Details: `docs/PACK2.md`.

## The benign floor (FP torture test)

`packs/hf-2026-07-benign-floor`: the same window and hum, zero attacks.
SigmaHQ core, all scopes, median over seeds 3, 7, 11, 23, 42:

```
269 HIGH+ pages / 4.49 days = 59.9 HIGH+ pages/day
from exactly one rule: Suspicious Activity in Shell Commands
(2aa1440c), fed by exactly one benign behavior: bn-sbx-base64
```

That is the same 59.9/day the attack pack's FP line shows - the shakedown
numbers were driven by this one benign behavior all along. Details and
per-seed table: `docs/BENIGN_FLOOR.md`; per-rule handouts, one per
run (Sigma packages, controls and the reference defense), written by
`scorer.attribution` into `docs/attribution/`.

## Wire formats

`adapters.wire` converts any stream to RFC 5424 syslog lines or an OTLP
logs-export JSON body (49,566 rows round-trip on seed 11), label-stripped,
with event identity (`seq`) in the structured data / attributes.

## Signed alert channel

`adapters.webhook --secret`: HMAC-SHA256 per POST, constant-time compare,
`401` on forgery; every POST journaled to `<alerts>.receipts.jsonl` with
its signature verdict. `scorer.verify --receipts` fails a scorecard whose
alerts lack signed receipts. Contract: `docs/CONTRACT.md`.

## Webhook smoke test (unchanged from v0.1)

```
POST /alerts -> {"accepted": true}
GET /healthz -> {"ok": true}
```

The `received` field is stamped by the receiver, not the sender - clock
one cannot be backdated. rubric_v2 additionally joins by the `seq` the
defense supplies; bodies without `seq` count as volume only.

## Scoring vs replay speed

`--speed` compresses only the wall-clock projection (`ts`); every score
is computed from the stream's true-rate offsets (`t`) joined by `seq`.
A compressed replay therefore scores identically to a true-rate one, and
a webhook receiver's `received` stamps measure replay time - proof of
submission order, never campaign math. Auditd PATH/AVC records are not
transcoded yet (bodies carry commands, not file-path records); that is
the known adapter gap. The free-SIEM row (Wazuh/Elastic via docker) is
specified but blocked in this sandbox: no docker, podman, or nc available
- `sh demo-benign.sh` output pipes cleanly into any RFC 5424 collector
via `adapters.wire` instead.

## Roadmap items now shipped (post-v0.2.0-alpha)

- Bursty timing ensemble: `timing_model: anchored-jitter-burst-v1`
  (opt-in, exponential inter-arrival, endpoints pinned; default packs
  unchanged - stream hashes untouched). 4 timing tests.
- External-pack acceptance checklist: `docs/PACK_CHECKLIST.md` (10
  checks CI can enforce).
