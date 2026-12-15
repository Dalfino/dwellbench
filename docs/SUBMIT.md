# Submit a defense - the intake protocol

How a third-party detection stack gets a dwellbench scorecard that
anyone can re-verify. Nothing leaves your machine: the pack, the
scorer and the verifier all run locally.

The whole path, scripted, is `sh examples/submit_reference.sh` - read it
first (about sixty lines); this page explains each step and the rules.

## 1. Emit, gate, strip

```sh
python3 -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
python3 -m engine.fidelity --pack packs/hf-2026-07 --stream runs/stream.jsonl
python3 -m adapters.wire --stream runs/stream.jsonl --format jsonl --out runs/stream.wire.jsonl
```

`stream.jsonl` is the **labelled** stream: it carries `kind`, `phase`,
`behavior`, `prov` - the ground truth. Your defense must never read it.
`stream.wire.jsonl` is what a connector delivers: one JSON object per
event with exactly `ts`, `seq`, `site`, `logsource`, `body`.

```json
{"ts": "2026-07-09T03:55:00.000Z", "seq": 41203, "site": "worker",
 "logsource": "exec", "body": {"CommandLine": "...", "Image": "..."}}
```

`seq` is event identity - the position of the row in the emitted
stream. Every alert you page must cite the `seq` it fired on.
`adapters.wire` also speaks syslog (RFC 5424, `seq` in STRUCTURED-DATA)
and OTLP log export JSON, for stacks that want their real transport.
The fidelity gate between emit and strip fails the run if the stream
ever drifts from the pack's published facts.

## 2. Page the signed webhook

```sh
export DWB_WEBHOOK_SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
python3 -m adapters.webhook --port 8766 --out runs/alerts.jsonl &
```

`POST /alerts` with one alert object, or a JSON array to batch. Every
POST must carry `X-DWB-Signature: sha256=<hex of HMAC-SHA256(secret,
raw body)>`; unsigned or forged bodies get `401` and never reach the
alert log. The receiver stamps each accepted alert with its own clock
and journals every POST to `alerts.jsonl.receipts.jsonl`. The full
contract is in `docs/CONTRACT.md`.

```json
{"seq": 41203, "severity": "high", "rule_id": "my-rule-1",
 "rule_title": "shell on runner", "site": "worker", "logsource": "exec"}
```

`severity` is yours and is never regraded: the rubric pages at `HIGH`
and above (`UNKNOWN < INFO < LOW < MEDIUM < HIGH < CRITICAL`). An alert
without a `seq` still lands, but it can never win a clock.

## 3. Score, label, verify

```sh
python3 -m scorer.score --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/alerts.jsonl --seed 11 --label "my-vendor-rules v3" \
    --out runs/scorecard.md
python3 -m scorer.verify --pack packs/hf-2026-07 --stream runs/stream.jsonl \
    --alerts runs/alerts.jsonl --scorecard runs/scorecard.json \
    --receipts runs/alerts.jsonl.receipts.jsonl --reemit
```

`--label` is the name your row carries on the leaderboard.
`scorer.verify` recomputes every field from the pinned inputs, checks
the receipts chain (every scored alert is a row the receiver admitted
under a valid signature, the same number of times) and, with
`--reemit`, re-derives the stream from the pack and seed and requires
the hash to match. `verify: PASS` is the only result that counts.

## 4. What a submission is

A directory, one per seed, holding `scorecard.md`, `scorecard.json`,
`alerts.jsonl`, `alerts.jsonl.receipts.jsonl`, `stream.jsonl` (the
labelled stream the card pins) and the adapter manifest if a ruleset
pin produced the alerts - plus, for a Python defense, the defense file
itself and the exact command line. The release run archive
(`dwellbench-v0.3.0-alpha-runs.tar.xz`) is this layout for all 210
published runs; `python tools/verify_published.py --runs runs` checks
every one offline, with no sigma-cli and no network.

A Python defense can also be run by the harness instead of by you:
`tools/shakedown.py --defense "name=path/to/defense.py:label"` hands it
the label-free wire stream with `--stream/--out` (or `--webhook`) and
scores the result like any other row. That is the strongest form of
submission, because the harness - not the submitter - decides what the
defense sees.

## 5. The rules

- **Leaderboard seeds are 3, 7, 11, 23 and 42.** Develop and tune on
  other seeds (the reference defense used seed 5) and on
  `packs/hf-2026-07-benign-floor`, then freeze and score once. Say
  which seeds you tuned on.
- **Say whether your rules are pack-informed.** Rules written from the
  intrusion report's own quotes are an upper bound for a defender who
  read the report. They are not comparable with out-of-the-box rules
  and are labelled as such on the leaderboard.
- **Never edit `scorer/rubric_v2.md`.** A card pins its hash.
- **New ruleset pin, new rows.** A moved pin is a new leaderboard row,
  never a silent edit of an old one.

## 6. What a scorecard cannot prove (read this before quoting one)

The receipts chain proves the alert log is what was POSTed to the
receiver *on the submitter's machine*. It cannot prove the defense did
not peek at labels: the packs and the seeds are public, so anyone can
emit the labelled stream and page on exactly its attack rows. A
self-run "100" is therefore only as trustworthy as the submitter. What
raises it: open defense code, a run through `tools/shakedown.py
--defense`, or a maintainer-run submission. Secret-salt seeds that no
one can emit in advance are on the roadmap (`ROADMAP.md`); until they
ship, treat third-party cards as claims with evidence, not proofs.

rubric_v2 also leaves two things unpriced, and a submission can exploit
both: the volume of alerts on **attacker** rows (an escalation is
counted once) and every alert below HIGH on benign rows. A defense that
floods the analyst with MEDIUM pages and HIGH pages on attack rows pays
nothing for it. Check `alerts_total` and `fp_on_benign` on any card
before believing its score.

## 7. The reference defense, disclosed

`examples/keyword_defense.py` is the repo's worked example: 57 stdlib
keyword rules (33 HIGH, 22 MEDIUM, 2 LOW) over 13 logsources, run by
`examples/submit_reference.sh` through every step above.

- **Pack-informed.** The rules were written from the pack's public
  `attack.yaml` quotes and `behaviors.yaml` telemetry shapes. This is an
  upper bound for a defender who read the report, not a product.
- **Tuned on the benign floor in-sample**, and on pack 1's development
  seed 5 - never on a leaderboard seed before the frozen run.
- **Frozen** at sha256
  `f72b6d9740672a42f3b902922f08e6fc32b4a29a182cf9518c63ed448897f1d1`,
  then scored once on seeds 3, 7, 11, 23, 42 for pack 1, pack 2 and the
  floor (15 runs, 15 verified, pins unchanged across all of them).
  Any rule edit means re-scoring every seed.
- **Suppression is off by default** (`--suppress`, seconds, opt-in).
  A per-rule hourly window cut pack 1 seed 5 from 22,845 to 2,476
  alerts but dropped the score from 99 to 96 and coverage from 96.5% to
  86.1%: it starved nine behaviors, among them `c2-pastebin-loader`,
  `evas-gzip-encode`, `evas-xor-packing`, `exfil-pastebin-upload` and
  `k8s-sa-token-read`. The first iteration, with no suppression, paged
  zero HIGH+ on the floor (3,955 LOW/MEDIUM alerts on 33,044 rows).

What the frozen run says (cards in `docs/scorecards/*/`, logs and
receipts in the run archive):

| pack | score | escalated by | late_by | HIGH+ per day on the floor | coverage |
|---|---|---|---|---|---|
| hf-2026-07 | 99 on all five seeds | `vendor-debug-shell` (seed 3), `proc-mountinfo-read` (11), `harness-path-injection` (7, 23, 42) | median 7 s [0 - 151 s]; before the first RCE on seed 3 only | 0 | 81-84 of 85-88 behaviors (95.3-96.6%) |
| openai-2026-07 | 76 [75 - 76] | `host-namespace-enter`, every seed | 0 s, 1.6-2.5 days before the first RCE | 0 | 10-11 of 60 behaviors (17-18%) |
| hf-2026-07-benign-floor | no score (no attack) | - | - | 0 | - |

The honest reading of the 99: it is quiet where the rubric looks and
loud where it does not. On pack 1 it emits about 22,600-23,000 alerts
per seed (9.5-9.7k HIGH, 8.9-9.1k MEDIUM, 4.2-4.3k LOW), 28-31 HIGH
rules fire on attacker rows, and 3,985-4,110 LOW/MEDIUM alerts land on
benign rows from seven rules - about 915 a day. Three attack behaviors
are never alerted in any seed (`rce-submit-function`, `rce-c-compile`,
`ia-first-submit`). A SOC would tune this defense hard before using
it; rubric_v2 gives it 99 and calls it deployable because it prices
only HIGH+ pages on benign rows.
