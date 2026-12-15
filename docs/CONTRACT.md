# Event identity and the signed alert channel

How a third party can prove that a scorecard describes the defense's
real behavior - not an edited alert log.

## Event identity

Every stream row carries a globally unique position: `seq` (offset in
the emitted stream). Adapters strip all ground-truth labels before
matching, but each alert they produce carries the `seq` of the stream
row it fired on (or a transport id that resolves to one). The scorer
joins alerts to stream rows by `seq` only - never by count, timestamp
proximity, or body text - so a defense cannot win a clock by paging
generously around an incident; it must name the event it detected.

Bodies without a `seq` still land in the volume line of the rubric but
can never close a detection clock.

A JSON array body is a **batch**: every object in it lands as its own
alert row, all stamped with the POST's time, and each is scored on its
own `seq`.

## Clock trust

The webhook receiver stamps every accepted POST with **its own** clock
(`received`) before anything else happens. A defense cannot backdate a
page: the scorer's `late_by` uses the receiver's stamp, not the
sender's claim. (Under replay the stamp measures submission order, not
campaign time - scores are computed from the stream's true-rate offsets
joined by `seq`.)

## Signed mode

Start the receiver with a shared secret:

```sh
python -m adapters.webhook --secret "$DWB_WEBHOOK_SECRET"
```

Every POST must then carry

```
X-DWB-Signature: sha256=<hexdigest(HMAC-SHA256(secret, raw body))>
```

Constant-time compared; unsigned or forged bodies get `401` and never
reach the alert log. Example for a defense integration:

```python
import hashlib, hmac, json, urllib.request
secret = os.environ["DWB_WEBHOOK_SECRET"]
body = json.dumps({"title": "shell on runner", "severity": "high",
                   "seq": 41203}).encode()
sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:8765/alerts", data=body,
    headers={"X-DWB-Signature": sig, "Content-Type": "application/json"}))
```

## The receipts chain

Every POST - accepted, forged, or unsigned - appends one line to
`<alert log>.receipts.jsonl`:

```json
{ "received": "...", "body_sha256": "...", "sig_ok": true,
  "alerts_sha256": ["..."], "n_alerts": 1 }
```

`alerts_sha256` holds one digest per alert the POST landed (one for a
single object, one per element for a batch). `python -m scorer.verify
--receipts <journal>` then proves, before trusting any scorecard:

1. no journal entry has `sig_ok: false` (a POST that failed its
   signature is a red flag on the submission, not a silent event);
2. every scored alert row re-serializes to a digest that exists in the
   journal under a valid signature, **the same number of times** - so a
   page that was edited, spliced in, or quietly deleted after
   submission fails (a set check would miss a dropped duplicate);
3. every signed alert is still in the alert log (nothing was pruned);
4. combined with the scorecard's own `stream_sha256` /
   `alertlog_sha256` receipts, the scored inputs are exactly the pinned
   stream and the defense's authenticated submissions. A scorecard with
   no receipts fails: numbers without pins are not a submission.

```sh
python -m scorer.verify --pack packs/hf-2026-07 \
    --stream runs/stream.jsonl --alerts runs/alerts.jsonl \
    --scorecard runs/scorecard.json --receipts runs/alerts.jsonl.receipts.jsonl
```

## The stream itself: `--reemit`

The hashes above pin *a* stream, not *the* stream: a submitter could
relabel rows (turn a false page into a "true" one) and re-hash the
file. `--reemit` closes that: verify re-derives the stream from the
pack and the scorecard's seed and requires the hash to match, so the
stream is known to be the emitter's output. It applies to true-rate,
full-floor streams (what the leaderboard runs); add it to every
third-party verification.

```sh
python -m scorer.verify --pack packs/hf-2026-07 \
    --stream runs/stream.jsonl --alerts runs/alerts.jsonl \
    --scorecard runs/scorecard.json --receipts runs/alerts.jsonl.receipts.jsonl \
    --reemit
```

A forged submission is not silent: it is journaled with `sig_ok: false`
and fails verification. This is the gate M6 (public, verifiable
scorecards) is built on, and `tests/test_verify_chain.py` runs the
whole chain - receiver, scorer writer, verifier - on the shipped pack:
a clean chain passes, and every edit of the alert log, the journal or
the stream fails.

## Submitting under this contract

The step-by-step intake (wire stream, signed webhook, `scorer.score
--label`, verification, what to send, and what a scorecard cannot
prove) is in `docs/SUBMIT.md`. `examples/submit_reference.sh` is the
same path in sixty lines of shell, and the release run archive holds
this chain's outputs for all published runs
(`python tools/verify_published.py --runs runs`).

Channel hardening is opt-in on both ends: `adapters/webhook.py
--tolerance SECONDS` refuses POSTs without a fresh `X-DWB-Timestamp`
and bodies it has seen before (senders add the header with
`adapters.webhook.signed_headers(..., timestamp=True)`), and every
refusal is journaled with `"replayed": <reason>`. `SECURITY.md` and
`docs/THREAT_MODEL.md` cover reporting, secret handling, and the
attacks the design already prices in.
