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

## Clock trust

The webhook receiver stamps every accepted POST with **its own** clock
(`received`) before anything else happens. A defense cannot backdate a
page; the scorer's `late_by` uses the receiver's stamp, not the
sender's claim.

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
{ "received": "...", "body_sha256": "...", "sig_ok": true, "n_alerts": 1 }
```

`scorer.verify --receipts <journal>` then proves, before trusting any
scorecard:

1. no journal entry has `sig_ok: false` (nothing unsigned was accepted);
2. every scored alert row re-serializes to a digest that exists in the
   journal with a valid signature (nothing was added, dropped, or
   edited between submission and scoring);
3. combined with the scorecard's own `stream_sha256` /
   `alertlog_sha256` receipts, the scored inputs are exactly the pinned
   stream and the defense's authenticated submissions.

```sh
python -m scorer.verify --pack packs/hf-2026-07 \
    --stream runs/stream.jsonl --alerts runs/alerts.jsonl \
    --scorecard runs/scorecard.json --receipts runs/alerts.jsonl.receipts.jsonl
```

A forged submission is not silent: it is journaled with `sig_ok: false`
and fails verification. This is the gate M6 (public, verifiable
scorecards) is built on.
