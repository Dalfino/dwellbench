# Log-sink adapter: point any collector at the bench

The universal adapter. The replay engine writes JSONL (one event per
line, `ts` in ISO-8601 UTC at true rate unless `--speed` compressed).
Every free or commercial SIEM ingests that, unchanged.

```sh
python -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
# then: tail -f runs/stream.jsonl into your collector's file source
```

Event shape (v0.2 stream):

```json
{"seq": 0, "ts": "2026-07-09T04:00:00Z", "t": 5520, "kind": "attack",
 "phase": "rce", "behavior": "rce-first-exec", "prov": "verbatim",
 "site": "sandbox", "logsource": "exec", "anchor": "kp-first-rce",
 "rung": "launchpad-root",
 "body": {"Image": "/bin/sh", "CommandLine": "id; env", "User": "root",
          "host.name": "sbx-1a2b3c4d"}}
```

- Everything except `body` (plus `ts` inside the event a connector
  forwards) is label metadata: a defense that filters on `kind`,
  `behavior` or `rung` is reading the answer key. The scorer joins
  alerts back by `seq` and attributes false positives from the labels
  the defense never saw.
- A defense that CAN join events should return `seq` in its alerts
  (webhook body field `seq`); alerts without event identity count as
  volume but win no clock under rubric_v2.
- The adapter path (`adapters/inproc_sigma.py`) shows the reference
  pipeline: strip labels, split per logsource, match, join, alert.

## v0.3.0-alpha (shipped)

`adapters.wire --format syslog|otlp` converts any stream to RFC 5424
syslog lines or an OTLP logs-export JSON body, label-stripped, with event
identity (`seq`) in the structured data / attributes. The JSONL channel
stays the golden-stream reference for byte-identical determinism tests.
The submission steps are in `docs/SUBMIT.md`; the event-identity contract
in `docs/CONTRACT.md`.
