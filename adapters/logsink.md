# Log-sink adapter: point any collector at the bench

The universal adapter. The replay engine writes JSONL (one event per
line, `ts` in ISO-8601 UTC at true rate unless `--speed` compressed).
Every free or commercial SIEM ingests that, unchanged.

## v0.1

```sh
python -m engine.emitter --pack packs/hf-2026-07 --seed 11 --out runs/stream.jsonl
# then: tail -f runs/stream.jsonl into your collector's file source
```

Event shape:

```json
{"seq": 0, "ts": "2026-07-09T04:00:00Z", "t": 5520, "kind": "attack",
 "phase": "recon", "channel": "host.telemetry",
 "technique": "host and environment enumeration",
 "body": {"event": "process", "host": "runner-01", "exe": "/bin/sh", "user": "runner"}}
```

`kind` distinguishes attack events from the benign-automation floor
(`benign`) so the scorer can attribute false positives. Contestants see
the same fields either way - filtering on `kind` is cheating and shows up
in the leaderboard's specificity line.

## v0.2 (declared)

Native syslog (RFC 5424) and OpenTelemetry OTLP emitters, so collectors
ingest over the network without a file tail. The JSONL channel stays the
golden-stream reference for byte-identical determinism tests.
