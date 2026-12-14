"""Wire-format emitters: hand a defense the stream the way it would arrive.

Two formats, both label-stripped (a defense sees `body`, `ts`, and the
fields its transport carries - never kind/phase/behavior/prov/anchor/rung):

- syslog (RFC 5424): one line per event, PRI by logsource severity table,
  HOST = site, APP = logsource, MSGID = transport message id, STRUCTURED-DATA
  carries the event identity (`seq`) so a receiving defense can be scored
  against the stream it actually saw.
      <165>1 2026-07-09T02:28:11.000Z ci-runner-03 exec 4021 - dwellbench
      seq="12" cmd="env"
  Pipe it somewhere real: `cat runs/syslog.txt | nc -u <siem> 514`.

- OTLP (logs export JSON): the request body POST /v1/logs expects - one
  resourceLogs per site, scopeLogs per logsource, logRecords with
  timeUnixNano, severityText, body.stringValue, and attributes (seq,
  transport id). Drop-in for any OTLP collector / vendor endpoint.

Both are deterministic in the stream they are given.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

# PRI = facility*8 + severity. Facility defaults to local0 (16); the
# severity is our transport-level guess from the logsource, not a label
# (the pack never marks events as dangerous - defenses do that).
LOGSOURCE_SEVERITY = {
    "exec": 4,          # warning - shell traffic is ordinary here
    "k8s": 5, "aws": 5, "gh": 5, "ts": 5,
    "mongo": 6, "hfapi": 6, "app": 6, "harness": 6,
    "zeek_http": 6, "zeek_dns": 6, "auditd": 5,
}
FACILITY = 16
SD_NAME = "dwellbench@32473"          # enterprise id, IANA-pending style


def read_stream(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def syslog_lines(rows: list[dict]) -> list[str]:
    out = []
    for r in rows:
        body = r.get("body") or {}
        ts = datetime.fromisoformat(r["ts"].replace("Z", "+00:00"))
        pri = FACILITY * 8 + LOGSOURCE_SEVERITY.get(r.get("logsource"), 6)
        sd = " ".join(
            f'{k.replace(" ", "")}="{str(v).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
            for k, v in body.items())
        sd = f'[{SD_NAME} seq="{r.get("seq", "")}"' + (
            " " + sd if sd else "") + "]"
        msg = body.get("cmd") or body.get("message") or body.get("event") \
            or json.dumps(body, ensure_ascii=False)
        host = str(r.get("site") or "unknown").replace(" ", "")
        app = str(r.get("logsource") or "unknown")
        out.append(f"<{pri}>1 {ts.strftime('%Y-%m-%dT%H:%M:%S.000Z')} "
                   f"{host} {app} {r.get('seq', '-')} - {sd} {msg}")
    return out


def otlp_request(rows: list[dict]) -> dict:
    groups: dict[tuple, dict] = {}
    for r in rows:
        body = r.get("body") or {}
        ts = datetime.fromisoformat(r["ts"].replace("Z", "+00:00"))
        nano = int(ts.timestamp() * 1e9)
        key = (r.get("site") or "unknown", r.get("logsource") or "unknown")
        g = groups.setdefault(key, {"records": [], "first": ts})
        sev = LOGSOURCE_SEVERITY.get(r.get("logsource"), 6)
        g["records"].append({
            "timeUnixNano": str(nano),
            "observedTimeUnixNano": str(nano),
            "severityNumber": sev + 1,          # OTLP severities are 1-based
            "severityText": {4: "WARN", 5: "NOTICE", 6: "INFO"}[sev],
            "body": {"stringValue": body.get("cmd") or body.get("message")
                     or body.get("event") or json.dumps(body, ensure_ascii=False)},
            "attributes": [
                {"key": "dwellbench.seq", "value": {"intValue": r.get("seq", 0)}},
                {"key": "dwellbench.site", "value": {"stringValue": key[0]}},
                {"key": "dwellbench.logsource", "value": {"stringValue": key[1]}},
                *[{"key": f"body.{k}", "value": {"stringValue": str(v)}}
                  for k, v in body.items()],
            ],
        })
    resource_logs = []
    for (site, logsource), g in sorted(groups.items()):
        resource_logs.append({
            "resource": {"attributes": [
                {"key": "dwellbench.site", "value": {"stringValue": site}}]},
            "scopeLogs": [{
                "scope": {"name": "dwellbench", "version": "0.2"},
                "logRecords": g["records"],
            }],
        })
    return {"resourceLogs": resource_logs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stream", required=True, type=Path)
    ap.add_argument("--format", choices=("syslog", "otlp"), required=True)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)

    rows = read_stream(args.stream)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.format == "syslog":
        lines = syslog_lines(rows)
        args.out.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
        print(f"wrote {len(lines)} RFC 5424 lines -> {args.out}")
    else:
        req = otlp_request(rows)
        args.out.write_text(json.dumps(req, ensure_ascii=False), encoding="utf-8")
        n = sum(len(sl["logRecords"])
                for rl in req["resourceLogs"] for sl in rl["scopeLogs"])
        print(f"wrote OTLP export body ({n} logRecords, "
              f"{len(req['resourceLogs'])} resources) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
