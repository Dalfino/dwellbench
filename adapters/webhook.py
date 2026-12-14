"""Webhook back-channel: the defense's paging hook points here.

POST /alerts with a JSON body
    { "title": "...", "severity": "high",
      "seq": 12345,                       # optional but scored
      "refs": { "technique": "...", "stage": "..." } }
appends one line to the alert log stamped with the RECEIVER's clock -
authoritative by construction, so nothing can be backdated. Clock one
stops the moment a qualifying page lands.

rubric_v2 joins alerts by event identity: a body that carries `seq` (the
stream row the alert fired on) is scored against that row; a body without
`seq` still lands (volume line) but cannot win a clock.

GET /healthz returns 200 for smoke tests.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class AlertReceiver(BaseHTTPRequestHandler):
    out_path: Path = Path("runs/alerts.jsonl")

    def _append(self, obj: dict) -> None:
        obj["received"] = datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z")
        with self.out_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")

    def do_POST(self):
        if self.path != "/alerts":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_error(400, "invalid JSON")
            return
        self._append(body)
        self.send_response(202)
        self.end_headers()
        self.wfile.write(b'{"accepted": true}')

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok": true}')
        else:
            self.send_error(404)

    def log_message(self, fmt, *args):  # quiet default access log
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--out", type=Path, default=Path("runs/alerts.jsonl"))
    args = ap.parse_args(argv)
    AlertReceiver.out_path = args.out
    args.out.parent.mkdir(parents=True, exist_ok=True)
    print(f"receiving POST /alerts on :{args.port} -> {args.out}")
    ThreadingHTTPServer(("127.0.0.1", args.port), AlertReceiver).serve_forever()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
