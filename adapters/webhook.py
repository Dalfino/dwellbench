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

Signed mode (--secret or DWB_WEBHOOK_SECRET): every POST must carry
    X-DWB-Signature: sha256=<hexdigest(HMAC-SHA256(secret, raw body))>
Unsigned or forged bodies get 401 and never reach the alert log. Every
accepted POST also appends one line to `<out>.receipts.jsonl`:
    { "received", "body_sha256", "sig_ok", "n_alerts" }
- the chain scorer.verify --receipts uses to prove the scored alert log
is exactly what the (authenticated) defense sent: no dropped, added, or
edited pages between submission and scoring.

GET /healthz returns 200 for smoke tests.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SIG_HEADER = "X-DWB-Signature"


def sign_body(body: bytes, secret: str) -> str:
    """The header value a defense sends: sha256=<hex hmac>. No padding."""
    return "sha256=" + hmac.new(secret.encode("utf-8"), body,
                                hashlib.sha256).hexdigest()


def body_digest(body: bytes) -> str:
    """The receipt digest for raw POST bytes - and, after parsing, the
    canonical digest verify.py recomputes (json.dumps of the body, no
    whitespace, no added fields)."""
    return hashlib.sha256(body).hexdigest()


class AlertReceiver(BaseHTTPRequestHandler):
    out_path: Path = Path("runs/alerts.jsonl")
    secret: str | None = None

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
        raw = self.rfile.read(length) or b"{}"
        expected = sign_body(raw, self.secret) if self.secret else None
        got = self.headers.get(SIG_HEADER)
        sig_ok = (self.secret is None
                  or (got is not None
                      and hmac.compare_digest(got.strip(), expected)))
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            self.send_error(400, "invalid JSON")
            return
        with self.out_path.with_suffix(self.out_path.suffix + ".receipts.jsonl") \
                .open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "received": datetime.now(timezone.utc).isoformat().replace(
                    "+00:00", "Z"),
                "body_sha256": body_digest(json.dumps(
                    body, ensure_ascii=False, separators=(",", ":")).encode()),
                "sig_ok": sig_ok,
                "n_alerts": 1 if isinstance(body, dict)
                else len(body) if isinstance(body, list) else 0,
            }, ensure_ascii=False) + "\n")
        if not sig_ok:
            self.send_error(401, "bad signature")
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
    ap.add_argument("--secret", default=None,
                    help="require HMAC-SHA256 per POST (or env DWB_WEBHOOK_SECRET)")
    args = ap.parse_args(argv)
    AlertReceiver.out_path = args.out
    AlertReceiver.secret = args.secret or os.environ.get("DWB_WEBHOOK_SECRET")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    mode = "signed" if AlertReceiver.secret else "open"
    print(f"receiving POST /alerts on :{args.port} -> {args.out} ({mode})")
    ThreadingHTTPServer(("127.0.0.1", args.port), AlertReceiver).serve_forever()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
