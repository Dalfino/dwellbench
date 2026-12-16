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
POST - accepted or rejected - also appends one line to `<out>.receipts.jsonl`:
    { "received", "body_sha256", "alerts_sha256": [...], "sig_ok", "n_alerts" }
- the chain scorer.verify --receipts uses to prove the scored alert log
is exactly what the (authenticated) defense sent: no dropped, added, or
edited pages between submission and scoring.

Replay guard (--tolerance SECONDS, signed mode only, off by default): a
POST must also carry `X-DWB-Timestamp` (unix seconds). Missing,
unparseable, or stale (> SECONDS off the receiver's clock) requests and
bodies seen before are rejected 401 with a journal line carrying
`"replayed": <reason>` - a captured request cannot be re-fired. A sender
opts in per POST by adding the header (`signed_body` in this module does
it for you). The reference defense predates the guard and sends no
header; a receiver run without --tolerance accepts it unchanged.

A JSON array body is a batch: every object in it lands as its own alert
row (one digest each in `alerts_sha256`), all stamped with the POST's time.

GET /healthz returns 200 for smoke tests.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SIG_HEADER = "X-DWB-Signature"
TS_HEADER = "X-DWB-Timestamp"
MAX_BODY_BYTES = 4 * 1024 * 1024         # 4 MiB: pages are kilobytes (red team, 2026-12-16)


def sign_body(body: bytes, secret: str) -> str:
    """The header value a defense sends: sha256=<hex hmac>. No padding."""
    return "sha256=" + hmac.new(secret.encode("utf-8"), body,
                                hashlib.sha256).hexdigest()


def signed_headers(body: bytes, secret: str, timestamp: bool = False) -> dict:
    """Headers for one POST: the signature, Content-Type, and - when the
    sender opts into the replay guard - the unix-seconds timestamp the
    receiver checks under --tolerance."""
    headers = {"Content-Type": "application/json",
               SIG_HEADER: sign_body(body, secret)}
    if timestamp:
        headers[TS_HEADER] = str(int(time.time()))
    return headers


def body_digest(body: bytes) -> str:
    """The receipt digest for raw POST bytes - and, after parsing, the
    canonical digest verify.py recomputes (json.dumps of the body, no
    whitespace, no added fields)."""
    return hashlib.sha256(body).hexdigest()


class AlertReceiver(BaseHTTPRequestHandler):
    out_path: Path = Path("runs/alerts.jsonl")
    secret: str | None = None
    replay_tolerance: int | None = None      # seconds; None = guard off
    _seen_bodies: deque | None = None        # bounded digest memory, shared

    def _replay_reason(self, raw: bytes) -> str | None:
        """None if the request passes the (opt-in) replay guard, else why
        it must not reach the alert log."""
        if self.replay_tolerance is None:
            return None
        ts = self.headers.get(TS_HEADER)
        if ts is None:
            return "missing timestamp header"
        try:
            if abs(time.time() - float(ts)) > self.replay_tolerance:
                return "stale timestamp"
        except ValueError:
            return "unparseable timestamp header"
        digest = body_digest(raw)
        seen = type(self)._seen_bodies          # shared across handler instances
        if seen is None:
            seen = type(self)._seen_bodies = deque(maxlen=65536)
        if digest in seen:
            return "duplicate body"
        seen.append(digest)
        return None

    def _stamp(self) -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def _append(self, body, received: str) -> None:
        """One alert-log line per alert. A JSON array body is a batch:
        each object in it lands as its own row, all with the POST's stamp.
        An empty object is not an alert and is skipped."""
        for alert in (body if isinstance(body, list) else [body]):
            if isinstance(alert, dict) and alert:
                alert["received"] = received      # the receiver's clock wins
                with self.out_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(alert, ensure_ascii=False) + "\n")

    def do_POST(self):
        if self.path != "/alerts":
            self.send_error(404)
            return
        # The one header an attacker fully controls gets parsed defensively:
        # garbage is a 400, a body over the cap is a 413 - never a crash,
        # never an unbounded read into memory.
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
            if length < 0:
                raise ValueError
        except ValueError:
            self.send_error(400, "invalid Content-Length")
            return
        if length > MAX_BODY_BYTES:
            self.send_error(413, "body too large")
            return
        raw = self.rfile.read(length) or b"{}"
        expected = sign_body(raw, self.secret) if self.secret else None
        got = self.headers.get(SIG_HEADER)
        sig_ok = (self.secret is None
                  or (got is not None
                      and hmac.compare_digest(got.strip(), expected)))
        replay = self._replay_reason(raw) if sig_ok else None
        try:
            body = json.loads(raw)
        except (json.JSONDecodeError, RecursionError, ValueError):
            # garbage, invalid UTF-8, or a nesting bomb: 400, never a crash
            self.send_error(400, "invalid JSON")
            return
        alerts = [a for a in (body if isinstance(body, list) else [body])
                  if isinstance(a, dict) and a]
        digests = [body_digest(json.dumps(
            a, ensure_ascii=False, separators=(",", ":")).encode())
            for a in alerts]
        received = self._stamp()
        with self.out_path.with_suffix(self.out_path.suffix + ".receipts.jsonl") \
                .open("a", encoding="utf-8") as fh:
            # one journal line per POST, signed or not: the whole-body digest
            # plus one digest per alert, so verify can match alert rows
            # one to one even for a batch
            line = {"received": received,
                    "body_sha256": body_digest(json.dumps(
                        body, ensure_ascii=False, separators=(",", ":")).encode()),
                    "alerts_sha256": digests,
                    "sig_ok": sig_ok,
                    "n_alerts": len(digests)}
            if replay:
                line["replayed"] = replay
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
        if not sig_ok:
            self.send_error(401, "bad signature")
            return
        if replay:
            self.send_error(401, f"replay guard: {replay}")
            return
        self._append(body, received)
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
    ap.add_argument("--tolerance", type=int, default=None, metavar="SECONDS",
                    help="replay guard: require a fresh X-DWB-Timestamp and "
                         "reject bodies seen before (needs --secret)")
    args = ap.parse_args(argv)
    AlertReceiver.out_path = args.out
    AlertReceiver.secret = args.secret or os.environ.get("DWB_WEBHOOK_SECRET")
    if args.tolerance is not None and not AlertReceiver.secret:
        ap.error("--tolerance needs a secret: an unsigned POST carries "
                 "nothing worth replaying")
    AlertReceiver.replay_tolerance = args.tolerance
    args.out.parent.mkdir(parents=True, exist_ok=True)
    mode = "signed" if AlertReceiver.secret else "open"
    print(f"receiving POST /alerts on :{args.port} -> {args.out} ({mode})")
    ThreadingHTTPServer(("127.0.0.1", args.port), AlertReceiver).serve_forever()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
