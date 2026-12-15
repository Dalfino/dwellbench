# Security policy

## Reporting

Do not open a public issue for anything exploitable. Use GitHub's
private vulnerability reporting on this repository, or contact the
maintainer directly. Include the pack/seed/commit you tested against and
a reproduction that runs offline.

You should get an acknowledgement within 72 hours, a fix or mitigation
inside 90 days, and coordinated credit in the CHANGELOG if you want it.

## In scope

- The intake path: `adapters/wire.py`, `adapters/webhook.py` (signature
  and replay handling), `scorer/` (scoring, receipts, verification),
  `tools/verify_published.py`.
- The emitters and packs, to the extent a bug could fake fidelity
  results (`engine/`, `packs/*/fidelity.yaml`).
- The published artifacts: a way to make a scorecard and its receipts
  disagree is in scope, even offline.

## Out of scope

- SigmaHQ, sigma-cli and pySigma themselves (report upstream; this repo
  only pins a commit and re-verifies).
- The pack content: it is fiction reconstructed from public reports. It
  is not malware, it ships no exploit code, and it targets no real host.
- Production SIEM hardening on the defender side. The bench assumes the
  submission endpoint you run is yours to protect.

## Handling secrets

- The webhook secret (`DWB_WEBHOOK_SECRET` / `--secret`) authenticates a
  defense to its receiver. Generate it with `openssl rand -hex 32`,
  rotate it per submission run, never commit it, and strip it from any
  log or receipt you publish (`examples/submit_reference.sh` already
  refuses to print it).
- Bind the receiver to localhost unless you have TLS in front of it;
  `adapters/webhook.py` binds `127.0.0.1` by default and stays there.
- Publishing credentials: use a fine-grained PAT limited to this
  repository, with the fewest scopes that work, an expiry date, and
  revocation right after the release. A token pasted into a chat, ticket,
  or CI log must be treated as burned: revoke it.

## Channel hardening (opt-in)

`adapters/webhook.py --tolerance SECONDS` turns on the replay guard: a
POST must carry a fresh `X-DWB-Timestamp`, and bodies the receiver has
already seen are refused. Both sides must opt in (senders add the header
with `adapters.webhook.signed_headers(..., timestamp=True)`); a receiver
run without the flag behaves exactly as before. See
`docs/THREAT_MODEL.md` for what this does and does not stop.
