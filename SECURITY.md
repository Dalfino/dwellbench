# Security policy

dwellbench is an unmistakably defensive project: it emits reconstructed
log streams, never exploits, and touches no real system. That said, the
tooling parses untrusted inputs (submitted scorecards, alert logs,
release archives) and runs a local HTTP receiver, so it holds itself to
a security bar. This file says how to report a problem, what is in
scope, and what the project already hardens.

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
- The H2 operator salt lives outside version control entirely; the repo
  records only its SHA-256 fingerprint
  (`docs/heldout-salt.fingerprint`, `docs/HELDOUT.md`), and the harness
  refuses to write a card that claims a different fingerprint.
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

## Hardening in place (red-team pass 2026-12-16)

Eight findings from a hostile review of the tooling itself, fixed and
pinned by `tests/test_redteam.py`; the finding table lives in
`docs/THREAT_MODEL.md`. The current posture:

- **Path safety.** Pack ids are validated
  (`^[A-Za-z0-9][A-Za-z0-9._-]*$`) at the single resolver every entry
  point shares (`tools/verify_published.py:pack_dir_for`), and pack
  content paths are resolved and required to stay inside the pack
  directory (`engine/emitter.py:load_pack`) - a crafted `scenario.yaml`
  cannot read arbitrary files into emitted telemetry.
- **Parse-bomb guards.** The webhook caps request bodies (413 over
  4 MiB) and parses `Content-Length` defensively; the verifier refuses
  to parse any input file over 64 MiB before loading it.
- **Replay and forgery.** The signed channel checks HMAC-SHA256 with
  `hmac.compare_digest`, and the opt-in replay guard rejects stale
  timestamps and seen bodies, journaling every refusal.
- **Verify chain.** Every published number is recomputed from the
  published alert log against a re-emitted stream (`python -m
  scorer.verify`, `python tools/verify_published.py`) - a hand-edited
  scorecard fails loudly.
- **Terminal and card hygiene.** Labels and pack names from untrusted
  cards are stripped of control characters before printing
  (`clean_text`, `sanitize_text`), so no card can redraw a verifier's
  terminal; submitted labels cannot inject markdown or YAML into
  scorecards (front matter goes through `yaml.safe_dump`, parsing
  through `yaml.safe_load` only).
- **Salt strength.** `tools/heldout.py` refuses salt files under 32
  bytes (`load_salt`) and refuses unregistered fingerprints
  (`check_fingerprint`); `DWB_HELDOUT_FP` moves the registry for tests
  and operators who keep it outside the checkout.
- **CI.** Both workflows run with `permissions: contents: read`, every
  action is pinned by commit SHA (a re-tagged upstream action cannot
  move the gates), dependencies are range-pinned, and the CI runs on
  `pull_request` - never `pull_request_target`.

## Supported version

`main` only. This is a benchmark under active development; alpha tags
are snapshots, not support lines.
