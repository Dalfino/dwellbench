# Threat model

What the bench protects, who it distrusts, and the attacks it has
already priced in. This document is the reason some numbers are boring:
most of the design exists to make cheating boring too.

## Assets

1. **Pack fidelity.** The packs claim to be reconstructed telemetry of
   documented intrusions. If the emitter drifts from the published
   sources, every scorecard is a sound stage - the moat dies.
2. **The receipts chain.** stream SHA-256, alert-log SHA-256, rubric
   hash, per-pass adapter manifest. A scorecard is only as good as the
   claim that its numbers re-derive from exactly those bytes.
3. **Leaderboard credibility.** One fabricated or inflated submission
   poisons the one thing the project sells.

## Trust boundaries

| Boundary | Who is on the other side | What they must not be able to do |
|---|---|---|
| wire stream | the defense author | see ground truth (labels, phases, anchors) |
| webhook | the network | inject, drop, or backdate alerts |
| scoring inputs | the submitter | hand the scorer anything but the receiver's own log |
| publishing | the maintainer | publish a card whose bytes disagree with its receipt |

## Attacks and where they stand

- **Label leak.** A defense tuned on `kind`/`phase`/`behavior` fields is
  worthless. The wire stream carries only `ts, seq, site, logsource,
  body`; `tests/test_content.py` lints the pack text, and
  `tests/test_golden_stream.py` pins the emitted bytes. A defense that
  refuses labelled rows (`check_row` in the reference defense) is the
  second line.
- **Backdating.** Alerts are stamped by the receiver's clock at POST
  time; the defense's own timestamps are never used for the scored
  clocks. `late_by` cannot be won by editing the alert body.
- **Tampering between submission and scoring.** `scorer.verify
  --receipts` recomputes the chain from the receiver's journal: every
  scored alert row must match a digest the receiver journaled, in order,
  with valid signatures. `--reemit` additionally re-derives the stream
  from the pack and compares hashes.
- **Replay.** A captured request re-fired at the receiver would append a
  duplicate page. The opt-in replay guard (`--tolerance`, fresh
  `X-DWB-Timestamp` + seen-body memory) refuses stale or repeated
  bodies; the receipts journal carries `"replayed": <reason>` lines for
  every refusal. Off by default: the reference defense predates the
  header, and the journal already ties accepted rows one-to-one to
  signed POSTs.
- **Tuning on the leaderboard seeds.** The seeds (3, 7, 11, 23, 42) are
  public, so a self-run card can be tuned on exactly the rows it will be
  scored on. This is a real, declared limit: published cards are claims,
  not proof (`docs/SUBMIT.md`). The maintainer-run fix (salted or held
  seed material) is on the v0.4 list.
- **Rubric gaming.** rubric_v2 prices latency, specificity and coverage
  - not raw volume: a defense that pages 23,000 times per seed still
  scores 99. Declared, documented, and on the rubric_v3 list rather than
  hidden.
- **Supply chain.** Rules come from a pinned SigmaHQ commit
  (`97a340da810a…`), sigma-cli 4.2.0 / pySigma 2.4.0, and the adapter
  manifests record which rule files were loaded per pass. A ruleset
  change means new manifests, which means the receipts change - nothing
  silently re-scores.
- **Quote fabrication.** Every pack fact is anchored to a quote from a
  published source; `fetch_sources.py` + `scorer/provenance` re-fetch
  the sources and verify the quotes (93 quotes verified at the current
  pin, `docs/EVIDENCE.md`).

## Deliberately out of scope

Prevention, protection of real defender infrastructure, multi-tenant
hardening of the receiver (it binds to localhost; put TLS and auth in
front if you expose it), and any claim about attacks the packs do not
model (file-watch auditd records, for instance, are declared missing).

## Red-team pass (2026-12-16)

A hostile review of the tooling itself - the repo as target, not the
packs as weapon. Findings, fixed the same day and pinned by
`tests/test_redteam.py`:

| # | finding | severity | fix |
|---|---|---|---|
| 1 | `pack_dir_for` joined the pack id into `packs/` unvalidated: a crafted scorecard's `pack` field could path-traverse the resolver | high | pack ids validated at the one resolver every entry point shares (`tools/verify_published.py`) |
| 2 | `load_pack` read content files named by `scenario.yaml` without containment: a crafted pack could read arbitrary files into emitted telemetry | high | content paths resolved and required to stay inside the pack directory (`engine/emitter.py`) |
| 3 | webhook read `Content-Length` unbounded, and a non-numeric header crashed the handler | medium | defensive parse (400) and a 4 MiB cap (413) |
| 4 | `heldout.py` accepted any salt, including one short enough to brute-force against published seeds | medium | 32-byte floor in `load_salt` |
| 5 | nothing enforced the registered H2 salt fingerprint: a card could carry any fingerprint | medium | `check_fingerprint` refuses cards that do not match `docs/heldout-salt.fingerprint` |
| 6 | untrusted card labels were printed raw (ANSI terminal-escape injection) and passed unsanitized into cards | low | control characters stripped before print (`clean_text`, `sanitize_text`); submit labels sanitized at entry |
| 7 | verifier parsed arbitrarily large scorecards/alert logs (parse bombs) | low | 64 MiB guard before every parse |
| 8 | CI ran with default token permissions and tag-pinned actions | medium | `permissions: contents: read` on both workflows; actions pinned by commit SHA |

Deliberately not a vulnerability: `submit.py` executes the defense the
submitter names - that is the documented contract (your machine, your
code, your confession). Secrets posture and reporting live in
`SECURITY.md`.
