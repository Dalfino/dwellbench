# Evidence - v0.1.0-alpha

Every number below is copied from real runs of this exact checkout,
2026-12-13, Python 3.12.16. Re-run them; if hashes match, numbers match.

## Fidelity gate (seed 11)

```
  [PASS] first-anchor: first initial-access event t=0, want 0
  [PASS] first-rce: first rce event t=5580, want 5580
  [PASS] phase-counts: counts match=True, missing=none
  [PASS] phase-offsets: offset mismatches: none
  [PASS] total-events: attack events=16522, want 16522
  [PASS] mean-interval: mean interval=23.48 s, want [22.0, 26.0]
fidelity: 6/6 claims pass (16522 attack events, 33044 benign)
```

Stream: `runs/stream.jsonl`, 49,566 lines
(sha256 `249f1b4f8d32a62263e99cce9ce2d581ad6100640f67b7c89f1d1bb8483f2e68`).

## Control rows (scorecard receipts)

| row | escalated | late_by | stage at escalation | fp_on_benign |
|---|---|---|---|---|
| naive-threshold | True | 54h 09m 00s | k8s (8/10) | 0 of 271 |
| do-nothing | False | never | tailscale (10/10) | 0 of 0 |

- naive-threshold alert log sha256
  `44234f4478ac004677ae8ace83092496b7a102bdc915163c47dd2b11a838c3a7`
- rubric `rubric_v1.md@14223e3f3b99`, seed 11

The naive-threshold row already illustrates the thesis: a rules-only stack
that sees lateral movement escalates ~2.26 days after the attacker first
executed code (minute 93), by which time they had reached the k8s stage.

## Tests

```
7 passed in 7.13s
```

Golden-stream determinism (same seed = byte-identical; different seed =
same counts), attack-stream invariance under the noise toggle, pack
validation, all fidelity claims, and both scorer control rows.

## Webhook smoke test

```
POST /alerts -> {"accepted": true}
GET /healthz -> {"ok": true}
logged: {"title": "service-account enumeration burst", "severity": "high",
         "refs": {...}, "received": "2026-12-13T10:11:11.044024Z"}
```

The `received` field is stamped by the receiver, not the sender - clock
one cannot be backdated.

## Provenance of the pack numbers

387,960 s window; phase counts 6,191 / 2,911 / 6,972 / 56 / 114 / 6 / 87 /
69 / 115 (sum 16,521, plus 1 anchored initial access = 16,522). Source
publications: Hugging Face technical timeline and the OpenAI incident
technical report (see `packs/hf-2026-07/anchors.json`).
