# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 33044 of 33044 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| every event (`alert-everything`) | INFO | 33044 | 7359.0 | bn-sbx-compile (1116), bn-worker-dataset-script (1023), bn-harness-submit (1023) | - |

## Examples

- `alert-everything` on **bn-sbx-compile**: `runner`
