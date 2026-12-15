# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 269 of 269 (benign rows only). HIGH+ pages/day: 59.9.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Suspicious Activity in Shell Commands (`2aa1440c-9ae9-4d92-84a7-a9e5f5e31695`) | HIGH | 269 | 59.9 | bn-sbx-base64 (269) | exec |

## Examples

- `2aa1440c-9ae9-4d92-84a7-a9e5f5e31695` on **bn-sbx-base64**: `base64 -d /tmp/secret.b64 > /tmp/secret.txt`
