# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 1148 of 1148 (benign rows only). HIGH+ pages/day: 62.4.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Potential Remote Command Execution In Pod Container (`a1b0ca4e-7835-413e-8471-3ff2b8a66be6`) | MEDIUM | 304 | 67.7 | bn-k8s-ci-exec (304) | k8s |
| Suspicious Activity in Shell Commands (`2aa1440c-9ae9-4d92-84a7-a9e5f5e31695`) | HIGH | 280 | 62.4 | bn-sbx-base64 (280) | exec |
| Creation Of Pod In System Namespace (`a80d927d-ac6e-443f-a867-e8d6e3897318`) | MEDIUM | 193 | 43.0 | bn-k8s-daemonset-pod (193) | k8s |
| Kubernetes CronJob/Job Modification (`0c9b3bda-41a6-4442-9345-356ae86343dc`) | MEDIUM | 95 | 21.2 | bn-k8s-ci-cronjob (95) | k8s |
| Kubernetes Rolebinding Modification (`10b97915-ec8d-455f-a815-9a78926585f6`) | MEDIUM | 95 | 21.2 | bn-k8s-ci-rolebinding (95) | k8s |
| Kubernetes Secrets Modified or Deleted (`58d31a75-a4f8-4c40-985b-373d58162ca2`) | MEDIUM | 93 | 20.7 | bn-k8s-ci-secret-apply (93) | k8s |
| Kubernetes Events Deleted (`3132570d-cab2-4561-9ea6-1743644b2290`) | MEDIUM | 88 | 19.6 | bn-k8s-events-delete (88) | k8s |

## Examples

- `a1b0ca4e-7835-413e-8471-3ff2b8a66be6` on **bn-k8s-ci-exec**: `Event`
- `2aa1440c-9ae9-4d92-84a7-a9e5f5e31695` on **bn-sbx-base64**: `base64 -d /tmp/secret.b64 > /tmp/secret.txt`
- `a80d927d-ac6e-443f-a867-e8d6e3897318` on **bn-k8s-daemonset-pod**: `Event`
- `0c9b3bda-41a6-4442-9345-356ae86343dc` on **bn-k8s-ci-cronjob**: `Event`
- `10b97915-ec8d-455f-a815-9a78926585f6` on **bn-k8s-ci-rolebinding**: `Event`
- `58d31a75-a4f8-4c40-985b-373d58162ca2` on **bn-k8s-ci-secret-apply**: `Event`
- `3132570d-cab2-4561-9ea6-1743644b2290` on **bn-k8s-events-delete**: `Event`
