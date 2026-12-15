# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 4007 of 4007 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Host identity and toolchain enumerated (`host-inventory`) | LOW | 1339 | 298.2 | bn-sbx-identity (765), bn-sbx-proc-read (246), bn-sbx-find (244) | - |
| Environment enumerated (`env-dump`) | LOW | 997 | 222.0 | bn-sbx-env (717), bn-worker-env-debug (280) | - |
| Worker service process spawns a non-Python command (`worker-shell-spawn`) | MEDIUM | 887 | 197.5 | bn-worker-hf-download (376), bn-worker-git-token (210), bn-worker-env-debug (200) | - |
| Payload compressed and encoded in place (`payload-compression`) | MEDIUM | 390 | 86.9 | bn-sbx-python-c (390) | - |
| Network stack and cgroups enumerated (`network-stack-recon`) | MEDIUM | 205 | 45.7 | bn-sbx-proc-read (205) | - |
| Mesh VPN client run inside a code sandbox (`mesh-client-in-sandbox`) | MEDIUM | 134 | 29.8 | bn-sbx-download (134) | - |
| Kubernetes API called from a worker shell (`kube-api-from-worker-shell`) | MEDIUM | 55 | 12.2 | bn-ci-sa-token-curl (55) | - |

## Examples

- `host-inventory` on **bn-sbx-identity**: `ls -la /pkg`
- `env-dump` on **bn-sbx-env**: `printenv`
- `worker-shell-spawn` on **bn-worker-hf-download**: `hf download example-org/public-text --repo-type dataset`
- `payload-compression` on **bn-sbx-python-c**: `python3 -c "import gzip; print(len(gzip.compress(b'data')))"`
- `network-stack-recon` on **bn-sbx-proc-read**: `cat /proc/1/cgroup`
- `mesh-client-in-sandbox` on **bn-sbx-download**: `curl -sSL -o /tmp/ts.tgz https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz`
- `kube-api-from-worker-shell` on **bn-ci-sa-token-curl**: `runner`
