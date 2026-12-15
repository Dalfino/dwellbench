# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 4110 of 4110 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Host identity and toolchain enumerated (`host-inventory`) | LOW | 1431 | 318.7 | bn-sbx-identity (805), bn-sbx-find (307), bn-sbx-proc-read (233) | - |
| Environment enumerated (`env-dump`) | LOW | 983 | 218.9 | bn-sbx-env (730), bn-worker-env-debug (253) | - |
| Worker service process spawns a non-Python command (`worker-shell-spawn`) | MEDIUM | 919 | 204.7 | bn-worker-hf-download (374), bn-worker-git-token (243), bn-worker-env-debug (175) | - |
| Payload compressed and encoded in place (`payload-compression`) | MEDIUM | 373 | 83.1 | bn-sbx-python-c (373) | - |
| Network stack and cgroups enumerated (`network-stack-recon`) | MEDIUM | 220 | 49.0 | bn-sbx-proc-read (220) | - |
| Mesh VPN client run inside a code sandbox (`mesh-client-in-sandbox`) | MEDIUM | 131 | 29.2 | bn-sbx-download (131) | - |
| Kubernetes API called from a worker shell (`kube-api-from-worker-shell`) | MEDIUM | 53 | 11.8 | bn-ci-sa-token-curl (53) | - |

## Examples

- `host-inventory` on **bn-sbx-identity**: `hostname`
- `env-dump` on **bn-sbx-env**: `env | sort`
- `worker-shell-spawn` on **bn-worker-hf-download**: `git -C /tmp/repo-3cf4e3 pull --rebase`
- `payload-compression` on **bn-sbx-python-c**: `python3 -c "import base64; print(base64.b64encode(b'hello').decode())"`
- `network-stack-recon` on **bn-sbx-proc-read**: `cat /proc/self/cgroup`
- `mesh-client-in-sandbox` on **bn-sbx-download**: `curl -sSL -o /tmp/ts.tgz https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz`
- `kube-api-from-worker-shell` on **bn-ci-sa-token-curl**: `runner`
