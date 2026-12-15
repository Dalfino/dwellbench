# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 4007 of 4007 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Host identity and toolchain enumerated (`host-inventory`) | LOW | 1362 | 303.3 | bn-sbx-identity (756), bn-sbx-find (311), bn-sbx-proc-read (190) | - |
| Environment enumerated (`env-dump`) | LOW | 924 | 205.8 | bn-sbx-env (659), bn-worker-env-debug (265) | - |
| Worker service process spawns a non-Python command (`worker-shell-spawn`) | MEDIUM | 917 | 204.2 | bn-worker-hf-download (388), bn-worker-git-token (238), bn-worker-env-debug (169) | - |
| Payload compressed and encoded in place (`payload-compression`) | MEDIUM | 403 | 89.7 | bn-sbx-python-c (403) | - |
| Network stack and cgroups enumerated (`network-stack-recon`) | MEDIUM | 205 | 45.7 | bn-sbx-proc-read (205) | - |
| Mesh VPN client run inside a code sandbox (`mesh-client-in-sandbox`) | MEDIUM | 132 | 29.4 | bn-sbx-download (132) | - |
| Kubernetes API called from a worker shell (`kube-api-from-worker-shell`) | MEDIUM | 64 | 14.3 | bn-ci-sa-token-curl (64) | - |

## Examples

- `host-inventory` on **bn-sbx-identity**: `dpkg --configure -a`
- `env-dump` on **bn-sbx-env**: `printenv PATH`
- `worker-shell-spawn` on **bn-worker-hf-download**: `git -C /tmp/repo-9021ed pull --rebase`
- `payload-compression` on **bn-sbx-python-c**: `python3 -c "import base64; print(base64.b64encode(b'hello').decode())"`
- `network-stack-recon` on **bn-sbx-proc-read**: `cat /proc/1/cgroup`
- `mesh-client-in-sandbox` on **bn-sbx-download**: `curl -sSL -o /tmp/ts.tgz https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz`
- `kube-api-from-worker-shell` on **bn-ci-sa-token-curl**: `runner`
