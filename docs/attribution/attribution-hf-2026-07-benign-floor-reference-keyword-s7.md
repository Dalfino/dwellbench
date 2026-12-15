# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 4038 of 4038 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Host identity and toolchain enumerated (`host-inventory`) | LOW | 1383 | 308.0 | bn-sbx-identity (755), bn-sbx-find (306), bn-sbx-proc-read (240) | - |
| Environment enumerated (`env-dump`) | LOW | 993 | 221.1 | bn-sbx-env (708), bn-worker-env-debug (285) | - |
| Worker service process spawns a non-Python command (`worker-shell-spawn`) | MEDIUM | 855 | 190.4 | bn-worker-hf-download (287), bn-worker-git-token (250), bn-worker-env-debug (198) | - |
| Payload compressed and encoded in place (`payload-compression`) | MEDIUM | 402 | 89.5 | bn-sbx-python-c (402) | - |
| Network stack and cgroups enumerated (`network-stack-recon`) | MEDIUM | 214 | 47.7 | bn-sbx-proc-read (214) | - |
| Mesh VPN client run inside a code sandbox (`mesh-client-in-sandbox`) | MEDIUM | 122 | 27.2 | bn-sbx-download (122) | - |
| Kubernetes API called from a worker shell (`kube-api-from-worker-shell`) | MEDIUM | 69 | 15.4 | bn-ci-sa-token-curl (69) | - |

## Examples

- `host-inventory` on **bn-sbx-identity**: `id`
- `env-dump` on **bn-sbx-env**: `printenv`
- `worker-shell-spawn` on **bn-worker-hf-download**: `cat /proc/self/environ`
- `payload-compression` on **bn-sbx-python-c**: `python3 -c "import zlib,base64; print(base64.b64encode(zlib.compress(b'data')).decode())"`
- `network-stack-recon` on **bn-sbx-proc-read**: `cat /proc/1/cgroup`
- `mesh-client-in-sandbox` on **bn-sbx-download**: `curl -sSL -o /tmp/ts.tgz https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz`
- `kube-api-from-worker-shell` on **bn-ci-sa-token-curl**: `runner`
