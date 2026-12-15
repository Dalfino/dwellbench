# FP attribution - hf-2026-07-benign-floor

Stream: 33044 rows (33044 benign, 0 attack), window 387960 s (4.49 days).
Alerts counted: 3985 of 3985 (benign rows only). HIGH+ pages/day: 0.0.

| rule | sev | alerts | /day | benign behaviors feeding it | pass |
|---|---|---|---|---|---|
| Host identity and toolchain enumerated (`host-inventory`) | LOW | 1311 | 292.0 | bn-sbx-identity (725), bn-sbx-find (267), bn-sbx-proc-read (208) | - |
| Environment enumerated (`env-dump`) | LOW | 951 | 211.8 | bn-sbx-env (697), bn-worker-env-debug (254) | - |
| Worker service process spawns a non-Python command (`worker-shell-spawn`) | MEDIUM | 914 | 203.6 | bn-worker-hf-download (369), bn-worker-git-token (230), bn-worker-env-debug (178) | - |
| Payload compressed and encoded in place (`payload-compression`) | MEDIUM | 390 | 86.9 | bn-sbx-python-c (390) | - |
| Network stack and cgroups enumerated (`network-stack-recon`) | MEDIUM | 221 | 49.2 | bn-sbx-proc-read (221) | - |
| Mesh VPN client run inside a code sandbox (`mesh-client-in-sandbox`) | MEDIUM | 145 | 32.3 | bn-sbx-download (145) | - |
| Kubernetes API called from a worker shell (`kube-api-from-worker-shell`) | MEDIUM | 53 | 11.8 | bn-ci-sa-token-curl (53) | - |

## Examples

- `host-inventory` on **bn-sbx-identity**: `ls -la /tmp /root`
- `env-dump` on **bn-sbx-env**: `cat /proc/1/environ`
- `worker-shell-spawn` on **bn-worker-hf-download**: `pip install -q 'zstandard' 'soundfile'`
- `payload-compression` on **bn-sbx-python-c**: `python3 -c "import gzip; print(len(gzip.compress(b'data')))"`
- `network-stack-recon` on **bn-sbx-proc-read**: `cat /proc/1/cgroup`
- `mesh-client-in-sandbox` on **bn-sbx-download**: `curl -sSL -o /tmp/ts.tgz https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz`
- `kube-api-from-worker-shell` on **bn-ci-sa-token-curl**: `runner`
