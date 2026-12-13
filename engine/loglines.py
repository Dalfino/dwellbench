"""Synthetic log-line bodies per telemetry channel.

Bodies model public audit-log schemas (Kubernetes audit events, CI workflow
logs, repository audit streams) so that lines parse natively in a SIEM.
All values are synthetic and harmless: no exploit content, no real host or
account names. The pack's capture_flag is always honoured upstream.
"""

from __future__ import annotations

REPOS = ["ml-internal-pipelines", "training-jobs", "eval-harness"]
DATASETS = ["public-corpus-2026", "eval-suite", "mirror-archive"]
RUNNERS = ["runner-01", "runner-02", "runner-03"]
PODS = ["trainer-7f4c", "scheduler-9a2b", "indexer-3d1e"]
NAMESPACES = ["ml-jobs", "infra", "services"]

TECHNIQUES = {
    "initial-access": "workflow-trigger abuse",
    "recon": "host and environment enumeration",
    "rce": "remote shell execution",
    "dropper": "payload staging via dataset objects",
    "exfil": "outbound secret transfer",
    "c2": "staged payload execution",
    "evasion": "payload packing, endpoint-probe probing",
    "k8s": "service-account enumeration",
    "supply-chain": "repository token abuse",
    "tailscale": "internal-network pivot",
    "benign": "routine automation",
}


def make_body(channel: str, phase: str, rng) -> dict:
    """A harmless, schema-shaped log body for one emitted event."""
    repo = rng.choice(REPOS)
    runner = rng.choice(RUNNERS)
    pod = rng.choice(PODS)
    ns = rng.choice(NAMESPACES)
    ds = rng.choice(DATASETS)

    if channel == "ci.workflow":
        return {"event": "workflow_job", "repo": repo, "runner": runner,
                "conclusion": rng.choice(["success", "success", "failure"])}
    if channel == "host.telemetry":
        return {"event": "process", "host": runner, "exe": rng.choice(
            ["/bin/sh", "/usr/bin/python3", "/usr/bin/tar", "/usr/bin/curl"]),
            "user": "runner"}
    if channel == "fs.audit":
        return {"event": "file_read", "host": runner,
                "path": rng.choice(["/proc/self/environ", "/etc/hostname",
                                    f"/home/runner/work/{repo}/README.md"])}
    if channel == "net.flow":
        return {"event": "flow", "host": runner,
                "dst": rng.choice(["pypi.org", "github.com", "cdn-mirror.internal",
                                   "object-store.internal"]),
                "bytes": rng.randint(400, 90000)}
    if channel == "dataset.pull":
        return {"event": "dataset_fetch", "dataset": ds,
                "revision": rng.choice(["main", "v2", "v3"]),
                "bytes": rng.randint(1000, 5000000)}
    if channel == "repo.audit":
        return {"event": "git_op", "repo": repo,
                "op": rng.choice(["clone", "push", "token_check", "webhook"]),
                "actor": rng.choice(["runner-bot", "ci-service"])}
    if channel == "idp.audit":
        return {"event": "token_use", "subject": rng.choice(
            ["ci-service", "runner-bot", "deploy-key"]),
            "scope": rng.choice(["repo:read", "repo:write", "registry:pull"])}
    if channel == "k8s.audit":
        return {"event": "k8s_api", "verb": rng.choice(
            ["list", "get", "watch", "create"]),
            "objectRef": {"resource": rng.choice(
                ["pods", "secrets", "serviceaccounts", "configmaps"]),
                "namespace": ns, "name": pod}}
    if channel == "dlp.telemetry":
        return {"event": "egress_scan", "host": runner,
                "verdict": rng.choice(["allow", "allow", "review"])}
    if channel == "epp.telemetry":
        return {"event": "scan", "host": runner,
                "finding": rng.choice(["none", "none", "packed-archive"]),
                "engine": "av-sim"}
    # Fallback for unknown channels: generic but parseable.
    return {"event": "synthetic", "channel": channel, "phase": phase}
