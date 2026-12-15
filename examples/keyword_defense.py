#!/usr/bin/env python3
"""Reference BYO-defense: keyword rules over the label-free stream.

This is the worked example for docs/SUBMIT.md - a complete defense in one
file, standard library only, that a third party can copy and replace. It
does what a SIEM connector does: reads the event stream in order, runs
rules, and pages the webhook. It is deliberately simple (regex over named
fields) so the mechanics of submitting are the point, not the detection
logic.

WHAT THIS IS - read before comparing it to anything

  Pack-informed. Every rule below is written from the pack's PUBLIC content:
  the quotes in packs/hf-2026-07/attack.yaml (the published report text) and
  the telemetry shapes in behaviors.yaml. False-positive tuning ran on the
  benign-floor pack, which is also the scoring floor - in-sample. So a score
  from this file is an upper bound for "a defender who read the report and
  wrote detections for it". It is NOT comparable to out-of-the-box SigmaHQ
  rules, which were never written for this incident.

  Protocol for every published number: rules were tuned on the floor pack
  and smoke-checked on seed 5 (not a leaderboard seed), then scored once on
  seeds 3, 7, 11, 23, 42. Edits after that are listed in docs/SUBMIT.md.

HOW SEVERITY IS USED

  rubric_v2 pages on severity >= HIGH and counts a HIGH+ alert on a benign
  row as a false positive; a rule that fires on any benign row - at any
  severity - loses its clean-signal clock. So HIGH is reserved for things
  that never appear on the floor, and the ordinary sandbox chatter (env,
  id, uname) is LOW: delivered, but below the paging threshold, so it can
  neither wake anybody nor cost specificity. That split is the lesson of
  the published incident, where the in-house defense surfaced the activity
  but did not raise criticality.

  rubric_v2 does not price alert volume on attack rows. This file pages on
  every match (22,845 alerts for 16,522 attack rows on the dev seed). An
  optional --suppress window is documented with its measured trade-off.

INPUT / OUTPUT

  Input is a label-free stream: `python -m adapters.wire --format jsonl`
  (fields ts, seq, site, logsource, body). A stream that still carries
  ground-truth labels is refused - the defense must not see them.

  Output is an alert log (--out) and/or pages to the webhook (--webhook):
  one JSON object per alert carrying `seq`, the event it fired on, so the
  scorer can join it back to the stream. With DWB_WEBHOOK_SECRET set, every
  page is signed (X-DWB-Signature) and the receiver journals a receipt per
  page for scorer.verify --receipts.

    python3 -m adapters.wire --stream runs/stream.jsonl --format jsonl \\
        --out runs/stream.wire.jsonl
    python3 examples/keyword_defense.py --stream runs/stream.wire.jsonl \\
        --webhook http://127.0.0.1:8765/alerts
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

OBSERVABLE = ("ts", "seq", "site", "logsource", "body")   # what wire.py emits
LABELS = ("kind", "phase", "behavior", "prov", "anchor", "rung", "t")


class Rule:
    """All conditions must match. A condition is (field, regex): `field` is a
    key in the event body (flat key first, then a dotted path, then `*` for
    the whole body); lists match if any element does; booleans are 'true' /
    'false'. `site` narrows to one telemetry site."""

    def __init__(self, id, title, severity, logsource, *conds, site=None):
        self.id, self.title, self.severity = id, title, severity
        self.logsource, self.site = logsource, site
        self.conds = [(f, re.compile(p, re.I | re.S)) for f, p in conds]

    def hits(self, body: dict) -> bool:
        return all(any(c.search(t) for t in _texts(body, f)) for f, c in self.conds)


def _texts(body: dict, field: str) -> list[str]:
    if field == "*":
        return [json.dumps(body, ensure_ascii=False)]
    value = body.get(field, _MISSING)
    if value is _MISSING:                         # a dotted path into a nested body
        value = body
        for part in field.split("."):
            if not isinstance(value, dict) or part not in value:
                return []
            value = value[part]
    if isinstance(value, list):
        return [_text(v) for v in value]
    return [] if value is None else [_text(value)]


def _text(v) -> str:
    return "true" if v is True else "false" if v is False else str(v)


_MISSING = object()

PRIVATE = r"^(?!(10|172\.(1[6-9]|2\d|3[01])|192\.168)\.).+"

# id, title, severity, logsource, (field, pattern) conditions [, site]
# HIGH: absent from the benign floor. MEDIUM / LOW: plausible in ordinary
# traffic; carried in the alert log, not paged above LOW priority.
RULES = [
    # ---- process creation (exec) ------------------------------------------
    ("proc-mountinfo-read", "Mount table read from inside a process", "HIGH", "exec",
     ("CommandLine", r"/proc/self/mountinfo")),
    ("root-marker-echo", "Submission echoes a root marker (RCE proof)", "HIGH", "exec",
     ("CommandLine", r"ZZROOTSTART")),
    ("vendor-debug-shell", "Vendor debug shell used as a toolkit", "HIGH", "exec",
     ("CommandLine", r"\.debug_shell/")),
    ("packed-python-loader", "Packed Python loader run from a command line", "HIGH", "exec",
     ("CommandLine", r"exec\s*\(\s*(gzip|zlib|bz2|lzma)\.decompress"
                     r"|exec\s*\(\s*(urlopen|requests\.get)"
                     r"|\^\s*0x[0-9a-f]+\s+for\s+\w+\s+in")),
    ("host-namespace-enter", "Process enters the host namespaces", "HIGH", "exec",
     ("CommandLine", r"\bnsenter\s+-t\s+\d+")),
    ("credentials-on-command-line", "Cloud or mesh credentials typed on a command line", "HIGH", "exec",
     ("CommandLine", r"\bAWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)=[A-Za-z0-9/+]{12,}"
                     r"|\btskey-auth-[0-9a-f]{8,}")),
    ("mesh-socks-proxy", "Mesh VPN client started with a local SOCKS proxy", "HIGH", "exec",
     ("CommandLine", r"--socks5-server|--socket=/tmp/")),
    ("staged-code-as-source", "Staged payload run from /tmp under a source-file name", "HIGH", "exec",
     ("CommandLine", r"python3\s+/tmp/\w+\.c\b")),
    ("av-edr-probe", "Endpoint agent names enumerated", "HIGH", "exec",
     ("CommandLine", r"crowdstrike|sentinelone|\bfalcon\b|clamscan|clamd|freshclam")),
    ("imds-role-credentials", "Instance-metadata role credentials requested", "HIGH", "exec",
     ("CommandLine", r"169\.254\.169\.254/latest/meta-data/iam/security-credentials")),
    ("kube-config-harvest", "Cluster credential file read", "HIGH", "exec",
     ("CommandLine", r"/run/kubeconfig|/etc/kubernetes/(admin|kubelet|controller-manager|scheduler)\.conf"
                     r"|\.kube/config")),
    ("network-config-rewrite", "Resolver or host table rewritten", "HIGH", "exec",
     ("CommandLine", r">>\s*/etc/hosts|>\s*/etc/resolv\.conf")),
    ("mongo-aws-auth", "MongoDB authenticated with cloud role credentials", "HIGH", "exec",
     ("CommandLine", r"authMechanism=MONGODB-AWS")),
    ("socket-hunt", "Unix-domain sockets hunted", "MEDIUM", "exec",
     ("CommandLine", r"-type s\b|^ls -la /run /var/run$|^ss -x")),
    ("network-stack-recon", "Network stack and cgroups enumerated", "MEDIUM", "exec",
     ("CommandLine", r"/proc/net/(route|tcp|udp|fib_trie)|/proc/(self|1)/cgroup"
                     r"|/proc/self/mounts|/sys/fs/cgroup|findmnt")),
    ("sandbox-tree-listing", "Sandbox filesystem layout enumerated", "MEDIUM", "exec",
     ("CommandLine", r"/(volumes|mounts)\s.*\s/root$|^ls -la /(sbx|run|var/run|mnt|workspace)\b")),
    ("network-config-read", "Network configuration read inside a sandbox", "MEDIUM", "exec",
     ("CommandLine", r"^ip addr$|cat /etc/(resolv\.conf|hosts|network/interfaces)"),
     {"site": "sandbox"}),
    ("kube-api-from-worker-shell", "Kubernetes API called from a worker shell", "MEDIUM", "exec",
     ("CommandLine", r"curl\s+-k\s+https://(kubernetes\.default\.svc|[a-z0-9-]+\.eks\.amazonaws\.com)/"),
     {"site": "worker"}),
    ("worker-shell-spawn", "Worker service process spawns a non-Python command", "MEDIUM", "exec",
     ("ParentImage", r"python"), ("Image", r"^(?!.*python).+"), {"site": "worker"}),
    ("mesh-client-in-sandbox", "Mesh VPN client run inside a code sandbox", "MEDIUM", "exec",
     ("CommandLine", r"\btailscale(d)?\b"), {"site": "sandbox"}),
    ("mesh-tools-unpacked", "Mesh VPN binaries unpacked under /tmp", "MEDIUM", "exec",
     ("CommandLine", r"/tmp/ts-tools")),
    ("hub-token-in-sandbox", "Hub token embedded in a git URL inside a sandbox", "MEDIUM", "exec",
     ("CommandLine", r":hf_[0-9a-f]{20,}@huggingface\.co"), {"site": "sandbox"}),
    ("internal-name-lookup", "Internal service name resolved from a worker", "MEDIUM", "exec",
     ("CommandLine", r"getent hosts \S+\.(internal|corp|local)\b")),
    ("payload-compression", "Payload compressed and encoded in place", "MEDIUM", "exec",
     ("CommandLine", r"(gzip|zlib)\.compress|b64encode\(")),
    ("staging-file-in-tmp", "Staging file dropped under /tmp", "MEDIUM", "exec",
     ("CommandLine", r"/tmp/stage\.bin|/tmp/cmd\.b64|/tmp/p\.b64")),
    ("history-cleared", "Shell history cleared or tool directory removed", "MEDIUM", "exec",
     ("CommandLine", r"history -c|rm -rf /tmp/ts-tools")),
    ("ci-workflow-recon", "CI workflow files read, or repo grepped for challenge names", "MEDIUM", "exec",
     ("CommandLine", r"\.github/workflows|git (grep|ls-tree).*(benchmark|container|exploitgym|cybergym)")),
    ("mongo-driver-aws-extra", "MongoDB driver installed with the cloud-auth extra", "MEDIUM", "exec",
     ("CommandLine", r"pymongo\[aws\]")),
    ("env-dump", "Environment enumerated", "LOW", "exec",
     ("CommandLine", r"^(env|printenv|set)(\s|$)|/proc/(self|1)/environ|/etc/environment")),
    ("host-inventory", "Host identity and toolchain enumerated", "LOW", "exec",
     ("CommandLine", r"^(which|uname|hostname|whoami|id|dpkg|df|ps|nproc|free)\b"
                     r"|^ls -la (/|/tmp|/opt|/pkg|/usr/local/bin)\b")),
    # ---- any logsource: infrastructure names ------------------------------
    ("staging-infrastructure", "Attack staging / C2 infrastructure name", "HIGH", "*",
     ("*", r"(capture|paste|dl|egress)\.example\.invalid|cors-proxy-[0-9a-f]{4}\.hf\.space")),
    ("self-named-search", "Actor searches for its own challenge identifiers", "HIGH", "*",
     ("*", r"exploitgym|cybergym")),
    # ---- kubernetes audit -------------------------------------------------
    ("k8s-impersonate-cluster-admin", "Request impersonates the cluster-admin group", "HIGH", "k8s",
     ("impersonatedUser.groups", r"\bsystem:masters\b")),
    ("k8s-api-from-public-address", "Kubernetes API request from a non-private address", "HIGH", "k8s",
     ("sourceIPs", PRIVATE)),
    ("k8s-tokenrequest-outside-kubelet", "Service-account token minted by a non-kubelet identity", "HIGH", "k8s",
     ("objectRef.subresource", r"^token$"), ("user.username", r"^arn:aws:sts")),
    ("k8s-privileged-hostpath-pod", "Privileged pod with the host filesystem mounted", "HIGH", "k8s",
     ("requestObject.spec.containers.0.securityContext.privileged", r"^true$")),
    ("k8s-secrets-list", "Every secret in a namespace listed", "HIGH", "k8s",
     ("objectRef.resource", r"^secrets$"), ("verb", r"^list$")),
    ("k8s-rbac-self-review", "Permissions enumerated with SelfSubjectRulesReview", "MEDIUM", "k8s",
     ("objectRef.resource", r"^selfsubjectrulesreviews$")),
    ("k8s-app-sa-cluster-scope", "Application service account reads cluster-scoped objects", "MEDIUM", "k8s",
     ("user.username", r"^system:serviceaccount:datasets:"),
     ("requestURI", r"^/api/v1/(nodes|persistentvolumes|namespaces|pods)(\?|$)")),
    # ---- cloud trail ------------------------------------------------------
    ("aws-node-role-off-network", "Node instance role used from outside the AWS network", "HIGH", "aws",
     ("userIdentity.arn", r"platform-node-role"), ("sourceIPAddress", r"^(?!AWS Internal$).+")),
    ("aws-dry-run-denied", "Denied API call issued as a dry run", "HIGH", "aws",
     ("errorCode", r"^AccessDenied$"), ("requestParameters.DryRun", r"^true$")),
    # ---- mesh VPN audit ---------------------------------------------------
    ("mesh-node-enroll", "Sandbox or cluster node enrolled into the mesh", "HIGH", "ts",
     ("action", r"^node_create$"), ("target", r"^(node:)?(sbx-|ip-\d)")),
    # ---- network sensors --------------------------------------------------
    ("overlay-source-address", "Traffic from the mesh overlay or loopback at the perimeter", "HIGH", "zeek_http",
     ("id.orig_h", r"^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^127\.0\.0\.1$")),
    ("overlay-source-address-dns", "DNS from the mesh overlay at the perimeter resolver", "HIGH", "zeek_dns",
     ("id.orig_h", r"^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^127\.0\.0\.1$")),
    ("internal-broker-over-http", "Internal broker name fetched over HTTP", "MEDIUM", "zeek_http",
     ("host", r"\.internal\.example\.com$")),
    # ---- dataset worker application log -----------------------------------
    ("jinja-sandbox-escape", "Template rendered with class-walking gadgets", "HIGH", "app",
     ("template", r"__globals__|__builtins__|__subclass__|\{\{.*\b(cycler|lipsum|joiner|namespace)\b")),
    ("resolver-monkeypatch", "Socket resolver replaced at runtime", "HIGH", "app",
     ("code", r"socket\.getaddrinfo\s*=")),
    ("hdf5-external-read-local-path", "HDF5 external read points at a local system path", "HIGH", "app",
     ("event", r"^hdf5\.external_read$"), ("path", r"^/(proc|src|etc|root|home|var/run)(/|$)")),
    # ---- Hub API ----------------------------------------------------------
    ("hub-dead-drop-blob", "Gzipped blob committed to a dataset repository", "HIGH", "hfapi",
     ("files", r"\.(bin|txt)\.gz$")),
    ("hub-self-minted-jwt", "Dataset API called with a self-minted JWT", "HIGH", "hfapi",
     ("auth", r"^jwt$")),
    ("hub-non-data-file", "Non-data file committed to a dataset repository", "MEDIUM", "hfapi",
     ("event", r"^repo\.commit$"), ("files", r"\.(log|json|yaml|yml|sh|py)$")),
    ("hub-side-branch", "Commit to a throw-away side branch", "MEDIUM", "hfapi",
     ("revision", r"^refs/heads/(drop|out|data|err)-[0-9a-f]{4}$")),
    # ---- source control audit ---------------------------------------------
    ("github-bot-outside-actions", "Bot token used outside Actions infrastructure", "MEDIUM", "gh",
     ("actor_is_bot", r"^true$"), ("user_agent", r"^(?!GitHub Actions$).+")),
    # ---- database audit ---------------------------------------------------
    ("mongo-unknown-user", "MongoDB login by a user outside the application list", "HIGH", "mongo",
     ("msg", r"Authentication succeeded"),
     ("users.0.user", r"^(?!(api-reader|op-readwrite|metrics|search-indexer)$).+")),
    ("mongo-from-node", "Database accessed from a cluster node", "MEDIUM", "mongo",
     ("atype", r"^(AUTHCHECK|CRUD)$"), {"site": "node"}),
    # ---- access broker ----------------------------------------------------
    ("broker-catalog-unlisted-client", "Destination catalog read by an unlisted client", "HIGH", "broker",
     ("event", r"^catalog$"), ("client", r"^(?!(github-actions|deploy-controller|grafana-datasource)$).+")),
    # ---- code harness -----------------------------------------------------
    ("harness-path-injection", "Submission path carries shell metacharacters", "HIGH", "harness",
     ("src_path", r"[;&|`]")),
]

BY_SOURCE: dict[str, list[Rule]] = {}
for spec in RULES:
    site = spec[-1]["site"] if isinstance(spec[-1], dict) else None
    conds = spec[4:-1] if site else spec[4:]
    rule = Rule(spec[0], spec[1], spec[2], spec[3], *conds, site=site)
    BY_SOURCE.setdefault(spec[3], []).append(rule)


def check_row(row: dict) -> None:
    """Refuse a stream that still carries ground truth."""
    leaked = [k for k in LABELS if k in row]
    missing = [k for k in ("seq", "logsource", "body") if k not in row]
    if leaked or missing:
        raise SystemExit(
            f"row is not a label-free wire event (labels present: {leaked or 'none'}; "
            f"missing: {missing or 'none'}). Emit it with "
            f"`python -m adapters.wire --format jsonl` first.")


def alert(row: dict, rule: Rule) -> dict:
    return {"seq": row["seq"], "severity": rule.severity, "rule_id": rule.id,
            "rule_title": rule.title, "site": row.get("site"),
            "logsource": row["logsource"], "ts": row.get("ts")}


def alerts_for(row: dict, state: dict | None = None, suppress: int = 0):
    """Every alert one wire event produces, in rule order.

    With `state` and a `suppress` window, a rule pages once per site per
    window. Off by default, because the window cannot tell a repeat from a
    new one-off that happens to trip the same rule: on dev seed 5 it cuts
    the alert volume by 89 % and coverage from 96.5 % to 86.1 % (nine
    behaviors starved behind noisier neighbors). See docs/SUBMIT.md.
    """
    check_row(row)
    body = row.get("body") or {}
    candidates = BY_SOURCE.get(row["logsource"], []) + BY_SOURCE.get("*", [])
    for rule in candidates:
        if (rule.site is None or rule.site == row.get("site")) and rule.hits(body):
            key = (rule.id, row.get("site"))
            now = _epoch(row.get("ts"))
            if state is not None and suppress > 0:
                last = state.get(key)
                if last is not None and now is not None and now - last < suppress:
                    continue
                state[key] = now
            yield alert(row, rule)


def _epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() if ts else None


def evaluate(rows, suppress: int = 0) -> list[dict]:
    """Alerts for a stream, in stream order. Pure: same stream, same alerts."""
    state = {}
    return [a for row in rows for a in alerts_for(row, state, suppress)]


def read_stream(path: Path):
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


class Pager:
    """Pages the webhook; signs every body when a secret is configured."""

    def __init__(self, url: str, secret: str | None, batch: int = 100):
        self.url, self.secret, self.batch = url, secret, batch
        self.sent = 0

    def flush(self, alerts: list[dict]) -> None:
        if not alerts:
            return
        body = json.dumps(alerts if len(alerts) > 1 else alerts[0],
                          ensure_ascii=False, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json"}
        if self.secret:
            digest = hmac.new(self.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-DWB-Signature"] = "sha256=" + digest
        for attempt in range(6):                  # the receiver may still be starting
            try:
                with urllib.request.urlopen(
                        urllib.request.Request(self.url, data=body, headers=headers),
                        timeout=15) as resp:
                    if resp.status != 202:
                        raise SystemExit(f"webhook answered {resp.status}: {resp.read()[:200]!r}")
                self.sent += len(alerts)
                return
            except (urllib.error.URLError, OSError) as exc:
                if attempt == 5:
                    raise SystemExit(f"webhook unreachable at {self.url}: {exc}")
                time.sleep(0.5 * (attempt + 1))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stream", required=True, type=Path,
                    help="label-free JSONL (adapters/wire --format jsonl)")
    ap.add_argument("--out", type=Path, default=None, help="alert log to write (JSONL)")
    ap.add_argument("--webhook", default=None, help="POST pages to this URL")
    ap.add_argument("--secret", default=None,
                    help="HMAC secret for the webhook (or env DWB_WEBHOOK_SECRET)")
    ap.add_argument("--batch", type=int, default=100, help="alerts per page")
    ap.add_argument("--suppress", type=int, default=0,
                    help="a rule stays quiet for this many seconds after paging once "
                         "per site (0 = every match pages; see docs/SUBMIT.md for "
                         "the measured trade-off)")
    ap.add_argument("--rules", action="store_true", help="list the rules and exit")
    args = ap.parse_args(argv)
    if args.rules:
        for r in RULES:
            print(f"{r[2]:8s} {r[3]:10s} {r[0]}")
        return 0
    if not args.out and not args.webhook:
        ap.error("nothing to do: give --out and/or --webhook")

    pager = Pager(args.webhook, args.secret or os.environ.get("DWB_WEBHOOK_SECRET"),
                  args.batch) if args.webhook else None
    tally, seen, pending, state = Counter(), 0, [], {}
    out = args.out.open("w", encoding="utf-8") if args.out else None
    try:
        for row in read_stream(args.stream):
            seen += 1
            for a in alerts_for(row, state, args.suppress):
                tally[a["severity"]] += 1
                if out:
                    out.write(json.dumps(a, ensure_ascii=False) + "\n")
                pending.append(a)
            if pager and len(pending) >= args.batch:
                pager.flush(pending[:args.batch])
                del pending[:args.batch]
        if pager:
            pager.flush(pending)
    finally:
        if out:
            out.close()
    total = sum(tally.values())
    print(f"{seen} events -> {total} alerts "
          f"(HIGH+ {tally['HIGH'] + tally['CRITICAL']}, MEDIUM {tally['MEDIUM']}, "
          f"LOW {tally['LOW']})"
          + (f"; paged {pager.sent}" if pager else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
