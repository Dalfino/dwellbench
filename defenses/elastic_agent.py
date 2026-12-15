#!/usr/bin/env python3
"""Elastic (elastic/detection-rules) adapted to dwellbench - agent-provisioned.

FOUR REAL RULES from elastic/detection-rules@main rules/linux (fetched
2026-12-15), EQL logic translated to python over dwellbench process rows,
severity preserved from each rule's `severity` field. Adapted by the
dwellbench agent, NOT by Elastic - rung A (agent-provisioned) per
docs/AGENT_ADOPTION.md.

Declared adaptations (telemetry the packs do not carry):
  - the packs have no file-event stream, so sequence rules run on their
    process leg only, and file-path conditions move onto CommandLine;
  - auditd process.title maps to ParentImage/CommandLine heuristics,
    documented per rule.

Rules (severity preserved from the source TOML):
  - "Curl or Wget Execution from Container Context"          (medium)
  - "Git Repository or File Download to Suspicious Directory" (low)
  - "Sensitive Identity File Open by Suspicious Process via Auditd" (high)
  - "Sensitive Files Compression"                             (medium)
"""

SUSPICIOUS_TOOLS = ("cat", "mv", "cp", "ln", "head", "tail", "base64", "xxd",
                    "od", "curl", "wget", "tar", "zip", "gzip", "scp", "rsync",
                    "nc", "ncat", "netcat", "socat", "openssl", "ssh", "sftp",
                    "busybox", "jq", "strings", "sed", "awk", "grep", "find",
                    "python", "perl", "ruby", "node", "php", "lua", "dd", "tee")
SENSITIVE_PATHS = ("/root/.ssh/", "/home/", ".ssh/id_rsa", "id_ed25519",
                   "authorized_keys", "known_hosts", ".bash_history",
                   "/etc/hosts", "/etc/shadow", "/etc/passwd")


def _img(body):
    return str(body.get("Image", ""))


def _base(body):
    return _img(body).rsplit("/", 1)[-1] if _img(body) else ""


def alert(row, rule_id, severity, title):
    return {"seq": row["seq"], "severity": severity, "rule_id": rule_id,
            "title": title, "site": row.get("site"), "t": row.get("t", 0)}


def evaluate(rows):
    out = []
    for row in rows:
        b = row.get("body") or {}
        if "Image" not in b:
            continue
        img, cmd = _img(b), str(b.get("CommandLine", ""))
        pimg = str(b.get("ParentImage", ""))
        base = _base(b)

        # Curl or Wget Execution from Container Context (medium):
        # EQL wanted process.title:"runc init" + curl/wget; the packs expose
        # container context via ParentImage, so that is the declared mapping.
        if base in ("curl", "wget") and "runc" in pimg and \
                "127.0.0.1" not in cmd and "localhost" not in cmd:
            out.append(alert(row, "elastic-curl-wget-container", "MEDIUM",
                             "Curl or Wget Execution from Container Context"))

        # Git Repository or File Download to Suspicious Directory (low):
        # process leg only (no file-creation telemetry); parent filters kept.
        if (base == "git" and "clone" in cmd) or \
                (base in ("wget", "curl") and "github" in cmd):
            if not (pimg.endswith("/git") or pimg.endswith("/cmake") or
                    pimg.startswith("/root/.ansible/tmp/ansible")):
                out.append(alert(row, "elastic-git-sus-dir", "LOW",
                                 "Git Repository or File Download to Suspicious Directory"))

        # Sensitive Identity File Open by Suspicious Process via Auditd (high):
        # file-open telemetry unavailable; declared mapping = suspicious tool
        # with a sensitive identity path in its command line.
        if base in SUSPICIOUS_TOOLS and any(p in cmd for p in SENSITIVE_PATHS):
            out.append(alert(row, "elastic-sensitive-open", "HIGH",
                             "Sensitive Identity File Open by Suspicious Process"))

        # Sensitive Files Compression (medium): compressors with sensitive
        # paths in args.
        if base in ("zip", "tar", "gzip", "7z") and \
                any(p in cmd for p in (".ssh/id_rsa", "authorized_keys",
                                       ".bash_history", "/etc/shadow")):
            out.append(alert(row, "elastic-sensitive-compress", "MEDIUM",
                             "Sensitive Files Compression"))
    return out
