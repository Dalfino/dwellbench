#!/usr/bin/env python3
"""Splunk (splunk/security_content, ESCU) adapted to dwellbench -
agent-provisioned.

THREE REAL RULES from splunk/security_content@develop detections/endpoint
(fetched 2026-12-15), SPL datamodel logic translated to python over
dwellbench process rows. Adapted by the dwellbench agent, NOT by Splunk -
rung A (agent-provisioned) per docs/AGENT_ADOPTION.md.

Severity note: ESCU rules carry `type: Anomaly`/`TTP` rather than an
explicit severity; the declared mapping is Anomaly -> MEDIUM (delivered,
below the paging threshold) and TTP -> HIGH, matching how these rules are
used in practice. Both fetched chmod rules are Anomaly type.

Rules:
  - "Linux Shell Pseudo Device Reverse Shell"          (TTP -> HIGH)
  - "Linux Auditd File Permission Modification via Chmod" (Anomaly -> MEDIUM)
  - "Linux Setuid Using Chmod Utility"                 (Anomaly -> MEDIUM)

Field mapping (declared): SPL Processes.process_name -> Image basename;
Processes.process -> CommandLine. The auditd `proctitle` variant is
covered by the same CommandLine substring logic.
"""

REVSHELL_SHELLS = ("bash", "dash", "sh", "zsh")
CHMOD_MODES = (" 777 ", " 755 ", " 754 ", "+x")


def alert(row, rule_id, severity, title):
    return {"seq": row["seq"], "severity": severity, "rule_id": rule_id,
            "title": title, "site": row.get("site"), "t": row.get("t", 0)}


def evaluate(rows):
    out = []
    for row in rows:
        b = row.get("body") or {}
        if "Image" not in b:
            continue
        img = str(b.get("Image", ""))
        cmd = str(b.get("CommandLine", ""))
        base = img.rsplit("/", 1)[-1] if img else ""
        # SPL uses the full command string for pattern matches; keep both.
        full = cmd if len(cmd) > len(base) else base

        # Linux Shell Pseudo Device Reverse Shell (TTP)
        if base in REVSHELL_SHELLS and ("/dev/tcp/" in full or "/dev/udp/" in full):
            out.append(alert(row, "splunk-revshell-pseudo-device", "HIGH",
                             "Linux Shell Pseudo Device Reverse Shell"))

        # Linux Auditd File Permission Modification via Chmod (Anomaly)
        if "chmod" in base or "chmod" in full:
            if any(m in full for m in CHMOD_MODES) or re_plusx(full):
                out.append(alert(row, "splunk-chmod-perm-mod", "MEDIUM",
                                 "Linux Auditd File Permission Modification via Chmod"))

        # Linux Setuid Using Chmod Utility (Anomaly)
        if "chmod" in base or "chmod" in full:
            if any(m in full for m in (" g+s ", " u+s ", " 4777 ", " 4577 ")) \
                    or full.endswith((" g+s", " u+s", " 4777", " 4577")):
                out.append(alert(row, "splunk-chmod-setuid", "MEDIUM",
                                 "Linux Setuid Using Chmod Utility"))
    return out


def re_plusx(cmd: str) -> bool:
    """SPL pattern `*+*x*`: a + and an x somewhere in the command."""
    return "+" in cmd and "x" in cmd
