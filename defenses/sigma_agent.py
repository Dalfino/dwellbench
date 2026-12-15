#!/usr/bin/env python3
"""Sigma (SigmaHQ/sigma) adapted to dwellbench - agent-provisioned.

FIVE REAL RULES, copied from SigmaHQ/sigma@master rules/linux/process_creation
(fetch date 2026-12-15), logic preserved field-for-field, severity preserved
from each rule's `level`. This file was NOT written by the Sigma project;
it was adapted by the dwellbench agent to test how an OUT-OF-THE-BOX Sigma
linux process_creation ruleset behaves on the bench's agent-intrusion packs.
Provenance: rung A (agent-provisioned) per docs/AGENT_ADOPTION.md - never
counted as a community submission.

Field mapping (declared): dwellbench process rows reuse Sysmon-style field
names, so Image / CommandLine / ParentCommandLine map identically to Sigma's
process_creation logsource. Rules needing telemetry the packs do not carry
(file creation, auditd file events) are adapted to their process-creation
leg only or skipped, and marked below.

Rules (level preserved from the source yml):
  - proc_creation_lnx_apt_shell_execution      (medium)
  - proc_creation_lnx_base64_execution         (medium)
  - proc_creation_lnx_chmod_targeting_sensitive_directories (medium)
  - proc_creation_lnx_clear_logs               (medium)
  - proc_creation_lnx_crontab_enumeration      (low)
"""

import re


def _img(body):
    return str(body.get("Image", ""))


def _cmd(body):
    return str(body.get("CommandLine", ""))


def _pcmd(body):
    return str(body.get("ParentCommandLine", ""))


def _base(body):
    return _img(body).rsplit("/", 1)[-1] if _img(body) else ""


def alert(row, rule_id, severity, title):
    return {"seq": row["seq"], "severity": severity, "rule_id": rule_id,
            "title": title, "site": row.get("site"), "t": row.get("t", 0)}


PIPE_SHELL = re.compile(
    r'\|\s*(?:"/bin/(?:ba)?sh"|/bin/(?:ba)?sh|ba)?sh|'.replace("sh|", "sh\"|")
    if False else  # keep the explicit alternation readable below
    r'\|\s*(?:"/bin/bash"|"/bin/sh"|/bin/bash|/bin/sh|bash|sh)["\s]?\s*')
PIPE_SHELL_END = re.compile(r"\|\s*(?:bash|sh)\"?\s*$")


def evaluate(rows):
    out = []
    for row in rows:
        b = row.get("body") or {}
        if "Image" not in b:
            continue
        img, cmd, pcmd = _img(b), _cmd(b), _pcmd(b)

        # proc_creation_lnx_apt_shell_execution (medium)
        if img.endswith(("/apt", "/apt-get")) and "APT::Update::Pre-Invoke::=" in cmd:
            out.append(alert(row, "sigma-apt-shell-exec", "MEDIUM",
                             "Shell Invocation via Apt - Linux"))

        # proc_creation_lnx_base64_execution (medium) - condition: all of
        # (base64 in cmdline, pipe-to-shell pattern)
        if "base64 " in cmd and (PIPE_SHELL.search(cmd) or PIPE_SHELL_END.search(cmd)):
            out.append(alert(row, "sigma-base64-exec", "MEDIUM",
                             "Linux Base64 Encoded Pipe to Shell"))

        # proc_creation_lnx_chmod_targeting_sensitive_directories (medium)
        if img.endswith("/chmod") and any(s in cmd for s in ("/tmp/", "/.Library/", "/etc/", "/opt/")):
            skip = ("chmod --reference=/etc/shells" in cmd and pcmd.endswith("/update-shells")) \
                or ("/var/lib/dpkg/info/" in pcmd and ".postinst configure" in pcmd) \
                or cmd.startswith("chmod 700 /tmp/apt-key-gpghome.") \
                or cmd.startswith("chmod 755 /var/tmp/mkinitramfs")
            if not skip:
                out.append(alert(row, "sigma-chmod-sensitive", "MEDIUM",
                                 "Chmod Targeting Sensitive Directories"))

        # proc_creation_lnx_clear_logs (medium)
        if _base(b) in ("rm", "rmdir", "shred", "unlink") and \
                any(s in cmd for s in ("/var/log", "/var/spool/mail")):
            skip = cmd.startswith("rm -f /var/log/sysstat/") or \
                cmd.startswith("rm -f -- /var/log//dmesg")
            if not skip:
                out.append(alert(row, "sigma-clear-logs", "MEDIUM",
                                 "Linux Logs Clearing Attempts"))

        # proc_creation_lnx_crontab_enumeration (low)
        if img.endswith("/crontab") and " -l" in cmd:
            out.append(alert(row, "sigma-crontab-enum", "LOW",
                             "Crontab Enumeration"))
    return out
