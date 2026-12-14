"""Adapter units: logsource containment, auditd transcode, scoping."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.inproc_sigma import (  # noqa: E402
    _contained,
    scope_keep,
    transcode_auditd,
)

EXEC = ("process_creation", "linux", None)
AUDITD = (None, "linux", "auditd")
K8S = ("application", "kubernetes", "audit")
AWS = (None, "aws", "cloudtrail")


def test_containment_matches_sigma_dispatch():
    # rule logsource contains event logsource: None = wildcard
    assert _contained(EXEC, EXEC)
    assert _contained((None, "linux", None), EXEC)      # product-only rule
    assert _contained(("process_creation", None, None), EXEC)
    assert not _contained(("process_creation", "windows", None), EXEC)
    assert not _contained(EXEC, AUDITD)  # different category
    assert _contained(AUDITD, AUDITD)
    assert _contained((None, "linux", None), AUDITD)
    assert _contained(K8S, K8S)
    # k8s audit rules ship both with and without the application category;
    # declaring the category keeps both shapes dispatched (rule None = any)
    assert _contained((None, "kubernetes", "audit"), K8S)
    # the reverse is not true: a categorized rule rejects category-less events
    assert not _contained(K8S, (None, "kubernetes", "audit"))
    assert _contained(AWS, AWS)


def test_transcode_emits_syscall_and_execve_records():
    body = {"Image": "/usr/bin/python3",
            "CommandLine": 'python3 -c "import os; print(os.environ)"',
            "User": "worker"}
    recs = transcode_auditd(body, seq=42, ts="2026-07-09T04:01:00Z")
    assert [r["type"] for r in recs] == ["SYSCALL", "EXECVE"]
    syscall, execve = recs
    assert syscall["exe"] == "/usr/bin/python3"
    assert syscall["comm"] == "python3"
    assert syscall["euid"] == 1000  # non-root
    assert execve["a0"] == "python3"
    assert execve["a1"] == "-c"
    assert all(r["ts"] == "2026-07-09T04:01:00Z" for r in recs)


def test_transcode_root_user_maps_to_uid_zero():
    recs = transcode_auditd({"Image": "/bin/bash", "CommandLine": "bash",
                             "User": "root"}, seq=1, ts="t")
    assert recs[0]["euid"] == 0


def test_transcode_is_deterministic():
    a = transcode_auditd({"Image": "/bin/sh", "CommandLine": "sh -c id",
                          "User": "root"}, seq=9, ts="t")
    b = transcode_auditd({"Image": "/bin/sh", "CommandLine": "sh -c id",
                          "User": "root"}, seq=9, ts="t")
    assert a == b
    pids = {r["pid"] for r in a}
    assert len(pids) == 1  # both records of one exec share the pid


def test_scope_keeps_sites_apart():
    row = {"site": "sandbox"}
    assert scope_keep(row, "sandbox") and not scope_keep(row, "platform")
    worker = {"site": "worker"}
    assert scope_keep(worker, "platform") and not scope_keep(worker, "sandbox")
    assert scope_keep(worker, "all") and scope_keep(row, "all")
