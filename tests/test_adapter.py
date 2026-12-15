"""Adapter units: logsource containment, auditd transcode, scoping."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.inproc_sigma import (  # noqa: E402
    PASSES,
    _contained,
    pass_events,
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


def test_transcode_emits_the_execve_record_set():
    body = {"Image": "/usr/bin/python3",
            "CommandLine": 'python3 -c "import os; print(os.environ)"',
            "User": "worker", "CurrentDirectory": "/home/worker"}
    recs = transcode_auditd(body, seq=42, ts="2026-07-09T04:01:00Z")
    # what `auditctl -a always,exit -S execve` leaves behind, in kernel order
    assert [r["type"] for r in recs] == ["SYSCALL", "EXECVE", "PATH", "CWD"]
    syscall, execve, path, cwd = recs
    assert syscall["exe"] == "/usr/bin/python3"
    assert syscall["comm"] == "python3"
    assert syscall["euid"] == 1000  # non-root
    assert syscall["success"] == "yes" and syscall["exit"] == 0
    assert execve["a0"] == "python3"
    assert execve["a1"] == "-c"
    assert execve["argc"] == 3
    assert path["item"] == 0 and path["name"] == "/usr/bin/python3"
    assert path["nametype"] == "NORMAL"      # an executed file, not a watch hit
    assert cwd["cwd"] == "/home/worker"
    assert all(r["ts"] == "2026-07-09T04:01:00Z" for r in recs)


def test_transcode_keeps_every_argument():
    # a core-package CRITICAL rule inspects a3..a7: truncating argv would
    # make it unfireable on telemetry that really carries those arguments
    args = " ".join(f"arg{i}" for i in range(9))
    recs = transcode_auditd({"Image": "/usr/bin/tool", "CommandLine": f"tool {args}",
                             "User": "root"}, seq=3, ts="t")
    execve = recs[1]
    assert execve["argc"] == 10
    assert [execve[f"a{i}"] for i in range(10)] == ["tool"] + [f"arg{i}" for i in range(9)]
    assert "a10" not in execve


def test_transcode_path_record_is_stable_per_file():
    a = transcode_auditd({"Image": "/usr/bin/curl", "CommandLine": "curl x",
                          "User": "root"}, seq=1, ts="t")[2]
    b = transcode_auditd({"Image": "/usr/bin/curl", "CommandLine": "curl y",
                          "User": "worker"}, seq=2, ts="t")[2]
    c = transcode_auditd({"Image": "/tmp/drop", "CommandLine": "/tmp/drop",
                          "User": "root"}, seq=3, ts="t")[2]
    assert a["inode"] == b["inode"]            # same file, same inode
    assert a["inode"] != c["inode"]            # another file, another inode
    assert a["ouid"] == 0 and c["ouid"] == 1000


def test_transcode_root_user_maps_to_uid_zero():
    recs = transcode_auditd({"Image": "/bin/bash", "CommandLine": "bash",
                             "User": "root"}, seq=1, ts="t")
    assert recs[0]["euid"] == 0


def test_transcode_is_deterministic():
    a = transcode_auditd({"Image": "/usr/bin/sh", "CommandLine": "sh -c id",
                          "User": "root"}, seq=9, ts="t")
    b = transcode_auditd({"Image": "/usr/bin/sh", "CommandLine": "sh -c id",
                          "User": "root"}, seq=9, ts="t")
    assert a == b
    pids = {r["pid"] for r in a if "pid" in r}
    assert len(pids) == 1  # the records that carry a pid share one


def test_auditd_records_join_back_to_one_stream_row():
    rows = [{"seq": 7, "ts": "2026-07-09T04:00:00Z", "logsource": "exec",
             "body": {"Image": "/bin/sh", "CommandLine": "id", "User": "root"}},
            {"seq": 8, "ts": "2026-07-09T04:00:01Z", "logsource": "k8s",
             "body": {"verb": "get"}}]
    events, seqs = pass_events(rows, PASSES[1])          # the auditd pass
    assert seqs == [7, 7, 7, 7]                          # 4 records, one identity
    assert not any(k == "exe" or k.startswith("a") for k in events[2])   # PATH: no argv
    assert not any(k == "exe" or k.startswith("a") for k in events[3])   # CWD: no argv


def test_scope_keeps_sites_apart():
    row = {"site": "sandbox"}
    assert scope_keep(row, "sandbox") and not scope_keep(row, "platform")
    worker = {"site": "worker"}
    assert scope_keep(worker, "platform") and not scope_keep(worker, "sandbox")
    assert scope_keep(worker, "all") and scope_keep(row, "all")
