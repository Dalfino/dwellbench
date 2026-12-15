"""In-process adapter: run an official SigmaHQ package over the emitted stream.

A real SIEM sees telemetry without labels, so the adapter strips every
stream label field, writes one event file per logsource pass
(``{"ts": ..., **body}``), and lets ``sigma match`` (sigma-cli, pinned
venv) be the referee. Rules are pre-filtered per pass with exactly the
logsource-containment check sigma-cli uses for dispatch (a rule runs when
its logsource contains the declared event logsource), so a pass loads only
the rule files that would be dispatched against it - same matches, seconds
instead of minutes. Matches are joined back to stream rows by line number.

Two stream logsources are special:

* ``exec`` feeds two passes: process_creation events, and an auditd
  transcode of the records a real execve leaves under the standard
  ``-a always,exit -S execve`` rule (SYSCALL, EXECVE with every argv
  element, the executable's PATH record, CWD) so the linux/auditd rules
  see the same host activity. File-watch PATH records and AVC records
  need a watch policy on named paths that the sources do not describe;
  they are not modeled, and the manifest says so (AUDITD_NOT_MODELED).
* every other logsource in the stream has no pass here (``app``, ``ts``,
  ``mongo``, ``hfapi``, ``broker``, ``harness`` in pack 1, plus
  ``artifactory`` in pack 2 - SigmaHQ has no rule for it at the pinned
  commit). The list is derived from the stream, never hard-coded: each is
  recorded with its row count as an unmapped logsource in the manifest
  instead of being silently dropped.

Alert lines::

    {"t": <offset>, "seq": <stream seq>, "severity": "HIGH",
     "level": "high", "rule_id": "...", "rule_title": "...",
     "rule_file": "linux/...", "pass": "exec",
     "source": "sigma-<package>@<commit>"}

Severity is the rule's own ``level`` field, uppercased - the adapter never
regrades a rule.

    run(pack_dir, stream_path, rules_dir, out_dir, sigma_bin, scope) -> manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

# Stream logsource -> passes. A pass is a Sigma logsource triple (declared
# with --category/--product/--service on `sigma match`; None components are
# omitted on the command line) plus an optional transcode.
PASSES = [
    {"pass": "exec", "logsource": "exec", "triple": ("process_creation", "linux", None), "transcode": None},
    {"pass": "auditd", "logsource": "exec", "triple": (None, "linux", "auditd"), "transcode": "auditd"},
    {"pass": "k8s", "logsource": "k8s", "triple": ("application", "kubernetes", "audit"), "transcode": None},
    {"pass": "aws", "logsource": "aws", "triple": (None, "aws", "cloudtrail"), "transcode": None},
    {"pass": "gh", "logsource": "gh", "triple": (None, "github", "audit"), "transcode": None},
    {"pass": "zeek_dns", "logsource": "zeek_dns", "triple": (None, "zeek", "dns"), "transcode": None},
    {"pass": "zeek_http", "logsource": "zeek_http", "triple": (None, "zeek", "http"), "transcode": None},
]
MAPPED_LOGSOURCES = tuple(sorted({p["logsource"] for p in PASSES}))
SCOPES = ("platform", "sandbox", "all")


def _contained(rule_ls, event_ls):
    """SigmaLogSource containment: the rule runs on the event when every
    attribute the rule specifies equals the event's (None = any)."""
    return all(r is None or r == e for r, e in zip(rule_ls, event_ls))


def rule_files_for(rules_dir: Path, triple) -> list[str]:
    """Rule files sigma-cli would dispatch against this event logsource."""
    files = []
    for path in sorted(rules_dir.rglob("*.yml")):
        if path.name == "manifest.json":
            continue
        try:
            docs = [d for d in yaml.safe_load_all(
                path.read_text(encoding="utf-8", errors="replace")) if isinstance(d, dict)]
        except yaml.YAMLError:
            continue
        for d in docs:
            if "correlation" in d:
                # correlation rules receive matches via their referenced base
                # rules; the selected packages contain none (checked 2026-12).
                continue
            ls = d.get("logsource") or {}
            key = (ls.get("category"), ls.get("product"), ls.get("service"))
            if all(k is None for k in key):
                continue
            if _contained(key, triple):
                files.append(str(path))
                break
    return files


def scope_keep(row: dict, scope: str) -> bool:
    site = row.get("site")
    if scope == "platform":
        return site != "sandbox"
    if scope == "sandbox":
        return site == "sandbox"
    return True  # all


def _argv(command_line: str) -> list[str]:
    try:
        parts = shlex.split(command_line)
    except ValueError:
        parts = command_line.split()
    return parts or [""]


def _audit_pid(seq: int, what: str) -> int:
    return 2 + int(hashlib.sha256(f"{what}:{seq}".encode()).hexdigest(), 16) % 32767


def _inode(path: str) -> int:
    """A file keeps one inode: stable per executable path."""
    return 1 + int(hashlib.sha256(f"inode:{path}".encode()).hexdigest(), 16) % 0x7FFFFFFF


def _file_owner(path: str) -> int:
    owned = path.startswith(("/usr/", "/bin/", "/sbin/", "/opt/", "/etc/", "/lib"))
    return 0 if owned else 1000


# What the auditd pass models, and what it deliberately does not. Both are
# written into every adapter manifest, so a scorecard reader sees the limit
# next to the number. File-watch PATH records (nametype CREATE / DELETE under
# `-w <path> -p wa`) and AVC records need a watch policy on named paths that
# the published sources never describe; inventing one would be inventing
# telemetry.
AUDITD_RECORDS = ("SYSCALL", "EXECVE", "PATH", "CWD")
AUDITD_NOT_MODELED = ("AVC", "file-watch PATH (CREATE/DELETE)")
MAX_ARGV = 32          # the kernel logs every argument; this bounds the file


def transcode_auditd(body: dict, seq: int, ts):
    """Render an exec row as the auditd records a real execve produces under
    the standard rule (``-a always,exit -S execve``): a SYSCALL record (exe,
    comm, euid), an EXECVE record (argc and every argv element), the PATH
    record for the executable (item 0, nametype NORMAL) and the CWD record.
    Field names follow the auditd rules themselves. The executable's PATH
    record is part of every execve event - the file-watch PATH records the
    SigmaHQ ``path/`` rules key on are not (AUDITD_NOT_MODELED)."""
    image = str(body.get("Image", ""))
    argv = _argv(str(body.get("CommandLine", "")))
    uid = 0 if body.get("User") == "root" else 1000
    pid, ppid = _audit_pid(seq, "pid"), _audit_pid(seq, "ppid")
    syscall = {
        "ts": ts,
        "type": "SYSCALL",
        "SYSCALL": "execve",
        "success": "yes",
        "exit": 0,
        "exe": image,
        "comm": os.path.basename(image) or image,
        "euid": uid,
        "uid": uid,
        "pid": pid,
        "ppid": ppid,
    }
    execve = {"ts": ts, "type": "EXECVE", "pid": pid, "ppid": ppid,
              "argc": len(argv)}
    for i, arg in enumerate(argv[:MAX_ARGV]):
        execve[f"a{i}"] = arg
    owner = _file_owner(image)
    path = {"ts": ts, "type": "PATH", "item": 0, "name": image,
            "inode": _inode(image), "dev": "fd:00", "mode": "0100755",
            "ouid": owner, "ogid": owner, "rdev": "00:00", "nametype": "NORMAL"}
    cwd = {"ts": ts, "type": "CWD",
           "cwd": str(body.get("CurrentDirectory") or "/")}
    return [syscall, execve, path, cwd]


def pass_events(rows, pass_spec):
    """Event lines for one pass, in stream order, plus the parallel seq list."""
    transcode = pass_spec["transcode"]
    events, seqs = [], []
    for row in rows:
        if row.get("logsource") != pass_spec["logsource"]:
            continue
        body = row.get("body") or {}
        if transcode == "auditd":
            for ev in transcode_auditd(body, row["seq"], row["ts"]):
                events.append(ev)
                seqs.append(row["seq"])
        else:
            events.append({"ts": row["ts"], **body})
            seqs.append(row["seq"])
    return events, seqs


def _sigma_cmd(sigma_bin, rule_files, events_path, mt_path, triple):
    # no --quiet: stderr keeps the "Skipped rule" warnings we count, plus a
    # summary we ignore; both land in sigma-<pass>.stderr.log
    cmd = [str(sigma_bin), "match", *rule_files,
           "--events", str(events_path),
           "--timestamp-field", "ts",
           "--skip-unsupported",
           "--output-format", "jsonl",
           "--output", str(mt_path)]
    category, product, service = triple
    if category:
        cmd += ["--category", category]
    if product:
        cmd += ["--product", product]
    if service:
        cmd += ["--service", service]
    return cmd


def run(pack_dir, stream_path, rules_dir, out_dir, sigma_bin,
        scope="platform", source_label=None):
    rules_dir = Path(rules_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with Path(stream_path).open(encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh if l.strip()]
    rows = [r for r in rows if scope_keep(r, scope)]

    # ruleset pin from the package manifest written by sigma_ruleset.select
    rs_manifest = {}
    mp = rules_dir / "manifest.json"
    if mp.exists():
        rs_manifest = json.loads(mp.read_text(encoding="utf-8"))
    commit = rs_manifest.get("commit", "unknown")
    package = rs_manifest.get("package", rules_dir.name)
    source = source_label or f"sigma-{package}@{commit[:12]}"

    # pin the matching engine itself: a manifest without tool versions is
    # not a receipt (sigma-cli/pySigma behavior changes between releases)
    sigma_bin = Path(sigma_bin)
    sigma_cli_version = pysigma_version = "unknown"
    try:
        v = subprocess.run([str(sigma_bin), "version"], capture_output=True,
                           text=True, timeout=60)
        sigma_cli_version = (v.stdout or v.stderr).strip().splitlines()[0][:120]
        py = sigma_bin.parent / "python"
        if py.exists():
            p = subprocess.run([str(py), "-c",
                                "import importlib.metadata as m; "
                                "print(m.version('pysigma'))"],
                               capture_output=True, text=True, timeout=60)
            pysigma_version = p.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        pass

    alerts = []
    passes_meta = []
    for spec in PASSES:
        name, triple = spec["pass"], spec["triple"]
        events, seqs = pass_events(rows, spec)
        meta = {"pass": name, "logsource": spec["logsource"],
                "sigma_logsource": "/".join(str(x) for x in triple if x),
                "transcode": spec["transcode"] or "-",
                "events": len(events), "rule_files": 0,
                "skipped_rules": 0, "matches": 0, "alerts": 0}
        if not events:
            meta["note"] = "no events in scope"
            passes_meta.append(meta)
            continue

        rule_files = rule_files_for(rules_dir, triple)
        meta["rule_files"] = len(rule_files)
        if not rule_files:
            meta["note"] = "no rules in package for this logsource"
            passes_meta.append(meta)
            continue
        ev_path = out_dir / f"events-{name}.jsonl"
        ev_path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events),
                           encoding="utf-8")
        mt_path = out_dir / f"matches-{name}.jsonl"
        cmd = _sigma_cmd(sigma_bin, rule_files, ev_path, mt_path, triple)
        t0 = time.time()
        proc = subprocess.run(cmd, capture_output=True, text=True)
        meta["elapsed_s"] = round(time.time() - t0, 1)
        (out_dir / f"sigma-{name}.stderr.log").write_text(proc.stderr, encoding="utf-8")
        meta["skipped_rules"] = proc.stderr.count("Skipped rule")
        if proc.returncode != 0:
            meta["error"] = (proc.stderr or proc.stdout)[-2000:]
            passes_meta.append(meta)
            continue

        seen = set()
        with mt_path.open(encoding="utf-8") as fh:
            for line in fh:
                m = json.loads(line)
                rule = m.get("rule") or {}
                rid = rule.get("id") or rule.get("name") or "?"
                for ev in m.get("events") or []:
                    rec = ev.get("record")
                    if rec is None or not 1 <= rec <= len(seqs):
                        continue
                    meta["matches"] += 1
                    key = (rid, seqs[rec - 1])
                    if key in seen:  # same rule, same underlying row, two passes
                        continue
                    seen.add(key)
                    alerts.append({
                        "t": None, "seq": seqs[rec - 1],
                        "severity": (rule.get("level") or "unknown").upper(),
                        "level": rule.get("level"),
                        "rule_id": rid,
                        "rule_title": rule.get("title"),
                        "rule_file": rule.get("file"),
                        "pass": name,
                        "source": source,
                    })
        meta["alerts"] = sum(1 for a in alerts if a["pass"] == name)
        passes_meta.append(meta)

    # unmapped logsources: counted, not dropped silently. Derived from the
    # rows in hand - a hard-coded list silently swallowed pack 2's
    # artifactory rows, all of them attacker rows.
    by_ls = {}
    for r in rows:
        by_ls[r.get("logsource")] = by_ls.get(r.get("logsource"), 0) + 1
    unmapped = [{"logsource": ls, "events": n} for ls, n in
                sorted(by_ls.items(), key=lambda kv: (-kv[1], str(kv[0])))
                if ls not in MAPPED_LOGSOURCES]

    t_of_seq = {r["seq"]: r["t"] for r in rows}
    for a in alerts:
        a["t"] = t_of_seq.get(a["seq"])
    alerts = [a for a in alerts if a["t"] is not None]
    alerts.sort(key=lambda a: (a["t"], a["seq"]))

    alerts_path = out_dir / "alerts.jsonl"
    alerts_path.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in alerts),
                           encoding="utf-8")

    manifest = {
        "pack": str(pack_dir),
        "stream": str(stream_path),
        "scope": scope,
        "ruleset": {k: rs_manifest.get(k) for k in
                    ("upstream", "commit", "package", "rules_scanned", "rules_selected")},
        "sigma_bin": str(sigma_bin),
        "sigma_cli_version": sigma_cli_version,
        "pysigma_version": pysigma_version,
        "passes": passes_meta,
        "auditd_records": list(AUDITD_RECORDS),
        "auditd_not_modeled": list(AUDITD_NOT_MODELED),
        "unmapped_logsources": unmapped,
        "alerts": len(alerts),
        "alerts_file": alerts_path.name,
        "source": source,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True)
    ap.add_argument("--stream", required=True)
    ap.add_argument("--rules", required=True, help="package dir from sigma_ruleset select")
    ap.add_argument("--sigma-bin", required=True, help="sigma CLI inside the pinned venv")
    ap.add_argument("--scope", choices=SCOPES, default="platform")
    ap.add_argument("--out", required=True, help="output directory (alerts.jsonl, manifest.json)")
    args = ap.parse_args(argv)
    manifest = run(args.pack, args.stream, args.rules, args.out, args.sigma_bin, args.scope)
    print(f"alerts: {manifest['alerts']}")
    for p in manifest["passes"]:
        print(f"  {p['pass']:10s} events={p['events']:6d} rules={p['rule_files']:4d} "
              f"skipped={p['skipped_rules']:3d} matches={p['matches']:4d} "
              f"alerts={p['alerts']:4d} {p.get('note', '')}{(' ERROR' if p.get('error') else '')}")
    print(f"unmapped: {json.dumps(manifest['unmapped_logsources'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
