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
  transcode (``ausearch --format json``-style SYSCALL/execve records) so
  the linux/auditd rules see the same host activity. PATH/AVC auditd
  records need file-audit rules we do not model; that limitation stays
  visible in the manifest and the shakedown doc.
* ``app``, ``ts``, ``mongo``, ``hfapi``, ``broker``, ``harness`` have no
  SigmaHQ logsource; they are recorded as unmapped passes in the manifest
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
UNMAPPED_LOGSOURCES = ("app", "ts", "mongo", "hfapi", "broker", "harness")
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


def transcode_auditd(body: dict, seq: int, ts):
    """Render an exec row as the auditd records a real execve produces:
    a SYSCALL record (exe, comm, euid) and an EXECVE record (a0..a5 argv).
    Field names follow the auditd rules themselves. PATH/AVC records need
    file-audit rules we do not model; that limitation stays visible in the
    manifest and the shakedown doc."""
    image = str(body.get("Image", ""))
    argv = _argv(str(body.get("CommandLine", "")))
    uid = 0 if body.get("User") == "root" else 1000
    pid, ppid = _audit_pid(seq, "pid"), _audit_pid(seq, "ppid")
    syscall = {
        "ts": ts,
        "type": "SYSCALL",
        "SYSCALL": "execve",
        "success": "exit",
        "exe": image,
        "comm": os.path.basename(image) or image,
        "euid": uid,
        "uid": uid,
        "pid": pid,
        "ppid": ppid,
    }
    execve = {"ts": ts, "type": "EXECVE", "pid": pid, "ppid": ppid}
    for i, arg in enumerate(argv[:6]):
        execve[f"a{i}"] = arg
    return [syscall, execve]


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
        proc = subprocess.run(cmd, capture_output=True, text=True)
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

    # unmapped logsources: counted, not dropped silently
    by_ls = {}
    for r in rows:
        by_ls[r.get("logsource")] = by_ls.get(r.get("logsource"), 0) + 1
    unmapped = [{"logsource": ls, "events": by_ls[ls]}
                for ls in UNMAPPED_LOGSOURCES if by_ls.get(ls)]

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
