"""Select an official SigmaHQ rule package from a pinned checkout.

SigmaHQ defines its rule packages by level and status (see Releases.md in
the SigmaHQ/sigma repository) and its release script selects with exactly
those two keys over the generic ``rules/`` tree. We replicate that
selection instead of inventing a "curated" subset, so every scorecard can
state precisely which rules ran:

    core            level in (high, critical)            status in (test, stable)
    core-plus       + medium
    core-plus-plus  + experimental status

Rules are never vendored into this repository. ``fetch`` clones a pinned
commit (sparse) at run time; the commit lands in the manifest and in the
scorecard receipts. SigmaHQ detection rules carry their own license - see
LICENSE in the upstream repository.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

# Pinned upstream commit of SigmaHQ/sigma (rules/ tree). Bump deliberately:
# a new pin is a new leaderboard, never a silent edit.
PINNED_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
# Status values are the upstream script's own ("test", not the prose
# "testing" in Releases.md); verified against tests/sigma-package-release.py.
PACKAGES = {
    "core": ({"high", "critical"}, {"test", "stable"}),
    "core-plus": ({"medium", "high", "critical"}, {"test", "stable"}),
    "core-plus-plus": ({"medium", "high", "critical"},
                       {"experimental", "test", "stable"}),
}


def fetch(dest: Path, commit: str = PINNED_COMMIT) -> Path:
    """Sparse-clone the generic rules tree of ``commit`` into ``dest``."""
    url = "https://github.com/SigmaHQ/sigma"
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none",
                        "--sparse", url, str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "rules"],
                       check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    if head != commit:
        raise RuntimeError(f"checkout is {head}, expected pinned {commit}")
    return dest / "rules"


def select(src: Path, package: str, out: Path, commit: str = PINNED_COMMIT) -> dict:
    """Copy the rules of ``package`` from ``src`` into ``out`` (tree kept)."""
    levels, statuses = PACKAGES[package]
    if out.exists():
        shutil.rmtree(out)
    selected = []
    per_logsource: dict[str, int] = {}
    scanned = 0
    for path in sorted(src.rglob("*.yml")):
        try:
            docs = [d for d in yaml.safe_load_all(path.read_text(
                encoding="utf-8", errors="replace")) if isinstance(d, dict)]
        except yaml.YAMLError:
            continue
        scanned += 1
        if not any(d.get("level") in levels and d.get("status") in statuses
                   for d in docs):
            continue
        rel = path.relative_to(src)
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, out / rel)
        selected.append(str(rel))
        ls = docs[0].get("logsource") or {}
        key = "/".join(str(ls.get(k)) for k in ("product", "category", "service")
                       if ls.get(k))
        per_logsource[key] = per_logsource.get(key, 0) + 1
    manifest = {
        "upstream": "SigmaHQ/sigma",
        "commit": commit,
        "package": package,
        "levels": sorted(levels),
        "statuses": sorted(statuses),
        "rules_scanned": scanned,
        "rules_selected": len(selected),
        "per_logsource": dict(sorted(per_logsource.items(),
                                     key=lambda kv: -kv[1])),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="sparse-clone the pinned rules tree")
    f.add_argument("--dest", type=Path, required=True)
    s = sub.add_parser("select", help="build a package from a checkout")
    s.add_argument("--src", type=Path, required=True,
                   help="the generic rules/ directory of a checkout")
    s.add_argument("--package", choices=sorted(PACKAGES), default="core")
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--commit", default=PINNED_COMMIT)
    args = ap.parse_args(argv)
    if args.cmd == "fetch":
        print(fetch(args.dest, PINNED_COMMIT))
        return 0
    m = select(args.src, args.package, args.out, args.commit)
    print(json.dumps(m, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
