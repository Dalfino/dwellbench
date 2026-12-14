"""Re-check every published quote in a pack against the source text.

A behavior marked `verbatim` claims that its command, code or identifier
is published by a source. That claim is only worth something if a stranger
can re-check it, so this tool does exactly that: for every behavior that
carries a `quote`, it looks for the quote in the local snapshot of the
cited source, ignoring whitespace and line continuations.

The snapshots are not shipped with the repository (they are other
people's publications). Fetch them yourself into a directory, e.g.

    curl -sL <url> -o sources/hf_timeline.html

and pass that directory with --sources. Without it the tool reports which
quotes exist and that they were not checked.

    python -m engine.provenance --pack packs/hf-2026-07 --sources sources

Exit status: 1 if any quote is not found in its snapshot, 0 otherwise.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

from engine.behaviors import Content

CONTINUATION = re.compile(r"\\\s*\n")
WS = re.compile(r"\s+")


def normalize(text: str) -> str:
    """Drop line continuations and all whitespace, keep everything else."""
    return WS.sub("", CONTINUATION.sub("", text))


def quote_checks(pack_dir: Path, sources_dir: Path | None) -> list[dict]:
    content = Content(pack_dir)
    snapshots: dict[str, str | None] = {}
    digests: dict[str, str] = {}
    for src in content.cfg.get("source_texts") or []:
        path = (sources_dir / src["file"]) if sources_dir else None
        if path and path.exists():
            raw = path.read_bytes()
            snapshots[src["id"]] = normalize(raw.decode("utf-8", errors="replace"))
            digests[src["id"]] = hashlib.sha256(raw).hexdigest()
        else:
            snapshots[src["id"]] = None
    default_source = content.docs["attack.yaml"].get("source")
    checks = []
    for behavior in content.attack:
        quote = behavior.get("quote")
        if not quote:
            continue
        source = behavior.get("source", default_source)
        haystack = snapshots.get(source)
        needle = normalize(quote)
        if haystack is None:
            found = None
        else:
            found = needle in haystack
        checks.append({"behavior": behavior["id"], "prov": behavior.get("prov"),
                       "source": source, "quote": quote, "found": found})
    return checks


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--sources", type=Path, default=None,
                    help="directory holding the source-text snapshots")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the full check list as JSON here")
    args = ap.parse_args(argv)

    checks = quote_checks(args.pack, args.sources)
    checked = [c for c in checks if c["found"] is not None]
    missing = [c for c in checked if not c["found"]]
    skipped = [c for c in checks if c["found"] is None]
    verbatim = [c for c in checks if c["prov"] == "verbatim"]
    print(f"quotes: {len(checks)} ({len(verbatim)} marked verbatim)")
    print(f"checked against snapshots: {len(checked)}; not found: {len(missing)}; "
          f"skipped (no snapshot): {len(skipped)}")
    for c in missing:
        print(f"  NOT FOUND [{c['behavior']}] in {c['source']}: {c['quote'][:110]}")
    for c in skipped[:5]:
        print(f"  skipped [{c['behavior']}]: no snapshot for {c['source']}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(
            {"quotes": checks, "checked": len(checked), "not_found": len(missing),
             "skipped": len(skipped)}, indent=1, ensure_ascii=False) + "\n",
            encoding="utf-8")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
