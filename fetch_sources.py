"""Fetch the published source texts the provenance checker verifies against.

Downloads the two publications the pack cites (URLs live in
packs/hf-2026-07/behaviors.yaml under source_texts), extracts plain text,
and prints the SHA-256 of each snapshot so you can compare with the
digests in docs/EVIDENCE.md.

    python fetch_sources.py /path/to/sources-dir

The Hugging Face timeline is HTML -> text (stdlib only). The OpenAI
report is a PDF: if pdftotext is installed it is extracted, otherwise
the PDF is saved and the source reports as skipped (the provenance
checker never fails on missing snapshots - it just checks less).
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

SOURCES = [
    {
        "id": "hf_timeline",
        "url": "https://huggingface.co/blog/agent-intrusion-technical-timeline",
        "file": "hf_timeline.txt",
        "kind": "html",
    },
    {
        "id": "openai_report",
        "url": ("https://cdn.openai.com/pdf/67869394-cb91-4c12-888c-5cbd85c7814c/"
                "OpenAI-Hugging-Face%20Incident-Technical-Report.pdf"),
        "file": "openai_report.txt",
        "kind": "pdf",
    },
]


class _Text(HTMLParser):
    """Minimal tag-stripping text extractor (script/style dropped)."""

    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def main(argv=None) -> int:
    dest = Path(sys.argv[1] if argv is None or len(sys.argv) < 2 else argv[1])
    dest.mkdir(parents=True, exist_ok=True)
    for src in SOURCES:
        raw_path = dest / (src["file"] + ".raw")
        out_path = dest / src["file"]
        print(f"fetching {src['id']}: {src['url']}")
        req = urllib.request.Request(src["url"], headers={"User-Agent": "dwellbench/0.2"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
        if src["kind"] == "html":
            p = _Text()
            p.feed(raw.decode("utf-8", errors="replace"))
            text = "\n".join(p.parts)
        else:
            raw_path.write_bytes(raw)
            pdftotext = subprocess.run(["pdftotext", str(raw_path), str(out_path)],
                                       capture_output=True)
            text = out_path.read_text(encoding="utf-8", errors="replace") \
                if out_path.exists() else ""
            if pdftotext.returncode != 0:
                print(f"  NOTE: pdftotext missing or failed; PDF saved at {raw_path}; "
                      f"provenance will skip this source")
                continue
        out_path.write_text(text, encoding="utf-8")
        if raw_path.exists():
            raw_path.unlink()
        digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
        print(f"  wrote {out_path} ({len(text)} chars) sha256 {digest[:16]}...")
    print("verify with: python -m engine.provenance --pack packs/hf-2026-07 "
          f"--sources {dest} --out /tmp/prov.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
