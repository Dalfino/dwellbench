"""Receipts: SHA-256 pins for every scorecard input.

A scorecard is only as good as its provenance. These helpers embed the
hashes of the stream, the alert log, the rubric and (when present) the
adapter manifest - ruleset commit, package, scope - into the card, so any
number on the leaderboard can be recomputed by anyone with the same
inputs and the shipped verify script.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_text(text: str, limit: int = 160) -> str:
    """A label or pack name that is safe for a card, a leaderboard and a
    terminal: control characters (ANSI escape sequences, CR/LF) are
    replaced, whitespace is collapsed, length is capped."""
    cleaned = _CTRL_RE.sub(" ", str(text))
    return " ".join(cleaned.split())[:limit]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def receipt(stream: Path, alerts: Path, rubric: Path, pack: Path, seed: int,
            adapter: str = "-", manifest: dict | None = None) -> dict:
    rec = {
        "pack": pack.name,
        "seed": seed,
        "stream_sha256": sha256_file(stream),
        "alertlog_sha256": sha256_file(alerts),
        "rubric": f"{rubric.name}@{sha256_file(rubric)[:12]}",
        "adapter": adapter,
    }
    if manifest:
        rs = manifest.get("ruleset") or {}
        rec["ruleset"] = {k: rs.get(k) for k in
                          ("upstream", "commit", "package") if rs.get(k)}
        rec["scope"] = manifest.get("scope")
    return rec


def manifest_fingerprint(manifest_path: Path) -> str:
    """Stable hash of the adapter manifest (ruleset pin + scope)."""
    data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    pin = {
        "ruleset": data.get("ruleset"),
        "scope": data.get("scope"),
        "passes": [{k: p.get(k) for k in ("pass", "sigma_logsource",
                                          "rule_files", "events")}
                   for p in data.get("passes", [])],
    }
    return sha256_text(json.dumps(pin, sort_keys=True))
