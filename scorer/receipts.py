"""Receipts: SHA-256 pins for every scorecard input.

A scorecard is only as good as its provenance. These helpers embed the
hashes of the stream, the alert log and the rubric into the card, so any
number on the leaderboard can be recomputed by anyone with the same
inputs and the shipped re-scoring script.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def receipt(stream: Path, alerts: Path, rubric: Path, pack: Path,
            seed: int) -> dict:
    return {
        "pack": pack.name,
        "seed": seed,
        "stream_sha256": sha256_file(stream),
        "alertlog_sha256": sha256_file(alerts),
        "rubric": f"{rubric.name}@{sha256_file(rubric)[:12]}",
    }
