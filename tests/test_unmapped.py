"""A logsource no pass consumes must be counted, whatever the pack.

Regression for the v0.3.0-alpha fix: the adapter's unmapped list was
hard-coded for pack 1, so pack 2's `artifactory` rows - all attacker
rows - were dropped without a trace."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adapters import inproc_sigma  # noqa: E402


def test_unmapped_logsources_are_derived_from_the_stream(tmp_path, monkeypatch):
    rows = []
    for i, (ls, site) in enumerate([("exec", "sandbox"), ("k8s", "worker"),
                                    ("artifactory", "worker"), ("never-seen-before", "node"),
                                    ("exec", "sandbox")], start=1):
        rows.append({"seq": i, "ts": f"2026-07-09T00:00:{i:02d}.000Z", "t": i * 60,
                     "site": site, "logsource": ls, "body": {"CommandLine": "ls"}})
    stream = tmp_path / "stream.jsonl"
    stream.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    monkeypatch.setattr(inproc_sigma, "rule_files_for", lambda *a, **k: [])

    manifest = inproc_sigma.run(tmp_path, stream, tmp_path, tmp_path / "out",
                                sys.executable, "all")

    unmapped = {u["logsource"]: u["events"] for u in manifest["unmapped_logsources"]}
    assert unmapped == {"artifactory": 1, "never-seen-before": 1}
    assert "exec" not in unmapped and "k8s" not in unmapped
