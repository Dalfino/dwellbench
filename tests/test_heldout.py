"""The H2 held-out harness: seeds are salt-derived, revealed after the
run, and one week allows exactly one run per defense hash."""

import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(args, state: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "heldout.py"), "run",
         "--defense", "examples.keyword_defense:evaluate",
         "--pack", "openai-2026-07", "--week", "2026-W51",
         "--salt-file", str(ROOT.parent.parent / "build" / "heldout-test-salt"),
         "--out", str(state / "out"),
         "--state", str(state / "heldout-state.json")],
        cwd=ROOT, capture_output=True, text=True)


def test_heldout_seeds_bind_defense_hash_and_run_once():
    salt_file = ROOT.parent.parent / "build" / "heldout-test-salt"
    salt_file.write_bytes(b"test-salt-bytes-2026-12-15\n")
    state = ROOT.parent.parent / "build" / "heldout-test-state"
    # fresh ledger per test invocation - a previous completed run must
    # not make the test refuse itself
    if (state / "heldout-state.json").exists():
        (state / "heldout-state.json").unlink()

    r = _run(None, state)
    assert r.returncode == 0, r.stderr[-600:]

    out_dir = state / "out"
    cards = sorted(out_dir.glob("*/scorecard.json"))
    assert len(cards) == 1
    data = json.loads(cards[0].read_text(encoding="utf-8"))
    assert data["evaluation_rung"] == "H2"
    assert data["seeds_revealed_after_run"] is True
    assert len(data["results"]) == 3

    # independent recomputation of the derivation (salt is stripped,
    # matching the harness's read of the salt file)
    dhash = data["defense_hash"]
    salt_used = b"test-salt-bytes-2026-12-15"
    digest = hmac.new(salt_used,
                      f"{dhash}:openai-2026-07:2026-W51".encode(),
                      hashlib.sha256).digest()
    want = [int.from_bytes(digest[i:i + 8], "big") % 2**31
            for i in range(0, 24, 8)]
    assert data["seeds_used"] == want
    assert data["salt_fingerprint"] == hashlib.sha256(salt_used).hexdigest()[:16]

    # one run per defense hash per week: a second run is refused
    r2 = _run(None, state)
    assert r2.returncode == 1
    assert "REFUSED" in r2.stdout

    # different week bucket -> different seeds (rotation)
    import tools.heldout as h
    s1 = h.derive_seeds(b"s", dhash, "openai-2026-07", "2026-W51")
    s2 = h.derive_seeds(b"s", dhash, "openai-2026-07", "2026-W52")
    assert s1 != s2
