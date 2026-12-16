"""The H2 held-out harness: seeds are salt-derived, revealed after the
run, and one week allows exactly one run per defense hash."""

import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# a strong salt (>= 32 bytes), as the harness's strength floor requires
SALT = b"red-team-pass-salt-2026-12-16-0123456789abcdef"


def _run(salt: Path, state: Path) -> subprocess.CompletedProcess:
    import hashlib
    import os
    # the test registers its own salt fingerprint via the documented
    # override, so it never touches the operator's registry file
    registry = state / "registry.fp"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text(hashlib.sha256(SALT).hexdigest()[:16] + "\n",
                        encoding="utf-8")
    env = {**os.environ, "DWB_HELDOUT_FP": str(registry)}
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "heldout.py"), "run",
         "--defense", "examples.keyword_defense:evaluate",
         "--pack", "openai-2026-07", "--week", "2026-W51",
         "--salt-file", str(salt),
         "--out", str(state / "out"),
         "--state", str(state / "heldout-state.json")],
        cwd=ROOT, capture_output=True, text=True, env=env)


def test_heldout_seeds_bind_defense_hash_and_run_once(tmp_path):
    salt_file = tmp_path / "salt"
    salt_file.write_bytes(SALT + b"\n")
    state = tmp_path / "heldout"

    r = _run(salt_file, state)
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
    salt_used = SALT
    digest = hmac.new(salt_used,
                      f"{dhash}:openai-2026-07:2026-W51".encode(),
                      hashlib.sha256).digest()
    want = [int.from_bytes(digest[i:i + 8], "big") % 2**31
            for i in range(0, 24, 8)]
    assert data["seeds_used"] == want
    assert data["salt_fingerprint"] == hashlib.sha256(salt_used).hexdigest()[:16]

    # one run per defense hash per week: a second run is refused
    r2 = _run(salt_file, state)
    assert r2.returncode == 1
    assert "REFUSED" in r2.stdout

    # different week bucket -> different seeds (rotation)
    import tools.heldout as h
    s1 = h.derive_seeds(b"s", dhash, "openai-2026-07", "2026-W51")
    s2 = h.derive_seeds(b"s", dhash, "openai-2026-07", "2026-W52")
    assert s1 != s2
