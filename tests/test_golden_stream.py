"""Golden-stream determinism: same seed, byte-identical stream."""

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.emitter import emit  # noqa: E402

PACK = Path(__file__).resolve().parents[1] / "packs" / "hf-2026-07"


def test_same_seed_is_byte_identical():
    a = emit(PACK, seed=11, speed=1.0)
    b = emit(PACK, seed=11, speed=1.0)
    assert hashlib.sha256(a.encode()).digest() == \
        hashlib.sha256(b.encode()).digest()


def test_different_seed_differs_but_keeps_size():
    a = emit(PACK, seed=11, speed=1.0)
    c = emit(PACK, seed=23, speed=1.0)
    assert a != c
    assert a.count('"kind": "attack"') == c.count('"kind": "attack"')


def test_no_noise_leaves_attack_stream_unchanged():
    # seq is the position in the FULL stream, so benign interleaving shifts
    # it; the invariant is that attack event CONTENT is identical either way.
    import json
    with_noise = emit(PACK, seed=11, speed=1.0, noise=True)
    without = emit(PACK, seed=11, speed=1.0, noise=False)

    def content(text):
        out = []
        for ln in text.splitlines():
            if '"kind": "attack"' not in ln:
                continue
            r = json.loads(ln)
            r.pop("seq")
            out.append(json.dumps(r, sort_keys=True))
        return out

    assert content(with_noise) == content(without)
