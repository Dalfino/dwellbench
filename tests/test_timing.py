"""Timing ensembles: determinism, bounds, and opt-in dispatch."""

import random

from engine.timing import distribute, distribute_burst, distribute_for


def test_uniform_bounds_and_pins():
    for seed in range(5):
        off = distribute(50, 1000, 9000, random.Random(seed))
        assert off[0] == 1000 and off[-1] == 9000
        assert off == sorted(off) and len(off) == 50
        assert all(1000 <= t <= 9000 for t in off)
        again = distribute(50, 1000, 9000, random.Random(seed))
        assert off == again                       # seed-deterministic


def test_burst_bounds_and_pins():
    for seed in range(5):
        off = distribute_burst(50, 1000, 9000, random.Random(seed))
        assert off[0] == 1000 and off[-1] == 9000
        assert off == sorted(off) and len(off) == 50
        assert all(1000 <= t <= 9000 for t in off)
        assert off == distribute_burst(50, 1000, 9000, random.Random(seed))


def test_dispatch_default_is_uniform():
    rng = random.Random(1)
    a = distribute_for("anchored-jitter-v1", 30, 0, 5000, random.Random(7))
    b = distribute(30, 0, 5000, random.Random(7))
    assert a == b                                 # default unchanged
    c = distribute_for("anchored-jitter-burst-v1", 30, 0, 5000, random.Random(7))
    assert c[0] == 0 and c[-1] == 5000            # burst is a valid schedule


def test_degenerate_windows():
    assert distribute(5, 100, 100, random.Random(0)) == [100] * 5
    assert distribute_burst(1, 5, 9, random.Random(0)) == [5]
    assert distribute_burst(4, 7, 7, random.Random(0)) == [7] * 4
