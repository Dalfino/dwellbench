"""Timing ensembles: determinism, bounds, opt-in dispatch, and the
difference between the models (a probe that matches the default is no probe)."""

import random
import statistics

import pytest

from engine.timing import MODELS, distribute, distribute_burst, distribute_for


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
    for model in MODELS[2:]:
        assert distribute_for(model, 0, 5, 9, random.Random(0)) == []
        assert distribute_for(model, 1, 5, 9, random.Random(0)) == [5]
        assert distribute_for(model, 4, 7, 7, random.Random(0)) == [7] * 4


def test_probe_models_hold_bounds_and_pins():
    for model in MODELS[2:]:
        for seed in range(5):
            off = distribute_for(model, 500, 1000, 9000, random.Random(seed))
            assert len(off) == 500 and off[0] == 1000 and off[-1] == 9000
            assert off == sorted(off) and all(1000 <= t <= 9000 for t in off)
            assert off == distribute_for(model, 500, 1000, 9000, random.Random(seed))


def _cv(off):
    gaps = [b - a for a, b in zip(off, off[1:])]
    mean = sum(gaps) / len(gaps)
    return (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean


def _share(off, lo, hi):
    return sum(1 for t in off if lo <= t < hi) / len(off)


def test_each_probe_is_a_genuinely_different_cadence():
    """Means over seeds 0..19 at n=1000 on a 300,000 s window
    (scripts/gap_stats.py): default gap CV 1.00; old 'burst' 1.17 with a
    flat 0.25 quarter share, i.e. no burstier than the default; front
    0.50 in the first quarter; back 0.43 in the last; sessions gap CV 7.0."""
    def mean(model, pick):
        return statistics.mean(pick(distribute_for(model, 1000, 0, 300000, random.Random(s)))
                               for s in range(20))

    assert 0.9 < mean("anchored-jitter-v1", _cv) < 1.1                    # Poisson-like
    assert mean("anchored-jitter-burst-v1", lambda o: _share(o, 0, 75000)) < 0.3
    assert mean("anchored-front-v1", lambda o: _share(o, 0, 75000)) > 0.45
    assert mean("anchored-back-v1", lambda o: _share(o, 225000, 300000)) > 0.40
    assert mean("anchored-sessions-v1", _cv) > 4.5


def test_unknown_timing_model_raises():
    with pytest.raises(ValueError, match="unknown timing_model"):
        distribute_for("anchored-jitter-burst-v2", 5, 0, 10, random.Random(0))
