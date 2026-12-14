"""Timing models: turn a pack event group into per-event offsets (seconds).

anchored-jitter-v1: the first and last event of every group are pinned to
the published anchor offsets (t0, t1); interior events are drawn uniformly
at random and sorted. Determinism is guaranteed by the caller's seeded RNG,
so the same seed reproduces the stream byte for byte.
"""

from __future__ import annotations


def distribute(n: int, t0: int, t1: int, rng) -> list[int]:
    """Return n offsets in [t0, t1], endpoints pinned, interior jittered."""
    if n <= 0:
        return []
    if n == 1:
        return [t0]
    if t1 <= t0:
        # Zero-length window carrying more than one event: stack on the anchor.
        return [t0] * n
    interior = sorted(int(rng.uniform(t0, t1)) for _ in range(n - 2))
    return [t0] + interior + [t1]


def distribute_burst(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-jitter-burst-v1: interior offsets follow an exponential
    inter-arrival (clutch-then-idle cadence), endpoints still pinned.
    Mean gap = span / n, clamped to the window. Opt-in per pack via
    `timing_model: anchored-jitter-burst-v1`; the default stays uniform."""
    if n <= 0:
        return []
    if n == 1:
        return [t0]
    if t1 <= t0:
        return [t0] * n
    span = t1 - t0
    mean_gap = span / max(n - 1, 1)
    t = float(t0)
    out = [t0]
    for _ in range(n - 2):
        t += rng.expovariate(1.0 / mean_gap)
        out.append(int(min(max(t, t0), t1)))
    out.append(t1)
    return sorted(out[:n - 1]) + [t1]


def distribute_for(model: str, n: int, t0: int, t1: int, rng) -> list[int]:
    """Dispatch on the pack's timing_model (default: anchored-jitter-v1)."""
    if model == "anchored-jitter-burst-v1":
        return distribute_burst(n, t0, t1, rng)
    return distribute(n, t0, t1, rng)
