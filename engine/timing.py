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
