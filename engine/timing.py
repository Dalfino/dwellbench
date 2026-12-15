"""Timing models: turn a pack event group into per-event offsets (seconds).

Every model pins a group's first and last event to the published anchor
offsets (t0, t1) - the only timing the sources state - and distributes
the interior events. Determinism comes from the caller's seeded RNG, so
the same seed reproduces a stream byte for byte.

  anchored-jitter-v1 (default)  interior uniform: a Poisson-like cadence
  anchored-jitter-burst-v1      interior on exponential gaps. Kept as is
                                for compatibility, but it is barely
                                different from the default: uniform
                                points already have exponential gaps
                                (measured gap CV 1.15 vs 1.00 - see
                                docs/TIMING_ROBUSTNESS.md)
  anchored-front-v1             density falls away from the first anchor:
                                a rush after the foothold
  anchored-back-v1              density builds toward the last anchor:
                                a slow creep
  anchored-sessions-v1          events land in about sqrt(n) short
                                sessions, each a fraction of a percent
                                of the window: real clutch-then-idle

The last three are the robustness probes: tools/variant.py derives a
pack under each of them while holding every published fact fixed.

An unknown timing_model is an error: silently emitting the default would
let a pack claim a cadence it does not have.
"""

from __future__ import annotations

MODELS = ("anchored-jitter-v1", "anchored-jitter-burst-v1", "anchored-front-v1",
          "anchored-back-v1", "anchored-sessions-v1")
DEFAULT = MODELS[0]
SESSION_SHARE = 0.004          # a session lasts 0.4 % of its phase window


def _edges(n: int, t0: int, t1: int) -> list[int] | None:
    """The degenerate cases every model shares: nothing, a lone anchor, or
    a zero-length window that stacks every event on the anchor."""
    if n <= 0:
        return []
    if n == 1:
        return [t0]
    if t1 <= t0:
        return [t0] * n
    return None


def distribute(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-jitter-v1: n offsets in [t0, t1], endpoints pinned,
    interior uniform and sorted."""
    edge = _edges(n, t0, t1)
    if edge is not None:
        return edge
    interior = sorted(int(rng.uniform(t0, t1)) for _ in range(n - 2))
    return [t0] + interior + [t1]


def distribute_burst(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-jitter-burst-v1: interior offsets follow an exponential
    inter-arrival with mean gap = span / n, clamped to the window.
    Endpoints still pinned."""
    edge = _edges(n, t0, t1)
    if edge is not None:
        return edge
    span = t1 - t0
    mean_gap = span / max(n - 1, 1)
    t = float(t0)
    out = [t0]
    for _ in range(n - 2):
        t += rng.expovariate(1.0 / mean_gap)
        out.append(int(min(max(t, t0), t1)))
    out.append(t1)
    return sorted(out[:n - 1]) + [t1]


def _warped(n: int, t0: int, t1: int, rng, power: float) -> list[int]:
    """Uniform draws pushed through u**power: power > 1 piles events toward
    t0, power < 1 toward t1. Endpoints pinned."""
    edge = _edges(n, t0, t1)
    if edge is not None:
        return edge
    span = t1 - t0
    interior = sorted(int(t0 + span * rng.uniform(0.0, 1.0) ** power)
                      for _ in range(n - 2))
    return [t0] + interior + [t1]


def distribute_front(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-front-v1: half the interior events fall in the first
    quarter of the window."""
    return _warped(n, t0, t1, rng, 2.0)


def distribute_back(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-back-v1: 44 % of the interior events fall in the last
    quarter of the window, three quarters in the last half."""
    return _warped(n, t0, t1, rng, 0.5)


def distribute_sessions(n: int, t0: int, t1: int, rng) -> list[int]:
    """anchored-sessions-v1: about sqrt(n) sessions of equal size, each
    SESSION_SHARE of the window long, starting at uniformly drawn offsets.
    Gaps inside a session are seconds; gaps between sessions are a
    fraction of the window. Endpoints pinned."""
    edge = _edges(n, t0, t1)
    if edge is not None:
        return edge
    span = t1 - t0
    interior_n = n - 2
    n_sessions = max(1, min(interior_n, round(interior_n ** 0.5)))
    length = max(1.0, span * SESSION_SHARE)
    if length >= span:                       # window shorter than a session
        return distribute(interior_n + 2, t0, t1, rng)
    base, extra = divmod(interior_n, n_sessions)
    out = []
    for i in range(n_sessions):
        start = rng.uniform(0.0, span - length)
        for _ in range(base + (1 if i < extra else 0)):
            out.append(int(start + rng.uniform(0.0, length)))
    return [t0] + sorted(t0 + t for t in out) + [t1]


_DISPATCH = {
    "anchored-jitter-v1": distribute,
    "anchored-jitter-burst-v1": distribute_burst,
    "anchored-front-v1": distribute_front,
    "anchored-back-v1": distribute_back,
    "anchored-sessions-v1": distribute_sessions,
}


def distribute_for(model: str, n: int, t0: int, t1: int, rng) -> list[int]:
    """Dispatch on the pack's timing_model. Unknown models raise."""
    fn = _DISPATCH.get(model)
    if fn is None:
        raise ValueError(f"unknown timing_model {model!r}; choose from {', '.join(MODELS)}")
    return fn(n, t0, t1, rng)
