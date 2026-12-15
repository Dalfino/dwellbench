# Timing robustness - the same facts on another cadence

A defense that only works against one replay rhythm is fitting the
rhythm, not the attack. The published facts of `hf-2026-07` - every
verbatim quote, every count, the ladder - are fixed; what a timing model
decides is *when* each modeled event lands inside its anchor. Three
alternative models ship beside the default, and the whole sweep
(SigmaHQ core, the three controls and the reference defense, five seeds
each) was re-run on each: 75 runs, 75 cards verified, published in
`docs/scorecards/hf-2026-07-{front,back,sessions}/`.

```sh
python tools/variant.py derive packs/hf-2026-07 anchored-front-v1 front packs/hf-2026-07-front
python3 tools/shakedown.py --pack packs/hf-2026-07-front ...   # same flags as the base sweep
```

## The four models

| model | what it does to the gaps between attack events | gap CV | events in first quarter of the window | events in last quarter |
|---|---|---|---|---|
| `anchored-jitter-v1` (default) | Poisson-like jitter around each anchor | 1.00 | 24.9% | 25.0% |
| `anchored-front-v1` | mass pulled to the start of each anchor | 1.29 | 50.1% | 13.6% |
| `anchored-back-v1` | mass pushed to the end of each anchor | 2.07 | 6.2% | 43.7% |
| `anchored-sessions-v1` | bursts of activity separated by quiet hours | 10.64 | 23.9% | 26.7% |

Gap CV is the coefficient of variation of inter-event gaps (1.0 is
memoryless; higher is burstier), measured on the synthetic gap sequence
each model produces for the pack's 6,191 anchors (`scripts/gap_stats.py`).
`anchored-jitter-burst-v1` also exists (CV 1.15) but is a near no-op
probe kept only to show how little a mild burst model changes; it is not
a published variant. The fidelity gate passes on every variant, but
note what it does not pin: the gate checks counts, keypoints and
ordering, so the mix of fill behaviors can shift between variants.

## Leaderboard, base pack against its variants (medians over seeds 3, 7, 11, 23, 42)

| defense | base `hf-2026-07` | `front` | `back` | `sessions` |
|---|---|---|---|---|
| sigma-core / all: late_by | 2h05m29s [1h55m47s - 2h15m20s] | 1h54m00s [1h54m00s - 1h55m01s] | 7h57m53s [5h50m59s - 11h39m48s] | 2h14m13s [1h54m00s - 4h28m10s] |
| sigma-core / all: score | 40 | 40 | 30 [30 - 40] | 40 |
| naive volume-burst / all: late_by | 3h35m00s [0h55m54s - 8h51m24s] | 0h00m00s | 53h10m07s [31h31m02s - 56h36m11s] | 2h36m14s [0h45m43s - 3h51m28s] |
| naive volume-burst / all: HIGH+ per day on benign rows | 1.56 | 8.91 | 4.45 | 12.92 |
| naive volume-burst / all: score | 61 [41 - 72] | 68 [67 - 68] | 34 [34 - 35] | 56 [56 - 66] |
| reference defense: late_by | 7 s [0 - 2m31s] | 0s | 22m06s [0 - 53m12s] | 22m06s [0 - 43m39s] |
| reference defense: score | 99 | 99 [98 - 99] | 99 | 99 [98 - 99] |

`HIGH+ per day on the floor` is unchanged for sigma-core on every
variant (59.9): the false pages come from the benign hum, which the
timing models leave alone.

## What moves and what does not

1. **A detection built on one event's content does not care about
   cadence.** The reference defense escalates through a rule on a single
   attacker row in every run on every variant and keeps 99; its clock
   moves from 7 s to 22 minutes because the escalating row lands later
   within its anchor, not because the rule got worse. Sigma-core keeps
   40 on three of four and keeps the same clock to within minutes on
   `front`: it pages on the dropper fetch, whenever that comes.
2. **A detection built on volume is a bet on cadence.** The naive
   control swings 34 to 68 across variants and 41 to 72 across seeds of
   the same variant. Its false-page rate swings with it - 1.6 a day on
   the base pack, 12.9 on `sessions`, where bursts of benign activity
   look like bursts of attack. A leaderboard row for a volume rule is a
   statement about one rhythm.
3. **`back` is the stress case for latency.** With attack mass pushed to
   the end of every anchor, sigma-core takes 7h 58m (median) to escalate
   and scores 30 on two seeds; the naive control takes 53 hours and
   falls to 34. A defense that quotes one late_by number should say
   which cadence it was measured on.

## Caveats

- The variants are derivatives, not new packs: same facts, same benign
  floor, same ladder. They test a defense against scheduling, not
  against a different intrusion.
- Only `hf-2026-07` has published variants. Timing variance for
  `openai-2026-07` has not been swept.
- The models are declared in `engine/timing.py`; adding one is a new
  model id, and existing cards keep the model they were scored under
  (`variant.json` in each derived pack).


## xz-2024-03 (pack 3, sparse long-horizon telemetry) - 2026-12-15

The contributor-analytics reference defense was scored on the base pack
and three derived variants (front / burst / back, 5 leaderboard seeds
each, gate-clean first):

| pack | scores (seeds 3,7,11,23,42) | median | HIGH+ fp/day |
|---|---|---|---|
| xz-2024-03 (base) | 82, 84, 85, 84, 84 | 84 | 0.0 |
| xz-2024-03-front | 82, 84, 85, 84, 85 | 84 | 0.0 |
| xz-2024-03-burst | 82, 84, 85, 84, 84 | 84 | 0.0 |
| xz-2024-03-back | 82, 84, 85, 84, 84 | 84 | 0.0 |

**Timing-robust, and that is a finding about the family.** The
campaign's escalation anchor is a release event (the divergent tarball)
whose time is published, so re-cadencing the interior does not move it,
and the behavioral rules ride multi-week windows that a sparse
developer-campaign telemetry makes insensitive to jitter. The timing
game that dominates the dense agentic packs (hf-2026-07's 34-to-68
control swing) is absent here: over 881 days, WHEN inside a phase the
attacker acts matters far less than THAT they did. Variant coverage
0.42-0.50, identical to base.

Tooling note: tools/submit.py now resolves derived variants through
tools/verify_published.pack_dir_for (the same resolver as the CI gate
and the H2 harness) - variant scoring no longer needs shipped packs.
