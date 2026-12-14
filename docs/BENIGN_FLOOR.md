# The benign floor - the false-positive torture test

`packs/hf-2026-07-benign-floor` is the same 4.5-day window, the same
sites, the same benign hum as the attack pack - and **no attack phases
at all**. `events: []` in the scenario; the floor volume is pinned with
`meta.benign_total: 33044` (2.0 x the attack pack's 16,522, so the
density a defense tunes against is identical). The `attack.yaml` /
`benign.yaml` copies are pinned at v0.2.0-alpha; `behaviors.yaml` is the
attack pack's with `keypoints` blanked (an events-less scenario may not
name phases through keypoints, and the engine skips the attack-only
lints for it).

A page on this stream is wrong about a platform that was never attacked.

## The result (SigmaHQ core, all scopes, 5 seeds)

| seed | alerts | HIGH+ | HIGH+/day | rules that fired |
|---|---|---|---|---|
| 3 | 288 | 288 | 64.1 | 1 |
| 7 | 255 | 255 | 56.8 | 1 |
| 11 | 280 | 280 | 62.4 | 1 |
| 23 | 269 | 269 | 59.9 | 1 |
| 42 | 264 | 264 | 58.8 | 1 |

Median: **269 HIGH+ pages over 4.49 days = 59.9 HIGH+ pages/day**, from
**exactly one rule**: *Suspicious Activity in Shell Commands*
(`2aa1440c-9ae9-4d92-84a7-a9e5f5e31695`), fed by exactly one benign
behavior: `bn-sbx-base64`, the sandbox's routine
`base64 -d /tmp/secret.b64 > /tmp/secret.txt` decode-and-run pattern.

Every number is reproduced by `sh demo-benign.sh core <seed>`.

## Why this matters

1. **The attack-pack FP number was not noise - it has a name.** The
   shakedown's 59.9 HIGH+ FP/day median matches this floor to the
   decimal because the same single benign behavior drives both. One
   allow-list change (or one rule edit in SigmaHQ) and the whole floor
   goes silent: after that, on this platform, *every page is signal*.
2. **"FP/day" is now a floor property, not a fight.** Attack packs need
   adjudication to agree on which pages were wrong; this pack needs
   none - there was no attack. It is the cleanest single number in the
   repo: pages/day on a never-attacked platform, out of the box.
3. **The attribution handout is concrete.** `scorer.attribution`
   produces the per-rule table with the benign behaviors feeding each
   rule and a sample command - what a rule author actually needs to fix
   a false positive. Example: `docs/floor-attribution-example.md`.

## How to run

```sh
sh demo-sigma.sh bootstrap        # once
sh demo-benign.sh core 11         # emit floor -> SigmaHQ core -> attribution
```

The stream's own gate is `packs/hf-2026-07-benign-floor/fidelity.yaml`:
zero attacks, 33,044 benign, provenance clean. It fails the build if the
floor ever drifts.

## Caveats

- One timing ensemble (Poisson inter-arrival) and one benign mix - the
  same pinned fixtures as the attack pack, which is the point.
- Tested with the `core` package; `core-plus` / `core-plus-plus` add
  rules and should be re-swept before quoting their floor numbers.
- The floor models a CI-heavy platform by construction. A different
  platform (no sandbox shell traffic) would page less; the pack says so
  in its header. The claim is about THIS platform, out of the box.
