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

## The result (three SigmaHQ packages, all scope, 5 seeds)

| seed | core: alerts / HIGH+ / per day | core-plus: alerts / HIGH+ / per day | core-plus-plus: alerts / HIGH+ / per day |
|---|---|---|---|
| 3 | 288 / 288 / 64.1 | 1168 / 288 / 64.1 | 1449 / 569 / 126.7 |
| 7 | 255 / 255 / 56.8 | 1104 / 255 / 56.8 | 1370 / 521 / 116.0 |
| 11 | 280 / 280 / 62.4 | 1148 / 280 / 62.4 | 1395 / 527 / 117.4 |
| 23 | 269 / 269 / 59.9 | 1115 / 269 / 59.9 | 1376 / 530 / 118.0 |
| 42 | 264 / 264 / 58.8 | 1144 / 264 / 58.8 | 1399 / 519 / 115.6 |

Medians over the five seeds, on a never-attacked platform:

- **core: 269 HIGH+ pages over 4.49 days = 59.9 HIGH+ pages/day**, from
  **exactly one rule**: *Suspicious Activity in Shell Commands*
  (`2aa1440c-9ae9-4d92-84a7-a9e5f5e31695`), fed by exactly one benign
  behavior: `bn-sbx-base64`, the sandbox's routine
  `base64 -d /tmp/secret.b64 > /tmp/secret.txt` decode-and-run pattern.
- **core-plus: the same 59.9 pages/day.** It adds 868 MEDIUM alerts from
  six k8s rules firing on CI automation - noise an analyst reads, not a
  page - and does not move the pager.
- **core-plus-plus: 117.4 HIGH+ pages/day** (527 pages), from two rules:
  the first one plus *Python One-Liners with Base64 Decoding - Linux*
  (`55e862a8`), fed by `bn-sbx-python-c` - a one-line
  `python3 -c "import base64; print(base64.b64encode(b'hello').decode())"`
  in the sandbox. That is rubric_v2's "pager death" band (> 100/day),
  and the only reason core-plus-plus scores below core.

Every card on this pack reads `no attack in pack` with no score: there
is nothing to catch, so the only number is the false-page rate.

## Where each alert comes from (core-plus-plus, seed 11)

Eight rules, 1,395 alerts, each pinned to the benign behavior that fed
it (`docs/attribution/attribution-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s11.md`):

| rule | severity | alerts | per day | benign behavior |
|---|---|---|---|---|
| Potential Remote Command Execution In Pod Container | MEDIUM | 304 | 67.7 | `bn-k8s-ci-exec` |
| Suspicious Activity in Shell Commands | HIGH | 280 | 62.4 | `bn-sbx-base64` |
| Python One-Liners with Base64 Decoding - Linux | HIGH | 247 | 55.0 | `bn-sbx-python-c` |
| Creation Of Pod In System Namespace | MEDIUM | 193 | 43.0 | `bn-k8s-daemonset-pod` |
| Kubernetes CronJob/Job Modification | MEDIUM | 95 | 21.2 | `bn-k8s-ci-cronjob` |
| Kubernetes Rolebinding Modification | MEDIUM | 95 | 21.2 | `bn-k8s-ci-rolebinding` |
| Kubernetes Secrets Modified or Deleted | MEDIUM | 93 | 20.7 | `bn-k8s-ci-secret-apply` |
| Kubernetes Events Deleted | MEDIUM | 88 | 19.6 | `bn-k8s-events-delete` |

One benign behavior per rule, one rule per behavior: no scattering, no
mystery. The two HIGH rules are both sandbox decode helpers; the six
MEDIUM rules are all CI housekeeping (`pods/exec`, secret apply, cronjob
and rolebinding creation, daemonset pods, event deletion).

## The controls and the reference defense on the same stream

| defense | HIGH+ pages/day | what else it emits |
|---|---|---|
| naive volume-burst control | 0 | zero alerts: no burst in the benign hum |
| alert-everything control | 0 | one INFO alert per row, never at HIGH |
| do-nothing control | 0 | nothing |
| reference defense (`examples/keyword_defense.py`) | 0 | 3,985-4,110 LOW/MEDIUM alerts per seed |

The reference defense never pages on the floor - that is what its
HIGH+ rules were tuned for, in-sample on this pack (disclosed in
`docs/SUBMIT.md`). It is not silent: on seed 11 it emits 4,110 alerts
from seven rules - `host-inventory` (LOW, 1,431), `env-dump` (LOW, 983),
`worker-shell-spawn` (MEDIUM, 919), `payload-compression` (MEDIUM, 373),
`network-stack-recon` (MEDIUM, 220), `mesh-client-in-sandbox` (MEDIUM,
131), `kube-api-from-worker-shell` (MEDIUM, 53) - about 915 per day.
rubric_v2 prices only HIGH+ pages, so this noise costs it nothing. A
rubric that prices analyst load would; that is the rubric_v3 item in
`ROADMAP.md`.

## Why this matters

1. **The attack-pack FP number was not noise - it has a name.** The
   shakedown's 59.9 HIGH+ FP/day median for core and core-plus is this
   floor to the decimal, and core-plus-plus's 117.4 is this floor within
   0.03, because the same two benign behaviors drive both. One
   allow-list change (or one rule edit in SigmaHQ) and the whole floor
   goes silent: after that, on this platform, *every page is signal*.
2. **"FP/day" is a floor property, not a fight.** Attack packs need
   adjudication to agree on which pages were wrong; this pack needs
   none - there was no attack. It is the cleanest single number in the
   repo: pages/day on a never-attacked platform, out of the box.
3. **The attribution handout is concrete.** `python -m scorer.attribution`
   produces the per-rule table with the benign behaviors feeding each
   rule and a sample command - what a rule author actually needs to fix
   a false positive. Thirty-five handouts ship in `docs/attribution/`:
   every defense on every seed, plus the reference defense's five.

## How to run

```sh
sh demo-sigma.sh bootstrap                  # once: sigma venv + rule packages
sh demo-benign.sh core-plus-plus 11         # floor -> SigmaHQ -> attribution
```

The five-seed table above is one sweep:

```sh
python3 tools/shakedown.py --pack packs/hf-2026-07-benign-floor \
    --sigma-bin .dwb/venv/bin/sigma --rulesets .dwb/rulesets \
    --seeds 3,7,11,23,42 --packages core,core-plus,core-plus-plus \
    --scopes all --controls --out runs/floor
```

The stream's own gate is `packs/hf-2026-07-benign-floor/fidelity.yaml`:
zero attacks, 33,044 benign, provenance clean. It fails the build if the
floor ever drifts.

## Caveats

- One timing ensemble (Poisson inter-arrival) and one benign mix - the
  same pinned fixtures as the attack pack, which is the point.
- The floor says nothing about detection: a defense can score zero pages
  here by having no rules at all (the do-nothing control does). Read it
  next to the attack pack's `late_by`, never alone.
- The floor models a CI-heavy platform by construction. A different
  platform (no sandbox shell traffic) would page less; the pack says so
  in its header. The claim is about THIS platform, out of the box.
