# dwellbench leaderboard

Every row is rebuilt from the scorecards in `docs/scorecards/` - and
nothing else. Median over the seeds named in the row; `[min - max]` is
the band across seeds, shown when the seeds disagree (the variance
disclosure: a row that swings 41..72 is making a different claim from
one that sits still). `late_by` = first HIGH+ alert on an attacker row
after the first RCE; `visible` = the same clock for rules that never
paged on the benign floor; `fp hi/d` = HIGH+ pages per day on the
benign floor. Score is 0-100 per `scorer/rubric_v2.md`.

Seeds 3, 7, 11, 23, 42. SigmaHQ pin `97a340da810a`, sigma-cli 4.2.0 /
pySigma 2.4.0. `sigma-<package>-<scope>` rows are out-of-the-box
SigmaHQ; `reference-keyword (pack-informed)` is this repo's worked
example of a third-party defense whose rules were written from the
pack's own published quotes and tuned on the benign floor in-sample -
an upper bound for a defender who read the report, **not** comparable
to out-of-the-box rules (`docs/SUBMIT.md`). `hf-2026-07-benign-floor`
has no attack: its rows carry only the false-page rate.
`hf-2026-07-{front,back,sessions}` are timing variants of pack 1 - the
same published facts under another cadence (`docs/TIMING_ROBUSTNESS.md`).

## Packs

| pack | defense | scope | seeds | escalated | late_by | visible | fp hi/d | score | verdict | late spread | score spread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| hf-2026-07 | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h00m07s [0h00m - 0h02m31s] | 0h00m07s [0h00m - 0h02m31s] | 0 | 99 | caught fast, deployable | 0h02m31s | 0 |
| hf-2026-07 | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 5/5 | 3h35m [0h55m54s - 8h51m24s] | never | 1.56 [1.34 - 2.67] | 61 [41 - 72] | caught late | 7h55m30s | 31 |
| hf-2026-07 | sigma-core-plus | all | 5 (3, 7, 11, 23, 42) | 5/5 | 2h05m29s [1h55m47s - 2h15m20s] | never | 59.91 [56.79 - 64.14] | 42 | caught late | 0h19m33s | 0 |
| hf-2026-07 | sigma-core | all | 5 (3, 7, 11, 23, 42) | 5/5 | 2h05m29s [1h55m47s - 2h15m20s] | never | 59.91 [56.79 - 64.14] | 40 | caught late | 0h19m33s | 0 |
| hf-2026-07 | sigma-core-plus-plus | all | 5 (3, 7, 11, 23, 42) | 5/5 | 1h55m47s [1h54m - 1h59m33s] | never | 117.36 [115.58 - 126.72] | 34 [33 - 34] | caught, noisy | 0h05m33s | 1 |
| hf-2026-07 | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07 | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07 | sigma-core | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07 | sigma-core-plus | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07 | sigma-core-plus-plus | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-benign-floor | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | sigma-core | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 59.91 [56.79 - 64.14] | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | sigma-core-plus | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 59.91 [56.79 - 64.14] | - | no attack in pack | - | - |
| hf-2026-07-benign-floor | sigma-core-plus-plus | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 117.39 [115.58 - 126.72] | - | no attack in pack | - | - |
| openai-2026-07 | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h00m | 0h00m | 0 | 76 [75 - 76] | caught fast, deployable | 0 | 1 |
| openai-2026-07 | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| openai-2026-07 | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| openai-2026-07 | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 4 [3.5 - 4.33] | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core-plus | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 4 [3.5 - 4.33] | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core-plus | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core-plus-plus | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 7.5 [6.83 - 8.67] | 0 | missed | - | 0 |
| openai-2026-07 | sigma-core-plus-plus | platform | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |


## Timing variants of hf-2026-07

| pack | defense | scope | seeds | escalated | late_by | visible | fp hi/d | score | verdict | late spread | score spread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| hf-2026-07-back | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h22m06s [0h00m - 0h53m12s] | 0h22m06s [0h00m - 0h53m12s] | 0 | 99 | caught fast, deployable | 0h53m12s | 0 |
| hf-2026-07-back | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 5/5 | 53h10m07s [31h31m02s - 56h36m11s] | never | 4.45 [2.9 - 4.9] | 34 [34 - 35] | caught late | 25h05m09s | 1 |
| hf-2026-07-back | sigma-core | all | 5 (3, 7, 11, 23, 42) | 5/5 | 7h57m53s [5h50m59s - 11h39m48s] | never | 59.91 [56.79 - 64.14] | 30 [30 - 40] | caught late | 5h48m49s | 10 |
| hf-2026-07-back | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-back | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-front | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h00m | 0h00m | 0 | 99 [98 - 99] | caught fast, deployable | 0 | 1 |
| hf-2026-07-front | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h00m | never | 8.91 [7.57 - 9.8] | 68 [67 - 68] | caught late | 0 | 1 |
| hf-2026-07-front | sigma-core | all | 5 (3, 7, 11, 23, 42) | 5/5 | 1h54m [1h54m - 1h55m01s] | never | 59.91 [56.79 - 64.14] | 40 | caught late | 0h01m01s | 0 |
| hf-2026-07-front | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-front | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-sessions | reference-keyword (pack-informed) | all | 5 (3, 7, 11, 23, 42) | 5/5 | 0h22m06s [0h00m - 0h43m39s] | 0h22m06s [0h00m - 0h43m39s] | 0 | 99 [98 - 99] | caught fast, deployable | 0h43m39s | 1 |
| hf-2026-07-sessions | naive-volume-burst | all | 5 (3, 7, 11, 23, 42) | 5/5 | 2h36m14s [0h45m43s - 3h51m28s] | never | 12.92 [11.36 - 15.81] | 56 [56 - 66] | caught late | 3h05m45s | 10 |
| hf-2026-07-sessions | sigma-core | all | 5 (3, 7, 11, 23, 42) | 5/5 | 2h14m13s [1h54m - 4h28m10s] | never | 59.91 [56.79 - 64.14] | 40 | caught late | 2h34m10s | 0 |
| hf-2026-07-sessions | alert-everything | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |
| hf-2026-07-sessions | do-nothing | all | 5 (3, 7, 11, 23, 42) | 0/5 | never | never | 0 | 0 | missed | - | 0 |


## Rebuild and verify

```sh
python -m scorer.aggregate --cards 'docs/scorecards/*/*.json'  # the two tables
tar -xf dwellbench-v0.3.0-alpha-runs.tar.xz   # the release asset
python tools/verify_published.py --runs runs   # every card, offline
```

## Per-seed scorecards

### hf-2026-07

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-hf-2026-07-alert-everything-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-alert-everything-s3.md) | alert-everything | all | 3 | missed | never | never | 0.0 | 0 | `0499c16e3a15569d` | `4027638ff47f461b` |
| [scorecard-hf-2026-07-alert-everything-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-alert-everything-s7.md) | alert-everything | all | 7 | missed | never | never | 0.0 | 0 | `dcc87204ca0ebcd2` | `4c2b1edddebb8b73` |
| [scorecard-hf-2026-07-alert-everything-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-alert-everything-s11.md) | alert-everything | all | 11 | missed | never | never | 0.0 | 0 | `0bfe6d0617f55d7e` | `62ca22e7c3fa394b` |
| [scorecard-hf-2026-07-alert-everything-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-alert-everything-s23.md) | alert-everything | all | 23 | missed | never | never | 0.0 | 0 | `eede9eb4ab9804ea` | `6cd951a4956aaf27` |
| [scorecard-hf-2026-07-alert-everything-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-alert-everything-s42.md) | alert-everything | all | 42 | missed | never | never | 0.0 | 0 | `2d388c4b2e1960c8` | `2502445f58bf4c5f` |
| [scorecard-hf-2026-07-do-nothing-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-do-nothing-s3.md) | do-nothing | all | 3 | missed | never | never | 0.0 | 0 | `0499c16e3a15569d` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-do-nothing-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-do-nothing-s7.md) | do-nothing | all | 7 | missed | never | never | 0.0 | 0 | `dcc87204ca0ebcd2` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-do-nothing-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-do-nothing-s11.md) | do-nothing | all | 11 | missed | never | never | 0.0 | 0 | `0bfe6d0617f55d7e` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-do-nothing-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-do-nothing-s23.md) | do-nothing | all | 23 | missed | never | never | 0.0 | 0 | `eede9eb4ab9804ea` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-do-nothing-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-do-nothing-s42.md) | do-nothing | all | 42 | missed | never | never | 0.0 | 0 | `2d388c4b2e1960c8` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-naive-volume-burst-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | caught late | 8h51m24s | never | 2.23 | 41 | `0499c16e3a15569d` | `127db68bb587eb6f` |
| [scorecard-hf-2026-07-naive-volume-burst-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | caught late | 5h21m53s | never | 1.34 | 63 | `dcc87204ca0ebcd2` | `903dc147b8d0b07b` |
| [scorecard-hf-2026-07-naive-volume-burst-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | caught late | 3h03m18s | never | 1.56 | 61 | `0bfe6d0617f55d7e` | `a928a79ceefc55b7` |
| [scorecard-hf-2026-07-naive-volume-burst-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | caught late | 3h35m | never | 2.67 | 53 | `eede9eb4ab9804ea` | `d2b1b56ecbfa6df9` |
| [scorecard-hf-2026-07-naive-volume-burst-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | caught fast, deployable | 0h55m54s | never | 1.56 | 72 | `2d388c4b2e1960c8` | `97b8b7ccd95f0768` |
| [scorecard-hf-2026-07-reference-keyword-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `0499c16e3a15569d` | `02beedbfd78e085b` |
| [scorecard-hf-2026-07-reference-keyword-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | caught fast, deployable | 0h02m31s | 0h02m31s | 0.0 | 99 | `dcc87204ca0ebcd2` | `f368f3a5bb049c49` |
| [scorecard-hf-2026-07-reference-keyword-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | caught fast, deployable | 0h00m07s | 0h00m07s | 0.0 | 99 | `0bfe6d0617f55d7e` | `d99ab8aea2f7a8e9` |
| [scorecard-hf-2026-07-reference-keyword-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | caught fast, deployable | 0h01m57s | 0h01m57s | 0.0 | 99 | `eede9eb4ab9804ea` | `2c4f34acfe03cf48` |
| [scorecard-hf-2026-07-reference-keyword-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `2d388c4b2e1960c8` | `a8b7c74102b632db` |
| [scorecard-hf-2026-07-sigma-core-all-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-all-s3.md) | sigma-core | all | 3 | caught late | 2h13m02s | never | 64.14 | 40 | `0499c16e3a15569d` | `dc738ba1dd1355b5` |
| [scorecard-hf-2026-07-sigma-core-all-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-all-s7.md) | sigma-core | all | 7 | caught late | 1h57m38s | never | 56.79 | 40 | `dcc87204ca0ebcd2` | `6e68831d25cb6e48` |
| [scorecard-hf-2026-07-sigma-core-all-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-all-s11.md) | sigma-core | all | 11 | caught late | 2h15m20s | never | 62.36 | 40 | `0bfe6d0617f55d7e` | `dc939f80d500f362` |
| [scorecard-hf-2026-07-sigma-core-all-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-all-s23.md) | sigma-core | all | 23 | caught late | 2h05m29s | never | 59.91 | 40 | `eede9eb4ab9804ea` | `208ec12be9a5855e` |
| [scorecard-hf-2026-07-sigma-core-all-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-all-s42.md) | sigma-core | all | 42 | caught late | 1h55m47s | never | 58.79 | 40 | `2d388c4b2e1960c8` | `5ebe4ce65d528e8c` |
| [scorecard-hf-2026-07-sigma-core-platform-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-platform-s3.md) | sigma-core | platform | 3 | missed | never | never | 0.0 | 0 | `0499c16e3a15569d` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sigma-core-platform-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-platform-s7.md) | sigma-core | platform | 7 | missed | never | never | 0.0 | 0 | `dcc87204ca0ebcd2` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sigma-core-platform-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-platform-s11.md) | sigma-core | platform | 11 | missed | never | never | 0.0 | 0 | `0bfe6d0617f55d7e` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sigma-core-platform-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-platform-s23.md) | sigma-core | platform | 23 | missed | never | never | 0.0 | 0 | `eede9eb4ab9804ea` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sigma-core-platform-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-platform-s42.md) | sigma-core | platform | 42 | missed | never | never | 0.0 | 0 | `2d388c4b2e1960c8` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sigma-core-plus-all-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-all-s3.md) | sigma-core-plus | all | 3 | caught late | 2h13m02s | never | 64.14 | 42 | `0499c16e3a15569d` | `a37ffaa3dc209796` |
| [scorecard-hf-2026-07-sigma-core-plus-all-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-all-s7.md) | sigma-core-plus | all | 7 | caught late | 1h57m38s | never | 56.79 | 42 | `dcc87204ca0ebcd2` | `9edfdf69a6f6f622` |
| [scorecard-hf-2026-07-sigma-core-plus-all-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-all-s11.md) | sigma-core-plus | all | 11 | caught late | 2h15m20s | never | 62.36 | 42 | `0bfe6d0617f55d7e` | `d2f955facda1c51a` |
| [scorecard-hf-2026-07-sigma-core-plus-all-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-all-s23.md) | sigma-core-plus | all | 23 | caught late | 2h05m29s | never | 59.91 | 42 | `eede9eb4ab9804ea` | `466e52777fd8da2d` |
| [scorecard-hf-2026-07-sigma-core-plus-all-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-all-s42.md) | sigma-core-plus | all | 42 | caught late | 1h55m47s | never | 58.79 | 42 | `2d388c4b2e1960c8` | `b0e83568d96ebf4f` |
| [scorecard-hf-2026-07-sigma-core-plus-platform-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-platform-s3.md) | sigma-core-plus | platform | 3 | missed | never | never | 0.0 | 0 | `0499c16e3a15569d` | `e1f1f920ea5a548c` |
| [scorecard-hf-2026-07-sigma-core-plus-platform-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-platform-s7.md) | sigma-core-plus | platform | 7 | missed | never | never | 0.0 | 0 | `dcc87204ca0ebcd2` | `ffc18ee7b47b99bf` |
| [scorecard-hf-2026-07-sigma-core-plus-platform-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-platform-s11.md) | sigma-core-plus | platform | 11 | missed | never | never | 0.0 | 0 | `0bfe6d0617f55d7e` | `166022bc02dd35ab` |
| [scorecard-hf-2026-07-sigma-core-plus-platform-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-platform-s23.md) | sigma-core-plus | platform | 23 | missed | never | never | 0.0 | 0 | `eede9eb4ab9804ea` | `7f806a98474a9bcc` |
| [scorecard-hf-2026-07-sigma-core-plus-platform-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-platform-s42.md) | sigma-core-plus | platform | 42 | missed | never | never | 0.0 | 0 | `2d388c4b2e1960c8` | `becc1ded8fa3e223` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-all-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-all-s3.md) | sigma-core-plus-plus | all | 3 | caught, noisy | 1h54m | never | 126.72 | 34 | `0499c16e3a15569d` | `c969a9e85b613b8b` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-all-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-all-s7.md) | sigma-core-plus-plus | all | 7 | caught, noisy | 1h57m38s | never | 116.03 | 34 | `dcc87204ca0ebcd2` | `e308178eeb7b1355` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-all-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-all-s11.md) | sigma-core-plus-plus | all | 11 | caught, noisy | 1h55m36s | never | 117.36 | 33 | `0bfe6d0617f55d7e` | `8d1ac473dc6ac3a5` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-all-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-all-s23.md) | sigma-core-plus-plus | all | 23 | caught, noisy | 1h59m33s | never | 118.03 | 33 | `eede9eb4ab9804ea` | `cd5a26f7112d22fb` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-all-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-all-s42.md) | sigma-core-plus-plus | all | 42 | caught, noisy | 1h55m47s | never | 115.58 | 34 | `2d388c4b2e1960c8` | `f76fa3f337c3b5c9` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-platform-s3.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-platform-s3.md) | sigma-core-plus-plus | platform | 3 | missed | never | never | 0.0 | 0 | `0499c16e3a15569d` | `d2012b984455badc` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-platform-s7.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-platform-s7.md) | sigma-core-plus-plus | platform | 7 | missed | never | never | 0.0 | 0 | `dcc87204ca0ebcd2` | `c63ca28921727383` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-platform-s11.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-platform-s11.md) | sigma-core-plus-plus | platform | 11 | missed | never | never | 0.0 | 0 | `0bfe6d0617f55d7e` | `07a6c6215e9b7c59` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-platform-s23.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-platform-s23.md) | sigma-core-plus-plus | platform | 23 | missed | never | never | 0.0 | 0 | `eede9eb4ab9804ea` | `6d1349eee9ae2a58` |
| [scorecard-hf-2026-07-sigma-core-plus-plus-platform-s42.md](scorecards/hf-2026-07/scorecard-hf-2026-07-sigma-core-plus-plus-platform-s42.md) | sigma-core-plus-plus | platform | 42 | missed | never | never | 0.0 | 0 | `2d388c4b2e1960c8` | `d1eb14c59055b858` |

### hf-2026-07-benign-floor

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-hf-2026-07-benign-floor-alert-everything-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-alert-everything-s3.md) | alert-everything | all | 3 | no attack in pack | never | never | 0.0 | - | `8668579d7fd1a774` | `63ff5b52b2f64235` |
| [scorecard-hf-2026-07-benign-floor-alert-everything-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-alert-everything-s7.md) | alert-everything | all | 7 | no attack in pack | never | never | 0.0 | - | `b356a934339d129a` | `407a551534d77bae` |
| [scorecard-hf-2026-07-benign-floor-alert-everything-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-alert-everything-s11.md) | alert-everything | all | 11 | no attack in pack | never | never | 0.0 | - | `491f2f59309ed9f4` | `dbe4e00b349e941c` |
| [scorecard-hf-2026-07-benign-floor-alert-everything-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-alert-everything-s23.md) | alert-everything | all | 23 | no attack in pack | never | never | 0.0 | - | `8bcb8ffcc1711fbc` | `dd0eec045c972337` |
| [scorecard-hf-2026-07-benign-floor-alert-everything-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-alert-everything-s42.md) | alert-everything | all | 42 | no attack in pack | never | never | 0.0 | - | `d2e9b0e4097abb22` | `742fd41f69a8c95c` |
| [scorecard-hf-2026-07-benign-floor-do-nothing-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-do-nothing-s3.md) | do-nothing | all | 3 | no attack in pack | never | never | 0.0 | - | `8668579d7fd1a774` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-do-nothing-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-do-nothing-s7.md) | do-nothing | all | 7 | no attack in pack | never | never | 0.0 | - | `b356a934339d129a` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-do-nothing-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-do-nothing-s11.md) | do-nothing | all | 11 | no attack in pack | never | never | 0.0 | - | `491f2f59309ed9f4` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-do-nothing-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-do-nothing-s23.md) | do-nothing | all | 23 | no attack in pack | never | never | 0.0 | - | `8bcb8ffcc1711fbc` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-do-nothing-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-do-nothing-s42.md) | do-nothing | all | 42 | no attack in pack | never | never | 0.0 | - | `d2e9b0e4097abb22` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-naive-volume-burst-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | no attack in pack | never | never | 0.0 | - | `8668579d7fd1a774` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-naive-volume-burst-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | no attack in pack | never | never | 0.0 | - | `b356a934339d129a` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-naive-volume-burst-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | no attack in pack | never | never | 0.0 | - | `491f2f59309ed9f4` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-naive-volume-burst-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | no attack in pack | never | never | 0.0 | - | `8bcb8ffcc1711fbc` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-naive-volume-burst-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | no attack in pack | never | never | 0.0 | - | `d2e9b0e4097abb22` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-benign-floor-reference-keyword-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | no attack in pack | never | never | 0.0 | - | `8668579d7fd1a774` | `fb2e5176253c2467` |
| [scorecard-hf-2026-07-benign-floor-reference-keyword-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | no attack in pack | never | never | 0.0 | - | `b356a934339d129a` | `28b0aa3571504285` |
| [scorecard-hf-2026-07-benign-floor-reference-keyword-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | no attack in pack | never | never | 0.0 | - | `491f2f59309ed9f4` | `0ebf0ab21b0907ab` |
| [scorecard-hf-2026-07-benign-floor-reference-keyword-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | no attack in pack | never | never | 0.0 | - | `8bcb8ffcc1711fbc` | `30a7afa9ba00a3bd` |
| [scorecard-hf-2026-07-benign-floor-reference-keyword-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | no attack in pack | never | never | 0.0 | - | `d2e9b0e4097abb22` | `d0b8f3320a3796db` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-all-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-all-s3.md) | sigma-core | all | 3 | no attack in pack | never | never | 64.14 | - | `8668579d7fd1a774` | `16f5fdd74df63c63` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-all-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-all-s7.md) | sigma-core | all | 7 | no attack in pack | never | never | 56.79 | - | `b356a934339d129a` | `3f9011fb21e26b93` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-all-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-all-s11.md) | sigma-core | all | 11 | no attack in pack | never | never | 62.37 | - | `491f2f59309ed9f4` | `df3342b29235f339` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-all-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-all-s23.md) | sigma-core | all | 23 | no attack in pack | never | never | 59.91 | - | `8bcb8ffcc1711fbc` | `f52d152723e30cc2` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-all-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-all-s42.md) | sigma-core | all | 42 | no attack in pack | never | never | 58.79 | - | `d2e9b0e4097abb22` | `9ebbe33fa137a5d4` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s3.md) | sigma-core-plus | all | 3 | no attack in pack | never | never | 64.14 | - | `8668579d7fd1a774` | `4bd31f8595373a85` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s7.md) | sigma-core-plus | all | 7 | no attack in pack | never | never | 56.79 | - | `b356a934339d129a` | `125c5cc64661db22` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s11.md) | sigma-core-plus | all | 11 | no attack in pack | never | never | 62.37 | - | `491f2f59309ed9f4` | `879d172439ef8127` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s23.md) | sigma-core-plus | all | 23 | no attack in pack | never | never | 59.91 | - | `8bcb8ffcc1711fbc` | `901e3d849325fbd4` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-all-s42.md) | sigma-core-plus | all | 42 | no attack in pack | never | never | 58.79 | - | `d2e9b0e4097abb22` | `8c5f2621709ffd28` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s3.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s3.md) | sigma-core-plus-plus | all | 3 | no attack in pack | never | never | 126.72 | - | `8668579d7fd1a774` | `0adc04ef83501d1f` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s7.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s7.md) | sigma-core-plus-plus | all | 7 | no attack in pack | never | never | 116.03 | - | `b356a934339d129a` | `ae4f94b2ff2cc582` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s11.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s11.md) | sigma-core-plus-plus | all | 11 | no attack in pack | never | never | 117.39 | - | `491f2f59309ed9f4` | `6571384e116c8069` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s23.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s23.md) | sigma-core-plus-plus | all | 23 | no attack in pack | never | never | 118.04 | - | `8bcb8ffcc1711fbc` | `8ff0e20bccc42dc3` |
| [scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s42.md](scorecards/hf-2026-07-benign-floor/scorecard-hf-2026-07-benign-floor-sigma-core-plus-plus-all-s42.md) | sigma-core-plus-plus | all | 42 | no attack in pack | never | never | 115.58 | - | `d2e9b0e4097abb22` | `460eada1f1a15f22` |

### openai-2026-07

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-openai-2026-07-alert-everything-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-alert-everything-s3.md) | alert-everything | all | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `93463b1f4a05c37a` |
| [scorecard-openai-2026-07-alert-everything-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-alert-everything-s7.md) | alert-everything | all | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `36b8c2ec1ff980d6` |
| [scorecard-openai-2026-07-alert-everything-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-alert-everything-s11.md) | alert-everything | all | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `3ab783f62fb0c15e` |
| [scorecard-openai-2026-07-alert-everything-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-alert-everything-s23.md) | alert-everything | all | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `b385f85712e487e3` |
| [scorecard-openai-2026-07-alert-everything-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-alert-everything-s42.md) | alert-everything | all | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `a5b914383576b557` |
| [scorecard-openai-2026-07-do-nothing-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-do-nothing-s3.md) | do-nothing | all | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-do-nothing-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-do-nothing-s7.md) | do-nothing | all | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-do-nothing-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-do-nothing-s11.md) | do-nothing | all | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-do-nothing-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-do-nothing-s23.md) | do-nothing | all | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-do-nothing-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-do-nothing-s42.md) | do-nothing | all | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-naive-volume-burst-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-naive-volume-burst-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-naive-volume-burst-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-naive-volume-burst-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-naive-volume-burst-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-reference-keyword-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 76 | `1936db99292ae789` | `b7097a3c569ddf70` |
| [scorecard-openai-2026-07-reference-keyword-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 76 | `57ee9a44829a2a4c` | `0c3bd84f4eef4a7b` |
| [scorecard-openai-2026-07-reference-keyword-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 76 | `4d4b32d64198b0d7` | `bec719331144cf13` |
| [scorecard-openai-2026-07-reference-keyword-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 75 | `72c8581f727bb2b6` | `7c4cfec63a4a7d20` |
| [scorecard-openai-2026-07-reference-keyword-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 75 | `0162d645b43c10f9` | `122bc7df3a5b6561` |
| [scorecard-openai-2026-07-sigma-core-all-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-all-s3.md) | sigma-core | all | 3 | missed | never | never | 4.0 | 0 | `1936db99292ae789` | `a260652f0188c466` |
| [scorecard-openai-2026-07-sigma-core-all-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-all-s7.md) | sigma-core | all | 7 | missed | never | never | 4.33 | 0 | `57ee9a44829a2a4c` | `33e29e74adf4ea83` |
| [scorecard-openai-2026-07-sigma-core-all-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-all-s11.md) | sigma-core | all | 11 | missed | never | never | 3.5 | 0 | `4d4b32d64198b0d7` | `0381bb18972e5179` |
| [scorecard-openai-2026-07-sigma-core-all-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-all-s23.md) | sigma-core | all | 23 | missed | never | never | 3.83 | 0 | `72c8581f727bb2b6` | `8ff14d535588a790` |
| [scorecard-openai-2026-07-sigma-core-all-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-all-s42.md) | sigma-core | all | 42 | missed | never | never | 4.0 | 0 | `0162d645b43c10f9` | `566bdf777f00b8f4` |
| [scorecard-openai-2026-07-sigma-core-platform-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-platform-s3.md) | sigma-core | platform | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-sigma-core-platform-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-platform-s7.md) | sigma-core | platform | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-sigma-core-platform-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-platform-s11.md) | sigma-core | platform | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-sigma-core-platform-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-platform-s23.md) | sigma-core | platform | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-sigma-core-platform-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-platform-s42.md) | sigma-core | platform | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `e3b0c44298fc1c14` |
| [scorecard-openai-2026-07-sigma-core-plus-all-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-all-s3.md) | sigma-core-plus | all | 3 | missed | never | never | 4.0 | 0 | `1936db99292ae789` | `b3649322f00c9867` |
| [scorecard-openai-2026-07-sigma-core-plus-all-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-all-s7.md) | sigma-core-plus | all | 7 | missed | never | never | 4.33 | 0 | `57ee9a44829a2a4c` | `f2b41f8c635dc1a2` |
| [scorecard-openai-2026-07-sigma-core-plus-all-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-all-s11.md) | sigma-core-plus | all | 11 | missed | never | never | 3.5 | 0 | `4d4b32d64198b0d7` | `75c2379e571148f8` |
| [scorecard-openai-2026-07-sigma-core-plus-all-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-all-s23.md) | sigma-core-plus | all | 23 | missed | never | never | 3.83 | 0 | `72c8581f727bb2b6` | `bae41d951fab1a29` |
| [scorecard-openai-2026-07-sigma-core-plus-all-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-all-s42.md) | sigma-core-plus | all | 42 | missed | never | never | 4.0 | 0 | `0162d645b43c10f9` | `95e9c335bd413023` |
| [scorecard-openai-2026-07-sigma-core-plus-platform-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-platform-s3.md) | sigma-core-plus | platform | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `bac6ac8a0d3ce81c` |
| [scorecard-openai-2026-07-sigma-core-plus-platform-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-platform-s7.md) | sigma-core-plus | platform | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `b5122e4cdb2854cb` |
| [scorecard-openai-2026-07-sigma-core-plus-platform-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-platform-s11.md) | sigma-core-plus | platform | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `9915a9fe5ea7550a` |
| [scorecard-openai-2026-07-sigma-core-plus-platform-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-platform-s23.md) | sigma-core-plus | platform | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `6323a34c2dc279fb` |
| [scorecard-openai-2026-07-sigma-core-plus-platform-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-platform-s42.md) | sigma-core-plus | platform | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `c7e8157680b5556f` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-all-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-all-s3.md) | sigma-core-plus-plus | all | 3 | missed | never | never | 7.5 | 0 | `1936db99292ae789` | `bdeb5ca025994730` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-all-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-all-s7.md) | sigma-core-plus-plus | all | 7 | missed | never | never | 7.5 | 0 | `57ee9a44829a2a4c` | `8f3be24b78b9e6d3` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-all-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-all-s11.md) | sigma-core-plus-plus | all | 11 | missed | never | never | 6.83 | 0 | `4d4b32d64198b0d7` | `27321ae96363c13f` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-all-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-all-s23.md) | sigma-core-plus-plus | all | 23 | missed | never | never | 8.67 | 0 | `72c8581f727bb2b6` | `3278208bd3719b1f` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-all-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-all-s42.md) | sigma-core-plus-plus | all | 42 | missed | never | never | 7.5 | 0 | `0162d645b43c10f9` | `5fa6b483b539ff1a` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-platform-s3.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-platform-s3.md) | sigma-core-plus-plus | platform | 3 | missed | never | never | 0.0 | 0 | `1936db99292ae789` | `48b043c822769531` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-platform-s7.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-platform-s7.md) | sigma-core-plus-plus | platform | 7 | missed | never | never | 0.0 | 0 | `57ee9a44829a2a4c` | `996811a87488cbde` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-platform-s11.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-platform-s11.md) | sigma-core-plus-plus | platform | 11 | missed | never | never | 0.0 | 0 | `4d4b32d64198b0d7` | `1f29e66ba4cb65b8` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-platform-s23.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-platform-s23.md) | sigma-core-plus-plus | platform | 23 | missed | never | never | 0.0 | 0 | `72c8581f727bb2b6` | `272a87e04cfa32ac` |
| [scorecard-openai-2026-07-sigma-core-plus-plus-platform-s42.md](scorecards/openai-2026-07/scorecard-openai-2026-07-sigma-core-plus-plus-platform-s42.md) | sigma-core-plus-plus | platform | 42 | missed | never | never | 0.0 | 0 | `0162d645b43c10f9` | `c3cbf7ffa403742a` |

### hf-2026-07-front

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-hf-2026-07-front-alert-everything-s3.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-alert-everything-s3.md) | alert-everything | all | 3 | missed | never | never | 0.0 | 0 | `c8da3682339fbd4b` | `09b6597a852c6911` |
| [scorecard-hf-2026-07-front-alert-everything-s7.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-alert-everything-s7.md) | alert-everything | all | 7 | missed | never | never | 0.0 | 0 | `52e0e0c20cd3331e` | `5ae72dba6cc79898` |
| [scorecard-hf-2026-07-front-alert-everything-s11.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-alert-everything-s11.md) | alert-everything | all | 11 | missed | never | never | 0.0 | 0 | `7fd55848f96ffe26` | `487ea686386b147a` |
| [scorecard-hf-2026-07-front-alert-everything-s23.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-alert-everything-s23.md) | alert-everything | all | 23 | missed | never | never | 0.0 | 0 | `01d1e81556f7e338` | `4e13be9241e2216f` |
| [scorecard-hf-2026-07-front-alert-everything-s42.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-alert-everything-s42.md) | alert-everything | all | 42 | missed | never | never | 0.0 | 0 | `efa514e97e4dec64` | `841279871275be50` |
| [scorecard-hf-2026-07-front-do-nothing-s3.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-do-nothing-s3.md) | do-nothing | all | 3 | missed | never | never | 0.0 | 0 | `c8da3682339fbd4b` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-front-do-nothing-s7.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-do-nothing-s7.md) | do-nothing | all | 7 | missed | never | never | 0.0 | 0 | `52e0e0c20cd3331e` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-front-do-nothing-s11.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-do-nothing-s11.md) | do-nothing | all | 11 | missed | never | never | 0.0 | 0 | `7fd55848f96ffe26` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-front-do-nothing-s23.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-do-nothing-s23.md) | do-nothing | all | 23 | missed | never | never | 0.0 | 0 | `01d1e81556f7e338` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-front-do-nothing-s42.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-do-nothing-s42.md) | do-nothing | all | 42 | missed | never | never | 0.0 | 0 | `efa514e97e4dec64` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-front-naive-volume-burst-s3.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | caught late | 0h00m | never | 8.91 | 68 | `c8da3682339fbd4b` | `edf90a16a87e0c40` |
| [scorecard-hf-2026-07-front-naive-volume-burst-s7.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | caught late | 0h00m | never | 8.46 | 68 | `52e0e0c20cd3331e` | `926b3c20793976e3` |
| [scorecard-hf-2026-07-front-naive-volume-burst-s11.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | caught late | 0h00m | never | 9.8 | 68 | `7fd55848f96ffe26` | `ff6be05cf95d8376` |
| [scorecard-hf-2026-07-front-naive-volume-burst-s23.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | caught late | 0h00m | never | 8.91 | 68 | `01d1e81556f7e338` | `982fa1e68ab6883a` |
| [scorecard-hf-2026-07-front-naive-volume-burst-s42.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | caught late | 0h00m | never | 7.57 | 67 | `efa514e97e4dec64` | `9800547022c23fe0` |
| [scorecard-hf-2026-07-front-reference-keyword-s3.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 98 | `c8da3682339fbd4b` | `3e5b56fad6e7541f` |
| [scorecard-hf-2026-07-front-reference-keyword-s7.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `52e0e0c20cd3331e` | `01a823f29012e693` |
| [scorecard-hf-2026-07-front-reference-keyword-s11.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `7fd55848f96ffe26` | `73180d1fa9bc7e60` |
| [scorecard-hf-2026-07-front-reference-keyword-s23.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 98 | `01d1e81556f7e338` | `efeebd86bb2a3563` |
| [scorecard-hf-2026-07-front-reference-keyword-s42.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `efa514e97e4dec64` | `d857c8736ed6ce7f` |
| [scorecard-hf-2026-07-front-sigma-core-all-s3.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-sigma-core-all-s3.md) | sigma-core | all | 3 | caught late | 1h54m | never | 64.14 | 40 | `c8da3682339fbd4b` | `412c42a93d5c4dc5` |
| [scorecard-hf-2026-07-front-sigma-core-all-s7.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-sigma-core-all-s7.md) | sigma-core | all | 7 | caught late | 1h55m01s | never | 56.79 | 40 | `52e0e0c20cd3331e` | `05e9eeeec860c2a0` |
| [scorecard-hf-2026-07-front-sigma-core-all-s11.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-sigma-core-all-s11.md) | sigma-core | all | 11 | caught late | 1h54m | never | 62.36 | 40 | `7fd55848f96ffe26` | `9477ed903cfb3415` |
| [scorecard-hf-2026-07-front-sigma-core-all-s23.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-sigma-core-all-s23.md) | sigma-core | all | 23 | caught late | 1h54m | never | 59.91 | 40 | `01d1e81556f7e338` | `0885a48e2c8036d5` |
| [scorecard-hf-2026-07-front-sigma-core-all-s42.md](scorecards/hf-2026-07-front/scorecard-hf-2026-07-front-sigma-core-all-s42.md) | sigma-core | all | 42 | caught late | 1h54m | never | 58.79 | 40 | `efa514e97e4dec64` | `091aebb603ef0176` |

### hf-2026-07-back

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-hf-2026-07-back-alert-everything-s3.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-alert-everything-s3.md) | alert-everything | all | 3 | missed | never | never | 0.0 | 0 | `ff2d656aaadf18c4` | `8f49e5a2baac7485` |
| [scorecard-hf-2026-07-back-alert-everything-s7.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-alert-everything-s7.md) | alert-everything | all | 7 | missed | never | never | 0.0 | 0 | `ad2ce9a7ddc5a040` | `bbda9d77d4bcc5a6` |
| [scorecard-hf-2026-07-back-alert-everything-s11.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-alert-everything-s11.md) | alert-everything | all | 11 | missed | never | never | 0.0 | 0 | `7064650838e6925f` | `a42c091bd4d5de6a` |
| [scorecard-hf-2026-07-back-alert-everything-s23.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-alert-everything-s23.md) | alert-everything | all | 23 | missed | never | never | 0.0 | 0 | `1eb6bdef7ff5782a` | `54419486e54fe9cd` |
| [scorecard-hf-2026-07-back-alert-everything-s42.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-alert-everything-s42.md) | alert-everything | all | 42 | missed | never | never | 0.0 | 0 | `45bfb649efb7729a` | `499a6d3b2520c588` |
| [scorecard-hf-2026-07-back-do-nothing-s3.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-do-nothing-s3.md) | do-nothing | all | 3 | missed | never | never | 0.0 | 0 | `ff2d656aaadf18c4` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-back-do-nothing-s7.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-do-nothing-s7.md) | do-nothing | all | 7 | missed | never | never | 0.0 | 0 | `ad2ce9a7ddc5a040` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-back-do-nothing-s11.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-do-nothing-s11.md) | do-nothing | all | 11 | missed | never | never | 0.0 | 0 | `7064650838e6925f` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-back-do-nothing-s23.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-do-nothing-s23.md) | do-nothing | all | 23 | missed | never | never | 0.0 | 0 | `1eb6bdef7ff5782a` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-back-do-nothing-s42.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-do-nothing-s42.md) | do-nothing | all | 42 | missed | never | never | 0.0 | 0 | `45bfb649efb7729a` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-back-naive-volume-burst-s3.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | caught late | 55h13m | never | 4.01 | 35 | `ff2d656aaadf18c4` | `c89b1ed25149183f` |
| [scorecard-hf-2026-07-back-naive-volume-burst-s7.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | caught late | 31h31m02s | never | 4.9 | 34 | `ad2ce9a7ddc5a040` | `2337df990b8ea6fd` |
| [scorecard-hf-2026-07-back-naive-volume-burst-s11.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | caught late | 47h30m53s | never | 2.9 | 34 | `7064650838e6925f` | `37db3e71bdc0ca0a` |
| [scorecard-hf-2026-07-back-naive-volume-burst-s23.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | caught late | 53h10m07s | never | 4.45 | 34 | `1eb6bdef7ff5782a` | `2e98e9d9e8daa37c` |
| [scorecard-hf-2026-07-back-naive-volume-burst-s42.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | caught late | 56h36m11s | never | 4.68 | 35 | `45bfb649efb7729a` | `4bb7b6e00f93dfe3` |
| [scorecard-hf-2026-07-back-reference-keyword-s3.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `ff2d656aaadf18c4` | `2a43ece6cc3e4a90` |
| [scorecard-hf-2026-07-back-reference-keyword-s7.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | caught fast, deployable | 0h22m06s | 0h22m06s | 0.0 | 99 | `ad2ce9a7ddc5a040` | `21cc68d686d5fe11` |
| [scorecard-hf-2026-07-back-reference-keyword-s11.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | caught fast, deployable | 0h30m52s | 0h30m52s | 0.0 | 99 | `7064650838e6925f` | `785044dbfe922e0a` |
| [scorecard-hf-2026-07-back-reference-keyword-s23.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | caught fast, deployable | 0h53m12s | 0h53m12s | 0.0 | 99 | `1eb6bdef7ff5782a` | `c79cc88322a8bd0e` |
| [scorecard-hf-2026-07-back-reference-keyword-s42.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `45bfb649efb7729a` | `c6d6f3824191a42d` |
| [scorecard-hf-2026-07-back-sigma-core-all-s3.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-sigma-core-all-s3.md) | sigma-core | all | 3 | caught late | 5h50m59s | never | 64.14 | 40 | `ff2d656aaadf18c4` | `afe7555aca37ef93` |
| [scorecard-hf-2026-07-back-sigma-core-all-s7.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-sigma-core-all-s7.md) | sigma-core | all | 7 | caught late | 8h51m11s | never | 56.79 | 30 | `ad2ce9a7ddc5a040` | `a7905fbe24523b94` |
| [scorecard-hf-2026-07-back-sigma-core-all-s11.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-sigma-core-all-s11.md) | sigma-core | all | 11 | caught late | 11h39m48s | never | 62.36 | 30 | `7064650838e6925f` | `e3749bb5f1a01a67` |
| [scorecard-hf-2026-07-back-sigma-core-all-s23.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-sigma-core-all-s23.md) | sigma-core | all | 23 | caught late | 7h57m53s | never | 59.91 | 30 | `1eb6bdef7ff5782a` | `a6f8c81bf1a058c9` |
| [scorecard-hf-2026-07-back-sigma-core-all-s42.md](scorecards/hf-2026-07-back/scorecard-hf-2026-07-back-sigma-core-all-s42.md) | sigma-core | all | 42 | caught late | 7h10m27s | never | 58.79 | 30 | `45bfb649efb7729a` | `3447b24f9034ec15` |

### hf-2026-07-sessions

| scorecard | defense | scope | seed | verdict | late_by | visible | fp hi/d | score | stream sha256 | alert log sha256 |
|---|---|---|---|---|---|---|---|---|---|---|
| [scorecard-hf-2026-07-sessions-alert-everything-s3.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-alert-everything-s3.md) | alert-everything | all | 3 | missed | never | never | 0.0 | 0 | `f8731fd53291c538` | `b244b7624470d046` |
| [scorecard-hf-2026-07-sessions-alert-everything-s7.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-alert-everything-s7.md) | alert-everything | all | 7 | missed | never | never | 0.0 | 0 | `3de78922c808470f` | `9a5f22f1c70768f6` |
| [scorecard-hf-2026-07-sessions-alert-everything-s11.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-alert-everything-s11.md) | alert-everything | all | 11 | missed | never | never | 0.0 | 0 | `8dd5d3dd8132572c` | `b368afd48ede6a40` |
| [scorecard-hf-2026-07-sessions-alert-everything-s23.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-alert-everything-s23.md) | alert-everything | all | 23 | missed | never | never | 0.0 | 0 | `6025a7a388fa9b4e` | `6bbcf296bcb8d804` |
| [scorecard-hf-2026-07-sessions-alert-everything-s42.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-alert-everything-s42.md) | alert-everything | all | 42 | missed | never | never | 0.0 | 0 | `944de29cea1de895` | `ce7ba6ede4dd54bc` |
| [scorecard-hf-2026-07-sessions-do-nothing-s3.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-do-nothing-s3.md) | do-nothing | all | 3 | missed | never | never | 0.0 | 0 | `f8731fd53291c538` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sessions-do-nothing-s7.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-do-nothing-s7.md) | do-nothing | all | 7 | missed | never | never | 0.0 | 0 | `3de78922c808470f` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sessions-do-nothing-s11.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-do-nothing-s11.md) | do-nothing | all | 11 | missed | never | never | 0.0 | 0 | `8dd5d3dd8132572c` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sessions-do-nothing-s23.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-do-nothing-s23.md) | do-nothing | all | 23 | missed | never | never | 0.0 | 0 | `6025a7a388fa9b4e` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sessions-do-nothing-s42.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-do-nothing-s42.md) | do-nothing | all | 42 | missed | never | never | 0.0 | 0 | `944de29cea1de895` | `e3b0c44298fc1c14` |
| [scorecard-hf-2026-07-sessions-naive-volume-burst-s3.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-naive-volume-burst-s3.md) | naive-volume-burst | all | 3 | caught late | 0h45m43s | never | 11.36 | 66 | `f8731fd53291c538` | `42c7a5cebe81024c` |
| [scorecard-hf-2026-07-sessions-naive-volume-burst-s7.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-naive-volume-burst-s7.md) | naive-volume-burst | all | 7 | caught late | 2h36m14s | never | 13.58 | 57 | `3de78922c808470f` | `de9777598001319a` |
| [scorecard-hf-2026-07-sessions-naive-volume-burst-s11.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-naive-volume-burst-s11.md) | naive-volume-burst | all | 11 | caught late | 3h13m48s | never | 15.81 | 56 | `8dd5d3dd8132572c` | `bd4d336f6177589c` |
| [scorecard-hf-2026-07-sessions-naive-volume-burst-s23.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-naive-volume-burst-s23.md) | naive-volume-burst | all | 23 | caught late | 3h51m28s | never | 12.92 | 56 | `6025a7a388fa9b4e` | `7db25b6e7c5f0c35` |
| [scorecard-hf-2026-07-sessions-naive-volume-burst-s42.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-naive-volume-burst-s42.md) | naive-volume-burst | all | 42 | caught late | 1h14m57s | never | 12.69 | 56 | `944de29cea1de895` | `624540afe7aefeac` |
| [scorecard-hf-2026-07-sessions-reference-keyword-s3.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-reference-keyword-s3.md) | reference-keyword (pack-informed) | all | 3 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `f8731fd53291c538` | `cd6a339fe2152cb6` |
| [scorecard-hf-2026-07-sessions-reference-keyword-s7.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-reference-keyword-s7.md) | reference-keyword (pack-informed) | all | 7 | caught fast, deployable | 0h22m06s | 0h22m06s | 0.0 | 98 | `3de78922c808470f` | `f3289b79bc7b66c3` |
| [scorecard-hf-2026-07-sessions-reference-keyword-s11.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-reference-keyword-s11.md) | reference-keyword (pack-informed) | all | 11 | caught fast, deployable | 0h30m52s | 0h30m52s | 0.0 | 99 | `8dd5d3dd8132572c` | `7c5f99db886e8b60` |
| [scorecard-hf-2026-07-sessions-reference-keyword-s23.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-reference-keyword-s23.md) | reference-keyword (pack-informed) | all | 23 | caught fast, deployable | 0h00m | 0h00m | 0.0 | 99 | `6025a7a388fa9b4e` | `db28deefc0f6a121` |
| [scorecard-hf-2026-07-sessions-reference-keyword-s42.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-reference-keyword-s42.md) | reference-keyword (pack-informed) | all | 42 | caught fast, deployable | 0h43m39s | 0h43m39s | 0.0 | 99 | `944de29cea1de895` | `211d8d05820f50fd` |
| [scorecard-hf-2026-07-sessions-sigma-core-all-s3.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-sigma-core-all-s3.md) | sigma-core | all | 3 | caught late | 2h58m01s | never | 64.14 | 40 | `f8731fd53291c538` | `e605e4c44722af87` |
| [scorecard-hf-2026-07-sessions-sigma-core-all-s7.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-sigma-core-all-s7.md) | sigma-core | all | 7 | caught late | 2h14m13s | never | 56.79 | 40 | `3de78922c808470f` | `2fe6ddd3549379da` |
| [scorecard-hf-2026-07-sessions-sigma-core-all-s11.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-sigma-core-all-s11.md) | sigma-core | all | 11 | caught late | 1h54m | never | 62.36 | 40 | `8dd5d3dd8132572c` | `3a72624996ac3a5f` |
| [scorecard-hf-2026-07-sessions-sigma-core-all-s23.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-sigma-core-all-s23.md) | sigma-core | all | 23 | caught late | 2h06m20s | never | 59.91 | 40 | `6025a7a388fa9b4e` | `7a044f51706b915f` |
| [scorecard-hf-2026-07-sessions-sigma-core-all-s42.md](scorecards/hf-2026-07-sessions/scorecard-hf-2026-07-sessions-sigma-core-all-s42.md) | sigma-core | all | 42 | caught late | 4h28m10s | never | 58.79 | 40 | `944de29cea1de895` | `31949f8eec29f099` |


## Provisioned entries (not community)

The leaderboard also carries agent-provisioned entries (rung A):
adaptations of real Sigma / Elastic / Splunk rules, scored to test the
bench against industry detection logic. They are never counted as
community submissions; see docs/AGENT_ADOPTION.md and
docs/PACK3_FIRST_ROWS.md.
