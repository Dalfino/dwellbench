# dwellbench as a GitHub Action

`action.yml` at the repo root turns the bench into a check any
detection repo can wear: on every push or PR, your defense runs
against a pack and the receipted scorecard is produced as a workflow
artifact. "dwellbench-clean" becomes a green (or red) gate with
numbers behind it - the same dynamics that made linters spread, but
for detection logic.

## What the runner sees

Your defense sees exactly what a connector would deliver: the
label-free wire stream (`ts, seq, site, logsource, body`), one row per
event, emitted deterministically for the chosen pack and seed. Labels,
phases, behaviors and timing anchors are stripped and linted for; the
wire-schema test in this repo fails the build if a label ever leaks.

## Usage (in the defense repo's workflow)

```yaml
name: detection quality
on: [push, pull_request]
jobs:
  dwellbench:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - uses: Dalfino/dwellbench/action@v0.4.0-alpha
        with:
          defense: defenses.my_rules:evaluate   # module:callable in your repo
          pack: hf-2026-07
          seed: "11"
          label: ${{ github.repository }}
```

The step's outputs (`score`, `verdict`, `late_by_s`) can gate a merge,
decorate a commit status, or feed a badge. The scorecard directory is
uploaded as the `dwellbench-scorecard` artifact: scorecard.md,
scorecard.json, the wire stream your defense saw, and the alert log it
produced - everything needed to re-check the numbers offline.

## Inputs

| input | default | meaning |
|---|---|---|
| `defense` | required | `module:callable` importable from your checkout; takes wire rows, returns alert dicts with at least `seq` and `severity` |
| `pack` | `hf-2026-07` | pack id: `hf-2026-07`, `hf-2026-07-benign-floor`, `openai-2026-07` |
| `seed` | `11` | stream seed (the public seeds are 3, 7, 11, 23, 42) |
| `label` | `ci defense` | the name printed on the scorecard |
| `packs-ref` | `v0.4.0-alpha` | which dwellbench release to fetch packs from (pin it) |
| `upload-scorecard` | `true` | upload the scorecard artifact |

The action fetches the pinned dwellbench release zip, so your workflow
does not clone this repo; pin `packs-ref` and the numbers are
reproducible for as long as the release exists.

## Worked example

The reference defense in this repo, run through the same path a
third-party repo would take, reproduces the published card field for
field (score 76, late_by 0, fp 0.0 on pack 2 seed 11):

```sh
python tools/submit.py --defense examples.keyword_defense:evaluate \
    --pack openai-2026-07 --seed 11 --label "reference" --out runs/ci
```

## What a CI card is and is not

A self-run card is a **claim with evidence** (evaluation rung H1 in
`docs/SPEC-v1.md`): the packs and seeds are public, so it cannot prove
the defense never peeked at labels. What it does prove: your defense,
on the recorded wire bytes, produced exactly the alert log attached to
the scorecard, and every published field re-derives from that log.
Rung H2 (operator-run, salted seeds) exists for the stronger claim -
see the ROADMAP.
