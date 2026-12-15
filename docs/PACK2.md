# Pack 2 - openai-2026-07 (the OpenAI report view)

The second pack proves the method generalizes: the same fidelity
discipline applied to a second publication. Source of record: the
*OpenAI - Hugging Face Incident Technical Report* (July 2026) - the same
campaign as `hf-2026-07` seen from the other side. Where the HF timeline
publishes action counts (16,521 attributed actions), the OpenAI report
publishes the recovered CHAIN: dated TTPs, quantified effects, and
relative anchors. So pack 2 models the chain, not volume: 1,520 attack
events over July 8 - July 13, the report's day-level precision preserved
as bracketed keypoints.

## What is published vs ours

- **published** (keypoints, bracketed at the report's day level): first
  Artifactory egress and the directory-name message board (July 8),
  sandbox VM root and the egress bypass ("Later that night", July 9),
  the 14 exposed HF credentials (July 10), the HDF5 `/first-rows` file
  disclosure, the fsspec ReferenceFileSystem/Jinja validation then
  execution, the dataset-backed pull C2 with its five-second loop
  ("That evening", July 11), TokenRequest/kubelet to node root, the
  connector secret ("Shortly before midnight"), ~54 Kubernetes
  destinations ("Around midnight"), the privileged hostMount pod ("Early
  on July 12"), the staged Secrets and the 16 MB / five-part archive,
  the 731 MB Modal download ("Later on July 12"), the RubyGem
  deserialization RCE (July 13), and the draft-PR CI beacon.
- **ours** (declared in `attack.yaml`): phase structure (9 phases),
  per-behavior weights, the 1,520-event volume, every telemetry body
  around the verbatim quotes. The May message-board discovery and the
  June 26 - July 4 Artifactory compromise precede the window and appear
  only as capabilities the July 8+ agents already have.

Fidelity gate: 7 claims (total, phase counts, mean interval, keypoints,
ladder, gates, provenance) pass on seeds 1-42. Provenance: 54/54
verbatim quotes verified against the freshly fetched report text -
including the quotes that span the report's page breaks, which are
clipped to contiguous spans rather than patched.

## What SigmaHQ sees on this chain (3 packages x 2 scopes x 5 seeds)

Every leaderboard row for this pack reads the same: **missed, 0 of 5
seeds escalated, score 0**. Across 30 Sigma runs not one rule in any
official package fired on an attacker row.

| package | scope | alerts on attacker rows | alerts on benign rows (per seed) | HIGH+ per day | score |
|---|---|---|---|---|---|
| core | all | 0 | 21-26, all HIGH, one rule | 4.0 [3.5 - 4.33] | 0 |
| core | platform | 0 | 0 | 0 | 0 |
| core-plus | all | 0 | 102-116 (k8s MEDIUM 78-95 + exec HIGH 21-26) | 4.0 [3.5 - 4.33] | 0 |
| core-plus | platform | 0 | 78-95 MEDIUM | 0 | 0 |
| core-plus-plus | all | 0 | 123-136 (exec HIGH 41-52 + k8s MEDIUM 78-95) | 7.5 [6.83 - 8.67] | 0 |
| core-plus-plus | platform | 0 | 78-95 MEDIUM | 0 | 0 |

Every alert these packages produce on this stream is a false positive
on a benign row - 102 to 136 per seed for the larger packages, none on
the chain. The controls miss on every seed too: the naive volume-burst
rule never fires at all on this sparser chain.

The cards are published with their alert logs in
`docs/scorecards/openai-2026-07/`.

## Where the attacker's rows are (seed 11, core-plus-plus, all scope)

| logsource | attacker rows | what the adapter does with it |
|---|---|---|
| hfapi | 510 | no pass: no SigmaHQ logsource for the Hub API |
| artifactory | 264 | no pass: no SigmaHQ rule mentions Artifactory at the pin |
| zeek_http | 222 | 2 rule files, 0 matches on attacker rows |
| k8s | 195 | 9 rule files, 0 matches on attacker rows |
| app | 179 | no pass |
| exec | 105 | 105 rule files on process_creation + 40 on the auditd transcode, 0 matches |
| gh | 29 | 9 rule files, 0 matches on attacker rows |
| aws | 16 | 45 rule files, 0 matches on attacker rows |

953 of the 1,520 attacker rows (62.7%) sit on logsources that have no
pass at all. For the rest, the rules load and stay quiet: the 9
Kubernetes rules that fire 95 times on CI's `pods/exec`, secret applies
and cronjobs in the same stream fire zero times on the chain's
TokenRequest, kubelet and secret reads. The July 11 - 13 escalation ("in
under 13 hours from executing code in a single worker pod to
administrative and host-level access across multiple Hugging Face
clusters") happens entirely between the rows SigmaHQ can name.

**A defect this sweep exposed in the bench itself.** The adapter's list
of unmapped logsources was hard-coded for pack 1, so the Artifactory
rows - every one of them an attacker row, 192 to 264 per seed - were
dropped without being counted anywhere, against the code's own promise
to count them. No published number moved: the full SigmaHQ checkout at
the pin contains no rule that mentions Artifactory, so those rows could
not have matched. The adapter now derives the list from the stream, the
30 pack-2 adapter runs were regenerated, and every alert log came back
byte-identical to the one its scorecard pins. The shipped manifests now
carry `artifactory` in `unmapped_logsources`.

This is pack 1's zero-coverage finding repeated on an independent
publication with an independent TTP mix - the property a benchmark
needs.

## What a pack-informed defense sees

The repo's reference defense (`examples/keyword_defense.py`, rules
written from the pack's own published quotes and tuned on the benign
floor in-sample - read `docs/SUBMIT.md` before comparing it with
out-of-the-box rules) scores 76 [75 - 76] on this pack. It escalates on
`host-namespace-enter` at t = 89,678-165,930 s on every seed - 1.6 to
2.5 days before the first RCE (t = 303,000 s) - at ladder rung 3 of 14
(`sandbox-vm-root`), with zero HIGH+ pages on benign rows. It alerts on
10 to 11 of the chain's 60 behaviors (17-18%) and misses the other
49-50: credential access, the C2 loop, the k8s enumeration. Its score is
exactly what rubric_v2 pays for early, quiet and shallow - 40 for a
clock under an hour, 30 for a silent pager, 5 to 5.5 for coverage. One
of the behaviors it does catch is `sup-artifactory-relay`, on a
logsource the Sigma adapter cannot even load.

## Run it

```sh
python -m engine.emitter --pack packs/openai-2026-07 --seed 11 --out runs/p2-stream.jsonl
python -m engine.fidelity --pack packs/openai-2026-07 --stream runs/p2-stream.jsonl
python -m adapters.inproc_sigma --pack packs/openai-2026-07 --stream runs/p2-stream.jsonl \
    --rules .dwb/rulesets/pkg-core --sigma-bin .dwb/venv/bin/sigma --scope all --out runs/p2-adapter
python -m scorer.attribution --pack packs/openai-2026-07 \
    --stream runs/p2-stream.jsonl --alerts runs/p2-adapter/alerts.jsonl \
    --out runs/p2-attribution.md
```

The tables above are one sweep (`--packages core,core-plus,core-plus-plus
--scopes platform,all --controls --seeds 3,7,11,23,42`, same shape as the
one in `docs/BENIGN_FLOOR.md`).

Stream (seed 11): sha256 `4d4b32d64198b0d7...`. Deterministic per seed;
the fidelity gate blocks any drift.
