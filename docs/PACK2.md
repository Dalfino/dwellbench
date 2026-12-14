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

## What SigmaHQ sees on this chain (core, seed 11, all scopes)

```
21 alerts, 3.5 HIGH+/day - ALL of them the benign rule
(Suspicious Activity in Shell Commands, fed by bn-sbx-base64).
ZERO alerts on the attack chain itself.
```

The chain's decisive steps are structurally invisible to the core
package: the k8s audit pass loads **no rules at this pin** (TokenRequest,
kubelet, connector secret, pod creation, secret reads - unseen), the gh
pass loads 4 rules with 0 matches (draft PR + CI beacon - unseen), the
aws pass 12 rules with 0 matches (the forged-token download - unseen),
and Artifactory - the attack's backbone - has no SigmaHQ logsource at
all. The July 11 - 13 escalation ("in under 13 hours from executing code
in a single worker pod to administrative and host-level access across
multiple Hugging Face clusters") happens entirely between the rows
SigmaHQ core can name.

This is pack 1's zero-coverage finding repeated on an independent
publication with an independent TTP mix - the property a benchmark
needs.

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

Stream (seed 11): sha256 `4d4b32d64198b0d7...`. Deterministic per seed;
the fidelity gate blocks any drift.
