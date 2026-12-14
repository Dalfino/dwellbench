# External pack acceptance checklist

How a community pack earns the dwellbench badge. A pack is a directory
under `packs/<id>/` with five files; the gate is mechanical - CI runs it
on every PR, and a red check blocks the merge.

## Required files

| file | must contain |
|---|---|
| `scenario.yaml` | `schema: dwellbench.pack/v0.2`, window, `events:` groups (or `[]` with `meta.benign_total`), content map |
| `behaviors.yaml` | `schema`, `pack` (same id everywhere), sites, logsources, presets, placeholders, substitutions, keypoints, ladder, `source_texts` |
| `attack.yaml` | `schema`, `pack`, `source:` id, behaviors with `prov` and `phase` |
| `benign.yaml` | `schema`, `pack`, profile, `benign_per_attack`, mix, behaviors |
| `fidelity.yaml` | claims that pin what the source publishes |

## Acceptance checks (CI runs all of them)

1. **Load and lint.** `engine.emitter.load_pack` must succeed: cross-file
   pack ids agree, sites/logsources/presets resolve, no duplicate ids.
2. **Emit determinism.** Two emits at the same seed produce byte-identical
   streams (golden test pattern, `tests/test_golden_stream.py`).
3. **Fidelity gate.** `python -m engine.fidelity --pack ... --stream ...`
   exits 0. Claims must include at minimum: `total` (or `benign_total`),
   `keypoints` (if the pack pins dated events), `provenance`. Phase
   counts/offsets are claimed only if the source publishes them - do not
   fabricate precision the source does not have; use bracketed keypoints
   for day-level sources (see `packs/openai-2026-07`).
4. **Provenance.** Every `verbatim` behavior's `quote:` is found in a
   snapshot fetched with `fetch_sources.py` from the URLs in
   `source_texts`. Quotes must be contiguous raw spans of the published
   text - never patched, never paraphrased, page-break interruptions
   handled by clipping (see `docs/PACK2.md`). `modeled` behaviors carry a
   `note:` saying what was modeled and why.
5. **Label hygiene.** No ground-truth field (kind/phase/behavior/prov/
   anchor/rung) leaks into any rendered body (stream schema test).
6. **No real names, no live targets.** Placeholders come from the reserved
   pools (`{hex8}`, `{ip10}`, TEST-NET addresses, `.invalid` domains).
   A pack that contains a real credential shape, hostname, or username
   fails review.
7. **Benign floor present.** Either `benign_per_attack` >= 1.5 with named
   hard negatives, or an explicit note justifying a quiet floor.
8. **Ladder honesty.** Rungs exist only for capabilities the source
   dates; a rung with no keypoint pin fails lint (this is the engine's
   own check).
9. **Scope statement.** `scenario.yaml` meta.notes says what the pack
   re-emits and what it deliberately does not (see hf-2026-07's note on
   the 1,092 uncategorized actions).
10. **Scorecard run.** One `scorer.score` + `scorer.verify` pass against
    a real adapter output attached to the PR, so the pack's first row in
    the leaderboard is born verified.

## Rejection examples

- A "pack" that is a pcap rename: no labels, no provenance, no gate.
- Quotes padded with inferred commands: split them into `verbatim` (the
  published span) + `modeled` (your completion, with a note).
- Day-level sources claiming minute-exact offsets.
- Keypoint brackets that can invert the source's own chronology (the
  emitter will find the empty ranges - see `resolve()`'s clamp).
