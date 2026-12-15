# xz-2024-03 - pack status: PUBLISHED (provenance pass done 2026-12-15)

What this pack is: the supply-chain campaign reconstructed as
*developer telemetry* (git, GitHub, mailing list, CI) over 881 days -
the long-horizon pack, and the second incident family (supply chain,
not agent intrusion).

## Provenance pass (2026-12-15)

- `engine.provenance --pack packs/xz-2024-03 --sources packs/xz-2024-03/sources`:
  **12 quotes checked, 12 found** against the plain-text snapshot of
  arXiv:2504.17473v1 (Table II timeline + Section II-C discovery).
- 12 of 14 attack behaviors are now `prov: verbatim` (quote-pinned);
  `infra-build-change` (the workflow edit) and `disc-ossfuzz-abort`
  stay `modeled`.
- **Correction**: the oss-fuzz abort is NOT published in the paper
  (0 hits) - it comes from the public disclosure. The pack status and
  scenario notes previously mis-attributed it to the paper; fixed.
- **Correction**: the impact ladder was reordered to the paper's
  published chronology - near-discovery (Valgrind issues, 2024-03-04)
  precedes the 5.6.1 distro-reach release (2024-03-09), then disclosure
  (2024-03-28). The old order was a pack-design error the fidelity
  gate caught at seed 5.
- Discovery keypoints are pinned to the published dates: 5.6.0
  (2024-02-24), valgrind (2024-03-04), 5.6.1 (2024-03-09), disclosure
  (2024-03-28).
- Emitter hardening: `engine.emitter` now clamps ladder first
  appearances into ladder order (strict inversions only, ties legal) -
  the generic fix for the seed-5 inversion.

## Verified

- fidelity gate: `python tools/fidelity_gate.py --packs xz-2024-03
  --seeds 1-42` - 42/42 streams, every claim held.
- provenance: 12/12 quotes found in the snapshot (fetch the paper into
  `packs/xz-2024-03/sources/xz_paper.txt` to re-check; snapshots are
  not shipped).

## Not done yet

- first scored rows: this pack is BYO-defense-only by design
  (contributor analytics), so the first scored rows come through
  `tools/submit.py` / the Action, not the Sigma adapter
- timing variants
