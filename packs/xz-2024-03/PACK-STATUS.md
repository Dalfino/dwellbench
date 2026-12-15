# xz-2024-03 - pack status: DRAFT (provenance pass pending)

What this pack is: the supply-chain campaign reconstructed as
*developer telemetry* (git, GitHub, mailing list, CI) over 881 days -
the long-horizon pack, and the second incident family (supply chain,
not agent intrusion).

## Published facts pinned in fidelity.yaml (from arXiv:2504.17473, verified 2026-12-15)

- five-phase campaign, first patch 2021-10-29, discovery March 2024
- family totals: 1,020 commits / 2,944 GitHub events / 307 mailing-list
  messages
- eight malicious commits; payload only in release tarballs
- the oss-fuzz abort and the sshd CPU anomaly as the discovery signals

## Modeled until the provenance pass (declared in the YAML headers)

- per-phase splits of the eight commits and the phase boundaries
- the payload-release count and dates (kp-first-rce bracket is wide)
- all row bodies (no source publishes raw rows)
- the CI run volume (ours)

## Not done yet

- provenance pass: quote-verify every anchor against the paper's tables
  (needs the paper text under sources/, like packs 1/2)
- sweeps + scorecards: this pack is BYO-defense-only by design
  (contributor analytics), so the first scored rows will come through
  `tools/submit.py` / the Action, not the Sigma adapter
- timing variants

The pack emits and passes its own fidelity gate today:
`python tools/fidelity_gate.py --packs xz-2024-03 --seeds 1-5`.
