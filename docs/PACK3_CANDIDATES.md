# Pack 3 candidate study (2026-12-15)

The SWOT's sharpest weakness: both packs reconstruct the same July
2026 agent campaign - generalization rests on n=1 incident family.
This study picks pack 3 against the pack discipline
(`docs/PACK_CHECKLIST.md`): event-level published timeline, quotable
facts (URL + access date per anchor), reconstructable benign traffic,
a logsource map the adapters can carry, safety (no exploit code), and
community relevance.

## Candidate A - xz-2024-03: the supply-chain backdoor as developer telemetry (recommended)

**Source (opened and verified):** "Wolves in the Repository: A Software
Engineering Analysis of the XZ Utils Supply Chain Attack" - Przymus &
Durieux, arXiv:2504.17473 (April 2025). The paper reconstructs a
five-phase attack (P1-P5, first patch proposal 2021-10-29 through the
March 2024 discovery via anomalous sshd CPU) from 1,020 commits,
2,944 GitHub events and 307 mailing-list messages, and counts eight
malicious commits. Corroborating timelines exist (CCDCOE cyberlaw
wiki, Wikipedia, Akamai/Datadog write-ups).

- **The pack**: the July 2026 packs replay EDR-ish telemetry; this one
  replays *developer telemetry* - commit events, CI runs, release
  artifact builds, mailing-list traffic - with the malicious-rung rows
  being the backdoor-carrying merge/release events and the build
  anomaly, never the payload itself (safety: the pack ships timeline
  observations, no code).
- **Benign floor**: the project's ordinary activity - hundreds of
  commits, CI green runs, dependency bumps, translation updates. The
  paper's own finding (the attacker was a *model contributor*) is what
  makes the floor honest: the noise is genuinely normal work.
- **Machinery needed**: new logsource families (`git`, `build`,
  `mlist`) with an emitter each; pack 1 already carries a `gh` family
  with SigmaHQ coverage, so GitHub-audit rows reuse existing adapter
  passes. SigmaHQ coverage for git/build logsources is thin - and that
  is the strategic point: pack 3 is where the **non-Sigma defense
  ecosystem** gets exercised (contributor-analytics defenses via
  `tools/submit.py` and the GitHub Action), the path the SPEC's
  conformance ladder anticipates.
- **Why it wins**: different incident family (supply chain vs agent
  intrusion), different platform (repo/CI vs cloud worker), a verified
  event-level source with quantified phases, huge community resonance,
  and a rarity claim no one else can make: *nobody replays
  supply-chain intrusions as label-free developer telemetry*.

## Candidate B - a CISA IR-engagement pack (hold for pack 4)

**Source (surfaced, not opened - cisa.gov returned 403 to the fetch):
AA25-266A "Lessons Learned from an Incident Response Engagement".**
The genre is ideal - IR advisories ship timelines, TTPs, detection
opportunities and ATT&CK mappings - but the machinery bill is high: a
Windows telemetry family (4688 process creation, PowerShell 4104,
Sysmon) does not exist in the emitters yet, and advisory detail
granularity varies. Do the Windows transcode first; this becomes pack
4 with one of the StopRansomware advisories as its source.

## Candidate C - a 2026 CI/CD incident compilation

**Sources (surfaced, not opened):** boostsecurity.io's April-May 2026
supply-chain timeline, Sygnia's Q4 2025 report, GitLab's pipeline
incident notes. Multiple small incidents could form one
"campaign-of-campaigns" pack - attractive, but timelines in
compilations are secondhand; the provenance discipline (first-source
quotes only) would make this a reconstruction of reconstructions.
Weaker anchors than A; keep as a fallback.

## Decision

Build **pack 3 = `xz-2024-03`** on candidate A: scenario with the five
phases as the ladder, anchors quoted from the arXiv paper's timeline
(P1 2021-10-29 first patch; P4 release-tarball injections; P5
2024-02 discovery window with the oss-fuzz abort and the sshd CPU
anomaly; 8 malicious commits as attack-run facts), a `git`/`build`/
`mlist` emitter trio, a benign floor from the project's ordinary
activity, and scoring opened to non-Sigma defenses (the pack-informed
reference defense becomes a contribution-pattern watcher). Estimated
effort: one focused build session for emitters + scenario, one for
provenance + sweeps, mirroring the pack-2 build.

Also filed from this study: the verified XZ paper belongs in
`docs/RESEARCH_LANDSCAPE.md` as source #6 (it operationalizes the same
lesson the receipts chain does - trust bytes, not reputation).
