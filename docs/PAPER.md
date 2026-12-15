# Paper sketch: "dwellbench - a receipted replay benchmark for
# machine-speed intrusion detection"

Working notes for a short paper (Workshop on Security Benchmarking /
JOSS-style or a SOC-detection venue). Not submitted anywhere; this is
the writing skeleton so the experiment section can be assembled from
existing artifacts without re-running anything.

## Title candidates

1. "Pricing the Bill: Receipted Replay Benchmarks for Machine-Speed
   Intrusion Detection"
2. "dwellbench: Verifiable Detection Scorecards for Replayed
   Agent-Speed Intrusions"
3. "Late_by: Benchmarking Detection Latency with False-Positive
   Accounting on Reconstructed Intrusion Telemetry"

## Abstract sketch (150 words)

Detection research lacks a benchmark that measures what operators
actually feel: how late the first correct escalation fires, and what
paging noise it cost. Existing evaluations either score vendors on
closed raw data (MITRE Engenuity), release one-shot research corpora
(DARPA TC/OpTC), or reduce detection to static classification
(Kaggle-style IDS datasets). The AsiaCCS '24 re-analysis of MITRE's
evaluations names the missing meters: false-positive alarm volume,
response time, and raw data. We present dwellbench, a replay wind
tunnel that (1) reconstructs the telemetry of published intrusions -
including the July 2026 agent-speed campaign disclosed by OpenAI and
Hugging Face - as deterministic, label-free wire streams gated by
fidelity claims; (2) scores real detection stacks on three clocks
(escalation latency, visible latency, coverage) while pricing benign
noise per day and - in rubric_v3 - pages per escalation; and (3) pins
every published number to a SHA-256 receipt chain re-verifiable
offline in one command, without re-running any defense. We publish
210 scorecards over three packs and three timing variants, an open
conformance spec, and a GitHub Action that makes receipted scoring a
CI check for any defense repo.

## Sections

1. **Introduction** - the three missing meters; the agent-speed
   intrusion as the motivating incident class; why receipts matter
   (reproducibility crises in IDS evaluation: the 1999 DARPA lesson).
2. **Design** - pack format + fidelity claims + provenance discipline;
   the wire contract and the label-leak lint; receiver-authoritative
   clocks and the signed intake; the receipt chain and one-command
   offline verification; rubric_v2 gates; rubric_v3 volume pricing as
   an additive view (the freeze rule: new columns, never edited rows).
3. **The bench in numbers** - 4 packs (2 intrusion reconstructions, 1
   developer-telemetry reconstruction, 1 benign floor), 5 seeds, 3
   SigmaHQ packages x 2 scopes, 6 timing variants, 210 verified cards
   + 30 agent-provisioned runs + 2 H2 held-out cards; the 105-quote
   provenance pass across the three reconstructions (12/12 verified
   for pack 3 against arXiv:2504.17473, including two corrections the
   gate forced); the 42-seed fidelity CI gate.
4. **Findings from the published cards** (all from
   docs/META-ANALYSIS.md, docs/AGENT_ADOPTION.md, docs/HELDOUT.md,
   docs/PACK3_FIRST_ROWS.md): out-of-the-box SigmaHQ escalates 1-7
   hours after first RCE at 60-117 HIGH+ benign pages/day; the
   ordering of defenses is invariant under timing-variant cadences
   (now also on pack 3, whose 881-day cadence makes contributor
   analytics timing-robust by construction); the quality/noise
   frontier's upper-left corner is empty for public rules; volume
   pricing narrows the pack-informed reference's 99 to 84 while
   leaving its rank first; a pack-2 reference at 97 pages per
   escalation shows high-signal detection is achievable. NEW - the
   mirror test: real rules from Sigma, Elastic and Splunk, adapted
   with declared mappings and preserved severities, score 0-71 with
   0-2.3% coverage and 0.0 fp/day across both intrusion packs - the
   industry's suites are precise but blind to agent-intrusion
   telemetry, and all three score zero on the pack whose telemetry is
   proxy/HTTP+container. NEW - the first H2 cards (salt-derived seeds
   revealed after the run): contributor-analytics 84/84/84 on pack 3
   and the pack-informed reference 99/98/99 on pack 1, matching their
   tuned means - held-out seeds reproduce tuned-seed ranks so far.
5. **Threats to validity** - declared, not buried: reconstruction vs
   capture (timing models), public seeds (tuning risk), out-of-the-box
   rules (not tuned deployments), rubric blindness to attacker-row
   sub-HIGH volume, n=1 incident family.
6. **Related work** - MITRE Engenuity + the AsiaCCS critique; DARPA
   TC/OpTC/E5; 1999 DARPA IDS eval and its criticisms; purple-team
   continuous validation (PTEF, OpenAEV); detection-as-code ecosystems
   (Sigma, CISA rules).
7. **The SPEC-v1 proposal** - conformance ladder as the standardization
   path; invitation to second implementations.
8. **Artifacts** - repo, release archive, verification command,
   action.yml, leaderboard data (all hash-pinned).

## Figures (already generated)

- `docs/assets/meta-lateby.png` (latency distributions)
- `docs/assets/meta-frontier.png` (noise/quality frontier)
- `docs/assets/meta-v3-shift.png` (volume pricing effect)
- `docs/assets/benign-noise-heatmap.png` (the benign floor's anatomy)
- `docs/assets/agent-adoption-matrix.png` (the mirror test: suite x
  pack-family scores and coverage; the openai-2026-07 column is zero by
  family, not by rule quality)

## Experiments to add before submission

1. A tuned-rules row: take sigma-core-plus and suppress the top-k
   noisy rules on the floor pack, show score_v2/v3 trajectories
   (quantifies "tuning buys what").
2. Cross-adapter parity: run the same events through a second engine
   (e.g. an ECS/Elastic passthrough) to show pack portability.
3. Sensitivity of late_by to the timing model, computed over more
   variants than the three shipped (pack 3 done: median 84 on all four
   cadences; the dense packs remain the interesting case).
4. H2 ladder population: weekly salted cards per defense hash, building
   a longitudinal rank-stability record; H3 needs an operator the
   submitter does not control.

## Venue notes

- Security Measurement / workshop tracks value the receipts-first
  angle; JOSS values the artifact review. Keep the paper under 8 pages
  and let the archive carry the weight - every claim in section 4 is
  one command away from re-verification, which is the paper's real
  thesis.
