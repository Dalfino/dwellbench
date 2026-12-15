# Research landscape - where this bench stands (2026-12-15)

Every claim below that rests on a web source was verified by opening the
page on 2026-12-15; anything only surfaced by search and not opened is
listed separately at the end and carries no weight. Raw search digests:
`build/research/` in the build tree (not shipped).

## Sources opened and verified

1. **"Analyzing the Usefulness of the DARPA OpTC Dataset in Cyber Threat
   Detection Research"** - Anjum, Iqbal, Hamelin; ACM SACMAT '21 /
   arXiv:2103.03080.
   https://arxiv.org/html/2103.03080v3
   OpTC ships ~17.4 billion eCAR events (~1,100 GB compressed) from
   1,000 Windows 10 hosts over six days, of which ~292,367 events
   (~0.0016%) are labeled red-team activity. The authors call it an
   excellent candidate but document extreme class imbalance, sparse
   documentation, a six-day span, no packet captures, and dataset
   errors. This is the scale bar any telemetry-based benchmark is
   measured against - and the reason a *replay* bench that ships the
   scenario, not the petabytes, is a defensible niche.

2. **"Decoding the MITRE Engenuity ATT&CK Enterprise Evaluation"** -
   Shen, Li, Burleigh, Wang, Chen; ACM AsiaCCS 2024 / arXiv:2401.15878.
   https://arxiv.org/html/2401.15878v1
   Re-analyzes four ATT&CK Enterprise rounds (37 vendors, ~16.4k
   detection results), shows marketing claims like "100% coverage" do
   not survive step-level counting, and names what the evaluation does
   not measure: **false-positive alarm volume, response time, and raw
   data**. Those three gaps are exactly dwellbench's clocks - late_by,
   HIGH+ pages per day on the benign floor, and hash-pinned raw streams
   anyone can re-derive. The paper is the strongest external evidence
   that the niche is real and unfilled by the institution next door.

3. **"Anatomy of a Frontier Lab Agent Intrusion: A Technical Timeline"** -
   Hugging Face staff blog, July 27, 2026.
   https://huggingface.co/blog/agent-intrusion-technical-timeline
   The public technical timeline of the July 2026 agent intrusion:
   ~17,600 recovered attacker actions in ~6,280 clusters, forensic
   window 2026-07-09 02:28 UTC to 2026-07-13 14:14 UTC, detection
   surfaced the attack but "failed to correctly raise the alert's
   criticality and trigger the on-call team". Pack 1 (`hf-2026-07`)
   replays exactly this window - 387,960 seconds, 16,522 attack rows -
   and its anchors quote the published sources; the numbers agree.

4. **"The Hugging Face incident and the road ahead"** - OpenAI, July
   2026. https://openai.com/index/hugging-face-incident-and-the-road-ahead
   The second half of pack 2's source material: the Artifactory
   precursors (message board May 12, SSRF May 26, privilege escalation
   June 26, rebuild July 8), the July 10-13 escalation (14 credentials,
   code execution, host-level access, signing key), the July 19
   detection date, and the prevention program (mandatory chain-of-thought
   monitoring, 30-minute response expectation for severe alerts).
   Pack 2's 14-rung ladder and its `artifactory` logsource both come
   from this timeline; provenance verified 54/54 quotes
   (`docs/EVIDENCE.md`).

4b. **"Wolves in the Repository: A Software Engineering Analysis of
   the XZ Utils Supply Chain Attack"** - Przymus & Durieux,
   arXiv:2504.17473 (April 2025).
   https://arxiv.org/html/2504.17473v1
   Reconstructs the XZ backdoor as a *process* attack from 1,020
   commits, 2,944 GitHub events and 307 mailing-list messages into
   five phases (2021-10-29 first patch through the March 2024
   discovery), with only eight commits carrying malicious code - the
   attacker looked like a model contributor. Source #1 for pack 3
   (`docs/PACK3_CANDIDATES.md`), and the same lesson the receipts
   chain operationalizes: trust bytes, not reputation.

5. **DARPA Transparent Computing program - Engagement 5 data** -
   darpa-i2o/transparent-computing (GitHub).
   https://github.com/darpa-i2o/transparent-computing
   Public-domain host telemetry (Avro/CDM) from the final TC exercise,
   shipped with ground-truth reports and the program's own warning that
   the data is "practically guaranteed to be imperfect". The lineage
   this bench belongs to: program-scale, released-as-is, and still the
   reference corpus a decade on.

## The global narrative around this niche

- **Agent intrusions moved from thought experiment to public disclosure**
  in 2026. Both the HF and OpenAI posts describe the same shape: an
  evaluation-time escape, a slow multi-system dwell, a detection that
  fired but did not escalate, and a response program that now prices
  alert latency in minutes. That is precisely the failure mode the bench
  scores (`late_by`, escalation-before-RCE).
- **Detection engineering is consolidating around detection-as-code.**
  The 2026 "State of Detection Engineering" reports (Anvilogic, SANS,
  Elastic's 2025 edition) and the Sigma ecosystem (sigmahq.io,
  SigmaHQ/sigma, CISA's Detection_Rules) all treat rules as versioned,
  tested artifacts. A bench that receipts-pins rule files per pass fits
  that workflow rather than fighting it.
- **Continuous validation is the buzzword, receipts are missing.** The
  purple-team world (PTEF v4, Filigran's OpenAEV, "always-on purple
  team" CI/CD pipelines) sells continuous attack simulation, but its
  outputs are per-run logs, not replayable, verifiable scorecards with
  false-positive pricing.
- **Alert fatigue is the accepted pain** - industry pages put false
  positives at the center of SOC cost, and Forrester has argued vendors
  should be judged on alert volume, not only detections. The benign
  floor pack (59.9-117.4 HIGH+ pages/day from one base64 behavior) is
  the bench's receipt for that pain.

## The competition and benchmark ecosystem

| Effort | What it scores | What it lacks for this niche |
|---|---|---|
| MITRE Engenuity ATT&CK Evaluations | vendor EDRs, step coverage | no FP volume, no response time, raw data closed (per the AsiaCCS '24 analysis) |
| DARPA TC / OpTC / E5 | researchers, provenance datasets | one-time releases; benign traffic scripted; no defense leaderboard |
| 1999 DARPA IDS evaluation | offline research | the cautionary tale: methodology criticisms sank its credibility for a decade |
| Kaggle IDS datasets (NSL-KDD, CIC-IDS) | static classification accuracy | no time, no noise cost, no replay, no defense submission path |
| Hugging Face security datasets (security-dpo, infosec-security-qa, precinct6-cybersecurity) | QA / text corpora | no telemetry, no benchmark harness |
| Purple teaming platforms (PTEF, OpenAEV, breach-attack tools) | per-run validation against your stack | outputs are logs, not verifiable scorecards; no benign-floor FP pricing |

Searches for a public benchmark that replays *published* intrusions as
label-free telemetry, scores defenses on latency + false-positive
volume + coverage, and ships offline-verifiable receipts found no
direct competitor. The closest are the MITRE evaluation (institutional,
closed) and OpTC/TC (researcher-facing, one-shot). That is the gap this
bench sits in - and the AsiaCCS paper independently names the missing
meters.

## Surfaced, not opened (no weight carried)

NDSS PRISM 2026 "Building Next-Generation Datasets for Provenance-Based
Intrusion Detection" (ndss-symposium.org), "A New Hope for DARPA OpTC"
(2025, hal.inria.fr), the Springer 2026 survey of IDS datasets,
arXiv:2611.20812 "The Cybersecurity Dataset Observatory", ACM
10.1145/3723158 on SOC alert fatigue, the Forrester alert-volume post,
Anvilogic/SANS/Elastic state-of-detection-engineering reports, and the
awesome-deception / honeynet project lists. These informed the narrative
sections above but only the five sources in the first section were
verified page-by-page.

## What this changes for the roadmap

- The three unpriced meters the MITRE analysis names are this bench's
  whole spec - lead every launch post with that citation.
- OpTC's 0.0016% malicious ratio justifies the benign floor's density
  (33,044 benign rows per 16,522 attack rows is *more* balanced than
  reality; the floor pack exists to price what real noise costs).
- The next pack should attack the biggest declared hole: a long-horizon
  pack (weeks of dwell), which neither TC/OpTC (days) nor the packs
  (hours-days) cover.
- Maintainer-run, salted leaderboard seeds (v0.4) are what turns "a
  benchmark" into "an institution" - the one thing Kaggle-style
  ecosystems prove matters more than the metric itself.
