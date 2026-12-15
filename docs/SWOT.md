# SWOT - dwellbench's position (2026-12-15)

Grounded in the shipped receipts: 210 verified scorecards over three
packs and three timing variants, the reference defense's 99/76, the
benign floor's 59.9-117.4 HIGH+ pages per day, the offline verifier, and
the landscape in `docs/RESEARCH_LANDSCAPE.md`.

## Strengths

- **A receipts chain nobody else ships.** Stream, alert log, rubric,
  ruleset commit and per-pass manifest are all hash-pinned; 210 cards
  re-verify offline with one command and no network
  (`tools/verify_published.py`). Most benchmarks make you trust the
  authors; this one makes re-derivation cheaper than doubt.
- **Determinism as a first-class property.** The emitter is
  byte-stable: re-emitting pack 2's five streams today reproduced every
  pinned stream hash (`4d4b32d6…`, `72c8581f…`, `0162d645…`). Fidelity
  gates per seed, a golden-stream test, and a 42-seed CI workflow hold
  the line.
- **It prices what the institutions skip.** The AsiaCCS '24 analysis of
  MITRE's evaluations names the missing meters - false-positive volume,
  response time, raw data - and those are precisely the scorecard's
  clocks, plus the benign floor that makes noise measurable at all.
- **Honest limits are a feature, not a leak.** The README, SUBMIT and
  THREAT_MODEL docs declare what the bench cannot prove (self-run cards
  can't prove no label peeking; rubric_v2 ignores alert volume; auditd
  file-watch records missing; seven stream logsources with no SigmaHQ
  pass). Declared limits survive scrutiny; undeclared ones don't.
- **Grounded fiction.** Both packs are anchored to published sources
  with verified quotes (93 at the current pin), and the two source
  posts' timelines agree with the pack windows - the July 2026 agent
  intrusion is the story of the year, and the bench replays it.

## Weaknesses

- **Scale.** OpTC ships 17.4 billion events; pack 1 ships 49,566 rows.
  Reconstructed and compressed is the design - but a skeptic can call
  the packs "a diorama". The counter is the fidelity gate and the
  anchor discipline, and it needs to be made loudly.
- **One incident family.** Both packs reconstruct the same July 2026
  campaign from two viewpoints. Until pack 3 (a different report, a
  different platform) exists, generalization claims rest on n=1
  incidents - pack 2's role as a held-out generalization proof is
  therefore weaker than it looks (same attacker, same month).
- **Public seeds.** The leaderboard seeds (3, 7, 11, 23, 42) are in the
  repo, so a submission can be tuned on exactly the rows it is scored
  on. Declared, but still a hole until maintainer-run/salted seeds land.
- **rubric_v2 is blind to volume.** The reference defense scores 99
  while paging ~23,000 times per seed - the scorecard's own worked
  example proves the rubric under-prices analyst load. rubric_v3 is
  designed but not built.
- **Bus factor and breadth.** One maintainer, one adapter (SigmaHQ via
  sigma-cli), Linux-flavored telemetry, no Windows event log or macOS
  pack yet, and one open question pinned as a strict xfail (the mongo
  allow-list rule's list handling) that needs a decision and possibly
  a re-score.
- **Adoption surface.** "Bring your defense" currently means Python
  plus a webhook. A pure-config (Sigma-native or YAML) submission path
  doesn't exist yet, which narrows the funnel to people who write code.

## Opportunities

- **The narrative window is open now.** The July 2026 disclosures made
  "agent-speed intrusion" mainstream; the two source posts explicitly
  call for better detection escalation. Publishing the leaderboard while
  the story is hot rides a wave the bench did not have to create.
- **The named-meters citation.** Launching with "the three things MITRE
  doesn't measure" (peer-reviewed) as the thesis gives media and
  maintainers a one-sentence hook backed by a paper.
- **CI-native adoption.** The new `fidelity.yml` gate and badge make
  "dwellbench-clean" a green check a detection repo can wear - the same
  dynamics that made linters spread.
- **Ecosystem glue.** Sigma-native ingestion already exists via the pin;
  Deception/honeypot telemetry (honeynet, awesome-deception lists) is a
  natural third pack source; HF's dataset ecosystem is a distribution
  channel for the packs.
- **Institution-building moves are cheap.** Salted seeds, a submission
  API, a factsheet with the three-clocks graphic, and a "confess your
  late_by" tag all cost days, not months, and each converts credibility
  into participation.

## Threats

- **A bigger replay bench ships first.** The niche is one strong paper
  away from being crowded. The moat is the receipts chain and the
  fidelity gate - both are hard to retrofit - but visibility compounds
  faster than rigor.
- **SigmaHQ drift.** Rule churn upstream can silently change every
  number. Mitigated (pin + manifests + re-verify), but each upstream
  bump means re-running the sweeps - hours of compute and a versioned
  changelog.
- **Source decay.** The packs quote two web posts; if either is edited
  or taken down, provenance must re-verify against snapshots. The
  snapshot hashes are pinned, which protects the claim but not the
  traffic.
- **Reputation risk from the reference defense's 99.** Without the
  framing ("an upper bound for a defender who read the report; rubric
  blind spots documented"), the 99/76 numbers can be quoted as hype.
  The docs carry the framing; every share must carry it too.
- **Gaming and graders.** Once a leaderboard exists, someone will
  optimize the metric instead of the outcome (volume dumps into
  sub-HIGH severities, coverage stuffing on cheap behaviors). rubric_v3
  and maintainer-run seeds are the response; until then the leaderboard
  must say what it does not price.
- **Safety misread.** The packs reconstruct attacker behavior. They
  ship no exploit code and target nothing real, but a screenshot out of
  context can be misrepresented. SECURITY.md and THREAT_MODEL.md exist
  to be linked, not buried.

## Strategy lines (SO / WO / ST / WT)

- **SO:** launch v0.3.0-alpha now with the AsiaCCS citation as the
  thesis and the badge in the README; publish the leaderboard while the
  agent-intrusion story is current.
- **WO:** build pack 3 from a *different* published incident and
  platform before claiming generalization; make maintainer-run seeds
  the condition for accepting third-party cards.
- **ST:** every external share links the honest-limits section and the
  threat model; keep the reference defense's disclosure attached to its
  number wherever it appears.
- **WT:** freeze the receipts format (rubric_v2, card schema, journal
  keys) so future rubric changes are new columns, never edited rows -
  the archive's value is that old numbers stay checkable forever.
