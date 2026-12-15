# dwellbench launch post (DRAFT - never publish without the owner's go)

Working title: **We replayed a 4.5-day AI-agent intrusion at machine
speed. Out-of-the-box Sigma caught the payload, missed the platform, and
paged 62 times a day.**

## TL;DR

- dwellbench replays reconstructed telemetry of a documented July 2026
  agent intrusion - 16,522 attack + 33,044 benign events, true rate,
  every keypoint pinned to the published timeline - and scores how late
  the first correct escalation fired and what noise it cost.
- First measured row (medians over 5 seeds): SigmaHQ's core package
  (1,373 rules, stable/test, high/critical) through `sigma match`
  escalates **2h 05m** after the attacker's first command - via exactly
  one generic shell-keyword rule - while paging **60 HIGH+ false alarms
  per day**. Score: 40/100. Adding the medium/experimental tiers makes
  it faster (1h 56m) and twice as noisy (117/day): 34/100.
- The cloud-side half of the intrusion (IMDS reads, service-account
  token theft, cluster enumeration, STS identity replay) has **zero**
  SigmaHQ coverage at any selectivity level. We verified that against
  the full rules checkout, not just the package. In platform scope the
  only out-of-the-box matches are the CI hard negatives firing on
  benign syncs.
- **No rule that fires is a clean signal** - every detection rule also
  fired on the benign floor, so the clean-signal clock never starts.
- The uncomfortable control: a ~40-line volume-burst rule ships in the
  repo and outscores the rule packages on our rubric (61 vs 34-42)
  because it pages 1.6 times a day, not 60. Specificity is not a
  nice-to-have.
- Everything is receipt-pinned: emit, detect, score, verify -
  `python -m scorer.verify` recomputes any scorecard from its hashes.

## The three numbers we lead with

1. **late_by** - first HIGH+ alert on an attacker event, minus first RCE
   (minute 93 in the published timeline).
2. **fp_high_per_day** - HIGH+ pages on the benign floor per day. A
   defense that pages 62/day is not a defense anyone carries.
3. **late_by_visible** - the same clock counting only rules that never
   fired on the benign floor: how long until a human who tunes noise
   actually hears the real one.

## What we are NOT claiming

- Not "Sigma is bad" - the packages encode detection knowledge, but a
  rules-only stack with no event identity, no asset context and no
  baselining is exactly what this bench measures.
- Not "we simulated everything" - 93/93 attack quotes verified against
  the source text; the rest is modeled in the published format and every
  stream row carries its provenance (`verbatim`/`modeled`/`synthetic`).
- Not a leaderboard of vendors - open stacks, receipts, re-runnable.

## Structure

1. Hook: the published intrusion took 4.5 days to contain; the question
   is when YOUR stack would have paged you. Nobody can answer that, so
   we built the bench that can.
2. The bench: pack -> emitter -> defense -> scorer -> receipts. One
   command offline (`sh demo.sh`), one command real-stack
   (`sh demo-sigma.sh`).
3. The table (5 seeds, medians): core / core-plus / core-plus-plus /
   naive / do-nothing, with late_by, visible, fp/day, score.
4. The platform-scope zero: table of TTPs vs SigmaHQ coverage at any
   level.
5. The mirror test: we stopped waiting for adopters and brought the
   industry's own rules to the bench - real Sigma, Elastic and Splunk
   detections adapted with declared mappings, scored under the same
   protocol. Result: precise but blind (0.0 fp/day, 0-2.3% coverage,
   all three score zero on the proxy/HTTP+container pack). Your rules
   will be treated the same honest way.
6. The k8s hard negatives: seven benign CI behaviors that fire named
   SigmaHQ rules on every sync - the benign floor is load-bearing.
7. Rubric: why specificity gates the score, why visible differs from
   raw, what the verdict strings mean.
8. Limits: reconstructed (not captured), auditd file-watch PATH/AVC
   missing, seven stream logsources with no SigmaHQ pass (counted, never
   dropped), rubric_v2 blind to alert volume, and a self-run card cannot
   prove the defense never saw labels. All declared in the README.
   Held-out tuning risk is now priced separately: the H2 rung derives
   seeds from an operator salt and publishes them only on the card.
9. Call to action: bring your stack via webhook or log-sink; publish
   your late_by; the fidelity gate is the contract. First two H2 cards
   are up (84/84/84 and 99/98/99) - your defense hash gets its own
   weekly salted slot.

## Assets

- `docs/M3_SIGMA_SHAKEDOWN.md` - the full table with seeds and receipts.
- `docs/EVIDENCE.md` - reproduction commands + hashes.
- Graphics to make: three-clocks diagram; coverage heatmap (TTPs x rules).
