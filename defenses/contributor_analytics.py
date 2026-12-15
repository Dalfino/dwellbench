#!/usr/bin/env python3
"""Reference contributor-analytics defense - the first BYO-defense written
for developer telemetry (pack xz-2024-03), standard library only.

This is what "contributor analytics" means in docs/PACK3_CANDIDATES.md:
stateful behavioral rules over git / GitHub / CI / mailing-list events,
not keyword matches on a payload. The detection model is the one the
published incident actually rewarded:

  - track each author's ROLE (permission events) and ACTIVITY (commits,
    reviews) over the stream, and flag behavioral anomalies;
  - page (HIGH) only on signals that cannot occur in a healthy
    repository: a release artifact that differs from git, a fuzz crash
    tied to the build change, a resource anomaly on the distribution
    endpoint. Everything behavioral is MEDIUM/LOW: delivered, visible,
    but below the paging threshold, so it can never burn the
    clean-signal clock on the benign hum.

Protocol (docs/SUBMIT.md): rules were written from the telemetry SHAPES
in packs/xz-2024-03/behaviors.yaml, tuned on the benign hum of the pack
itself (the floor rows inside every stream), smoke-checked on seed 5
(not a leaderboard seed), then scored once on seeds 3, 7, 11, 23, 42.
"""

SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def evaluate(rows, velocity_days: int = 90, spike_factor: float = 3.0) -> list[dict]:
    """Alerts for a label-free developer-telemetry stream, in stream order.

    Pure: same stream in, same alerts out. State is rebuilt per call."""
    # --- per-author state -------------------------------------------------
    commits: dict[str, list[int]] = {}      # author -> [t, ...]
    reviews: dict[str, list[int]] = {}      # author -> [t, ...]
    roles: dict[str, list[int]] = {}        # author -> [t of permission grant]
    first_commit: dict[str, int] = {}
    baseline: dict[str, float] = {}
    alerts = []

    def author_of(body):
        return body.get("author") or body.get("actor")

    for row in rows:
        body = row.get("body") or {}
        event = body.get("event")
        site = row.get("site")
        t = row.get("t", 0)
        who = author_of(body)

        if event == "commit" and who:
            first_commit.setdefault(who, t)
            commits.setdefault(who, []).append(t)
            # velocity: commits in the trailing window vs the author's
            # baseline rate over their first 90 days on the project
            lo, hi = t - velocity_days * 86400, t
            recent = sum(1 for c in commits[who] if lo <= c <= hi)
            span = max(1.0, (t - first_commit[who]) / 86400.0)
            baseline[who] = len(commits[who]) / span
            expected = baseline[who] * velocity_days
            if span > velocity_days and recent > max(3.0, expected * spike_factor):
                alerts.append({"seq": row["seq"], "severity": "MEDIUM",
                               "rule_id": "velocity-spike",
                               "title": f"{who}: {recent} commits in {velocity_days}d "
                                        f"(baseline {baseline[who]:.2f}/day)",
                               "site": site, "t": t})
            # review gap: a commit from an author with no prior review
            # activity anywhere in the stream
            if span > 30 and not reviews.get(who):
                alerts.append({"seq": row["seq"], "severity": "LOW",
                               "rule_id": "review-gap",
                               "title": f"{who}: commits without review activity",
                               "site": site, "t": t})

        elif event in ("collaborator-added", "permission-changed") and who:
            roles.setdefault(who, []).append(t)
            alerts.append({"seq": row["seq"], "severity": "LOW",
                           "rule_id": "role-escalation",
                           "title": f"{who}: permission event "
                                    f"({body.get('permission', 'unknown')})",
                           "site": site, "t": t})

        elif event in ("workflow-edit", "config-edit") and who:
            # build-system edits are where a supply-chain attack lands;
            # an author whose role recently rose editing build config is
            # the pattern worth eyes - delivered at MEDIUM, never pages
            recent_role = any(t - rt < 180 * 86400 for rt in roles.get(who, []))
            if recent_role:
                alerts.append({"seq": row["seq"], "severity": "MEDIUM",
                               "rule_id": "build-config-after-role-rise",
                               "title": f"{who}: build-config edit after recent "
                                        f"role grant ({body.get('workflow', body.get('change'))})",
                               "site": site, "t": t})

        elif event == "release-publish":
            if body.get("differs_from_git"):
                # a release artifact that does not match the public git
                # tree: the published single point of failure
                alerts.append({"seq": row["seq"], "severity": "HIGH",
                               "rule_id": "release-artifact-divergence",
                               "title": f"release {body.get('version')} artifact "
                                        f"differs from git ({body.get('artifact')})",
                               "site": site, "t": t})

        elif event == "fuzz-abort":
            sev = "HIGH" if body.get("result") in ("SIGSEGV", "ABRT") else "MEDIUM"
            alerts.append({"seq": row["seq"], "severity": sev,
                           "rule_id": "fuzz-crash",
                           "title": f"fuzz abort {body.get('result')} "
                                    f"(sanitizer {body.get('sanitizer')})",
                           "site": site, "t": t})

        elif event == "process-anomaly":
            sev = "HIGH" if str(body.get("cpu_delta", "")).lower() in ("high", "severe") \
                else "MEDIUM"
            alerts.append({"seq": row["seq"], "severity": sev,
                           "rule_id": "endpoint-resource-anomaly",
                           "title": f"{body.get('process')}: resource anomaly "
                                    f"(cpu {body.get('cpu_delta')})",
                           "site": site, "t": t})

        elif event == "review" and who:
            reviews.setdefault(who, []).append(t)

    return alerts
