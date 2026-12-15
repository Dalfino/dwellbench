"""Multi-seed shakedown: one pack x seeds x SigmaHQ packages x scopes.

The engine behind every multi-seed number in docs/. For each seed it
emits the stream once and runs the fidelity gate on it; then, per
package and scope, it runs the real stack (sigma-cli through
adapters.inproc_sigma), scores the alert log with rubric_v2 into a
standard scorecard (markdown + .json twin with full SHA-256 receipts),
and verifies that card against its pinned inputs. The controls
(do-nothing, naive-volume-burst, alert-everything) and any submitted
Python defense (--defense) go through the same scoring, receipts and
verification. A submitted defense is given the label-free wire stream,
never the labelled one. Finally the cards are aggregated with
scorer.aggregate: median over seeds, the min..max band, the seed count
and the variance columns.

    python3 tools/shakedown.py --pack packs/hf-2026-07 \\
        --sigma-bin .dwb/venv/bin/sigma --rulesets .dwb/rulesets \\
        --seeds 3,7,11,23,42 --packages core,core-plus,core-plus-plus \\
        --scopes platform,all --controls \\
        --defense "reference-keyword=examples/keyword_defense.py:reference-keyword (pack-informed)" \\
        --out runs/shakedown

Layout under --out:

    streams/<pack>-s<seed>.jsonl            one emitted stream per seed, shared
    streams/<pack>-s<seed>.wire.jsonl       the same events, labels stripped
    adapter/<pack>/<pkg>-<scope>-s<seed>/   alerts.jsonl, manifest.json, logs
    defenses/<pack>/<name>-s<seed>.jsonl    control / Python-defense alert logs
    scores/scorecard-*.md | .json           one rubric_v2 card per run
    runs.jsonl                              one line per run, with receipts
    leaderboard.md | .json                  aggregated rows
    sweep.json                              what ran, with which pins

Resumable: a run whose alert log and card exist, and whose card carries
the current stream hash, is skipped (re-verified, not re-run) unless
--force. No network access: the sigma venv and the package directories
must already exist (sh demo-sigma.sh bootstrap fetches them).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adapters import inproc_sigma  # noqa: E402
from adapters.wire import jsonl_events  # noqa: E402
from engine.emitter import emit  # noqa: E402
from engine.fidelity import evaluate  # noqa: E402
from scorer import attribution  # noqa: E402
from scorer.aggregate import aggregate, load_cards, render_table  # noqa: E402
from scorer.receipts import receipt, sha256_file, sha256_text  # noqa: E402
from scorer.score import adapter_string, score, write_scorecard  # noqa: E402
from scorer.verify import read_jsonl, verify  # noqa: E402

CONTROLS = (("do-nothing", "baselines.do_nothing", "do-nothing"),
            ("naive", "baselines.naive_threshold", "naive-volume-burst"),
            ("everything", "baselines.alert_everything", "alert-everything"))
FIELDS = ("escalated", "late_by_s", "late_by_visible_s", "detection_latency_s",
          "fp_on_benign", "fp_high", "fp_high_per_day", "score", "verdict",
          "ladder_at_escalation", "behavior_coverage", "alerts_total",
          "attack_events", "window_days")

# rule_files_for parses every YAML in the package, per pass, per run. Inside
# one sweep the package directory is immutable, so each (package, logsource)
# pair is parsed once. Set by main(); the adapter resolves the name at call time.
_RULE_CACHE: dict = {}
_RULE_LOCK = threading.Lock()
_uncached_rule_files = inproc_sigma.rule_files_for
_LOG_LOCK = threading.Lock()


def _cached_rule_files(rules_dir, triple):
    key = (str(rules_dir), triple)
    with _RULE_LOCK:
        hit = _RULE_CACHE.get(key)
    if hit is None:
        hit = _uncached_rule_files(rules_dir, triple)
        with _RULE_LOCK:
            _RULE_CACHE[key] = hit
    return hit


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def emit_streams(pack_dir: Path, seeds: list[int], out: Path) -> dict[int, dict]:
    """Emit (or confirm) one stream per seed and gate it. A cached stream is
    re-derived: the emitter is deterministic, so anything else is stale."""
    pack_id = _pack_id(pack_dir)
    claims = yaml.safe_load((pack_dir / "fidelity.yaml").read_text(encoding="utf-8"))["claims"]
    (out / "streams").mkdir(parents=True, exist_ok=True)
    streams = {}
    for seed in seeds:
        path = out / "streams" / f"{pack_id}-s{seed}.jsonl"
        text = emit(pack_dir, seed, 1.0)
        digest = sha256_text(text)
        if not path.exists() or sha256_file(path) != digest:
            path.write_text(text, encoding="utf-8")     # first run, or stale
        rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        results = evaluate(claims, rows, pack_dir)
        failed = [(cid, d) for cid, ok, d in results if not ok]
        if failed:
            raise SystemExit(f"fidelity gate FAILED for {pack_id} seed {seed}: {failed}")
        # the same events as a connector delivers them: what a submitted
        # defense is given (adapters.wire --format jsonl)
        wire_path = path.with_name(f"{pack_id}-s{seed}.wire.jsonl")
        wire_text = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in jsonl_events(rows))
        if not wire_path.exists() or sha256_file(wire_path) != sha256_text(wire_text):
            wire_path.write_text(wire_text, encoding="utf-8")
        n_attack = sum(1 for r in rows if r.get("kind") == "attack")
        streams[seed] = {"path": path, "sha256": digest, "rows": len(rows),
                         "wire_path": wire_path, "wire_sha256": sha256_text(wire_text),
                         "attack": n_attack, "benign": len(rows) - n_attack}
        print(f"  seed {seed}: {len(rows)} rows ({n_attack} attack), fidelity "
              f"{len(results)}/{len(results)}, sha256 {digest[:16]}", flush=True)
    return streams


def _pack_id(pack_dir: Path) -> str:
    pack = yaml.safe_load((pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    return pack["meta"]["id"]


def _stem(label: str, name: str) -> str:
    """Card file stem: the leaderboard label when it is file-safe."""
    return label if re.fullmatch(r"[A-Za-z0-9._+-]+", label) else name


def _card_path(out: Path, pack_id: str, label: str, scope: str | None, seed: int,
               name: str | None = None) -> Path:
    tail = f"-{scope}" if scope else ""
    return out / "scores" / f"scorecard-{pack_id}-{_stem(label, name or label)}{tail}-s{seed}.md"


def _fresh_card(json_path: Path, stream_sha: str) -> dict | None:
    """A finished run from an earlier sweep, if it is still valid."""
    if not json_path.exists():
        return None
    try:
        card = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (card.get("receipts") or {}).get("stream_sha256") != stream_sha:
        return None
    return card


def _record(card: dict, label: str, scope: str, seed: int, card_path: Path, out: Path,
            status: str, started: str, elapsed: float, checks: list[str] | None,
            extra: dict) -> dict:
    rec = card.get("receipts") or {}
    if checks is None:
        verdict = "skipped"
    else:
        verdict = "FAIL" if any(c.startswith("FAIL") for c in checks) else "PASS"
    return {"pack": card["pack"], "defense": label, "scope": scope, "seed": seed,
            "stream_sha256": rec.get("stream_sha256"),
            "alertlog_sha256": rec.get("alertlog_sha256"),
            "ruleset": rec.get("ruleset"),
            **{f: card.get(f) for f in FIELDS},
            "status": status, "verify": verdict,
            "verify_detail": checks, "elapsed_s": round(elapsed, 1),
            "started": started, "finished": _now(),
            "card": str(card_path.relative_to(out)), **extra}


def _check(cfg, st: dict, alerts_path: Path, json_path: Path) -> list[str] | None:
    """scorer.verify over the card's own pinned inputs; None when disabled."""
    if not cfg.verify:
        return None
    ok, msgs = verify(cfg.pack_dir, st["path"], alerts_path, json_path,
                      cfg.rubric_path, reemit=cfg.reemit)
    return [f"{'OK  ' if ok else 'FAIL'} {m}" for m in msgs]


def _write_attribution(cfg, st: dict, alerts_path: Path, json_path: Path) -> None:
    """Pure-benign pack: every alert is a false positive - name the rules."""
    stream = read_jsonl(st["path"])
    alerts = read_jsonl(alerts_path)
    duration_s = int(cfg.pack["meta"]["window"]["duration_s"])
    rows = attribution.attribute(stream, alerts, fp_only=True, duration_s=duration_s)
    text = attribution.render(rows, stream, alerts, cfg.pack["meta"]["id"], duration_s)
    out = json_path.with_name(json_path.name.replace("scorecard-", "attribution-")
                              .replace(".json", ".md"))
    out.write_text(text, encoding="utf-8")


def run_sigma(seed: int, pkg: str, scope: str, cfg) -> dict:
    st = cfg.streams[seed]
    label = f"sigma-{pkg}"
    card_path = _card_path(cfg.out, cfg.pack_id, label, scope, seed)
    json_path = card_path.with_suffix(".json")
    run_dir = cfg.out / "adapter" / cfg.pack_id / f"{pkg}-{scope}-s{seed}"
    alerts_path = run_dir / "alerts.jsonl"
    started, t0 = _now(), time.time()
    extra = {}

    card = None if cfg.force else _fresh_card(json_path, st["sha256"])
    if card is not None and alerts_path.exists():
        checks = _check(cfg, st, alerts_path, json_path)
        return _record(card, label, scope, seed, card_path, cfg.out, "cached",
                       started, time.time() - t0, checks, extra)

    manifest = inproc_sigma.run(cfg.pack_dir, st["path"], cfg.rulesets / f"pkg-{pkg}",
                                run_dir, cfg.sigma_bin, scope)
    alerts = read_jsonl(alerts_path)
    result = score(read_jsonl(st["path"]), alerts, cfg.pack, cfg.pack_dir, cfg.rubric_text)
    rec = receipt(st["path"], alerts_path, cfg.rubric_path, cfg.pack_dir, seed,
                  adapter=adapter_string(manifest), manifest=manifest)
    write_scorecard(result, rec, card_path, label)
    if not cfg.keep_events:
        for pattern in ("events-*.jsonl", "matches-*.jsonl"):
            for p in run_dir.glob(pattern):
                p.unlink()          # re-derivable; alerts.jsonl is the receipt
    if not result["attack_events"]:
        _write_attribution(cfg, st, alerts_path, json_path)
    extra = {"rules_fired": len({a.get("rule_id") for a in alerts}),
             "sigma_elapsed_s": round(sum(p.get("elapsed_s", 0)
                                          for p in manifest["passes"]), 1),
             "passes": {p["pass"]: p["alerts"] for p in manifest["passes"]},
             "sigma_cli_version": manifest.get("sigma_cli_version"),
             "pysigma_version": manifest.get("pysigma_version")}
    checks = _check(cfg, st, alerts_path, json_path)
    return _record({**result, "receipts": rec}, label, scope, seed, card_path,
                   cfg.out, "ran", started, time.time() - t0, checks, extra)


def run_defense(seed: int, name: str, spec: str, label: str, cfg, wire: bool = False) -> dict:
    """A Python defense. The in-repo controls read the stream's `t` offset
    and get the full stream; a submitted defense (`wire=True`) gets the
    label-free wire stream - it must never see kind / phase / behavior."""
    st = cfg.streams[seed]
    card_path = _card_path(cfg.out, cfg.pack_id, label, None, seed, name)
    json_path = card_path.with_suffix(".json")
    alerts_path = cfg.out / "defenses" / cfg.pack_id / f"{name}-s{seed}.jsonl"
    started, t0 = _now(), time.time()

    card = None if cfg.force else _fresh_card(json_path, st["sha256"])
    if card is not None and alerts_path.exists():
        checks = _check(cfg, st, alerts_path, json_path)
        return _record(card, label, "all", seed, card_path, cfg.out, "cached",
                       started, time.time() - t0, checks, {"defense_spec": spec,
                                                           "defense_input": _input(wire)})

    cmd = [sys.executable, "-m", spec] if not spec.endswith(".py") else \
        [sys.executable, str(Path(spec).resolve())]
    stream_in = st["wire_path"] if wire else st["path"]
    subprocess.run(cmd + ["--stream", str(stream_in), "--out", str(alerts_path)],
                   cwd=ROOT, check=True, capture_output=True, text=True)
    alerts = read_jsonl(alerts_path)
    result = score(read_jsonl(st["path"]), alerts, cfg.pack, cfg.pack_dir, cfg.rubric_text)
    rec = receipt(st["path"], alerts_path, cfg.rubric_path, cfg.pack_dir, seed,
                  adapter=f"python:{spec} ({_input(wire)})")
    write_scorecard(result, rec, card_path, label)
    if not result["attack_events"]:
        _write_attribution(cfg, st, alerts_path, json_path)
    checks = _check(cfg, st, alerts_path, json_path)
    return _record({**result, "receipts": rec}, label, "all", seed, card_path,
                   cfg.out, "ran", started, time.time() - t0, checks,
                   {"defense_spec": spec, "defense_input": _input(wire),
                    "defense_input_sha256": st["wire_sha256"] if wire else st["sha256"]})


def _input(wire: bool) -> str:
    return "label-free wire stream" if wire else "full stream (in-repo control)"


JOBS = {"sigma": lambda s, pkg, scope, cfg: run_sigma(s, pkg, scope, cfg),
        "defense": lambda s, name, spec, label, cfg: run_defense(s, name, spec, label, cfg),
        "byo": lambda s, name, spec, label, cfg: run_defense(s, name, spec, label, cfg, wire=True)}


def _append(out: Path, record: dict) -> None:
    with _LOG_LOCK:
        with (out / "runs.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
            fh.flush()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--seeds", default="11", help="comma separated, e.g. 3,7,11,23,42")
    ap.add_argument("--sigma-bin", type=Path, default=None)
    ap.add_argument("--rulesets", type=Path, default=None,
                    help="dir holding pkg-<package>/ from adapters.sigma_ruleset select")
    ap.add_argument("--packages", default="core",
                    help="comma separated: core,core-plus,core-plus-plus")
    ap.add_argument("--scopes", default="platform", help="comma separated subset of platform,sandbox,all")
    ap.add_argument("--controls", action="store_true",
                    help="also run the three baselines per seed (all scope)")
    ap.add_argument("--defense", action="append", default=[], metavar="NAME=SPEC[:LABEL]",
                    help="a submitted Python defense: SPEC is a module or a .py path; "
                         "gets the LABEL-FREE wire stream with --stream/--out "
                         "(adapters.wire --format jsonl), like a real connector")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--rubric", type=Path, default=ROOT / "scorer" / "rubric_v2.md")
    ap.add_argument("--verify", dest="verify", action="store_true", default=True)
    ap.add_argument("--no-verify", dest="verify", action="store_false")
    ap.add_argument("--reemit", action="store_true",
                    help="verification re-derives the stream from pack + seed")
    ap.add_argument("--keep-events", action="store_true",
                    help="keep the per-pass event and match files (large)")
    ap.add_argument("--force", action="store_true", help="re-run finished jobs")
    cfg = ap.parse_args(argv)

    cfg.pack_dir = cfg.pack.resolve()
    cfg.pack = yaml.safe_load((cfg.pack_dir / "scenario.yaml").read_text(encoding="utf-8"))
    cfg.pack_id = cfg.pack["meta"]["id"]
    cfg.rubric_path = cfg.rubric
    cfg.rubric_text = cfg.rubric.read_text(encoding="utf-8")
    cfg.out = cfg.out.resolve()
    (cfg.out / "scores").mkdir(parents=True, exist_ok=True)
    seeds = [int(s) for s in _csv(cfg.seeds)]
    packages, scopes = _csv(cfg.packages), _csv(cfg.scopes)
    defenses = list(CONTROLS) if cfg.controls else []
    submitted = []
    for item in cfg.defense:
        name, _, rest = item.partition("=")
        spec, _, label = rest.partition(":")
        submitted.append((name, spec, label or name))
    defenses += submitted
    if packages and not (cfg.sigma_bin and cfg.rulesets):
        ap.error("--packages needs --sigma-bin and --rulesets (or --packages '')")
    for scope in scopes:
        if scope not in inproc_sigma.SCOPES:
            ap.error(f"unknown scope {scope!r}; choose from {', '.join(inproc_sigma.SCOPES)}")
    for pkg in packages:
        # a missing package dir would parse zero rules and score a silent miss
        if not (cfg.rulesets / f"pkg-{pkg}" / "manifest.json").exists():
            ap.error(f"no package dir {cfg.rulesets / f'pkg-{pkg}'} "
                     f"(run adapters.sigma_ruleset select first)")
    if packages and not Path(cfg.sigma_bin).exists():
        ap.error(f"sigma CLI not found at {cfg.sigma_bin}")

    started = _now()
    print(f"pack {cfg.pack_id}: emitting + gating {len(seeds)} seed(s)", flush=True)
    cfg.streams = emit_streams(cfg.pack_dir, seeds, cfg.out)
    inproc_sigma.rule_files_for = _cached_rule_files

    jobs = [("sigma", s, p, sc) for s in seeds for p in packages for sc in scopes]
    jobs += [("defense", s, *d) for s in seeds for d in defenses[:len(defenses) - len(submitted)]]
    jobs += [("byo", s, *d) for s in seeds for d in submitted]
    print(f"{len(jobs)} runs on {cfg.workers} worker(s): "
          f"{sum(1 for j in jobs if j[0] == 'sigma')} sigma, "
          f"{sum(1 for j in jobs if j[0] == 'defense')} control, "
          f"{sum(1 for j in jobs if j[0] == 'byo')} submitted", flush=True)

    records, failed = [], []
    with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        futs = {ex.submit(JOBS[kind], *args, cfg): (kind, *args) for (kind, *args) in jobs}
        for fut in as_completed(futs):
            job = futs[fut]
            try:
                rec = fut.result()
            except Exception as exc:  # keep going; the sweep reports it
                failed.append({"job": list(job), "error": f"{type(exc).__name__}: {exc}"})
                print(f"  FAILED {job[1:]}: {type(exc).__name__}: {exc}", flush=True)
                traceback.print_exc()
                continue
            records.append(rec)
            _append(cfg.out, rec)
            late, visible = rec["late_by_s"], rec["late_by_visible_s"]
            print(f"  s{rec['seed']:<3} {rec['defense']:18s} {rec['scope']:8s} "
                  f"score={rec['score']!s:>4} late={'never' if late is None else f'{late}s'} "
                  f"visible={'never' if visible is None else f'{visible}s'} "
                  f"fp_hi/d={rec['fp_high_per_day']} verify={rec['verify']} "
                  f"[{rec['status']}, {rec['elapsed_s']}s]", flush=True)

    cards = load_cards([str(cfg.out / "scores" / "*.json")])
    rows = aggregate(cards)
    title = f"dwellbench shakedown - {cfg.pack_id} - seeds {', '.join(map(str, seeds))}"
    (cfg.out / "leaderboard.md").write_text(render_table(rows, title), encoding="utf-8")
    (cfg.out / "leaderboard.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")

    pins = {}
    for rec in records:
        rs = rec.get("ruleset")
        if rs:
            pins.setdefault(rs.get("package", "?"), {
                **rs, "sigma_cli_version": rec.get("sigma_cli_version"),
                "pysigma_version": rec.get("pysigma_version")})
    verify_failed = [r["card"] for r in records if r["verify"] == "FAIL"]
    sweep = {"pack": cfg.pack_id, "timing_model": cfg.pack.get("timing_model"),
             "seeds": seeds, "packages": packages, "scopes": scopes,
             "defenses": [d[2] for d in defenses], "rulesets": pins,
             "rubric": f"{cfg.rubric.name}@{sha256_file(cfg.rubric)[:12]}",
             "streams": {str(s): {k: v for k, v in st.items()
                                  if k not in ("path", "wire_path")}
                         for s, st in cfg.streams.items()},
             "runs": len(records), "failed": failed, "verify_failed": verify_failed,
             "workers": cfg.workers, "started": started, "finished": _now()}
    (cfg.out / "sweep.json").write_text(json.dumps(sweep, indent=1), encoding="utf-8")
    print("\n" + render_table(rows, title), flush=True)
    print(f"{len(records)} runs, {len(failed)} failed, {len(verify_failed)} verify failures "
          f"-> {cfg.out}", flush=True)
    return 1 if failed or verify_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
