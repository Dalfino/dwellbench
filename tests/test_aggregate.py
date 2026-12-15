"""Aggregation: per-seed scorecards -> one leaderboard row with a band."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from baselines import do_nothing, naive_threshold  # noqa: E402
from engine.emitter import emit  # noqa: E402
from leaderboard.build import build  # noqa: E402
from scorer import score as score_mod  # noqa: E402
from scorer.aggregate import (  # noqa: E402
    aggregate, cell, fmt_late, group_key, load_cards, render_table, spread,
)

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packs" / "hf-2026-07"


def _card(seed, **fields):
    base = {"pack": "hf-2026-07", "seed": seed, "label": None, "adapter": "-",
            "escalated": True, "late_by_visible_s": None, "detection_latency_s": 0,
            "verdict": "caught late", "fp_on_benign": 280, "fp_high": 280,
            "behavior_coverage": 0.01, "escalation_rule": "Rule One",
            "receipts": {"pack": "hf-2026-07", "scope": "all",
                         "stream_sha256": f"s{seed}", "alertlog_sha256": f"a{seed}"}}
    base.update(fields)
    return base


# the published core / all rows: seeds 3, 7, 11, 23, 42 (docs/M3_SIGMA_SHAKEDOWN.md)
CORE = [_card(3, label="sigma-core", late_by_s=7982, fp_high_per_day=64.14, score=40),
        _card(7, label="sigma-core", late_by_s=7058, fp_high_per_day=56.79, score=40),
        _card(11, label="sigma-core", late_by_s=8120, fp_high_per_day=62.36, score=40),
        _card(23, label="sigma-core", late_by_s=7529, fp_high_per_day=59.91, score=40),
        _card(42, label="sigma-core", late_by_s=6947, fp_high_per_day=56.79, score=40)]
NAIVE = [_card(3, label="naive", late_by_s=31884, fp_high_per_day=2.2, score=41),
         _card(7, label="naive", late_by_s=19313, fp_high_per_day=1.3, score=63),
         _card(11, label="naive", late_by_s=10998, fp_high_per_day=1.6, score=61),
         _card(23, label="naive", late_by_s=12900, fp_high_per_day=2.67, score=53),
         _card(42, label="naive", late_by_s=3354, fp_high_per_day=1.6, score=72,
               verdict="caught fast, deployable")]


def test_median_band_and_n_over_seeds():
    (row,) = aggregate(CORE, label="sigma-core")
    assert (row["pack"], row["defense"], row["scope"]) == ("hf-2026-07", "sigma-core", "all")
    assert row["n"] == 5 and row["seeds"] == [3, 7, 11, 23, 42]
    assert row["escalated"] == 5 and row["verdict"] == "caught late"
    late = row["late_by_s"]
    assert (late["median"], late["min"], late["max"]) == (7529, 6947, 8120)
    fp = row["fp_high_per_day"]
    assert (fp["median"], fp["min"], fp["max"]) == (59.91, 56.79, 64.14)
    # a score that never moves reports no band and a zero spread
    assert row["score"] == {"median": 40, "min": 40, "max": 40, "n": 5}
    assert spread(row["score"], str) == "0" and cell(row["score"], str) == "40"


def test_visible_clock_is_never_when_no_seed_had_a_clean_signal():
    (row,) = aggregate(CORE, label="sigma-core")
    assert row["late_by_visible_s"] == {"median": None, "min": None, "max": None, "n": 0}
    assert cell(row["late_by_visible_s"], fmt_late) == "never"
    assert spread(row["late_by_visible_s"], fmt_late) == "-"


def test_wide_band_is_disclosed_not_averaged_away():
    (row,) = aggregate(NAIVE, label="naive")
    late = row["late_by_s"]
    assert late["median"] == 12900                 # 3354, 10998, 12900, 19313, 31884
    assert spread(late, fmt_late) == fmt_late(31884 - 3354)
    assert cell(late, fmt_late) == f"{fmt_late(12900)} [{fmt_late(3354)} - {fmt_late(31884)}]"
    assert cell(row["score"], str) == "61 [41 - 72]"
    assert spread(row["score"], str) == "31"
    assert row["verdict"] == "caught late"        # modal, 4 of 5 seeds
    assert row["verdicts"] == {"caught late": 4, "caught fast, deployable": 1}


def test_partial_escalation_counts_both_sides():
    cards = [_card(1, escalated=False, late_by_s=None, score=0, verdict="missed"),
             _card(2, late_by_s=100, score=50), _card(3, late_by_s=300, score=50)]
    (row,) = aggregate(cards, label="flaky")
    assert row["escalated"] == 2 and row["n"] == 3
    assert row["late_by_s"]["n"] == 2 and row["late_by_s"]["median"] == 200
    assert row["verdict"] == "caught late"        # 2 of 3 seeds escalated


def test_rows_split_by_pack_scope_and_label():
    cards = [_card(1), _card(2, receipts={"scope": "platform", "stream_sha256": "x"}),
             _card(3, label="other"), _card(4, pack="openai-2026-07")]
    rows = aggregate(cards, label=None)
    assert len(rows) == 4
    keys = {(r["pack"], r["defense"], r["scope"]) for r in rows}
    assert keys == {("hf-2026-07", "?", "all"), ("hf-2026-07", "?", "platform"),
                    ("hf-2026-07", "other", "all"), ("openai-2026-07", "?", "all")}


def test_defense_label_fallbacks():
    assert group_key(_card(1, label="naive"))[1] == "naive"
    assert group_key(_card(1, adapter="sigma-core@97a340da scope=all"))[1] == \
        "sigma-core@97a340da scope=all"
    assert group_key({**_card(1), "_stem": "scorecard-do-nothing"})[1] == "scorecard-do-nothing"
    assert group_key(_card(1, label="ignored"), label="override")[1] == "override"


def test_render_shows_the_variance_columns():
    rows = aggregate(CORE + NAIVE)
    assert sorted((r["defense"], r["n"]) for r in rows) == [("naive", 5), ("sigma-core", 5)]
    table = render_table(rows, "T")
    assert "| late spread | score spread |" in table
    assert table.count("5 (3, 7, 11, 23, 42)") == 2
    assert "59.91 [56.79 - 64.14]" in table
    assert "[41 - 72]" in table and "| 31 |" in table


def test_score_writer_and_leaderboard_end_to_end(tmp_path):
    """scorer.score writes cards; the index aggregates them with receipts."""
    stream = tmp_path / "stream.jsonl"
    alerts = tmp_path / "alerts.jsonl"
    for seed in (11, 23):
        stream.write_text(emit(PACK, seed=seed, speed=1.0), encoding="utf-8")
        do_nothing.main(["--stream", str(stream), "--out", str(alerts)])
        score_mod.main(["--pack", str(PACK), "--stream", str(stream),
                        "--alerts", str(alerts), "--seed", str(seed),
                        "--label", "do-nothing",
                        "--out", str(tmp_path / f"scorecard-do-nothing-s{seed}.md")])
        naive_threshold.main(["--stream", str(stream), "--out", str(alerts)])
        score_mod.main(["--pack", str(PACK), "--stream", str(stream),
                        "--alerts", str(alerts), "--seed", str(seed),
                        "--label", "naive-volume-burst",
                        "--out", str(tmp_path / f"scorecard-naive-s{seed}.md")])
    cards = load_cards([str(tmp_path / "scorecard-*.json")])
    assert len(cards) == 4
    assert all(c["receipts"]["stream_sha256"] for c in cards)
    out = tmp_path / "index.md"
    assert build(tmp_path, out, "dwellbench leaderboard") == 0
    text = out.read_text(encoding="utf-8")
    assert "| do-nothing | all | 2 (11, 23) | 0/2 | never | never | 0 | 0 | missed | - | 0 |" in text
    assert "naive-volume-burst" in text
    assert json.loads((tmp_path / "scorecard-do-nothing-s11.json").read_text())["label"] == "do-nothing"


def test_fmt_late():
    # 7529 s = 2 h 5 min 29 s; 7500 s drops the zero seconds
    assert fmt_late(None) == "never" and fmt_late(7529) == "2h05m29s" and fmt_late(7500) == "2h05m"


def test_empty_input_is_an_empty_leaderboard():
    assert aggregate([]) == []
    with pytest.raises(SystemExit):
        score_mod.main(["--pack"])          # argparse, not a traceback deeper in
