"""Offline sensitivity analysis. Run with -s to print every panel and mask count."""
import json

import pytest

from scripts.analysis import audit_score_availability as analysis
from scripts.analysis.build_paper_tables import compute_paired_comparisons


@pytest.fixture(scope="module")
def panels():
    results = analysis.audit()
    print(json.dumps(results, indent=2, sort_keys=True))
    return results


def test_reproduce_historical_results(panels):
    data = panels["4.4"]
    archived = json.loads((analysis.V44 / "test_split_summary.json").read_text())["inference"]
    assert data["failure_as_zero"]["baseline"] == archived["non_inferiority_all10_f1"]
    assert data["scored_only"] == archived["non_inferiority_comp5_f1"]
    assert data["means_scored_separately"] == pytest.approx([0.103, 0.0535])
    h, r = data["scores"]["hybrid"], data["scores"]["rules"]
    assert {s for s in h if h[s] is None} == {"S20", "S24", "S25", "S26", "S27"}
    assert all(r[s] == 0 for s in h if h[s] is None)
    curve = data["failure_as_zero"]["by_loss"]
    assert [row["identical"] for row in curve] == [1, 3, 3, 1, 0, 0]
    assert [row["accepted"] for row in curve] == [1, 3, 3, 1, 0, 0]


def test_empty_control_depends_on_comparator(panels):
    data = panels["4.16"]
    rules = data["masked_full_vs_rules"]["by_loss"]
    full = data["masked_full_vs_full"]["by_loss"]
    assert sum(row["masks"] for row in rules) == 128
    assert all(row["accepted"] == row["masks"] for row in rules)
    assert [row["accepted"] for row in full] == [1, 0, 0, 0, 0, 0, 0, 0]
    empty = dict.fromkeys(data["scores"]["rules"])
    assert analysis.decision(empty, data["scores"]["rules"])["p_value"] == pytest.approx(1/5001)


@pytest.mark.parametrize("release,n_pairs,reason", [
    ("4.4", 5, "failed_or_incomplete"), ("4.5", 2, "not_run")
])
def test_current_tables_distinguish_failure_and_absent_rows(panels, release, n_pairs, reason):
    # Feed the normalized interface directly. No historical run artifacts are replayed.
    runs = {arm: [{"scenario": s, "vf1": v, "completed": v is not None}
                  for s, v in scores.items()]
            for arm, scores in panels[release]["scores"].items()}
    report, = compute_paired_comparisons(runs, reference_arm="hybrid", metrics=["vf1"])
    assert report["n_pairs"] == n_pairs
    assert report["n_excluded_pairs"] == (5 if release == "4.4" else 2)
    key = "arm_a_reason" if release == "4.4" else "arm_b_reason"
    assert all(row[key] == reason for row in report["excluded_scenarios"])
    if release == "4.4":
        assert report["mean_diff"] == pytest.approx(-0.004)


@pytest.mark.parametrize("change", [
    {"verified_f1": None}, {"verified_f1": -0.5}, {"verified_f1": True},
    {"verified_f1": float("nan")}, {"verified_f1": 1.01}, {"compat": False},
    {"run_contract": "other"}, {"status": "failed"},
])
def test_invalid_measurement_is_never_zero_filled(change):
    row = dict(group="a", scenario="s", run_id="unique", compat=True,
               run_contract="v", verified_f1=0.0)
    with pytest.raises(ValueError):
        analysis.read_panel([row | change], {"a": {"s"}}, "v")


def test_reject_ambiguous_or_missing_cells():
    row = dict(group="a", scenario="s", run_id="x", compat=True,
               run_contract="v", verified_f1=0.0)
    for rows in ([row], [row, row | {"run_id": "y"}], [row, row | {"scenario": "t"}]):
        with pytest.raises(ValueError):
            analysis.read_panel(rows, {"a": {"s", "t"}}, "v")
    with pytest.raises(ValueError):
        analysis.decision({"s": None}, {"s": None})


def test_scenario_means_alone_cannot_recover_the_trial_plan():
    # Synthetic fixture. S2 is absent in both arms. One of two S1 repeats fails.
    scored = {"scenario": "S1", "vf1": 0.6, "completed": True}
    failed = {"scenario": "S1", "vf1": None, "completed": False}
    runs = {"candidate": [scored, failed], "reference": [scored, scored]}
    report, = compute_paired_comparisons(runs, reference_arm="candidate", metrics=["vf1"])
    assert report["n_pairs"] == 1
    assert report["n_excluded_pairs"] == 0
    assert report["mean_diff"] == 0
    assert sum(r["completed"] for r in runs["candidate"]) == 1
