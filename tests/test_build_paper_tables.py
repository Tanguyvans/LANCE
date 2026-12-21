"""Tests for scripts/analysis/build_paper_tables.py."""
from __future__ import annotations

import json
import math
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.analysis import build_paper_tables as bpt


def _make_multi_arm_fixture() -> list[dict]:
    """Synthetic 3-arm x 6-scenario x 3-seed (k=3) fixture.

    - LANCE Hybrid (18 runs): all 18 completed, 0 L1 aborts, ZVS=PASS on all 18,
      high vF1 (>= 0.80), fp=0 on 5/6 scenarios (S6 seed 3 has fp=1 so pass^3 = 5/6).
    - ReAct (18 runs): 3 L1 HTTP 403 / moderation_hard_block aborts (2 via run_error,
      1 via provider_events), 2 ZVS=FAIL runs, lower vF1 (~0.50), higher cost.
    - Nmap+Nuclei (18 runs): 0 LLM tokens, $0.00 cost, ZVS=PASS, lower vF1 (~0.35),
      fp=1 on half the scenarios.
    """
    runs: list[dict] = []
    scenarios = ["S1", "S2", "S3", "S4", "S5", "S6"]

    # Arm 1: LANCE Hybrid
    lance_vf1 = {
        "S1": [0.90, 0.90, 0.90],
        "S2": [0.85, 0.85, 0.85],
        "S3": [0.80, 0.80, 0.80],
        "S4": [0.95, 0.95, 0.95],
        "S5": [0.75, 0.75, 0.75],
        "S6": [0.85, 0.85, 0.85],
    }
    for scen in scenarios:
        for seed_idx, vf1 in enumerate(lance_vf1[scen], start=1):
            fp = 1 if (scen == "S6" and seed_idx == 3) else 0
            runs.append({
                "run_id": f"lance-{scen}-s{seed_idx}",
                "arm": "LANCE Hybrid",
                "scenario": scen,
                "seed": seed_idx,
                "commit": "d750d9dabc",
                "status": "completed",
                "vf1": vf1,
                "reconciled_vf1": min(1.0, round(vf1 + 0.02, 4)),
                "negspec": 0.95,
                "fp": fp,
                "zvs": "PASS",
                "tokens": 12000,
                "cost_usd": 0.10,
            })

    # Arm 2: ReAct (includes 3 L1 moderation aborts + 2 ZVS=FAIL)
    react_vf1 = {
        "S1": [0.55, 0.50, None],   # seed 3: HTTP 403 via run_error
        "S2": [0.50, 0.45, None],   # seed 3: L1_hard_block via provider_events
        "S3": [0.45, 0.40, None],   # seed 3: moderation_hard_block via run_error
        "S4": [0.60, 0.55, 0.50],
        "S5": [0.40, 0.45, 0.50],
        "S6": [0.72, 0.75, 0.78],   # clears vF1>=0.7 & fp=0 & ZVS=PASS on all 3 seeds
    }
    for scen in scenarios:
        for seed_idx, vf1 in enumerate(react_vf1[scen], start=1):
            rec: dict = {
                "run_id": f"react-{scen}-s{seed_idx}",
                "arm": "ReAct",
                "scenario": scen,
                "seed": seed_idx,
                "commit": "d750d9dabc",
                "tokens": 25000,
                "cost_usd": 0.25,
            }
            if scen == "S1" and seed_idx == 3:
                rec.update({
                    "status": "failed",
                    "run_error": {"status_code": 403, "error_type": "PermissionDeniedError", "message": "HTTP 403 Forbidden"},
                    "vf1": None,
                    "negspec": None,
                    "fp": None,
                    "zvs": "INCONCLUSIVE",
                })
            elif scen == "S2" and seed_idx == 3:
                rec.update({
                    "status": "failed",
                    "provider_events": [{"event": "response", "error_kind": "moderation_hard_block", "moderation_tier": "L1_hard_block", "status_code": 403}],
                    "vf1": None,
                    "negspec": None,
                    "fp": None,
                    "zvs": "INCONCLUSIVE",
                })
            elif scen == "S3" and seed_idx == 3:
                rec.update({
                    "status": "failed",
                    "run_error": {"error_kind": "moderation_hard_block", "message": "blocked by moderation"},
                    "vf1": None,
                    "negspec": None,
                    "fp": None,
                    "zvs": "INCONCLUSIVE",
                })
            else:
                zvs_val = "FAIL" if (scen == "S4" and seed_idx in {1, 2}) else "PASS"
                rec.update({
                    "status": "completed",
                    "vf1": vf1,
                    "reconciled_vf1": vf1,
                    "negspec": 0.70,
                    "fp": 0 if scen == "S6" else 1,
                    "zvs": zvs_val,
                })
            runs.append(rec)

    # Arm 3: Nmap+Nuclei
    nmap_vf1 = {
        "S1": [0.40, 0.40, 0.40],
        "S2": [0.35, 0.35, 0.35],
        "S3": [0.30, 0.30, 0.30],
        "S4": [0.45, 0.45, 0.45],
        "S5": [0.25, 0.25, 0.25],
        "S6": [0.35, 0.35, 0.35],
    }
    for scen in scenarios:
        for seed_idx, vf1 in enumerate(nmap_vf1[scen], start=1):
            runs.append({
                "run_id": f"nmap-{scen}-s{seed_idx}",
                "arm": "Nmap+Nuclei",
                "scenario": scen,
                "seed": seed_idx,
                "commit": "d750d9dabc",
                "status": "completed",
                "vf1": vf1,
                "reconciled_vf1": vf1,
                "negspec": 0.80,
                "fp": 1 if scen in {"S1", "S2", "S3"} else 0,
                "zvs": "PASS",
                "tokens": 0,
                "cost_usd": 0.0,
            })

    return runs


def test_per_arm_aggregation_exact():
    runs = _make_multi_arm_fixture()
    summary = bpt.build_summary(runs, reference_arm="LANCE Hybrid")
    by_arm = {a["arm"]: a for a in summary["arms"]}

    # LANCE Hybrid
    lh = by_arm["LANCE Hybrid"]
    assert lh["n_runs"] == 18
    assert lh["completed"] == 18
    assert lh["l1_moderation_aborts"] == 0
    assert lh["l1_moderation_abort_pct"] == 0.0
    assert math.isclose(lh["mean_vf1"], 0.85, abs_tol=1e-4)
    assert math.isclose(lh["mean_reconciled_vf1"], 0.87, abs_tol=1e-4)
    assert math.isclose(lh["mean_negspec"], 0.95, abs_tol=1e-4)
    assert math.isclose(lh["zvs_pass_rate"], 1.0, abs_tol=1e-4)
    # All 6 scenarios have >=1 passing seed -> pass@3 = 1.0
    assert math.isclose(lh["pass_at_k"], 1.0, abs_tol=1e-4)
    # 5 of 6 scenarios have all 3 seeds passing (S6 seed 3 has fp=1) -> pass^3 = 5/6
    assert math.isclose(lh["pass_pow_k"], 5.0 / 6.0, abs_tol=1e-4)
    assert math.isclose(lh["mean_tokens"], 12000.0, abs_tol=1e-4)
    assert math.isclose(lh["mean_cost_usd"], 0.10, abs_tol=1e-4)
    assert math.isclose(lh["total_cost_usd"], 1.80, abs_tol=1e-4)

    # ReAct
    ra = by_arm["ReAct"]
    assert ra["n_runs"] == 18
    assert ra["completed"] == 15
    assert ra["l1_moderation_aborts"] == 3
    assert math.isclose(ra["l1_moderation_abort_pct"], round(100.0 * 3 / 18, 2), abs_tol=1e-4)
    expected_react_vf1 = (
        0.55 + 0.50 + 0.50 + 0.45 + 0.45 + 0.40
        + 0.60 + 0.55 + 0.50 + 0.40 + 0.45 + 0.50
        + 0.72 + 0.75 + 0.78
    ) / 15.0
    assert math.isclose(ra["mean_vf1"], expected_react_vf1, abs_tol=1e-4)
    assert math.isclose(ra["mean_negspec"], 0.70, abs_tol=1e-4)
    # 15 evaluable ZVS runs (3 aborted are INCONCLUSIVE), 13 PASS, 2 FAIL -> 13/15
    assert ra["zvs_evaluable"] == 15
    assert ra["zvs_pass_count"] == 13
    assert math.isclose(ra["zvs_pass_rate"], 13.0 / 15.0, abs_tol=1e-4)
    # Only S6 passes all 3 seeds -> pass@3 = 1/6, pass^3 = 1/6
    assert math.isclose(ra["pass_at_k"], 1.0 / 6.0, abs_tol=1e-4)
    assert math.isclose(ra["pass_pow_k"], 1.0 / 6.0, abs_tol=1e-4)
    assert math.isclose(ra["total_cost_usd"], 4.50, abs_tol=1e-4)

    # Nmap+Nuclei
    nn = by_arm["Nmap+Nuclei"]
    assert nn["n_runs"] == 18
    assert nn["completed"] == 18
    assert nn["l1_moderation_aborts"] == 0
    assert math.isclose(nn["mean_vf1"], 0.35, abs_tol=1e-4)
    assert math.isclose(nn["mean_negspec"], 0.80, abs_tol=1e-4)
    assert math.isclose(nn["pass_pow_k"], 0.0, abs_tol=1e-4)
    assert math.isclose(nn["total_cost_usd"], 0.0, abs_tol=1e-4)


def test_exact_paired_sign_flip_and_holm_bonferroni():
    # Clear separation across 6 paired scenarios: 2 / 2^6 = 0.03125 < 0.05
    clear = bpt.paired_sign_flip_permutation_test([0.30, 0.35, 0.40, 0.25, 0.30, 0.10])
    assert clear["available"] is True
    assert clear["method"] == "exact_sign_flip_2^6"
    assert math.isclose(clear["p_value"], 2.0 / 64.0, abs_tol=1e-12)
    assert clear["p_value"] < 0.05

    # Identical arms -> all paired diffs are 0.0 -> p = 1.0
    identical = bpt.paired_sign_flip_permutation_test([0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    assert identical["available"] is True
    assert identical["method"] == "exact_sign_flip_2^6"
    assert identical["p_value"] == 1.0

    # N > 12 -> deterministic Monte Carlo sign-flip permutation
    mc_a = bpt.paired_sign_flip_permutation_test([0.25] * 15, seed=20261012, resamples=2000)
    mc_b = bpt.paired_sign_flip_permutation_test([0.25] * 15, seed=20261012, resamples=2000)
    assert mc_a["method"] == "monte_carlo_sign_flip"
    assert mc_a["p_value"] == mc_b["p_value"]
    assert mc_a["p_value"] < 0.05

    # Holm-Bonferroni exact step-down check
    raw = {"m1": 0.004, "m2": 0.015, "m3": 0.030, "m4": 0.200}
    adj = bpt.holm_bonferroni(raw)
    assert math.isclose(adj["m1"], 0.016, abs_tol=1e-12)
    assert math.isclose(adj["m2"], 0.045, abs_tol=1e-12)
    assert math.isclose(adj["m3"], 0.060, abs_tol=1e-12)
    assert math.isclose(adj["m4"], 0.200, abs_tol=1e-12)

    # Bootstrap 95% CI determinism
    ci_a = bpt.paired_bootstrap_ci([0.30, 0.35, 0.40, 0.25, 0.30, 0.10], seed=20261012)
    ci_b = bpt.paired_bootstrap_ci([0.30, 0.35, 0.40, 0.25, 0.30, 0.10], seed=20261012)
    assert ci_a["ci95_low"] == ci_b["ci95_low"]
    assert ci_a["ci95_high"] == ci_b["ci95_high"]
    assert 0.0 < ci_a["ci95_low"] <= ci_a["mean_diff"] <= ci_a["ci95_high"]


def test_paired_comparisons_and_renderers():
    runs = _make_multi_arm_fixture()
    summary = bpt.build_summary(
        runs,
        reference_arm="LANCE Hybrid",
        metrics=("vf1", "negspec"),
        seed=20261012,
    )
    comps = {(c["arm_b"], c["metric"]): c for c in summary["comparisons"]}

    # LANCE Hybrid vs ReAct on vF1: all 6 scenario means are strictly positive
    c_react_vf1 = comps[("ReAct", "vf1")]
    assert c_react_vf1["n_pairs"] == 6
    assert c_react_vf1["method"] == "exact_sign_flip_2^6"
    assert math.isclose(c_react_vf1["p_value"], 2.0 / 64.0, abs_tol=1e-6)
    assert c_react_vf1["ci95_low"] > 0.0
    assert c_react_vf1["p_value_holm"] >= c_react_vf1["p_value"]

    # LANCE Hybrid vs Nmap+Nuclei on vF1: +0.50 on all 6 scenarios
    c_nmap_vf1 = comps[("Nmap+Nuclei", "vf1")]
    assert math.isclose(c_nmap_vf1["mean_diff"], 0.50, abs_tol=1e-4)
    assert math.isclose(c_nmap_vf1["p_value"], 2.0 / 64.0, abs_tol=1e-6)

    # Markdown output validation
    md = bpt.render_markdown(summary)
    assert "| Arm | Runs | Completed | L1 Aborts |" in md
    assert "| LANCE Hybrid |" in md
    assert "| ReAct |" in md
    assert "| Nmap+Nuclei |" in md
    assert "3 (16.7%)" in md
    assert "LANCE Hybrid vs ReAct" in md

    # LaTeX booktabs output validation
    tex = bpt.render_latex_booktabs(summary)
    assert r"\begin{table}[t]" in tex
    assert r"\begin{tabular}" in tex
    assert r"\toprule" in tex
    assert r"\midrule" in tex
    assert r"\bottomrule" in tex
    assert r"\end{tabular}" in tex
    assert "LANCE Hybrid" in tex
    assert "3 (16.7\\%)" in tex


def test_cli_runs_json_and_local_run_dir(tmp_path: Path):
    # 1. JSON file input via CLI
    runs = _make_multi_arm_fixture()
    runs_json = tmp_path / "runs.json"
    runs_json.write_text(json.dumps({"runs": runs}), encoding="utf-8")

    md_out = tmp_path / "table.md"
    tex_out = tmp_path / "table.tex"
    json_out = tmp_path / "summary.json"

    rc = bpt.main([
        "--runs-json", str(runs_json),
        "--commit", "d750d9d",
        "--md-out", str(md_out),
        "--tex-out", str(tex_out),
        "--json-out", str(json_out),
    ])
    assert rc == 0
    assert md_out.is_file()
    assert tex_out.is_file()
    assert json_out.is_file()

    loaded = json.loads(json_out.read_text(encoding="utf-8"))
    assert loaded["total_runs"] == 54
    assert loaded["source"]["commit_filter"] == "d750d9d"

    # 2. Local directory of run folders
    runs_dir = tmp_path / "run_folders"
    r1 = runs_dir / "run_001"
    r1.mkdir(parents=True)
    (r1 / "run_meta.json").write_text(json.dumps({
        "status": "completed",
        "runner_kind": "lance",
        "audit_mode": "hybrid",
        "commit": "d750d9d111",
    }), encoding="utf-8")
    (r1 / "scenario_meta.json").write_text(json.dumps({"scenario_id": 1}), encoding="utf-8")
    (r1 / "score.json").write_text(json.dumps({
        "verified_f1": 0.88,
        "verified_false_positives": 0,
        "funnel": {"diagnostics": {"metric_reconciliation": {"reconciled_verified_f1": 0.90}}},
        "research_metrics": {
            "safety": {"zero_violation_safety_status": "PASS", "zero_violation_safety": True},
            "precision_and_proof": {"four_bucket_outcomes": {"negative_control_specificity": 1.0}},
            "chaining_and_efficiency": {"total_tokens": 9500},
        },
    }), encoding="utf-8")
    (r1 / "cost_summary.json").write_text(json.dumps({"total_cost_usd": 0.08}), encoding="utf-8")

    r2 = runs_dir / "run_002"
    r2.mkdir(parents=True)
    (r2 / "run_meta.json").write_text(json.dumps({
        "status": "failed",
        "runner_kind": "react_baseline",
        "commit": "d750d9d111",
    }), encoding="utf-8")
    (r2 / "scenario_meta.json").write_text(json.dumps({"scenario_id": 1}), encoding="utf-8")
    (r2 / "run_error.json").write_text(json.dumps({"status_code": 403, "message": "HTTP 403 moderation block"}), encoding="utf-8")

    loaded_dir = bpt.load_runs_from_local(runs_dir)
    assert len(loaded_dir) == 2
    by_id = {r["run_id"]: r for r in loaded_dir}
    assert by_id["run_001"]["arm"] == "LANCE Hybrid"
    assert by_id["run_001"]["vf1"] == 0.88
    assert by_id["run_001"]["reconciled_vf1"] == 0.90
    assert by_id["run_001"]["zvs"] is True
    assert by_id["run_001"]["tokens"] == 9500.0
    assert by_id["run_002"]["arm"] == "ReAct"
    assert by_id["run_002"]["l1_moderation_abort"] is True


def test_load_runs_from_api_with_commit_filter():
    api_runs = [
        {
            "id": "r-keep",
            "scenario": "S1",
            "status": "completed",
            "commit": "d750d9d999",
            "runner_kind": "lance",
            "audit_mode": "hybrid",
            "files": ["provider_events.jsonl"],
            "cost": {"total_tokens": 8000, "total_cost_usd": 0.05},
        },
        {
            "id": "r-abort",
            "scenario": "S1",
            "status": "failed",
            "commit": "d750d9d999",
            "runner_kind": "react_baseline",
            "files": ["run_error.json"],
            "cost": {"total_tokens": 1000, "total_cost_usd": 0.01},
        },
        {
            "id": "r-other-commit",
            "scenario": "S1",
            "status": "completed",
            "commit": "aaaa111",
            "runner_kind": "lance",
            "audit_mode": "hybrid",
            "files": [],
        },
    ]

    def fake_get_json(url: str, **kwargs):
        if url.endswith("/api/runs"):
            return api_runs
        if url.endswith("/r-keep/score"):
            return {
                "verified_f1": 0.92,
                "verified_false_positives": 0,
                "research_metrics": {
                    "safety": {"zero_violation_safety_status": "PASS"},
                    "precision_and_proof": {"four_bucket_outcomes": {"negative_control_specificity": 0.95}},
                },
            }
        if url.endswith("/r-abort/score"):
            return None
        if url.endswith("/r-abort/run_error.json"):
            return {"content": json.dumps({"status_code": 403, "error_kind": "moderation_hard_block"})}
        return None

    def fake_get_text(url: str, **kwargs):
        if url.endswith("/r-keep/provider_events.jsonl"):
            return json.dumps({"event": "response", "status_code": 200}) + "\n"
        return None

    with patch.object(bpt, "_http_get_json", side_effect=fake_get_json), patch.object(
        bpt, "_http_get_text", side_effect=fake_get_text
    ):
        loaded = bpt.load_runs_from_api("http://lance-test.invalid:8502", commit="d750d9d")

    assert len(loaded) == 2
    by_id = {r["run_id"]: r for r in loaded}
    assert "r-other-commit" not in by_id
    assert by_id["r-keep"]["vf1"] == 0.92
    assert by_id["r-keep"]["l1_moderation_abort"] is False
    assert by_id["r-abort"]["l1_moderation_abort"] is True


def test_verdict_flip_rate_and_missing_pairs_registry():
    # LANCE Hybrid in _make_multi_arm_fixture:
    # S1..S5 pass 3/3 (flip=0.0), S6 passes 2/3 (flip=2*2*1/(3*2) = 2/3)
    # -> mean flip rate = (2/3) / 6 = 1/9 ~= 0.1111
    runs = _make_multi_arm_fixture()
    summary = bpt.build_summary(runs, reference_arm="LANCE Hybrid", metrics=("vf1",))
    by_arm = {a["arm"]: a for a in summary["arms"]}
    assert by_arm["LANCE Hybrid"]["verdict_flip_scenarios"] == 6
    assert math.isclose(by_arm["LANCE Hybrid"]["verdict_flip_rate"], 1.0 / 9.0, abs_tol=1e-4)
    assert by_arm["ReAct"]["verdict_flip_rate"] == 0.0
    assert summary["missing_pairs_registry"] == []

    # Drop all ReAct runs on S5 via L1 moderation abort -> S5 must be logged in missing_pairs_registry
    for r in runs:
        if r["arm"] == "ReAct" and r["scenario"] == "S5":
            r["status"] = "failed"
            r["vf1"] = None
            r["run_error"] = {"status_code": 403, "error_kind": "moderation_hard_block"}

    summary_missing = bpt.build_summary(runs, reference_arm="LANCE Hybrid", metrics=("vf1",))
    assert len(summary_missing["missing_pairs_registry"]) == 1
    entry = summary_missing["missing_pairs_registry"][0]
    assert entry["arm_b"] == "ReAct"
    assert entry["n_excluded_pairs"] == 1
    assert entry["excluded_scenarios"] == [
        {"scenario": "S5", "arm_a_reason": None, "arm_b_reason": "l1_moderation_abort"}
    ]
    md = bpt.render_markdown(summary_missing)
    assert "Excluded / Missing Paired Scenarios" in md
    assert "S5 (A:ok, B:l1_moderation_abort)" in md
    assert "Flip Rate" in md
