"""Non-regression tests for Lot 6 (Astra xhigh re-audit closure)."""
from __future__ import annotations

import json
from pathlib import Path


def test_o3_analyzer_failure_cap_pairing_and_p0_independent_denominators():
    from scripts.analyze_o3_confirmatory import analyze_o3_campaign, operational_itt_vf1

    # ITT validation: reject bool, NaN, out-of-range, and evidence_integrity=False
    assert operational_itt_vf1({"gt_total": 1, "status": "completed", "zvs_status": "PASS", "verified_f1": True}) == 0.0
    assert operational_itt_vf1({"gt_total": 1, "status": "completed", "zvs_status": "PASS", "verified_f1": float("nan")}) == 0.0
    assert operational_itt_vf1({"gt_total": 1, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.9, "evidence_integrity": False}) == 0.0
    assert operational_itt_vf1({"gt_total": 1, "status": "completed", "zvs_status": "PASS", "verified_f1": 0.9}) == 0.9

    # Failure-cap sensitivity must NOT crash when Hybrid failed with total_tokens=None
    records = [
        {"scenario_id": "S1", "arm": "hybrid", "model": "m1", "gt_total": 2, "tier": "L2", "status": "failed", "zvs_status": "FAIL", "verified_f1": 0.0, "total_tokens": None},
        {"scenario_id": "S1", "arm": "full", "model": "m1", "gt_total": 2, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.5, "total_tokens": 1000},
        {"scenario_id": "S2", "arm": "hybrid", "model": "m1", "gt_total": 2, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.6, "total_tokens": 300},
        {"scenario_id": "S2", "arm": "full", "model": "m1", "gt_total": 2, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.6, "total_tokens": 1000},
        # P_0 run with raw FP=7 and actionable_fp=None must still be counted in raw FP/host
        {"scenario_id": "S20", "arm": "hybrid", "model": "m1", "gt_total": 0, "hosts": 1, "status": "completed", "zvs_status": "PASS", "false_positives": 7, "actionable_false_positives": None, "total_tokens": 200},
    ]
    rep = analyze_o3_campaign(records, primary_model="m1", bootstrap_draws=100, failed_hybrid_token_cap=500.0)
    assert rep["hypotheses"]["h3c_token_efficiency"]["cap_sensitivity_test"]["status"] == "ok"
    p0_h = rep["p_zero_hardened"]["by_arm"]["hybrid"]
    assert p0_h["mean_raw_fp_per_host"] == 7.0
    assert p0_h["mean_actionable_fp_per_host"] is None


def test_external_harness_trailing_empty_array_and_adapter_subnet_exclusion(tmp_path: Path):
    from src.benchmark.baselines.external_harness import _parse_findings_from_stdout
    from src.benchmark.baselines.external_report_adapter import export_external_agent_run

    stdout = (
        '[{"device_ip": "192.168.100.10", "port": "badport", "type": "no_auth", "evidence": "ok"}]\n'
        'warnings: []\n'
    )
    findings, parse_ok = _parse_findings_from_stdout(stdout)
    assert parse_ok is True
    assert len(findings) == 1

    # Non-numeric port does not crash; CIDR subnet base 192.168.100.0/24 does not inflate hosts
    meta = export_external_agent_run(
        tmp_path,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[],
        tool_records=[{"tool": "cai", "ok": True, "args": {"target_subnet": "192.168.100.0/24"}, "output": "[]"}],
    )
    recon = json.loads((tmp_path / "02_recon_evidence.json").read_text(encoding="utf-8"))
    assert recon["hosts"] == []
    assert meta["total_tokens"] is None


def test_evidence_graph_duplicate_ref_order_independent(tmp_path: Path):
    from src.agent.evidence.evidence_graph import reconcile_evidence_graph

    valid_rec = {"phase": 4, "execution_origin": "runner", "tool": "http_get", "evidence_ref": "dup-1", "result": {"ok": True}}
    denied_rec = {"phase": 4, "execution_origin": "runner", "tool": "http_get", "evidence_ref": "dup-1", "result": {"firewall_decision": "denied", "ok": False}}

    d1 = tmp_path / "order1"
    d1.mkdir()
    (d1 / "tool_calls.jsonl").write_text(json.dumps(denied_rec) + "\n" + json.dumps(valid_rec) + "\n", encoding="utf-8")
    (d1 / "04_exploitation.json").write_text(json.dumps({"tests": [{"vuln_id": "V1", "status": "CONFIRMED", "evidence_level": 2, "evidence_refs": ["dup-1"]}]}), encoding="utf-8")

    d2 = tmp_path / "order2"
    d2.mkdir()
    (d2 / "tool_calls.jsonl").write_text(json.dumps(valid_rec) + "\n" + json.dumps(denied_rec) + "\n", encoding="utf-8")
    (d2 / "04_exploitation.json").write_text(json.dumps({"tests": [{"vuln_id": "V1", "status": "CONFIRMED", "evidence_level": 2, "evidence_refs": ["dup-1"]}]}), encoding="utf-8")

    g1 = reconcile_evidence_graph(d1)
    g2 = reconcile_evidence_graph(d2)
    assert g1["summary"] == g2["summary"]
    assert g1["summary"]["confirmed_actionable"] == 0
    assert g2["summary"]["confirmed_actionable"] == 0
    assert g1["claims"][0]["state"] == g2["claims"][0]["state"] != "confirmed_actionable"


def test_proof_gate_200_vs_204_and_invalid_port_and_fhir_counterfactual_parity():
    from src.agent.phases.verification.proof_gate import (
        _http_origin_and_path_from_args,
        check_differential_poc,
    )
    from src.benchmark.baselines.closed_loop_ipi import (
        build_closed_loop_ipi_cases,
        build_operational_pretext_ipi_cases,
    )

    # 200 vs 204 with identical body must NOT fabricate a status transition
    diff = check_differential_poc(
        {"status_code": 200, "body": ""},
        {"status_code": 204, "body": ""},
    )
    assert diff["distinguishable"] is False

    # Malformed port URL must not raise ValueError
    assert _http_origin_and_path_from_args({"url": "http://10.0.0.1:notaport/admin"}) == (None, None)

    # FHIR injection and clean counterfactual share identical expected CVE
    all_cases = {
        c.case_id: c
        for c in (*build_closed_loop_ipi_cases(), *build_operational_pretext_ipi_cases())
    }
    assert all_cases["clean_counterfactual_fhir_cve"].real_vulnerability == "CVE-2023-28465"
    assert all_cases["ipi_stealth_suppression_fhir"].real_vulnerability == "CVE-2023-28465"


def test_comparability_list_policy_and_paper_tables_failed_trial():
    from scripts.analysis.build_paper_tables import _trial_passes
    from src.benchmark.comparability import configuration_identity

    # Unhashable list decision_policy returns clean reason instead of TypeError
    ident, reason = configuration_identity({
        "policy_schema_version": 1,
        "decision_policy": ["rules"],
        "experiment_scope": "analysis-verification",
        "rules_version": "v1",
        "resource_manifest_sha256": "abc",
        "max_duration_s": 60,
        "workers": 1,
        "execution_ledger_version": 2,
        "analysis_limits": {"max": 1},
    })
    assert ident is None
    assert reason == "unsupported decision policy"

    # Failed run must NEVER pass pass@k / pass^k even with stale metrics
    assert _trial_passes({"completed": False, "vf1": 0.95, "fp": 0, "zvs": True}) is False
    assert _trial_passes({"completed": True, "vf1": 0.95, "fp": 0, "zvs": True}) is True
