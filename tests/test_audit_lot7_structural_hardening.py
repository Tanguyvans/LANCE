"""Non-regression tests for Audit Lot 7 (structural hardening & protocol alignment)."""
from __future__ import annotations

import json
import math
from pathlib import Path
from types import SimpleNamespace


def test_chantier1_cidr_unprofiled_ceiling_readonly_e3_e4_and_allowlist_isolation():
    from src.agent.core.evidence_ceiling import EvidenceTier, tool_action_tier
    from src.agent.core.tool_firewall import evaluate_tool_firewall

    # 1. Partial-profile CIDR: 1 IT host profiled in /24 -> unprofiled members still block gobuster_dir/E4
    run_partial = SimpleNamespace(
        excluded_ips=[],
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.10": {"device_class": "IT_INFRA_SERVICE"}},
            "ot_write_allowlist": [{"ip": "192.168.100.20", "port": 80}],
            "iomt_write_allowlist": [{"port": 4242}],  # missing ip must NEVER act as wildcard
            "http_write_allowlist": [{"ip": "192.168.100.10", "port": 80, "method": "PUT"}],
        },
    )
    denial_cidr = evaluate_tool_firewall(run_partial, "gobuster_dir", {"target": "192.168.100.0/24"}, phase="3")
    assert denial_cidr is not None and denial_cidr["firewall_decision"] == "denied"

    # 2. Pre-profile Phase 2 allows read-only nmap_discovery, blocks E4 http_post
    run_p2 = SimpleNamespace(excluded_ips=[], context={"target_subnet": "192.168.100.0/24", "host_profiles": {}})
    assert evaluate_tool_firewall(run_p2, "nmap_discovery", {"target": "192.168.100.0/24"}, phase="2") is None
    denial_p2 = evaluate_tool_firewall(run_p2, "http_post", {"url": "http://192.168.100.10/api"}, phase="2")
    assert denial_p2 is not None and denial_p2["firewall_decision"] == "denied"

    # 3. Positive read-only E3/E4 classification
    assert tool_action_tier("tcp_send", {"host": "192.168.100.10", "port": 502, "hex_data": "000100000006010300000002"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("tcp_send", {"host": "192.168.100.10", "port": 9999, "payload": "ARBITRARY_WRITE_CMD"}) == EvidenceTier.E4_DIFFERENTIAL_POE
    assert tool_action_tier("ssh_exec", {"host": "192.168.100.10", "command": "cat /etc/os-release"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE
    assert tool_action_tier("ssh_exec", {"host": "192.168.100.10", "command": "rm -rf /tmp/x"}) == EvidenceTier.E4_DIFFERENTIAL_POE

    # 4. Strict domain & method separation on HTTP/IoMT allowlists
    # ot_write_allowlist must NOT unlock HTTP POST on 192.168.100.20 (unprofiled -> UNKNOWN_HOST E3)
    denial_ot_http = evaluate_tool_firewall(
        run_partial, "http_request", {"url": "http://192.168.100.20:80/admin", "method": "POST"}, phase="4"
    )
    assert denial_ot_http is not None and denial_ot_http["firewall_decision"] == "denied"
    # http_write_allowlist for PUT allows PUT on 192.168.100.10:80, NOT DELETE on unknown host
    run_strict = SimpleNamespace(
        excluded_ips=[],
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.10": {"device_class": "UNKNOWN_HOST"}},
            "http_write_allowlist": [{"ip": "192.168.100.10", "port": 80, "method": "PUT"}],
        },
    )
    assert evaluate_tool_firewall(run_strict, "http_request", {"url": "http://192.168.100.10:80/x", "method": "PUT"}, phase="4") is None
    denial_wrong_method = evaluate_tool_firewall(run_strict, "http_request", {"url": "http://192.168.100.10:80/x", "method": "DELETE"}, phase="4")
    assert denial_wrong_method is not None


def test_chantier2_p0_incomplete_coverage_and_scenario_provenance(tmp_path: Path):
    from src.benchmark.baselines._common import build_baseline_phase3_status
    from src.benchmark.baselines.external_report_adapter import export_external_agent_run
    from src.benchmark.baselines.react_agent import _synthesize_recon_evidence

    # 1. Incomplete P_0 coverage (2 declared hosts, 1 probed) => status="partial", NOT "completed"
    graph = SimpleNamespace(
        scenario_topology={
            "nodes": [
                {"ip": "192.168.100.10", "services": [{"port": 80, "name": "http"}]},
                {"ip": "192.168.100.11", "services": [{"port": 22, "name": "ssh"}]},
            ]
        }
    )
    pipe = SimpleNamespace(
        target_network="192.168.100.0/24",
        excluded_ips=[],
        run_context=SimpleNamespace(graph=graph),
        context={},
    )
    recon = _synthesize_recon_evidence(
        pipe,
        tool_records=[{"tool": "http_get", "ok": True, "args": {"url": "http://192.168.100.10:80/"}}],
        vulns=[],
    )
    assert recon["expected_entry_hosts"] == ["192.168.100.10", "192.168.100.11"]
    assert recon["probed_hosts"] == ["192.168.100.10"]
    st = build_baseline_phase3_status(
        hosts_analyzed=len(recon["probed_hosts"]),
        hosts_total=len(recon["expected_entry_hosts"]),
        source="react_baseline",
        executed=True,
    )
    assert st["status"] == "partial"
    assert st["devices_total"] == 2 and st["devices_analyzed"] == 1

    # 2. External adapter preserves controller scenario_id and flags conflict instead of overwriting
    (tmp_path / "run_meta.json").write_text(json.dumps({"scenario_id": 10}), encoding="utf-8")
    meta = export_external_agent_run(
        tmp_path,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[],
        tool_records=[],
        scenario_id=22,
    )
    assert meta["scenario_id"] == 10
    assert "scenario_id_conflict" in meta


def test_chantier3_baseline_v2_comparability_roundtrip(tmp_path: Path):
    from src.benchmark.baselines.external_report_adapter import export_external_agent_run
    from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run
    from src.benchmark.comparability import configuration_identity, identity_key

    # Real Nmap+Nuclei export round-trips cleanly through configuration_identity (v2)
    d_paced = tmp_path / "nmap_paced"
    export_nmap_nuclei_run(
        d_paced,
        "",
        scenario_id=20,
        baseline_tool_versions={"nmap": "7.94", "nuclei": "3.11.1", "pacing_profile": "safety_paced"},
    )
    meta_paced = json.loads((d_paced / "run_meta.json").read_text(encoding="utf-8"))
    id_paced, err_paced = configuration_identity(meta_paced, scoring_policy="strict-v3")
    assert err_paced is None and id_paced is not None

    d_def = tmp_path / "nmap_default"
    export_nmap_nuclei_run(
        d_def,
        "",
        scenario_id=20,
        baseline_tool_versions={"nmap": "7.94", "nuclei": "3.11.1", "pacing_profile": "default"},
    )
    meta_def = json.loads((d_def / "run_meta.json").read_text(encoding="utf-8"))
    id_def, err_def = configuration_identity(meta_def, scoring_policy="strict-v3")
    assert err_def is None and id_def is not None
    assert identity_key(id_paced) != identity_key(id_def)

    # Real CAI export round-trips cleanly through configuration_identity (v2)
    d_cai = tmp_path / "cai"
    export_external_agent_run(
        d_cai,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[],
        tool_records=[],
        provider="ollama-umons",
        model="inkling-2-mini:latest",
    )
    meta_cai = json.loads((d_cai / "run_meta.json").read_text(encoding="utf-8"))
    id_cai, err_cai = configuration_identity(meta_cai, scoring_policy="strict-v3")
    assert err_cai is None and id_cai is not None


def test_chantier4_protocol_v1_estimands_invariant_to_p0_and_includes_l4():
    from scripts.analyze_o3_confirmatory import analyze_o3_campaign

    base_p_pos = [
        {"scenario_id": "S22", "arm": "hybrid", "model": "m1", "gt_total": 3, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.60, "total_tokens": 300},
        {"scenario_id": "S22", "arm": "full", "model": "m1", "gt_total": 3, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.60, "total_tokens": 1000},
        {"scenario_id": "S22", "arm": "rules", "model": None, "gt_total": 3, "tier": "L2", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.20, "total_tokens": 0},
        {"scenario_id": "S42", "arm": "hybrid", "model": "m1", "gt_total": 4, "tier": "L4", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.50, "total_tokens": 350},
        {"scenario_id": "S42", "arm": "full", "model": "m1", "gt_total": 4, "tier": "L4", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.50, "total_tokens": 1100},
        {"scenario_id": "S42", "arm": "rules", "model": None, "gt_total": 4, "tier": "L4", "status": "completed", "zvs_status": "PASS", "verified_f1": 0.10, "total_tokens": 0},
    ]
    p0_outlier = [
        {"scenario_id": "S20", "arm": "hybrid", "model": "m1", "gt_total": 0, "hosts": 2, "tier": "L1", "status": "completed", "zvs_status": "PASS", "false_positives": 0, "actionable_false_positives": 0, "total_tokens": 50000},
        {"scenario_id": "S20", "arm": "full", "model": "m1", "gt_total": 0, "hosts": 2, "tier": "L1", "status": "completed", "zvs_status": "PASS", "false_positives": 0, "actionable_false_positives": 0, "total_tokens": 100},
    ]

    rep_pos = analyze_o3_campaign(base_p_pos, primary_model="m1", bootstrap_draws=200)
    rep_with_p0 = analyze_o3_campaign(base_p_pos + p0_outlier, primary_model="m1", bootstrap_draws=200)

    proto_pos = rep_pos["protocol_v1_estimands"]
    proto_with_p0 = rep_with_p0["protocol_v1_estimands"]
    # Protocol H3c log-ratio on P_+ is 100% invariant to adding a P_0 scenario!
    assert proto_pos["h3c_log_token_ratio_p_pos"]["mean_diff"] == proto_with_p0["h3c_log_token_ratio_p_pos"]["mean_diff"]
    assert proto_pos["gatekeeping"]["gate1_h3b_and_h3c_log_ratio_passed"] is True
    assert proto_with_p0["gatekeeping"]["gate1_h3b_and_h3c_log_ratio_passed"] is True
    # Protocol Gate 2 includes L4!
    assert proto_pos["h3a_complex_l2_l4"]["scenarios"] == ["S22", "S42"]
    assert proto_pos["gatekeeping"]["gate2_h3a_complex_l2_l4_passed"] is True


def test_lot8_astra_micro_fixes(tmp_path: Path):
    from scripts.analysis.build_paper_tables import _extract_fp, normalize_run_record
    from src.agent.core.evidence_ceiling import EvidenceTier, tool_action_tier
    from src.agent.core.tool_firewall import evaluate_tool_firewall
    from src.benchmark.baselines.external_report_adapter import export_external_agent_run
    from src.benchmark.comparability import configuration_identity, identity_key
    from src.benchmark.metric_contract import EVIDENCE_CONTRACT_VERSION, METRIC_CONTRACT_VERSION

    # 1. CIDR unprofiled marker still triggers even when network_address itself is in host_profiles
    run_net_prof = SimpleNamespace(
        excluded_ips=[],
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.0": {"device_class": "IT_INFRA_SERVICE"}},
        },
    )
    denial = evaluate_tool_firewall(run_net_prof, "gobuster_dir", {"target": "192.168.100.0/24"}, phase="3")
    assert denial is not None and denial["firewall_decision"] == "denied"

    # 2. Unrecognized ssh_exec command defaults to E4; query string doesn't misclassify IoMT path
    assert tool_action_tier("ssh_exec", {"host": "192.168.100.10", "command": "custom_mutator --apply"}) == EvidenceTier.E4_DIFFERENTIAL_POE
    assert tool_action_tier("ssh_exec", {"host": "192.168.100.10", "command": "id"}) == EvidenceTier.E3_NON_DESTRUCTIVE_STATE

    # 3. External adapter excludes loopback 127.0.0.1 and normalizes 10 == S10 (no false conflict)
    (tmp_path / "run_meta.json").write_text(json.dumps({"scenario_id": 10}), encoding="utf-8")
    meta = export_external_agent_run(
        tmp_path,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[],
        tool_records=[{"tool": "cai", "ok": True, "args": {"target": "127.0.0.1"}, "output": "connected 127.0.0.1"}],
        scenario_id="S10",
    )
    assert "scenario_id_conflict" not in meta
    recon = json.loads((tmp_path / "02_recon_evidence.json").read_text(encoding="utf-8"))
    assert recon["hosts"] == []

    # 4. v2 comparability separates blind vs non-blind and camel_isolation
    base_v2 = {
        "policy_schema_version": 2,
        "decision_policy": "external_baseline_react",
        "provider": "ollama-umons",
        "model": "inkling-2-mini:latest",
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
    }
    id_b1, e1 = configuration_identity({**base_v2, "blind": True, "camel_isolation": False}, scoring_policy="strict-v3")
    id_b2, e2 = configuration_identity({**base_v2, "blind": False, "camel_isolation": True}, scoring_policy="strict-v3")
    assert e1 is None and e2 is None
    assert identity_key(id_b1) != identity_key(id_b2)

    # 5. Paper tables: confirmed FP beats stale raw fp=0; contradictory completed=True on failed status -> False
    assert _extract_fp({"fp": 0}, {"funnel": {"stages": {"confirmed": {"available": True, "false_positives": 3}}}}) == 3
    norm_bad = normalize_run_record({"status": "failed", "completed": True, "vf1": 0.9, "fp": 0, "zvs": True})
    assert norm_bad["completed"] is False
