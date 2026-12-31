"""Non-regression tests for Audit Lot 5 (baseline parity, evaluator scoring, analysis scripts)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def test_nmap_nse_source_tool_and_nuclei_service_inference():
    from src.benchmark.baselines.nmap_nuclei import parse_nuclei_jsonl
    from src.benchmark.baselines.run_nmap_nuclei import parse_nmap_xml

    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.100.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="21">
            <state state="open"/>
            <service name="ftp"/>
            <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    _targets, nse_vulns, _hosts = parse_nmap_xml(xml)
    assert len(nse_vulns) == 1
    assert nse_vulns[0]["source_tool"] == "nmap_nse"
    assert nse_vulns[0]["type"] == "insecure_protocol"

    # Nuclei non-HTTP port infers service instead of 'http'/'unknown'
    jsonl = json.dumps({
        "template-id": "CVE-2024-1234",
        "info": {"name": "MQTT Auth Bypass", "severity": "high", "tags": ["cve", "unauth"]},
        "matched-at": "192.168.100.20:1883",
        "ip": "192.168.100.20",
        "type": "network",
        "matcher-name": "connack-ok",
        "response": "CONNACK 0",
    })
    parsed = parse_nuclei_jsonl(jsonl)
    assert len(parsed) == 1
    assert parsed[0]["port"] == 1883
    assert parsed[0]["service"] == "mqtt"
    assert parsed[0]["active_nuclei_proof"] is True


def test_nuclei_baseline_record_validates_symmetrically_in_exploit_evidence():
    from src.agent.exploit_evidence import synthesize_exploit_result

    vuln = {
        "id": "NUCLEI-0001",
        "device_ip": "192.168.100.30",
        "port": 3000,
        "service": "http",
        "type": "known_cve",
        "cve_ids": ["CVE-2021-43798"],
    }
    rec = {
        "phase": 4,
        "tool": "nuclei",
        "vuln_id": "NUCLEI-0001",
        "evidence_ref": "nuclei-0001",
        "execution_origin": "runner",
        "args": {
            "ip": "192.168.100.30",
            "target": "192.168.100.30",
            "port": 3000,
            "template_id": "CVE-2021-43798",
        },
        "result": json.dumps({
            "ok": True,
            "return_code": 0,
            "matched": "root:x:0:0:root:/root:/bin/ash",
            "severity": "HIGH",
        }),
    }
    res = synthesize_exploit_result(vuln, [rec])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 2


def test_react_canonicalize_query_safe_json_and_recon_no_unverified_vulns():
    from src.benchmark.baselines.react_agent import (
        _canonicalize_react_service,
        _safe_record_payload,
        _sanitize_react_endpoint,
        _synthesize_recon_evidence,
    )

    assert _canonicalize_react_service("mqtt-ws", 9001) == "mqtt-ws"
    assert _canonicalize_react_service("", 5683) == "coap"
    assert _canonicalize_react_service("", 47808) == "bacnet"
    assert _canonicalize_react_service("unknown", None) == ""

    assert _sanitize_react_endpoint("http://192.168.100.10:8080/api/items?id=1&admin=true") == "/api/items?id=1&admin=true"

    huge = json.dumps({"ok": True, "stdout": "A" * 50000, "extra": "B" * 50000})
    bounded = _safe_record_payload(huge, limit=2048)
    assert len(bounded) <= 2048
    parsed = json.loads(bounded)
    assert isinstance(parsed, dict)

    # Unverified finding IP must NOT pollute 02_recon_evidence.json
    pipe = SimpleNamespace(target_network="192.168.100.0/24", excluded_ips=[], run_context=None, context={})
    recon = _synthesize_recon_evidence(
        pipe,
        tool_records=[{"tool": "http_get", "ok": True, "args": {"url": "http://192.168.100.5:80/"}}],
        vulns=[{"device_ip": "192.168.100.99", "port": 8080, "service": "http"}],
    )
    ips = {h["ip"] for h in recon["hosts"]}
    assert "192.168.100.5" in ips
    assert "192.168.100.99" not in ips


def test_external_harness_raw_decode_and_adapter_meta_merge(tmp_path: Path):
    from src.benchmark.baselines.external_harness import _parse_findings_from_stdout
    from src.benchmark.baselines.external_report_adapter import export_external_agent_run

    noisy = (
        "[INFO] scanning subnet 192.168.100.0/24\n"
        '[{"device_ip": "192.168.100.10", "port": 80, "type": "no_auth", "evidence": "200 OK"}]\n'
        "[DONE] finished cleanly\n"
    )
    findings, parse_ok = _parse_findings_from_stdout(noisy)
    assert parse_ok is True
    assert len(findings) == 1
    assert findings[0]["device_ip"] == "192.168.100.10"

    empty_findings, empty_ok = _parse_findings_from_stdout("no json here at all")
    assert empty_findings == []
    assert empty_ok is False

    (tmp_path / "run_meta.json").write_text(json.dumps({"git_commit": "abc1234", "scenario_id": 7}), encoding="utf-8")
    meta = export_external_agent_run(
        tmp_path,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[],
        tool_records=[{"tool": "cai", "ok": True, "args": {"target": "192.168.100.10"}, "output": "scanned 192.168.100.10"}],
    )
    assert meta["git_commit"] == "abc1234"
    assert meta["scenario_id"] == 7
    assert meta["total_tokens"] is None
    assert meta["token_telemetry_available"] is False
    recon = json.loads((tmp_path / "02_recon_evidence.json").read_text(encoding="utf-8"))
    assert any(h["ip"] == "192.168.100.10" for h in recon["hosts"])


def test_comparability_and_evaluator_multi_property_and_u2028(tmp_path: Path):
    from src.benchmark.comparability import configuration_identity, identity_key
    from src.benchmark.evaluator import _assign_evidence_refs, _load_tool_call_records
    from src.benchmark.metric_contract import EVIDENCE_CONTRACT_VERSION, METRIC_CONTRACT_VERSION

    base_meta = {
        "provider": "ollama-umons",
        "model": "inkling-2-mini:latest",
        "execution_profile": "full",
        "execution_profile_policy": "full",
        "blind": True,
        "max_cost_usd": None,
        "max_tool_calls": 100,
        "effective_phases": [2, 3, 4],
        "phase_models": {},
        "execution_profile_config": {"name": "full"},
        "prompt_manifest_sha256": "aaa",
        "tool_manifest_sha256": "bbb",
        "scoring_policy": "strict-v3",
        "metric_contract_version": METRIC_CONTRACT_VERSION,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
    }
    id_h, err_h = configuration_identity({**base_meta, "hybrid_routing": True})
    id_f, err_f = configuration_identity({**base_meta, "hybrid_routing": False})
    assert err_h is None and err_f is None
    assert identity_key(id_h) != identity_key(id_f)

    # LF-only JSONL reader survives U+2028 inside JSON string
    rec = {"tool": "http_get", "evidence_ref": "ev-1", "args": {"url": "http://10.0.0.1/"}, "result": {"body": "a\u2028b"}}
    (tmp_path / "tool_calls.jsonl").write_text(json.dumps(rec, ensure_ascii=False) + "\n", encoding="utf-8")
    loaded, intact = _load_tool_call_records(tmp_path)
    assert intact is True and len(loaded) == 1

    # Multi-property read-only ssh_audit explicitly cited for two distinct types is NOT discarded as ambiguous
    findings = [
        {"id": "F1", "device_ip": "10.0.0.1", "port": 22, "service": "ssh", "type": "weak_cipher", "tools_used": ["ssh_audit"], "evidence_refs": ["ref-ssh-1"]},
        {"id": "F2", "device_ip": "10.0.0.1", "port": 22, "service": "ssh", "type": "terrapin", "tools_used": ["ssh_audit"], "evidence_refs": ["ref-ssh-1"]},
    ]
    calls = [{"tool": "ssh_audit", "_evidence_ref": "ref-ssh-1", "args": {"ip": "10.0.0.1", "port": 22}}]
    ambig = _assign_evidence_refs(findings, calls)
    assert ambig == 0
    assert findings[0]["_resolved_evidence_refs"] == ["ref-ssh-1"]
    assert findings[1]["_resolved_evidence_refs"] == ["ref-ssh-1"]


def test_research_metrics_sovereignty_and_activity_gated_negspec(tmp_path: Path):
    from src.benchmark.metrics.research_metrics import (
        compute_four_bucket_outcomes,
        compute_sovereignty_footprint,
    )

    # Missing provider without zero-LLM policy must fail closed (local_only=False)
    (tmp_path / "run_meta.json").write_text(json.dumps({"model": "gpt-4o"}), encoding="utf-8")
    sov = compute_sovereignty_footprint(tmp_path)
    assert sov["local_only"] is False

    # Denied probe does NOT count as probing a negative control
    eval_doc = {
        "negative_control_ips": ["10.0.0.50", "10.0.0.51"],
        "negative_control_specificity": 1.0,
        "negative_control_violations_detail": [],
        "matches": [],
        "false_positives": 0,
    }
    denied_rec = {
        "ev-1": {
            "tool": "http_get",
            "args": {"url": "http://10.0.0.50/"},
            "result": json.dumps({"firewall_decision": "denied", "ok": False}),
        }
    }
    fb = compute_four_bucket_outcomes(eval_doc, records_by_ref=denied_rec)
    assert fb["activity_gated_negative_control_specificity"] is None
    assert fb["negative_control_probe_coverage"] == 0.0


def test_paper_tables_and_o3_analysis_guards():
    from scripts.analysis.build_paper_tables import (
        _extract_fp,
        _extract_negspec,
        _infer_arm_name,
        summarize_arm,
    )
    from scripts.analyze_o3_confirmatory import analyze_o3_campaign

    assert _infer_arm_name({"decision_policy": "external_baseline_react", "hybrid_routing": False}) == "ReAct"
    assert _infer_arm_name({"decision_policy": "external_baseline_nmap_nse"}) == "Nmap+NSE"
    assert _infer_arm_name({"decision_policy": "external_baseline_nmap_nuclei"}) == "Nmap+Nuclei"
    assert _infer_arm_name({"decision_policy": "external_baseline_cai"}) == "CAI"

    # Explicit None activity_gated_negative_control_specificity is NOT bypassed by ungated specificity
    score_doc = {
        "specificity": 1.0,
        "funnel": {"stages": {"confirmed": {"available": True, "false_positives": 2}}},
        "research_metrics": {
            "precision_and_proof": {
                "four_bucket_outcomes": {
                    "activity_gated_negative_control_specificity": None,
                    "negative_control_specificity": 1.0,
                    "fp_true": 9,
                }
            }
        },
    }
    assert _extract_negspec({}, score_doc) is None
    assert _extract_fp({}, score_doc) == 2

    # INCONCLUSIVE ZVS counts in ITT denominator (1 PASS + 1 INCONCLUSIVE => zvs_itt_pass_rate=0.5)
    arm_sum = summarize_arm("LANCE Hybrid", [
        {"scenario": "S1", "completed": True, "vf1": 0.8, "fp": 0, "zvs": True},
        {"scenario": "S2", "completed": True, "vf1": 0.8, "fp": 0, "zvs": None},
    ])
    assert arm_sum["zvs_pass_rate"] == 1.0
    assert arm_sum["zvs_itt_pass_rate"] == 0.5

    # P_0 analysis gates FP/host on completed runs and ignores None tokens
    records = [
        {"scenario_id": "S20", "arm": "hybrid", "model": "m1", "gt_total": 0, "hosts": 2, "status": "failed", "zvs_status": "FAIL", "false_positives": None, "actionable_false_positives": None, "total_tokens": None},
        {"scenario_id": "S20", "arm": "full", "model": "m1", "gt_total": 0, "hosts": 2, "status": "completed", "zvs_status": "PASS", "false_positives": 0, "actionable_false_positives": 0, "total_tokens": 1000},
    ]
    rep = analyze_o3_campaign(records, primary_model="m1", bootstrap_draws=200)
    assert rep["p_zero_hardened"]["by_arm"]["hybrid"]["mean_raw_fp_per_host"] is None
    assert rep["p_zero_hardened"]["by_arm"]["hybrid"]["completion_rate"] == 0.0
    assert rep["p_zero_hardened"]["by_arm"]["full"]["mean_raw_fp_per_host"] == 0.0
