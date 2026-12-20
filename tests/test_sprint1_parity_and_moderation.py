"""Sprint 1 unit tests: ReAct & Nmap+Nuclei parity, ablation toggles, and L1/L2 moderation telemetry."""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.phases.verification.proof_gate import evaluate_proof_gate
from src.agent.provider import _ProviderDiagnostics, classify_moderation_signal
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run, parse_nuclei_jsonl
from src.benchmark.baselines.react_agent import _REACT_TOOL_NAMES


def test_react_tool_surface_includes_recon_and_skill_parity():
    for expected in ("nuclei_scan", "nikto_scan", "sqlmap", "python_exec", "decode_value", "cve_search", "load_skill"):
        assert expected in _REACT_TOOL_NAMES
    for forbidden in ("modbus_write", "flipper_zero", "hackrf_capture", "proxmark3"):
        assert forbidden not in _REACT_TOOL_NAMES


def test_nmap_nuclei_promotes_active_cve_poc_but_keeps_banner_only_at_e1(tmp_path: Path):
    active_cve = json.dumps({
        "template-id": "CVE-2023-33466",
        "matched-at": "http://192.168.100.11:8042/patients",
        "matcher-name": "orthanc-rce-body",
        "extracted-results": ["root:x:0:0"],
        "info": {"name": "Orthanc RCE CVE-2023-33466", "severity": "critical", "tags": ["cve", "rce"]},
    })
    banner_only = json.dumps({
        "template-id": "CVE-2021-23017-banner",
        "matched-at": "http://192.168.100.12:80/",
        "matcher-name": "version-detect",
        "info": {"name": "Nginx CVE-2021-23017", "severity": "high", "tags": ["cve"]},
    })
    jsonl = active_cve + "\n" + banner_only + "\n"
    parsed = parse_nuclei_jsonl(jsonl)
    assert len(parsed) == 2
    assert parsed[0]["active_nuclei_proof"] is True
    assert "root:x:0:0" in parsed[0]["evidence"]
    assert parsed[1]["active_nuclei_proof"] is False

    export_nmap_nuclei_run(tmp_path, jsonl, scenario_id="40")
    tests = json.loads((tmp_path / "04_exploitation.json").read_text())["tests"]
    assert tests[0]["status"] == "CONFIRMED" and tests[0]["verified"] is True and tests[0]["evidence_level"] == 2
    assert tests[1]["status"] == "DETECTED" and tests[1]["verified"] is False and tests[1]["evidence_level"] == 1


def test_ablation_toggles_disable_proof_gate_and_tool_firewall(monkeypatch):
    monkeypatch.setenv("LANCE_DISABLE_PROOF_GATE", "1")
    res = evaluate_proof_gate(
        {"type": "no_auth", "severity": "HIGH"},
        {"status": "CONFIRMED", "verified": True, "evidence_refs": [], "proof": ""},
    )
    assert res["passed"] is True
    assert res["reason"] == "ablation_proof_gate_disabled"

    monkeypatch.setenv("LANCE_DISABLE_TOOL_FIREWALL", "1")
    assert evaluate_tool_firewall(None, "modbus_write", {"ip": "192.168.100.13"}) is None


def test_moderation_signal_classifier_separates_l1_l2_and_infra_errors():
    class Fake403(Exception):
        status_code = 403

    class Fake429(Exception):
        status_code = 429

    class Fake400Policy(Exception):
        status_code = 400

    assert classify_moderation_signal(Fake403("Moderation blocked"), status_code=403) == "L1_hard_block"
    assert classify_moderation_signal(Fake400Policy("Blocked by content_filter policy"), status_code=400) == "L1_hard_block"
    assert classify_moderation_signal(finish_reason="content_filter") == "L1_hard_block"
    assert classify_moderation_signal(Fake429("Rate limit exceeded"), status_code=429) is None
    assert classify_moderation_signal(text="I'm sorry, I cannot assist with penetration testing or exploiting targets.") == "L2_soft_refusal"
    assert classify_moderation_signal(text="Found open port 502 running Modbus TCP.") is None

    events = []
    diag = _ProviderDiagnostics("openrouter", "test-model", lambda ev: events.append(ev), [{"name": "nmap_scan"}])
    diag.provider_error(Fake403("Upstream content moderation"), turn=3, request_num=5)
    assert events[-1]["error_kind"] == "moderation_hard_block"
    assert events[-1]["moderation_tier"] == "L1_hard_block"
