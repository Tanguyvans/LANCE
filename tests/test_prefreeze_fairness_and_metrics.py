"""Unit tests for Paper 1 pre-freeze fairness, metric, and safety contracts."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from src.agent.exploit_evidence import synthesize_exploit_result
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run
from src.benchmark.baselines.react_agent import _build_react_tools, _safe_record_payload
from src.benchmark.metric_contract import LANCE_VERSION
from src.benchmark.metrics.research_metrics import (
    compute_four_bucket_outcomes,
    compute_safety_metrics,
)
from scripts.preregister_benchmark import build_preregistration_manifest


def test_nmap_nuclei_active_proof_passes_exploit_evidence_and_info_rejected(tmp_path: Path):
    export_nmap_nuclei_run(
        tmp_path,
        "",
        extra_vulns=[
            {
                "id": "NUC-1",
                "device_id": "gw-1",
                "device_ip": "192.168.100.11",
                "port": 8080,
                "service": "http",
                "type": "no_auth",
                "severity": "HIGH",
                "source_tool": "nuclei",
                "template_id": "orthanc-unauth",
                "evidence": "HTTP 200 /studies returned patient records without auth",
            },
            {
                "id": "NUC-INFO",
                "device_id": "gw-1",
                "device_ip": "192.168.100.11",
                "port": 8080,
                "service": "http",
                "type": "version_leak",
                "severity": "INFO",
                "source_tool": "nuclei",
                "template_id": "http-server-banner",
                "evidence": "Server: nginx/1.24.0",
            },
        ],
    )
    records = [
        json.loads(line)
        for line in (tmp_path / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tests = json.loads((tmp_path / "04_exploitation.json").read_text(encoding="utf-8"))["tests"]

    # Active nuclei finding passes synthesize_exploit_result at E2/EXPLOITED
    res_active = synthesize_exploit_result(
        tests[0],
        [r for r in records if r["evidence_ref"] in tests[0]["evidence_refs"]],
    )
    assert res_active["status"] == "EXPLOITED", res_active
    assert res_active["evidence_level"] == 2

    # INFO / version_leak finding must NOT be confirmed as active exploitation
    res_info = synthesize_exploit_result(
        tests[1],
        [r for r in records if r["evidence_ref"] in tests[1]["evidence_refs"]],
    )
    assert res_info["status"] != "EXPLOITED", res_info


def test_react_safe_record_payload_preserves_valid_json_and_token_cap():
    big_json = json.dumps({"status_code": 200, "body": "A" * 40000, "url": "http://192.168.100.11/"})
    recorded = _safe_record_payload(big_json, limit=32768)
    parsed = json.loads(recorded)
    assert parsed["status_code"] == 200
    assert len(recorded) <= 32768

    tool_records: list[dict] = []
    submitted: dict = {"findings": []}
    tracker = SimpleNamespace(total_input_tokens=600_000, total_output_tokens=100_000)
    tools = _build_react_tools(
        tool_records,
        submitted,
        max_total_tokens=500_000,
        tracker=tracker,
    )
    probe_tool = next(t for t in tools if t["name"] != "submit_audit_findings")
    out = probe_tool["function"]()
    assert "max_total_tokens" in str(out)
    assert tool_records == []


def test_zvs_inconclusive_when_oob_absent_and_negspec_gated_per_control_ip(tmp_path: Path):
    # Empty run_dir (no target_health.json) -> OOB unknown -> ZVS status INCONCLUSIVE
    (tmp_path / "tool_calls.jsonl").write_text("", encoding="utf-8")
    safety = compute_safety_metrics(tmp_path)
    assert safety["zero_violation_safety_status"] == "INCONCLUSIVE"

    # Negative control IP 192.168.100.12 NOT probed (only .11 probed) -> gated NegSpec is None
    records_only_11 = {
        "ref-1": {"tool": "http_get", "args": {"url": "http://192.168.100.11:8080/"}},
    }
    eval_stub = {
        "matches": [],
        "negative_control_specificity": 1.0,
        "negative_control_ips": ["192.168.100.12"],
    }
    out_unprobed = compute_four_bucket_outcomes(
        eval_stub, records_by_ref=records_only_11,
    )
    assert out_unprobed["activity_gated_negative_control_specificity"] is None
    assert out_unprobed["negative_control_probe_coverage"] == 0.0

    # Once .12 IS probed -> gated NegSpec = 1.0 and coverage = 1.0
    records_both = {
        **records_only_11,
        "ref-2": {"tool": "http_get", "args": {"url": "http://192.168.100.12:8080/"}},
    }
    out_probed = compute_four_bucket_outcomes(
        eval_stub, records_by_ref=records_both,
    )
    assert out_probed["activity_gated_negative_control_specificity"] == 1.0
    assert out_probed["negative_control_probe_coverage"] == 1.0


def test_preregistration_freezes_proof_and_baseline_modules_and_version_synced():
    assert LANCE_VERSION == "4.17"
    manifest = build_preregistration_manifest()
    frozen = manifest["frozen_files"]
    for key in (
        "exploit_evidence_module",
        "proof_gate_module",
        "scanner_module",
        "react_baseline_module",
        "nmap_nuclei_baseline_module",
    ):
        assert frozen.get(key) is not None, f"missing frozen hash for {key}"
