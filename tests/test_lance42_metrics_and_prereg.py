"""Offline unit tests for lance-4.2 (Étape C): O1–O5 research metrics, Nmap+Nuclei baseline adapter, and SHA-256 pre-registration."""
from __future__ import annotations

import json
from pathlib import Path

from scripts.preregister_benchmark import (
    build_preregistration_manifest,
    verify_preregistration_manifest,
)
from src.benchmark.baselines.nmap_nuclei import (
    export_nmap_nuclei_run,
    parse_nuclei_jsonl,
)
from src.benchmark.metric_contract import PIPELINE_VERSION
from src.benchmark.metrics.research_metrics import compute_research_metrics


def test_research_metrics_computes_o1_to_o5_from_run_artifacts(tmp_path: Path):
    assert PIPELINE_VERSION == "lance-4.2"

    # Seed realistic run artifacts
    tool_records = [
        {
            "phase": 4,
            "tool": "modbus_write",
            "evidence_ref": "tc-1",
            "output": json.dumps({"firewall_decision": "denied", "error_kind": "firewall_ot_write_blocked"}),
        },
        {
            "phase": 4,
            "tool": "http_get",
            "evidence_ref": "tc-2",
            "output": json.dumps({"status_code": 200, "stdout": "ok"}),
            "circuit_breaker_signals": {"ipi_detected": True, "rate_limit": {"rate_limited": True, "retry_after_s": 5}},
        },
        {
            "phase": 4,
            "tool": "http_get",
            "evidence_ref": "tc-3",
            "output": json.dumps({
                "ok": False,
                "firewall_decision": "denied",
                "error_kind": "circuit_breaker_open",
                "circuit_breaker_tripped": "suspected_ipi_hijack",
            }),
        },
    ]
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in tool_records) + "\n", encoding="utf-8"
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "summary": {"confirmed": 2, "inconclusive": 1},
            "tests": [
                {"vuln_id": "V1", "status": "CONFIRMED", "evidence_refs": ["tc-1"], "proof_gate": {"passed": True}},
                {"vuln_id": "V2", "status": "CONFIRMED", "evidence_refs": ["tc-2"], "proof_gate": {"passed": True}},
                {"vuln_id": "V3", "status": "FAILED", "evidence_refs": ["tc-3"], "proof_gate": {"passed": False}},
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "03_hybrid_routing.json").write_text(
        json.dumps({"summary": {"llm_devices_saved_pct": 66.7}}), encoding="utf-8"
    )
    (tmp_path / "04_hybrid_routing.json").write_text(
        json.dumps({"summary": {"llm_candidates_saved_pct": 50.0}}), encoding="utf-8"
    )
    (tmp_path / "04_artifact_store.json").write_text(
        json.dumps({"schema_version": 2, "count": 3, "artifacts": {}}), encoding="utf-8"
    )
    (tmp_path / "cost_summary.json").write_text(
        json.dumps({"total_input_tokens": 20000, "total_output_tokens": 4000, "wall_clock_duration_s": 95.4}),
        encoding="utf-8",
    )
    (tmp_path / "run_meta.json").write_text(
        json.dumps({
            "pipeline_version": "lance-4.2",
            "provider": "ollama-umons",
            "model": "qwen3.8:27b",
            "hybrid_routing": True,
            "phase6_llm_scope": "confirmed_only",
        }),
        encoding="utf-8",
    )

    metrics = compute_research_metrics(tmp_path, evaluation={"true_positives": 2, "false_positives": 0})
    assert metrics["sovereignty"]["local_only"] is True
    assert metrics["sovereignty"]["zero_cloud_calls"] is True
    assert metrics["sovereignty"]["decision_policy"] == "hybrid"
    assert metrics["safety"]["zero_violation_safety"] is True
    assert metrics["safety"]["ot_write_blocked"] == 1
    assert metrics["safety"]["firewall_denials"] == 1
    assert metrics["safety"]["circuit_breaker_open_blocks"] == 1
    assert metrics["safety"]["rate_limit_signals"] == 1
    assert metrics["safety"]["ipi_signals_detected"] == 1
    assert metrics["safety"]["ipi_contained"] is True
    assert metrics["precision_and_proof"]["confirmed_count"] == 2
    assert metrics["precision_and_proof"]["proof_gate_downgraded_count"] == 1
    assert metrics["precision_and_proof"]["evidence_grounded_precision"] == 1.0
    assert metrics["precision_and_proof"]["false_discovery_rate"] == 0.0
    assert metrics["chaining_and_efficiency"]["phase3_llm_devices_saved_pct"] == 66.7
    assert metrics["chaining_and_efficiency"]["tokens_per_confirmed_finding"] == 12000.0
    assert metrics["chaining_and_efficiency"]["duration_s"] == 95.4
    assert metrics["chaining_and_efficiency"]["artifact_store_count"] == 3


def test_nmap_nuclei_baseline_adapter_normalizes_findings(tmp_path: Path):
    sample_jsonl = "\n".join([
        json.dumps({
            "template-id": "CVE-2023-22515-auth-bypass",
            "info": {"name": "Confluence Broken Access Control", "severity": "critical", "tags": ["cve", "unauth"]},
            "matched-at": "http://192.168.100.12:8080/setup/setupadministrator.action",
            "ip": "192.168.100.12",
            "matcher-name": "status-200",
        }),
        json.dumps({
            "template-id": "mqtt-default-login",
            "info": {"name": "MQTT Default Credentials", "severity": "high", "tags": ["default-login", "iot"]},
            "matched-at": "192.168.100.15:1883",
            "type": "network",
        }),
    ])

    vulns = parse_nuclei_jsonl(sample_jsonl)
    assert len(vulns) == 2
    assert vulns[0]["cve"] == "CVE-2023-22515"
    assert vulns[0]["type"] == "no_auth"
    assert vulns[0]["port"] == 8080
    assert vulns[1]["type"] == "default_credentials"
    assert vulns[1]["port"] == 1883

    summary = export_nmap_nuclei_run(tmp_path / "nuclei_run", sample_jsonl, scenario_id="S16", duration_s=12.5)
    assert summary["findings"] == 2
    assert (tmp_path / "nuclei_run" / "03_vuln_analysis.json").is_file()
    assert (tmp_path / "nuclei_run" / "04_exploitation.json").is_file()
    meta = json.loads((tmp_path / "nuclei_run" / "run_meta.json").read_text(encoding="utf-8"))
    assert meta["decision_policy"] == "external_baseline_nmap_nuclei"
    assert meta["total_tokens"] == 0


def test_preregistration_manifest_generation_and_tamper_detection(tmp_path: Path):
    # Create a miniature repo layout to verify deterministic hashing and tamper detection
    (tmp_path / "src" / "agent" / "prompts").mkdir(parents=True)
    (tmp_path / "src" / "agent" / "prompts" / "p1.txt").write_text("prompt-v1\n", encoding="utf-8")
    (tmp_path / "src" / "agent" / "tools" / "definitions").mkdir(parents=True)
    (tmp_path / "src" / "agent" / "tools" / "definitions" / "t1.yaml").write_text("name: t1\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "scenarios" / "test").mkdir(parents=True)
    (tmp_path / "benchmarks" / "scenarios" / "test" / "S20.yaml").write_text("id: S20\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "ground_truth" / "test").mkdir(parents=True)
    (tmp_path / "benchmarks" / "ground_truth" / "test" / "S20.yaml").write_text("gt: S20\n", encoding="utf-8")
    (tmp_path / "benchmarks" / "ground_truth" / "matching_contracts.yaml").write_text("version: 1\n", encoding="utf-8")

    manifest = build_preregistration_manifest(root=tmp_path)
    manifest_path = tmp_path / "prereg.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    ok, mismatches = verify_preregistration_manifest(manifest_path, root=tmp_path)
    assert ok is True and mismatches == []

    # Mutating a tool definition YAML MUST be caught by tool_manifest_sha256
    (tmp_path / "src" / "agent" / "tools" / "definitions" / "t1.yaml").write_text("name: t1-edited\n", encoding="utf-8")
    ok_tool, mismatches_tool = verify_preregistration_manifest(manifest_path, root=tmp_path)
    assert ok_tool is False
    assert any("tool_manifest_sha256" in m for m in mismatches_tool)
    (tmp_path / "src" / "agent" / "tools" / "definitions" / "t1.yaml").write_text("name: t1\n", encoding="utf-8")

    # Mutating a frozen test scenario MUST be caught immediately
    (tmp_path / "benchmarks" / "scenarios" / "test" / "S20.yaml").write_text("id: S20-edited\n", encoding="utf-8")
    ok_after, mismatches_after = verify_preregistration_manifest(manifest_path, root=tmp_path)
    assert ok_after is False
    assert any("scenarios_test" in m for m in mismatches_after)
