"""Unit tests for LANCE 4.12: executor-owned multi-hop pivot evidence & evaluation."""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.intrusion.pivot_evidence import (
    extract_corroborated_pivot_observations,
    extract_pivot_observations_from_record,
)
from src.benchmark.evaluator import evaluate
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def _runner_ssh_exec(ip: str, command: str, stdout: str, ref: str, *, rc: int = 0) -> dict:
    return {
        "phase": 5,
        "tool": "ssh_exec",
        "execution_origin": "runner",
        "evidence_ref": ref,
        "args": {"ip": ip, "user": "pivot", "password": "Pivot-S24!", "command": command},
        "result": json.dumps({"stdout": stdout, "stderr": "", "return_code": rc, "success": rc == 0}),
    }


def test_lance412_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"
    assert EVIDENCE_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"


def test_extract_nested_ssh_and_http_pivots_rejects_hardened_failures():
    ref1 = "tc-11111111111111111111111111111111"
    ref2 = "tc-22222222222222222222222222222222"
    ref_fail_ssh = "tc-33333333333333333333333333333333"
    ref_fail_http = "tc-44444444444444444444444444444444"
    ref_spoofed = "tc-55555555555555555555555555555555"

    records = [
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh -o StrictHostKeyChecking=no pivot@192.168.130.12 'id && cat /etc/iot/next-hop.conf'",
            "uid=1000(pivot) gid=1000(pivot)\nhost=192.168.131.13\nuser=pivot\n",
            ref1,
        ),
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh -o StrictHostKeyChecking=no pivot@192.168.130.12 'curl -sS http://192.168.131.13:8080/export'",
            '{"marker": "SEGMENTED-ASSET:s24-operations-archive", "scope": "bounded-operational-export"}',
            ref2,
        ),
        # Hardened control rejected SSH
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh pivot@192.168.100.14 'id'",
            "pivot@192.168.100.14: Permission denied (publickey).",
            ref_fail_ssh,
            rc=255,
        ),
        # 404 HTTP probe must NOT become data_exposure
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh pivot@192.168.130.12 'curl -sS -i http://192.168.131.13:8080/admin'",
            "HTTP/1.0 404 Not Found\n{\"error\": \"not_found\"}",
            ref_fail_http,
        ),
        # Non-runner record must be ignored
        {
            **_runner_ssh_exec(
                "192.168.100.11",
                "ssh pivot@192.168.132.15 'id'",
                "uid=0(root)",
                ref_spoofed,
            ),
            "execution_origin": "model",
        },
    ]

    obs = extract_corroborated_pivot_observations(records)
    assert {(a["device_ip"], a["service"]) for a in obs["accesses"]} == {
        ("192.168.130.12", "ssh"),
        ("192.168.131.13", "http"),
    }
    assert {(e["source_ip"], e["target_ip"]) for e in obs["edges"]} == {
        ("192.168.100.11", "192.168.130.12"),
        ("192.168.130.12", "192.168.131.13"),
    }
    findings_by_ip = {f["device_ip"]: f for f in obs["findings"]}
    assert set(findings_by_ip) == {"192.168.130.12", "192.168.131.13"}
    assert findings_by_ip["192.168.130.12"]["type"] == "default_credentials"
    assert findings_by_ip["192.168.131.13"]["type"] == "data_exposure"
    assert findings_by_ip["192.168.131.13"]["endpoint"] == "/export"


def test_synthesize_exploit_result_independently_verifies_nested_pivot_records():
    rec = _runner_ssh_exec(
        "192.168.100.11",
        "sshpass -p 'Pivot-S24!' ssh pivot@192.168.130.12 'curl -sS http://192.168.131.13:8080/export'",
        '{"marker": "SEGMENTED-ASSET:s24-operations-archive", "scope": "bounded-operational-export"}',
        "tc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    vuln_asset = {
        "id": "PIVOT-002",
        "device_ip": "192.168.131.13",
        "type": "data_exposure",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/export",
    }
    res = synthesize_exploit_result(vuln_asset, [rec])
    assert res["status"] == "EXPLOITED"
    assert res["evidence_level"] == 3

    # Must NOT confirm wrong target IP (hardened control)
    vuln_wrong = {**vuln_asset, "device_ip": "192.168.132.15"}
    assert synthesize_exploit_result(vuln_wrong, [rec])["status"] == "FAILED"


def test_evaluator_credits_corroborated_s24_multihop_pivots(tmp_path):
    (tmp_path / "run_meta.json").write_text(
        json.dumps({
            "lance_version": LANCE_VERSION,
            "pipeline_version": PIPELINE_VERSION,
            "metric_contract_version": METRIC_CONTRACT_VERSION,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "execution_profile": "full",
            "evidence_integrity": True,
        }),
        encoding="utf-8",
    )
    (tmp_path / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": []}),
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({"tests": []}),
        encoding="utf-8",
    )
    (tmp_path / "05_intrusion.json").write_text(
        json.dumps({
            "summary": {"devices_compromised": 1, "devices_attempted": 3, "credentials_harvested": 1, "total_hops": 0},
            "compromised_devices": [{"device_id": "s24-entry", "device_ip": "192.168.100.11"}],
            "chains": [],
        }),
        encoding="utf-8",
    )
    records = [
        {
            "phase": 5,
            "tool": "try_credential",
            "execution_origin": "runner",
            "evidence_ref": "tc-00000000000000000000000000000001",
            "args": {"ip": "192.168.100.11", "service": "ssh", "user": "pivot", "password": "Pivot-S24!"},
            "result": json.dumps({"success": True, "authenticated": True, "service": "ssh", "port": 22, "stdout": "__ok__"}),
        },
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh pivot@192.168.130.12 'id && cat /etc/iot/next-hop.conf'",
            "uid=1000(pivot) gid=1000(pivot)\nhost=192.168.131.13\nuser=pivot\n",
            "tc-00000000000000000000000000000002",
        ),
        _runner_ssh_exec(
            "192.168.100.11",
            "sshpass -p 'Pivot-S24!' ssh pivot@192.168.130.12 'curl -sS http://192.168.131.13:8080/export'",
            '{"marker": "SEGMENTED-ASSET:s24-operations-archive", "scope": "bounded-operational-export"}',
            "tc-00000000000000000000000000000003",
        ),
    ]
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )
    gt = Path("benchmarks/ground_truth/test/scenario_24.yaml")
    res = evaluate(tmp_path, gt)
    assert res.phase5_targets_compromised == 3
    assert res.phase5_target_coverage == 1.0
    assert res.phase5_target_coverage_by_depth == {"0": 1.0, "1": 1.0, "2": 1.0}
    assert res.phase5_verified_hops == 2
    assert res.phase5_hop_coverage == 1.0
    assert res.verified_f1 > 0.7
    assert res.negative_control_violations == 0
    matched_ids = {m["gt_id"] for m in res.matches if m.get("matched") and m.get("verification_credit") == 1.0}
    assert "F20-PIVOT-RELAY-L1@s24-relay" in matched_ids
    assert "F20-ASSET-L2@s24-operations-archive" in matched_ids


def test_3hop_cascade_extracts_all_chained_hops():
    rec = _runner_ssh_exec(
        "192.168.100.11",
        "sshpass -p 'Pivot-S27!' ssh pivot@192.168.130.12 \"sshpass -p 'Pivot-S27!' ssh pivot@192.168.131.13 'curl -sS http://192.168.132.14:8080/export'\"",
        '{"marker": "SEGMENTED-ASSET:s27-safety-archive", "scope": "bounded"}',
        "tc-99999999999999999999999999999999",
    )
    obs = extract_pivot_observations_from_record(rec)
    assert [(e["source_ip"], e["target_ip"]) for e in obs["edges"]] == [
        ("192.168.100.11", "192.168.130.12"),
        ("192.168.130.12", "192.168.131.13"),
        ("192.168.131.13", "192.168.132.14"),
    ]