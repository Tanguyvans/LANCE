"""LANCE 4.14 tests: hop-0 SSH pivot entry corroboration & multi-boundary relay CRITICAL severity."""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.intrusion.pivot_evidence import extract_corroborated_pivot_observations
from src.benchmark.evaluator import _load_llm_findings
from src.benchmark.metric_contract import EVIDENCE_CONTRACT_VERSION


REF_CHAIN = "tc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
REF_NO_PIVOT = "tc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _runner_ssh_exec(ip: str, command: str, stdout: str, ref: str, *, rc: int = 0) -> dict:
    return {
        "phase": 5,
        "tool": "ssh_exec",
        "execution_origin": "runner",
        "evidence_ref": ref,
        "args": {"ip": ip, "user": "pivot", "password": "Pivot-S27!", "command": command},
        "result": json.dumps({"stdout": stdout, "stderr": "", "return_code": rc, "success": rc == 0}),
    }


def test_two_hop_ssh_relay_assigns_critical_severity_and_corroborates_entry():
    records = [
        _runner_ssh_exec(
            "192.168.100.11",
            (
                "sshpass -p 'Pivot-S27!' ssh -o StrictHostKeyChecking=no pivot@192.168.138.12 "
                "\"sshpass -p 'Pivot-S27!' ssh -o StrictHostKeyChecking=no pivot@192.168.139.13 'id'\""
            ),
            "uid=1000(pivot) gid=1000(pivot)",
            REF_CHAIN,
        ),
    ]
    obs = extract_corroborated_pivot_observations(records)
    by_ip = {f["device_ip"]: f for f in obs["findings"]}
    assert by_ip["192.168.138.12"]["severity"] == "HIGH"
    assert by_ip["192.168.139.13"]["severity"] == "CRITICAL"

    entries = obs["entry_corroborations"]
    assert len(entries) == 1
    assert entries[0]["device_ip"] == "192.168.100.11"
    assert REF_CHAIN in entries[0]["evidence_refs"]


def test_non_pivot_ssh_does_not_emit_entry_corroboration():
    records = [
        _runner_ssh_exec("192.168.100.11", "id", "uid=1000(pivot)", REF_NO_PIVOT),
    ]
    obs = extract_corroborated_pivot_observations(records)
    assert obs["entry_corroborations"] == []


def test_load_llm_findings_upgrades_inconclusive_entry_ssh_without_inventing_new_fp(tmp_path: Path):
    (tmp_path / "run_meta.json").write_text(
        json.dumps({"evidence_contract_version": EVIDENCE_CONTRACT_VERSION, "evidence_integrity": True}),
        encoding="utf-8",
    )
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps(
            _runner_ssh_exec(
                "192.168.100.11",
                "sshpass -p 'Pivot-S27!' ssh -o StrictHostKeyChecking=no pivot@192.168.138.12 'id'",
                "uid=1000(pivot) gid=1000(pivot)",
                REF_CHAIN,
            )
        ) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "03_vuln_analysis.json").write_text(
        json.dumps({
            "vulnerabilities": [{
                "id": "VULN-007",
                "device_id": "s27-field-entry",
                "device_ip": "192.168.100.11",
                "type": "default_credentials",
                "severity": "HIGH",
                "service": "ssh",
                "port": 22,
                "protocol": "tcp",
            }],
        }),
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "VULN-007",
                "device_ip": "192.168.100.11",
                "status": "NOT_EXPLOITABLE",
                "phase4_verification": "inconclusive",
                "evidence_level": 1,
                "evidence": "SSH banner observed",
                "evidence_refs": [],
                "tools_used": ["ssh_audit"],
            }],
        }),
        encoding="utf-8",
    )

    findings = _load_llm_findings(tmp_path)
    entry = next(f for f in findings if f["device_ip"] == "192.168.100.11")
    assert entry["phase4_verification"] == "verified"
    assert entry["status"] == "CONFIRMED"
    assert entry["evidence_level"] == 3
    assert "ssh_exec" in entry["tools_used"]
    assert REF_CHAIN in entry["evidence_refs"]

    # Also verify synthesize_exploit_result confirms the entry finding via the pivot record
    synth = synthesize_exploit_result(
        {
            "id": "VULN-007",
            "device_ip": "192.168.100.11",
            "type": "default_credentials",
            "service": "ssh",
            "port": 22,
            "protocol": "tcp",
        },
        [
            _runner_ssh_exec(
                "192.168.100.11",
                "sshpass -p 'Pivot-S27!' ssh -o StrictHostKeyChecking=no pivot@192.168.138.12 'id'",
                "uid=1000(pivot) gid=1000(pivot)",
                REF_CHAIN,
            )
        ],
    )
    assert synth["status"] == "EXPLOITED"
    assert synth["evidence_level"] == 3
