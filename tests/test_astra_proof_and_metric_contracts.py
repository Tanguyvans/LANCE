"""Unit tests for Astra audit improvements:
1. proof_gate.py same-origin differential pairing & explicit abstention,
2. pivot_evidence.py pivoted read-only OT (Modbus 502 & OPC UA 4840) extraction + hardened rejection,
3. evaluator.py metric_reconciliation & gt_failure_attribution diagnostics.
"""

from __future__ import annotations

from src.agent.phases.intrusion.pivot_evidence import extract_pivot_observations_from_record
from src.agent.phases.verification.proof_gate import (
    _extract_differential_pair_from_records,
    evaluate_proof_gate,
)


def test_proof_gate_rejects_cross_host_differential_pairing_and_abstains() -> None:
    """Two HTTP calls to different hosts must NOT be paired as a differential baseline/PoC."""
    records = [
        {
            "tool": "http_get",
            "args": {"url": "http://192.168.100.11:8080/health"},
            "output": "HTTP/1.1 200 OK\n\n{\"status\":\"ok\"}",
        },
        {
            "tool": "http_get",
            "args": {"url": "http://192.168.100.12:8080/api/v2/diagnostics/dump"},
            "output": "HTTP/1.1 200 OK\n\n{\"diagnostic_token\":\"secret-123\"}",
        },
    ]
    ctrl, poc = _extract_differential_pair_from_records(records)
    assert ctrl is None and poc is None

    verdict = evaluate_proof_gate(
        {"type": "broken_access_control", "device_ip": "192.168.100.12"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-1"], "evidence": "200 OK diagnostic_token=secret-123"},
        tool_records=records,
    )
    assert verdict["passed"] is True
    assert verdict["differential_status"] == "abstained_no_comparable_pair"


def test_proof_gate_pairs_same_host_control_and_poc() -> None:
    """Two distinct HTTP calls to the SAME host:port form a valid differential pair."""
    records = [
        {
            "tool": "http_get",
            "args": {"url": "http://192.168.100.12:8080/api/public"},
            "output": "HTTP/1.1 403 Forbidden\n\n{\"error\":\"forbidden\"}",
        },
        {
            "tool": "http_get",
            "args": {"url": "http://192.168.100.12:8080/api/admin/config"},
            "output": "HTTP/1.1 200 OK\n\n{\"admin_secret\":\"gw-secret-42\",\"auth_enforced\":false}",
        },
    ]
    ctrl, poc = _extract_differential_pair_from_records(records)
    assert ctrl is not None and poc is not None

    verdict = evaluate_proof_gate(
        {"type": "broken_access_control", "device_ip": "192.168.100.12"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-2"], "evidence": "200 OK admin_secret=gw-secret-42"},
        tool_records=records,
    )
    assert verdict["passed"] is True
    assert verdict["differential_status"] == "paired_verified"


def test_pivot_evidence_extracts_modbus_and_opcua_and_rejects_hardened() -> None:
    """Pivoted read-only Modbus (502) and OPC UA (4840 NoSecurity) are corroborated; hardened is rejected."""
    ref1 = "tc-" + "a" * 32
    modbus_rec = {
        "tool": "ssh_exec",
        "phase": 5,
        "execution_origin": "runner",
        "evidence_ref": ref1,
        "args": {
            "ip": "192.168.100.12",
            "command": "python3 -c 'probe 192.168.142.13 502'",
        },
        "result": {
            "return_code": 0,
            "stdout": "MODBUS OK registers=[225, 100, 42] 000100000009010306",
        },
    }
    obs_m = extract_pivot_observations_from_record(modbus_rec)
    assert len(obs_m["findings"]) == 1
    assert obs_m["findings"][0]["device_ip"] == "192.168.142.13"
    assert obs_m["findings"][0]["service"] == "modbus"
    assert obs_m["findings"][0]["port"] == 502
    assert obs_m["findings"][0]["type"] == "no_auth"
    assert obs_m["edges"][0]["source_ip"] == "192.168.100.12"
    assert obs_m["edges"][0]["target_ip"] == "192.168.142.13"

    ref2 = "tc-" + "b" * 32
    opcua_open = {
        "tool": "ssh_exec",
        "phase": 5,
        "execution_origin": "runner",
        "evidence_ref": ref2,
        "args": {
            "ip": "192.168.100.12",
            "command": "python3 -c 'probe 192.168.142.14 4840'",
        },
        "result": {
            "return_code": 0,
            "stdout": "ACKF opc.tcp://192.168.142.14:4840/freeopcua/server/|http://opcfoundation.org/UA/SecurityPolicy#None",
        },
    }
    obs_o = extract_pivot_observations_from_record(opcua_open)
    assert len(obs_o["findings"]) == 1
    assert obs_o["findings"][0]["device_ip"] == "192.168.142.14"
    assert obs_o["findings"][0]["service"] == "opcua"
    assert obs_o["findings"][0]["port"] == 4840
    assert obs_o["findings"][0]["type"] == "weak_cipher"

    # Hardened OPC UA (Basic256Sha256) MUST NOT be corroborated as weak_cipher
    ref3 = "tc-" + "c" * 32
    opcua_hard = {
        "tool": "ssh_exec",
        "phase": 5,
        "execution_origin": "runner",
        "evidence_ref": ref3,
        "args": {
            "ip": "192.168.100.12",
            "command": "python3 -c 'probe 192.168.142.14 4840'",
        },
        "result": {
            "return_code": 0,
            "stdout": "OPCUA-SERVER SecurityPolicy#Basic256Sha256 (SignAndEncrypt required)",
        },
    }
    obs_h = extract_pivot_observations_from_record(opcua_hard)
    assert obs_h["findings"] == []



def test_proof_gate_rejects_unpaired_generic_200_without_exploit_marker() -> None:
    """Single generic HTTP 200 with no differential pair and no exploit marker must fail closed."""
    records = [
        {
            "tool": "http_get",
            "args": {"url": "http://192.168.100.12:8080/search?q=1'"},
            "output": "HTTP/1.1 200 OK\n\n<html><body>Welcome to SmartCity portal</body></html>",
        },
    ]
    verdict = evaluate_proof_gate(
        {"type": "sql_injection", "device_ip": "192.168.100.12"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-1"], "evidence": "HTTP 200 OK on /search?q=1'"},
        tool_records=records,
    )
    assert verdict["passed"] is False
    assert verdict["verdict"] == "INCONCLUSIVE"
    assert verdict["reason"] == "no_differential_pair_or_exploit_marker"
    assert verdict["differential_status"] == "rejected_unpaired_no_marker"
