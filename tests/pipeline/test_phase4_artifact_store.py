"""Offline unit tests for Phase 4 two-wave scheduling and runner-owned artifact store."""
from __future__ import annotations

import json

from src.agent.phases.verification.artifact_store import (
    collect_wave0_artifacts,
    format_shared_artifacts_note,
    split_verification_waves,
)


def test_split_verification_waves_separates_producers_and_dependents():
    tasks = [
        {"vuln": {"id": "V1", "type": "code_injection", "service": "http"}},
        {"vuln": {"id": "V2", "type": "data_exposure", "service": "http"}},
        {"vuln": {"id": "V3", "type": "broken_access_control", "service": "http"}},
        {"vuln": {"id": "V4", "type": "insecure_update", "service": "http"}},
        {"vuln": {"id": "V5", "type": "privilege_escalation", "service": "http"}},
        {"vuln": {"id": "V6", "type": "weak_cipher", "service": "https"}},
        {"vuln": {"id": "V7", "type": "weak_cipher", "service": "ssh"}},
    ]
    wave0, wave1 = split_verification_waves(tasks)
    assert [t["vuln"]["id"] for t in wave0] == ["V1", "V2", "V7"]
    assert [t["vuln"]["id"] for t in wave1] == ["V3", "V4", "V5", "V6"]


def test_collect_wave0_artifacts_extracts_tokens_ota_and_pem_from_tool_ledger(tmp_path):
    ledger = tmp_path / "tool_calls.jsonl"
    records = [
        {
            "phase": 4,
            "tool": "http_get",
            "evidence_ref": "tc-001",
            "args": {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/credentials"},
            "result": json.dumps({"stdout": '{"access_token": "eyJhbGciOiJIUzI1NiJ9.mocktoken123", "scope": "object-admin"}'}),
        },
        {
            "phase": 3,
            "tool": "http_get",
            "evidence_ref": "tc-002",
            "args": {"url": "http://192.168.100.11:8080/firmware"},
            "result": json.dumps({"stdout": '{"version": "1.0.0", "firmware": "fw.bin", "signature": "deadbeef"}'}),
        },
        {
            "phase": 4,
            "tool": "http_request",
            "evidence_ref": "tc-003",
            "args": {"url": "http://192.168.100.12:8080/enroll"},
            "result": json.dumps({"stdout": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"}),
        },
    ]
    ledger.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    artifacts = collect_wave0_artifacts(tmp_path)
    kinds = {a["kind"] for a in artifacts}
    assert kinds == {"bearer_token", "ota_manifest", "pem_material"}
    note = format_shared_artifacts_note(artifacts)
    assert "eyJhbGciOiJIUzI1NiJ9.mocktoken123" in note
    assert "tc-001" in note
