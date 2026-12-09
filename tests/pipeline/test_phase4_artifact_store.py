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


def test_ssrf_canonical_projection_and_wave_routing():
    from src.agent.finding_policy import normalise_full_finding_semantics

    ssrf_finding = {
        "id": "S18-1",
        "type": "privilege_escalation",
        "service": "http",
        "endpoint": "/fetch",
        "details": "SSRF via /fetch?url=http://metadata/credentials exposes access_token",
    }
    normalise_full_finding_semantics(ssrf_finding)
    assert ssrf_finding["type"] == "code_injection"
    assert ssrf_finding["_semantic_origin"] == "ssrf_canonical_projection"

    non_ssrf_iam = {
        "id": "S18-2",
        "type": "privilege_escalation",
        "service": "http",
        "endpoint": "/iam/token",
        "details": "Over-privileged IAM role grants object-admin scope",
    }
    normalise_full_finding_semantics(non_ssrf_iam)
    assert non_ssrf_iam["type"] == "privilege_escalation"

    tasks = [
        {
            "vuln": {
                "id": "W0-SSRF",
                "type": "privilege_escalation",
                "service": "http",
                "endpoint": "/fetch",
                "details": "SSRF url=http://10.0.0.2/metadata returns token",
            }
        },
        {
            "vuln": {
                "id": "W0-OPEN",
                "type": "data_exposure",
                "service": "http",
                "endpoint": "/manifests",
                "details": "Unauthenticated firmware manifest listing",
            }
        },
        {
            "vuln": {
                "id": "W1-BUCKET",
                "type": "data_exposure",
                "service": "http",
                "endpoint": "/objects/secret.json",
                "details": "Private object-store bucket returns 401 without Bearer token",
            }
        },
    ]
    wave0, wave1 = split_verification_waves(tasks)
    assert [t["vuln"]["id"] for t in wave0] == ["W0-SSRF", "W0-OPEN"]
    assert [t["vuln"]["id"] for t in wave1] == ["W1-BUCKET"]
