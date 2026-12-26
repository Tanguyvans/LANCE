"""Unit tests for O3 Pack 1: ssh_audit rc in {0,2,3} evidence taxonomy,
negated HTTP 401/403 regex in finding_policy, CHAIN-* report cards, and
Phase 4 artifact_chain deduplication."""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.finding_policy import finding_semantic_issue
from src.agent.phases.report import sections
from src.benchmark.metrics.evidence_taxonomy import _record_executed_successfully


def test_ssh_audit_rc2_rc3_with_stdout_counts_as_successful():
    assert _record_executed_successfully({
        "tool": "ssh_audit",
        "result": json.dumps({"return_code": 3, "stdout": "(kex) diffie-hellman-group14-sha1 -- [fail]"}),
    }) is True
    assert _record_executed_successfully({
        "tool": "ssh_audit",
        "result": json.dumps({"return_code": 2, "stdout": "(kex) warn"}),
    }) is True
    # Empty stdout or non-ssh_audit rc=3 still fails closed
    assert _record_executed_successfully({
        "tool": "ssh_audit",
        "result": json.dumps({"return_code": 3, "stdout": ""}),
    }) is False
    assert _record_executed_successfully({
        "tool": "http_request",
        "result": json.dumps({"return_code": 3, "stdout": "error"}),
    }) is False


def test_finding_policy_negated_401_403_pair_does_not_exclude_no_auth():
    finding = {
        "type": "no_auth",
        "service": "http",
        "endpoint": "/api/users",
        "evidence": "GET /api/users returns 200 JSON user list (no 401/403 challenge)",
        "details": "Unauthenticated access to /api/users without 401/403",
    }
    assert not finding_semantic_issue(finding)

    # Genuine 403 barrier without 200 is still rejected
    blocked = {
        "type": "no_auth",
        "service": "http",
        "endpoint": "/admin",
        "evidence": "HTTP/1.1 403 Forbidden",
        "details": "Access denied",
    }
    assert finding_semantic_issue(blocked)


def test_report_sections_accepts_artifact_chain_without_unmatched_test_orphan(tmp_path: Path):
    (tmp_path / "03_vuln_analysis.json").write_text(json.dumps({
        "vulnerabilities": [{
            "id": "VULN-001",
            "device_id": "dev-1",
            "device_ip": "192.168.100.10",
            "type": "data_exposure",
            "service": "http",
            "port": 8080,
            "endpoint": "/creds",
        }]
    }), encoding="utf-8")
    (tmp_path / "04_exploitation.json").write_text(json.dumps({
        "tests": [
            {
                "vuln_id": "VULN-001",
                "device_id": "dev-1",
                "device_ip": "192.168.100.10",
                "vuln_type": "data_exposure",
                "service": "http",
                "port": 8080,
                "status": "CONFIRMED",
                "evidence_refs": [],
            },
            {
                "vuln_id": "CHAIN-4de7e46e",
                "origin": "artifact_chain",
                "device_id": "mqtt-1",
                "device_ip": "192.168.100.15",
                "vuln_type": "privilege_escalation",
                "service": "mqtt",
                "port": 1883,
                "endpoint": "#",
                "status": "CONFIRMED",
                "causal_prereqs": ["artifact://cred/1"],
                "evidence_refs": [],
            },
        ]
    }), encoding="utf-8")
    (tmp_path / "tool_calls.jsonl").write_text("", encoding="utf-8")

    cards, summary = sections.build_cards(tmp_path, {"exploitation": "completed"})
    assert summary["unmatched_tests"] == 0
    chained = [c for c in cards if c["key"].startswith("chained-")]
    assert len(chained) == 1
    assert chained[0]["source_issue"] is None
    assert chained[0]["kind"] == "finding"
    assert not any(c.get("source_issue") == "unmatched_test" for c in cards)
