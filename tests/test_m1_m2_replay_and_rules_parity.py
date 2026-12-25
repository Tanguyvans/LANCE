"""Regression tests for M1+M2 — Offline Replay Fidelity, Rules Partial-Status Fix,
Rules Deterministic Chaining Parity, and Scanner publickey-only SSH Guard.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.agent.phases.verification import rules as rules_verify
from src.agent.tools.outcomes import tool_execution_failed
from src.benchmark.offline_replay import replay_phase4_qualification


def test_rules_ssh_permission_denied_is_access_denied_not_tool_error() -> None:
    """Clean SSH authentication refusal is a completed negative probe, not a worker error."""
    denied_255 = {
        "return_code": 255,
        "stdout": "",
        "stderr": "admin@192.168.100.1: Permission denied (publickey,password).",
        "success": False,
    }
    denied_5 = {
        "return_code": 5,
        "stdout": "",
        "stderr": "Permission denied, please try again.",
    }
    conn_refused = {
        "return_code": 255,
        "stdout": "",
        "stderr": "ssh: connect to host 192.168.100.1 port 22: Connection refused",
    }

    assert rules_verify._observation(denied_255, tool="ssh_login") == "access_denied"
    assert rules_verify._observation(denied_5, tool="ssh_login") == "access_denied"
    assert rules_verify._observation(conn_refused, tool="ssh_login") == "tool_error"
    assert tool_execution_failed("ssh_login", denied_255) is False
    assert tool_execution_failed("ssh_login", denied_5) is False
    assert tool_execution_failed("ssh_login", conn_refused) is True


def test_offline_replay_preserves_merged_provenance_and_baseline_parity(tmp_path: Path) -> None:
    """Replay must reconstruct records from merged_vuln_ids + evidence_refs AND apply host baselines."""
    run_dir = tmp_path / "run_merged"
    run_dir.mkdir()
    (run_dir / "run_meta.json").write_text(json.dumps({"run_id": "r-m", "audit_mode": "hybrid"}), encoding="utf-8")
    (run_dir / "03_vuln_analysis.json").write_text(
        json.dumps({
            "vulnerabilities": [
                {
                    "id": "VULN-001",
                    "device_id": "web-1",
                    "device_ip": "192.168.100.10",
                    "type": "data_exposure",
                    "service": "http",
                    "port": 80,
                    "endpoint": "/.env",
                    "merged_vuln_ids": ["VULN-002"],
                },
                {
                    "id": "VULN-009",
                    "device_id": "gw-1",
                    "device_ip": "192.168.100.20",
                    "type": "broken_access_control",
                    "service": "http",
                    "port": 8080,
                    "endpoint": "/admin",
                },
            ]
        }),
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "VULN-001",
                    "merged_vuln_ids": ["VULN-002"],
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence_refs": ["tc-merged-proof"],
                },
                {
                    "vuln_id": "VULN-009",
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence_refs": ["tc-catchall-bypass"],
                },
            ]
        }),
        encoding="utf-8",
    )
    catch_all = '{"service": "gw", "status": "ok"}'
    ledger = [
        # Proof recorded under merged sibling vuln_id VULN-002
        {
            "vuln_id": "VULN-002",
            "evidence_ref": "tc-merged-proof",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.10/.env", "method": "GET"},
            "result": json.dumps({"status_code": 200, "body": "DB_PASSWORD=supersecret\nAPI_KEY=abc123"}),
        },
        # Earlier phase root baseline on gw-1:8080
        {
            "vuln_id": "",
            "evidence_ref": "tc-gw-root",
            "tool": "http_get",
            "args": {"url": "http://192.168.100.20:8080/"},
            "result": json.dumps({"status_code": 200, "body": catch_all}),
        },
        # Bypass probe on gw-1:8080 returning identical catch-all body
        {
            "vuln_id": "VULN-009",
            "evidence_ref": "tc-catchall-bypass",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.20:8080//admin", "method": "GET"},
            "result": json.dumps({"status_code": 200, "body": catch_all}),
        },
    ]
    (run_dir / "tool_calls.jsonl").write_text("\n".join(json.dumps(r) for r in ledger) + "\n", encoding="utf-8")

    rep = replay_phase4_qualification(run_dir, include_projected_tests=True)
    assert rep["available"] is True
    assert rep["merged_provenance_preserved_count"] == 1
    assert rep["unresolved_archived_refs_count"] == 0
    by_id = {t["vuln_id"]: t for t in rep["_projected_tests"]}
    # Merged provenance keeps VULN-001 CONFIRMED
    assert by_id["VULN-001"]["status"] == "CONFIRMED"
    assert by_id["VULN-001"]["merged_vuln_ids"] == ["VULN-002"]
    # Baseline parity rejects VULN-009 catch-all false confirmation
    assert by_id["VULN-009"]["status"] == "FAILED"


def test_scanner_ssh_default_creds_skips_publickey_only_hosts() -> None:
    """When ssh-auth-methods explicitly confirms publickey-only (no password), do not emit default_credentials."""
    from src.agent.scanner import _extract_ssh_default_creds

    device = {"id": "ssh-hardened", "ip": "192.168.100.16", "role": "ssh_server"}
    entries_pk_only = [{
        "tool": "nmap_scan",
        "kwargs": {"ports": "22", "scripts": "ssh-auth-methods"},
        "result": json.dumps({
            "return_code": 0,
            "stdout": "22/tcp open ssh\n| ssh-auth-methods:\n|   Supported authentication methods:\n|_    publickey\n",
        }),
    }]
    assert _extract_ssh_default_creds(entries_pk_only, device, "ssh") == []

    entries_pw = [{
        "tool": "nmap_scan",
        "kwargs": {"ports": "22", "scripts": "ssh-auth-methods"},
        "result": json.dumps({
            "return_code": 0,
            "stdout": "22/tcp open ssh\n| ssh-auth-methods:\n|   Supported authentication methods:\n|     publickey\n|_    password\n",
        }),
    }]
    assert len(_extract_ssh_default_creds(entries_pw, device, "ssh")) == 1
