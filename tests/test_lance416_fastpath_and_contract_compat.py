"""LANCE 4.16 tests: Phase 4 fast-path refutations and lance-4.10+ evidence contract compatibility."""
from __future__ import annotations

import json

from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    is_compatible_evidence_contract,
)


def test_evidence_contract_compatibility_accepts_lance410_plus_and_rejects_legacy():
    assert is_compatible_evidence_contract(EVIDENCE_CONTRACT_VERSION) is True
    for ver in ("lance-4.10", "lance-4.12", "lance-4.13", "lance-4.14", "lance-4.15", "lance-4.16"):
        assert is_compatible_evidence_contract(ver) is True
    for bad in (None, "", "legacy", "evidence-v2", "evidence-v8", "evidence-v9", "lance-3.9", "lance-4.9"):
        assert is_compatible_evidence_contract(bad) is False


def test_fast_path_refutes_pubkey_only_ssh_but_keeps_password_enabled_ssh():
    vuln = {"type": "default_credentials", "service": "ssh", "port": 22}
    verdict = {"status": "FAILED", "evidence": "SSH authentication failed"}

    pubkey_only = [{
        "tool": "ssh_login",
        "result": json.dumps({"stdout": "", "stderr": "root@192.168.100.14: Permission denied (publickey).", "return_code": 255}),
    }]
    assert is_phase4_fast_path_refuted(vuln, verdict, pubkey_only) is True

    pw_enabled = [{
        "tool": "ssh_login",
        "result": json.dumps({"stdout": "", "stderr": "root@192.168.100.17: Permission denied (publickey,password).", "return_code": 255}),
    }]
    assert is_phase4_fast_path_refuted(vuln, verdict, pw_enabled) is False


def test_fast_path_refutes_ftp_530_mysql_1045_and_insecure_update_404():
    verdict = {"status": "FAILED", "evidence": "Rejected"}
    assert is_phase4_fast_path_refuted(
        {"type": "no_auth", "service": "ftp"},
        verdict,
        [{"tool": "ftp_list", "result": json.dumps({"stdout": "530 Login incorrect.", "stderr": ""})}],
    ) is True
    assert is_phase4_fast_path_refuted(
        {"type": "no_auth", "service": "mysql"},
        verdict,
        [{"tool": "mysql_query", "result": json.dumps({"stdout": "", "stderr": "ERROR 1045 (28000): Access denied"})}],
    ) is True
    assert is_phase4_fast_path_refuted(
        {"type": "insecure_update", "service": "http", "endpoint": "/update"},
        verdict,
        [{"tool": "http_request", "result": json.dumps({"status_code": 405, "body": "Method Not Allowed"})}],
    ) is True
