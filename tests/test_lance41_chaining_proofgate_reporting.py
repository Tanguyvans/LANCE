"""Offline unit tests for lance-4.1 (Étape B): symbolic artifact_ref handles, proof_gate anti-FP, conservative web hardening, and Phase 6 LLM scope cap."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.agent.core.executor import wrap_tool
from src.agent.execution_profiles import EXECUTION_PROFILES
from src.agent.finding_policy import finding_semantic_issue
from src.agent.phases.analysis.hybrid_router import classify_device
from src.agent.phases.report import sections
from src.agent.phases.verification.artifact_store import (
    ARTIFACT_STORE_FILENAME,
    collect_wave0_artifacts,
    format_shared_artifacts_note,
    resolve_artifact_refs,
)
from src.agent.phases.verification.proof_gate import (
    check_differential_poc,
    evaluate_proof_gate,
)
from src.benchmark.metric_contract import PIPELINE_VERSION


def _fake_run(tmp_path: Path):
    return SimpleNamespace(
        run_dir=tmp_path,
        context={"target_subnet": "192.168.100.0/24", "host_profiles": {}, "ot_write_allowlist": []},
        excluded_ips=None,
        max_tool_calls=50,
        _tool_call_count=0,
        _artifact_log_lock=threading.Lock(),
        _stop_event=None,
        _evidence_integrity_failed=False,
        _execution_limit_reason=None,
        max_duration_s=None,
        _run_started=None,
        tracker=None,
        cve_lookup_policy="cache_only",
        benchmark_split="dev-public",
        experiment_scope=None,
        decision_policy="hybrid",
    )


def test_symbolic_artifact_ref_preserves_full_pem_without_truncation(tmp_path: Path):
    # Generate a >1200-byte PEM block (exceeding the legacy [:600] truncation limit)
    pem_body = "\n".join(["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + f"{i:04d}" * 4 for i in range(25)])
    full_pem = f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----"
    assert len(full_pem) > 1200

    ledger = tmp_path / "tool_calls.jsonl"
    ledger.write_text(
        json.dumps({
            "phase": 4,
            "tool": "http_request",
            "evidence_ref": "tc-pem-1",
            "args": {"url": "http://192.168.100.12:8080/enroll"},
            "result": json.dumps({"stdout": full_pem}),
        }) + "\n",
        encoding="utf-8",
    )

    artifacts = collect_wave0_artifacts(tmp_path)
    assert len(artifacts) == 1
    item = artifacts[0]
    assert item["kind"] == "pem_material"
    assert item["artifact_ref"].startswith("artifact://pem_material/")
    assert item["value"] == full_pem
    assert (tmp_path / ARTIFACT_STORE_FILENAME).is_file()

    # Prompt note stays compact and carries the symbolic handle
    note = format_shared_artifacts_note(artifacts)
    assert item["artifact_ref"] in note
    assert len(note) < len(full_pem)

    # Tool executor resolves symbolic handle transparently while keeping log compact
    resolved = resolve_artifact_refs(tmp_path, {"cert_pem": item["artifact_ref"]})
    assert resolved["cert_pem"] == full_pem

    run = _fake_run(tmp_path)
    received = {}
    wrapped = wrap_tool(
        run,
        {"name": "mtls_request", "function": lambda **kw: received.update(kw) or '{"ok": true}'},
        phase=4,
    )
    wrapped["function"](url="https://192.168.100.12:8443/admin", key_pem=item["artifact_ref"])
    assert received["key_pem"] == full_pem

    # Also unwrap http_request JSON envelope {"status_code": 200, "body": "-----BEGIN ..."}
    ledger2 = tmp_path / "env_case"
    ledger2.mkdir()
    (ledger2 / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "http_request",
            "evidence_ref": "tc-pem-2",
            "args": {"url": "http://192.168.100.11:8080/ca/private-key"},
            "result": json.dumps({"status_code": 200, "body": full_pem}),
        }) + "\n",
        encoding="utf-8",
    )
    unwrapped = collect_wave0_artifacts(ledger2)
    assert len(unwrapped) == 1
    assert unwrapped[0]["value"] == full_pem


def test_proof_gate_differential_poc_and_semantic_downgrade():
    # 1. Identical catch-all HTTP 200 between control and PoC -> downgraded
    ctrl = {"status_code": 200, "body": "<html><body>Welcome to IoT Portal</body></html>"}
    poc_same = {"status_code": 200, "body": "<html><body>Welcome to IoT Portal</body></html>"}
    diff_same = check_differential_poc(ctrl, poc_same)
    assert diff_same["distinguishable"] is False

    gate_fp = evaluate_proof_gate(
        {"type": "sqli", "service": "http", "endpoint": "/search"},
        {
            "status": "CONFIRMED",
            "evidence_refs": ["tc-10"],
            "proof": "HTTP 200 OK returned",
            "control_response": ctrl,
            "poc_response": poc_same,
        },
    )
    assert gate_fp["passed"] is False
    assert gate_fp["verdict"] == "INCONCLUSIVE"

    # 2. Genuine differential exploit marker -> passed
    poc_real = {"status_code": 200, "body": "uid=0(root) gid=0(root) groups=0(root)"}
    gate_tp = evaluate_proof_gate(
        {"type": "cmd_injection", "service": "http", "endpoint": "/ping"},
        {
            "status": "CONFIRMED",
            "evidence_refs": ["tc-11"],
            "proof": "uid=0(root) observed in response",
            "control_response": ctrl,
            "poc_response": poc_real,
        },
    )
    assert gate_tp["passed"] is True
    assert gate_tp["verdict"] == "CONFIRMED"

    # 3. Denial-only proof on broken_access_control -> downgraded
    gate_denied = evaluate_proof_gate(
        {"type": "broken_access_control", "service": "http", "endpoint": "/admin"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-12"], "proof": "403 Forbidden access denied"},
    )
    assert gate_denied["passed"] is False

    # 4. Ungrounded CVE without version or active marker -> downgraded
    gate_cve = evaluate_proof_gate(
        {"type": "rce", "service": "http", "cve": "CVE-2024-99999", "details": "Possible CVE-2024-99999"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-13"], "proof": "Server responded to GET /"},
    )
    assert gate_cve["passed"] is False
    assert gate_cve["reason"] == "ungrounded_cve_missing_version_and_active_proof"


def test_finding_policy_rejects_failed_login_but_preserves_wave1_auth_hypotheses():
    # Wave 1 dependent hypotheses (401/403 requiring upstream token) MUST survive Phase 3
    assert not finding_semantic_issue({
        "type": "broken_access_control",
        "service": "http",
        "evidence": "GET /admin returned 403 Forbidden access denied",
    })
    assert finding_semantic_issue({
        "type": "default_credentials",
        "service": "http",
        "evidence": "POST /login admin:admin returned 401 invalid credentials",
    })
    assert not finding_semantic_issue({
        "type": "default_credentials",
        "service": "http",
        "evidence": "POST /login admin:admin succeeded (200 OK, logged in as admin)",
    })

    # IPv4 / HTTP/1.1 in proof text MUST NOT fool the CVE version guard
    gate_ipv4 = evaluate_proof_gate(
        {"type": "rce", "service": "http", "cve": "CVE-2024-99999", "details": "Target 192.168.100.12 CVE-2024-99999"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-14"], "proof": "HTTP/1.1 200 OK from 192.168.100.12"},
    )
    assert gate_ipv4["passed"] is False
    assert gate_ipv4["reason"] == "ungrounded_cve_missing_version_and_active_proof"


def test_conservative_web_hardening_router():
    dev = {"id": "web-1", "ip": "192.168.100.20", "services": [{"name": "https", "port": 443}]}

    # Generic 200 or 404 MUST NOT be treated as hardened -> Deep-Path
    generic_404 = {"findings": [], "scan_results": [{"tool": "http_get", "result": {"status_code": 404, "stdout": "Not Found"}}]}
    assert classify_device(dev, generic_404).route == "deep_path"

    generic_200 = {"findings": [], "scan_results": [{"tool": "http_get", "result": {"status_code": 200, "stdout": "<html>OK</html>"}}]}
    assert classify_device(dev, generic_200).route == "deep_path"

    # Explicit 401/403 + >=2 core security headers + 0 findings -> Fast-Path hardened
    hardened = {
        "findings": [],
        "scan_results": [
            {
                "tool": "curl_headers",
                "result": {
                    "status_code": 401,
                    "headers": {
                        "X-Frame-Options": "DENY",
                        "Content-Security-Policy": "default-src 'self'",
                        "X-Content-Type-Options": "nosniff",
                    },
                },
            }
        ],
    }
    decision = classify_device(dev, hardened)
    assert decision.route == "fast_path"
    assert decision.reasons == ("web_auth_and_headers_enforced",)


def test_phase6_llm_scope_and_token_cap(monkeypatch: pytest.MonkeyPatch):
    assert PIPELINE_VERSION.startswith("lance-4.")
    assert EXECUTION_PROFILES["compact"].report_max_tokens == 1024

    monkeypatch.delenv("LANCE_REPORT_LLM_SCOPE", raising=False)
    assert sections.report_llm_scope("rules") == "none"
    assert sections.report_llm_scope("hybrid") == "confirmed_only"
    assert sections.report_llm_scope("llm", hybrid_routing=True) == "confirmed_only"
    assert sections.report_llm_scope("llm") == "all"

    # Real build_cards() schema uses recorded_verification_state + hypothesis
    confirmed_card = {
        "key": "finding-0001",
        "kind": "finding",
        "title": "SQLi",
        "facts": {
            "recorded_verification_state": "confirmed",
            "hypothesis": {"device_ip": "10.0.0.1", "service": "http", "port": 80},
            "tests": [{"record": {"evidence_refs": ["tc-1"]}}],
        },
    }
    inconclusive_card = {
        "key": "finding-0002",
        "kind": "finding",
        "title": "Unproven",
        "facts": {
            "recorded_verification_state": "inconclusive",
            "hypothesis": {"device_ip": "10.0.0.1", "service": "http", "port": 80},
        },
    }
    assert sections.should_use_llm_for_card(confirmed_card, "confirmed_only") is True
    assert sections.should_use_llm_for_card(inconclusive_card, "confirmed_only") is False
    assert sections.should_use_llm_for_card(confirmed_card, "none") is False
    rendered = sections.render_deterministic_card(confirmed_card)
    assert "10.0.0.1 (http:80)" in rendered and "tc-1" in rendered

    seen: set[str] = set()
    assert sections.should_use_llm_for_card(confirmed_card, "per_host", seen) is True
    assert sections.should_use_llm_for_card(inconclusive_card, "per_host", seen) is False

    pol_no_retry = sections.generation_policy("ollama-umons", 512, allow_retry=False)
    assert pol_no_retry["token_limits"] == [512]
    assert pol_no_retry["reasoning_effort"] == "none"
