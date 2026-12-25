"""Regression tests for Vague 1 — Anti-FP, Precision & Macro vF1 Fixes:
1. Speculative uncertain / unreviewed_catalog known_cve excluded from canonical queue (preserved in raw).
2. Empty device_ip and closed ports excluded from canonical queue.
3. nuclei_scan CLI clean 0-match (rc=0, template_id set, empty stdout) + unanchored non-scoring CVEs
   refuted on Hybrid Fast-Path at 0 LLM tokens.
4. _extract_api_exec and _extract_web_upload_endpoint skip catch_all_fallback HTTP 200 clones.
5. Cross-phase collect_host_http_baseline_digests prevents catch-all proxy-bypass false confirmation.
6. SSRF markers reject benign "metadata" component strings and require real internal-credential/metadata payloads.
7. finding_policy: tool-observed 401/403 evidence overrides LLM prose on no_auth; weak_cipher allowed for ota_device.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.agent.exploit_evidence import (
    collect_host_http_baseline_digests,
    synthesize_exploit_result,
)
from src.agent.finding_policy import finding_semantic_issue
from src.agent.phases.analysis.aggregation_context import AggregationContext, AggregationInputs
from src.agent.phases.analysis.aggregation_normalization import normalize_candidates
from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted
from src.agent.scanner import _extract_api_exec, _extract_web_upload_endpoint


def test_uncertain_and_unreviewed_cves_and_empty_ip_and_closed_port_excluded(tmp_path: Path) -> None:
    ctx = AggregationContext(
        run_dir=tmp_path,
        benchmark_split="dev-public",
        surface_nodes=[
            {
                "id": "event-broker",
                "ip": "192.168.100.20",
                "role": "web_server",
                "services": [{"name": "http", "port": 8080}],
            },
        ],
        surface_roles={"event-broker": "web_server"},
        ip_to_device_id={"192.168.100.20": "event-broker"},
    )
    findings = [
        # 1. uncertain CVE (NVD returned indeterminate) -> excluded
        {
            "_candidate_id": "c1",
            "_source_kind": "model",
            "device_id": "event-broker",
            "device_ip": "192.168.100.20",
            "type": "known_cve",
            "severity": "HIGH",
            "service": "http",
            "port": 8080,
            "product": "Python",
            "cve_ids": ["CVE-2024-99999"],
            "cve_validation": {"query": "python"},
            "details": "Possible CVE-2024-99999 on Python HTTP server",
        },
        # 2. empty device_ip and unknown device_id -> excluded
        {
            "_candidate_id": "c2",
            "_source_kind": "model",
            "device_id": "ghost-host",
            "device_ip": "",
            "type": "no_auth",
            "severity": "HIGH",
            "service": "http",
            "port": 80,
            "details": "Unauthenticated endpoint",
        },
        # 3. closed port 1883 on host that only exposes 8080 -> excluded
        {
            "_candidate_id": "c3",
            "_source_kind": "model",
            "device_id": "event-broker",
            "device_ip": "192.168.100.20",
            "type": "no_auth",
            "severity": "HIGH",
            "service": "mqtt",
            "port": 1883,
            "details": "Unauthenticated MQTT broker",
        },
        # 4. valid finding on open port 8080 -> kept
        {
            "_candidate_id": "c4",
            "_source_kind": "model",
            "device_id": "event-broker",
            "device_ip": "192.168.100.20",
            "type": "broken_access_control",
            "severity": "HIGH",
            "service": "http",
            "port": 8080,
            "endpoint": "/admin",
            "details": "Admin endpoint exposed",
        },
    ]
    records = [{"candidate_id": f["_candidate_id"], "source_kind": "model", "decision": "pending"} for f in findings]
    inputs = AggregationInputs(
        findings=findings,
        records=records,
        cve_evidence={("python", "CVE-2024-99999"): {"status": "indeterminate"}},
        mqtt_observations=[],
        previous_ids={},
    )
    eligible = normalize_candidates(ctx, inputs)
    assert [e["_candidate_id"] for e in eligible] == ["c4"]
    by_id = {r["candidate_id"]: r for r in records}
    assert by_id["c1"]["decision"] == "excluded_from_canonical"
    assert by_id["c2"]["decision"] == "excluded_from_canonical"
    assert by_id["c3"]["decision"] == "excluded_from_canonical"


def test_hybrid_router_refutes_cli_nuclei_zero_match_and_unanchored_non_scoring_cve() -> None:
    failed = {"status": "FAILED", "evidence": "No match"}
    # Real CLI nuclei_scan output (no 'matches' key, template_id in args, rc=0, empty stdout)
    cli_nuclei = [{
        "tool": "nuclei_scan",
        "args": {"target": "http://192.168.100.12:8080", "template_id": "CVE-2026-32721"},
        "result": json.dumps({"return_code": 0, "stdout": "", "stderr": ""}),
    }]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "Stored XSS"},
        failed,
        cli_nuclei,
    ) is True

    # CLI nuclei with "no templates provided" in stderr must NOT count as clean 0-match
    cli_no_tpl = [{
        "tool": "nuclei_scan",
        "args": {"target": "http://192.168.100.12:8080", "template_id": "CVE-2026-32721"},
        "result": json.dumps({"return_code": 0, "stdout": "", "stderr": "[FTL] no templates provided"}),
    }]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "Stored XSS"},
        failed,
        cli_no_tpl,
    ) is False

    # CLI nuclei with non-empty structured matches MUST NOT be overridden by empty stdout
    cli_with_matches = [{
        "tool": "nuclei_scan",
        "args": {"target": "http://192.168.100.12:8080", "template_id": "CVE-2026-32721"},
        "result": json.dumps({"return_code": 0, "matches": [{"id": "CVE-2026-32721"}], "stdout": ""}),
    }]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "Stored XSS"},
        failed,
        cli_with_matches,
    ) is False

    # CLI nuclei with missing stdout key must NOT count as clean 0-match
    cli_missing_stdout = [{
        "tool": "nuclei_scan",
        "args": {"target": "http://192.168.100.12:8080", "template_id": "CVE-2026-32721"},
        "result": json.dumps({"return_code": 0}),
    }]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "Stored XSS"},
        failed,
        cli_missing_stdout,
    ) is False

    # Unanchored non-scoring speculative CVE with clean HTTP probe refuted at 0 tokens
    http_ok = [{"tool": "http_get", "result": json.dumps({"status_code": 200, "stdout": "ok"})}]
    assert is_phase4_fast_path_refuted(
        {
            "type": "known_cve",
            "service": "http",
            "cve_ids": ["CVE-2024-12345"],
            "cve_claim_status": "unverified",
            "accepted_for_scoring": False,
            "details": "Header spoofing CVE",
        },
        failed,
        http_ok,
    ) is True


def test_scanner_skips_catch_all_fallback_in_api_exec_and_upload() -> None:
    device = {"id": "s18-public-api", "ip": "192.168.100.11", "role": "web_server"}
    entries = [
        {
            "tool": "curl_headers",
            "http_response_class": "catch_all_fallback",
            "kwargs": {"url": "http://192.168.100.11:8080/api/exec"},
            "result": json.dumps({"return_code": 0, "stdout": "HTTP/1.1 200 OK\n\n{\"service\":\"public-api\"}"}),
        },
        {
            "tool": "curl_headers",
            "http_response_class": "catch_all_fallback",
            "kwargs": {"url": "http://192.168.100.11:8080/upload"},
            "result": json.dumps({"return_code": 0, "stdout": "HTTP/1.1 200 OK\n\n{\"service\":\"public-api\"}"}),
        },
    ]
    assert _extract_api_exec(entries, device, "http") == []
    assert _extract_web_upload_endpoint(entries, {**device, "role": "web_upload"}, "http") == []


def test_cross_phase_baseline_digests_block_catch_all_proxy_bypass(tmp_path: Path) -> None:
    # Non-200 HTTP responses with return_code=0 must NOT pollute baseline digests
    err_dir = tmp_path / "err_only"
    err_dir.mkdir()
    (err_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "tool": "http_get",
            "args": {"url": "http://192.168.100.10:8080/admin"},
            "result": json.dumps({"return_code": 0, "status_code": 403, "body": '{"error":"forbidden"}'}),
        })
        + "\n",
        encoding="utf-8",
    )
    assert collect_host_http_baseline_digests(err_dir, "192.168.100.10", 8080) == set()

    # Earlier phase probed "/" and observed catch-all JSON body
    catch_all_body = '{"service": "gateway", "status": "ok"}'
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "tool": "http_get",
            "args": {"url": "http://192.168.100.10:8080/"},
            "result": json.dumps({"status_code": 200, "body": catch_all_body}),
        })
        + "\n",
        encoding="utf-8",
    )
    baselines = collect_host_http_baseline_digests(tmp_path, "192.168.100.10", 8080)
    assert baselines

    # Phase 4 probes //admin for a separate vuln_id and gets the exact same catch-all body
    vuln = {
        "id": "VULN-009",
        "device_ip": "192.168.100.10",
        "type": "broken_access_control",
        "service": "http",
        "port": 8080,
        "endpoint": "/admin",
    }
    p4_records = [{
        "tool": "http_request",
        "evidence_ref": "tc-p4-1",
        "args": {"url": "http://192.168.100.10:8080//admin", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": catch_all_body}),
    }]
    verdict = synthesize_exploit_result(vuln, p4_records, extra_baseline_digests=baselines)
    assert verdict["status"] != "EXPLOITED"


def test_ssrf_markers_reject_benign_metadata_component_and_accept_real_credentials() -> None:
    vuln = {
        "id": "VULN-007",
        "device_ip": "192.168.100.11",
        "type": "code_injection",
        "service": "http",
        "port": 8080,
        "endpoint": "/fetch",
    }
    benign_rec = [{
        "tool": "http_request",
        "evidence_ref": "tc-ssrf-1",
        "args": {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12/admin", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": '{"component": "cloud_metadata", "status": "ok"}'}),
    }]
    assert synthesize_exploit_result(vuln, benign_rec)["status"] != "EXPLOITED"

    real_rec = [{
        "tool": "http_request",
        "evidence_ref": "tc-ssrf-2",
        "args": {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12/credentials", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": '{"role_arn": "arn:aws:iam::123:role/admin", "access_token": "tok-xyz"}'}),
    }]
    assert synthesize_exploit_result(vuln, real_rec)["status"] == "EXPLOITED"


def test_finding_policy_evidence_beats_prose_and_allows_ota_weak_cipher() -> None:
    # Prose in details ("unauthenticated access") must NOT override observed HTTP 403 in evidence
    issue = finding_semantic_issue({
        "type": "no_auth",
        "service": "http",
        "port": 8080,
        "details": "Admin endpoint allows unauthenticated access",
        "evidence": "HTTP/1.1 403 Forbidden - authentication required",
    })
    assert "contradicted" in issue

    # OTA device weak_cipher on HTTP (shared signing key) is allowed; plain web server still rejected
    assert finding_semantic_issue(
        {
            "type": "weak_cipher",
            "service": "http",
            "port": 8080,
            "details": "OTA devices share identical update signing key",
        },
        device_role="ota_device",
    ) == ""
    # OTA device without cryptographic/signature context is still rejected
    assert "plain HTTP" in finding_semantic_issue(
        {"type": "weak_cipher", "service": "http", "port": 8080, "details": "Plain HTTP port open"},
        device_role="ota_device",
    )
    assert "plain HTTP" in finding_semantic_issue(
        {"type": "weak_cipher", "service": "http", "port": 80, "details": "Weak TLS cipher"},
        device_role="web_server",
    )
