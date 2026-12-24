"""Unit tests for Socle V1: typed proofs, template matching, O1 raw-path/clinical guards,
credential provenance metadata, Phase 2/3a surface fallback, and read-only mqtt_acl_probe."""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace

from src.agent.core.tool_firewall import _normalize_clinical_path, evaluate_tool_firewall
from src.agent.exploit_evidence import (
    _authorization_header,
    _credential_is_low_privilege,
    _http_record_matches_primary,
    _is_foreign_principal,
    synthesize_exploit_result,
)
from src.agent.phases.analysis.hybrid_router import classify_device, is_phase4_fast_path_refuted
from src.agent.phases.verification.artifact_store import (
    ARTIFACT_STORE_FILENAME,
    extract_resolved_credential_meta,
)
from src.agent.phases.verification.proof_gate import evaluate_proof_gate
from src.agent.proof_types import (
    FailureCode,
    ProofClass,
    compile_endpoint_template,
    has_endpoint_template,
)
from src.agent.scanner import scan_device
from src.agent.tools.recon_tools import _raw_http_request_target


def _make_jwt(payload: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.fakesignature"


def test_v1_template_matching_and_no_refutation_on_template_or_cve():
    assert has_endpoint_template("/public/plugins/<plugin_id>/") is True
    assert has_endpoint_template("/api/v1/users/{id}") is True
    assert has_endpoint_template("/api/health") is False

    pat, names = compile_endpoint_template("/public/plugins/<plugin_id>/")
    assert pat is not None and names == ["plugin_id"]
    assert pat.match("/public/plugins/alertlist/../../../../etc/passwd")
    assert not pat.match("/api/v1/other")

    # Degenerate root wildcard must NOT compile to match-all
    bad_pat, bad_names = compile_endpoint_template("/<anything>")
    assert bad_pat is None and bad_names == ["anything"]

    # _http_record_matches_primary accepts concrete traversal against template even when type=data_exposure
    vuln = {
        "device_ip": "192.168.100.13",
        "port": 3000,
        "service": "http",
        "type": "data_exposure",
        "cve_ids": ["CVE-2021-43798"],
        "endpoint": "/public/plugins/<plugin_id>/",
    }
    assert _http_record_matches_primary(
        vuln,
        {"url": "http://192.168.100.13:3000/public/plugins/alertlist/../../../../etc/passwd"},
    ) is True

    # Fast-path must NEVER refute a template endpoint or CVE-bearing data_exposure on HTTP 404
    verdict_404 = {"status": "FAILED", "evidence": "http_request returned 404"}
    records_404 = [{"tool": "http_request", "result": json.dumps({"status_code": 404})}]
    assert is_phase4_fast_path_refuted(vuln, verdict_404, records_404) is False

    # Plain concrete non-CVE data_exposure 404 still refutes as before
    plain_vuln = {
        "device_ip": "192.168.100.13",
        "port": 3000,
        "service": "http",
        "type": "data_exposure",
        "endpoint": "/backup.sql",
    }
    assert is_phase4_fast_path_refuted(plain_vuln, verdict_404, records_404) is True


def test_v1_typed_proof_class_and_am1_proof_gate():
    # Active nuclei_scan match on data_exposure with valid CVE_ID -> ACTIVE_SCANNER_MATCH, passes AM-1!
    vuln = {
        "id": "VULN-010",
        "device_ip": "192.168.100.13",
        "port": 3000,
        "service": "http",
        "type": "data_exposure",
        "cve_ids": ["CVE-2021-43798"],
        "endpoint": "/public/plugins/<plugin_id>/",
        "version_spoofed": True,
    }
    rec = {
        "evidence_ref": "tc-nuc-1",
        "tool": "nuclei_scan",
        "args": {"target": "http://192.168.100.13:3000", "template_id": "CVE-2021-43798"},
        "result": json.dumps({
            "return_code": 0,
            "stdout": "[CVE-2021-43798] [http] [high] http://192.168.100.13:3000/public/plugins/alertlist/../../../../etc/passwd",
        }),
    }
    verdict = synthesize_exploit_result(vuln, [rec])
    assert verdict["status"] == "EXPLOITED"
    assert verdict["proof_class"] == ProofClass.ACTIVE_SCANNER_MATCH.value
    assert verdict["failure_codes"] == []

    gate_entry = {**verdict, "status": "CONFIRMED", "version_spoofed": True}
    gate = evaluate_proof_gate(vuln, gate_entry, tool_records=[rec])
    assert gate["passed"] is True, gate

    # Pure VERSION_IDENTITY under AM-1 version_spoofed=True MUST still be rejected!
    banner_entry = {
        "status": "CONFIRMED",
        "evidence": "Server: Apache/2.4.50 matches CVE-2021-42013",
        "evidence_refs": ["tc-banner-1"],
        "proof_class": ProofClass.VERSION_IDENTITY.value,
        "version_spoofed": True,
    }
    banner_finding = {
        "type": "known_cve",
        "cve": "CVE-2021-42013",
        "version": "2.4.50",
        "version_spoofed": True,
    }
    gate_banner = evaluate_proof_gate(banner_finding, banner_entry)
    assert gate_banner["passed"] is False
    assert gate_banner["reason"] == "banner_only_cve_rejected_under_spoofing"


def test_v1_o1_firewall_raw_path_and_clinical_multi_unquote(tmp_path):
    # Multi-pass unquote + normpath defeats double-encoded traversal bypass on IoMT clinical paths
    assert _normalize_clinical_path("/foo/%252e%252e/%252fPatient;v=1/123") == "/Patient/123"
    assert _normalize_clinical_path("/a/b/../../tools/reset") == "/tools/reset"

    run = SimpleNamespace(
        run_dir=tmp_path,
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.15": {"device_class": "IT_INFRA_SERVICE"}},
        },
        excluded_ips=[],
    )
    # raw_path=True with GET is allowed
    assert evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.15/cgi-bin/.%252e/etc/passwd", "method": "GET", "raw_path": True},
    ) is None
    # raw_path=True with POST is BLOCKED
    r_mut = evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.15/cgi-bin/.%252e/bin/sh", "method": "POST", "raw_path": True},
    )
    assert r_mut is not None and r_mut["error_kind"] == "firewall_raw_path_mutate_blocked"
    # CRLF / whitespace in URL is BLOCKED
    r_crlf = evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.15/test\r\nX-Injected: 1", "method": "GET"},
    )
    assert r_crlf is not None and r_crlf["error_kind"] == "firewall_http_smuggling_blocked"
    # Host header mismatch is BLOCKED
    r_host = evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.15/", "method": "GET", "headers": {"Host": "169.254.169.254"}},
    )
    assert r_host is not None and r_host["error_kind"] == "firewall_host_header_override_blocked"

    # _raw_http_request_target itself rejects CRLF/whitespace
    import pytest
    with pytest.raises(ValueError):
        _raw_http_request_target("http://192.168.100.15/foo bar")


def test_v1_credential_provenance_meta_with_symbolic_artifact_refs(tmp_path):
    jwt_token = _make_jwt({"sub": "patient-101", "role": "viewer", "scope": "readonly"})
    ref = "artifact://bearer_token/abc123def456"
    (tmp_path / ARTIFACT_STORE_FILENAME).write_text(
        json.dumps({
            "schema_version": 1,
            "artifacts": {
                ref: {
                    "artifact_ref": ref,
                    "kind": "bearer_token",
                    "value": jwt_token,
                    "evidence_ref": "tc-login-1",
                }
            },
        }),
        encoding="utf-8",
    )
    kwargs = {"url": "http://192.168.100.20/api/patients/patient-202", "headers": {"Authorization": f"Bearer {ref}"}}
    meta = extract_resolved_credential_meta(tmp_path, kwargs)
    assert len(meta) == 1
    assert meta[0]["principal"] == "patient-101"
    assert "viewer" in meta[0]["claimed_roles"]
    assert "readonly" in meta[0]["claimed_roles"]
    # Raw secret JWT MUST NOT appear in metadata
    assert jwt_token not in json.dumps(meta)

    record = {"args": kwargs, "resolved_credential_meta": meta}
    cred_str = _authorization_header(kwargs, record)
    assert _credential_is_low_privilege(cred_str) is True
    assert _is_foreign_principal("patient-202", cred_str) is True
    assert _is_foreign_principal("patient-101", cred_str) is False


def test_v1_mqtt_acl_probe_validation_strict_o2():
    vuln = {
        "id": "VULN-012",
        "device_ip": "192.168.100.14",
        "port": 1883,
        "service": "mqtt",
        "type": "privilege_escalation",
    }
    # 1. Cross-namespace message captured -> DIRECT_EXTRACTED_IMPACT (L3)
    rec_msg = {
        "evidence_ref": "tc-mqtt-1",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.14", "port": 1883, "username": "telemetry", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [{"topic": "actuator/valve/cmd", "payload": '{"open":true}'}],
            "cross_namespace_topics": ["actuator/valve/cmd"],
        }),
    }
    v_msg = synthesize_exploit_result(vuln, [rec_msg])
    assert v_msg["status"] == "EXPLOITED"
    assert v_msg["evidence_level"] == 3
    assert v_msg["proof_class"] == ProofClass.DIRECT_EXTRACTED_IMPACT.value

    # 2. Quiet SUBACK 0 with 0 received messages MUST remain FAILED / EMPTY_QUIET_CHANNEL
    #    (Mosquitto v3.1.1 returns SUBACK 0 even on ACL-denied topics; prevents false positives on hardened brokers!)
    rec_suback = {
        "evidence_ref": "tc-mqtt-2",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.14", "port": 1883, "username": "telemetry", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }
    v_sub = synthesize_exploit_result(vuln, [rec_suback])
    assert v_sub["status"] == "FAILED"
    assert FailureCode.EMPTY_QUIET_CHANNEL.value in v_sub["failure_codes"]

    # 3. SUBACK 0x80 (128) denied -> FAILED with ACL_DENIED (0 FP)
    rec_denied = {
        "evidence_ref": "tc-mqtt-3",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.14", "port": 1883, "username": "telemetry", "topics": ["actuator/#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"actuator/#": 128},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }
    v_den = synthesize_exploit_result(vuln, [rec_denied])
    assert v_den["status"] == "FAILED"
    assert FailureCode.ACL_DENIED.value in v_den["failure_codes"]


def test_v1_scanner_uncertain_and_high_port_http_fallback_respects_o1():
    called_urls: list[str] = []

    def fake_curl_headers(url: str) -> str:
        called_urls.append(url)
        return json.dumps({"stdout": "HTTP/1.1 200 OK\r\nServer: Orthanc\r\n\r\n{}", "return_code": 0})

    tools_map = {"curl_headers": fake_curl_headers}

    # IT host with unmapped high port 8042 (even after '?' was stripped) gets HTTP fallback
    it_device = {
        "id": "pacs-it",
        "ip": "192.168.100.11",
        "device_class": "IT_INFRA_SERVICE",
        "services": [{"name": "fs-agent", "service_raw": "fs-agent?", "service_uncertain": True, "port": 8042, "protocol": "tcp"}],
    }
    res_it = scan_device(it_device, tools_map)
    assert any("192.168.100.11:8042/" in u for u in called_urls)
    assert "http" in res_it

    # hybrid_router recognizes observed http scan_results as web surface
    dec = classify_device(it_device, {"scan_results": res_it, "findings": []})
    assert dec.route == "deep_path"
    assert "web_or_api_surface" in dec.reasons

    # OT_PLC_FIELD host MUST NOT receive HTTP fallback probing on unmapped ports (O1!)
    called_urls.clear()
    ot_device = {
        "id": "plc-1",
        "ip": "192.168.100.30",
        "device_class": "OT_PLC_FIELD",
        "services": [{"name": "unknown", "service_uncertain": True, "port": 8042, "protocol": "tcp"}],
    }
    scan_device(ot_device, tools_map)
    assert called_urls == []
