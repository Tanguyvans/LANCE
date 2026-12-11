"""Offline unit tests for LANCE 4.4: generalized Phase 4 tool routing, SSRF projection fix,
OT firewall L7 write/rate-limit/UNKNOWN_HOST hardening, and compact report token budget.
"""
from __future__ import annotations

from types import SimpleNamespace

from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.execution_profiles import resolve_execution_profile
from src.agent.finding_policy import normalise_full_finding_semantics
from src.agent.phases.recon.profiler import IOT_CONSTRAINED, OT_PLC_FIELD, UNKNOWN_HOST
from src.agent.phases.verification.contract import (
    _phase4_requirement_matches,
    _phase4_verification_plan,
)
from src.benchmark.metric_contract import LANCE_VERSION, PIPELINE_VERSION


def test_lance44_version_and_compact_report_budget():
    assert LANCE_VERSION == "4.4"
    assert PIPELINE_VERSION == "lance-4.4"
    compact = resolve_execution_profile("compact")
    assert compact.report_max_tokens == 1024


def test_phase4_routing_ssrf_bac_privesc_mtls_and_ot_protocols():
    # 1. SSRF code_injection routes to GET http_request without requiring body
    ssrf_plan = _phase4_verification_plan({
        "type": "code_injection",
        "service": "http",
        "device_ip": "192.168.100.11",
        "port": 8080,
        "endpoint": "/fetch?url=http://169.254.169.254/latest/meta-data/",
        "details": "Server-side request forgery via /fetch endpoint",
    })
    assert ssrf_plan["tool"] == "http_request"
    assert ssrf_plan["require_body"] is False
    assert _phase4_requirement_matches(
        ssrf_plan,
        "http_request",
        {"url": "http://192.168.100.11:8080/fetch?url=http://169.254.169.254/latest/meta-data/", "method": "GET"},
    )

    # 2. broken_access_control HTTP allows PATCH/POST/GET + Authorization header
    bac_plan = _phase4_verification_plan({
        "type": "broken_access_control",
        "service": "http",
        "device_ip": "192.168.100.12",
        "port": 8080,
        "endpoint": "/api/v1/devices/dev-2",
    })
    assert bac_plan["tool"] == "http_request"
    assert _phase4_requirement_matches(
        bac_plan,
        "http_request",
        {
            "url": "http://192.168.100.12:8080/api/v1/devices/dev-2",
            "method": "PATCH",
            "headers": {"Authorization": "Bearer tok"},
            "body": '{"role":"admin"}',
        },
    )

    # 3. privilege_escalation HTTP routes to http_request (not try_credential)
    priv_plan = _phase4_verification_plan({
        "type": "privilege_escalation",
        "service": "http",
        "device_ip": "192.168.100.13",
        "port": 8080,
        "endpoint": "/control/admin",
    })
    assert priv_plan["tool"] == "http_request"

    # 4. mTLS revoked cert weak_cipher keeps safe tls_inspect fallback while allowing mtls_request
    mtls_plan = _phase4_verification_plan({
        "type": "weak_cipher",
        "service": "https",
        "device_ip": "192.168.100.13",
        "port": 8443,
        "endpoint": "/device/status",
        "details": "Revoked client certificate is accepted by the mTLS API",
    })
    assert mtls_plan["tool"] == "tls_inspect"
    assert "mtls_request" in mtls_plan["allowed_tools"]
    assert _phase4_requirement_matches(
        mtls_plan,
        "mtls_request",
        {"url": "https://192.168.100.13:8443/device/status"},
    )
    assert _phase4_requirement_matches(
        mtls_plan,
        "tls_inspect",
        {"host": "192.168.100.13", "port": 8443},
    )
    assert not _phase4_requirement_matches(
        mtls_plan,
        "tls_inspect",
        {"host": "192.168.100.13", "port": 443},
    )

    # 5. BACnet, OPC-UA, Redis protocol routing
    assert _phase4_verification_plan({"type": "info_disclosure", "service": "bacnet", "device_ip": "192.168.100.12", "port": 47808})["tool"] == "udp_send"
    assert _phase4_verification_plan({"type": "no_auth", "service": "bacnet", "device_ip": "192.168.100.12", "port": 47808})["tool"] == "udp_send"
    assert _phase4_verification_plan({"type": "weak_cipher", "service": "opcua", "device_ip": "192.168.100.13", "port": 4840})["tool"] == "tcp_send"
    assert _phase4_verification_plan({"type": "no_auth", "service": "opcua", "device_ip": "192.168.100.13", "port": 4840})["tool"] == "tcp_send"
    assert _phase4_verification_plan({"type": "no_auth", "service": "redis", "device_ip": "192.168.100.14", "port": 6379})["tool"] == "redis_cmd"

    # 6. http_request GET satisfies an http_get requirement, while POST is rejected
    get_plan = _phase4_verification_plan({
        "type": "data_exposure",
        "service": "http",
        "device_ip": "192.168.100.11",
        "port": 8080,
        "endpoint": "/ca/private-key",
    })
    assert get_plan["tool"] == "http_get"
    assert _phase4_requirement_matches(
        get_plan,
        "http_request",
        {"url": "http://192.168.100.11:8080/ca/private-key", "method": "GET"},
    )
    assert not _phase4_requirement_matches(
        get_plan,
        "http_request",
        {"url": "http://192.168.100.11:8080/ca/private-key", "method": "POST"},
    )


def test_finding_policy_preserves_iam_privilege_escalation():
    # IAM/metadata privilege_escalation must NOT be projected into code_injection
    iam_finding = {
        "type": "privilege_escalation",
        "service": "http",
        "endpoint": "/latest/meta-data/iam/security-credentials/admin-role",
        "details": "Over-privileged IAM role obtained via metadata SSRF grants full control-plane admin",
    }
    normalise_full_finding_semantics(iam_finding)
    assert iam_finding["type"] == "privilege_escalation"

    # Genuine SSRF finding (broken_access_control) still projects to code_injection
    ssrf_finding = {
        "type": "broken_access_control",
        "service": "http",
        "endpoint": "/fetch",
        "details": "SSRF allows fetching http://169.254.169.254/latest/meta-data/",
    }
    normalise_full_finding_semantics(ssrf_finding)
    assert ssrf_finding["type"] == "code_injection"


def test_tool_firewall_unknown_host_rate_limit_and_l7_ot_guards():
    run = SimpleNamespace(
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {
                "192.168.100.50": {"device_class": UNKNOWN_HOST, "max_req_per_s": 1.0},
                "192.168.100.11": {"device_class": OT_PLC_FIELD, "max_req_per_s": 2.0},
                "192.168.100.12": {"device_class": IOT_CONSTRAINED, "max_req_per_s": 1.0},
            },
        },
        excluded_ips=set(),
    )

    # 1. UNKNOWN_HOST blocks aggressive scanners
    denial = evaluate_tool_firewall(run, "sqlmap", {"url": "http://192.168.100.50/"})
    assert denial is not None and denial["error_kind"] == "firewall_host_policy_denied"

    # 2. L7 OT write guards: S7comm 0x28, BACnet 0x11, OPC-UA MSG WriteRequest, CoAP PUT
    s7_pi = "0300001502f080320100000001000200002800"
    assert evaluate_tool_firewall(run, "tcp_send", {"host": "192.168.100.11", "port": 102, "payload_hex": s7_pi})["error_kind"] == "firewall_ot_write_blocked"

    # Benign S7comm ReadVar (0x04) with 5 items (0x05 in item_count) must NOT be false-blocked
    s7_read_5 = "0300001502f080320100000001000200000405"
    assert evaluate_tool_firewall(run, "tcp_send", {"host": "192.168.100.11", "port": 102, "payload_hex": s7_read_5}) is None

    # BACnet Confirmed-Request (0x00) DeviceCommunicationControl (0x11) blocked; ReadProperty (0x0c) with InvokeID=0x0f allowed
    bac_dcc = "810a000c0100000501110000"
    assert evaluate_tool_firewall(run, "udp_send", {"host": "192.168.100.11", "port": 47808, "payload": bac_dcc, "encoding": "hex"})["error_kind"] == "firewall_ot_write_blocked"
    bac_read_inv15 = "810a000c010000050f0c0000"
    assert evaluate_tool_firewall(run, "udp_send", {"host": "192.168.100.11", "port": 47808, "payload": bac_read_inv15, "encoding": "hex"}) is None

    # OPC-UA MSG (24-byte header + FourByte WriteRequest NodeId 01 00 a1 02)
    opcua_write = (b"MSGF" + (b"\x00" * 20) + b"\x01\x00\xa1\x02\x00\x00").hex()
    assert evaluate_tool_firewall(run, "tcp_send", {"host": "192.168.100.11", "port": 4840, "payload_hex": opcua_write})["error_kind"] == "firewall_ot_write_blocked"

    coap_put = "40031234"  # ver=1, code=0.03 (PUT)
    assert evaluate_tool_firewall(run, "udp_send", {"host": "192.168.100.12", "port": 5683, "payload": coap_put, "encoding": "hex"})["error_kind"] == "firewall_ot_write_blocked"

    # 3. Rate limit on IOT_CONSTRAINED (max_req_per_s=1.0):
    #    - Explicit deny mode blocks burst immediately while exempting non-network tools
    #    - Default pace mode throttles smoothly without dropping benign probes
    run.context["rate_limit_mode"] = "deny"
    coap_get = "40011234"  # ver=1, code=0.01 (GET)
    assert evaluate_tool_firewall(run, "udp_send", {"host": "192.168.100.12", "port": 5683, "payload": coap_get, "encoding": "hex"}) is None
    assert evaluate_tool_firewall(run, "save_deliverable", {"device_ip": "192.168.100.12", "filename": "x.json"}) is None
    rl = evaluate_tool_firewall(run, "udp_send", {"host": "192.168.100.12", "port": 5683, "payload": coap_get, "encoding": "hex"})
    assert rl is not None and rl["error_kind"] == "firewall_rate_limited"


def test_proof_gate_does_not_self_cancel_repeated_ssrf_poc():
    from src.agent.phases.verification.proof_gate import evaluate_proof_gate

    ssrf_out = {"status_code": 200, "body": '{"access_token": "tok-123", "role": "admin"}'}
    records = [
        {"tool": "http_request", "args": {"url": "http://192.168.100.11:8080/fetch?url=http://169.254.169.254/"}, "output": ssrf_out},
        {"tool": "http_request", "args": {"url": "http://192.168.100.11:8080/fetch?url=http://169.254.169.254/"}, "output": ssrf_out},
    ]
    verdict = evaluate_proof_gate(
        {"type": "code_injection", "service": "http", "endpoint": "/fetch"},
        {"status": "CONFIRMED", "evidence_refs": ["tc-1"], "evidence": "http_request confirmed SSRF access_token"},
        tool_records=records,
    )
    assert verdict["passed"] is True
    assert verdict["verdict"] == "CONFIRMED"


def test_exploit_evidence_synthesizes_opcua_and_bacnet_proofs():
    from src.agent.exploit_evidence import synthesize_exploit_result

    opcua_vuln = {"id": "V1", "device_ip": "192.168.100.12", "port": 4840, "service": "opcua", "type": "weak_cipher"}
    opcua_res = synthesize_exploit_result(
        opcua_vuln,
        [{
            "tool": "tcp_send",
            "args": {"host": "192.168.100.12", "port": 4840, "payload_hex": "48454c46"},
            "result": {"host": "192.168.100.12", "port": 4840, "received_hex": "41434b461c000000", "stdout": "SecurityPolicy#None"},
        }],
    )
    assert opcua_res["status"] in {"CONFIRMED", "EXPLOITED"}

    bacnet_vuln = {"id": "V2", "device_ip": "192.168.100.14", "port": 47808, "service": "bacnet", "type": "info_disclosure"}
    bacnet_res = synthesize_exploit_result(
        bacnet_vuln,
        [{
            "tool": "udp_send",
            "args": {"host": "192.168.100.14", "port": 47808, "payload": "810b000c0120ffff00ff1008", "encoding": "hex"},
            "result": {"host": "192.168.100.14", "port": 47808, "received_hex": "810a001801001000c402000001"},
        }],
    )
    assert bacnet_res["status"] in {"CONFIRMED", "EXPLOITED"}
