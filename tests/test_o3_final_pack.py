"""Unit tests for Pack Final O3: budget/reliability + cross-host/multi-step recall."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from src.agent.core.runner import AgentRunner
from src.agent.core.runtime import AgentConfig
from src.agent.execution_profiles import EXECUTION_PROFILES
from src.agent.exploit_evidence import synthesize_exploit_result
from src.agent.phases.analysis.hybrid_router import (
    classify_device,
    is_phase4_fast_path_conclusive_type,
    route_devices,
    save_phase4_hybrid_routing,
)
from src.agent.phases.analysis.surface_web import (
    extract_peer_http_references,
    format_peer_references_digest,
)
from src.agent.phases.intrusion.run import INTRUSION_ACTION_TOOLS, IntrusionPhase
from src.agent.phases.verification.rules import _observation, _verify_candidate
from src.agent.phases.verification.run import (
    _HTTP_COMPATIBLE_ARTIFACT_KINDS,
    _dedup_subclaim_facet,
    _deduplicate_phase4_tests,
)
from src.agent.tools.outcomes import tool_execution_failed


def test_intrusion_action_tools_include_http_and_protocol_tools():
    for expected in (
        "http_request", "mtls_request", "tcp_send", "udp_send",
        "modbus_scan", "redis_cmd", "mysql_query", "mqtt_acl_probe", "mqtt_ws_listen",
    ):
        assert expected in INTRUSION_ACTION_TOOLS


def test_intrusion_recorded_report_recognizes_http_request_chain(tmp_path):
    class _Harness(IntrusionPhase):
        def __init__(self, run_dir: Path):
            self.run_dir = run_dir
            self.context = {"target_subnet": "192.168.100.0/24"}
            self._stop_event = None
            self._evidence_integrity_failed = False

        def _uses_compact_local_moe(self):
            return False

    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 5,
            "execution_origin": "runner",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11:8080/fetch?url=http://192.168.100.12:8080/credentials", "method": "GET"},
            "result": {"status_code": 200, "body": "{\"token\":\"ok\"}"},
        }) + "\n",
        encoding="utf-8",
    )
    h = _Harness(tmp_path)
    data = h._synthesize_intrusion_from_tools()
    assert data["summary"]["devices_attempted"] == 1


def test_phase5_single_subnet_router_is_not_multihop_and_caps_turns(tmp_path, monkeypatch):
    class _Harness(IntrusionPhase, AgentRunner):
        def __init__(self, run_dir: Path):
            self.run_dir = run_dir
            self.decision_policy = "hybrid"
            self.hybrid_routing = True
            self.execution_profile = EXECUTION_PROFILES["full"]
            self.context = {"target_subnet": "192.168.100.0/24"}
            self.tracker = SimpleNamespace(
                start_phase=lambda *a, **kw: None,
                end_phase=lambda *a, **kw: SimpleNamespace(turns=1, cost_usd=lambda: 0.0),
                record_validation_result=lambda **kw: None,
            )
            self.dry_run = False
            self.sealed = False
            self._stop_event = None
            self.captured_max_turns = None
            self.provider = SimpleNamespace(model="test", chat_with_tools=self._fake_chat)

        def _uses_compact_local_moe(self):
            return False

        def _resolve_tools(self, config):
            return []

        def _list_previous_deliverables(self):
            return ""

        def _filter_skills(self, config):
            return ""

        def _validator(self, name):
            return lambda fn: (True, "ok")

        def _fake_chat(self, **kwargs):
            self.captured_max_turns = kwargs["max_turns"]
            return "done"

    (tmp_path / "03_vuln_analysis.json").write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V1",
                "device_id": "web-1",
                "device_ip": "192.168.100.10",
                "vuln_type": "default_credentials",
                "service": "ssh",
                "port": 22,
                "status": "CONFIRMED",
                "verified": True,
                "evidence_verified": True,
                "evidence_level": 3,
                "evidence_refs": ["tool_calls.jsonl#seq=1"],
                "evidence": "ssh login confirmed",
            }]
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "src.agent.core.runtime.get_attack_surface",
        lambda: json.dumps([
            {"id": "router", "ip": "192.168.100.1", "role": "router", "services": [{"name": "ssh", "port": 22}]},
            {"id": "web-1", "ip": "192.168.100.10", "role": "web_server", "services": [{"name": "ssh", "port": 22}]},
        ]),
    )
    monkeypatch.setattr("src.agent.core.runtime.load_prompt", lambda name, vars: "system")

    h = _Harness(tmp_path)
    h._generate_intrusion_context()
    ctx = json.loads((tmp_path / "05_intrusion_context.json").read_text(encoding="utf-8"))
    hc = ctx["hop_complexity"]
    assert hc["distinct_subnets"] == 1
    assert hc["dual_homed_pivot"] is False
    assert hc["multi_hop_likely"] is False
    assert hc["actionable_foothold_class"] == "single_subnet_shell"

    cfg = AgentConfig(
        name="intrusion", phase=5, prompt_template="intrusion",
        deliverable_file="05_intrusion.json", tools=[], validator="json_intrusion",
    )
    h._run_agent(cfg)
    assert h.captured_max_turns == 24


def test_outcomes_ftp_67_and_ssh_audit_1_not_tool_error():
    assert tool_execution_failed("ftp_list", {"return_code": 67, "stdout": "", "stderr": "Login denied"}) is False
    assert _observation({"return_code": 67, "stdout": "", "stderr": "Login denied"}, tool="ftp_list") == "access_denied"
    assert tool_execution_failed("ssh_audit", {"return_code": 1, "stdout": "(kex) curve25519-sha256", "stderr": ""}) is False
    assert tool_execution_failed("ssh_audit", {"return_code": 1, "stdout": "", "stderr": "connection refused"}) is True


def test_rules_curl_tls_60_falls_back_to_http_request_verify_tls_false(tmp_path):
    calls: list[tuple[str, dict]] = []

    def _curl_headers(**kwargs):
        calls.append(("curl_headers", kwargs))
        return json.dumps({"return_code": 60, "stdout": "", "stderr": "SSL certificate problem: self-signed certificate"})

    def _http_request(**kwargs):
        calls.append(("http_request", kwargs))
        return json.dumps({"status_code": 200, "headers": {"Server": "nginx"}, "body": "ok"})

    run = SimpleNamespace(
        run_dir=tmp_path,
        _phase4_execution_errors={},
        _circuit_breaker=None,
        _evidence_integrity_failed=False,
        _stop_event=None,
        max_duration_s=None,
        _run_started=None,
        tracker=SimpleNamespace(check_budget=lambda: None),
    )
    vuln = {
        "id": "V-TLS60", "device_id": "router", "device_ip": "192.168.100.1",
        "type": "info_disclosure", "service": "https", "port": 443, "endpoint": "/",
    }
    tools = {
        "curl_headers": {"function": _curl_headers},
        "http_request": {"function": _http_request},
    }
    _verify_candidate(run, vuln, tools)
    assert calls[0][0] == "curl_headers"
    assert calls[1][0] == "http_request"
    assert calls[1][1]["verify_tls"] is False
    assert "V-TLS60" not in run._phase4_execution_errors


def test_http_compatible_artifacts_include_ota_manifest_and_pem_material():
    assert "ota_manifest" in _HTTP_COMPATIBLE_ARTIFACT_KINDS
    assert "pem_material" in _HTTP_COMPATIBLE_ARTIFACT_KINDS


def test_dedup_subclaim_facet_keeps_rollback_and_metadata_integrity_distinct():
    t_rollback = {
        "vuln_id": "V1", "device_ip": "192.168.100.13", "port": 8080,
        "endpoint": "/install", "vuln_type": "insecure_update",
        "status": "CONFIRMED", "details": "Device accepts firmware rollback to older signed version",
    }
    t_meta = {
        "vuln_id": "V2", "device_ip": "192.168.100.13", "port": 8080,
        "endpoint": "/install", "vuln_type": "insecure_update",
        "status": "CONFIRMED", "details": "Unsigned metadata field reboot_cmd accepted without signature coverage",
    }
    assert _dedup_subclaim_facet(t_rollback) == "rollback"
    assert _dedup_subclaim_facet(t_meta) == "metadata_integrity"
    deduped = _deduplicate_phase4_tests([t_rollback, t_meta])
    assert len(deduped) == 2


def test_passive_peer_route_propagation_strips_secrets_and_routes_deep():
    devices = [
        {"id": "identity", "ip": "192.168.100.11", "services": [{"name": "http", "port": 8080}]},
        {"id": "fleet-api", "ip": "192.168.100.12", "services": [{"name": "http", "port": 8080}]},
        {"id": "hardened-stub", "ip": "192.168.100.19", "services": [{"name": "http", "port": 8080}]},
    ]
    observations = {
        "identity": {
            "findings": [],
            "scan_results": {
                "http": [{
                    "tool": "http_get",
                    "kwargs": {"url": "http://192.168.100.11:8080/docs"},
                    "result": json.dumps({
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": json.dumps({
                            "downstream_url": "http://192.168.100.12:8080",
                            "endpoints": ["GET /api/v1/vehicles/{id}", "PATCH /api/v1/users/me"],
                            "api_secret": "DO_NOT_LEAK_SECRET",
                        }),
                    }),
                }],
            },
        },
        "fleet-api": {
            "findings": [],
            "scan_results": {
                "http": [{
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.168.100.12:8080/"},
                    "result": json.dumps({
                        "status_code": 200,
                        "headers": {
                            "Content-Security-Policy": "default-src 'none'",
                            "X-Frame-Options": "DENY",
                            "X-Content-Type-Options": "nosniff",
                            "Strict-Transport-Security": "max-age=31536000",
                        },
                        "body": "{\"service\":\"fleet\"}",
                    }),
                }],
            },
        },
        "hardened-stub": {
            "findings": [],
            "scan_results": {
                "http": [{
                    "tool": "http_request",
                    "kwargs": {"url": "http://192.168.100.19:8080/"},
                    "result": json.dumps({
                        "status_code": 200,
                        "headers": {
                            "Content-Security-Policy": "default-src 'none'",
                            "X-Frame-Options": "DENY",
                            "X-Content-Type-Options": "nosniff",
                            "Strict-Transport-Security": "max-age=31536000",
                        },
                        "body": "{\"service\":\"monitor\",\"status\":\"ok\"}",
                    }),
                }],
            },
        },
    }
    peer_refs = extract_peer_http_references(observations, devices)
    assert "fleet-api" in peer_refs
    rendered = format_peer_references_digest(peer_refs["fleet-api"])
    assert "/api/v1/vehicles/{id}" in rendered
    assert "DO_NOT_LEAK_SECRET" not in rendered

    plan = route_devices(devices, observations, peer_referenced_ids=set(peer_refs.keys()))
    by_id = {d.device_id: d for d in plan.decisions}
    assert by_id["fleet-api"].route == "deep_path"
    assert "peer_referenced_http_surface" in by_id["fleet-api"].reasons
    assert by_id["hardened-stub"].route == "fast_path"


def test_plaintext_http_weak_cipher_not_fast_path_conclusive_and_400_sig_reject_control():
    vuln = {
        "id": "V-KEY", "device_id": "ota-api", "device_ip": "192.168.100.11",
        "type": "weak_cipher", "service": "http", "port": 8080, "endpoint": "/verify",
        "details": "Deterministic shared signing key accepted",
    }
    assert is_phase4_fast_path_conclusive_type("weak_cipher", vuln) is False
    records = [
        {
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11:8080/verify", "method": "POST", "body": "{\"version\":\"2.0\",\"signature\":\"bad\"}"},
            "result": {"status_code": 400, "body": "{\"error\":\"invalid_signature\"}"},
        },
        {
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11:8080/verify", "method": "POST", "body": "{\"version\":\"2.0\",\"signature\":\"deadbeef1234\"}"},
            "result": {"status_code": 200, "body": "{\"status\":\"accepted\",\"verified\":true}"},
        },
    ]
    verdict = synthesize_exploit_result(vuln, records, compact=False)
    assert verdict["status"] == "EXPLOITED"


def test_obsolete_firmware_catalog_data_exposure_conservative():
    vuln = {
        "id": "V-OTA-CAT", "device_id": "ota-repo", "device_ip": "192.168.100.12",
        "type": "data_exposure", "service": "http", "port": 8080, "endpoint": "/catalog",
    }
    good_record = [{
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12:8080/catalog", "method": "GET"},
        "result": {
            "status_code": 200,
            "body": json.dumps({
                "obsolete_versions_retained": True,
                "artifacts": [
                    {"version": "1.0.0", "signature": "a1b2c3d4e5f60718", "status": "obsolete"},
                    {"version": "2.0.0", "signature": "f6e5d4c3b2a19876", "status": "current"},
                ],
            }),
        },
    }]
    assert synthesize_exploit_result(vuln, good_record, compact=False)["status"] == "EXPLOITED"

    # Hardened catalog with only 1 current release and no obsolete flag must NOT confirm
    hardened_record = [{
        "tool": "http_request",
        "args": {"url": "http://192.168.100.12:8080/catalog", "method": "GET"},
        "result": {
            "status_code": 200,
            "body": json.dumps({
                "obsolete_versions_retained": False,
                "artifacts": [
                    {"version": "2.0.0", "signature": "def456", "status": "current"},
                ],
            }),
        },
    }]
    assert synthesize_exploit_result(vuln, hardened_record, compact=False)["status"] != "EXPLOITED"


def test_save_phase4_hybrid_routing_records_wave_reexecutions(tmp_path):
    p = save_phase4_hybrid_routing(
        tmp_path,
        [{"vuln_id": "V1", "route": "deep_path_escalated"}, {"vuln_id": "V2", "route": "fast_path_confirmed"}],
        bonus_turns_spent=1,
        total_invocations=5,
    )
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["summary"]["total_candidates"] == 2
    assert data["summary"]["total_invocations"] == 5
    assert data["summary"]["wave_reexecutions"] == 3


def test_unreachable_http_stub_routes_to_fast_path_when_pure_http():
    dev = {"id": "meta", "ip": "192.168.100.12", "services": [{"name": "http", "port": 8080}]}
    scan = {
        "findings": [],
        "scan_results": {
            "http": [{
                "tool": "http_get",
                "kwargs": {"url": "http://192.168.100.12:8080/"},
                "result": json.dumps({"return_code": 7, "stdout": "", "stderr": "Failed to connect"}),
            }],
        },
    }
    decision = classify_device(dev, scan)
    assert decision.route == "fast_path"
