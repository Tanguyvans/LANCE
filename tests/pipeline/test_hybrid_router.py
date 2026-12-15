"""Offline unit tests for the Hybrid Phase 3 Fast-Path / Deep-Path router."""
from __future__ import annotations

import json

from src.agent.phases.analysis.hybrid_router import (
    HYBRID_PHASE4_ROUTING_ARTIFACT,
    HYBRID_ROUTING_ARTIFACT,
    classify_device,
    is_hybrid_enabled,
    is_phase4_fast_path_conclusive_type,
    route_devices,
    save_phase4_hybrid_routing,
    save_routing_plan,
)


def test_is_hybrid_enabled_policy_and_env(monkeypatch):
    monkeypatch.delenv("LANCE_HYBRID_ROUTING", raising=False)
    assert is_hybrid_enabled("llm") is False
    assert is_hybrid_enabled("rules") is False
    assert is_hybrid_enabled("hybrid") is True

    monkeypatch.setenv("LANCE_HYBRID_ROUTING", "1")
    assert is_hybrid_enabled("llm") is True
    # rules mode never invokes hybrid LLM escalation
    assert is_hybrid_enabled("rules") is False


def test_standard_signature_devices_take_fast_path():
    for dev_id, svc, port in [
        ("s11-ftp", "ftp", 21),
        ("s11-redis", "redis", 6379),
        ("s11-plc1", "modbus", 502),
        ("s11-db-ot", "mysql", 3306),
        ("s1-ssh", "ssh", 22),
    ]:
        dev = {"id": dev_id, "ip": "192.168.100.20", "type": "compute", "services": [{"name": svc, "port": port}]}
        scan = {"findings": [{"id": f"{dev_id}-auto-1", "type": "no_auth"}]}
        dec = classify_device(dev, scan)
        assert dec.route == "fast_path", dev_id
        assert dec.reasons == ("standard_signature_surface_covered",)
        assert dec.fast_path_findings_count == 1


def test_semantic_web_iot_pivot_and_ambiguous_devices_escalate_to_deep_path():
    # 1. Web/API surface
    web = classify_device(
        {"id": "s11-monitor", "ip": "192.168.100.17", "services": [{"name": "http", "port": 80}]},
        {"findings": [{"id": "auto-1"}]},
    )
    assert web.route == "deep_path"
    assert "web_or_api_surface" in web.reasons

    # 2. Semantic IoT payload (MQTT)
    mqtt = classify_device(
        {"id": "s11-mqtt", "ip": "192.168.100.14", "services": [{"name": "mqtt", "port": 1883}]},
        {"findings": [{"id": "auto-1"}]},
    )
    assert mqtt.route == "deep_path"
    assert "semantic_iot_payload" in mqtt.reasons

    # 3. Gateway / Router / Dual-homed pivot
    router = classify_device(
        {"id": "s11-router", "ip": "192.168.100.1", "type": "router", "services": [{"name": "ssh", "port": 22}]},
        {"findings": [{"id": "auto-1"}]},
    )
    assert router.route == "deep_path"
    assert "pivot_or_gateway_role" in router.reasons

    # 4. Ambiguous host with open ports but 0 deterministic findings
    mystery = classify_device(
        {"id": "s11-custom", "ip": "192.168.100.99", "services": [{"name": "custom-proto", "port": 9999}]},
        {"findings": []},
    )
    assert mystery.route == "deep_path"
    assert "uncovered_service_surface" in mystery.reasons


def test_realistic_s11_fleet_saves_significant_llm_calls_and_writes_artifact(tmp_path):
    devices = [
        {"id": "s11-router", "ip": "192.168.100.1", "type": "router", "services": [{"name": "telnet", "port": 23}]},
        {"id": "s11-gw1", "ip": "192.168.100.11", "type": "gateway", "services": [{"name": "http", "port": 80}]},
        {"id": "s11-gw2", "ip": "192.168.100.12", "type": "gateway", "services": [{"name": "http", "port": 80}]},
        {"id": "s11-mqtt", "ip": "192.168.100.14", "services": [{"name": "mqtt", "port": 1883}]},
        {"id": "s11-monitor", "ip": "192.168.100.17", "services": [{"name": "http", "port": 80}]},
        {"id": "s11-nodered", "ip": "192.168.100.18", "services": [{"name": "nodered", "port": 1880}]},
        {"id": "s11-plc1", "ip": "192.168.100.19", "services": [{"name": "modbus", "port": 502}]},
        {"id": "s11-plc2", "ip": "192.168.100.20", "services": [{"name": "modbus", "port": 502}]},
        {"id": "s11-ftp", "ip": "192.168.100.22", "services": [{"name": "ftp", "port": 21}]},
        {"id": "s11-redis", "ip": "192.168.100.24", "services": [{"name": "redis", "port": 6379}]},
        {"id": "s11-db-ot", "ip": "192.168.100.25", "services": [{"name": "mysql", "port": 3306}]},
        {"id": "s11-admin", "ip": "192.168.100.26", "services": [{"name": "ssh", "port": 22}]},
    ]
    observations = {d["id"]: {"findings": [{"id": f"{d['id']}-1"}]} for d in devices}
    plan = route_devices(devices, observations)
    out = save_routing_plan(tmp_path, plan)
    assert out == tmp_path / HYBRID_ROUTING_ARTIFACT
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["summary"]["total_devices"] == 12
    assert saved["summary"]["fast_path_count"] == 6
    assert saved["summary"]["deep_path_count"] == 6
    assert saved["summary"]["llm_devices_saved_pct"] == 50.0
    assert plan.fast_path_ids == {"s11-plc1", "s11-plc2", "s11-ftp", "s11-redis", "s11-db-ot", "s11-admin"}
    assert "s11-monitor" in plan.deep_path_ids
    assert "s11-router" in plan.deep_path_ids
    assert "s11-mqtt" in plan.deep_path_ids


def test_phase4_hybrid_conclusive_types_and_artifact(tmp_path):
    assert is_phase4_fast_path_conclusive_type("missing_header") is True
    assert is_phase4_fast_path_conclusive_type("weak_cipher") is True
    # known_cve and adaptive/semantic types must escalate to LLM if deterministic probe does not confirm
    assert is_phase4_fast_path_conclusive_type("known_cve") is False
    assert is_phase4_fast_path_conclusive_type("code_injection") is False
    assert is_phase4_fast_path_conclusive_type("insecure_update") is False
    assert is_phase4_fast_path_conclusive_type("no_auth") is False
    assert is_phase4_fast_path_conclusive_type("default_credentials") is False

    decisions = [
        {"vuln_id": "V1", "route": "fast_path_confirmed"},
        {"vuln_id": "V2", "route": "fast_path_confirmed"},
        {"vuln_id": "V3", "route": "fast_path_conclusive"},
        {"vuln_id": "V4", "route": "deep_path_escalated"},
    ]
    out = save_phase4_hybrid_routing(tmp_path, decisions)
    assert out == tmp_path / HYBRID_PHASE4_ROUTING_ARTIFACT
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["summary"] == {
        "total_candidates": 4,
        "fast_path_confirmed": 2,
        "fast_path_conclusive": 1,
        "fast_path_refuted": 0,
        "deep_path_escalated": 1,
        "deep_path_paced": 0,
        "llm_candidates_saved_pct": 75.0,
    }


def test_v3_hardened_signature_and_mqtt_hosts_stay_on_fast_path():
    # Hardened SSH & Redis with clean Phase 3a probes and 0 findings -> fast_path (avoid S14 FPs)
    ssh_sec = classify_device(
        {"id": "s14-ssh-secure", "ip": "192.168.100.12", "services": [{"name": "ssh", "port": 22}]},
        {"findings": [], "scan_results": [{"tool": "ssh_audit", "stdout": "publickey only"}]},
    )
    assert ssh_sec.route == "fast_path"
    assert ssh_sec.reasons == ("hardened_signature_surface_clean",)

    redis_sec = classify_device(
        {"id": "s14-redis-secure", "ip": "192.168.100.18", "services": [{"name": "redis", "port": 6379}]},
        {"findings": [], "scan_results": [{"tool": "redis_cmd", "stdout": "NOAUTH Authentication required"}]},
    )
    assert redis_sec.route == "fast_path"
    assert redis_sec.reasons == ("hardened_signature_surface_clean",)

    # Hardened MQTT broker (real dict-of-lists scan_results, rc=5 auth denied, 0 stdout) -> fast_path
    mqtt_sec = classify_device(
        {"id": "s14-mqtt-secure", "ip": "192.168.100.14", "services": [{"name": "mqtt", "port": 1883}]},
        {"findings": [], "scan_results": {"mqtt": [{"tool": "mqtt_listen", "result": json.dumps({"return_code": 5, "stdout": "", "stderr": "Connection Refused: not authorised."})}]}},
    )
    assert mqtt_sec.route == "fast_path"
    assert mqtt_sec.reasons == ("mqtt_auth_enforced_no_payload",)

    # Timed-out MQTT probe (rc=-1) must NOT be treated as hardened -> stays deep_path
    mqtt_timeout = classify_device(
        {"id": "s14-mqtt-timeout", "ip": "192.168.100.15", "services": [{"name": "mqtt", "port": 1883}]},
        {"findings": [], "scan_results": {"mqtt": [{"tool": "mqtt_listen", "result": json.dumps({"return_code": -1, "stdout": "", "stderr": "Command timed out"})}]}},
    )
    assert mqtt_timeout.route == "deep_path"
    assert "semantic_iot_payload" in mqtt_timeout.reasons

    # Open MQTT broker with captured stdout -> stays deep_path
    mqtt_open = classify_device(
        {"id": "s14-mqtt-open", "ip": "192.168.100.13", "services": [{"name": "mqtt", "port": 1883}]},
        {"findings": [], "scan_results": {"mqtt": [{"tool": "mqtt_listen", "result": json.dumps({"return_code": 0, "stdout": '{"topic":"sensor/temp","payload":"22.4"}'})}]}},
    )
    assert mqtt_open.route == "deep_path"
    assert "semantic_iot_payload" in mqtt_open.reasons

    # Probe error on SSH with 0 findings -> still escalates (fail-safe)
    ssh_err = classify_device(
        {"id": "s14-ssh-err", "ip": "192.168.100.19", "services": [{"name": "ssh", "port": 22}]},
        {"findings": [], "scan_results": [], "error": "timeout"},
    )
    assert ssh_err.route == "deep_path"
    assert "ambiguous_zero_deterministic_findings" in ssh_err.reasons


def test_start_request_hybrid_routing_contract(monkeypatch):
    import pytest
    from pydantic import ValidationError
    from src.api.routes.pipeline import StartRequest

    monkeypatch.delenv("LANCE_HYBRID_ROUTING", raising=False)
    assert is_hybrid_enabled("llm", hybrid_routing=True) is True
    assert is_hybrid_enabled("rules", hybrid_routing=True) is False

    req = StartRequest(runner_kind="lance", scenario_id="14", model="inkling-2-mini:latest", provider="ollama-umons", hybrid_routing=True)
    assert req.hybrid_routing is True

    with pytest.raises(ValidationError):
        StartRequest(runner_kind="rules", scenario_id="14", hybrid_routing=True)
    with pytest.raises(ValidationError):
        StartRequest(runner_kind="scripted", script_id="smoke-v1", hybrid_routing=True)
    with pytest.raises(ValidationError):
        StartRequest(runner_kind="lance", scenario_id="14", deploy_only=True, hybrid_routing=True)
