"""Offline unit tests for the Hybrid Phase 3 Fast-Path / Deep-Path router."""
from __future__ import annotations

import json

from src.agent.phases.analysis.hybrid_router import (
    HYBRID_ROUTING_ARTIFACT,
    classify_device,
    is_hybrid_enabled,
    route_devices,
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
    assert "ambiguous_zero_deterministic_findings" in mystery.reasons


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
