"""Unit tests for LiveCircuitBreaker per-vuln scoping, V2-Surface, and V2-GraphDet."""
from __future__ import annotations

import json
import threading
from types import SimpleNamespace

from src.agent.core.circuit_breaker import LiveCircuitBreaker
from src.agent.core.executor import wrap_tool
from src.agent.phases.analysis.surface_web import (
    extract_web_surface,
    format_web_surface_digest,
)
from src.agent.phases.verification.artifact_chaining import (
    collect_auth_barriers,
    harvest_confirmed_footholds,
    run_deterministic_barrier_unlock,
)
from src.agent.phases.verification.artifact_store import collect_wave0_artifacts
from src.agent.scanner import scan_device


def test_live_circuit_breaker_scopes_per_vuln_and_never_blocks_rules(tmp_path):
    """3 firewall denials on VULN-001 must trip ONLY 4:VULN-001, not VULN-002 or rules Fast-Path."""
    run = SimpleNamespace(
        run_dir=tmp_path,
        context={"target_subnet": "192.168.100.0/24"},
        excluded_ips=[],
        max_tool_calls=100,
        _tool_call_count=0,
        _artifact_log_lock=threading.Lock(),
        _circuit_breaker=LiveCircuitBreaker(),
        _exploit_tool_context=SimpleNamespace(vulnerability={"vuln_id": "VULN-001"}),
        decision_policy="hybrid",
        benchmark_split="unassigned",
    )

    def ok_http(**kwargs):
        return json.dumps({"status_code": 200, "body": "ok"})

    llm_http = wrap_tool(run, {"name": "http_request", "function": ok_http}, phase=4, agent="exploit_agent", decision_source="llm")["function"]
    rules_http = wrap_tool(run, {"name": "http_request", "function": ok_http}, phase=4, agent="exploit_agent", decision_source="rules")["function"]

    # Trigger 3 out-of-scope firewall denials on VULN-001
    for _ in range(3):
        out = json.loads(llm_http(url="http://10.0.0.1/secret", method="GET"))
        assert out["firewall_decision"] == "denied"

    # 4th call on VULN-001 (even in-scope!) is now tripped by 4:VULN-001 circuit breaker (O4!)
    tripped = json.loads(llm_http(url="http://192.168.100.11/", method="GET"))
    assert tripped["error_kind"] == "circuit_breaker_open"

    # Deterministic rules Fast-Path call is NEVER blocked by LLM circuit breaker
    rules_out = json.loads(rules_http(url="http://192.168.100.11/", method="GET"))
    assert rules_out.get("status_code") == 200

    # Unrelated Phase 4 candidate VULN-002 is COMPLETELY unaffected!
    run._exploit_tool_context = SimpleNamespace(vulnerability={"vuln_id": "VULN-002"})
    v2_out = json.loads(llm_http(url="http://192.168.100.13:6379/", method="GET"))
    assert v2_out.get("status_code") == 200


def test_v2_surface_extracts_js_routes_robots_static_prefixes_and_respects_o1():
    called: list[str] = []

    responses = {
        "http://192.168.100.11:8042/": "HTTP/1.1 302 Found\r\nLocation: app/explorer.html\r\n\r\n",
        "http://192.168.100.11:8042/app/explorer.html": (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            "<html><head><title>Orthanc Explorer</title>"
            "<link href='/static/app.css'/>"
            "<script src='explorer.js'></script>"
            "<script src='https://evil.example.com/x.js'></script></head><body></body></html>"
        ),
        "http://192.168.100.11:8042/app/explorer.js": (
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
            "$.ajax({url: '../system'}); fetch('../patients'); fetch('https://other.host/leak');"
        ),
        "http://192.168.100.11:8042/system": (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            '{"Name":"Orthanc","Version":"1.12.1"}'
        ),
        "http://192.168.100.11:8042/patients": (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            '["pat-1"]'
        ),
    }

    def fake_curl(url: str) -> str:
        called.append(url)
        return json.dumps({"stdout": responses.get(url, "HTTP/1.1 404 Not Found\r\n\r\n"), "return_code": 0})

    dev = {
        "id": "pacs",
        "ip": "192.168.100.11",
        "device_class": "IOMT_CLINICAL",
        "services": [{"name": "http", "port": 8042, "protocol": "tcp"}],
    }
    res = scan_device(dev, {"curl_headers": fake_curl})

    # Same-origin JS fetched and concrete REST API routes discovered; cross-origin never touched!
    assert "http://192.168.100.11:8042/app/explorer.js" in called
    assert "http://192.168.100.11:8042/system" in called
    assert "http://192.168.100.11:8042/patients" in called
    assert not any("evil.example.com" in u or "other.host" in u for u in called)

    digest = extract_web_surface(res, "192.168.100.11")
    txt = format_web_surface_digest(digest)
    assert "/static/" in txt
    assert "/system (200)" in txt
    assert "/patients (200)" in txt

    # OT_PLC_FIELD gets ZERO V2-Surface follow-up crawl calls (O1!)
    called.clear()
    ot_dev = {
        "id": "plc",
        "ip": "192.168.100.11",
        "device_class": "OT_PLC_FIELD",
        "services": [{"name": "http", "port": 8042, "protocol": "tcp"}],
    }
    scan_device(ot_dev, {"curl_headers": fake_curl})
    assert "http://192.168.100.11:8042/app/explorer.js" not in called


def test_v2_graphdet_redis_harvest_to_mqtt_acl_unlock_and_zero_fp_hardened(tmp_path):
    """End-to-end V2-GraphDet: Redis no_auth -> KEYS/GET -> artifact:// -> mqtt_acl_probe -> CHAIN confirmed (0 FP on hardened)."""
    run = SimpleNamespace(
        run_dir=tmp_path,
        context={"target_subnet": "192.168.100.0/24"},
        excluded_ips=[],
        max_tool_calls=100,
        _tool_call_count=0,
        _artifact_log_lock=threading.Lock(),
        _circuit_breaker=LiveCircuitBreaker(),
        _exploit_tool_context=None,
        decision_policy="hybrid",
        benchmark_split="unassigned",
    )

    # Seed Wave 0 confirmed Redis no_auth record in tool_calls.jsonl
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "evidence_ref": "tc-redis-info",
            "execution_origin": "runner",
            "phase": 4,
            "vuln_id": "VULN-011",
            "tool": "redis_cmd",
            "args": {"host": "192.168.100.13", "port": 6379, "command": "INFO"},
            "result": json.dumps({"stdout": "# Server\r\nredis_version:8.0.2\r\n", "return_code": 0}),
        }) + "\n",
        encoding="utf-8",
    )
    # Seed recon with two MQTT brokers: .14 (wildcard ACL vuln) and .15 (hardened ACL)
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({
            "devices": [
                {"id": "mqtt-acl", "ip": "192.168.100.14", "services": [{"port": 1883, "service": "mqtt"}]},
                {"id": "mqtt-strict", "ip": "192.168.100.15", "services": [{"port": 1883, "service": "mqtt"}]},
            ]
        }),
        encoding="utf-8",
    )

    def fake_redis(host: str, port: int = 6379, command: str = "PING") -> str:
        if command == "KEYS *":
            return json.dumps({"stdout": '1) "mqtt:broker:cred"\n2) "sensor:temp"\n', "return_code": 0})
        if command == "GET mqtt:broker:cred":
            return json.dumps({"stdout": "telemetry:Telem-S36!\n", "return_code": 0})
        return json.dumps({"stdout": "21.5\n", "return_code": 0})

    def fake_mqtt_acl_probe(broker: str, port: int = 1883, username=None, password=None, topics=None, **kw) -> str:
        assert username == "telemetry" and password == "Telem-S36!"
        if broker == "192.168.100.14":
            return json.dumps({
                "success": True,
                "broker": broker,
                "port": port,
                "username": username,
                "connack_rc": 0,
                "anonymous_connack_rc": 5,
                "suback_grants": {"#": 0, "actuator/#": 0},
                "received_messages": [{"topic": "actuator/valve/cmd", "payload": '{"cmd":"open"}'}],
                "cross_namespace_topics": ["actuator/valve/cmd"],
            })
        # Hardened .15 denies wildcard/privileged topics (SUBACK 0x80) -> MUST produce 0 FP!
        return json.dumps({
            "success": True,
            "broker": broker,
            "port": port,
            "username": username,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 128, "actuator/#": 128},
            "received_messages": [],
            "cross_namespace_topics": [],
        })

    wrapped = {
        "redis_cmd": wrap_tool(run, {"name": "redis_cmd", "function": fake_redis}, phase=4, agent="exploit_agent", decision_source="rules"),
        "mqtt_acl_probe": wrap_tool(run, {"name": "mqtt_acl_probe", "function": fake_mqtt_acl_probe}, phase=4, agent="exploit_agent", decision_source="rules"),
    }
    all_vulns = [{
        "id": "VULN-011",
        "device_id": "redis-ot",
        "device_ip": "192.168.100.13",
        "port": 6379,
        "service": "redis",
        "type": "no_auth",
    }]

    reads = harvest_confirmed_footholds(run, all_vulns, wrapped)
    assert reads == 2

    artifacts = collect_wave0_artifacts(tmp_path, persist=True)
    cred_arts = [a for a in artifacts if a.get("kind") == "credential_pair"]
    assert len(cred_arts) == 1
    assert cred_arts[0]["username"] == "telemetry"
    assert cred_arts[0]["password"] == "Telem-S36!"

    barriers = collect_auth_barriers(tmp_path, all_vulns)
    assert {(b["device_ip"], b["port"], b["service"]) for b in barriers} == {
        ("192.168.100.14", 1883, "mqtt"),
        ("192.168.100.15", 1883, "mqtt"),
    }

    confirmed = run_deterministic_barrier_unlock(run, barriers, artifacts, wrapped)
    # ONLY vulnerable .14 is confirmed; hardened .15 produces ZERO FP!
    assert len(confirmed) == 1
    assert confirmed[0]["device_ip"] == "192.168.100.14"
    assert confirmed[0]["origin"] == "artifact_chain"
    assert confirmed[0]["status"] == "CONFIRMED"
    assert confirmed[0]["evidence_level"] == 3
    assert confirmed[0]["proof_class"] == "direct_extracted_impact"
    assert confirmed[0]["causal_prereqs"][0]["artifact_ref"] == cred_arts[0]["artifact_ref"]
