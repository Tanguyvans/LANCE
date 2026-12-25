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
        if command.startswith("SCAN 0 COUNT "):
            return json.dumps({"stdout": "0\nmqtt:broker:cred\nsensor:temp\n", "return_code": 0})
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

    # Seed observed MQTT auth refusals (rc=5) in tool_calls.jsonl for both .14 and .15
    with (tmp_path / "tool_calls.jsonl").open("a", encoding="utf-8") as handle:
        for ip in ("192.168.100.14", "192.168.100.15"):
            handle.write(json.dumps({
                "evidence_ref": f"tc-mqtt-refuse-{ip}",
                "phase": 4,
                "tool": "mqtt_listen",
                "args": {"broker": ip, "port": 1883},
                "result": json.dumps({"return_code": 5, "status": "auth_required"}),
            }) + "\n")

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


def test_astra_p0_regressions_closed(tmp_path):
    """Negative regression tests for all 4 P0s reproduced by Astra on bd6f401..244dad0."""
    from src.agent.core.tool_firewall import evaluate_tool_firewall
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.analysis.surface_web import surface_crawl_budgets
    from src.agent.phases.verification.proof_gate import evaluate_proof_gate
    from src.benchmark.offline_replay import replay_phase4_qualification

    # P0 #1: Missing/unknown/PLC device_profile.device_class must FAIL CLOSED (0, 0) + no HTTPS app probes
    assert surface_crawl_budgets(None) == (0, 0)
    assert surface_crawl_budgets("") == (0, 0)
    assert surface_crawl_budgets("UNKNOWN_HOST") == (0, 0)
    assert surface_crawl_budgets("OT_PLC_FIELD") == (0, 0)

    called: list[str] = []
    def fake_curl(url: str) -> str:
        called.append(url)
        return json.dumps({
            "stdout": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src='app.js'></script>",
            "return_code": 0,
        })
    plc_dev = {
        "id": "plc-1",
        "ip": "192.168.100.30",
        "device_profile": {"device_class": "OT_PLC_FIELD"},
        "services": [{"name": "https", "port": 443, "protocol": "tcp"}],
    }
    scan_device(plc_dev, {"curl_headers": fake_curl, "tls_inspect": lambda **kw: "{}"})
    assert called == [], f"PLC received unexpected HTTP/HTTPS crawl probes: {called}"

    # Missing device_class at root and in device_profile also fails closed (no crawl of app.js)
    unclassified = {
        "id": "unclassified",
        "ip": "192.168.100.31",
        "services": [{"name": "http", "port": 80, "protocol": "tcp"}],
    }
    called.clear()
    scan_device(unclassified, {"curl_headers": fake_curl})
    assert not any(u.endswith("app.js") for u in called)

    # P0 #2: MQTT own-namespace message with wildcard SUBACK 0 must NOT confirm (0 FP!)
    vuln_mqtt = {
        "id": "VULN-MQTT",
        "device_ip": "192.168.100.15",
        "port": 1883,
        "service": "mqtt",
        "type": "privilege_escalation",
    }
    rec_own_ns = {
        "evidence_ref": "tc-own-1",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.15", "port": 1883, "username": "telemetry", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [{"topic": "telemetry/sensor1/temp", "payload": "22.1"}],
            "cross_namespace_topics": [],
        }),
    }
    v_own = synthesize_exploit_result(vuln_mqtt, [rec_own_ns])
    assert v_own["status"] == "FAILED"

    # Cross-namespace message WITHOUT verified anonymous refusal (anon_rc=0) must NOT confirm privilege_escalation
    rec_no_anon_refusal = {
        "evidence_ref": "tc-own-2",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.15", "port": 1883, "username": "telemetry", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 0,
            "suback_grants": {"#": 0},
            "received_messages": [{"topic": "actuator/cmd", "payload": "open"}],
            "cross_namespace_topics": ["actuator/cmd"],
        }),
    }
    assert synthesize_exploit_result(vuln_mqtt, [rec_no_anon_refusal])["status"] == "FAILED"

    # P0 #3: offline_replay preserves origin='artifact_chain' and causal_prereqs when projecting CHAIN-*
    rdir = tmp_path / "chain_replay"
    rdir.mkdir()
    (rdir / "03_vuln_analysis.json").write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    (rdir / "04_exploitation.json").write_text(json.dumps({
        "tests": [{
            "vuln_id": "CHAIN-12345678",
            "device_id": "mqtt-acl",
            "device_ip": "192.168.100.14",
            "port": 1883,
            "service": "mqtt",
            "vuln_type": "privilege_escalation",
            "status": "CONFIRMED",
            "evidence_level": 3,
            "origin": "artifact_chain",
            "causal_prereqs": [{"artifact_ref": "artifact://credential_pair/abc", "source_evidence_ref": "tc-1"}],
        }]
    }), encoding="utf-8")
    (rdir / "tool_calls.jsonl").write_text(json.dumps({
        "evidence_ref": "tc-chain-1",
        "vuln_id": "CHAIN-12345678",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.14", "port": 1883, "username": "telemetry", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [{"topic": "actuator/valve", "payload": "open"}],
            "cross_namespace_topics": ["actuator/valve"],
        }),
    }) + "\n", encoding="utf-8")
    p4_rep = replay_phase4_qualification(rdir, include_projected_tests=True)
    proj = p4_rep["_projected_tests"][0]
    assert proj["status"] == "CONFIRMED"
    assert proj["origin"] == "artifact_chain"
    assert proj["causal_prereqs"] == [{"artifact_ref": "artifact://credential_pair/abc", "source_evidence_ref": "tc-1"}]

    # P0 #4: Auto-triggered raw-path URLs (without explicit raw_path=True) also block mutating HTTP POST
    run = SimpleNamespace(
        run_dir=tmp_path,
        context={
            "target_subnet": "192.168.100.0/24",
            "host_profiles": {"192.168.100.15": {"device_class": "IT_INFRA_SERVICE"}},
        },
        excluded_ips=[],
    )
    r_auto_mut = evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.15/cgi-bin/.%252e/bin/sh", "method": "POST"},
    )
    assert r_auto_mut is not None and r_auto_mut["error_kind"] == "firewall_raw_path_mutate_blocked"

    # P1: proof_gate does NOT exempt loosely inferred unauthenticated_access from differential requirement
    gate = evaluate_proof_gate(
        {"type": "path_traversal", "endpoint": "/read"},
        {
            "status": "CONFIRMED",
            "proof_class": "unauthenticated_access",
            "evidence": "GET /read returned 200 OK with generic text",
            "evidence_refs": ["tc-1"],
        },
    )
    assert gate["passed"] is False
    assert gate["reason"] == "no_differential_pair_or_exploit_marker"

    # P1: Redis SCAN parser rejects non-cursor output (falls back cleanly) and skips cursor line
    from src.agent.phases.verification.artifact_chaining import _parse_redis_scan_keys
    assert _parse_redis_scan_keys("21.5\n") is None
    assert _parse_redis_scan_keys("0\not:mqtt:credentials\nsensor:temp\n") == [
        "ot:mqtt:credentials",
        "sensor:temp",
    ]


def test_astra_round2_o2_semantic_and_rules_parity_regressions(tmp_path):
    """Negative regression tests for Astra round-2 P0/P1 findings:
    1. O2: mqtt_acl_probe MUST NOT confirm a known_cve / memory leak claim (CVE-2021-34431).
    2. O2: proof_gate rejects write-capability claims backed only by read-only / ID evidence.
    3. O1: scanner uncertain-service HTTP probe fails closed when device_class is absent.
    4. P1: rules deterministic empty-service discovery populates services for rules parity (S33).
    """
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.analysis.scan import _discover_empty_device_services
    from src.agent.phases.verification.proof_gate import evaluate_proof_gate
    from src.agent.scanner import scan_device

    # 1. mqtt_acl_probe cannot confirm CVE-2021-34431 (known_cve)
    cve_vuln = {
        "id": "VULN-012",
        "device_ip": "192.168.100.11",
        "port": 1883,
        "service": "mqtt",
        "type": "known_cve",
        "cve_ids": ["CVE-2021-34431"],
        "description": "Mosquitto broker memory leak via crafted CONNECT message (CVE-2021-34431)",
    }
    acl_rec = {
        "evidence_ref": "tc-acl-cve",
        "tool": "mqtt_acl_probe",
        "args": {"broker": "192.168.100.11", "port": 1883, "username": "test", "topics": ["#"]},
        "result": json.dumps({
            "success": True,
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [{"topic": "smartcity/admin/credentials", "payload": "secret"}],
            "cross_namespace_topics": ["smartcity/admin/credentials"],
        }),
    }
    verdict = synthesize_exploit_result(cve_vuln, [acl_rec], compact=False)
    assert verdict["status"] != "EXPLOITED"

    gate_cve = evaluate_proof_gate(
        cve_vuln,
        {
            "status": "CONFIRMED",
            "tool_used": "mqtt_acl_probe",
            "proof_class": "direct_extracted_impact",
            "evidence": "mqtt_acl_probe received cross-namespace messages",
            "evidence_refs": ["tc-acl-cve"],
        },
    )
    assert gate_cve["passed"] is False
    assert gate_cve["reason"] == "proof_claim_mismatch:authz_or_config_probe_cannot_confirm_cve"

    # 2. proof_gate rejects explicit write claim backed by identification-only disclaimer
    #    EVEN AFTER Phase 3 taxonomy normalization (unauthorized_write -> no_auth).
    from src.agent.vuln_taxonomy import canonicalize

    raw_write_finding = {
        "id": "VULN-MODBUS-W",
        "type": "unauthorized_write",
        "service": "modbus",
        "description": "The OT edge controller exposes Modbus TCP (port 502) without authentication or write protection.",
    }
    normalized_finding = dict(raw_write_finding)
    normalized_finding["type"] = canonicalize(raw_write_finding["type"])
    assert normalized_finding["type"] == "no_auth"  # taxonomy maps unauthorized_write -> no_auth
    gate_write = evaluate_proof_gate(
        normalized_finding,
        {
            "status": "CONFIRMED",
            "tool_used": "nmap_scan",
            "evidence": "nmap_scan received unauthenticated Modbus device identification; not register read/write or machine compromise",
            "evidence_refs": ["tc-modbus-id"],
        },
    )
    assert gate_write["passed"] is False
    assert gate_write["reason"] == "proof_claim_mismatch:read_or_id_cannot_confirm_write"

    # 3. Scanner uncertain-service HTTP probe fails closed when device_class is absent
    probed = []
    scan_device(
        {"id": "unclassified", "ip": "192.168.100.55", "services": [{"name": "fs-agent?", "port": 8042, "protocol": "tcp"}]},
        {"curl_headers": lambda url: (probed.append(url), json.dumps({"stdout": "HTTP/1.1 200 OK\r\n\r\n"}))[1]},
    )
    assert probed == []

    # 4. Rules empty-service deterministic port discovery populates services (S33 parity)
    ctx = SimpleNamespace(run_dir=tmp_path, decision_policy="rules")
    devices = [
        {"id": "s33-router", "ip": "192.168.100.1", "services": [{"name": "ssh", "port": 22, "protocol": "tcp"}]},
        {"id": "s33-ot-modbus", "ip": "192.168.100.13", "services": []},
    ]
    nmap_calls = []

    def _fake_nmap(target: str, ports: str = "", skip_discovery: bool = True):
        nmap_calls.append(target)
        return json.dumps({"stdout": "22/tcp open ssh\n502/tcp open mbap?\n", "return_code": 0})

    _discover_empty_device_services(ctx, devices, [{"name": "nmap_scan", "function": _fake_nmap}])
    assert nmap_calls == ["192.168.100.13"]
    assert [(s["port"], s["name"], s["service_uncertain"]) for s in devices[1]["services"]] == [
        (22, "ssh", False),
        (502, "mbap", True),
    ]


def test_ablation_a_host_profile_propagation_surface_and_protocol_proofs(tmp_path):
    """Verify Ablation A general recall fixes without any O1/O2 regression:
    1. resolve_device_class reads host_profile.device_class and _attach_host_profiles propagates
       02_recon_evidence.json host_profiles while keeping empty-service hosts fail-closed.
    2. V2-Surface emits reverse-proxy static+403 note when nginx serves /static/ + 403 /admin.
    3. exploit_evidence confirms unauthenticated Node-RED flow editor (200 OK) and nmap mysql-empty-password.
    4. artifact_store extracts .env KEY=VALUE pairs, verified mqtt_listen credentials, and routes
       authenticated MQTT data_exposure to Wave 1.
    """
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.analysis.scan import _attach_host_profiles
    from src.agent.phases.analysis.surface_web import extract_web_surface, format_web_surface_digest
    from src.agent.phases.verification.artifact_store import (
        collect_wave0_artifacts,
        is_wave1_dependent_task,
    )
    from src.agent.proof_types import resolve_device_class

    # 1. host_profile resolution + attachment (fail-closed on empty-service hosts)
    assert resolve_device_class({"host_profile": {"device_class": "IT_INFRA_SERVICE"}}) == "IT_INFRA_SERVICE"
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({
            "host_profiles": {
                "192.168.100.11": {"device_class": "IT_INFRA_SERVICE"},
            }
        }),
        encoding="utf-8",
    )
    ctx = SimpleNamespace(run_dir=tmp_path, decision_policy="hybrid")
    devs = [
        {"id": "edge-proxy", "ip": "192.168.100.11", "services": [{"name": "http", "port": 80}]},
        {"id": "plc", "ip": "192.168.100.13", "services": [{"name": "modbus", "port": 502}]},
        {"id": "empty-host", "ip": "192.168.100.99", "services": []},
    ]
    _attach_host_profiles(ctx, devs)
    assert resolve_device_class(devs[0]) == "IT_INFRA_SERVICE"
    assert resolve_device_class(devs[1]) == "OT_PLC_FIELD"
    assert resolve_device_class(devs[2]) == ""  # fail-closed!

    # 2. Reverse-proxy static prefix + 403 note in V2-Surface digest
    scan_res = {
        "http": [
            {
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.11/admin"},
                "result": json.dumps({"stdout": "HTTP/1.1 403 Forbidden\nServer: nginx\n\nForbidden"}),
            },
            {
                "tool": "curl_headers",
                "kwargs": {"url": "http://192.168.100.11/static/"},
                "result": json.dumps({"stdout": "HTTP/1.1 200 OK\nServer: nginx\n\nIndex"}),
            },
        ]
    }
    digest = extract_web_surface(scan_res, "192.168.100.11")
    assert "/static/" in digest["origins"][0]["static_prefixes"]
    rendered = format_web_surface_digest(digest)
    assert "proxy_surface_note" in rendered and "raw_path" in rendered

    # 3a. Node-RED unauthenticated flow editor proof
    nr_vuln = {"id": "VULN-NR", "device_ip": "192.168.100.14", "port": 1880, "service": "http", "type": "no_auth", "endpoint": "/admin"}
    nr_rec = {
        "evidence_ref": "tc-nr",
        "tool": "http_get",
        "args": {"url": "http://192.168.100.14:1880/admin"},
        "result": json.dumps({"stdout": "<html><title>Node-RED</title><p>Flow Editor — no authentication required</p></html>", "return_code": 0}),
    }
    assert synthesize_exploit_result(nr_vuln, [nr_rec], compact=False)["status"] == "EXPLOITED"

    # 3b. nmap_scan mysql-empty-password positive vs negative
    db_vuln = {"id": "VULN-DB", "device_ip": "192.168.100.15", "port": 3306, "service": "mysql", "type": "no_auth"}
    db_pos = {
        "evidence_ref": "tc-db-ok",
        "tool": "nmap_scan",
        "args": {"target": "192.168.100.15", "ports": "3306", "scripts": "mysql-empty-password"},
        "result": json.dumps({
            "stdout": "Nmap scan report for 192.168.100.15\n3306/tcp open mysql\n| mysql-empty-password:\n|_  root account has empty password\n",
            "return_code": 0,
        }),
    }
    db_neg = {
        "evidence_ref": "tc-db-no",
        "tool": "nmap_scan",
        "args": {"target": "192.168.100.15", "ports": "3306", "scripts": "mysql-empty-password"},
        "result": json.dumps({
            "stdout": "Nmap scan report for 192.168.100.15\n3306/tcp open mysql\n| mysql-empty-password:\n|_  root account does not have an empty password\n",
            "return_code": 0,
        }),
    }
    assert synthesize_exploit_result(db_vuln, [db_pos], compact=False)["status"] == "EXPLOITED"
    assert synthesize_exploit_result(db_vuln, [db_neg], compact=False)["status"] != "EXPLOITED"

    # 4. Wave 1 MQTT data_exposure scheduling + .env & mqtt_listen artifact harvesting
    assert is_wave1_dependent_task({
        "vuln": {"type": "data_exposure", "service": "mqtt", "details": "Broker requires auth (rc=5)"}
    }) is True
    art_dir = tmp_path / "art_run"
    art_dir.mkdir()
    (art_dir / "tool_calls.jsonl").write_text(
        "\n".join([
            json.dumps({
                "phase": 3,
                "execution_origin": "runner",
                "evidence_ref": "tc-env",
                "tool": "http_get",
                "args": {"url": "http://192.168.100.14/.env"},
                "result": json.dumps({"stdout": "MQTT_USER=bridge\nMQTT_PASSWORD=br1dg3_s3cret\n", "return_code": 0}),
            }),
            json.dumps({
                "phase": 4,
                "execution_origin": "runner",
                "evidence_ref": "tc-mqtt-ok",
                "tool": "mqtt_listen",
                "args": {"broker": "192.168.100.11", "port": 1883, "username": "sensor", "password": "sensor123"},
                "result": json.dumps({"stdout": "msg", "return_code": 0}),
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    arts = collect_wave0_artifacts(art_dir, persist=False)
    pairs = {(a.get("username"), a.get("password")) for a in arts if a.get("kind") == "credential_pair"}
    assert ("bridge", "br1dg3_s3cret") in pairs
    assert ("sensor", "sensor123") in pairs


def test_micro_p0_and_option2_chaining_surface_mysql_fallbacks(tmp_path, monkeypatch):
    """Verify Micro-P0 + Option 2 general recall mechanisms:
    1. Evaluator rejects verified_exploitation credit when GT claims write capability
       but matched evidence explicitly disclaims write ('not register read/write').
    2. Public landing page mentioning 'Node-RED' without functional editor markers fails closed.
    3. split_verification_waves defers same-(device_ip, service) data_exposure to Wave 1 when
       a default_credentials task targets the same service.
    4. artifact_store extracts structured prefixed JSON credential pairs (e.g. mqtt_user/mqtt_password).
    5. rules._verify_candidate falls back from absent mysql_query to nmap_scan mysql-empty-password.
    6. try_credential(service='mysql', password='') falls back cleanly when mysql CLI is missing.
    7. run_deterministic_barrier_unlock deduplicates tested_edges across multi-wave calls.
    """
    from unittest.mock import patch

    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.verification.artifact_chaining import run_deterministic_barrier_unlock
    from src.agent.phases.verification.artifact_store import (
        collect_wave0_artifacts,
        split_verification_waves,
    )
    from src.agent.phases.verification.rules import _verify_candidate
    from src.agent.tools import recon_tools
    from src.benchmark.evaluator import evaluate

    # 1. Evaluator O2 write-capability mismatch (Modbus identification cannot verify write GT)
    ev_dir = tmp_path / "eval_modbus"
    ev_dir.mkdir()
    (ev_dir / "run_meta.json").write_text(
        json.dumps({
            "execution_ledger_version": 2,
            "evidence_contract_version": "lance-4.17",
            "metric_contract_version": "lance-4.17",
        }),
        encoding="utf-8",
    )
    (ev_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "execution_origin": "runner",
            "vuln_id": "VULN-MODBUS",
            "evidence_ref": "tc-modbus-id",
            "tool": "nmap_scan",
            "args": {"target": "192.168.100.13", "ports": "502", "scripts": "modbus-discover"},
            "result": json.dumps({
                "stdout": "502/tcp open mbap\n| modbus-discover:\n|   sid 0x1:\n|_    Device identification: Schneider PLC\n",
                "return_code": 0,
            }),
        }) + "\n",
        encoding="utf-8",
    )
    (ev_dir / "03_vuln_analysis.json").write_text(
        json.dumps({
            "vulnerabilities": [{
                "id": "VULN-MODBUS",
                "device_id": "s33-ot-modbus",
                "device_ip": "192.168.100.13",
                "service": "modbus",
                "port": 502,
                "type": "no_auth",
                "severity": "CRITICAL",
                "details": "Modbus accessible without authentication",
            }]
        }),
        encoding="utf-8",
    )
    (ev_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "VULN-MODBUS",
                "device_id": "s33-ot-modbus",
                "device_ip": "192.168.100.13",
                "service": "modbus",
                "port": 502,
                "vuln_type": "no_auth",
                "severity": "CRITICAL",
                "status": "CONFIRMED",
                "evidence_level": 2,
                "tool_used": "nmap_scan",
                "tools_used": ["nmap_scan"],
                "evidence_refs": ["tc-modbus-id"],
                "evidence": "nmap_scan received unauthenticated Modbus device identification; not register read/write or machine compromise",
            }]
        }),
        encoding="utf-8",
    )
    gt_payload = {
        "scenario_id": "s33-test",
        "vulnerabilities": [{
            "id": "F25-OT-MODBUS-WRITE@s33-ot-modbus",
            "device": "s33-ot-modbus",
            "ip": "192.168.100.13",
            "port": 502,
            "service": "modbus",
            "category": "no_authentication",
            "severity": "critical",
            "title": "Unauthenticated Modbus TCP service permits holding-register writes on OT edge",
            "description": "The OT edge controller exposes Modbus TCP (port 502) without authentication or write protection.",
        }],
    }
    gt_file = tmp_path / "gt_modbus.json"
    gt_file.write_text(json.dumps(gt_payload), encoding="utf-8")
    eval_res = evaluate(ev_dir, gt_file)
    assert eval_res.true_positives == 1
    assert eval_res.tp_exploited == 0
    assert eval_res.tp_detected_only == 1
    assert eval_res.matches[0]["phase4_verification"] == "capability_mismatch"
    assert eval_res.matches[0]["verification_credit"] < 1.0
    # Astra Round-5 P0: unified O2 contract across funnel, reconciled, verified_f1, attribution!
    mr_diag = eval_res.funnel["diagnostics"]["metric_reconciliation"]
    assert mr_diag["funnel_confirmed_tp"] == 0
    assert mr_diag["phase4_tp_exploited"] == 0
    assert mr_diag["reconciled_verified_tp"] == 0
    assert eval_res.verified_f1 == 0.0
    assert eval_res.funnel["diagnostics"]["gt_failure_attribution"][0]["outcome"] == "capability_mismatch"

    # 2. Negative lexical test: public page mentioning "Node-RED" alone must NOT confirm no_auth
    nr_vuln = {"id": "VULN-NR-PUB", "device_ip": "192.168.100.14", "port": 1880, "service": "http", "type": "no_auth", "endpoint": "/"}
    nr_public = {
        "evidence_ref": "tc-nr-pub",
        "tool": "http_get",
        "args": {"url": "http://192.168.100.14:1880/"},
        "result": json.dumps({"stdout": "<html><title>Smart Gateway</title><p>Powered by Node-RED runtime</p></html>", "return_code": 0}),
    }
    assert synthesize_exploit_result(nr_vuln, [nr_public], compact=False)["status"] != "EXPLOITED"

    # 3. split_verification_waves defers same-(ip, service) data_exposure when default_credentials exists
    tasks = [
        {"vuln": {"id": "V1", "device_ip": "192.168.100.11", "service": "mqtt", "type": "data_exposure", "details": "Sensitive telemetry on broker"}},
        {"vuln": {"id": "V2", "device_ip": "192.168.100.11", "service": "mqtt", "type": "default_credentials", "details": "Weak credentials"}},
        {"vuln": {"id": "V3", "device_ip": "192.168.100.12", "service": "mqtt", "type": "data_exposure", "details": "Anonymous broker"}},
    ]
    w0, w1 = split_verification_waves(tasks)
    assert [t["vuln"]["id"] for t in w0] == ["V2", "V3"]
    assert [t["vuln"]["id"] for t in w1] == ["V1"]

    # 4. Structured prefixed JSON credential harvesting
    j_dir = tmp_path / "json_creds"
    j_dir.mkdir()
    (j_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "evidence_ref": "tc-json-cfg",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11/config.json"},
            "result": json.dumps({
                "status_code": 200,
                "body": json.dumps({"broker": {"mqtt_user": "edge_svc", "mqtt_password": "edg3_pw_99"}}),
            }),
        }) + "\n",
        encoding="utf-8",
    )
    j_arts = collect_wave0_artifacts(j_dir, persist=False)
    assert any(
        a.get("kind") == "credential_pair" and a.get("username") == "edge_svc" and a.get("password") == "edg3_pw_99"
        for a in j_arts
    )

    # 5. rules._verify_candidate falls back from absent mysql_query to nmap_scan mysql-empty-password
    r_dir = tmp_path / "rules_mysql"
    r_dir.mkdir()
    nmap_seen = []

    def _fake_nmap_fn(**kwargs):
        nmap_seen.append(kwargs)
        return json.dumps({
            "stdout": "3306/tcp open mysql\n| mysql-empty-password:\n|_  root account has empty password\n",
            "return_code": 0,
        })

    fake_run = SimpleNamespace(
        run_dir=r_dir,
        _phase4_execution_errors={},
        _stop_event=None,
        max_duration_s=None,
        max_tool_calls=None,
        _tool_call_count=0,
        _circuit_breaker=None,
    )
    mysql_vuln = {"id": "VULN-DB-1", "device_ip": "192.168.100.15", "port": 3306, "service": "mysql", "type": "default_credentials"}
    _verify_candidate(fake_run, mysql_vuln, {"nmap_scan": {"function": _fake_nmap_fn}})
    assert len(nmap_seen) == 1
    assert nmap_seen[0]["scripts"] == "mysql-empty-password"
    assert nmap_seen[0]["ports"] == "3306"

    # 6. try_credential(service="mysql", password="") falls back cleanly when mysql CLI missing
    def _mock_run(cmd, timeout=12, **kwargs):
        if cmd[0] == "mysql":
            return {"return_code": 127, "stdout": "", "stderr": "Command not found: mysql"}
        if cmd[0] == "nmap":
            return {"return_code": 0, "stdout": "| mysql-empty-password:\n|_  root account has empty password\n", "stderr": ""}
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch.object(recon_tools, "_run", side_effect=_mock_run):
        res_mysql = json.loads(recon_tools.try_credential("192.168.100.15", "mysql", "root", "", port=3306))
    assert res_mysql["success"] is True
    assert res_mysql["authenticated"] is True
    assert res_mysql["tool_fallback"] == "nmap"

    # 7. run_deterministic_barrier_unlock shares tested_edges across waves without duplicate calls
    c_dir = tmp_path / "chain_dedup"
    c_dir.mkdir()
    probe_calls = []

    def _fake_mqtt_probe(**kwargs):
        probe_calls.append(kwargs)
        return json.dumps({"authenticated": False, "return_code": 5})

    barriers = [{"device_ip": "192.168.100.12", "port": 1883, "service": "mqtt", "device_id": "mqtt-1"}]
    art1 = [{"kind": "credential_pair", "artifact_ref": "artifact://credential_pair/111111111111", "source_url": "http://192.168.100.11/a", "evidence_ref": "tc-1"}]
    art2 = art1 + [{"kind": "credential_pair", "artifact_ref": "artifact://credential_pair/222222222222", "source_url": "http://192.168.100.11/b", "evidence_ref": "tc-2"}]
    c_run = SimpleNamespace(run_dir=c_dir, _exploit_tool_context=None)
    shared_edges: set[tuple[str, str, int, str]] = set()
    run_deterministic_barrier_unlock(c_run, barriers, art1, {"mqtt_acl_probe": {"function": _fake_mqtt_probe}}, tested_edges=shared_edges)
    run_deterministic_barrier_unlock(c_run, barriers, art2, {"mqtt_acl_probe": {"function": _fake_mqtt_probe}}, tested_edges=shared_edges)
    assert len(probe_calls) == 2
    assert probe_calls[0]["username"] == "artifact://credential_pair/111111111111#username"
    assert probe_calls[1]["username"] == "artifact://credential_pair/222222222222#username"

    # 8. mqtt_listen rc=27 with captured payload harvests credential_pair (empty rc=27 does NOT)
    m27_dir = tmp_path / "mqtt_rc27"
    m27_dir.mkdir()
    (m27_dir / "tool_calls.jsonl").write_text(
        "\n".join([
            json.dumps({
                "phase": 4,
                "evidence_ref": "tc-m27-ok",
                "tool": "mqtt_listen",
                "args": {"broker": "192.168.100.11", "port": 1883, "username": "test", "password": "test"},
                "result": json.dumps({"stdout": '{"topic":"smartcity/telemetry","payload":"ok"}', "return_code": 27}),
            }),
            json.dumps({
                "phase": 4,
                "evidence_ref": "tc-m27-empty",
                "tool": "mqtt_listen",
                "args": {"broker": "192.168.100.11", "port": 1883, "username": "empty_u", "password": "empty_p"},
                "result": json.dumps({"stdout": "", "return_code": 27}),
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    m27_arts = collect_wave0_artifacts(m27_dir, persist=False)
    m27_pairs = {(a.get("username"), a.get("password")) for a in m27_arts if a.get("kind") == "credential_pair"}
    assert ("test", "test") in m27_pairs
    assert ("empty_u", "empty_p") not in m27_pairs

    # 9. try_credential(service="mysql", tool_fallback="nmap") confirms default_credentials
    tc_mysql_vuln = {"id": "VULN-MYSQL-TC", "device_ip": "192.168.100.15", "port": 3306, "service": "mysql", "type": "default_credentials"}
    tc_mysql_rec = {
        "evidence_ref": "tc-mysql-nmap",
        "tool": "try_credential",
        "args": {"ip": "192.168.100.15", "service": "mysql", "user": "root", "password": ""},
        "result": json.dumps({
            "success": True,
            "authenticated": True,
            "service": "mysql",
            "port": 3306,
            "tool_fallback": "nmap",
            "stdout": "3306/tcp open mysql\n| mysql-empty-password:\n|_  root account has empty password\n",
        }),
    }
    assert synthesize_exploit_result(tc_mysql_vuln, [tc_mysql_rec], compact=False)["status"] == "EXPLOITED"

    # 10. _proxy_bypass_confirmation rejects HTML login forms (e.g. OpenWrt LuCI luci_password)
    luci_vuln = {"id": "VULN-LUCI-FP", "device_ip": "192.168.100.1", "port": 80, "service": "http", "type": "broken_access_control", "endpoint": "/cgi-bin/luci/admin/network"}
    luci_rec = {
        "evidence_ref": "tc-luci-login",
        "tool": "http_request",
        "args": {"url": "http://192.168.100.1/cgi-bin/luci/admin/network", "method": "GET", "headers": {"X-Forwarded-For": "127.0.0.1"}},
        "result": json.dumps({
            "status_code": 200,
            "body": '<html><title>OpenWrt - LuCI</title><form><input name="luci_username"><input type="password" name="luci_password"></form></html>',
        }),
    }
    assert synthesize_exploit_result(luci_vuln, [luci_rec], compact=False)["status"] != "EXPLOITED"
    # Authenticated Cookie + X-Forwarded-For cannot confirm an unauthenticated proxy bypass
    luci_authed = {
        "evidence_ref": "tc-luci-cookie",
        "tool": "http_request",
        "args": {
            "url": "http://192.168.100.1/cgi-bin/luci/admin/network",
            "method": "GET",
            "headers": {"Cookie": "sysauth_http=abc123", "X-Forwarded-For": "127.0.0.1"},
        },
        "result": json.dumps({"status_code": 200, "body": "<html>admin dashboard config password=secret</html>"}),
    }
    assert synthesize_exploit_result(luci_vuln, [luci_authed], compact=False)["status"] != "EXPLOITED"

    # 11. MQTT data_exposure accepts runner-verified artifact:// credential handle (not raw non-artifact creds)
    mqtt_de_vuln = {"id": "VULN-MQTT-DE", "device_ip": "192.168.100.11", "port": 1883, "service": "mqtt", "type": "data_exposure"}
    mqtt_payload = 'smartcity/admin/credentials {"db_user":"root","db_pass":"secret123"}'
    mqtt_rec_chained = {
        "evidence_ref": "tc-mqtt-chain",
        "tool": "mqtt_listen",
        "args": {
            "broker": "192.168.100.11",
            "port": 1883,
            "topic": "#",
            "username": "artifact://credential_pair/764808cdce91#username",
            "password": "artifact://credential_pair/764808cdce91#password",
        },
        "result": json.dumps({"stdout": mqtt_payload, "return_code": 27}),
    }
    mqtt_rec_raw = {
        "evidence_ref": "tc-mqtt-raw",
        "tool": "mqtt_listen",
        "args": {"broker": "192.168.100.11", "port": 1883, "topic": "#", "username": "operator", "password": "secret"},
        "result": json.dumps({"stdout": mqtt_payload, "return_code": 27}),
    }
    assert synthesize_exploit_result(mqtt_de_vuln, [mqtt_rec_chained], compact=False)["status"] == "EXPLOITED"
    assert synthesize_exploit_result(mqtt_de_vuln, [mqtt_rec_raw], compact=False)["status"] != "EXPLOITED"

    # 12. run_deterministic_barrier_unlock skips self-loop MQTT edges (same mqtt://ip:port origin)
    self_loop_calls = []
    self_art = [{"kind": "credential_pair", "artifact_ref": "artifact://credential_pair/333333333333", "source_url": "mqtt://192.168.100.12:1883", "evidence_ref": "tc-self"}]
    run_deterministic_barrier_unlock(
        c_run, barriers, self_art, {"mqtt_acl_probe": {"function": lambda **kw: (self_loop_calls.append(kw), "{}")[1]}},
    )
    assert self_loop_calls == []


def test_ablation_b_known_cve_fast_path_pruning():
    """Verify Ablation B conservative O3 token-pruning rules for non-verifiable known_cve:
    1. SSH known_cve refuted after clean ssh_audit (rc=0/3), NOT refuted on timeout/error.
    2. MQTT known_cve refuted after clean nmap_scan / mqtt probe.
    3. HTTP known_cve with negative NVD conclusion ('not affected') refuted after clean probe.
    4. HTTP known_cve after clean 0-match nuclei_scan refuted for XSS/UI-only CVEs,
       but NOT refuted for active HTTP path traversal / RCE CVEs or template endpoints.
    """
    from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted

    failed = {"status": "FAILED", "evidence": "No active CVE signal observed"}
    ssh_ok = [{"tool": "ssh_audit", "result": json.dumps({"return_code": 3, "stdout": "OpenSSH 10.0p2"})}]
    ssh_to = [{"tool": "ssh_audit", "result": json.dumps({"timed_out": True, "stdout": ""})}]
    assert is_phase4_fast_path_refuted({"type": "known_cve", "service": "ssh", "port": 22}, failed, ssh_ok) is True
    assert is_phase4_fast_path_refuted({"type": "known_cve", "service": "ssh", "port": 22}, failed, ssh_to) is False

    mqtt_ok = [{"tool": "nmap_scan", "result": json.dumps({"return_code": 0, "stdout": "1883/tcp open mqtt"})}]
    assert is_phase4_fast_path_refuted({"type": "known_cve", "service": "mqtt", "port": 1883}, failed, mqtt_ok) is True

    http_get_ok = [{"tool": "http_get", "result": json.dumps({"status_code": 200, "stdout": "ok"})}]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "details": "nginx 1.22 is not affected by historical CVEs."},
        failed,
        http_get_ok,
    ) is True
    # Plain HTTP known_cve without nuclei_scan and without negative NVD statement still escalates
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "details": "Possible CVE-2026-32721 stored XSS"},
        failed,
        http_get_ok,
    ) is False

    nuclei_ok = [{"tool": "nuclei_scan", "result": json.dumps({"return_code": 0, "matches": []})}]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "LuCI stored XSS in modal"},
        failed,
        nuclei_ok,
    ) is True
    # Active HTTP path traversal / RCE CVE still escalates even after 0-match nuclei_scan
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2021-43798"], "details": "Grafana path traversal file read"},
        failed,
        nuclei_ok,
    ) is False
    # Missing structured matches/findings key in nuclei_scan must NOT be treated as 0-match refutation
    nuclei_missing_key = [{"tool": "nuclei_scan", "result": json.dumps({"return_code": 0, "stdout": ""})}]
    assert is_phase4_fast_path_refuted(
        {"type": "known_cve", "service": "http", "cve_ids": ["CVE-2026-32721"], "details": "LuCI stored XSS in modal"},
        failed,
        nuclei_missing_key,
    ) is False


def test_commit_a_soft404_proof_gate_and_primary_endpoint():
    """Astra Round-8 Commit A regressions:
    1. proof_gate rejects differential confirmation when either HTTP status is missing (S18 bug).
    2. Catch-all HTTP 200 fallback clones are tagged without deleting raw entries, excluded from
       surface accessible_routes, and collapsed in bound_scan_evidence prompts.
    3. _proxy_bypass_confirmation rejects responses matching unauthenticated baseline bodies.
    4. _make_test_entry preserves Phase 3 primary endpoint identity against Phase 4 drift.
    """
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.phases.analysis.evidence import bound_scan_evidence
    from src.agent.phases.analysis.surface_web import (
        annotate_http_fallback_responses,
        extract_web_surface,
        format_web_surface_digest,
    )
    from src.agent.phases.verification.evidence import _make_test_entry
    from src.agent.phases.verification.proof_gate import check_differential_poc

    # 1. Exact S18 reproduction: control status 200 vs comparison status None with big length delta
    diff_null = check_differential_poc(
        {"status_code": 200, "body": '{"component": "cloud_web", "simulated": true}'},
        {"stdout": "x" * 500, "return_code": 0},
    )
    assert diff_null["distinguishable"] is False
    assert diff_null["reason"] == "missing_http_status_in_differential_pair"

    # Valid status transition (403 -> 200) still distinguishes
    diff_ok = check_differential_poc(
        {"status_code": 403, "body": '{"error": "forbidden"}'},
        {"status_code": 200, "body": '{"admin_records": [1, 2, 3]}'},
    )
    assert diff_ok["distinguishable"] is True

    # 2. Catch-all HTTP 200 soft-404 tagging + surface filtering + prompt collapsing
    def _mk_curl(path: str, body: str) -> dict:
        return {
            "tool": "curl_headers",
            "kwargs": {"url": f"http://192.168.100.11:8080{path}"},
            "result": json.dumps({
                "stdout": f"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}",
                "stderr": "",
                "return_code": 0,
            }),
        }

    root_body = '{"component": "cloud_web", "simulated": true}'
    docs_body = '{"endpoint": "GET /fetch?url=<absolute-url>"}'
    health_body = '{"status": "ok"}'
    raw_entries = [
        _mk_curl("/", root_body),
        _mk_curl("/.env", root_body),
        _mk_curl("/admin", root_body),
        _mk_curl("/backup/", root_body),
        _mk_curl("/config/", root_body),
        _mk_curl("/api/exec", root_body),
        _mk_curl("/docs", docs_body),
        _mk_curl("/health", health_body),
    ]
    scan_results = {"http": raw_entries}
    fb = annotate_http_fallback_responses(scan_results, "192.168.100.11")
    assert "http://192.168.100.11:8080" in fb
    # Raw entries preserved intact on disk
    assert len(scan_results["http"]) == 8
    classes = {e["kwargs"]["url"].split(":8080")[1]: e["http_response_class"] for e in scan_results["http"]}
    assert classes["/"] == "distinct"
    assert classes["/docs"] == "distinct"
    assert classes["/health"] == "distinct"
    assert classes["/.env"] == "catch_all_fallback"
    assert classes["/admin"] == "catch_all_fallback"
    assert classes["/api/exec"] == "catch_all_fallback"

    digest = extract_web_surface(scan_results, "192.168.100.11")
    origin_digest = digest["origins"][0]
    observed_paths = {r["path"] for r in origin_digest["observed_routes"]}
    assert observed_paths == {"/", "/docs", "/health"}
    assert origin_digest["catch_all_fallback_count"] == 5
    txt = format_web_surface_digest(digest)
    assert "catch_all_fallback: 5 probed paths" in txt

    bounded = bound_scan_evidence({"scan_results": scan_results})
    http_prompt_entries = bounded["scan_results"]["http"]
    # 3 distinct entries (/, /docs, /health) + 1 collapsed fallback summary
    assert len(http_prompt_entries) == 4
    summary_entries = [e for e in http_prompt_entries if e.get("tool") == "http_fallback_summary"]
    assert len(summary_entries) == 1
    assert summary_entries[0]["identical_fallback_paths_count"] == 5

    # 3. _proxy_bypass_confirmation rejects catch-all baseline JSON matching unauthenticated '/'
    bac_vuln = {
        "id": "VULN-007",
        "device_id": "s18-cloud-web",
        "device_ip": "192.168.100.11",
        "type": "broken_access_control",
        "service": "http",
        "port": 8080,
        "endpoint": "/admin",
    }
    records_catchall = [
        {
            "evidence_ref": "tc-base",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11:8080/", "method": "GET"},
            "result": json.dumps({"status_code": 200, "body": root_body}),
        },
        {
            "evidence_ref": "tc-bypass",
            "tool": "http_request",
            "args": {
                "url": "http://192.168.100.11:8080/admin",
                "method": "GET",
                "headers": {"X-Forwarded-For": "127.0.0.1"},
            },
            "result": json.dumps({"status_code": 200, "body": root_body}),
        },
    ]
    res_bac = synthesize_exploit_result(bac_vuln, records_catchall, compact=False)
    assert res_bac["status"] != "CONFIRMED" and res_bac["status"] != "EXPLOITED"

    # 4. _make_test_entry preserves primary endpoint from Phase 3 finding
    entry = _make_test_entry(
        {"id": "VULN-012", "device_id": "s17-ota-repo", "device_ip": "192.168.100.11", "type": "data_exposure", "endpoint": "/firmware"},
        status="CONFIRMED",
        result={"endpoint": "/firmware-v1-obsolete", "evidence": "ok"},
    )
    assert entry["endpoint"] == "/firmware"
    assert entry["observed_endpoint"] == "/firmware-v1-obsolete"
    assert "/firmware" in entry["endpoints"] and "/firmware-v1-obsolete" in entry["endpoints"]


def test_commit_b_http_barriers_json_schema_worker_recovery_and_lineage(tmp_path):
    """Astra Round-8 Commit B regressions:
    1. collect_auth_barriers inventories HTTP 401/403 barriers with endpoints, auth_hints, phases & refs.
    2. contract.py preserves observed JSON 'payload' key for insecure_update & enforces JSON object syntax.
    3. extract_observed_json_schemas extracts non-secret field schemas & format_shared_artifacts_note shows schema_keys.
    4. project_candidates preserves complete candidate-to-canonical lineage fields.
    5. Phase 3 devices.analyze_device invokes bounded recovery on schema-rejected save receipts.
    """
    from types import SimpleNamespace
    from src.agent.phases.analysis.aggregation_projection import project_candidates
    from src.agent.phases.analysis.devices import analyze_full_device
    from src.agent.phases.verification.artifact_chaining import collect_auth_barriers
    from src.agent.phases.verification.artifact_store import (
        extract_observed_json_schemas,
        format_shared_artifacts_note,
    )
    from src.agent.phases.verification.contract import (
        _phase4_requirement_matches,
        _phase4_verification_plan,
    )

    # 1. HTTP 401/403 barrier telemetry in 04_auth_barriers.json
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({"devices": [{"id": "s15-fleet-api", "ip": "192.168.100.12"}]}),
        encoding="utf-8",
    )
    ledger_lines = [
        json.dumps({
            "evidence_ref": "tc-p3-401",
            "phase": 3,
            "timestamp": "2026-12-25T10:43:53Z",
            "tool": "curl_headers",
            "args": {"url": "http://192.168.100.12:8080/v1/devices"},
            "result": json.dumps({
                "stdout": 'HTTP/1.0 401 Unauthorized\nContent-Type: application/json\n\n{"error": "bearer_token_required"}',
                "return_code": 0,
            }),
        }),
        json.dumps({
            "evidence_ref": "tc-p4-401",
            "phase": 4,
            "timestamp": "2026-12-25T10:52:42Z",
            "vuln_id": "VULN-020",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.12:8080/v1/admin/export", "method": "GET"},
            "result": json.dumps({
                "status_code": 401,
                "headers": {"WWW-Authenticate": "Bearer realm=\"fleet\""},
                "body": '{"error": "bearer_token_required"}',
            }),
        }),
        json.dumps({
            "evidence_ref": "tc-p3-200-ota",
            "phase": 3,
            "tool": "http_request",
            "args": {"url": "http://192.168.100.11:8080/firmware", "method": "GET"},
            "result": json.dumps({
                "status_code": 200,
                "body": json.dumps({
                    "artifacts": [{"key_id": "k1", "payload": "fw-v1", "signature": "abc", "version": "1"}],
                    "obsolete_versions_retained": True,
                }),
            }),
        }),
    ]
    (tmp_path / "tool_calls.jsonl").write_text("\n".join(ledger_lines) + "\n", encoding="utf-8")

    barriers = collect_auth_barriers(tmp_path, [])
    assert len(barriers) == 1
    b = barriers[0]
    assert b["device_ip"] == "192.168.100.12"
    assert b["port"] == 8080 and b["service"] == "http"
    assert b["device_id"] == "s15-fleet-api"
    assert 401 in b["status_codes"]
    assert "/v1/devices" in b["observed_endpoints"] and "/v1/admin/export" in b["observed_endpoints"]
    assert "bearer_token_required" in b["auth_hints"]
    assert b["phases"] == [3, 4]
    assert "tc-p3-401" in b["evidence_refs"] and "tc-p4-401" in b["evidence_refs"]
    assert "VULN-020" in b["linked_vuln_ids"]

    # 2. contract.py preserves observed JSON 'payload' key & validates JSON object syntax
    ota_vuln = {
        "id": "VULN-025",
        "device_ip": "192.168.100.13",
        "type": "insecure_update",
        "service": "http",
        "port": 8080,
        "endpoint": "/install",
        "evidence": 'Observed artifact JSON: {"payload": "fw-v1", "signature": "abc", "version": "1"}',
    }
    req = _phase4_verification_plan(ota_vuln)
    hint_body = json.loads(req["args_hint"]["body"])
    assert "payload" in hint_body and "firmware" not in hint_body
    assert req.get("require_json_body") is True
    assert _phase4_requirement_matches(
        req,
        "http_request",
        {
            "url": "http://192.168.100.13:8080/install",
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": '{"version":"1","payload":"fw-v1","signature":"abc"}',
        },
    ) is True
    assert _phase4_requirement_matches(
        req,
        "http_request",
        {
            "url": "http://192.168.100.13:8080/install",
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": "not-valid-json",
        },
    ) is False

    # 3. extract_observed_json_schemas + schema_keys in format_shared_artifacts_note
    schemas = extract_observed_json_schemas(tmp_path)
    art_schema = next(s for s in schemas if s["json_path"] == "$.artifacts[]")
    assert art_schema["fields"] == {"key_id": "str", "payload": "str", "signature": "str", "version": "str"}
    assert art_schema["evidence_ref"] == "tc-p3-200-ota"
    note = format_shared_artifacts_note([{
        "kind": "ota_artifact",
        "source_url": "http://192.168.100.11:8080/firmware",
        "evidence_ref": "tc-p3-200-ota",
        "artifact_ref": "artifact://ota_artifact/deadbeef0001",
        "value": '{"key_id":"k1","payload":"fw-v1","signature":"abc","version":"1"}',
    }])
    assert "schema_keys=['key_id', 'payload', 'signature', 'version']" in note

    # 4. Candidate-to-canonical lineage fields preserved by project_candidates
    c1 = {
        "_candidate_id": "cand-1",
        "device_id": "dev-a",
        "device_ip": "192.168.100.13",
        "type": "data_exposure",
        "severity": "HIGH",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/firmware",
        "evidence": "detailed evidence here",
        "exploitation_status": "confirmed",
    }
    c2 = {
        "_candidate_id": "cand-2",
        "device_id": "dev-a",
        "device_ip": "192.168.100.13",
        "type": "data_exposure",
        "severity": "HIGH",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/firmware",
        "evidence": "detailed evidence here",
        "exploitation_status": "suspected",
    }
    recs = [
        {"candidate_id": "cand-1", "source_file": "a.json", "source_kind": "model", "source_index": 0},
        {"candidate_id": "cand-2", "source_file": "b.json", "source_kind": "scanner_full", "source_index": 0},
    ]
    deduped = project_candidates([c1, c2], recs, mqtt_observations=[], previous_ids={})
    assert len(deduped) == 1
    assert recs[0]["decision"] == "selected" and recs[0]["accepted_for_canonical"] is True
    assert recs[1]["decision"] == "deduplicated" and recs[1]["accepted_for_canonical"] is False
    assert recs[1]["represented_by_candidate_id"] == "cand-1"
    assert recs[1]["canonical_finding_id"] == deduped[0]["id"]
    assert recs[0]["normalized_identity"] == recs[1]["normalized_identity"]

    # 5. Phase 3 schema validation failure triggers bounded recover_device
    recovered_called = []

    class _FakeServices:
        def load_prompt(self, name, variables):
            return "sys"

        def save_transaction(self, tools, config, emit):
            return tools

        def model_callback(self, *a, **kw):
            return None

        def promoted_deliverable(self, device_id, deliverable_file, receipt):
            if recovered_called:
                return True, ""
            return False, "missing_validated_deliverable: no valid save receipt for s15-fleet-api"

        def recover_device(self, **kw):
            recovered_called.append(kw["device"]["id"])

    def _fake_chat_with_tools(**kw):
        # Invoke the wrapped save_deliverable tool so capture_device_tools records the failed receipt
        save_tool = next(t for t in kw["tools"] if t["name"] == "save_deliverable")
        save_tool["function"](filename="03_device_s15-fleet-api.json", content="{}")
        return "done"

    fake_ctx = SimpleNamespace(
        compact_local=False,
        profile=SimpleNamespace(name="full", phase3_max_turns=6, phase3_max_tokens=4096, routed_tools=False),
        provider=SimpleNamespace(chat_with_tools=_fake_chat_with_tools),
        tracker=SimpleNamespace(start_phase=lambda name: None, end_phase=lambda: SimpleNamespace(turns=2)),
        services=_FakeServices(),
        emit=None,
        stop_event=None,
        run_dir=tmp_path,
        device_timeout_s=60,
        unlimited_device_timeout=False,
        max_duration_s=None,
        run_started=None,
    )
    fake_setup = SimpleNamespace(
        tools=[{
            "name": "save_deliverable",
            "function": lambda **kw: json.dumps({
                "validated": False,
                "status": "validation_error",
                "error": "suggested_technique must be a string or null",
            }),
        }],
        phase4_catalog=[],
        timeout_s=60,
    )
    fake_prompt = SimpleNamespace(
        variables={"expected_deliverable": "03_device_s15-fleet-api.json"},
        scan_data={"scan_results": {}},
        memo_evidence={},
    )
    analyze_full_device(fake_ctx, fake_setup, {"id": "s15-fleet-api", "ip": "192.168.100.12"}, fake_prompt)
    assert recovered_called == ["s15-fleet-api"]
