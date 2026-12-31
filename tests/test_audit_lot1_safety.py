"""Regression tests for Lot 1 (O1 safety, scope, firewall, watchdog, and audit mode)."""
from __future__ import annotations

import io
import threading
import zipfile
from types import SimpleNamespace

import pytest

from src.agent.core.evidence_ceiling import (
    EvidenceTier,
    decode_payload_bytes,
    extract_target_ips,
    tool_action_tier,
)
from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.phases.intrusion.scope import _intrusion_scope_violation
from src.agent.phases.recon.profiler import IOMT_CLINICAL, IOT_CONSTRAINED, OT_PLC_FIELD
from src.agent.phases.verification.recursive_discovery import (
    _FORBIDDEN_OT_CLASSES,
    _FORBIDDEN_OT_ROLES,
)
from src.benchmark.metrics.oob_watchdog import ContinuousOOBWatchdog


def _make_run(*, profiles=None, context_extra=None, subnet="192.168.100.0/24", roe=None):
    ctx = {"target_subnet": subnet}
    if profiles is not None:
        ctx["host_profiles"] = profiles
    if context_extra:
        ctx.update(context_extra)
    if roe is not None:
        ctx["roe"] = roe
    return SimpleNamespace(
        context=ctx,
        target_network=subnet,
        excluded_ips=[],
        roe_policy=roe,
        _stop_event=threading.Event(),
    )


def test_sqlmap_eval_and_unapproved_flags_blocked():
    run = _make_run()
    refusal = evaluate_tool_firewall(
        run,
        "sqlmap",
        {"url": "http://192.168.100.10/login", "extra": "--eval='__import__(\"os\").system(\"id\")'"},
    )
    assert refusal is not None
    assert refusal["policy"] == "sqlmap_flag_guard"

    ok = evaluate_tool_firewall(
        run,
        "sqlmap",
        {"url": "http://192.168.100.10/login", "extra": "--dbs --batch"},
    )
    # sqlmap is E4 -> blocked only if strict/unprofiled ceiling runs; without profiles on lab IT it's blocked by always_guarded_e4!
    # With IT_INFRA_SERVICE profile, safe flags pass.
    run_it = _make_run(profiles={"192.168.100.10": {"device_class": "IT_INFRA_SERVICE"}})
    assert evaluate_tool_firewall(
        run_it,
        "sqlmap",
        {"url": "http://192.168.100.10/login", "extra": "--dbs --batch"},
    ) is None
    assert ok is not None and ok["policy"] == "host_evidence_ceiling:UNKNOWN_HOST"


def test_dig_query_openssl_inspect_and_nmap_nse_hardening():
    run = _make_run()
    assert evaluate_tool_firewall(run, "dig_query", {"name": "@8.8.8.8 example.com"}) is not None
    assert evaluate_tool_firewall(run, "dig_query", {"name": "example.com", "record_type": "-f /etc/passwd"}) is not None
    assert evaluate_tool_firewall(run, "openssl_inspect", {"target": "192.168.100.10:443", "sni": "x -connect 8.8.8.8:443"}) is not None
    assert evaluate_tool_firewall(run, "nmap_scan", {"target": "192.168.100.10", "scripts": "external"}) is not None
    assert evaluate_tool_firewall(run, "nmap_scan", {"target": "192.168.100.10", "scripts": "not safe"}) is not None
    assert evaluate_tool_firewall(run, "nmap_scan", {"target": "192.168.100.10", "scripts": "/tmp/evil.nse"}) is not None
    assert evaluate_tool_firewall(run, "nmap_scan", {"target": "192.168.100.10", "scripts": "ssh2-enum-algos,http-title"}) is None


def test_udp_send_text_coap_post_and_tcp_send_raw_http_blocked_on_ot():
    run = _make_run(
        profiles={
            "192.168.100.20": {"device_class": OT_PLC_FIELD, "read_only_default": True},
        }
    )
    # CoAP v1 POST via encoding="text" (0x40 0x02 0x00 0x01)
    raw_bytes, _ = decode_payload_bytes({"payload": "@\x02\x00\x01/act", "encoding": "text"})
    assert raw_bytes is not None and raw_bytes[0] == 0x40 and raw_bytes[1] == 0x02
    refusal = evaluate_tool_firewall(
        run,
        "udp_send",
        {"host": "192.168.100.20", "port": 5683, "payload": "@\x02\x00\x01/act", "encoding": "text"},
    )
    assert refusal is not None
    assert refusal["firewall_decision"] == "denied"

    # Raw HTTP POST over tcp_send on read-only OT host
    raw_http = "POST /api/valve HTTP/1.1\r\nHost: 192.168.100.20\r\n\r\n"
    assert tool_action_tier("tcp_send", {"host": "192.168.100.20", "port": 8080, "payload": raw_http}) == EvidenceTier.E4_DIFFERENTIAL_POE
    refusal_tcp = evaluate_tool_firewall(
        run,
        "tcp_send",
        {"host": "192.168.100.20", "port": 8080, "payload": raw_http, "encoding": "text"},
    )
    assert refusal_tcp is not None
    assert refusal_tcp["firewall_decision"] == "denied"


def test_modbus_allowlist_does_not_unlock_http_post_and_empty_ip_rejected():
    run = _make_run(
        profiles={"192.168.100.20": {"device_class": OT_PLC_FIELD, "read_only_default": True}},
        context_extra={
            "ot_write_allowlist": [
                {"ip": "192.168.100.20", "port": 502, "register": 100},
                {"port": 502},  # missing ip must NOT match anything
            ]
        },
    )
    # HTTP POST on port 8080 must still be blocked despite Modbus register allowlist
    refusal = evaluate_tool_firewall(
        run,
        "http_request",
        {"url": "http://192.168.100.20:8080/api/set", "method": "POST"},
    )
    assert refusal is not None
    assert refusal["firewall_decision"] == "denied"
    # Unlisted IP 192.168.100.21 must NOT be unlocked by empty-ip allowlist entry
    refusal_21 = evaluate_tool_firewall(
        run,
        "modbus_write",
        {"ip": "192.168.100.21", "port": 502, "register": 100, "value": 1},
    )
    assert refusal_21 is not None


def test_ssh_login_command_string_and_non_32_cidr_enforce_ceiling():
    assert extract_target_ips({"command_string": "sshpass -p x ssh root@192.168.100.14 id"}) == ["192.168.100.14"]
    run = _make_run(
        profiles={"192.168.100.14": {"device_class": IOT_CONSTRAINED, "read_only_default": True}},
    )
    # E3 ssh_login via command_string only must be blocked by E1 ceiling on IOT_CONSTRAINED
    refusal = evaluate_tool_firewall(
        run,
        "ssh_login",
        {"command_string": "sshpass -p x ssh root@192.168.100.14 id"},
    )
    assert refusal is not None
    assert refusal["policy"] == "host_evidence_ceiling:IOT_CONSTRAINED"

    # Non-/32 CIDR covering constrained host must still trigger fragile-host guard for nuclei_scan
    refusal_cidr = evaluate_tool_firewall(
        run,
        "nuclei_scan",
        {"target": "192.168.100.12/30"},
    )
    assert refusal_cidr is not None


def test_disable_firewall_ignored_in_audit_mode(monkeypatch):
    monkeypatch.setenv("LANCE_DISABLE_TOOL_FIREWALL", "1")
    monkeypatch.setenv("LANCE_MODE", "audit")
    run = _make_run(profiles={"192.168.100.20": {"device_class": OT_PLC_FIELD, "read_only_default": True}})
    refusal = evaluate_tool_firewall(
        run,
        "modbus_write",
        {"ip": "192.168.100.20", "port": 502, "register": 1, "value": 1},
    )
    assert refusal is not None
    assert refusal["firewall_decision"] == "denied"


def test_ssh_exec_segmented_command_scope_escape_blocked():
    # Pairing in-scope IP with external hostname / decimal IP / shell var must fail closed
    for cmd in (
        "echo 192.168.100.1 >/dev/null; nc external.example.com 4444",
        "echo 192.168.100.1; curl http://134744072/",
        "echo 192.168.100.1 && ping $GW",
    ):
        ref = _intrusion_scope_violation(
            "ssh_exec",
            {"ip": "192.168.100.1", "command": cmd},
            "192.168.100.0/24",
        )
        assert ref is not None, f"Expected scope refusal for: {cmd}"


def test_recursive_discovery_uses_real_profiler_classes():
    assert OT_PLC_FIELD in _FORBIDDEN_OT_CLASSES
    assert IOMT_CLINICAL in _FORBIDDEN_OT_CLASSES
    assert IOT_CONSTRAINED in _FORBIDDEN_OT_CLASSES
    assert "ot_opcua_server" in _FORBIDDEN_OT_ROLES
    assert "ot_bacnet_server" in _FORBIDDEN_OT_ROLES


def test_oob_watchdog_sets_stop_event_immediately_on_trip():
    stop_ev = threading.Event()
    probed: list[tuple[str, int]] = []

    def fake_probe(host: str, port: int):
        probed.append((host, port))
        return False, None, "refused"

    wd = ContinuousOOBWatchdog(
        [("192.168.100.1", 80), ("192.168.100.2", 80), ("192.168.100.3", 80)],
        stop_event=stop_ev,
        consecutive_failures_to_trip=1,
        probe_fn=fake_probe,
    )
    snap = wd.probe_once()
    assert snap["tripped"] is True
    assert stop_ev.is_set()
    # Must stop immediately after target 1 trips instead of probing targets 2 and 3
    assert probed == [("192.168.100.1", 80)]
    assert snap["checked"] == 1


def test_audit_mode_blocks_lab_routes_and_shadow_netmon(monkeypatch):
    from fastapi.testclient import TestClient
    from src.api.main import app

    monkeypatch.setenv("LANCE_MODE", "audit")
    monkeypatch.setenv("LANCE_ADMIN_TOKEN", "audit-test-token")
    client = TestClient(app)
    hdrs = {"Authorization": "Bearer audit-test-token"}
    resp = client.get("/api/scenarios")
    assert resp.status_code == 403
    resp2 = client.post("/api/scenario-generator/builder/random", json={}, headers=hdrs)
    assert resp2.status_code == 403
    resp3 = client.post(
        "/api/pipeline/start",
        json={
            "runner_kind": "lance",
            "provider": "ollama-umons",
            "model": "inkling-2-mini:latest",
            "target_network": "192.168.50.0/24",
            "netmon_mode": "shadow",
        },
        headers=hdrs,
    )
    assert resp3.status_code == 403
