"""Non-regression tests for Audit Lot 4 (recall, profiler, mTLS, CostTracker, intrusion)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def test_udp_live_reply_real_schema_and_malformed_jsonl(tmp_path: Path):
    from src.agent.phases.analysis.aggregation_loading import load_observed_udp_ports

    ledger = tmp_path / "tool_calls.jsonl"
    real_coap_res = json.dumps({
        "ok": True,
        "host": "10.0.0.10",
        "port": 5683,
        "received_bytes": 24,
        "received_hex": "60451234ff3c2f74656d703e",
        "received_ascii": "</temp>",
    })
    timeout_res = json.dumps({
        "ok": True,
        "host": "10.0.0.10",
        "port": 47808,
        "received_bytes": 0,
        "received_hex": "",
        "received_ascii": "",
        "error": "timed out",
    })
    ledger.write_text(
        "\n".join([
            "{MALFORMED_JSON_LINE",
            json.dumps({
                "tool": "udp_send",
                "args": {"host": "10.0.0.10", "port": 5683},
                "result": real_coap_res,
            }),
            json.dumps({
                "tool": "udp_send",
                "args": {"host": "10.0.0.10", "port": 47808},
                "result": timeout_res,
            }),
        ]) + "\n",
        encoding="utf-8",
    )

    observed = load_observed_udp_ports(tmp_path)
    assert observed == {"10.0.0.10": {5683}}


def test_profiler_linux_gateway_with_coap_and_it_ports():
    from src.agent.phases.recon.profiler import (
        IOT_CONSTRAINED,
        IOT_GATEWAY_EDGE,
        IT_INFRA_SERVICE,
        classify_host_profile,
    )

    # Linux gateway exposing SSH + MQTT + CoAP should be IOT_GATEWAY_EDGE, not IOT_CONSTRAINED
    gw = {
        "ip": "10.0.0.20",
        "open_ports": [22, 1883, 5683],
        "services": [
            {"port": 22, "name": "ssh"},
            {"port": 1883, "name": "mqtt"},
            {"port": 5683, "name": "coap"},
        ],
    }
    assert classify_host_profile(gw)["device_class"] == IOT_GATEWAY_EDGE

    # Pure CoAP sensor with no SSH/gateway/IT ports stays IOT_CONSTRAINED
    sensor = {
        "ip": "10.0.0.21",
        "open_ports": [5683],
        "services": [{"port": 5683, "name": "coap"}],
    }
    assert classify_host_profile(sensor)["device_class"] == IOT_CONSTRAINED

    # Non-standard IT web/app ports classify as IT_INFRA_SERVICE
    for port in (3000, 5000, 8042, 8081, 8888, 9200):
        host = {"ip": "10.0.0.30", "open_ports": [port], "services": [{"port": port, "name": "http"}]}
        assert classify_host_profile(host)["device_class"] == IT_INFRA_SERVICE


def test_attach_host_profiles_upgrades_unknown_and_keeps_safer_ot(tmp_path: Path):
    from src.agent.phases.analysis.scan import _RULES_DISCOVERY_PORTS, _attach_host_profiles

    for required_port in ("102", "389", "2404", "3306", "5000", "5432", "8888", "9200", "44818"):
        assert required_port in _RULES_DISCOVERY_PORTS.split(",")

    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({
            "host_profiles": {
                "10.0.0.10": {"device_class": "UNKNOWN_HOST", "signals": []},
                "10.0.0.11": {"device_class": "IT_INFRA_SERVICE", "signals": ["port:80"]},
            }
        }),
        encoding="utf-8",
    )
    ctx = SimpleNamespace(run_dir=tmp_path, services=SimpleNamespace())
    devices = [
        {
            "ip": "10.0.0.10",
            "host_profile": {"device_class": "UNKNOWN_HOST", "signals": []},
            "services": [{"port": 8080, "name": "http"}],
        },
        {
            "ip": "10.0.0.11",
            "services": [{"port": 80, "name": "http"}, {"port": 502, "name": "modbus"}],
        },
    ]
    _attach_host_profiles(ctx, devices)
    assert devices[0]["host_profile"]["device_class"] == "IT_INFRA_SERVICE"
    assert devices[1]["host_profile"]["device_class"] == "OT_PLC_FIELD"


def test_artifact_store_splits_raw_pem_blocks_and_resolves_json_safely():
    from src.agent.phases.verification.artifact_store import (
        _extract_artifacts_from_record,
        _resolve_value,
    )

    combined_pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
        "-----END PRIVATE KEY-----\n"
        "-----BEGIN CERTIFICATE-----\n"
        "MIICLDCCAdKgAwIBAgIUFakeCertMaterialHere==\n"
        "-----END CERTIFICATE-----\n"
    )
    rec = {
        "phase": 4,
        "tool": "http_get",
        "args": {"url": "https://10.0.0.5/bundle.pem"},
        "result": json.dumps({"status_code": 200, "body": combined_pem}),
        "evidence_ref": "ev_pem_1",
    }
    arts = _extract_artifacts_from_record(rec)
    pems = [a for a in arts if a.get("kind") == "pem_material"]
    assert len(pems) == 2
    roles = {a.get("pem_role") for a in pems}
    assert roles == {"private_key", "certificate"}

    key_art = next(a for a in pems if a.get("pem_role") == "private_key")
    store = {key_art["artifact_ref"]: key_art}
    json_payload = json.dumps({"pem": key_art["artifact_ref"], "note": "keep"})
    resolved = _resolve_value(json_payload, store)
    parsed = json.loads(resolved)
    assert parsed["pem"].startswith("-----BEGIN PRIVATE KEY-----\n")
    assert parsed["note"] == "keep"


def test_hybrid_router_stdout_http_status_and_canonical_soft404():
    from src.agent.phases.analysis.hybrid_router import is_phase4_fast_path_refuted
    from src.agent.phases.analysis.surface_web import canonical_http_body_digest

    # 1. HTTP status parsed from stdout when status_code key is absent
    vuln_no_auth = {"type": "no_auth", "service": "http", "endpoint": "/admin"}
    rec_stdout = {
        "tool": "curl_headers",
        "args": {"url": "http://10.0.0.5/admin"},
        "result": json.dumps({"stdout": "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n"}),
    }
    assert is_phase4_fast_path_refuted(vuln_no_auth, {"status": "FAILED"}, [rec_stdout]) is True

    # 2. Canonical digest matches soft-404 even with different JSON key order / whitespace
    baseline_json = '{\n  "status": "not_found",\n  "code": 404\n}\n'
    probe_json = '{"code": 404, "status": "not_found"}'
    digests = {canonical_http_body_digest(baseline_json)}
    rec_soft404 = {
        "tool": "http_get",
        "args": {"url": "http://10.0.0.5/secret"},
        "result": json.dumps({"status_code": 200, "body": probe_json}),
    }
    assert is_phase4_fast_path_refuted(
        {"type": "data_exposure", "service": "http", "endpoint": "/secret"},
        {"status": "FAILED"},
        [rec_soft404],
        extra_baseline_digests=digests,
    ) is True


def test_cost_tracker_nested_phase_stack():
    from src.agent.cost_tracker import CostTracker

    tracker = CostTracker(model="test-model", provider="local")
    tracker.start_phase("recon")
    tracker.record_turn(100, 50, tool_call_count=1)
    tracker.start_phase("recon_sweep")
    tracker.record_turn(200, 80, tool_call_count=2)

    inner = tracker.end_phase()
    assert inner is not None and inner.agent_name == "recon_sweep"
    assert inner.input_tokens == 200

    # Back in outer phase "recon"
    tracker.record_turn(30, 10, tool_call_count=1)
    outer = tracker.end_phase()
    assert outer is not None and outer.agent_name == "recon"
    assert outer.input_tokens == 130
    assert tracker._active == {}
    assert tracker.end_phase() is None


def test_ssh_exec_supports_private_key_pem_and_cleans_temp_file():
    from src.agent.tools.recon_tools import ssh_exec

    captured_cmds: list[list[str]] = []
    key_paths_seen: list[str] = []

    def fake_run(cmd, timeout=30):
        captured_cmds.append(list(cmd))
        if "-i" in cmd:
            kp = cmd[cmd.index("-i") + 1]
            key_paths_seen.append(kp)
            assert os.path.isfile(kp)
            mode = os.stat(kp).st_mode & 0o777
            assert mode == 0o600
        return {"stdout": "uid=0(root)\n", "stderr": "", "return_code": 0}

    fake_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----"
    with patch("src.agent.tools.recon_tools._run", side_effect=fake_run):
        raw = ssh_exec(
            ip="10.0.0.5",
            user="admin",
            password="",
            command="id",
            port=22,
            private_key_pem=fake_key,
        )
    res = json.loads(raw)
    assert res["success"] is True
    assert captured_cmds and "PubkeyAuthentication=yes" in captured_cmds[0]
    assert key_paths_seen and not os.path.exists(key_paths_seen[0])

    # Malformed PEM rejected fail-closed
    bad = json.loads(
        ssh_exec(ip="10.0.0.5", user="admin", password="", command="id", private_key_pem="not-a-pem")
    )
    assert bad.get("error_kind") == "invalid_tool_arguments"


def test_verification_mtls_chaining_and_provider_reopen_invariants():
    run_src = Path("src/agent/phases/verification/run.py").read_text(encoding="utf-8")
    rules_src = Path("src/agent/phases/verification/rules.py").read_text(encoding="utf-8")
    provider_src = Path("src/agent/provider.py").read_text(encoding="utf-8")

    assert '{"redis_cmd", "mqtt_acl_probe", "mtls_request"}' in run_src
    assert '{"redis_cmd", "mqtt_acl_probe", "mtls_request"}' in rules_src
    assert 'entry["evidence_level"] = min(int(entry.get("evidence_level") or 1), 1)' in run_src
    assert '"invalid_intrusion_evidence"' in provider_src
    assert '"no observable intrusion actions"' in provider_src
