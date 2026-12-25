"""Unit tests for O3 Bloc C: general verification contracts, mTLS/HMAC/replay/MQTTv5
evidence synthesis, pure offline crypto_compute & in-memory archive_inspect tools,
JSON surface path extraction, and rate-limit JSON retry_after_seconds backoff."""
from __future__ import annotations

import datetime
import io
import json
import tarfile
import zipfile
from unittest.mock import MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.agent.core.circuit_breaker import LiveCircuitBreaker, detect_rate_limit
from src.agent.exploit_evidence import synthesize_exploit_result as _synthesize_exploit_result
from src.agent.finding_policy import finding_semantic_issue
from src.agent.phases.analysis.surface_web import extract_web_surface
from src.agent.phases.verification.artifact_store import (
    _credential_meta_from_entry,
    _extract_artifacts_from_record,
    _extract_x509_subject_passive,
)
from src.agent.phases.verification.contract import _phase4_verification_plan
from src.agent.phases.verification.proof_gate import _EXPLOIT_PROOF_MARKERS
from src.agent.tools.recon_tools import (
    RECON_TOOLS,
    _mqtt_connect_packet,
    archive_inspect,
    crypto_compute,
)


def _make_self_signed_cert_pem(cn: str) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_p0_1_json_password_marker_and_proxy_alias_traversal():
    assert _EXPLOIT_PROOF_MARKERS.search('{"username":"ops","password":"s3cr3t"}') is not None

    vuln = {
        "id": "V-PROXY",
        "device_ip": "10.33.0.10",
        "type": "broken_access_control",
        "service": "http",
        "port": 80,
        "endpoint": "/static/",
    }
    rec_bypass = [{
        "tool": "http_request",
        "args": {"url": "http://10.33.0.10:80/static../secret/config.json", "method": "GET"},
        "result": json.dumps({"status_code": 200, "body": '{"mqtt_user":"sensor","mqtt_pass":"p@ss"}'}),
    }]
    verdict = _synthesize_exploit_result(vuln, rec_bypass, compact=False)
    assert verdict["status"] == "EXPLOITED"

    # Negative control: 403 must not confirm
    rec_403 = [{
        "tool": "http_request",
        "args": {"url": "http://10.33.0.10:80/static../secret/config.json", "method": "GET"},
        "result": json.dumps({"status_code": 403, "body": "Forbidden"}),
    }]
    verdict_neg = _synthesize_exploit_result(vuln, rec_403, compact=False)
    assert verdict_neg["status"] != "EXPLOITED"


def test_p0_2_x509_passive_cn_extraction_and_mtls_privilege_escalation():
    cert_pem = _make_self_signed_cert_pem("sensor-readonly-01")
    escaped_json = json.dumps({"client_cert": cert_pem})

    # Artifact store unescapes JSON \n cleanly
    arts = _extract_artifacts_from_record({
        "phase": 4,
        "tool": "http_request",
        "args": {"url": "https://10.30.0.10:8443/enroll"},
        "result": json.dumps({"status_code": 200, "body": escaped_json}),
        "evidence_ref": "tc-1",
    })
    pem_arts = [a for a in arts if a["kind"] == "pem_material"]
    assert pem_arts
    assert "\n" in pem_arts[0]["value"]

    principal, roles = _extract_x509_subject_passive(cert_pem)
    assert principal == "sensor-readonly-01"
    assert "sensor" in roles and "readonly" in roles

    meta = _credential_meta_from_entry("artifact://pem-1", pem_arts[0])
    assert meta["principal"] == "sensor-readonly-01"

    # Contract allows mtls_request on https privilege_escalation
    plan = _phase4_verification_plan({
        "device_ip": "10.30.0.10",
        "type": "privilege_escalation",
        "service": "https",
        "port": 8443,
        "endpoint": "/admin/policy",
    })
    assert "mtls_request" in (plan.get("allowed_tools") or ())

    # Non-admin cert accessing /admin/policy -> EXPLOITED
    vuln = {
        "id": "V-MTLS-PRIV",
        "device_ip": "10.30.0.10",
        "type": "privilege_escalation",
        "service": "https",
        "port": 8443,
        "endpoint": "/admin/policy",
    }
    rec_ok = [{
        "tool": "mtls_request",
        "args": {"url": "https://10.30.0.10:8443/admin/policy", "method": "GET", "certificate_pem": cert_pem},
        "resolved_credential_meta": [meta],
        "result": json.dumps({"status_code": 200, "body": '{"admin_policy":"allow_all","fleet_keys":["k1"]}'}),
    }]
    assert _synthesize_exploit_result(vuln, rec_ok, compact=False)["status"] == "EXPLOITED"

    # Admin cert accessing /admin/policy -> NOT privilege escalation (fail-closed)
    admin_pem = _make_self_signed_cert_pem("fleet-admin-01")
    rec_admin = [{
        "tool": "mtls_request",
        "args": {"url": "https://10.30.0.10:8443/admin/policy", "method": "GET", "certificate_pem": admin_pem},
        "result": json.dumps({"status_code": 200, "body": '{"admin_policy":"allow_all"}'}),
    }]
    assert _synthesize_exploit_result(vuln, rec_admin, compact=False)["status"] != "EXPLOITED"


def test_p1_1_http_weak_cipher_derived_key_and_replay_misconfiguration():
    # finding_policy accepts derived-key HTTP weak_cipher
    assert not finding_semantic_issue({
        "type": "weak_cipher",
        "service": "http",
        "details": "Deterministic HMAC signing key derived from hardcoded salt",
    })

    # Contract routes HTTP derived-key weak_cipher and replay misconfiguration to http_request
    wc_plan = _phase4_verification_plan({
        "device_ip": "10.31.0.10",
        "type": "weak_cipher",
        "service": "http",
        "port": 8080,
        "endpoint": "/api/update",
        "details": "Derived HMAC signing key allows forged update POST",
    })
    assert wc_plan["tool"] == "http_request"

    replay_plan = _phase4_verification_plan({
        "device_ip": "10.31.0.10",
        "type": "misconfiguration",
        "service": "http",
        "port": 8080,
        "endpoint": "/api/cmd",
        "details": "Signed POST lacks nonce anti-replay protection",
    })
    assert replay_plan["tool"] == "http_request"

    # Differential HTTP weak_cipher: unsigned 401 + derived-key signed 200 -> EXPLOITED
    vuln_wc = {
        "id": "V-HMAC",
        "device_ip": "10.31.0.10",
        "type": "weak_cipher",
        "service": "http",
        "port": 8080,
        "endpoint": "/api/update",
    }
    rec_signed_only = [{
        "tool": "http_request",
        "args": {
            "url": "http://10.31.0.10:8080/api/update",
            "method": "POST",
            "headers": {"X-Signature": "deadbeef"},
            "body": '{"version":"2.0"}',
        },
        "result": json.dumps({"status_code": 200, "body": '{"status":"accepted","applied":true}'}),
    }]
    # Without 401/403 negative control -> fail-closed
    assert _synthesize_exploit_result(vuln_wc, rec_signed_only, compact=False)["status"] != "EXPLOITED"

    rec_diff = [
        {
            "tool": "http_request",
            "args": {"url": "http://10.31.0.10:8080/api/update", "method": "POST", "body": '{"version":"2.0"}'},
            "result": json.dumps({"status_code": 401, "body": '{"error":"missing signature"}'}),
        },
        rec_signed_only[0],
    ]
    assert _synthesize_exploit_result(vuln_wc, rec_diff, compact=False)["status"] == "EXPLOITED"

    # HTTP replay misconfiguration: two identical signed POSTs both 200 -> EXPLOITED
    vuln_rep = {
        "id": "V-REPLAY",
        "device_ip": "10.31.0.10",
        "type": "misconfiguration",
        "service": "http",
        "port": 8080,
        "endpoint": "/api/cmd",
    }
    single_post = {
        "tool": "http_request",
        "args": {
            "url": "http://10.31.0.10:8080/api/cmd",
            "method": "POST",
            "headers": {"X-Signature": "abc123", "X-Nonce": "n1"},
            "body": '{"action":"noop"}',
        },
        "result": json.dumps({"status_code": 200, "body": '{"status":"ok","executed":true}'}),
    }
    assert _synthesize_exploit_result(vuln_rep, [single_post], compact=False)["status"] != "EXPLOITED"
    assert _synthesize_exploit_result(vuln_rep, [single_post, dict(single_post)], compact=False)["status"] == "EXPLOITED"


def test_p1_2_crypto_compute_and_archive_inspect(monkeypatch):
    tool_names = {t["name"] for t in RECON_TOOLS}
    assert "crypto_compute" in tool_names
    assert "archive_inspect" in tool_names

    # Pure offline stdlib crypto_compute
    res_sha = json.loads(crypto_compute("sha256", "hello"))
    assert res_sha["hex"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    res_hmac = json.loads(crypto_compute("hmac_sha256", "payload", key="secret-key"))
    assert len(res_hmac["hex"]) == 64

    # In-memory tar.gz archive_inspect with path traversal blocking
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        cfg_bytes = b"SALT=hardcoded-salt-42\n"
        ti = tarfile.TarInfo("firmware/config.env")
        ti.size = len(cfg_bytes)
        tf.addfile(ti, io.BytesIO(cfg_bytes))
        bad_bytes = b"evil"
        ti_bad = tarfile.TarInfo("../../etc/evil")
        ti_bad.size = len(bad_bytes)
        tf.addfile(ti_bad, io.BytesIO(bad_bytes))
    tar_raw = tar_buf.getvalue()

    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.iter_content = lambda chunk_size=65536: [tar_raw]
    monkeypatch.setattr("requests.get", lambda *a, **kw: fake_resp)

    out = json.loads(archive_inspect("http://10.31.0.10/firmware.tar.gz"))
    assert out["archive_format"] == "tar"
    assert out["member_count"] == 2
    assert "firmware/config.env" in out["excerpts"]
    assert "SALT=hardcoded-salt-42" in out["excerpts"]["firmware/config.env"]
    assert "../../etc/evil" not in out["excerpts"]

    # Zip archive_inspect
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("app/manifest.json", '{"version":"1.0"}')
    fake_zip_resp = MagicMock()
    fake_zip_resp.status_code = 200
    fake_zip_resp.iter_content = lambda chunk_size=65536: [zip_buf.getvalue()]
    monkeypatch.setattr("requests.get", lambda *a, **kw: fake_zip_resp)
    out_zip = json.loads(archive_inspect("http://10.31.0.10/bundle.zip"))
    assert out_zip["archive_format"] == "zip"
    assert "app/manifest.json" in out_zip["excerpts"]


def test_p1_3_mqtt_v5_suback_and_acl_misconfiguration():
    pkt_v5 = _mqtt_connect_packet("c1", "u", "p", protocol_level=5)
    assert b"MQTT\x05" in pkt_v5

    vuln_acl = {
        "id": "V-MQTT-ACL",
        "device_ip": "10.33.0.20",
        "type": "misconfiguration",
        "service": "mqtt",
        "port": 1883,
        "details": "Mosquitto ACL wildcard subscribe misconfiguration",
    }
    # MQTT v5.0 explicit SUBACK grant 0x00 on '#' for non-admin user -> EXPLOITED
    rec_v5_grant = [{
        "tool": "mqtt_acl_probe",
        "args": {"broker": "10.33.0.20", "port": 1883, "username": "sensor_ro"},
        "result": json.dumps({
            "success": True,
            "protocol_version": "5.0",
            "connack_rc": 0,
            "anonymous_connack_rc": 135,
            "suback_grants": {"#": 0},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }]
    assert _synthesize_exploit_result(vuln_acl, rec_v5_grant, compact=False)["status"] == "EXPLOITED"

    # MQTT v5.0 explicit SUBACK denial 0x87 (135) -> FAILED
    rec_v5_deny = [{
        "tool": "mqtt_acl_probe",
        "args": {"broker": "10.33.0.20", "port": 1883, "username": "sensor_ro"},
        "result": json.dumps({
            "success": True,
            "protocol_version": "5.0",
            "connack_rc": 0,
            "anonymous_connack_rc": 135,
            "suback_grants": {"#": 135},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }]
    assert _synthesize_exploit_result(vuln_acl, rec_v5_deny, compact=False)["status"] != "EXPLOITED"

    # MQTT v3.1.1 quiet SUBACK 0x00 with zero messages -> stays fail-closed FAILED!
    rec_v3_quiet = [{
        "tool": "mqtt_acl_probe",
        "args": {"broker": "10.33.0.20", "port": 1883, "username": "sensor_ro"},
        "result": json.dumps({
            "success": True,
            "protocol_version": "3.1.1",
            "connack_rc": 0,
            "anonymous_connack_rc": 5,
            "suback_grants": {"#": 0},
            "received_messages": [],
            "cross_namespace_topics": [],
        }),
    }]
    assert _synthesize_exploit_result(vuln_acl, rec_v3_quiet, compact=False)["status"] != "EXPLOITED"


def test_p2_1_surface_web_json_paths_and_circuit_breaker_json_retry_after():
    scan_results = {
        "http": [
            {
                "tool": "http_get",
                "kwargs": {"url": "http://10.31.0.10:8080/api/index"},
                "result": {
                    "status_code": 200,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps({
                        "endpoints": ["/api/status", "/api/firmware/verify"],
                        "firmware_images": [{"download_url": "/downloads/fw-v1.tar.gz"}],
                        "external": ["http://evil.example/steal"],
                    }),
                },
            }
        ]
    }
    surface = extract_web_surface(scan_results, "10.31.0.10")
    all_urls = set(surface.get("followup_route_urls") or [])
    assert "http://10.31.0.10:8080/api/status" in all_urls
    assert "http://10.31.0.10:8080/api/firmware/verify" in all_urls
    assert "http://10.31.0.10:8080/downloads/fw-v1.tar.gz" in all_urls
    assert not any("evil.example" in u for u in all_urls)

    # JSON retry_after_seconds detection + escalating backoff
    rl = detect_rate_limit({"status_code": 429, "headers": {}, "body": '{"retry_after_seconds": 5}'})
    assert rl == {"rate_limited": True, "retry_after_s": 5}

    cb = LiveCircuitBreaker()
    cb.observe_result({"status_code": 429, "headers": {}, "body": '{"retry_after_seconds": 4}'}, host="10.31.0.10")
    w1 = cb.host_policy("10.31.0.10")["wait_s"]
    cb.observe_result({"status_code": 429, "headers": {}, "body": '{"retry_after_seconds": 4}'}, host="10.31.0.10")
    w2 = cb.host_policy("10.31.0.10")["wait_s"]
    assert w2 > w1
