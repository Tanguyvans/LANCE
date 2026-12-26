"""Unit tests for O3 Pack 3: TLS/HTTPS-alt service aliases, P3 archive_inspect &
crypto_compute wiring, reverse-proxy off-by-slash & archive P3a probing, and
mTLS client-certificate barrier collection."""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.execution_profiles import EXECUTION_PROFILES, PHASE3_FULL_TOOL_NAMES, phase3_tool_names
from src.agent.phases.verification.artifact_chaining import collect_auth_barriers
from src.agent.phases.verification.contract import _phase4_verification_plan
from src.agent.scanner import SCAN_MATRIX, scan_device
from src.benchmark.tool_registry import service_matrix_key


def test_tls_https_alt_service_aliases_resolve_to_https():
    for raw in ("https", "https-alt", "ssl/http", "ssl/https", "ssl/https-alt", "ssl/https-alt?", "ssl|http-proxy"):
        assert service_matrix_key(raw) == "https", f"Expected https for {raw}"


def test_phase3_tools_include_archive_inspect_and_crypto_compute():
    assert "archive_inspect" in PHASE3_FULL_TOOL_NAMES
    assert "crypto_compute" in PHASE3_FULL_TOOL_NAMES
    compact_http = phase3_tool_names(
        EXECUTION_PROFILES["compact"],
        {"id": "web-1", "ip": "10.0.0.10", "services": [{"name": "http", "port": 8080}]},
        {},
    )
    assert "archive_inspect" in compact_http
    assert "crypto_compute" in compact_http

    plan = _phase4_verification_plan({
        "device_ip": "10.0.0.10",
        "type": "insecure_update",
        "service": "http",
        "port": 8080,
        "endpoint": "/firmware/pkg.tar.gz",
    })
    assert "archive_inspect" in (plan.get("allowed_tools") or ())
    assert "crypto_compute" in (plan.get("allowed_tools") or ())


def test_scan_matrix_https_uses_http_request_with_verify_tls_false():
    https_probes = SCAN_MATRIX["https"]
    http_req_probes = [p for p in https_probes if p[0] == "http_request"]
    assert len(http_req_probes) >= 3
    for _tool, kwargs in http_req_probes:
        assert kwargs.get("verify_tls") is False


def test_scanner_auto_inspects_discovered_archive_and_probes_proxy_alias():
    called: list[tuple[str, dict]] = []

    def fake_curl(url: str) -> str:
        called.append(("curl_headers", {"url": url}))
        if url.endswith("/static/"):
            return json.dumps({"return_code": 0, "stdout": "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nstatic ok"})
        if url.endswith("/admin"):
            return json.dumps({"return_code": 0, "stdout": "HTTP/1.1 403 Forbidden\r\nServer: nginx\r\n\r\nForbidden"})
        if url.endswith(".tar.gz"):
            return json.dumps({
                "return_code": 0,
                "stdout": "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\n\r\n<binary>",
            })
        if url == "http://192.168.100.11/":
            return json.dumps({
                "return_code": 0,
                "stdout": (
                    "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/json\r\n\r\n"
                    '{"firmware_images": ["/firmware/edge-2.4.tar.gz"]}'
                ),
            })
        return json.dumps({"return_code": 0, "stdout": "HTTP/1.1 404 Not Found\r\n\r\nNot Found"})

    def fake_archive_inspect(url: str) -> str:
        called.append(("archive_inspect", {"url": url}))
        return json.dumps({"status_code": 200, "archive_format": "tar", "members": [{"name": "cfg.env"}], "excerpts": {"cfg.env": "KEY=1"}})

    def fake_http_request(**kwargs) -> str:
        called.append(("http_request", kwargs))
        return json.dumps({"status_code": 200, "body": '{"secret": "ok"}'})

    tools = {
        "curl_headers": fake_curl,
        "archive_inspect": fake_archive_inspect,
        "http_request": fake_http_request,
    }
    device = {
        "id": "edge-gw",
        "ip": "192.168.100.11",
        "device_class": "IT_INFRA_SERVICE",
        "services": [{"name": "http", "port": 80, "protocol": "tcp"}],
    }
    scan_device(device, tools)
    assert any(name == "archive_inspect" and kw["url"].endswith("/firmware/edge-2.4.tar.gz") for name, kw in called)
    assert any(name == "http_request" and kw.get("raw_path") is True and "/static../" in kw.get("url", "") for name, kw in called)


def test_collect_auth_barriers_captures_mtls_client_cert_required(tmp_path: Path):
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 3,
            "tool": "http_request",
            "args": {"url": "https://192.168.100.13:8443/"},
            "result": json.dumps({"error": "SSLError: TLSV13_ALERT_CERTIFICATE_REQUIRED"}),
            "evidence_ref": "tc-mtls-1",
        }) + "\n",
        encoding="utf-8",
    )
    barriers = collect_auth_barriers(tmp_path, [])
    assert len(barriers) == 1
    assert barriers[0]["device_ip"] == "192.168.100.13"
    assert barriers[0]["port"] == 8443
    assert barriers[0]["service"] == "https"
    assert "observed_mtls_client_cert_required" in (barriers[0].get("reasons") or [])
