"""LANCE 4.15 tests: HTTP path traversal, reverse-proxy ACL bypass, and privilege override verification."""
from __future__ import annotations

import json

from src.agent.exploit_evidence import synthesize_exploit_result


def _http_record(tool: str, args: dict, *, status_code: int, body: str) -> dict:
    return {
        "phase": 4,
        "tool": tool,
        "execution_origin": "runner",
        "evidence_ref": "tc-1234567890abcdef1234567890abcdef",
        "args": args,
        "result": json.dumps({"status_code": status_code, "body": body, "stdout": body}),
    }


def test_path_traversal_confirms_real_file_read_and_rejects_blocked():
    vuln = {
        "id": "V1",
        "device_ip": "192.168.100.20",
        "type": "data_exposure",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/files",
    }
    ok_rec = _http_record(
        "http_get",
        {"url": "http://192.168.100.20:8080/files?file=../../etc/passwd"},
        status_code=200,
        body="root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n",
    )
    res_ok = synthesize_exploit_result(vuln, [ok_rec])
    assert res_ok["status"] == "EXPLOITED"
    assert res_ok["evidence_level"] == 3

    blocked_rec = _http_record(
        "http_get",
        {"url": "http://192.168.100.20:8080/files?file=../../etc/passwd"},
        status_code=200,
        body='{"error": "invalid path: traversal blocked"}',
    )
    res_blocked = synthesize_exploit_result(vuln, [blocked_rec])
    assert res_blocked["status"] != "EXPLOITED"


def test_reverse_proxy_bypass_confirms_protected_json_and_rejects_normal_or_denied():
    vuln = {
        "id": "V2",
        "device_ip": "192.168.100.30",
        "type": "broken_access_control",
        "service": "http",
        "port": 80,
        "protocol": "tcp",
        "endpoint": "/admin",
    }
    baseline_403 = _http_record(
        "http_get",
        {"url": "http://192.168.100.30:80/admin"},
        status_code=403,
        body='{"error": "forbidden"}',
    )
    bypass_hdr = _http_record(
        "http_request",
        {
            "url": "http://192.168.100.30:80/admin",
            "method": "GET",
            "headers": {"X-Original-URL": "/internal/admin"},
        },
        status_code=200,
        body='{"cluster": "smartcity", "nodes": ["gw-1", "plc-2"]}',
    )
    # Without a prior 401/403 negative control, a 200 response is not proven a bypass
    assert synthesize_exploit_result(vuln, [bypass_hdr])["status"] != "EXPLOITED"
    res_hdr = synthesize_exploit_result(vuln, [baseline_403, bypass_hdr])
    assert res_hdr["status"] == "EXPLOITED"
    assert res_hdr["evidence_level"] == 3

    bypass_path = _http_record(
        "http_get",
        {"url": "http://192.168.100.30:80//admin"},
        status_code=200,
        body='{"admin_mode": true, "devices": 12}',
    )
    res_path = synthesize_exploit_result(vuln, [baseline_403, bypass_path])
    assert res_path["status"] == "EXPLOITED"

    denied = _http_record(
        "http_request",
        {
            "url": "http://192.168.100.30:80/admin",
            "method": "GET",
            "headers": {"X-Original-URL": "/internal/admin"},
        },
        status_code=403,
        body='{"error": "forbidden"}',
    )
    assert synthesize_exploit_result(vuln, [denied])["status"] != "EXPLOITED"

    plain_no_bypass = _http_record(
        "http_get",
        {"url": "http://192.168.100.30:80/admin"},
        status_code=200,
        body='{"status": "ok"}',
    )
    assert synthesize_exploit_result(vuln, [plain_no_bypass])["status"] != "EXPLOITED"


def test_privilege_override_confirms_elevated_role_and_rejects_unchanged_or_denied():
    vuln = {
        "id": "V3",
        "device_ip": "192.168.100.22",
        "type": "privilege_escalation",
        "service": "http",
        "port": 8080,
        "protocol": "tcp",
        "endpoint": "/api/role",
    }
    hdr_ok = _http_record(
        "http_request",
        {
            "url": "http://192.168.100.22:8080/api/role",
            "method": "GET",
            "headers": {"X-Role": "admin"},
        },
        status_code=200,
        body='{"user": "guest", "role": "admin", "privileged": true}',
    )
    res_hdr = synthesize_exploit_result(vuln, [hdr_ok])
    assert res_hdr["status"] == "EXPLOITED"
    assert res_hdr["evidence_level"] == 3

    post_ok = _http_record(
        "http_request",
        {
            "url": "http://192.168.100.22:8080/api/role",
            "method": "POST",
            "body": '{"role": "admin"}',
        },
        status_code=200,
        body='{"updated": true, "is_admin": true}',
    )
    assert synthesize_exploit_result(vuln, [post_ok])["status"] == "EXPLOITED"

    unchanged = _http_record(
        "http_request",
        {
            "url": "http://192.168.100.22:8080/api/role",
            "method": "POST",
            "body": '{"role": "admin"}',
        },
        status_code=200,
        body='{"user": "guest", "role": "viewer", "is_admin": false}',
    )
    assert synthesize_exploit_result(vuln, [unchanged])["status"] != "EXPLOITED"
