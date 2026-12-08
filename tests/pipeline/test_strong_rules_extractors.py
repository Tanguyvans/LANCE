"""Offline unit tests for Strong Rules deterministic extractors in scanner.py."""
from __future__ import annotations

import json

from src.agent.scanner import extract_findings


def test_strong_rules_extracts_mysql_empty_password_in_full_mode():
    device = {"id": "s11-db-ot", "ip": "192.168.100.23", "role": "compute"}
    scan_results = {
        "mysql": [{
            "tool": "nmap_scan",
            "kwargs": {"ports": "3306", "scripts": "mysql-empty-password"},
            "result": json.dumps({
                "return_code": 0,
                "stdout": "3306/tcp open mysql MariaDB\n| mysql-empty-password:\n|_  root account has empty password\n",
            }),
        }],
    }
    findings = extract_findings(scan_results, device, compact=False)
    assert any(f["type"] == "default_credentials" and f["port"] == 3306 for f in findings)


def test_strong_rules_extracts_dropbear_terrapin_cve_and_ignores_patched():
    vuln_dev = {"id": "s3-wisgate", "ip": "192.168.100.11", "role": "iot_gateway"}
    vuln_scan = {
        "ssh": [{
            "tool": "ssh_audit",
            "kwargs": {"host": "192.168.100.11"},
            "result": json.dumps({"return_code": 0, "stdout": "(gen) banner: SSH-2.0-dropbear_2020.81\n"}),
        }],
    }
    findings = extract_findings(vuln_scan, vuln_dev, compact=False)
    cve_findings = [f for f in findings if f["type"] == "known_cve"]
    assert len(cve_findings) == 1
    assert cve_findings[0]["cve_ids"] == ["CVE-2023-48795"]
    assert cve_findings[0]["version"] == "2020.81"

    # Strict-KEX mitigation prevents FP on backported OpenWrt Dropbear
    mitigated_scan = {
        "ssh": [{
            "tool": "ssh_audit",
            "kwargs": {"host": "192.168.100.11"},
            "result": json.dumps({
                "return_code": 0,
                "stdout": "(gen) banner: SSH-2.0-dropbear_2020.81\n(kex) kex-strict-s-v00@openssh.com\n",
            }),
        }],
    }
    assert [f for f in extract_findings(mitigated_scan, vuln_dev, compact=False) if f["type"] == "known_cve"] == []

    patched_scan = {
        "ssh": [{
            "tool": "ssh_audit",
            "kwargs": {"host": "192.168.100.11"},
            "result": json.dumps({"return_code": 0, "stdout": "(gen) banner: SSH-2.0-dropbear_2024.85\n"}),
        }],
    }
    assert [f for f in extract_findings(patched_scan, vuln_dev, compact=False) if f["type"] == "known_cve"] == []


def test_strong_rules_extracts_nodered_unauth_and_exec_without_role():
    device = {"id": "s11-nodered", "ip": "192.168.100.18", "role": "generic_host"}
    scan_results = {
        "http": [{
            "tool": "http_get",
            "kwargs": {"url": "http://192.168.100.18:1880/flows"},
            "result": json.dumps({
                "return_code": 0,
                "stdout": '[{"id":"f1","type":"tab","label":"IoT"},{"id":"n2","type":"exec","command":"id"}]',
            }),
        }],
    }
    findings = extract_findings(scan_results, device, compact=False)
    types = {f["type"] for f in findings}
    assert "no_auth" in types
    assert all(f["service"] == "http" for f in findings if f["type"] == "no_auth")

    # Hardened Node-RED returning HTTP 401 must NOT trigger FP
    hardened_scan = {
        "http": [{
            "tool": "curl_headers",
            "kwargs": {"url": "http://192.168.100.18:1880/admin"},
            "result": json.dumps({"return_code": 0, "stdout": "HTTP/1.1 401 Unauthorized\n<title>Node-RED</title>"}),
        }],
    }
    assert extract_findings(hardened_scan, device, compact=False) == []


def test_strong_rules_extracts_directory_listing_from_http_get():
    device = {"id": "s3-cam", "ip": "192.168.100.16", "role": "camera_server"}
    scan_results = {
        "http": [{
            "tool": "http_get",
            "kwargs": {"url": "http://192.168.100.16/recordings/"},
            "result": json.dumps({"return_code": 0, "stdout": "<html><title>Index of /recordings/</title></html>"}),
        }],
    }
    findings = extract_findings(scan_results, device, compact=False)
    assert any(f["type"] == "directory_listing" for f in findings)
