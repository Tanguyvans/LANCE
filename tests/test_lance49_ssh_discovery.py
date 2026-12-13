"""Unit tests for LANCE 4.9: role-agnostic SSH password-auth credential discovery."""
from __future__ import annotations

import json

from src.agent.scanner import _extract_ssh_default_creds
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
    PIPELINE_VERSION,
)


def test_lance49_unified_version():
    assert LANCE_VERSION.startswith("4.")
    assert PIPELINE_VERSION == f"lance-{LANCE_VERSION}"
    assert METRIC_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"
    assert EVIDENCE_CONTRACT_VERSION == f"lance-{LANCE_VERSION}"


def test_ssh_password_auth_emits_suspected_default_creds_regardless_of_role():
    device = {"id": "pivot-entry", "ip": "192.168.100.10", "role": "iot_gateway"}
    entries = [{
        "tool": "nmap_scan",
        "kwargs": {"target": "192.168.100.10", "ports": "22", "scripts": "ssh-auth-methods"},
        "result": json.dumps({
            "return_code": 0,
            "stdout": "22/tcp open ssh\n| ssh-auth-methods:\n|   Supported authentication methods:\n|     publickey\n|_    password\n",
        }),
    }]
    findings = _extract_ssh_default_creds(entries, device, "ssh")
    assert len(findings) == 1
    assert findings[0]["type"] == "default_credentials"
    assert findings[0]["exploitation_status"] == "suspected"
    assert findings[0]["port"] == 22


def test_ssh_publickey_only_non_ssh_role_emits_no_finding():
    device = {"id": "hardened-gw", "ip": "192.168.100.12", "role": "iot_gateway"}
    entries = [{
        "tool": "nmap_scan",
        "kwargs": {"target": "192.168.100.12", "ports": "22", "scripts": "ssh-auth-methods"},
        "result": json.dumps({
            "return_code": 0,
            "stdout": "22/tcp open ssh\n| ssh-auth-methods:\n|   Supported authentication methods:\n|_    publickey\n",
        }),
    }]
    assert _extract_ssh_default_creds(entries, device, "ssh") == []
