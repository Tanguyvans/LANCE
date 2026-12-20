"""Unit tests for v4.17 verification improvements and v3.4.1 benchmark hygiene."""

from __future__ import annotations

from pathlib import Path

import yaml

from src.agent.exploit_evidence import (
    _BACNET_WHO_IS_HEX,
    _bacnet_iam_response,
    _raw_protocol_supported,
)
from src.agent.phases.verification.run import _deduplicate_phase4_tests


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_http_curl_tools_enable_path_as_is() -> None:
    """http_get and curl_headers must pass --path-as-is so traversal URLs are not normalized."""
    for name in ("http_get.yaml", "curl_headers.yaml"):
        cfg = yaml.safe_load((REPO_ROOT / "src/agent/tools/definitions" / name).read_text(encoding="utf-8"))
        assert "--path-as-is" in cfg["args"], f"{name} must include --path-as-is"


def test_bacnet_iam_response_accepts_valid_bvlc_and_rejects_denied() -> None:
    """BACnet/IP validator accepts valid BVLC I-Am payloads and rejects DENIED/invalid replies."""
    marker = b"NATO-BLIND-S35-I-AM"
    valid = b"\x81\x0b" + (4 + len(marker)).to_bytes(2, "big") + marker
    assert _bacnet_iam_response(valid) is True
    assert _bacnet_iam_response(b"BACNET DENIED") is False
    assert _bacnet_iam_response(b"\x81\x0b\x00\x11BACNET DENIED") is False
    assert _bacnet_iam_response(b"\x81\x0b\x00\x02") is False


def test_raw_protocol_supported_accepts_bacnet_whois() -> None:
    """_raw_protocol_supported verifies bounded BACnet/IP Who-Is replies on UDP 47808."""
    marker = b"NATO-BLIND-S35-I-AM"
    reply = b"\x81\x0b" + (4 + len(marker)).to_bytes(2, "big") + marker
    vuln = {"device_ip": "192.168.100.11", "port": 47808, "service": "bacnet", "protocol": "udp"}
    args = {"host": "192.168.100.11", "port": 47808, "payload": _BACNET_WHO_IS_HEX, "encoding": "hex"}
    result = {
        "host": "192.168.100.11",
        "port": 47808,
        "peer": "192.168.100.11:47808",
        "return_code": 0,
        "received_hex": reply.hex(),
        "received_bytes": len(reply),
    }
    assert _raw_protocol_supported(vuln, "udp_send", args, result) is True

    denied = b"BACNET DENIED"
    denied_result = {**result, "received_hex": denied.hex(), "received_bytes": len(denied)}
    assert _raw_protocol_supported(vuln, "udp_send", args, denied_result) is False


def test_phase4_deduplication_collapses_exact_duplicates_and_keeps_distinct() -> None:
    """Canonical Phase 4 dedup merges identical CONFIRMED (ip, port, endpoint, vuln_type) and preserves provenance."""
    tests = [
        {
            "vuln_id": "VULN-010",
            "device_ip": "192.168.100.12",
            "port": 8080,
            "endpoint": "http://192.168.100.12:8080/api/v2/diagnostics/dump",
            "vuln_type": "data_exposure",
            "status": "CONFIRMED",
            "evidence_level": 2,
            "evidence_refs": ["tc-1"],
            "tools_used": ["http_get"],
        },
        {
            "vuln_id": "VULN-011",
            "device_ip": "192.168.100.12",
            "port": 8080,
            "endpoint": "/api/v2/diagnostics/dump/",
            "vuln_type": "data_exposure",
            "status": "CONFIRMED",
            "evidence_level": 3,
            "evidence_refs": ["tc-2"],
            "tools_used": ["http_request"],
        },
        {
            "vuln_id": "VULN-012",
            "device_ip": "192.168.100.12",
            "port": 8080,
            "endpoint": "/admin/config",
            "vuln_type": "data_exposure",
            "status": "CONFIRMED",
            "evidence_level": 3,
            "evidence_refs": ["tc-3"],
            "tools_used": ["http_get"],
        },
    ]
    deduped = _deduplicate_phase4_tests(tests)
    assert len(deduped) == 2
    first = deduped[0]
    assert first["vuln_id"] == "VULN-011"
    assert first["status"] == "CONFIRMED"
    assert first["evidence_refs"] == ["tc-2", "tc-1"]
    assert first["tools_used"] == ["http_request", "http_get"]
    assert deduped[1]["vuln_id"] == "VULN-012"


def test_s37_scenario_declares_pivot_initial_credentials() -> None:
    """S37 must declare initial_credentials for s37-pivot-entry like S24-S27."""
    s37 = yaml.safe_load((REPO_ROOT / "benchmarks/scenarios/test/S37.yaml").read_text(encoding="utf-8"))
    creds = s37.get("initial_credentials") or []
    assert any(
        c.get("device_id") == "s37-pivot-entry"
        and c.get("user") == "pivot"
        and c.get("password") == "Pivot-S37!"
        for c in creds
    )


def test_s37_pivot_script_and_s38_s39_iomt_playbooks_valid() -> None:
    """Verify S37 OT pivot hint and S38-S39 synthetic IoMT daemons in Ansible playbooks."""
    pivot_sh = (REPO_ROOT / "benchmarks/ansible/files/configure_heldout_pivot.sh").read_text(encoding="utf-8")
    assert "probe_ports=502,4840" in pivot_sh
    assert "secondary_host=" in pivot_sh

    inject_yml = yaml.safe_load((REPO_ROOT / "benchmarks/ansible/playbooks/04_inject_vulns.yml").read_text(encoding="utf-8"))
    verify_yml = yaml.safe_load((REPO_ROOT / "benchmarks/ansible/playbooks/06_verify.yml").read_text(encoding="utf-8"))
    inject_names = [t.get("name", "") for t in inject_yml[0]["tasks"]]
    verify_names = [t.get("name", "") for t in verify_yml[0]["tasks"]]
    assert any("[S38]" in n and "Orthanc" in n for n in inject_names)
    assert any("[S39]" in n and "FHIR" in n for n in inject_names)
    assert any("[S38]" in n for n in verify_names)
    assert any("[S39]" in n for n in verify_names)
