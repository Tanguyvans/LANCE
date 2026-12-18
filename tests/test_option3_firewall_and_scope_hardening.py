"""Regression tests for Option 3 deep ToolFirewall, L7 OT, scope, and YAML hardening."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from src.agent.core.tool_firewall import evaluate_tool_firewall
from src.agent.phases.intrusion.scope import _intrusion_scope_violation

ROOT = Path(__file__).resolve().parents[1]


def _make_run():
    return SimpleNamespace(
        context={"target_subnet": "192.168.100.0/24"},
        excluded_ips=[],
    )


@pytest.mark.parametrize(
    "cmd",
    [
        "mbpoll -a 1 -r 100 -t 4 192.168.100.20 1234",
        "bacwp 192.168.100.20 1 1 85 1 -1 4 22.5",
        "python3 -c 'client.write_coil(0, True)' # 192.168.100.20",
        "python3 -c 'plc.plc_stop()' 192.168.100.20",
        "python3 -c 'node.set_value(42)' 192.168.100.20",
    ],
)
def test_ssh_exec_blocks_ot_write_clients_and_apis(cmd: str):
    refusal = evaluate_tool_firewall(
        _make_run(),
        "ssh_exec",
        {"host": "192.168.100.10", "command": cmd},
    )
    assert refusal is not None
    assert refusal["firewall_decision"] == "denied"


def test_s7comm_blocks_pipelined_tpkt_and_download_on_nonstandard_port():
    # Frame 1: benign 7-byte TPKT+COTP (03 00 00 07 02 f0 80)
    frame1 = bytes.fromhex("0300000702f080")
    # Frame 2: TPKT(4) + COTP(len=2 -> 3 bytes: 02 f0 80) + S7(0x32) + 9 header bytes + func 0x1A (RequestDownload)
    s7_payload = bytes([0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x1A, 0x00])
    cotp = bytes([0x02, 0xF0, 0x80])
    tpkt2_len = 4 + len(cotp) + len(s7_payload)
    frame2 = b"\x03\x00" + tpkt2_len.to_bytes(2, "big") + cotp + s7_payload
    refusal = evaluate_tool_firewall(
        _make_run(),
        "tcp_send",
        {"host": "192.168.100.20", "port": 10102, "payload_hex": (frame1 + frame2).hex()},
    )
    assert refusal is not None
    assert refusal["policy"] == "ot_s7comm_l7_guard"


def test_bacnet_blocks_forwarded_npdu_and_delete_object_on_nonstandard_port():
    # BVLC 0x81, func 0x04 (Forwarded-NPDU), len=16, 6-byte orig IP:port,
    # NPDU ver=0x01 ctrl=0x00, APDU pdu_type=0 (Confirmed-Request) + 2 bytes + service 0x0B (DeleteObject)
    pkt = bytes([
        0x81, 0x04, 0x00, 0x10,
        192, 168, 100, 20, 0xBA, 0xC0,
        0x01, 0x00,
        0x00, 0x05, 0x01, 0x0B,
    ])
    refusal = evaluate_tool_firewall(
        _make_run(),
        "udp_send",
        {"host": "192.168.100.20", "port": 47809, "payload_hex": pkt.hex()},
    )
    assert refusal is not None
    assert refusal["policy"] == "ot_protocol_write_guard"


def test_opcua_blocks_pipelined_hel_msg_and_numeric_nodeid_on_nonstandard_port():
    hel = b"HELF" + b"\x00" * 12
    # MSG + 24-byte header + NumericNodeId for WriteRequest (673 = 0x02A1 -> 02 00 00 a1 02 00 00)
    msg = b"MSGF" + b"\x00" * 20 + b"\x02\x00\x00\xa1\x02\x00\x00"
    refusal = evaluate_tool_firewall(
        _make_run(),
        "tcp_send",
        {"host": "192.168.100.20", "port": 4841, "payload_hex": (hel + msg).hex()},
    )
    assert refusal is not None
    assert refusal["policy"] == "ot_protocol_write_guard"


def test_scope_blocks_comment_smuggled_ip_and_ipv6_literals():
    r_comment = _intrusion_scope_violation(
        "ssh_exec",
        {"host": "192.168.100.10", "command": "curl $OUT_OF_SCOPE_URL # 192.168.100.10"},
        "192.168.100.0/24",
    )
    assert r_comment is not None
    assert r_comment["error_kind"] == "intrusion_command_destination_unverifiable"

    r_ipv6 = _intrusion_scope_violation(
        "ssh_exec",
        {"host": "192.168.100.10", "command": "curl -s http://[fe80::1]/"},
        "192.168.100.0/24",
    )
    assert r_ipv6 is not None
    assert r_ipv6["error_kind"] == "intrusion_command_ipv6_unverifiable"

    r_mapped = _intrusion_scope_violation(
        "ssh_exec",
        {"host": "192.168.100.10", "command": "nc ::ffff:0a00:0001 80"},
        "192.168.100.0/24",
    )
    assert r_mapped is not None
    assert r_mapped["error_kind"] == "intrusion_command_ipv6_unverifiable"


def test_yaml_tools_disable_http_redirects():
    whatweb = (ROOT / "src/agent/tools/definitions/whatweb.yaml").read_text(encoding="utf-8")
    sqlmap = (ROOT / "src/agent/tools/definitions/sqlmap.yaml").read_text(encoding="utf-8")
    nuclei = (ROOT / "src/agent/tools/definitions/nuclei_scan.yaml").read_text(encoding="utf-8")
    assert "--follow-redirect=never" in whatweb
    assert "--ignore-redirects" in sqlmap
    assert "-disable-redirects" in nuclei
