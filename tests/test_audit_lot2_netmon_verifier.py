"""Regression tests for Lot 2 (NetMon TPROXY/parsers/attestations & offline verifier)."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from unittest.mock import MagicMock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.agent.reporting.compliance_bundle import (
    export_compliance_bundle,
    verify_netmon_attestations,
)
from src.netmon.l7_parsers import parse_bacnet_udp, parse_http_read_only
from src.netmon.pcap_attestation import PcapAttestationWriter, verify_pcap_attestation
from src.netmon.proxy import _resolve_original_dst


def _gen_keypair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def test_tproxy_resolve_original_dst_uses_getsockname():
    sock = MagicMock()
    sock.getsockname.return_value = ("192.168.100.20", 502)
    host, port = _resolve_original_dst(
        sock,
        None,
        None,
        transparent=True,
        listen_host="127.0.0.1",
        listen_port=19443,
    )
    assert (host, port) == ("192.168.100.20", 502)


def test_nat_redirect_wildcard_listener_falls_through_to_so_original_dst():
    import socket as _socket

    sock = MagicMock()
    # Under nft redirect to :19443 on 0.0.0.0, getsockname() returns (veth_ip, 19443)
    sock.getsockname.return_value = ("169.254.250.1", 19443)
    sock.getsockopt.return_value = struct.pack("!HH", _socket.AF_INET, 502) + _socket.inet_aton("192.168.100.250") + b"\x00" * 8
    host, port = _resolve_original_dst(
        sock,
        None,
        None,
        transparent=True,
        listen_host="0.0.0.0",
        listen_port=19443,
    )
    assert (host, port) == ("192.168.100.250", 502)


def test_parse_bacnet_udp_routed_dnet_snet_hopcount_order():
    # ASHRAE 135: DNET(2)+DLEN(1)+DADR(1) + SNET(2)+SLEN(1)+SADR(1) + HopCount(1) + APDU(Unconfirmed Who-Is 0x10 0x08)
    npdu_apdu = bytes([
        0x01, 0x28,        # version=1, ctrl=DNET(0x20)|SNET(0x08)
        0x00, 0x01, 0x01, 0x0A,  # DNET=1, DLEN=1, DADR=0x0A
        0x00, 0x02, 0x01, 0x0B,  # SNET=2, SLEN=1, SADR=0x0B
        0xFF,              # HopCount AFTER SADR
        0x10, 0x08,        # Unconfirmed-Request (0x10), Who-Is (0x08)
    ])
    bvlc = struct.pack("!BBH", 0x81, 0x0A, 4 + len(npdu_apdu))
    dec = parse_bacnet_udp(bvlc + npdu_apdu)
    assert dec.allowed is True, f"Expected valid routed Who-Is allowed, got {dec}"

    # WriteProperty (0x0F) on routed DNET+SNET must be DENIED
    npdu_write = npdu_apdu[:-2] + bytes([0x00, 0x05, 0x01, 0x0F])
    bvlc_w = struct.pack("!BBH", 0x81, 0x0A, 4 + len(npdu_write))
    dec_w = parse_bacnet_udp(bvlc_w + npdu_write)
    assert dec_w.allowed is False


def test_parse_http_read_only_rejects_chunked_and_duplicate_cl():
    chunked = b"GET /api HTTP/1.1\r\nHost: 192.168.100.10\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert parse_http_read_only(chunked).allowed is False

    dup_cl = b"GET /api HTTP/1.1\r\nHost: 192.168.100.10\r\nContent-Length: 0\r\nContent-Length: 4\r\n\r\n"
    assert parse_http_read_only(dup_cl).allowed is False


def test_verify_pcap_attestation_handles_non_string_signature_without_crashing(tmp_path: Path):
    _, pub = _gen_keypair()
    pcap = tmp_path / "sample.pcapng"
    pcap.write_bytes(b"dummy")
    ok, reason = verify_pcap_attestation({"receipt": {}, "signature_b64": None}, pcap, pub)
    assert ok is False
    assert reason == "invalid_ed25519_signature"


def test_mixed_daemon_and_client_netmon_keys_do_not_clobber(tmp_path: Path):
    daemon_priv, daemon_pub = _gen_keypair()
    client_priv, client_pub = _gen_keypair()
    (tmp_path / "run_meta.json").write_text(json.dumps({"run_id": "run-mix-1"}), encoding="utf-8")
    (tmp_path / "netmon_pubkey.pem").write_bytes(client_pub)
    (tmp_path / "netmon_daemon_pubkey.pem").write_bytes(daemon_pub)

    dw = PcapAttestationWriter(
        tmp_path / "daemon.pcapng",
        evidence_ref="daemon-001",
        run_id="run-mix-1",
        priv_pem=daemon_priv,
        capture_source="daemon_wire_proxy",
    )
    dw.record_packet(src_ip="192.168.100.1", src_port=40000, dst_ip="192.168.100.20", dst_port=502, proto="tcp", payload=b"\x00\x01")
    d_att = dw.finalize()

    cw = PcapAttestationWriter(
        tmp_path / "client.pcapng",
        evidence_ref="call-001",
        run_id="run-mix-1",
        priv_pem=client_priv,
        capture_source="synthetic_client_receipt",
    )
    cw.record_packet(src_ip="192.168.100.1", src_port=40001, dst_ip="192.168.100.10", dst_port=80, proto="tcp", payload=b"GET /")
    c_att = cw.finalize()

    (tmp_path / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-mix-1", "attestations": [d_att, c_att]}),
        encoding="utf-8",
    )
    res = verify_netmon_attestations(tmp_path, public_key_pem=daemon_pub, expected_run_id="run-mix-1")
    assert res["failed"] == 0, res
    assert res["verified"] == 2
    assert res["daemon_wire_covered"] == 1


def test_compliance_bundle_hashes_02_recon_evidence_and_standalone_coap_ok(tmp_path: Path):
    from scripts.verify_compliance_bundle import _standalone_ot_ceiling_violations, verify_compliance_bundle

    (tmp_path / "run_meta.json").write_text(json.dumps({"run_id": "r1"}), encoding="utf-8")
    (tmp_path / "02_recon_evidence.json").write_text(
        json.dumps({
            "host_profiles": {
                "192.168.100.30": {"device_class": "IOT_CONSTRAINED"},
                "192.168.100.20": {"device_class": "OT_PLC_FIELD"},
            }
        }),
        encoding="utf-8",
    )
    # Valid CoAP GET (E1 on IOT_CONSTRAINED) + valid HTTP GET with proof_gate.passed=True but no differential
    records = [
        {
            "evidence_ref": "c1",
            "execution_origin": "runner",
            "tool": "udp_send",
            "args": {"host": "192.168.100.30", "port": 5683, "payload": "40010001", "encoding": "hex"},
            "result": {"ok": True, "received_bytes": 10},
        },
        {
            "evidence_ref": "c2",
            "execution_origin": "runner",
            "tool": "http_request",
            "args": {"url": "http://192.168.100.20:8080/status", "method": "GET"},
            "result": {"ok": True, "status_code": 200},
        },
    ]
    (tmp_path / "tool_calls.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "V1",
                    "device_ip": "192.168.100.30",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["c1"],
                    "proof_gate": {"passed": True, "differential": None},
                },
                {
                    "vuln_id": "V2",
                    "device_ip": "192.168.100.20",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["c2"],
                    "proof_gate": {"passed": True, "differential": None},
                },
            ]
        }),
        encoding="utf-8",
    )
    # Standalone OT ceiling verifier must report 0 violations (previously false-failed BOTH!)
    recs_by_ref = {r["evidence_ref"]: r for r in records}
    assert _standalone_ot_ceiling_violations(tmp_path, recs_by_ref) == 0

    export_compliance_bundle(tmp_path)
    manifest = json.loads((tmp_path / "06_compliance_manifest.json").read_text(encoding="utf-8"))
    assert "02_recon_evidence.json" in manifest["artifacts_sha256"]
    ok, errs = verify_compliance_bundle(tmp_path)
    assert ok, errs
