"""Unit and integration tests for hardened UDP OOB reply validation and PCAP attestation compliance wiring."""
from __future__ import annotations

import json
from pathlib import Path

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.agent.reporting.compliance_bundle import (
    COMPLIANCE_MANIFEST_FILENAME,
    export_compliance_bundle,
)
from src.benchmark.metrics.oob_watchdog import (
    _UDP_PROBE_PAYLOADS,
    validate_udp_reply,
)
from src.netmon.pcap_attestation import (
    PcapAttestationWriter,
    generate_ed25519_keypair,
)


# ---------------------------------------------------------------------------
# 1. Hardened UDP OOB reply validation
# ---------------------------------------------------------------------------


def test_validate_udp_reply_coap_5683() -> None:
    req = _UDP_PROBE_PAYLOADS[5683]  # 40 00 00 01 (Ver=1, CON=0, MID=0x0001)

    # Valid CoAP ACK (Ver=1, Type=2 ACK -> 0x60) with matching MID 0x0001
    ok, reason = validate_udp_reply(5683, req, bytes.fromhex("60000001"))
    assert ok is True
    assert reason == "coap_ack_valid"

    # CoAP RST (Ver=1, Type=3 RST -> 0x70) must be rejected
    ok_rst, reason_rst = validate_udp_reply(5683, req, bytes.fromhex("70000001"))
    assert ok_rst is False
    assert "type_3" in reason_rst

    # Echoed CON (Type=0) must be rejected
    ok_con, _ = validate_udp_reply(5683, req, req)
    assert ok_con is False

    # Wrong version (Ver=2 -> 0xA0) must be rejected
    ok_ver, reason_ver = validate_udp_reply(5683, req, bytes.fromhex("a0000001"))
    assert ok_ver is False
    assert "version_2" in reason_ver

    # Mismatched Message ID (0x0002 vs 0x0001) must be rejected
    ok_mid, reason_mid = validate_udp_reply(5683, req, bytes.fromhex("60000002"))
    assert ok_mid is False
    assert reason_mid == "coap_mid_mismatch"

    # Truncated and empty replies must be rejected
    assert validate_udp_reply(5683, req, b"\x60\x00")[0] is False
    assert validate_udp_reply(5683, req, b"")[0] is False


def test_validate_udp_reply_bacnet_47808() -> None:
    req = _UDP_PROBE_PAYLOADS[47808]

    # Valid BACnet/IP I-Am BVLC response (magic 0x81, len=16)
    valid_iam = bytes.fromhex("810b00100120ffff00ff1000c4020000")
    ok, reason = validate_udp_reply(47808, req, valid_iam)
    assert ok is True
    assert reason == "bacnet_bvlc_valid"

    # Minimal valid BVLC length == 6
    ok_min, _ = validate_udp_reply(47808, req, bytes.fromhex("810a00060100"))
    assert ok_min is True

    # Forged magic byte (0x82 instead of 0x81)
    ok_magic, reason_magic = validate_udp_reply(47808, req, bytes.fromhex("820b000c0120ffff00ff1000"))
    assert ok_magic is False
    assert "magic" in reason_magic

    # Too short (< 6 bytes)
    ok_short, reason_short = validate_udp_reply(47808, req, bytes.fromhex("810a0004"))
    assert ok_short is False
    assert reason_short == "bacnet_reply_too_short"

    # Declared BVLC length exceeds actual datagram or is < 6
    assert validate_udp_reply(47808, req, bytes.fromhex("810a00200100"))[0] is False
    assert validate_udp_reply(47808, req, bytes.fromhex("810a00020100"))[0] is False


def test_validate_udp_reply_snmp_161() -> None:
    req = _UDP_PROBE_PAYLOADS[161]

    # Valid SNMPv1 GetResponse (0xA2) with error-status == 0
    valid_resp = bytes.fromhex(
        "3026"
        "020100"
        "04067075626c6963"
        "a219"
        "020400000001"
        "020100"
        "020100"
        "300b300906052b060102010500"
    )
    ok, reason = validate_udp_reply(161, req, valid_resp)
    assert ok is True
    assert reason == "snmp_get_response_valid"

    # SNMPv1 GetResponse with non-zero error-status (2 = noSuchName) must fail
    err_resp = bytes.fromhex(
        "3026"
        "020100"
        "04067075626c6963"
        "a219"
        "020400000001"
        "020102"
        "020101"
        "300b300906052b060102010500"
    )
    ok_err, reason_err = validate_udp_reply(161, req, err_resp)
    assert ok_err is False
    assert reason_err == "snmp_error_status_2"

    # Echoed GetRequest (0xA0) instead of GetResponse (0xA2) must fail
    ok_req, reason_req = validate_udp_reply(161, req, req)
    assert ok_req is False
    assert reason_req == "snmp_not_get_response_pdu"

    # Forged garbage / non-ASN.1 and truncated SEQUENCE must fail
    assert validate_udp_reply(161, req, b"\xde\xad\xbe\xef")[0] is False
    assert validate_udp_reply(161, req, bytes.fromhex("3026020100"))[0] is False


# ---------------------------------------------------------------------------
# 2. Compliance bundle PCAP attestation integration
# ---------------------------------------------------------------------------


def _seed_minimal_run_dir(run_dir: Path) -> None:
    (run_dir / "run_meta.json").write_text(
        json.dumps({"git_commit": "test1234"}),
        encoding="utf-8",
    )
    (run_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "coap_probe",
            "evidence_ref": "tc-coap-001",
            "execution_origin": "runner",
            "result": {"ok": True},
        }) + "\n",
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V-COAP-1",
                "device_ip": "10.42.10.30",
                "type": "no_auth",
                "service": "coap",
                "port": 5683,
                "severity": "HIGH",
                "status": "CONFIRMED",
                "evidence": "Unauthenticated CoAP endpoint exposed",
                "evidence_refs": ["tc-coap-001"],
            }]
        }),
        encoding="utf-8",
    )


def test_compliance_bundle_without_pcap_attestations_remains_compatible(tmp_path: Path) -> None:
    _seed_minimal_run_dir(tmp_path)

    out = export_compliance_bundle(tmp_path)
    manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))
    assert manifest["pcap_attestation_summary"] == {"total": 0, "verified": 0, "failed": 0}

    ok, errors = verify_compliance_bundle(tmp_path)
    assert ok is True
    assert errors == []


def test_compliance_bundle_pcap_attestation_valid_and_tampered(tmp_path: Path) -> None:
    _seed_minimal_run_dir(tmp_path)
    priv_pem, pub_pem = generate_ed25519_keypair()

    pcap_path = tmp_path / "netmon_pcaps" / "tc-coap-001.pcapng"
    writer = PcapAttestationWriter(
        pcap_path,
        evidence_ref="tc-coap-001",
        run_id="run-sprint2",
        priv_pem=priv_pem,
    )
    writer.record_packet(
        src_ip="10.42.10.2",
        src_port=51234,
        dst_ip="10.42.10.30",
        dst_port=5683,
        proto="udp",
        payload=b"\x40\x00\x00\x01",
    )
    attestation = writer.finalize()

    # Persist netmon_attestations.json so offline verifier can also re-check PCAPs
    (tmp_path / "netmon_attestations.json").write_text(
        json.dumps({"attestations": [attestation]}, indent=2),
        encoding="utf-8",
    )

    # 1. Valid attestation passes during export AND offline verification
    out = export_compliance_bundle(
        tmp_path,
        netmon_attestations=[attestation],
        netmon_public_key_pem=pub_pem,
    )
    manifest = json.loads((tmp_path / COMPLIANCE_MANIFEST_FILENAME).read_text(encoding="utf-8"))
    summary = manifest["pcap_attestation_summary"]
    assert summary["total"] == 1
    assert summary["verified"] == 1
    assert summary["failed"] == 0
    assert summary["results"][0]["ok"] is True
    assert summary["results"][0]["reason"] == "verified"

    ok, errors = verify_compliance_bundle(tmp_path, netmon_public_key_pem=pub_pem)
    assert ok is True
    assert errors == []

    # 2. Tamper with the PCAP bytes -> offline verifier catches it immediately
    pcap_path.write_bytes(pcap_path.read_bytes() + b"\x00")
    ok_post, errs_post = verify_compliance_bundle(tmp_path, netmon_public_key_pem=pub_pem)
    assert ok_post is False
    assert any("pcap_sha256_mismatch" in e for e in errs_post)

    # 3. Re-exporting after PCAP tamper records failed=1 in manifest summary and fails offline verifier
    export_compliance_bundle(
        tmp_path,
        netmon_attestations=[attestation],
        netmon_public_key_pem=pub_pem,
    )
    tampered_manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))
    tampered_summary = tampered_manifest["pcap_attestation_summary"]
    assert tampered_summary["total"] == 1
    assert tampered_summary["verified"] == 0
    assert tampered_summary["failed"] == 1
    assert tampered_summary["results"][0]["ok"] is False
    assert tampered_summary["results"][0]["reason"] == "pcap_sha256_mismatch"

    ok_reexport, errs_reexport = verify_compliance_bundle(tmp_path)
    assert ok_reexport is False
    assert any("failed" in e.lower() for e in errs_reexport)
