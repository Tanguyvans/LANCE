"""Wire-anchored PCAPNG writer, Ed25519 attestation, and offline 0-token replay oracles."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import socket
import struct
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem) for lance-mon out-of-process signing."""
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


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    padded = _pad4(body)
    total_len = 12 + len(padded)
    return struct.pack("<II", block_type, total_len) + padded + struct.pack("<I", total_len)


def _build_synthetic_ipv4_frame(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    proto: str,
    payload: bytes,
) -> bytes:
    """Wrap raw L7 bytes in a valid Ethernet+IPv4+(TCP|UDP) frame for PCAPNG storage."""
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    if proto.lower() == "udp":
        ip_proto = 17
        l4 = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, 8 + len(payload), 0) + payload
    else:
        ip_proto = 6
        # Minimal 20-byte TCP header (PSH+ACK)
        l4 = struct.pack("!HHIIBBHHH", src_port & 0xFFFF, dst_port & 0xFFFF, 1, 1, 0x50, 0x18, 65535, 0, 0) + payload
    ip_total = 20 + len(l4)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 0, 0, 64, ip_proto, 0, src_b, dst_b)
    return eth + ip_hdr + l4


class PcapAttestationWriter:
    """Writes a valid PCAPNG transcript per tool call and signs its SHA-256 receipt."""

    def __init__(
        self,
        pcap_path: Path,
        *,
        evidence_ref: str,
        run_id: str,
        priv_pem: bytes,
        capture_source: str = "wire_proxy",
    ):
        self.pcap_path = Path(pcap_path)
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_ref = evidence_ref
        self.run_id = run_id
        self.capture_source = str(capture_source).strip() if isinstance(capture_source, str) and capture_source.strip() else "unknown"
        self._priv = serialization.load_pem_private_key(priv_pem, password=None)
        self._packet_count = 0
        self._denied_frames: list[dict[str, Any]] = []
        self._chunks: list[bytes] = []
        # Section Header Block (0x0A0D0D0A) + Interface Description Block (0x00000001, Ethernet=1)
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        idb_body = struct.pack("<HHI", 1, 0, 65535)
        self._chunks.append(_pcapng_block(0x0A0D0D0A, shb_body))
        self._chunks.append(_pcapng_block(0x00000001, idb_body))

    def record_packet(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        proto: str,
        payload: bytes,
    ) -> None:
        frame = _build_synthetic_ipv4_frame(src_ip, src_port, dst_ip, dst_port, proto, payload)
        ts_us = int(time.time() * 1_000_000)
        ts_high = (ts_us >> 32) & 0xFFFFFFFF
        ts_low = ts_us & 0xFFFFFFFF
        epb_body = struct.pack("<IIIII", 0, ts_high, ts_low, len(frame), len(frame)) + frame
        self._chunks.append(_pcapng_block(0x00000006, epb_body))
        self._packet_count += 1

    def record_denial(
        self,
        *,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        reason: str,
        opcode: str | None = None,
        mode: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "reason": reason,
            "opcode": opcode,
        }
        if mode is not None:
            entry["mode"] = str(mode)
        self._denied_frames.append(entry)

    def finalize(self) -> dict[str, Any]:
        raw = b"".join(self._chunks)
        self.pcap_path.write_bytes(raw)
        pcap_sha256 = hashlib.sha256(raw).hexdigest()
        receipt = {
            "run_id": self.run_id,
            "evidence_ref": self.evidence_ref,
            "pcap_file": self.pcap_path.name,
            "pcap_sha256": pcap_sha256,
            "capture_source": self.capture_source,
            "packet_count": self._packet_count,
            "denied_count": len(self._denied_frames),
            "denied_frames": self._denied_frames,
        }
        canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = self._priv.sign(canonical)
        return {
            "receipt": receipt,
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "alg": "Ed25519",
        }


def verify_pcap_attestation(
    attestation: dict[str, Any],
    pcap_path: Path,
    pub_pem: bytes,
    *,
    required_canary: bytes | None = None,
) -> tuple[bool, str]:
    """Offline 0-token verifier: check Ed25519 signature, PCAP SHA-256, and optional wire canary."""
    try:
        if not isinstance(attestation, dict):
            return False, "invalid_ed25519_signature"
        pub = serialization.load_pem_public_key(pub_pem)
        assert isinstance(pub, Ed25519PublicKey)
        receipt = attestation["receipt"]
        sig_b64 = attestation["signature_b64"]
        if not isinstance(receipt, dict) or not isinstance(sig_b64, str) or not sig_b64.strip():
            return False, "invalid_ed25519_signature"
        canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = base64.b64decode(sig_b64, validate=True)
        pub.verify(sig, canonical)
    except (KeyError, TypeError, ValueError, AssertionError, InvalidSignature):
        return False, "invalid_ed25519_signature"

    raw = Path(pcap_path).read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != receipt.get("pcap_sha256"):
        return False, "pcap_sha256_mismatch"

    if required_canary is not None and required_canary not in raw:
        return False, "wire_canary_absent"

    return True, "verified"
