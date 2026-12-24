"""Append-only wire-capture journal bridging out-of-process L7 proxies and NetMonSession.

Only ``L7StreamProxy`` and ``L7UdpProxy`` append wire packet/denial records here.
When configured with an Ed25519 private key on the proxy side, every line carries
an Ed25519 signature over canonical JSON so a reader holding only the public key
rejects unsigned or tampered lines fail-closed.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Clock skew / async flush tolerance around a tool call's [started_at, finished_at] window.
_WINDOW_BEFORE_SLOP_S = 0.25
_WINDOW_AFTER_SLOP_S = 0.50


def _canonical_event_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class WireCaptureLog:
    """Thread- and process-safe JSONL journal of real L7 proxy packets and denials."""

    def __init__(
        self,
        path: Path | str,
        *,
        priv_pem: bytes | None = None,
        pub_pem: bytes | None = None,
        require_signed: bool = False,
    ) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._consumed_lines: set[int] = set()
        self._require_signed = bool(require_signed)

        self._priv: Ed25519PrivateKey | None = None
        if priv_pem is not None:
            loaded = serialization.load_pem_private_key(priv_pem, password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise ValueError("WireCaptureLog requires an Ed25519 private key")
            self._priv = loaded

        self._pub: Ed25519PublicKey | None = None
        if pub_pem is not None:
            loaded_pub = serialization.load_pem_public_key(pub_pem)
            if not isinstance(loaded_pub, Ed25519PublicKey):
                raise ValueError("WireCaptureLog requires an Ed25519 public key")
            self._pub = loaded_pub
        elif self._priv is not None:
            self._pub = self._priv.public_key()

    def _append_event(self, event: dict[str, Any]) -> None:
        record = dict(event)
        if self._priv is not None:
            sig = self._priv.sign(_canonical_event_bytes(event))
            record["sig_b64"] = base64.b64encode(sig).decode("ascii")
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()

    def append_packet(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        proto: str,
        payload: bytes,
        direction: str = "c2s",
        proxy_host: str | None = None,
        proxy_port: int | None = None,
        ts: float | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "kind": "packet",
            "ts": time.time() if ts is None else float(ts),
            "src_ip": str(src_ip),
            "src_port": int(src_port) & 0xFFFF,
            "dst_ip": str(dst_ip),
            "dst_port": int(dst_port) & 0xFFFF,
            "proto": "udp" if str(proto).lower() == "udp" else "tcp",
            "direction": "s2c" if direction == "s2c" else "c2s",
            "payload_b64": base64.b64encode(bytes(payload)).decode("ascii"),
        }
        if proxy_host is not None:
            event["proxy_host"] = str(proxy_host)
        if proxy_port is not None:
            event["proxy_port"] = int(proxy_port) & 0xFFFF
        self._append_event(event)

    def append_denial(
        self,
        *,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        reason: str,
        opcode: str | None = None,
        mode: str = "enforced",
        proto: str = "tcp",
        src_ip: str | None = None,
        src_port: int | None = None,
        proxy_host: str | None = None,
        proxy_port: int | None = None,
        ts: float | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "kind": "denial",
            "ts": time.time() if ts is None else float(ts),
            "dst_ip": str(dst_ip),
            "dst_port": int(dst_port) & 0xFFFF,
            "proto": "udp" if str(proto).lower() == "udp" else "tcp",
            "protocol": str(protocol),
            "reason": str(reason),
            "opcode": opcode,
            "mode": str(mode or "enforced"),
        }
        if src_ip is not None:
            event["src_ip"] = str(src_ip)
        if src_port is not None:
            event["src_port"] = int(src_port) & 0xFFFF
        if proxy_host is not None:
            event["proxy_host"] = str(proxy_host)
        if proxy_port is not None:
            event["proxy_port"] = int(proxy_port) & 0xFFFF
        self._append_event(event)

    def snapshot_offset(self) -> int:
        """Return the current line count (0-based cursor) before a tool call begins."""
        if not self.path.is_file():
            return 0
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                return sum(1 for _ in handle)
        except OSError:
            return 0

    def _verify_event(self, record: dict[str, Any]) -> bool:
        sig_b64 = record.get("sig_b64")
        if sig_b64 is None:
            return not self._require_signed
        if self._pub is None:
            return not self._require_signed
        unsigned = {k: v for k, v in record.items() if k != "sig_b64"}
        try:
            sig = base64.b64decode(str(sig_b64))
            self._pub.verify(sig, _canonical_event_bytes(unsigned))
            return True
        except (ValueError, InvalidSignature):
            return False

    @staticmethod
    def _matches_target(
        event: dict[str, Any],
        *,
        target_host: str | None,
        target_port: int | None,
        proto: str | None,
    ) -> bool:
        if proto:
            ev_proto = str(event.get("proto") or "").lower()
            if ev_proto and ev_proto != str(proto).lower():
                return False

        if not target_host:
            return False

        host = str(target_host).strip()
        port = int(target_port) if target_port is not None else None
        direction = str(event.get("direction") or "c2s")
        dst_ip = str(event.get("dst_ip") or "")
        dst_port = event.get("dst_port")
        src_ip = str(event.get("src_ip") or "")
        src_port = event.get("src_port")
        proxy_host = str(event.get("proxy_host") or "")
        proxy_port = event.get("proxy_port")

        # Direct transparent match: upstream target matches tool target
        if event.get("kind") == "packet" and direction == "s2c":
            if src_ip == host and (port is None or src_port == port):
                return True
        else:
            if dst_ip == host and (port is None or dst_port == port):
                return True

        # Explicit local-proxy forwarding match: tool connected to proxy listen endpoint
        if proxy_host and proxy_port is not None:
            if proxy_host == host and (port is None or proxy_port == port):
                return True

        return False

    def drain_events(
        self,
        *,
        target_host: str | None,
        target_port: int | None = None,
        proto: str | None = None,
        started_at: float | None = None,
        finished_at: float | None = None,
        start_line: int = 0,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Drain matching unconsumed wire packets and denials captured by the L7 proxy."""
        if not self.path.is_file():
            return [], []

        lo_ts = (started_at - _WINDOW_BEFORE_SLOP_S) if started_at is not None else None
        hi_ts = (finished_at + _WINDOW_AFTER_SLOP_S) if finished_at is not None else None
        packets: list[dict[str, Any]] = []
        denials: list[dict[str, Any]] = []

        with self._lock:
            try:
                raw_lines = self.path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return [], []

            begin = max(0, int(start_line or 0))
            for idx in range(begin, len(raw_lines)):
                if idx in self._consumed_lines:
                    continue
                line = raw_lines[idx].strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                if not self._verify_event(record):
                    continue

                ev_ts = record.get("ts")
                if isinstance(ev_ts, (int, float)):
                    if lo_ts is not None and float(ev_ts) < lo_ts:
                        continue
                    if hi_ts is not None and float(ev_ts) > hi_ts:
                        continue

                if not self._matches_target(
                    record,
                    target_host=target_host,
                    target_port=target_port,
                    proto=proto,
                ):
                    continue

                kind = record.get("kind")
                if kind == "packet":
                    try:
                        raw_payload = base64.b64decode(str(record.get("payload_b64") or ""))
                    except ValueError:
                        continue
                    packets.append({
                        "src_ip": str(record.get("src_ip") or "127.0.0.1"),
                        "src_port": int(record.get("src_port") or 0),
                        "dst_ip": str(record.get("dst_ip") or "127.0.0.1"),
                        "dst_port": int(record.get("dst_port") or 0),
                        "proto": str(record.get("proto") or "tcp"),
                        "direction": str(record.get("direction") or "c2s"),
                        "payload": raw_payload,
                    })
                    self._consumed_lines.add(idx)
                elif kind == "denial":
                    denials.append({
                        "dst_ip": str(record.get("dst_ip") or "0.0.0.0"),
                        "dst_port": int(record.get("dst_port") or 0),
                        "protocol": str(record.get("protocol") or record.get("proto") or "tcp"),
                        "reason": str(record.get("reason") or "denied"),
                        "opcode": record.get("opcode"),
                        "mode": str(record.get("mode") or "enforced"),
                    })
                    self._consumed_lines.add(idx)

        return packets, denials


def resolve_wire_log_path(explicit: Path | str | None = None) -> Path | None:
    """Resolve an optional WireCaptureLog path from an explicit arg or LANCE_NETMON_WIRE_LOG."""
    raw = str(explicit or os.environ.get("LANCE_NETMON_WIRE_LOG") or "").strip()
    return Path(raw) if raw else None
