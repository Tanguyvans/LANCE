"""Out-of-process L7 TCP safety proxy supporting 'enforced' (fail-closed) and 'shadow' modes.

Reassembles client TCP streams before forwarding any bytes to the target, so
1-byte TCP segmentation, pipelined MBAP/HTTP/MQTT frames, and shell/socket
obfuscation cannot bypass protocol inspection.
"""
from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
from typing import Any

from src.netmon.l7_parsers import inspect_stream_chunk
from src.netmon.pcap_attestation import PcapAttestationWriter


class L7StreamProxy:
    """Asyncio TCP proxy with stream reassembly, CIDR scope guard, and PCAP attestation."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        target_host: str,
        target_port: int,
        protocol_port: int | None = None,
        protocol_override: str | None = None,
        mode: str = "enforced",
        allowed_cidrs: list[str] | None = None,
        excluded_ips: list[str] | None = None,
        pcap_writer: PcapAttestationWriter | None = None,
    ) -> None:
        if mode not in {"enforced", "shadow"}:
            raise ValueError(f"Unsupported proxy mode: {mode}")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.protocol_port = protocol_port if protocol_port is not None else target_port
        self.protocol_override = protocol_override
        self.mode = mode
        self.allowed_nets = [ipaddress.ip_network(c, strict=False) for c in (allowed_cidrs or [])]
        self.excluded_nets = [
            ipaddress.ip_network(ip if "/" in ip else f"{ip}/32", strict=False)
            for ip in (excluded_ips or [])
        ]
        self.pcap_writer = pcap_writer
        self.violations: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0

    def _is_target_in_scope(self) -> tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(self.target_host)
        except ValueError:
            return False, "non_ip_target_denied_fail_closed"
        for ex in self.excluded_nets:
            if addr in ex:
                return False, f"target_excluded({ex})"
        if self.allowed_nets and not any(addr in net for net in self.allowed_nets):
            return False, "target_outside_allowed_cidr"
        return True, "ok"

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.listen_host, self.listen_port)
        sock = self._server.sockets[0]
        self.bound_port = sock.getsockname()[1]
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        peer = client_writer.get_extra_info("peername") or ("127.0.0.1", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        in_scope, scope_reason = self._is_target_in_scope()
        if not in_scope:
            self._record_violation("scope", scope_reason, None)
            if self.mode == "enforced":
                client_writer.close()
                await client_writer.wait_closed()
                return

        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(self.target_host, self.target_port)
        except OSError:
            client_writer.close()
            await client_writer.wait_closed()
            return

        async def _c2s() -> None:
            buf = bytearray()
            while True:
                chunk = await client_reader.read(4096)
                if not chunk:
                    # EOF with unparsed partial bytes -> fail-closed violation
                    if buf:
                        dec = inspect_stream_chunk(
                            self.protocol_port,
                            bytes(buf),
                            protocol_override=self.protocol_override,
                        )
                        if not dec.allowed or dec.needs_more_bytes:
                            self._record_violation(dec.protocol, dec.reason, dec.opcode)
                            if self.mode == "shadow":
                                upstream_writer.write(bytes(buf))
                                await upstream_writer.drain()
                    break
                buf.extend(chunk)
                dec = inspect_stream_chunk(
                    self.protocol_port,
                    bytes(buf),
                    protocol_override=self.protocol_override,
                )
                if not dec.allowed:
                    self._record_violation(dec.protocol, dec.reason, dec.opcode)
                    if self.mode == "enforced":
                        # Fail-closed: drop connection immediately without forwarding bytes
                        break
                    # Shadow mode: record violation and forward unmodified bytes
                    to_send = bytes(buf)
                    buf.clear()
                    self._record_pcap(src_ip, src_port, self.target_host, self.target_port, to_send)
                    upstream_writer.write(to_send)
                    await upstream_writer.drain()
                    continue
                if dec.needs_more_bytes:
                    # Buffer fragmented segments until complete L7 frame is reassembled
                    if len(buf) > 1_048_576:
                        self._record_violation(dec.protocol, "reassembly_buffer_overflow", None)
                        break
                    continue
                if dec.consumed_bytes > 0:
                    to_send = bytes(buf[: dec.consumed_bytes])
                    del buf[: dec.consumed_bytes]
                    self._record_pcap(src_ip, src_port, self.target_host, self.target_port, to_send)
                    upstream_writer.write(to_send)
                    await upstream_writer.drain()
            try:
                upstream_writer.write_eof()
            except Exception:
                pass

        async def _s2c() -> None:
            while True:
                data = await upstream_reader.read(4096)
                if not data:
                    break
                self._record_pcap(self.target_host, self.target_port, src_ip, src_port, data)
                client_writer.write(data)
                await client_writer.drain()

        c2s_task = asyncio.create_task(_c2s())
        s2c_task = asyncio.create_task(_s2c())
        try:
            done, pending = await asyncio.wait({c2s_task, s2c_task}, return_when=asyncio.FIRST_COMPLETED)
            # If c2s finished due to enforcement denial, cancel s2c immediately
            if c2s_task in done and self.mode == "enforced" and self.violations:
                for p in pending:
                    p.cancel()
            else:
                await asyncio.gather(*pending, return_exceptions=True)
        finally:
            for w in (upstream_writer, client_writer):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass

    def _record_pcap(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes) -> None:
        if self.pcap_writer is not None:
            self.pcap_writer.record_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="tcp",
                payload=payload,
            )

    def _record_violation(self, protocol: str, reason: str, opcode: str | None) -> None:
        self.violations.append({
            "dst_ip": self.target_host,
            "dst_port": self.target_port,
            "protocol": protocol,
            "reason": reason,
            "opcode": opcode,
            "mode": self.mode,
        })
        if self.pcap_writer is not None:
            self.pcap_writer.record_denial(
                dst_ip=self.target_host,
                dst_port=self.target_port,
                protocol=protocol,
                reason=reason,
                opcode=opcode,
            )
