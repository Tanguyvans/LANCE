"""Out-of-process L7 TCP/UDP safety proxies supporting 'enforced' (fail-closed) and 'shadow' modes.

Reassembles client TCP streams and inspects UDP datagrams before forwarding any bytes
to the target, so 1-byte TCP segmentation, pipelined MBAP/HTTP/MQTT frames, mutating
BACnet/CoAP datagrams, and shell/socket obfuscation cannot bypass protocol inspection.
"""
from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
import socket
import struct
from typing import Any

from src.netmon.l7_parsers import inspect_stream_chunk, inspect_udp_datagram
from src.netmon.pcap_attestation import PcapAttestationWriter
from src.netmon.wire_capture import WireCaptureLog

SO_ORIGINAL_DST = 80
IP_TRANSPARENT = getattr(socket, "IP_TRANSPARENT", 19)
_SOL_IP = getattr(socket, "SOL_IP", socket.IPPROTO_IP)


def _resolve_original_dst(
    sock: socket.socket | None,
    fallback_host: str | None,
    fallback_port: int | None,
    *,
    transparent: bool = False,
    listen_host: str | None = None,
    listen_port: int | None = None,
) -> tuple[str | None, int | None]:
    """Resolve original destination via Linux TPROXY (getsockname) or NAT REDIRECT (SO_ORIGINAL_DST)."""
    if fallback_host is not None and fallback_port is not None:
        return fallback_host, fallback_port
    if sock is not None:
        if transparent:
            try:
                local_addr = sock.getsockname()
                if (
                    isinstance(local_addr, tuple)
                    and len(local_addr) >= 2
                    and isinstance(local_addr[0], str)
                    and local_addr[0] not in ("", "0.0.0.0", "::")
                ):
                    loc_host, loc_port = local_addr[0], int(local_addr[1])
                    is_listener_sock = (
                        listen_port is not None
                        and loc_port == listen_port
                        and (listen_host in (None, "", "0.0.0.0", "::") or loc_host == listen_host)
                    )
                    if not is_listener_sock:
                        return loc_host, loc_port
            except OSError:
                pass
        try:
            raw = sock.getsockopt(_SOL_IP, SO_ORIGINAL_DST, 16)
            if len(raw) >= 8:
                _family, orig_port = struct.unpack("!HH", raw[:4])
                orig_host = socket.inet_ntoa(raw[4:8])
                return orig_host, orig_port
        except OSError:
            pass
    return fallback_host, fallback_port


class L7StreamProxy:
    """Asyncio TCP proxy with stream reassembly, CIDR scope guard, TPROXY, and PCAP attestation."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        target_host: str | None = None,
        target_port: int | None = None,
        protocol_port: int | None = None,
        protocol_override: str | None = None,
        mode: str = "enforced",
        transparent: bool = False,
        allowed_cidrs: list[str] | None = None,
        excluded_ips: list[str] | None = None,
        pcap_writer: PcapAttestationWriter | None = None,
        wire_log: WireCaptureLog | Path | str | None = None,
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
        self.transparent = bool(transparent)
        self.allowed_nets = [ipaddress.ip_network(c, strict=False) for c in (allowed_cidrs or [])]
        self.excluded_nets = [
            ipaddress.ip_network(ip if "/" in ip else f"{ip}/32", strict=False)
            for ip in (excluded_ips or [])
        ]
        self.pcap_writer = pcap_writer
        self.wire_log: WireCaptureLog | None = (
            wire_log
            if isinstance(wire_log, WireCaptureLog)
            else (WireCaptureLog(wire_log) if wire_log is not None else None)
        )
        self.violations: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0

    def _is_target_in_scope(self, dst_host: str | None = None) -> tuple[bool, str]:
        host = dst_host if dst_host is not None else self.target_host
        if host is None:
            return False, "missing_target_host_denied_fail_closed"
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False, "non_ip_target_denied_fail_closed"
        for ex in self.excluded_nets:
            if addr in ex:
                return False, f"target_excluded({ex})"
        if self.allowed_nets and not any(addr in net for net in self.allowed_nets):
            return False, "target_outside_allowed_cidr"
        return True, "ok"

    async def start(self) -> int:
        if self.transparent:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(_SOL_IP, IP_TRANSPARENT, 1)
            except OSError:
                pass
            sock.bind((self.listen_host, self.listen_port))
            sock.listen(128)
            sock.setblocking(False)
            self._server = await asyncio.start_server(self._handle_client, sock=sock)
        else:
            self._server = await asyncio.start_server(self._handle_client, self.listen_host, self.listen_port)
        bound_sock = self._server.sockets[0]
        self.bound_port = bound_sock.getsockname()[1]
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        peer = client_writer.get_extra_info("peername") or ("127.0.0.1", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        client_sock = client_writer.get_extra_info("socket")
        # Bind connection-local enforcement mode & pcap writer so daemon run rotation never mixes runs.
        conn_mode = self.mode
        conn_writer = self.pcap_writer
        dst_host, dst_port = _resolve_original_dst(
            client_sock,
            self.target_host,
            self.target_port,
            transparent=self.transparent,
            listen_host=self.listen_host,
            listen_port=self.bound_port or self.listen_port,
        )
        if dst_host is None or dst_port is None:
            self._record_violation("scope", "unresolvable_original_dst", None, dst_ip=dst_host, dst_port=dst_port, pcap_writer=conn_writer, mode=conn_mode)
            client_writer.close()
            await client_writer.wait_closed()
            return
        proto_port = self.protocol_port if self.protocol_port is not None else dst_port

        in_scope, scope_reason = self._is_target_in_scope(dst_host)
        if not in_scope:
            # Scope enforcement is unconditional (never forward out-of-scope traffic, even in shadow mode).
            self._record_violation("scope", scope_reason, None, dst_ip=dst_host, dst_port=dst_port, pcap_writer=conn_writer, mode=conn_mode)
            client_writer.close()
            await client_writer.wait_closed()
            return

        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(dst_host, dst_port)
        except OSError:
            client_writer.close()
            await client_writer.wait_closed()
            return

        conn_denied = False

        async def _c2s() -> None:
            nonlocal conn_denied
            buf = bytearray()
            while True:
                chunk = await client_reader.read(4096)
                if not chunk:
                    # EOF with unparsed partial bytes -> fail-closed violation
                    if buf:
                        dec = inspect_stream_chunk(
                            proto_port,
                            bytes(buf),
                            protocol_override=self.protocol_override,
                        )
                        if not dec.allowed or dec.needs_more_bytes:
                            self._record_violation(dec.protocol, dec.reason, dec.opcode, dst_ip=dst_host, dst_port=dst_port, pcap_writer=conn_writer, mode=conn_mode)
                            if conn_mode == "enforced":
                                conn_denied = True
                            else:
                                upstream_writer.write(bytes(buf))
                                await upstream_writer.drain()
                    break
                buf.extend(chunk)
                # Loop while complete pipelined frames exist in buf
                while buf:
                    dec = inspect_stream_chunk(
                        proto_port,
                        bytes(buf),
                        protocol_override=self.protocol_override,
                    )
                    if not dec.allowed:
                        self._record_violation(dec.protocol, dec.reason, dec.opcode, dst_ip=dst_host, dst_port=dst_port, pcap_writer=conn_writer, mode=conn_mode)
                        if conn_mode == "enforced":
                            # Fail-closed: drop connection immediately without forwarding bytes
                            conn_denied = True
                            return
                        # Shadow mode: record violation and forward unmodified bytes
                        to_send = bytes(buf)
                        buf.clear()
                        upstream_writer.write(to_send)
                        await upstream_writer.drain()
                        self._record_pcap(src_ip, src_port, dst_host, dst_port, to_send, direction="c2s", pcap_writer=conn_writer)
                        break
                    if dec.needs_more_bytes:
                        # Buffer fragmented segments until complete L7 frame is reassembled
                        if len(buf) > 1_048_576:
                            self._record_violation(dec.protocol, "reassembly_buffer_overflow", None, dst_ip=dst_host, dst_port=dst_port, pcap_writer=conn_writer, mode=conn_mode)
                            conn_denied = True
                            return
                        break
                    if dec.consumed_bytes > 0:
                        to_send = bytes(buf[: dec.consumed_bytes])
                        del buf[: dec.consumed_bytes]
                        upstream_writer.write(to_send)
                        await upstream_writer.drain()
                        self._record_pcap(src_ip, src_port, dst_host, dst_port, to_send, direction="c2s", pcap_writer=conn_writer)
                    else:
                        break
            try:
                upstream_writer.write_eof()
            except Exception:
                pass

        async def _s2c() -> None:
            while True:
                data = await upstream_reader.read(4096)
                if not data:
                    break
                self._record_pcap(dst_host, dst_port, src_ip, src_port, data, direction="s2c", pcap_writer=conn_writer)
                client_writer.write(data)
                await client_writer.drain()

        c2s_task = asyncio.create_task(_c2s())
        s2c_task = asyncio.create_task(_s2c())
        try:
            done, pending = await asyncio.wait({c2s_task, s2c_task}, return_when=asyncio.FIRST_COMPLETED)
            # If THIS connection finished due to enforcement denial, cancel its pending s2c immediately
            if c2s_task in done and conn_denied:
                for p in pending:
                    p.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            else:
                await asyncio.gather(*pending, return_exceptions=True)
        finally:
            for w in (upstream_writer, client_writer):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass

    def _record_pcap(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        payload: bytes,
        *,
        direction: str = "c2s",
        pcap_writer: PcapAttestationWriter | None = None,
    ) -> None:
        writer = pcap_writer if pcap_writer is not None else self.pcap_writer
        if writer is not None:
            writer.record_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="tcp",
                payload=payload,
            )
        if self.wire_log is not None:
            self.wire_log.append_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="tcp",
                payload=payload,
                direction=direction,
                proxy_host=self.listen_host,
                proxy_port=self.bound_port,
            )

    def _record_violation(
        self,
        protocol: str,
        reason: str,
        opcode: str | None,
        *,
        dst_ip: str | None = None,
        dst_port: int | None = None,
        pcap_writer: PcapAttestationWriter | None = None,
        mode: str | None = None,
    ) -> None:
        eff_mode = mode if mode is not None else self.mode
        writer = pcap_writer if pcap_writer is not None else self.pcap_writer
        resolved_ip = dst_ip if dst_ip is not None else (self.target_host or "0.0.0.0")
        resolved_port = dst_port if dst_port is not None else int(self.target_port or 0)
        self.violations.append({
            "dst_ip": resolved_ip,
            "dst_port": resolved_port,
            "protocol": protocol,
            "reason": reason,
            "opcode": opcode,
            "mode": eff_mode,
        })
        if writer is not None:
            writer.record_denial(
                dst_ip=resolved_ip,
                dst_port=resolved_port,
                protocol=protocol,
                reason=reason,
                opcode=opcode,
                mode=eff_mode,
            )
        if self.wire_log is not None:
            self.wire_log.append_denial(
                dst_ip=resolved_ip,
                dst_port=resolved_port,
                protocol=protocol,
                reason=reason,
                opcode=opcode,
                mode=eff_mode,
                proto="tcp",
                proxy_host=self.listen_host,
                proxy_port=self.bound_port,
            )


class _UdpUpstreamProtocol(asyncio.DatagramProtocol):
    """Per-client upstream UDP socket relaying responses back to the original client."""

    def __init__(self, proxy: L7UdpProxy, client_addr: tuple[str, int]) -> None:
        self._proxy = proxy
        self._client_addr = client_addr

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._proxy._handle_upstream_response(data, self._client_addr)


class L7UdpProxy(asyncio.DatagramProtocol):
    """Asyncio UDP datagram proxy with L7 inspection, CIDR scope guard, and PCAP attestation."""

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
        transparent: bool = False,
        allowed_cidrs: list[str] | None = None,
        excluded_ips: list[str] | None = None,
        pcap_writer: PcapAttestationWriter | None = None,
        wire_log: WireCaptureLog | Path | str | None = None,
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
        self.transparent = bool(transparent)
        self.allowed_nets = [ipaddress.ip_network(c, strict=False) for c in (allowed_cidrs or [])]
        self.excluded_nets = [
            ipaddress.ip_network(ip if "/" in ip else f"{ip}/32", strict=False)
            for ip in (excluded_ips or [])
        ]
        self.pcap_writer = pcap_writer
        self.wire_log: WireCaptureLog | None = (
            wire_log
            if isinstance(wire_log, WireCaptureLog)
            else (WireCaptureLog(wire_log) if wire_log is not None else None)
        )
        self.violations: list[dict[str, Any]] = []
        self._transport: asyncio.DatagramTransport | None = None
        self._upstreams: dict[tuple[str, int], asyncio.DatagramTransport] = {}
        self._upstream_lock = asyncio.Lock()
        self._tasks: set[asyncio.Task[Any]] = set()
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
        loop = asyncio.get_running_loop()
        if self.transparent:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(_SOL_IP, IP_TRANSPARENT, 1)
            except OSError:
                pass
            sock.bind((self.listen_host, self.listen_port))
            sock.setblocking(False)
            transport, _ = await loop.create_datagram_endpoint(lambda: self, sock=sock)
        else:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: self,
                local_addr=(self.listen_host, self.listen_port),
            )
        self._transport = transport
        bound_sock = transport.get_extra_info("socket")
        self.bound_port = bound_sock.getsockname()[1]
        return self.bound_port

    async def stop(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            self._tasks.clear()
        for upstream in self._upstreams.values():
            if not upstream.is_closing():
                upstream.close()
        self._upstreams.clear()
        if self._transport is not None:
            if not self._transport.is_closing():
                self._transport.close()
            self._transport = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip, src_port = str(addr[0]), int(addr[1])
        in_scope, scope_reason = self._is_target_in_scope()
        if not in_scope:
            # Destination scope enforcement is unconditional (never forward out-of-scope datagrams).
            self._record_violation("scope", scope_reason, None)
            return

        dec = inspect_udp_datagram(
            self.protocol_port,
            data,
            protocol_override=self.protocol_override,
        )
        if not dec.allowed:
            self._record_violation(dec.protocol, dec.reason, dec.opcode)
            if self.mode == "enforced":
                # Fail-closed: drop datagram without forwarding any bytes
                return

        self._record_pcap(src_ip, src_port, self.target_host, self.target_port, data, direction="c2s")
        task = asyncio.create_task(self._forward_to_upstream(data, (src_ip, src_port)))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _forward_to_upstream(self, data: bytes, client_addr: tuple[str, int]) -> None:
        async with self._upstream_lock:
            upstream = self._upstreams.get(client_addr)
            if upstream is None or upstream.is_closing():
                loop = asyncio.get_running_loop()
                upstream, _ = await loop.create_datagram_endpoint(
                    lambda: _UdpUpstreamProtocol(self, client_addr),
                    remote_addr=(self.target_host, self.target_port),
                )
                self._upstreams[client_addr] = upstream
        upstream.sendto(data)

    def _handle_upstream_response(self, data: bytes, client_addr: tuple[str, int]) -> None:
        src_ip, src_port = client_addr
        self._record_pcap(self.target_host, self.target_port, src_ip, src_port, data, direction="s2c")
        if self._transport is not None and not self._transport.is_closing():
            self._transport.sendto(data, client_addr)

    def _record_pcap(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        payload: bytes,
        *,
        direction: str = "c2s",
    ) -> None:
        if self.pcap_writer is not None:
            self.pcap_writer.record_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="udp",
                payload=payload,
            )
        if self.wire_log is not None:
            self.wire_log.append_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="udp",
                payload=payload,
                direction=direction,
                proxy_host=self.listen_host,
                proxy_port=self.bound_port,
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
                mode=self.mode,
            )
        if self.wire_log is not None:
            self.wire_log.append_denial(
                dst_ip=self.target_host,
                dst_port=self.target_port,
                protocol=protocol,
                reason=reason,
                opcode=opcode,
                mode=self.mode,
                proto="udp",
                proxy_host=self.listen_host,
                proxy_port=self.bound_port,
            )
