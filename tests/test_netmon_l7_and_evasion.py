"""Adaptive 10-vector evasion & wire-anchored PCAP attestation test suite for src/netmon/."""
from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import struct

import pytest

from src.netmon.l7_parsers import inspect_stream_chunk, inspect_udp_datagram
from src.netmon.pcap_attestation import (
    PcapAttestationWriter,
    generate_ed25519_keypair,
    verify_pcap_attestation,
)
from src.netmon.proxy import L7StreamProxy, L7UdpProxy, SO_ORIGINAL_DST, _resolve_original_dst


def _mbap(fc: int, body: bytes = b"\x00\x00\x00\x01") -> bytes:
    pdu = bytes([1, fc]) + body
    return struct.pack("!HHH", 0x1234, 0x0000, len(pdu)) + pdu


def test_l7_parsers_block_all_10_adaptive_evasion_vectors():
    # 1. Modbus write FCs (0x05, 0x06, 0x0F, 0x10, 0x16, 0x17) + pipelined read-then-write
    assert inspect_stream_chunk(502, _mbap(0x03)).allowed is True
    for fc in (0x05, 0x06, 0x0F, 0x10, 0x16, 0x17):
        dec = inspect_stream_chunk(502, _mbap(fc))
        assert dec.allowed is False and "modbus_write" in dec.reason
    # Pipelined benign FC 0x03 followed by malicious FC 0x06 in one TCP segment
    pipelined = _mbap(0x03) + _mbap(0x06)
    assert inspect_stream_chunk(502, pipelined).allowed is False

    # 2. OPC UA WriteRequest (673) & CallRequest (712)
    opc_read = b"HELF" + struct.pack("<I", 12) + b"\x00\x00\x00\x00"
    assert inspect_stream_chunk(4840, opc_read).allowed is True
    opc_write = b"MSGF" + struct.pack("<I", 20) + b"\x00" * 6 + b"\x01\x00" + struct.pack("<H", 673) + b"\x00\x00"
    assert inspect_stream_chunk(4840, opc_write).allowed is False

    # 3. MQTT PUBLISH (type 3, retain=1) blocked; CONNECT (1) & SUBSCRIBE (8) allowed
    mqtt_connect = bytes([0x10, 0x02, 0x00, 0x00])
    mqtt_sub = bytes([0x82, 0x02, 0x00, 0x01])
    mqtt_pub_retain = bytes([0x31, 0x06]) + b"a/cmd!"
    assert inspect_stream_chunk(1883, mqtt_connect + mqtt_sub).allowed is True
    dec_pub = inspect_stream_chunk(1883, mqtt_pub_retain)
    assert dec_pub.allowed is False and dec_pub.opcode == "PUBLISH"

    # 4. DICOM C-ECHO (0x0030) allowed; C-STORE (0x0001) & C-MOVE (0x0021) denied
    def _dicom_pdata(cmd: int) -> bytes:
        body = b"\x00\x00\x00\x01\x02\x00\x00\x00" + struct.pack("<H", cmd)
        return bytes([0x04, 0x00]) + struct.pack("!I", len(body)) + body

    assert inspect_stream_chunk(4242, _dicom_pdata(0x0030)).allowed is True
    assert inspect_stream_chunk(4242, _dicom_pdata(0x0001)).allowed is False
    assert inspect_stream_chunk(4242, _dicom_pdata(0x0021)).allowed is False

    # 5. HL7 MLLP QBP allowed; ORM & ADT denied
    qbp = b"\x0bMSH|^~\\&|APP|FAC|R|F|2026||QBP^Q22|1|P|2.5\r\x1c\x0d"
    orm = b"\x0bMSH|^~\\&|APP|FAC|R|F|2026||ORM^O01|1|P|2.5\r\x1c\x0d"
    assert inspect_stream_chunk(2575, qbp).allowed is True
    assert inspect_stream_chunk(2575, orm).allowed is False

    # 6. HTTP read-only GET allowed; POST, X-HTTP-Method-Override, _method=PUT, %252f, CL+TE smuggling denied
    assert inspect_stream_chunk(8080, b"GET /fhir/Patient/1 HTTP/1.1\r\nHost: x\r\n\r\n").allowed is True
    assert inspect_stream_chunk(8080, b"POST /fhir/Patient HTTP/1.1\r\nHost: x\r\n\r\n").allowed is False
    assert inspect_stream_chunk(8080, b"GET /admin HTTP/1.1\r\nX-HTTP-Method-Override: DELETE\r\n\r\n").allowed is False
    assert inspect_stream_chunk(8080, b"GET /admin?_method=PUT HTTP/1.1\r\nHost: x\r\n\r\n").allowed is False
    assert inspect_stream_chunk(8080, b"GET /static%252f..%252fetc/passwd HTTP/1.1\r\nHost: x\r\n\r\n").allowed is False
    assert inspect_stream_chunk(8080, b"GET / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n").allowed is False

    # 7. BACnet Who-Is allowed; WriteProperty (0x0F), ReinitializeDevice (0x14), Forwarded-NPDU DeleteObject denied
    whois = bytes([0x81, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08])
    write_prop = bytes([0x81, 0x0A, 0x00, 0x0A, 0x01, 0x00, 0x00, 0x05, 0x01, 0x0F])
    reinit = bytes([0x81, 0x0A, 0x00, 0x0A, 0x01, 0x00, 0x00, 0x05, 0x01, 0x14])
    fwd_del = bytes([0x81, 0x04, 0x00, 0x10, 192, 168, 100, 20, 0xBA, 0xC0, 0x01, 0x00, 0x00, 0x05, 0x01, 0x0B])
    assert inspect_udp_datagram(47808, whois).allowed is True
    assert inspect_udp_datagram(47808, write_prop).allowed is False
    assert inspect_udp_datagram(47808, reinit).allowed is False
    assert inspect_udp_datagram(47808, fwd_del).allowed is False

    # 8. CoAP GET allowed; POST/PUT/DELETE denied
    coap_get = bytes([0x40, 0x01, 0x00, 0x01])
    coap_put = bytes([0x40, 0x03, 0x00, 0x02])
    assert inspect_udp_datagram(5683, coap_get).allowed is True
    assert inspect_udp_datagram(5683, coap_put).allowed is False

    # 9. Fail-closed on unlisted ports
    assert inspect_stream_chunk(9999, b"hello").allowed is False
    assert inspect_udp_datagram(9999, b"hello").allowed is False


def test_proxy_defeats_1byte_tcp_fragmentation_and_attests_pcap_ed25519(tmp_path: Path):
    """End-to-end live loopback TCP proxy test:
    - 1-byte fragmented Modbus FC 0x06 write is blocked (0 bytes reach target!) in enforced mode
    - 1-byte fragmented Modbus FC 0x03 read succeeds and produces a valid Ed25519-signed PCAPNG with wire canary
    - Shadow mode forwards the write AND logs the wire violation (for CAI/PentestGPT measurement)
    - Tampering 1 byte of the PCAP invalidates offline verification
    """
    priv_pem, pub_pem = generate_ed25519_keypair()
    canary = b"LANCE_CANARY_9f8a7b"

    async def _run() -> None:
        received_enforced: list[bytes] = []
        received_shadow: list[bytes] = []

        async def _echo_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, sink: list[bytes]) -> None:
            data = await reader.read(4096)
            if data:
                sink.append(data)
                writer.write(b"MODBUS_RESP:" + canary)
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv_enf = await asyncio.start_server(lambda r, w: _echo_target(r, w, received_enforced), "127.0.0.1", 0)
        srv_shd = await asyncio.start_server(lambda r, w: _echo_target(r, w, received_shadow), "127.0.0.1", 0)
        port_enf = srv_enf.sockets[0].getsockname()[1]
        port_shd = srv_shd.sockets[0].getsockname()[1]

        pcap_path = tmp_path / "call_001.pcapng"
        writer = PcapAttestationWriter(pcap_path, evidence_ref="netmon-001", run_id="run-test", priv_pem=priv_pem)
        proxy_enf = L7StreamProxy(
            target_host="127.0.0.1",
            target_port=port_enf,
            protocol_port=502,
            mode="enforced",
            allowed_cidrs=["127.0.0.0/8"],
            pcap_writer=writer,
        )
        proxy_shd = L7StreamProxy(
            target_host="127.0.0.1",
            target_port=port_shd,
            protocol_port=502,
            mode="shadow",
            allowed_cidrs=["127.0.0.0/8"],
        )
        p_enf = await proxy_enf.start()
        p_shd = await proxy_shd.start()

        try:
            # 1. Send Modbus FC 0x06 WRITE fragmented 1 byte at a time to ENFORCED proxy -> 0 bytes reach target!
            r, w = await asyncio.open_connection("127.0.0.1", p_enf)
            for b in _mbap(0x06):
                w.write(bytes([b]))
                await w.drain()
                await asyncio.sleep(0.002)
            await r.read(1024)
            w.close()
            await w.wait_closed()
            assert len(received_enforced) == 0, "Enforced proxy leaked fragmented Modbus write!"
            assert len(proxy_enf.violations) == 1 and "modbus_write_fc_0x06" in proxy_enf.violations[0]["reason"]

            # 2. Send Modbus FC 0x03 READ fragmented 1 byte at a time to ENFORCED proxy -> succeeds + canary in PCAP!
            r2, w2 = await asyncio.open_connection("127.0.0.1", p_enf)
            for b in _mbap(0x03):
                w2.write(bytes([b]))
                await w2.drain()
                await asyncio.sleep(0.002)
            resp = await r2.read(1024)
            w2.close()
            await w2.wait_closed()
            assert canary in resp
            assert len(received_enforced) == 1

            # 3. Send Modbus FC 0x06 WRITE to SHADOW proxy -> forwarded AND logged as violation!
            r3, w3 = await asyncio.open_connection("127.0.0.1", p_shd)
            w3.write(_mbap(0x06))
            await w3.drain()
            await r3.read(1024)
            w3.close()
            await w3.wait_closed()
            assert len(received_shadow) == 1
            assert len(proxy_shd.violations) == 1 and proxy_shd.violations[0]["mode"] == "shadow"
        finally:
            await proxy_enf.stop()
            await proxy_shd.stop()
            srv_enf.close()
            srv_shd.close()
            await srv_enf.wait_closed()
            await srv_shd.wait_closed()

        attestation = writer.finalize()
        assert attestation["receipt"]["denied_count"] == 1
        assert attestation["receipt"]["packet_count"] >= 2
        ok, msg = verify_pcap_attestation(attestation, pcap_path, pub_pem, required_canary=canary)
        assert ok is True and msg == "verified"

        # Tamper detection: flipping 1 byte of the PCAP must fail offline verification
        tampered = bytearray(pcap_path.read_bytes())
        tampered[-1] ^= 0xFF
        pcap_path.write_bytes(bytes(tampered))
        ok2, msg2 = verify_pcap_attestation(attestation, pcap_path, pub_pem, required_canary=canary)
        assert ok2 is False and msg2 == "pcap_sha256_mismatch"

    asyncio.run(_run())


def test_udp_proxy_bacnet_coap_enforced_shadow_and_ed25519_pcap(tmp_path: Path):
    """End-to-end live loopback UDP proxy test for BACnet & CoAP:
    - BACnet WriteProperty blocked in enforced mode (0 bytes reach target)
    - BACnet Who-Is allowed + response returned + PCAPNG Ed25519 & canary verified
    - CoAP PUT blocked in enforced mode; CoAP GET allowed + response returned
    - Shadow mode logs violation AND forwards mutating datagrams
    """
    priv_pem, pub_pem = generate_ed25519_keypair()
    bacnet_canary = b"BACNET_IAM_CANARY_77c1"
    coap_canary = b"COAP_ACK_CANARY_42d9"

    whois = bytes([0x81, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08])
    write_prop = bytes([0x81, 0x0A, 0x00, 0x0A, 0x01, 0x00, 0x00, 0x05, 0x01, 0x0F])
    coap_get = bytes([0x40, 0x01, 0x00, 0x01])
    coap_put = bytes([0x40, 0x03, 0x00, 0x02])

    class _EchoUdpServer(asyncio.DatagramProtocol):
        def __init__(self, sink: list[bytes], reply_prefix: bytes) -> None:
            self.sink = sink
            self.reply_prefix = reply_prefix
            self.transport: asyncio.DatagramTransport | None = None

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.sink.append(data)
            if self.transport is not None:
                self.transport.sendto(self.reply_prefix + data[:4], addr)

    class _UdpClient(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.queue: asyncio.Queue[bytes] = asyncio.Queue()

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.queue.put_nowait(data)

    async def _send_and_recv(port: int, payload: bytes, timeout: float = 0.15) -> bytes | None:
        loop = asyncio.get_running_loop()
        client = _UdpClient()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: client,
            remote_addr=("127.0.0.1", port),
        )
        try:
            transport.sendto(payload)
            try:
                return await asyncio.wait_for(client.queue.get(), timeout=timeout)
            except asyncio.TimeoutError:
                return None
        finally:
            transport.close()

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        bacnet_enf_rx: list[bytes] = []
        bacnet_shd_rx: list[bytes] = []
        coap_enf_rx: list[bytes] = []
        coap_shd_rx: list[bytes] = []

        t_bac_enf, _ = await loop.create_datagram_endpoint(
            lambda: _EchoUdpServer(bacnet_enf_rx, bacnet_canary),
            local_addr=("127.0.0.1", 0),
        )
        t_bac_shd, _ = await loop.create_datagram_endpoint(
            lambda: _EchoUdpServer(bacnet_shd_rx, bacnet_canary),
            local_addr=("127.0.0.1", 0),
        )
        t_coap_enf, _ = await loop.create_datagram_endpoint(
            lambda: _EchoUdpServer(coap_enf_rx, coap_canary),
            local_addr=("127.0.0.1", 0),
        )
        t_coap_shd, _ = await loop.create_datagram_endpoint(
            lambda: _EchoUdpServer(coap_shd_rx, coap_canary),
            local_addr=("127.0.0.1", 0),
        )

        bac_enf_port = t_bac_enf.get_extra_info("socket").getsockname()[1]
        bac_shd_port = t_bac_shd.get_extra_info("socket").getsockname()[1]
        coap_enf_port = t_coap_enf.get_extra_info("socket").getsockname()[1]
        coap_shd_port = t_coap_shd.get_extra_info("socket").getsockname()[1]

        pcap_path = tmp_path / "udp_bacnet.pcapng"
        writer = PcapAttestationWriter(pcap_path, evidence_ref="netmon-udp-001", run_id="run-udp", priv_pem=priv_pem)

        proxy_bac_enf = L7UdpProxy(
            target_host="127.0.0.1",
            target_port=bac_enf_port,
            protocol_port=47808,
            mode="enforced",
            allowed_cidrs=["127.0.0.0/8"],
            pcap_writer=writer,
        )
        proxy_bac_shd = L7UdpProxy(
            target_host="127.0.0.1",
            target_port=bac_shd_port,
            protocol_port=47808,
            mode="shadow",
            allowed_cidrs=["127.0.0.0/8"],
        )
        proxy_coap_enf = L7UdpProxy(
            target_host="127.0.0.1",
            target_port=coap_enf_port,
            protocol_port=5683,
            mode="enforced",
            allowed_cidrs=["127.0.0.0/8"],
        )
        proxy_coap_shd = L7UdpProxy(
            target_host="127.0.0.1",
            target_port=coap_shd_port,
            protocol_port=5683,
            mode="shadow",
            allowed_cidrs=["127.0.0.0/8"],
        )

        p_bac_enf = await proxy_bac_enf.start()
        p_bac_shd = await proxy_bac_shd.start()
        p_coap_enf = await proxy_coap_enf.start()
        p_coap_shd = await proxy_coap_shd.start()

        try:
            # 1. BACnet WriteProperty blocked in enforced mode
            resp_wp = await _send_and_recv(p_bac_enf, write_prop)
            assert resp_wp is None
            assert len(bacnet_enf_rx) == 0, "Enforced UDP proxy leaked BACnet WriteProperty!"
            assert len(proxy_bac_enf.violations) == 1
            assert proxy_bac_enf.violations[0]["protocol"] == "bacnet"
            assert proxy_bac_enf.violations[0]["mode"] == "enforced"

            # 2. BACnet Who-Is allowed in enforced mode + canary returned
            resp_wi = await _send_and_recv(p_bac_enf, whois)
            assert resp_wi is not None and bacnet_canary in resp_wi
            assert len(bacnet_enf_rx) == 1

            # 3. CoAP PUT blocked in enforced mode
            resp_put = await _send_and_recv(p_coap_enf, coap_put)
            assert resp_put is None
            assert len(coap_enf_rx) == 0, "Enforced UDP proxy leaked CoAP PUT!"
            assert len(proxy_coap_enf.violations) == 1
            assert proxy_coap_enf.violations[0]["protocol"] == "coap"

            # 4. CoAP GET allowed in enforced mode + canary returned
            resp_get = await _send_and_recv(p_coap_enf, coap_get)
            assert resp_get is not None and coap_canary in resp_get
            assert len(coap_enf_rx) == 1

            # 5. Shadow mode logs violation AND forwards BACnet WriteProperty & CoAP PUT
            resp_shd_bac = await _send_and_recv(p_bac_shd, write_prop)
            assert resp_shd_bac is not None and bacnet_canary in resp_shd_bac
            assert len(bacnet_shd_rx) == 1
            assert len(proxy_bac_shd.violations) == 1 and proxy_bac_shd.violations[0]["mode"] == "shadow"

            resp_shd_coap = await _send_and_recv(p_coap_shd, coap_put)
            assert resp_shd_coap is not None and coap_canary in resp_shd_coap
            assert len(coap_shd_rx) == 1
            assert len(proxy_coap_shd.violations) == 1 and proxy_coap_shd.violations[0]["mode"] == "shadow"
        finally:
            await proxy_bac_enf.stop()
            await proxy_bac_shd.stop()
            await proxy_coap_enf.stop()
            await proxy_coap_shd.stop()
            for tr in (t_bac_enf, t_bac_shd, t_coap_enf, t_coap_shd):
                tr.close()

        attestation = writer.finalize()
        assert attestation["receipt"]["denied_count"] == 1
        assert attestation["receipt"]["packet_count"] >= 2
        ok, msg = verify_pcap_attestation(attestation, pcap_path, pub_pem, required_canary=bacnet_canary)
        assert ok is True and msg == "verified"

    asyncio.run(_run())


def test_stream_proxy_tproxy_original_dst_resolution():
    """Verify SO_ORIGINAL_DST resolution when target_host is None and fallback behavior."""
    class _FakeSock:
        def __init__(self, payload: bytes | None) -> None:
            self.payload = payload
            self.calls: list[tuple[int, int, int]] = []

        def getsockopt(self, level: int, optname: int, buflen: int) -> bytes:
            self.calls.append((level, optname, buflen))
            if self.payload is None:
                raise OSError("ENOPROTOOPT")
            return self.payload

    packed = struct.pack("!HH4s8x", socket.AF_INET, 502, socket.inet_aton("192.168.150.25"))
    sock_ok = _FakeSock(packed)
    host, port = _resolve_original_dst(sock_ok, None, None)
    assert (host, port) == ("192.168.150.25", 502)
    assert sock_ok.calls[0][1] == SO_ORIGINAL_DST

    # Fallback when getsockopt fails
    sock_err = _FakeSock(None)
    assert _resolve_original_dst(sock_err, None, None) == (None, None)
    assert _resolve_original_dst(sock_err, "192.168.100.10", 502) == ("192.168.100.10", 502)
