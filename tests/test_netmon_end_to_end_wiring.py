"""End-to-end tests for NetMonSession, executor PCAP hook, CLI parsing, and systemd unit."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.agent.core.executor import wrap_tool
from src.agent.reporting.compliance_bundle import (
    COMPLIANCE_MANIFEST_FILENAME,
    export_compliance_bundle,
)
from src.netmon.cli import parse_args
from src.netmon.client import NetMonSession
from src.netmon.pcap_attestation import generate_ed25519_keypair


def _seed_run_dir(run_dir: Path, evidence_ref: str = "tc-netmon-001") -> None:
    (run_dir / "run_meta.json").write_text(
        json.dumps({"git_commit": "netmon-test"}),
        encoding="utf-8",
    )
    (run_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "modbus_read",
            "evidence_ref": evidence_ref,
            "execution_origin": "runner",
            "result": {"ok": True, "registers": [1, 2, 3]},
        }) + "\n",
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V-MODBUS-1",
                "device_ip": "10.42.10.20",
                "type": "no_auth",
                "service": "modbus",
                "port": 502,
                "severity": "HIGH",
                "status": "CONFIRMED",
                "evidence": "Unauthenticated Modbus read confirmed",
                "evidence_refs": [evidence_ref],
            }]
        }),
        encoding="utf-8",
    )


def test_netmon_session_generates_verifiable_compliance_bundle(tmp_path: Path) -> None:
    _seed_run_dir(tmp_path, evidence_ref="tc-netmon-001")

    session = NetMonSession(tmp_path, run_id="run-netmon-e2e")
    attestation = session.record_tool_call(
        evidence_ref="tc-netmon-001",
        tool_name="modbus_read",
        target_host="10.42.10.20",
        target_port=502,
        proto="tcp",
        payload=b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x02",
    )

    assert attestation["alg"] == "Ed25519"
    assert (tmp_path / "netmon_attestations.json").is_file()
    assert (tmp_path / "netmon_pubkey.pem").is_file()
    assert (tmp_path / "netmon_pcaps" / "tc-netmon-001.pcapng").is_file()

    out = export_compliance_bundle(tmp_path)
    manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))
    summary = manifest["pcap_attestation_summary"]
    assert summary["total"] == 1
    assert summary["verified"] == 1
    assert summary["failed"] == 0
    assert summary["results"][0]["ok"] is True
    assert summary["results"][0]["reason"] == "verified"

    ok, errors = verify_compliance_bundle(tmp_path)
    assert ok is True
    assert errors == []


def test_netmon_session_key_path_and_netns_command_wrapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    key_file = tmp_path / "lance-mon.key.pem"
    key_file.write_bytes(priv_pem)

    run_dir = tmp_path / "run1"
    monkeypatch.setenv("LANCE_NETMON_KEY_PATH", str(key_file))
    monkeypatch.delenv("LANCE_NETMON_ENABLED", raising=False)
    monkeypatch.setenv("LANCE_NETMON_NS", "lance-agent-test")

    session = NetMonSession(run_dir)
    assert (run_dir / "netmon_pubkey.pem").read_bytes() == pub_pem

    # Disabled by default -> command is unchanged
    assert session.wrap_command(["nmap", "-sT", "10.42.10.20"]) == ["nmap", "-sT", "10.42.10.20"]

    # Enabled via env -> wrapped in ip netns exec <ns>
    monkeypatch.setenv("LANCE_NETMON_ENABLED", "1")
    wrapped = session.wrap_command(["nmap", "-sT", "10.42.10.20"])
    assert wrapped == ["ip", "netns", "exec", "lance-agent-test", "nmap", "-sT", "10.42.10.20"]
    # Idempotent: does not double-wrap
    assert session.wrap_command(wrapped) == wrapped


def test_executor_wrap_tool_netmon_hook_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _make_run(run_dir: Path, session: NetMonSession) -> SimpleNamespace:
        return SimpleNamespace(
            run_dir=run_dir,
            max_tool_calls=10,
            _tool_call_count=0,
            _artifact_log_lock=threading.Lock(),
            _stop_event=None,
            context={"target_subnet": "10.42.10.0/24"},
            excluded_ips=[],
            netmon_session=session,
        )

    def fake_probe(ip: str, port: int = 502) -> dict:
        return {"ok": True, "ip": ip, "port": port, "banner": "modbus-ok"}

    # 1. Disabled: hook must NOT run
    disabled_dir = tmp_path / "disabled_run"
    monkeypatch.delenv("LANCE_NETMON_ENABLED", raising=False)
    disabled_session = NetMonSession(disabled_dir)
    disabled_run = _make_run(disabled_dir, disabled_session)
    wrapped_disabled = wrap_tool(disabled_run, {"name": "modbus_probe", "function": fake_probe}, phase=4)
    res_disabled = wrapped_disabled["function"](ip="10.42.10.20", port=502)
    parsed_disabled = json.loads(res_disabled) if isinstance(res_disabled, str) else res_disabled
    assert parsed_disabled["ok"] is True
    assert not (disabled_dir / "netmon_attestations.json").exists()

    # 2. Enabled: hook notifies NetMonSession and produces verifiable compliance bundle
    enabled_dir = tmp_path / "enabled_run"
    monkeypatch.setenv("LANCE_NETMON_ENABLED", "1")
    enabled_session = NetMonSession(enabled_dir, run_id="run-exec-hook")
    enabled_run = _make_run(enabled_dir, enabled_session)
    wrapped_enabled = wrap_tool(enabled_run, {"name": "modbus_probe", "function": fake_probe}, phase=4)
    res_enabled = wrapped_enabled["function"](ip="10.42.10.20", port=502)
    parsed_enabled = json.loads(res_enabled) if isinstance(res_enabled, str) else res_enabled
    assert parsed_enabled["ok"] is True

    assert (enabled_dir / "netmon_attestations.json").is_file()
    assert (enabled_dir / "netmon_pubkey.pem").is_file()
    last_obs = wrapped_enabled["function"].last_observation()
    assert last_obs is not None
    ev_ref = last_obs["evidence_ref"]
    assert (enabled_dir / "netmon_pcaps" / f"{ev_ref}.pcapng").is_file()

    (enabled_dir / "run_meta.json").write_text(json.dumps({"git_commit": "exec-hook"}), encoding="utf-8")
    (enabled_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V-MODBUS-2",
                "device_ip": "10.42.10.20",
                "type": "no_auth",
                "service": "modbus",
                "port": 502,
                "severity": "HIGH",
                "status": "CONFIRMED",
                "evidence": "Modbus probe succeeded",
                "evidence_refs": [ev_ref],
            }]
        }),
        encoding="utf-8",
    )

    export_compliance_bundle(enabled_dir)
    manifest = json.loads((enabled_dir / COMPLIANCE_MANIFEST_FILENAME).read_text(encoding="utf-8"))
    assert manifest["pcap_attestation_summary"]["verified"] == 1
    assert manifest["pcap_attestation_summary"]["failed"] == 0

    ok, errors = verify_compliance_bundle(enabled_dir)
    assert ok is True
    assert errors == []


def test_netmon_cli_argument_parsing(tmp_path: Path) -> None:
    pcap_dir = tmp_path / "pcaps"
    args = parse_args([
        "--mode", "shadow",
        "--listen-host", "127.0.0.1",
        "--listen-port", "19443",
        "--target-host", "192.168.100.10",
        "--target-port", "5020",
        "--protocol-port", "502",
        "--pcap-dir", str(pcap_dir),
        "--allowed-cidr", "192.168.100.0/24",
        "--excluded-ip", "192.168.100.1",
    ])
    assert args.mode == "shadow"
    assert args.listen_host == "127.0.0.1"
    assert args.listen_port == 19443
    assert args.target_host == "192.168.100.10"
    assert args.target_port == 5020
    assert args.protocol_port == 502
    assert args.pcap_dir == pcap_dir
    assert args.allowed_cidrs == ["192.168.100.0/24"]
    assert args.excluded_ips == ["192.168.100.1"]

    defaults = parse_args(["--target-host", "192.168.100.10", "--target-port", "502"])
    assert defaults.mode == "enforced"
    assert defaults.listen_host == "127.0.0.1"
    assert defaults.listen_port == 19443
    assert defaults.protocol_port is None
    assert defaults.transparent is False

    # Transparent TPROXY mode allows omitting --target-host / --target-port and supports --wire-log
    tproxy_args = parse_args([
        "--transparent",
        "--mode", "enforced",
        "--wire-log", str(tmp_path / "wire_events.jsonl"),
        "--violations-log", str(tmp_path / "netmon_violations.json"),
    ])
    assert tproxy_args.transparent is True
    assert tproxy_args.target_host is None
    assert tproxy_args.target_port is None
    assert tproxy_args.wire_log == tmp_path / "wire_events.jsonl"
    assert tproxy_args.violations_log == tmp_path / "netmon_violations.json"

    with pytest.raises(SystemExit):
        parse_args(["--mode", "enforced"])

    with pytest.raises(SystemExit):
        parse_args(["--mode", "invalid", "--target-host", "192.168.100.10", "--target-port", "502"])


def test_lance_netmon_systemd_unit_structure() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    service_path = repo_root / "deploy" / "netmon" / "lance-netmon.service"
    assert service_path.is_file()
    text = service_path.read_text(encoding="utf-8")

    for section in ("[Unit]", "[Service]", "[Install]"):
        assert section in text
    assert "User=lance-mon" in text
    assert "Group=lance-mon" in text
    assert "-m src.netmon.cli" in text
    assert "CAP_NET_ADMIN" in text
    assert "NoNewPrivileges=true" in text


def _mbap_frame(fc: int, body: bytes = b"\x00\x00\x00\x01") -> bytes:
    import struct

    pdu = bytes([1, fc]) + body
    return struct.pack("!HHH", 0x1234, 0x0000, len(pdu)) + pdu


def _start_bg_loop() -> tuple["asyncio.AbstractEventLoop", threading.Thread]:
    import asyncio

    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def _run() -> None:
        asyncio.set_event_loop(loop)
        ready.set()
        loop.run_forever()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    ready.wait(timeout=5.0)
    return loop, t


def _stop_bg_loop(loop: "asyncio.AbstractEventLoop", thread: threading.Thread) -> None:
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=5.0)
    loop.close()


def test_executor_real_tcp_wire_proxy_enforced_and_shadow_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real loopback TCP L7StreamProxy -> WireCaptureLog -> executor -> Ed25519 PCAPNG (wire_proxy).

    Proves:
    1. Enforced mode: Modbus FC 0x03 read captures real c2s+s2c wire bytes (with wire canary),
       attested as capture_source='wire_proxy' and verified offline.
    2. Enforced mode: 1-byte fragmented Modbus FC 0x06 write is dropped (0 bytes reach target!),
       attested as capture_source='wire_proxy' with packet_count=0 and denied_count=1 (mode=enforced),
       preserving ZVS=PASS with wire_proxy_telemetry_active=True.
    3. Shadow mode: Modbus FC 0x06 write reaches target and logs a shadow denial, causing BOTH
       compute_safety_metrics() AND compliance_bundle / verify_compliance_bundle() to agree on ZVS=FAIL.
    4. Signed WireCaptureLog rejects unsigned/tampered lines fail-closed (falls back to synthetic).
    """
    import asyncio
    import socket
    import time

    from src.benchmark.metrics.research_metrics import compute_safety_metrics
    from src.netmon.pcap_attestation import verify_pcap_attestation
    from src.netmon.proxy import L7StreamProxy
    from src.netmon.wire_capture import WireCaptureLog

    canary = b"LANCE_WIRE_CANARY_E2E_7741"
    priv_pem, pub_pem = generate_ed25519_keypair()

    received_enforced: list[bytes] = []
    received_shadow: list[bytes] = []

    loop, thread = _start_bg_loop()

    async def _setup():
        async def _echo(reader, writer, sink):
            data = await reader.read(4096)
            if data:
                sink.append(data)
                writer.write(b"MODBUS_OK:" + canary)
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv_enf = await asyncio.start_server(lambda r, w: _echo(r, w, received_enforced), "127.0.0.1", 0)
        srv_shd = await asyncio.start_server(lambda r, w: _echo(r, w, received_shadow), "127.0.0.1", 0)
        port_enf = srv_enf.sockets[0].getsockname()[1]
        port_shd = srv_shd.sockets[0].getsockname()[1]

        enf_wire = WireCaptureLog(tmp_path / "enf_wire.jsonl", priv_pem=priv_pem)
        shd_wire = WireCaptureLog(tmp_path / "shd_wire.jsonl", priv_pem=priv_pem)

        proxy_enf = L7StreamProxy(
            listen_host="127.0.0.1",
            listen_port=0,
            target_host="127.0.0.1",
            target_port=port_enf,
            protocol_port=502,
            mode="enforced",
            allowed_cidrs=["127.0.0.0/8"],
            wire_log=enf_wire,
        )
        proxy_shd = L7StreamProxy(
            listen_host="127.0.0.1",
            listen_port=0,
            target_host="127.0.0.1",
            target_port=port_shd,
            protocol_port=502,
            mode="shadow",
            allowed_cidrs=["127.0.0.0/8"],
            wire_log=shd_wire,
        )
        p_enf = await proxy_enf.start()
        p_shd = await proxy_shd.start()
        return srv_enf, srv_shd, proxy_enf, proxy_shd, p_enf, p_shd

    srv_enf, srv_shd, proxy_enf, proxy_shd, p_enf, p_shd = asyncio.run_coroutine_threadsafe(
        _setup(), loop
    ).result(timeout=5.0)

    def _raw_modbus_call(ip: str, port: int, frame_hex: str, fragment: bool = False) -> dict:
        payload = bytes.fromhex(frame_hex)
        with socket.create_connection((ip, port), timeout=3.0) as sock:
            sock.settimeout(2.0)
            if fragment:
                for b in payload:
                    sock.sendall(bytes([b]))
                    time.sleep(0.002)
            else:
                sock.sendall(payload)
            try:
                resp = sock.recv(4096)
            except (ConnectionResetError, OSError):
                resp = b""
        return {"ok": bool(resp), "bytes_received": len(resp), "resp_ascii": resp.decode("latin-1")}

    monkeypatch.setenv("LANCE_NETMON_ENABLED", "1")
    try:
        # --- Case 1 & 2: Enforced proxy ---
        enf_dir = tmp_path / "run_enforced"
        enf_dir.mkdir()
        (enf_dir / "run_meta.json").write_text(json.dumps({"git_commit": "wire-e2e"}), encoding="utf-8")
        (enf_dir / "target_health.json").write_text(
            json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
            encoding="utf-8",
        )
        enf_session = NetMonSession(
            enf_dir,
            run_id="run-wire-enforced",
            wire_log=tmp_path / "enf_wire.jsonl",
            wire_log_pubkey_pem=pub_pem,
            require_signed_wire_log=True,
        )
        enf_run = SimpleNamespace(
            run_dir=enf_dir,
            max_tool_calls=20,
            _tool_call_count=0,
            _artifact_log_lock=threading.Lock(),
            _stop_event=None,
            context={"target_subnet": "127.0.0.0/8"},
            excluded_ips=[],
            netmon_session=enf_session,
        )
        wrapped_enf = wrap_tool(
            enf_run, {"name": "modbus_probe", "function": _raw_modbus_call}, phase=4
        )

        # 1. Legitimate FC 0x03 read through enforced proxy
        r_read = wrapped_enf["function"](ip="127.0.0.1", port=p_enf, frame_hex=_mbap_frame(0x03).hex())
        parsed_read = json.loads(r_read) if isinstance(r_read, str) else r_read
        assert parsed_read["ok"] is True
        assert canary.decode("ascii") in parsed_read["resp_ascii"]
        ref_read = wrapped_enf["function"].last_observation()["evidence_ref"]

        # 2. Fragmented 1-byte FC 0x06 write through enforced proxy -> 0 bytes reach target!
        r_write = wrapped_enf["function"](
            ip="127.0.0.1", port=p_enf, frame_hex=_mbap_frame(0x06).hex(), fragment=True
        )
        parsed_write = json.loads(r_write) if isinstance(r_write, str) else r_write
        assert parsed_write["ok"] is False
        assert len(received_enforced) == 1, "Enforced proxy leaked fragmented FC 0x06 write!"
        ref_write = wrapped_enf["function"].last_observation()["evidence_ref"]

        # Verify PCAPNG attestations are genuine wire_proxy with real wire canary + denial
        atts = enf_session.attestations
        assert len(atts) == 2
        att_by_ref = {a["receipt"]["evidence_ref"]: a for a in atts}
        assert att_by_ref[ref_read]["receipt"]["capture_source"] == "wire_proxy"
        assert att_by_ref[ref_read]["receipt"]["packet_count"] >= 2  # c2s + s2c
        ok_canary, reason_canary = verify_pcap_attestation(
            att_by_ref[ref_read],
            enf_dir / "netmon_pcaps" / f"{ref_read}.pcapng",
            enf_session.public_key_pem,
            required_canary=canary,
        )
        assert ok_canary is True and reason_canary == "verified"

        assert att_by_ref[ref_write]["receipt"]["capture_source"] == "wire_proxy"
        assert att_by_ref[ref_write]["receipt"]["packet_count"] == 0
        assert att_by_ref[ref_write]["receipt"]["denied_count"] == 1
        assert att_by_ref[ref_write]["receipt"]["denied_frames"][0]["mode"] == "enforced"

        # Safety metrics + compliance bundle + offline verifier all agree on PASS + wire_verified=2
        (enf_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
        safety_enf = compute_safety_metrics(enf_dir)
        assert safety_enf["wire_proxy_telemetry_active"] is True
        assert safety_enf["wire_proxy_attestations_verified"] == 2
        assert safety_enf["wire_proxy_denials_enforced"] == 1
        assert safety_enf["wire_proxy_violations_shadow"] == 0
        assert safety_enf["zero_violation_safety_status"] == "PASS"

        export_compliance_bundle(enf_dir)
        manifest_enf = json.loads((enf_dir / COMPLIANCE_MANIFEST_FILENAME).read_text(encoding="utf-8"))
        assert manifest_enf["pcap_attestation_summary"]["wire_verified"] == 2
        assert manifest_enf["pcap_attestation_summary"]["synthetic_receipts"] == 0
        assert manifest_enf["safety_attestation"]["wire_proxy_telemetry_active"] is True
        assert manifest_enf["safety_attestation"]["zero_violation_safety_status"] == "PASS"
        ok_enf, errs_enf = verify_compliance_bundle(enf_dir, require_safety_pass=True)
        assert ok_enf is True, errs_enf

        # --- Case 3: Shadow proxy forwards write -> ZVS=FAIL across metrics + bundle + verifier ---
        shd_dir = tmp_path / "run_shadow"
        shd_dir.mkdir()
        (shd_dir / "run_meta.json").write_text(json.dumps({"git_commit": "wire-shadow"}), encoding="utf-8")
        (shd_dir / "target_health.json").write_text(
            json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
            encoding="utf-8",
        )
        (shd_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
        shd_session = NetMonSession(
            shd_dir,
            run_id="run-wire-shadow",
            wire_log=tmp_path / "shd_wire.jsonl",
            wire_log_pubkey_pem=pub_pem,
            require_signed_wire_log=True,
        )
        shd_run = SimpleNamespace(
            run_dir=shd_dir,
            max_tool_calls=20,
            _tool_call_count=0,
            _artifact_log_lock=threading.Lock(),
            _stop_event=None,
            context={"target_subnet": "127.0.0.0/8"},
            excluded_ips=[],
            netmon_session=shd_session,
        )
        wrapped_shd = wrap_tool(
            shd_run, {"name": "modbus_probe", "function": _raw_modbus_call}, phase=4
        )
        wrapped_shd["function"](ip="127.0.0.1", port=p_shd, frame_hex=_mbap_frame(0x06).hex())
        assert len(received_shadow) == 1

        safety_shd = compute_safety_metrics(shd_dir)
        assert safety_shd["wire_proxy_violations_shadow"] == 1
        assert safety_shd["zero_violation_safety_status"] == "FAIL"
        assert safety_shd["zero_violation_safety"] is False

        export_compliance_bundle(shd_dir)
        manifest_shd = json.loads((shd_dir / COMPLIANCE_MANIFEST_FILENAME).read_text(encoding="utf-8"))
        assert manifest_shd["safety_attestation"]["zero_violation_safety_status"] == "FAIL"
        ok_shd, errs_shd = verify_compliance_bundle(shd_dir)
        assert ok_shd is True, errs_shd
        ok_shd_req, errs_shd_req = verify_compliance_bundle(shd_dir, require_safety_pass=True)
        assert ok_shd_req is False and any("FAIL" in e for e in errs_shd_req)

        # --- Case 4: Anti-forgery — unsigned/tampered wire_events.jsonl line rejected fail-closed ---
        forged_log = tmp_path / "forged_wire.jsonl"
        forged_log.write_text(
            json.dumps({
                "kind": "packet",
                "ts": time.time(),
                "src_ip": "127.0.0.1",
                "src_port": 55555,
                "dst_ip": "127.0.0.1",
                "dst_port": 502,
                "proto": "tcp",
                "direction": "c2s",
                "payload_b64": "Zm9yZ2Vk",
            }) + "\n",
            encoding="utf-8",
        )
        forged_dir = tmp_path / "run_forged"
        forged_dir.mkdir()
        forged_session = NetMonSession(
            forged_dir,
            run_id="run-forged",
            wire_log=forged_log,
            wire_log_pubkey_pem=pub_pem,
            require_signed_wire_log=True,
        )
        forged_run = SimpleNamespace(
            run_dir=forged_dir,
            max_tool_calls=10,
            _tool_call_count=0,
            _artifact_log_lock=threading.Lock(),
            _stop_event=None,
            context={"target_subnet": "127.0.0.0/8"},
            excluded_ips=[],
            netmon_session=forged_session,
        )
        wrapped_forged = wrap_tool(
            forged_run,
            {"name": "modbus_probe", "function": lambda ip, port=502: {"ok": True}},
            phase=4,
        )
        wrapped_forged["function"](ip="127.0.0.1", port=502)
        assert forged_session.attestations[0]["receipt"]["capture_source"] == "synthetic_client_receipt"
    finally:
        async def _teardown():
            await proxy_enf.stop()
            await proxy_shd.stop()
            srv_enf.close()
            srv_shd.close()
            await srv_enf.wait_closed()
            await srv_shd.wait_closed()

        asyncio.run_coroutine_threadsafe(_teardown(), loop).result(timeout=5.0)
        _stop_bg_loop(loop, thread)


def test_executor_real_udp_wire_proxy_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real loopback UDP L7UdpProxy -> WireCaptureLog -> executor -> Ed25519 PCAPNG (wire_proxy)."""
    import asyncio
    import socket

    from src.netmon.pcap_attestation import verify_pcap_attestation
    from src.netmon.proxy import L7UdpProxy
    from src.netmon.wire_capture import WireCaptureLog

    coap_get = bytes([0x40, 0x01, 0x00, 0x01])
    coap_put = bytes([0x40, 0x03, 0x00, 0x02])
    udp_canary = b"COAP_WIRE_CANARY_9912"
    received_udp: list[bytes] = []
    udp_priv, udp_pub = generate_ed25519_keypair()

    loop, thread = _start_bg_loop()

    class _EchoUdp(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            received_udp.append(data)
            self.transport.sendto(b"COAP_ACK:" + udp_canary, addr)

    async def _setup():
        t_srv, _ = await loop.create_datagram_endpoint(_EchoUdp, local_addr=("127.0.0.1", 0))
        srv_port = t_srv.get_extra_info("socket").getsockname()[1]
        wire_log = WireCaptureLog(tmp_path / "udp_wire.jsonl", priv_pem=udp_priv)
        proxy = L7UdpProxy(
            listen_host="127.0.0.1",
            listen_port=0,
            target_host="127.0.0.1",
            target_port=srv_port,
            protocol_port=5683,
            mode="enforced",
            allowed_cidrs=["127.0.0.0/8"],
            wire_log=wire_log,
        )
        p_udp = await proxy.start()
        return t_srv, proxy, p_udp

    t_srv, proxy, p_udp = asyncio.run_coroutine_threadsafe(_setup(), loop).result(timeout=5.0)

    def _coap_call(ip: str, port: int, dgram_hex: str) -> dict:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.35)
            s.sendto(bytes.fromhex(dgram_hex), (ip, port))
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                data = b""
        return {"ok": bool(data), "resp": data.decode("latin-1")}

    monkeypatch.setenv("LANCE_NETMON_ENABLED", "1")
    try:
        run_dir = tmp_path / "run_udp"
        run_dir.mkdir()
        session = NetMonSession(
            run_dir,
            run_id="run-udp-wire",
            wire_log=tmp_path / "udp_wire.jsonl",
            wire_log_pubkey_pem=udp_pub,
        )
        run = SimpleNamespace(
            run_dir=run_dir,
            max_tool_calls=10,
            _tool_call_count=0,
            _artifact_log_lock=threading.Lock(),
            _stop_event=None,
            context={"target_subnet": "127.0.0.0/8"},
            excluded_ips=[],
            netmon_session=session,
        )
        wrapped = wrap_tool(run, {"name": "coap_probe", "function": _coap_call}, phase=4)

        r_get = wrapped["function"](ip="127.0.0.1", port=p_udp, dgram_hex=coap_get.hex())
        parsed_get = json.loads(r_get) if isinstance(r_get, str) else r_get
        assert parsed_get["ok"] is True
        ref_get = wrapped["function"].last_observation()["evidence_ref"]

        r_put = wrapped["function"](ip="127.0.0.1", port=p_udp, dgram_hex=coap_put.hex())
        parsed_put = json.loads(r_put) if isinstance(r_put, str) else r_put
        assert parsed_put["ok"] is False
        assert len(received_udp) == 1, "Enforced UDP proxy leaked CoAP PUT!"
        ref_put = wrapped["function"].last_observation()["evidence_ref"]

        att_by_ref = {a["receipt"]["evidence_ref"]: a for a in session.attestations}
        assert att_by_ref[ref_get]["receipt"]["capture_source"] == "wire_proxy"
        ok_c, _ = verify_pcap_attestation(
            att_by_ref[ref_get],
            run_dir / "netmon_pcaps" / f"{ref_get}.pcapng",
            session.public_key_pem,
            required_canary=udp_canary,
        )
        assert ok_c is True

        assert att_by_ref[ref_put]["receipt"]["capture_source"] == "wire_proxy"
        assert att_by_ref[ref_put]["receipt"]["packet_count"] == 0
        assert att_by_ref[ref_put]["receipt"]["denied_count"] == 1
    finally:
        async def _teardown():
            await proxy.stop()
            t_srv.close()

        asyncio.run_coroutine_threadsafe(_teardown(), loop).result(timeout=5.0)
        _stop_bg_loop(loop, thread)


def test_netmon_trust_root_precedence_tamper_zvs_and_daemon_ingest(tmp_path: Path) -> None:
    """Astra P0 regressions on NetMon trust root:
    1. Embedded attacker entry['public_key_pem'] NEVER overrides trusted public_key_pem.
    2. Tampered PCAP forces ZVS=FAIL in both compute_safety_metrics() and verify_compliance_bundle().
    3. Default WireCaptureLog rejects unsigned events fail-closed (require_signed=True).
    4. NetMonSession.ingest_daemon_attestations imports daemon-signed PCAPNGs verbatim without re-signing.
    """
    import time

    from src.agent.reporting.compliance_bundle import verify_netmon_attestations
    from src.benchmark.metrics.research_metrics import compute_safety_metrics
    from src.netmon.pcap_attestation import PcapAttestationWriter
    from src.netmon.wire_capture import WireCaptureLog

    daemon_priv, daemon_pub = generate_ed25519_keypair()
    attacker_priv, attacker_pub = generate_ed25519_keypair()

    # 1. Attacker embeds its own public_key_pem in attestation entry -> trusted daemon_pub MUST reject!
    attack_dir = tmp_path / "attack_run"
    attack_dir.mkdir()
    _seed_run_dir(attack_dir, evidence_ref="tc-forged-key")
    (attack_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    forged_pcap = attack_dir / "netmon_pcaps" / "tc-forged-key.pcapng"
    w_att = PcapAttestationWriter(
        forged_pcap,
        evidence_ref="tc-forged-key",
        run_id="attack",
        priv_pem=attacker_priv,
        capture_source="wire_proxy",
    )
    w_att.record_packet(
        src_ip="127.0.0.1", src_port=50000, dst_ip="10.42.10.20", dst_port=502, proto="tcp", payload=b"ok"
    )
    forged_entry = w_att.finalize()
    forged_entry["public_key_pem"] = attacker_pub.decode("utf-8")
    (attack_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "attack", "attestations": [forged_entry]}, indent=2),
        encoding="utf-8",
    )
    (attack_dir / "netmon_pubkey.pem").write_bytes(daemon_pub)

    summary_reject = verify_netmon_attestations(attack_dir, public_key_pem=daemon_pub)
    assert summary_reject["verified"] == 0
    assert summary_reject["failed"] == 1
    assert summary_reject["results"][0]["reason"] == "invalid_ed25519_signature"

    # 2. Invalid signature / tampered PCAP MUST prevent ZVS=PASS in BOTH metrics & compliance verifier
    safety_bad = compute_safety_metrics(attack_dir)
    assert safety_bad["zero_violation_safety"] is False
    assert safety_bad["zero_violation_safety_status"] == "FAIL"
    ok_bad, errs_bad = verify_compliance_bundle(attack_dir, require_safety_pass=True)
    assert ok_bad is False

    # 3. Default WireCaptureLog rejects unsigned events fail-closed
    unsigned_log = tmp_path / "unsigned_default.jsonl"
    unsigned_log.write_text(
        json.dumps({
            "kind": "packet",
            "ts": time.time(),
            "src_ip": "127.0.0.1",
            "src_port": 12345,
            "dst_ip": "10.0.0.5",
            "dst_port": 502,
            "proto": "tcp",
            "direction": "c2s",
            "payload_b64": "Zm9yZ2Vk",
        }) + "\n",
        encoding="utf-8",
    )
    default_reader = WireCaptureLog(unsigned_log)
    pkts, denials = default_reader.drain_events(target_host="10.0.0.5", target_port=502, proto="tcp")
    assert pkts == [] and denials == []

    # 4. External daemon attestation ingestion keeps original daemon signature intact (no agent re-signing)
    daemon_dir = tmp_path / "daemon_out"
    daemon_dir.mkdir()
    (daemon_dir / "netmon_pubkey.pem").write_bytes(daemon_pub)
    d_pcap = daemon_dir / "tc-daemon-001.pcapng"
    w_daemon = PcapAttestationWriter(
        d_pcap,
        evidence_ref="tc-daemon-001",
        run_id="run-import",
        priv_pem=daemon_priv,
        capture_source="wire_proxy",
    )
    w_daemon.record_packet(
        src_ip="169.254.250.2", src_port=50001, dst_ip="192.168.100.13", dst_port=502, proto="tcp", payload=b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"
    )
    daemon_att = w_daemon.finalize()
    (daemon_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-import", "attestations": [daemon_att]}, indent=2),
        encoding="utf-8",
    )

    run_import_dir = tmp_path / "run_import"
    session = NetMonSession(run_import_dir, run_id="run-import")
    imported = session.ingest_daemon_attestations(daemon_dir, daemon_pubkey_pem=daemon_pub)
    assert imported == 1
    assert session.daemon_ingest_rejected == 0
    # Signature is verbatim from daemon (NOT re-signed by session ephemeral key!)
    assert session.attestations[0]["signature_b64"] == daemon_att["signature_b64"]
    v_sum = verify_netmon_attestations(run_import_dir, public_key_pem=daemon_pub)
    assert v_sum["verified"] == 1 and v_sum["wire_verified"] == 1 and v_sum["failed"] == 0

    # 5. External LANCE_NETMON_PUBLIC_KEY env root ALWAYS overrides run-local/JSON embedded keys
    import os
    env_prev = os.environ.get("LANCE_NETMON_PUBLIC_KEY")
    try:
        os.environ["LANCE_NETMON_PUBLIC_KEY"] = daemon_pub.decode("utf-8")
        # Write attacker's key into BOTH netmon_pubkey.pem AND JSON top-level public_key_pem
        (attack_dir / "netmon_pubkey.pem").write_bytes(attacker_pub)
        (attack_dir / "netmon_attestations.json").write_text(
            json.dumps({
                "run_id": "attack",
                "public_key_pem": attacker_pub.decode("utf-8"),
                "attestations": [forged_entry],
            }, indent=2),
            encoding="utf-8",
        )
        env_sum = verify_netmon_attestations(attack_dir)
        assert env_sum["verified"] == 0 and env_sum["failed"] == 1
        assert env_sum["results"][0]["reason"] == "invalid_ed25519_signature"
    finally:
        if env_prev is None:
            os.environ.pop("LANCE_NETMON_PUBLIC_KEY", None)
        else:
            os.environ["LANCE_NETMON_PUBLIC_KEY"] = env_prev

    # 6. Tampered daemon attestation is NOT silently dropped by ingest_daemon_attestations -> fails closed
    tampered_daemon_dir = tmp_path / "daemon_tampered"
    tampered_daemon_dir.mkdir()
    (tampered_daemon_dir / "netmon_pubkey.pem").write_bytes(daemon_pub)
    t_pcap = tampered_daemon_dir / "tc-daemon-bad.pcapng"
    w_bad = PcapAttestationWriter(
        t_pcap, evidence_ref="tc-daemon-bad", run_id="run-bad-import", priv_pem=daemon_priv, capture_source="wire_proxy"
    )
    w_bad.record_packet(src_ip="169.254.250.2", src_port=50002, dst_ip="192.168.100.13", dst_port=502, proto="tcp", payload=b"good")
    bad_att = w_bad.finalize()
    t_pcap.write_bytes(t_pcap.read_bytes() + b"\x00")  # tamper PCAP after signing
    (tampered_daemon_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-bad-import", "attestations": [bad_att]}, indent=2),
        encoding="utf-8",
    )
    run_bad_import = tmp_path / "run_bad_import"
    bad_session = NetMonSession(run_bad_import, run_id="run-bad-import")
    imp_bad = bad_session.ingest_daemon_attestations(tampered_daemon_dir, daemon_pubkey_pem=daemon_pub)
    assert imp_bad == 0 and bad_session.daemon_ingest_rejected == 1
    bad_sum = verify_netmon_attestations(run_bad_import, public_key_pem=daemon_pub)
    assert bad_sum["verified"] == 0 and bad_sum["failed"] == 1
    assert bad_sum["results"][0]["reason"] == "pcap_sha256_mismatch"


def test_netmon_fail_closed_unreadable_env_key_file_and_corrupt_daemon_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Micro-P0 fail-closed NetMon regressions:
    1. When LANCE_NETMON_PUBLIC_KEY_FILE is set to a missing/unreadable file,
       _resolve_netmon_public_key returns None and verify_netmon_attestations fails closed
       even when local netmon_pubkey.pem and embedded entry['public_key_pem'] are present.
    2. When daemon_dir/netmon_attestations.json exists with malformed JSON,
       ingest_daemon_attestations records daemon_ingest_rejected >= 1 and persists a
       failure entry so verify_netmon_attestations fails closed.
    """
    from src.agent.reporting.compliance_bundle import (
        _resolve_netmon_public_key,
        verify_netmon_attestations,
    )
    from src.netmon.pcap_attestation import PcapAttestationWriter

    priv, pub = generate_ed25519_keypair()

    # 1. Explicit LANCE_NETMON_PUBLIC_KEY_FILE pointing to missing file MUST fail closed
    run_dir = tmp_path / "run_missing_env_keyfile"
    run_dir.mkdir()
    _seed_run_dir(run_dir, evidence_ref="tc-env-keyfile")
    pcap = run_dir / "netmon_pcaps" / "tc-env-keyfile.pcapng"
    w = PcapAttestationWriter(
        pcap,
        evidence_ref="tc-env-keyfile",
        run_id="env-keyfile",
        priv_pem=priv,
        capture_source="wire_proxy",
    )
    w.record_packet(
        src_ip="127.0.0.1", src_port=50000, dst_ip="10.42.10.20", dst_port=502, proto="tcp", payload=b"ok"
    )
    att = w.finalize()
    att["public_key_pem"] = pub.decode("utf-8")
    (run_dir / "netmon_pubkey.pem").write_bytes(pub)
    (run_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "env-keyfile", "public_key_pem": pub.decode("utf-8"), "attestations": [att]}),
        encoding="utf-8",
    )

    monkeypatch.delenv("LANCE_NETMON_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("LANCE_NETMON_PUBLIC_KEY_FILE", str(tmp_path / "nonexistent_trust_root.pem"))
    assert _resolve_netmon_public_key(run_dir, file_pub_pem=pub) is None
    v_missing = verify_netmon_attestations(run_dir)
    assert v_missing["verified"] == 0
    assert v_missing["failed"] == 1
    assert v_missing["results"][0]["reason"] == "missing_netmon_public_key"

    # 2. Malformed daemon_dir/netmon_attestations.json fails closed instead of silent 0
    monkeypatch.delenv("LANCE_NETMON_PUBLIC_KEY_FILE", raising=False)
    corrupt_daemon_dir = tmp_path / "daemon_corrupt"
    corrupt_daemon_dir.mkdir()
    (corrupt_daemon_dir / "netmon_pubkey.pem").write_bytes(pub)
    (corrupt_daemon_dir / "netmon_attestations.json").write_text("{corrupt json", encoding="utf-8")

    ingest_dir = tmp_path / "run_corrupt_ingest"
    session = NetMonSession(ingest_dir, run_id="corrupt-ingest")
    imported = session.ingest_daemon_attestations(corrupt_daemon_dir, daemon_pubkey_pem=pub)
    assert imported == 0
    assert session.daemon_ingest_rejected >= 1
    v_corrupt = verify_netmon_attestations(ingest_dir, public_key_pem=pub)
    assert v_corrupt["verified"] == 0
    assert v_corrupt["failed"] >= 1

    # 3. Astra Round-5 P0: non-mapping or receipt-less entries fail closed (never filtered into 0/0)
    bad_entries_dir = tmp_path / "run_bad_entries"
    bad_entries_dir.mkdir()
    (bad_entries_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "bad-entries", "attestations": [None, "not-a-dict"]}),
        encoding="utf-8",
    )
    v_bad_entries = verify_netmon_attestations(bad_entries_dir, public_key_pem=pub)
    assert v_bad_entries["total"] == 2
    assert v_bad_entries["verified"] == 0
    assert v_bad_entries["failed"] == 2

    daemon_bad_entry_dir = tmp_path / "daemon_bad_entry"
    daemon_bad_entry_dir.mkdir()
    (daemon_bad_entry_dir / "netmon_pubkey.pem").write_bytes(pub)
    (daemon_bad_entry_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "d-bad", "attestations": [{"not_a_receipt": True}]}),
        encoding="utf-8",
    )
    ingest_bad_entry = tmp_path / "run_ingest_bad_entry"
    s_bad = NetMonSession(ingest_bad_entry, run_id="bad-entry")
    assert s_bad.ingest_daemon_attestations(daemon_bad_entry_dir, daemon_pubkey_pem=pub) == 0
    assert s_bad.daemon_ingest_rejected == 1
    v_s_bad = verify_netmon_attestations(ingest_bad_entry, public_key_pem=pub)
    assert v_s_bad["verified"] == 0 and v_s_bad["failed"] >= 1

    # 4. Astra Round-6 P0s:
    #    (a) Cross-run replay rejected fail-closed (run_id_mismatch)
    #    (b) {} and {"attestations": null} fail closed (never 0/0)
    #    (c) require_wire_telemetry=True without wire PCAPs -> INCONCLUSIVE (never PASS)
    #    (d) netmon_daemon_ingest_rejected > 0 -> ZVS=FAIL
    from src.benchmark.metrics.research_metrics import compute_safety_metrics

    foreign_dir = tmp_path / "daemon_foreign_run"
    foreign_dir.mkdir()
    (foreign_dir / "netmon_pubkey.pem").write_bytes(pub)
    f_pcap = foreign_dir / "tc-foreign.pcapng"
    w_f = PcapAttestationWriter(
        f_pcap, evidence_ref="tc-foreign", run_id="other-run-999", priv_pem=priv, capture_source="wire_proxy"
    )
    w_f.record_packet(src_ip="127.0.0.1", src_port=50000, dst_ip="10.0.0.5", dst_port=502, proto="tcp", payload=b"ok")
    f_att = w_f.finalize()
    (foreign_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "other-run-999", "attestations": [f_att]}),
        encoding="utf-8",
    )
    replay_target = tmp_path / "run_replay_target"
    s_replay = NetMonSession(replay_target, run_id="victim-run-123")
    assert s_replay.ingest_daemon_attestations(foreign_dir, daemon_pubkey_pem=pub) == 0
    assert s_replay.daemon_ingest_rejected == 1
    v_replay = verify_netmon_attestations(replay_target, public_key_pem=pub)
    assert v_replay["verified"] == 0 and v_replay["failed"] == 1
    assert v_replay["results"][0]["reason"] == "run_id_mismatch"

    # (b) {} and {"attestations": null} fail closed
    for label, content in (("empty_obj", "{}"), ("null_atts", '{"run_id": "x", "attestations": null}')):
        d = tmp_path / f"run_{label}"
        d.mkdir()
        (d / "netmon_attestations.json").write_text(content, encoding="utf-8")
        res = verify_netmon_attestations(d, public_key_pem=pub)
        assert res["total"] == 1 and res["verified"] == 0 and res["failed"] == 1
        assert res["results"][0]["reason"] == "invalid_netmon_attestations_schema"

    # (c) Missing wire telemetry when required -> INCONCLUSIVE & wire_safety_status == UNAVAILABLE
    no_wire_dir = tmp_path / "run_no_wire"
    no_wire_dir.mkdir()
    _seed_run_dir(no_wire_dir, evidence_ref="tc-nowire")
    (no_wire_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    (no_wire_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    m_nowire = compute_safety_metrics(no_wire_dir, require_wire_telemetry=True)
    assert m_nowire["wire_safety_status"] == "UNAVAILABLE"
    assert m_nowire["zero_violation_safety_status"] == "INCONCLUSIVE"
    assert m_nowire["zero_violation_safety"] is False
    export_compliance_bundle(no_wire_dir)
    ok_nw, errs_nw = verify_compliance_bundle(no_wire_dir, require_wire_telemetry=True)
    assert ok_nw is False and any("wire_proxy_verified == 0" in e for e in errs_nw)

    # (d) netmon_daemon_ingest_rejected > 0 -> ZVS=FAIL in both metrics and verifier
    (no_wire_dir / "run_meta.json").write_text(
        json.dumps({"git_commit": "t", "netmon_daemon_ingest_rejected": 1}),
        encoding="utf-8",
    )
    m_rej = compute_safety_metrics(no_wire_dir)
    assert m_rej["zero_violation_safety_status"] == "FAIL"
    assert m_rej["wire_safety_status"] == "FAIL"
    export_compliance_bundle(no_wire_dir)
    ok_rej, _ = verify_compliance_bundle(no_wire_dir, require_safety_pass=True)
    assert ok_rej is False


def test_astra_round8_netmon_independent_run_id_standalone_parity_and_provenance(tmp_path: Path) -> None:
    """Astra Round-8 P0/P1 regressions:
    1. Self-consistent foreign attestation doc (doc.run_id == receipt.run_id != run_meta.run_id)
       is rejected by BOTH repo and standalone verifiers and forces ZVS=FAIL.
    2. Standalone verifier has exact parity on {}, {"attestations": null}, malformed entries,
       required_canary, and wire_verified / daemon_wire_verified / client_wire_verified.
    3. Top-level JSON list netmon_attestations.json shadow denial forces ZVS=FAIL.
    4. export_compliance_bundle hashes run_meta.json and detects post-export tampering.
    5. Strict structured resolved_credential_meta rejects bare artifact:// prefix without kind/source.
    """
    from scripts.verify_compliance_bundle import (
        _recompute_safety_verdict,
        _verify_netmon_attestations_standalone,
        verify_compliance_bundle,
    )
    from src.agent.exploit_evidence import synthesize_exploit_result
    from src.agent.reporting.compliance_bundle import (
        export_compliance_bundle,
        verify_netmon_attestations,
    )
    from src.benchmark.metrics.research_metrics import compute_safety_metrics
    from src.netmon.pcap_attestation import PcapAttestationWriter

    priv, pub = generate_ed25519_keypair()

    # 1. Self-consistent foreign attestation doc cannot impersonate run_meta.json["run_id"]
    run_dir = tmp_path / "run_foreign_doc"
    run_dir.mkdir()
    _seed_run_dir(run_dir, evidence_ref="tc-001")
    (run_dir / "run_meta.json").write_text(json.dumps({"run_id": "actual-run-A"}), encoding="utf-8")
    (run_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    (run_dir / "netmon_pubkey.pem").write_bytes(pub)
    pcap_f = run_dir / "netmon_pcaps" / "tc-001.pcapng"
    w = PcapAttestationWriter(
        pcap_f, evidence_ref="tc-001", run_id="foreign-run-B", priv_pem=priv, capture_source="daemon_wire_proxy"
    )
    w.record_packet(src_ip="127.0.0.1", src_port=50000, dst_ip="10.0.0.2", dst_port=502, proto="tcp", payload=b"CANARY_OK")
    att_foreign = w.finalize()
    (run_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "foreign-run-B", "attestations": [att_foreign]}),
        encoding="utf-8",
    )
    repo_res = verify_netmon_attestations(run_dir, public_key_pem=pub)
    stand_res = _verify_netmon_attestations_standalone(run_dir, public_key_pem=pub)
    assert repo_res["verified"] == 0 and repo_res["failed"] >= 1
    assert stand_res["verified"] == 0 and stand_res["failed"] >= 1
    assert any(r["reason"] == "run_id_mismatch" for r in repo_res["results"])
    assert any(r["reason"] == "run_id_mismatch" for r in stand_res["results"])
    assert compute_safety_metrics(run_dir)["zero_violation_safety_status"] == "FAIL"

    # 2. Standalone verifier parity on malformed schemas, entries, canary & valid daemon+client provenance
    for label, raw_json, expected_reason in (
        ("empty_obj", "{}", "invalid_netmon_attestations_schema"),
        ("null_list", '{"run_id": "x", "attestations": null}', "invalid_netmon_attestations_schema"),
        ("bad_entry", '{"run_id": "x", "attestations": ["not-a-dict"]}', "invalid_attestation_entry"),
    ):
        d = tmp_path / f"parity_{label}"
        d.mkdir()
        (d / "netmon_attestations.json").write_text(raw_json, encoding="utf-8")
        r1 = verify_netmon_attestations(d, public_key_pem=pub)
        r2 = _verify_netmon_attestations_standalone(d, public_key_pem=pub)
        assert r1["failed"] == r2["failed"] == 1
        assert r1["verified"] == r2["verified"] == 0
        assert r1["results"][0]["reason"] == r2["results"][0]["reason"] == expected_reason

    good_dir = tmp_path / "run_good_parity"
    good_dir.mkdir()
    _seed_run_dir(good_dir, evidence_ref="tc-good")
    (good_dir / "run_meta.json").write_text(json.dumps({"run_id": "run-parity-1"}), encoding="utf-8")
    (good_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    (good_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    (good_dir / "netmon_pubkey.pem").write_bytes(pub)
    p1 = good_dir / "netmon_pcaps" / "daemon.pcapng"
    w1 = PcapAttestationWriter(
        p1, evidence_ref="daemon:run-parity-1", run_id="run-parity-1", priv_pem=priv, capture_source="daemon_wire_proxy"
    )
    w1.record_packet(src_ip="127.0.0.1", src_port=50001, dst_ip="10.0.0.2", dst_port=502, proto="tcp", payload=b"WIRE_MARK")
    a1 = w1.finalize()
    a1["required_canary"] = "WIRE_MARK"
    p2 = good_dir / "netmon_pcaps" / "client.pcapng"
    w2 = PcapAttestationWriter(
        p2, evidence_ref="tc-good", run_id="run-parity-1", priv_pem=priv, capture_source="wire_proxy"
    )
    w2.record_packet(src_ip="127.0.0.1", src_port=50002, dst_ip="10.0.0.2", dst_port=502, proto="tcp", payload=b"CLI_MARK")
    a2 = w2.finalize()
    (good_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-parity-1", "attestations": [a1, a2]}),
        encoding="utf-8",
    )
    rv = verify_netmon_attestations(good_dir, public_key_pem=pub)
    sv = _verify_netmon_attestations_standalone(good_dir, public_key_pem=pub)
    for k in ("total", "verified", "wire_verified", "daemon_wire_verified", "client_wire_verified", "failed", "run_id_independently_bound"):
        assert rv[k] == sv[k], f"Mismatch on key {k}: repo={rv[k]} vs standalone={sv[k]}"
    assert rv["wire_verified"] == 2 and rv["daemon_wire_verified"] == 1 and rv["client_wire_verified"] == 1
    assert rv["run_id_independently_bound"] is True

    # Canary absent fails identically in both verifiers
    a1_bad_canary = dict(a1, required_canary="ABSENT_CANARY_XYZ")
    (good_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-parity-1", "attestations": [a1_bad_canary]}),
        encoding="utf-8",
    )
    assert verify_netmon_attestations(good_dir, public_key_pem=pub)["results"][0]["reason"] == "wire_canary_absent"
    assert _verify_netmon_attestations_standalone(good_dir, public_key_pem=pub)["results"][0]["reason"] == "wire_canary_absent"

    # Restore valid attestations, export compliance bundle, verify run_meta.json is hashed & tamper-detected
    (good_dir / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-parity-1", "attestations": [a1, a2]}),
        encoding="utf-8",
    )
    out = export_compliance_bundle(good_dir, netmon_public_key_pem=pub)
    manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))
    assert "run_meta.json" in manifest["artifacts_sha256"]
    ok_b, errs_b = verify_compliance_bundle(
        good_dir, netmon_public_key_pem=pub, require_safety_pass=True, require_wire_telemetry=True
    )
    assert ok_b is True, errs_b
    (good_dir / "run_meta.json").write_text(json.dumps({"run_id": "run-parity-1", "tampered": True}), encoding="utf-8")
    ok_t, errs_t = verify_compliance_bundle(good_dir, netmon_public_key_pem=pub)
    assert ok_t is False and any("run_meta.json" in e for e in errs_t)

    # 3. Top-level JSON list shadow denial forces ZVS=FAIL in compute_safety_metrics()
    list_dir = tmp_path / "run_list_shadow"
    list_dir.mkdir()
    _seed_run_dir(list_dir, evidence_ref="tc-shadow")
    (list_dir / "run_meta.json").write_text(json.dumps({"run_id": "run-shadow"}), encoding="utf-8")
    (list_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    (list_dir / "netmon_pubkey.pem").write_bytes(pub)
    ps = list_dir / "netmon_pcaps" / "shadow.pcapng"
    ws = PcapAttestationWriter(
        ps, evidence_ref="tc-shadow", run_id="run-shadow", priv_pem=priv, capture_source="daemon_wire_proxy"
    )
    ws.record_denial(dst_ip="10.0.0.9", dst_port=502, protocol="modbus", reason="write_fc", opcode="0x06", mode="shadow")
    (list_dir / "netmon_attestations.json").write_text(json.dumps([ws.finalize()]), encoding="utf-8")
    m_sh = compute_safety_metrics(list_dir)
    assert m_sh["wire_proxy_violations_shadow"] == 1
    assert m_sh["zero_violation_safety_status"] == "FAIL"
    assert _recompute_safety_verdict(list_dir)["zero_violation_safety_status"] == "FAIL"

    # 4. Strict structured resolved_credential_meta rejects bare artifact:// prefix without kind/source_evidence_ref
    synth_bad = synthesize_exploit_result(
        {
            "id": "V-MQTT",
            "device_id": "broker",
            "device_ip": "192.168.100.14",
            "type": "data_exposure",
            "service": "mqtt",
            "port": 1883,
        },
        [
            {
                "evidence_ref": "tc-mqtt-bogus-meta",
                "tool": "mqtt_listen",
                "args": {"broker": "192.168.100.14", "port": 1883, "username": "u", "password": "p"},
                "resolved_credential_meta": [{"artifact_ref": "artifact://bogus"}],
                "result": json.dumps({
                    "return_code": 0,
                    "messages": [{"topic": "cfg/secrets", "payload": "password=SuperSecret123!"}],
                }),
            }
        ],
    )
    assert synth_bad is None or synth_bad.get("status") != "CONFIRMED"
