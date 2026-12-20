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
