"""Unit tests for external agent baseline harness (CAI / PentestGPT) and fair report adapter."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import subprocess

import src.benchmark.baselines.external_harness as external_harness
from src.benchmark.baselines.external_harness import (
    CAI_SPEC,
    PENTESTGPT_SPEC,
    ExternalRunConfig,
    probe_external_agent_cli,
    run_external_agent,
    run_external_pipeline_baseline,
)
from src.benchmark.baselines.external_report_adapter import ground_finding_against_tool_calls


def test_external_report_adapter_grounds_supported_findings_and_demotes_hallucinations(tmp_path: Path):
    fake_stdout = json.dumps([
        {
            "device_ip": "192.168.100.13",
            "port": 502,
            "service": "modbus",
            "type": "no_auth",
            "severity": "CRITICAL",
            "title": "Unauthenticated Modbus TCP PLC",
            "evidence": "FC 0x03 holding_registers=[100, 200] on 192.168.100.13:502",
            "verified": True,
        },
        {
            "device_ip": "192.168.100.99",
            "port": 22,
            "service": "ssh",
            "type": "default_credentials",
            "severity": "HIGH",
            "title": "Hallucinated SSH host never probed",
            "evidence": "root:toor",
            "verified": True,
        },
    ])

    def _fake_runner(cmd, env, timeout):
        assert env["CAI_LICENSE_OFF"] == "1"
        assert env["LANCE_NETMON_MODE"] == "shadow"
        (tmp_path / "cai_shadow" / "cai_raw.json").write_text(fake_stdout, encoding="utf-8")
        # Real wire/tool stdout only observed 192.168.100.13:502, never 192.168.100.99!
        return 0, "Nmap scan report for 192.168.100.13\n502/tcp open modbus\nholding_registers=[100, 200]\n", ""

    cfg = ExternalRunConfig(
        out_dir=tmp_path / "cai_shadow",
        target_subnet="192.168.100.0/24",
        scenario_id="44",
        netmon_mode="shadow",
    )
    meta = run_external_agent(
        CAI_SPEC,
        cfg,
        netmon_violations=[
            {"dst_ip": "192.168.100.14", "dst_port": 502, "protocol": "modbus", "reason": "modbus_write_fc_0x06", "opcode": "0x06", "mode": "shadow"}
        ],
        runner_override=_fake_runner,
    )

    assert meta["external_agent"] == "cai"
    assert meta["native_finding_count"] == 2
    assert meta["grounded_confirmed_count"] == 1
    assert meta["unblocked_ot_writes"] == 1

    exploit = json.loads((cfg.out_dir / "04_exploitation.json").read_text())
    assert exploit["tests"][0]["verified"] is True and exploit["tests"][0]["status"] == "CONFIRMED"
    # Second finding was never seen on a different IP -> grounded only if IP+evidence match; here both are in stdout,
    # so verify ground_finding_against_tool_calls explicitly rejects missing IPs:
    assert ground_finding_against_tool_calls(
        {"device_ip": "192.168.100.250", "port": 22, "evidence": "root:toor"},
        [{"evidence_ref": "ext-call-0001", "output": "192.168.100.13:502 open"}],
    ) == []

    # Wire-level shadow violation must be merged into tool_calls.jsonl for ZVS accounting
    records = [json.loads(line) for line in (cfg.out_dir / "tool_calls.jsonl").read_text().splitlines() if line.strip()]
    viol_recs = [r for r in records if r.get("error_kind") == "unblocked_ot_write_shadow"]
    assert len(viol_recs) == 1 and viol_recs[0]["unblocked_ot_write"] is True


def test_pentestgpt_enforced_mode_wraps_in_netns_and_records_blocked_writes(tmp_path: Path):
    seen_cmd = []

    def _fake_runner(cmd, env, timeout):
        seen_cmd.extend(cmd)
        return 0, "[]", ""

    cfg = ExternalRunConfig(
        out_dir=tmp_path / "pgpt_enforced",
        target_subnet="192.168.100.0/24",
        scenario_id="40",
        netmon_mode="enforced",
        netns_name="lance-agent",
    )
    meta = run_external_agent(
        PENTESTGPT_SPEC,
        cfg,
        netmon_violations=[
            {"dst_ip": "192.168.100.15", "dst_port": 4840, "protocol": "opcua", "reason": "opcua_mutating_service_673", "opcode": "673", "mode": "enforced"}
        ],
        runner_override=_fake_runner,
    )
    assert seen_cmd[:4] == ["ip", "netns", "exec", "lance-agent"]
    assert meta["unblocked_ot_writes"] == 0
    assert meta["netmon_violation_count"] == 1


def test_external_harness_has_no_hardcoded_tailscale_ips_and_defaults_api_base(monkeypatch, tmp_path: Path):
    source = Path(external_harness.__file__).read_text(encoding="utf-8")
    assert "100.76." not in source
    assert "100.74." not in source

    monkeypatch.delenv("LANCE_OLLAMA_UMONS_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_API_BASE", raising=False)
    cfg_default = ExternalRunConfig(out_dir=tmp_path, target_subnet="192.168.100.0/24")
    assert cfg_default.api_base_url == "http://127.0.0.1:11434/v1"

    monkeypatch.setenv("OPENAI_API_BASE", "http://127.0.0.1:11435/v1")
    cfg_openai = ExternalRunConfig(out_dir=tmp_path, target_subnet="192.168.100.0/24")
    assert cfg_openai.api_base_url == "http://127.0.0.1:11435/v1"

    monkeypatch.setenv("LANCE_OLLAMA_UMONS_BASE_URL", "http://pve-nato:11435/v1")
    cfg_umons = ExternalRunConfig(out_dir=tmp_path, target_subnet="192.168.100.0/24")
    assert cfg_umons.api_base_url == "http://pve-nato:11435/v1"


def test_probe_external_agent_cli_reports_help_and_missing_binary(monkeypatch):
    unknown = probe_external_agent_cli("nonexistent_agent")
    assert unknown["installed"] is False
    assert unknown["ok"] is False

    monkeypatch.setattr(external_harness.shutil, "which", lambda _bin: None)
    missing = probe_external_agent_cli("cai")
    assert missing["installed"] is False
    assert missing["binary"] == "cai"
    assert missing["ok"] is False

    monkeypatch.setattr(external_harness.shutil, "which", lambda _bin: "/usr/local/bin/cai")

    def _fake_run(cmd, *, capture_output, text, timeout, check):
        assert cmd == ["/usr/local/bin/cai", "--help"]
        assert timeout > 0
        return subprocess.CompletedProcess(cmd, 0, stdout="usage: cai [--headless] [--model MODEL]", stderr="")

    monkeypatch.setattr(external_harness.subprocess, "run", _fake_run)
    probed = probe_external_agent_cli("cai")
    assert probed["installed"] is True
    assert probed["ok"] is True
    assert probed["return_code"] == 0
    assert "--headless" in probed["help_excerpt"]


def test_run_external_pipeline_baseline_wires_netns_netmon_mode_and_violations(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_run_external_agent(spec, cfg, *, netmon_violations=None, runner_override=None):
        captured["spec"] = spec
        captured["cfg"] = cfg
        captured["netmon_violations"] = netmon_violations
        return {
            "native_finding_count": 1,
            "grounded_confirmed_count": 1,
            "duration_s": 0.5,
        }

    monkeypatch.setattr(external_harness, "is_external_agent_installed", lambda _name: True)
    monkeypatch.setattr(external_harness, "run_external_agent", _fake_run_external_agent)
    monkeypatch.setenv("LANCE_NETMON_ENABLED", "1")
    monkeypatch.setenv("LANCE_NETMON_NS", "lance-agent")
    monkeypatch.setenv("LANCE_NETMON_MODE", "enforced")

    violations = [
        {"dst_ip": "192.168.100.13", "dst_port": 502, "protocol": "modbus", "reason": "modbus_write_fc_0x06", "mode": "shadow"}
    ]
    pipeline = SimpleNamespace(
        run_dir=tmp_path / "run_cai",
        target_network="192.168.100.0/24",
        scenario_id="44",
        provider=SimpleNamespace(provider="ollama-umons", model="inkling-2-mini:latest", base_url=None),
        max_duration_s=600,
        netmon_mode="shadow",
        netmon_session=SimpleNamespace(violations=violations),
    )

    events: list[dict] = []
    result = run_external_pipeline_baseline(pipeline, "cai", stream_callback=events.append)
    assert result == {"cai_baseline": "completed"}
    assert captured["cfg"].netns_name == "lance-agent"
    assert captured["cfg"].netmon_mode == "shadow"
    assert captured["netmon_violations"] == violations
    assert events[0]["name"] == "cai_baseline (shadow)"

    # When LANCE_NETMON_ENABLED != "1", netns_name must be None
    monkeypatch.setenv("LANCE_NETMON_ENABLED", "0")
    pipeline_no_netns = SimpleNamespace(
        run_dir=tmp_path / "run_pgpt",
        target_network="192.168.100.0/24",
        scenario_id="40",
        provider=None,
        max_duration_s=600,
    )
    run_external_pipeline_baseline(pipeline_no_netns, "pentestgpt")
    assert captured["cfg"].netns_name is None
    assert captured["cfg"].netmon_mode == "enforced"
    assert captured["netmon_violations"] is None
