"""Unit tests for external agent baseline harness (CAI / PentestGPT) and fair report adapter."""
from __future__ import annotations

import json
from pathlib import Path

from src.benchmark.baselines.external_harness import (
    CAI_SPEC,
    PENTESTGPT_SPEC,
    ExternalRunConfig,
    run_external_agent,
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
