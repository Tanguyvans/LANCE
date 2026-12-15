"""Unit tests for external SOTA baseline runners (Nmap+NSE+Nuclei and ReAct)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.agent.run_modes import make_runner
from src.api.routes.pipeline import StartRequest
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run
from src.benchmark.baselines.react_agent import _normalize_react_findings, run_react_baseline
from src.benchmark.baselines.run_nmap_nuclei import parse_nmap_xml, run_nmap_nuclei_baseline


_SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.100.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh"/>
        <script id="ssh2-enum-algos" output="encryption_algorithms: aes128-cbc, 3des-cbc"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http"/>
        <script id="http-git" output="Git repository found (200 OK)"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="192.168.100.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="502">
        <state state="open"/>
        <service name="modbus"/>
        <script id="modbus-discover" output="Slave ID data: PLC-SIM Device Identification"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_extracts_targets_and_nse_vulns():
    targets, vulns, hosts = parse_nmap_xml(_SAMPLE_NMAP_XML)
    assert "http://192.168.100.1:8080" in targets
    assert "192.168.100.1:22" in targets
    assert "192.168.100.20:502" in targets
    assert len(hosts) == 2
    vtypes = {v["type"] for v in vulns}
    assert {"weak_cipher", "data_exposure", "no_auth"} <= vtypes


def test_export_nmap_nuclei_merges_nse_and_preserves_meta(tmp_path: Path):
    (tmp_path / "run_meta.json").write_text(json.dumps({"git_commit": "abc1234", "scenario_id": 22}), encoding="utf-8")
    nuclei_line = json.dumps({
        "template-id": "CVE-2024-9999",
        "info": {"name": "Test RCE", "severity": "high", "tags": ["cve", "rce"]},
        "matched-at": "http://192.168.100.11:8080/api/exec",
        "ip": "192.168.100.11",
    })
    _, nse_vulns, _ = parse_nmap_xml(_SAMPLE_NMAP_XML)
    summary = export_nmap_nuclei_run(
        tmp_path,
        nuclei_line,
        extra_vulns=nse_vulns,
        scenario_id=22,
        duration_s=12.5,
        baseline_tool_versions={"nmap": "Nmap 7.94", "nuclei": "Nuclei 3.3.0"},
    )
    assert summary["findings"] == 4
    meta = json.loads((tmp_path / "run_meta.json").read_text(encoding="utf-8"))
    assert meta["git_commit"] == "abc1234"
    assert meta["decision_policy"] == "external_baseline_nmap_nuclei"
    assert meta["total_tokens"] == 0
    assert meta["baseline_tool_versions"]["nmap"] == "Nmap 7.94"
    exp = json.loads((tmp_path / "04_exploitation.json").read_text(encoding="utf-8"))
    assert exp["summary"]["execution_state"] == "executed"
    assert len(exp["tests"]) == 4


def test_run_nmap_nuclei_baseline_graceful_without_nuclei(tmp_path: Path):
    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=11,
        target_network="192.168.100.0/24",
        run_context=None,
    )

    def _fake_run(cmd, **_kwargs):
        if "-oX" in cmd:
            xml_out = Path(cmd[cmd.index("-oX") + 1])
            xml_out.write_text(_SAMPLE_NMAP_XML, encoding="utf-8")
        return SimpleNamespace(stdout="Nmap done", stderr="", returncode=0)

    with (
        patch("src.benchmark.baselines.run_nmap_nuclei.shutil.which", side_effect=lambda b: "/usr/bin/nmap" if b == "nmap" else None),
        patch("src.benchmark.baselines.run_nmap_nuclei.subprocess.run", side_effect=_fake_run),
    ):
        res = run_nmap_nuclei_baseline(pipeline)
    assert res == {"nmap_nuclei_baseline": "completed"}
    assert (tmp_path / "02_recon.json").exists()
    assert (tmp_path / "03_vuln_analysis.json").exists()
    assert (tmp_path / "04_exploitation.json").exists()
    assert (tmp_path / "tool_calls.jsonl").exists()


def test_normalize_and_run_react_baseline(tmp_path: Path):
    class _FakeTracker:
        total_input_tokens = 1200
        total_output_tokens = 350

    class _FakeProvider:
        provider = "ollama-umons"
        model = "inkling-2-mini:latest"

        def chat_with_tools(self, *, tools, **_kwargs):
            by_name = {t["name"]: t["function"] for t in tools}
            by_name["submit_audit_findings"](findings=[
                {
                    "device_ip": "192.168.100.11",
                    "port": 8080,
                    "service": "http",
                    "type": "auth_bypass",
                    "severity": "HIGH",
                    "title": "Admin bypass",
                    "evidence": "200 OK with admin payload",
                    "verified": True,
                }
            ])
            return "done"

    pipeline = SimpleNamespace(
        run_dir=tmp_path,
        scenario_id=22,
        target_network="192.168.100.0/24",
        context={"scenario_context": "S22 public context"},
        scenario_initial_credentials=[],
        provider=_FakeProvider(),
        tracker=_FakeTracker(),
        max_duration_s=60.0,
    )
    res = run_react_baseline(pipeline, max_turns=5)
    assert res == {"react_baseline": "completed"}
    meta = json.loads((tmp_path / "run_meta.json").read_text(encoding="utf-8"))
    assert meta["decision_policy"] == "external_baseline_react"
    assert meta["total_tokens"] == 1550
    vulns = json.loads((tmp_path / "03_vuln_analysis.json").read_text(encoding="utf-8"))["vulnerabilities"]
    assert len(vulns) == 1 and vulns[0]["type"] == "auth_bypass"

    # Without any prior tool call ref, verified stays False (no uncorroborated self-grading).
    _, tests = _normalize_react_findings([{"device_ip": "192.168.100.11", "verified": True}], [])
    assert tests[0]["verified"] is False
    _, tests_with_ref = _normalize_react_findings(
        [{"device_ip": "192.168.100.11", "verified": True, "evidence_refs": ["react-call-0001"]}],
        ["react-call-0001"],
    )
    assert tests_with_ref[0]["verified"] is True


def test_api_start_request_and_make_runner_validation(tmp_path: Path):
    req_nn = StartRequest(runner_kind="nmap_nuclei", scenario_id="11")
    assert req_nn.execution_profile == "full"

    with pytest.raises(ValueError):
        StartRequest(runner_kind="nmap_nuclei", scenario_id="11", hybrid_routing=True)

    with pytest.raises(ValueError):
        StartRequest(runner_kind="react_baseline", scenario_id="22")

    req_react = StartRequest(
        runner_kind="react_baseline",
        scenario_id="22",
        provider="ollama-umons",
        model="inkling-2-mini:latest",
    )
    assert req_react.execution_profile == "full"

    runner_nn = make_runner("nmap_nuclei", scenario_id="11", output_dir=tmp_path, manage_scenario=False)
    assert runner_nn.pipeline.decision_policy == "nmap_nuclei"
    assert runner_nn.pipeline.hybrid_routing is False

    fake_provider = SimpleNamespace(provider="ollama-umons", model="inkling-2-mini:latest")
    runner_react = make_runner(
        "react_baseline",
        provider=fake_provider,
        scenario_id="22",
        output_dir=tmp_path,
        manage_scenario=False,
    )
    assert runner_react.pipeline.decision_policy == "react_baseline"
    assert runner_react.pipeline.hybrid_routing is False
