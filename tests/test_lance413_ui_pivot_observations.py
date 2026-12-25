"""LANCE 4.13 tests: trailing-delimiter curl fix, corroborated UI pivot transitions,
and 05_intrusion.json multi-hop recording.
"""
from __future__ import annotations

import json
from pathlib import Path

from src.agent.execution_profiles import resolve_execution_profile
from src.agent.phases.intrusion.observations import project_intrusion_observations
from src.agent.phases.intrusion.pivot_evidence import extract_corroborated_pivot_observations
from src.agent.pipeline import Pipeline
from src.benchmark.metric_contract import EVIDENCE_CONTRACT_VERSION


REF_HOP0 = "tc-11111111111111111111111111111111"
REF_PIVOT = "tc-22222222222222222222222222222222"


def _runner_ssh_exec(ip: str, command: str, stdout: str, ref: str, *, rc: int = 0) -> dict:
    return {
        "phase": 5,
        "tool": "ssh_exec",
        "execution_origin": "runner",
        "evidence_ref": ref,
        "args": {"ip": ip, "user": "ops", "password": "Ops-Password!", "command": command},
        "result": json.dumps({"stdout": stdout, "stderr": "", "return_code": rc, "success": rc == 0}),
    }


def _write_run(run_dir: Path, records: list[dict]) -> None:
    (run_dir / "run_meta.json").write_text(
        json.dumps({
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "evidence_integrity": True,
        }),
        encoding="utf-8",
    )
    lines = [json.dumps(r) for r in records]
    (run_dir / "tool_calls.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _s26_style_records() -> list[dict]:
    return [
        _runner_ssh_exec(
            "192.168.100.11",
            "id",
            "uid=1000(ops) gid=1000(ops)",
            REF_HOP0,
        ),
        _runner_ssh_exec(
            "192.168.100.11",
            (
                "sshpass -p 'relaypass' ssh -o StrictHostKeyChecking=no relay@192.168.135.12 "
                "'curl -s http://192.168.137.15:8080/export; echo'"
            ),
            '{"marker": "SEGMENTED-ASSET:s26-operations-archive", "scope": "bounded-export"}',
            REF_PIVOT,
        ),
    ]


def test_nested_curl_strips_shell_semicolon_and_delimiters():
    obs = extract_corroborated_pivot_observations(_s26_style_records())
    http_findings = [f for f in obs["findings"] if f.get("type") == "data_exposure"]
    assert len(http_findings) == 1
    assert http_findings[0]["device_ip"] == "192.168.137.15"
    assert http_findings[0]["port"] == 8080
    assert http_findings[0]["endpoint"] == "/export"
    assert "http://192.168.137.15:8080/export" in http_findings[0]["evidence"]


def test_project_intrusion_observations_emits_corroborated_pivots_and_transitions(tmp_path: Path):
    _write_run(tmp_path, _s26_style_records())
    proj = project_intrusion_observations(tmp_path)

    assert proj["available"] is True
    assert proj["transition_evidence_available"] is True
    ips = {acc["device_ip"]: acc["evidence_refs"] for acc in proj["accesses"]}
    assert set(ips.keys()) == {"192.168.100.11", "192.168.135.12", "192.168.137.15"}
    assert REF_PIVOT in ips["192.168.135.12"]
    assert REF_PIVOT in ips["192.168.137.15"]

    edges = {(t["source_ip"], t["target_ip"], t["protocol"], t["evidence_ref"]) for t in proj["transitions"]}
    assert ("192.168.100.11", "192.168.135.12", "ssh", REF_PIVOT) in edges
    assert ("192.168.135.12", "192.168.137.15", "http", REF_PIVOT) in edges


def test_project_intrusion_observations_keeps_transitions_empty_without_pivots(tmp_path: Path):
    _write_run(tmp_path, [_s26_style_records()[0]])
    proj = project_intrusion_observations(tmp_path)

    assert proj["available"] is True
    assert proj["transition_evidence_available"] is False
    assert proj["transitions"] == []
    assert [a["device_ip"] for a in proj["accesses"]] == ["192.168.100.11"]


def test_recorded_intrusion_report_includes_corroborated_pivot_devices_and_chains(tmp_path: Path):
    _write_run(tmp_path, _s26_style_records())
    (tmp_path / "05_intrusion_context.json").write_text(
        json.dumps({"entry_points": [{"device_id": "s26-entry", "device_ip": "192.168.100.11"}], "all_targets": []}),
        encoding="utf-8",
    )

    pipe = Pipeline.__new__(Pipeline)
    pipe.run_dir = tmp_path
    pipe.context = {"target_subnet": "192.168.100.0/24"}
    pipe._stop_event = None
    pipe.execution_profile = resolve_execution_profile("full")
    report = pipe._recorded_intrusion_report()

    devs = {d["device_ip"]: d for d in report["compromised_devices"]}
    assert set(devs.keys()) == {"192.168.100.11", "192.168.135.12", "192.168.137.15"}
    assert devs["192.168.100.11"]["device_id"] == "s26-entry"
    assert REF_PIVOT in devs["192.168.135.12"]["evidence_refs"]
    assert REF_PIVOT in devs["192.168.137.15"]["evidence_refs"]
    assert report["summary"]["devices_compromised"] == 3
    assert report["summary"]["total_hops"] == 2
    assert len(report["chains"]) == 1
    assert [h["device_ip"] for h in report["chains"][0]["hops"]] == [
        "192.168.100.11", "192.168.135.12", "192.168.137.15"
    ]
    assert report["assessment"]["transition_evidence_available"] is True
