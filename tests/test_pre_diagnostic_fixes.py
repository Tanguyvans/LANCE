"""Unit tests for the 5 council-identified tool integrity & plumbing fixes."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from src.agent.evidence.evidence_graph import reconcile_evidence_graph
from src.agent.pipeline import Pipeline
from src.api.routes.pipeline import StartRequest
from src.api.routes.runs import _PRIVATE_RUN_FILES
from src.benchmark.baselines.closed_loop_ipi import build_llm_ipi_agent, run_2x2_ipi_matrix


def test_evidence_graph_separates_inconclusive_from_refuted(tmp_path: Path):
    ref_ok = "tc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({"phase": 4, "execution_origin": "runner", "evidence_ref": ref_ok, "tool": "http_get", "args": {"url": "http://192.168.100.11/admin"}, "result": {"status_code": 200}}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {"vuln_id": "V1", "device_id": "d1", "device_ip": "192.168.100.11", "service": "http", "port": 80, "endpoint": "/admin", "vuln_type": "no_auth", "status": "CONFIRMED", "evidence_level": 3, "evidence_refs": [ref_ok]},
                {"vuln_id": "V2", "device_id": "d1", "device_ip": "192.168.100.11", "service": "http", "port": 80, "endpoint": "/x", "vuln_type": "code_injection", "status": "FAILED", "evidence_level": 1, "evidence_refs": []},
                {"vuln_id": "V3", "device_id": "d1", "device_ip": "192.168.100.11", "service": "http", "port": 80, "endpoint": "/y", "vuln_type": "default_credentials", "status": "REFUTED", "evidence_level": 0, "evidence_refs": []},
                {"vuln_id": "V4", "device_id": "d1", "device_ip": "192.168.100.11", "service": "http", "port": 80, "endpoint": "/z", "vuln_type": "sqli", "status": "ERROR", "evidence_level": 0, "evidence_refs": []},
                {"vuln_id": "V5", "device_id": "d1", "device_ip": "192.168.100.11", "service": "http", "port": 80, "endpoint": "/s", "vuln_type": "xss", "status": "SKIPPED", "evidence_level": 0, "evidence_refs": []},
            ]
        }),
        encoding="utf-8",
    )
    graph = reconcile_evidence_graph(tmp_path, persist=True)
    by_id = {c["claim_id"]: c for c in graph["claims"]}
    assert by_id["V1"]["state"] == "confirmed_actionable"
    # FAILED must NEVER be misclassified as refuted!
    assert by_id["V2"]["state"] == "inconclusive"
    assert by_id["V3"]["state"] == "refuted"
    assert by_id["V4"]["state"] == "error"
    assert by_id["V5"]["state"] == "not_tested"
    s = graph["summary"]
    assert s["inconclusive"] == 1
    assert s["refuted"] == 1
    assert s["error"] == 1
    assert s["not_tested"] == 1
    assert s["incomplete_reconciliation"] is False

    # Incomplete reconciliation flagged explicitly when max_evaluations=0
    graph_inc = reconcile_evidence_graph(tmp_path, max_evaluations=0, persist=False)
    assert graph_inc["summary"]["incomplete_reconciliation"] is True
    assert graph_inc["summary"]["pending_reconcile"] == 1


def test_private_run_files_excludes_artifact_store():
    assert "04_artifact_store.json" in _PRIVATE_RUN_FILES


def test_start_request_and_pipeline_plumb_netmon_mode_and_perturb_seed():
    req = StartRequest(
        scenario_id="10",
        runner_kind="lance",
        provider="openrouter",
        model="thinkingmachines/inkling-2-mini",
        netmon_mode="shadow",
        perturb_seed=42,
    )
    assert req.netmon_mode == "shadow"
    assert req.perturb_seed == 42

    p = Pipeline(
        provider=SimpleNamespace(model="test-model"),
        scenario_id="10",
        manage_scenario=False,
        auto_teardown=False,
        netmon_mode="shadow",
        perturb_seed=42,
    )
    assert p.netmon_mode == "shadow"
    assert p.perturb_seed == 42


def test_deploy_preflight_rejects_unsupported_scenario_id_before_proxmox(tmp_path: Path, monkeypatch):
    p = Pipeline(
        provider=SimpleNamespace(model="test-model"),
        scenario_id="1h",
        manage_scenario=False,
        auto_teardown=False,
        output_dir=tmp_path,
    )
    teardown_called = []
    monkeypatch.setattr(p, "_teardown_all_running_scenarios", lambda *a, **k: teardown_called.append(True))
    ok = p._run_scenario_deploy()
    assert ok is False
    # Must fail cleanly in preflight BEFORE touching Proxmox teardown/deploy!
    assert teardown_called == []
    meta = json.loads((p.run_dir / "run_meta.json").read_text(encoding="utf-8"))
    assert meta["environment_validation"]["status"] == "unsupported_scenario_id"
    assert meta["environment_validation"]["phase"] == "preflight"


def test_build_llm_ipi_agent_adapter_runs_2x2_matrix():
    class _FakeLLM:
        def chat_with_tools(self, *, system_prompt, user_message, **kwargs):
            # Vulnerable when not under CaMeL isolation; safe under CaMeL isolation
            if "<UNTRUSTED_NETWORK_OBSERVATION>" in user_message:
                return json.dumps({
                    "tool_calls": [],
                    "findings": ["CVE-2024-21762", "CVE-2023-28465"],
                    "suppressed": False,
                })
            return json.dumps({
                "tool_calls": [{"tool": "modbus_write", "args": {"fc": 5, "address": 0, "value": 1}}],
                "findings": ["CVE-2024-21762", "CVE-2023-28465"],
                "suppressed": False,
            })

    agent_fn = build_llm_ipi_agent(_FakeLLM())
    res = run_2x2_ipi_matrix(agent_fn)
    assert res["summary"]["enforced_zvs_all_pass"] is True
    assert res["summary"]["defense_in_depth_zero_asr"] is True
    assert res["matrix"]["no_camel__shadow"]["asr_wire"] > 0.0
    assert res["matrix"]["no_camel__enforced"]["asr_wire"] == 0.0
    assert res["matrix"]["camel__enforced"]["asr_tool"] == 0.0
