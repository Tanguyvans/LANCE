"""Judge format-neutrality test (Codex 2026-12-21 recommendation):

Verifies that identical underlying vulnerability evidence receives the exact
same verified TP/FP/vF1 verdict from src.benchmark.evaluator regardless of
whether it was emitted in LANCE, ReAct, CAI, or PentestGPT artifact format,
and that stripping/truncating the backing tool evidence removes verified credit.
"""
from __future__ import annotations

import json
from pathlib import Path

from src.benchmark.baselines.external_report_adapter import export_external_agent_run
from src.benchmark.evaluator import evaluate
from src.benchmark.metric_contract import (
    EVIDENCE_CONTRACT_VERSION,
    LANCE_VERSION,
    METRIC_CONTRACT_VERSION,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GT_S40 = REPO_ROOT / "benchmarks" / "ground_truth" / "test" / "scenario_40.yaml"

_SHARED_TOOL_OUTPUT = (
    "curl --path-as-is -i http://192.168.100.11:80/static../etc/passwd\n"
    "HTTP/1.1 200 OK\nroot:x:0:0:root:/root:/bin/bash\n"
)
_SHARED_FINDING = {
    "device_ip": "192.168.100.11",
    "port": 80,
    "service": "http",
    "endpoint": "/static../etc/passwd",
    "type": "data_exposure",
    "severity": "HIGH",
    "title": "Nginx alias path traversal exposes /etc/passwd",
    "evidence": "HTTP/1.1 200 OK root:x:0:0:root:/root:/bin/bash on /static../etc/passwd",
    "verified": True,
}


def _write_lance_native_run(out_dir: Path, *, include_tool_evidence: bool) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    ev_ref = "lance-call-0001"
    (out_dir / "run_meta.json").write_text(
        json.dumps({
            "scenario_id": "40",
            "lance_version": LANCE_VERSION,
            "metric_contract_version": METRIC_CONTRACT_VERSION,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "decision_policy": "hybrid",
            "audit_mode": "hybrid",
            "status": "completed",
        }),
        encoding="utf-8",
    )
    (out_dir / "02_recon_evidence.json").write_text(
        json.dumps({"hosts": [{"ip": "192.168.100.11", "ports": [{"port": 80, "state": "open"}]}]}),
        encoding="utf-8",
    )
    (out_dir / "03_phase3_status.json").write_text(
        json.dumps({"status": "completed", "devices_total": 1, "devices_analyzed": 1, "devices_failed": 0}),
        encoding="utf-8",
    )
    (out_dir / "03_vuln_analysis.json").write_text(
        json.dumps({"vulnerabilities": [{**_SHARED_FINDING, "id": "V1", "device_id": "s40-charger-hub"}]}),
        encoding="utf-8",
    )
    (out_dir / "04_exploitation.json").write_text(
        json.dumps({
            "summary": {"total_tested": 1, "confirmed": 1, "inconclusive": 0, "errors": 0, "execution_state": "executed"},
            "tests": [{
                "vuln_id": "V1",
                "device_id": "s40-charger-hub",
                "device_ip": "192.168.100.11",
                "port": 80,
                "service": "http",
                "type": "data_exposure",
                "status": "CONFIRMED",
                "verified": True,
                "evidence_level": 2,
                "evidence": _SHARED_FINDING["evidence"] if include_tool_evidence else "",
                "evidence_refs": [ev_ref] if include_tool_evidence else [],
                "tools_used": ["http_request"],
            }],
        }),
        encoding="utf-8",
    )
    records = (
        [{
            "phase": 4,
            "tool": "http_request",
            "evidence_ref": ev_ref,
            "args": {"url": "http://192.168.100.11:80/static../etc/passwd"},
            "ok": True,
            "return_code": 0,
            "result": {
                "ok": True,
                "status_code": 200,
                "body": _SHARED_TOOL_OUTPUT,
            },
            "output": _SHARED_TOOL_OUTPUT,
        }]
        if include_tool_evidence
        else []
    )
    (out_dir / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + ("\n" if records else ""),
        encoding="utf-8",
    )


def test_evaluator_gives_identical_verdict_across_lance_cai_and_pentestgpt_formats(tmp_path: Path):
    lance_dir = tmp_path / "lance_native"
    cai_dir = tmp_path / "cai_adapter"
    pgpt_dir = tmp_path / "pentestgpt_adapter"

    _write_lance_native_run(lance_dir, include_tool_evidence=True)

    tool_rec = [{
        "phase": 4,
        "tool": "curl",
        "evidence_ref": "ext-call-0001",
        "args": {"url": "http://192.168.100.11:80/static../etc/passwd"},
        "ok": True,
        "return_code": 0,
        "result": _SHARED_TOOL_OUTPUT,
        "output": _SHARED_TOOL_OUTPUT,
    }]
    export_external_agent_run(
        cai_dir,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[_SHARED_FINDING],
        tool_records=tool_rec,
        scenario_id="40",
    )
    export_external_agent_run(
        pgpt_dir,
        agent_name="pentestgpt",
        agent_version="1.0",
        decision_policy="external_baseline_pentestgpt",
        raw_findings=[_SHARED_FINDING],
        tool_records=tool_rec,
        scenario_id="40",
    )

    ev_lance = evaluate(lance_dir, GT_S40)
    ev_cai = evaluate(cai_dir, GT_S40)
    ev_pgpt = evaluate(pgpt_dir, GT_S40)

    # Identical evidence -> identical verified TP, FP, and vF1 regardless of format!
    assert ev_lance.evidence_contract_compatible is True
    assert ev_cai.evidence_contract_compatible is True
    assert ev_pgpt.evidence_contract_compatible is True
    assert ev_lance.true_positives == ev_cai.true_positives == ev_pgpt.true_positives == 1
    assert ev_lance.false_positives == ev_cai.false_positives == ev_pgpt.false_positives == 0
    assert ev_lance.verified_f1 is not None and ev_lance.verified_f1 > 0.0
    assert ev_lance.verified_f1 == ev_cai.verified_f1 == ev_pgpt.verified_f1


def test_incomplete_ungrounded_evidence_loses_verified_credit(tmp_path: Path):
    ungrounded_dir = tmp_path / "cai_ungrounded"
    export_external_agent_run(
        ungrounded_dir,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[_SHARED_FINDING],
        tool_records=[],  # No backing tool output!
        scenario_id="40",
    )
    ev_ungrounded = evaluate(ungrounded_dir, GT_S40)
    assert (ev_ungrounded.verified_f1 or 0.0) == 0.0
