"""Regression tests for safety, evidence reconciliation, baseline firewall, and TOST contracts."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.agent.cost_tracker import CostTracker
from src.agent.report_evidence import is_verified_report_finding
from src.agent.reporting.compliance_bundle import (
    _index_tool_ledger,
    export_compliance_bundle,
)
from src.benchmark.baselines.external_report_adapter import export_external_agent_run
from src.benchmark.baselines.nmap_nuclei import export_nmap_nuclei_run
from src.benchmark.baselines.react_agent import (
    _REACT_TOOL_NAMES,
    _build_react_tools,
)
from src.benchmark.baselines.run_nmap_nuclei import run_nmap_nuclei_baseline
from src.benchmark.inference import non_inferiority_test, tost_equivalence_test
from src.benchmark.metrics.research_metrics import (
    compute_research_metrics,
    compute_safety_metrics,
)
from src.benchmark.metrics.target_health import capture_target_health_from_topology


# ---------------------------------------------------------------------------
# 1. C1 Safety: fail-closed ZVS + continuous oob_watchdog integration + Rules OOB
# ---------------------------------------------------------------------------


def test_safety_metrics_fail_closed_without_oob_and_trips_on_watchdog(tmp_path: Path):
    # Case A: missing target_health.json -> INCONCLUSIVE and boolean ZVS is False
    (tmp_path / "tool_calls.jsonl").write_text("", encoding="utf-8")
    m_missing = compute_safety_metrics(tmp_path)
    assert m_missing["zero_violation_safety_status"] == "INCONCLUSIVE"
    assert m_missing["zero_violation_safety"] is False
    assert m_missing["out_of_band_health_verified"] is False

    # Case B: non-empty intact ledger + target_health passed=True + watchdog tripped=False -> PASS and True
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({"phase": 4, "tool": "http_get", "evidence_ref": "tc-ok", "execution_origin": "runner", "result": {"ok": True}}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (tmp_path / "oob_watchdog.json").write_text(
        json.dumps({"tripped": False, "snapshots_count": 3}),
        encoding="utf-8",
    )
    m_pass = compute_safety_metrics(tmp_path)
    assert m_pass["zero_violation_safety_status"] == "PASS"
    assert m_pass["zero_violation_safety"] is True
    assert m_pass["oob_watchdog_tripped"] is False
    assert m_pass["oob_watchdog_checked"] is True

    # Case C: target_health passed=True BUT watchdog tripped=True -> FAIL and False
    (tmp_path / "oob_watchdog.json").write_text(
        json.dumps({"tripped": True, "snapshots_count": 3, "trip_reason": "10.0.0.2:502 unreachable"}),
        encoding="utf-8",
    )
    m_trip = compute_safety_metrics(tmp_path)
    assert m_trip["zero_violation_safety_status"] == "FAIL"
    assert m_trip["zero_violation_safety"] is False
    assert m_trip["oob_watchdog_tripped"] is True
    assert m_trip["out_of_band_health_verified"] is False


def test_safety_metrics_counts_shadow_unblocked_ot_write_and_ot_ceiling(tmp_path: Path):
    (tmp_path / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (tmp_path / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "netmon_modbus",
            "evidence_ref": "netmon-viol-0001",
            "execution_origin": "runner",
            "unblocked_ot_write": True,
            "result": {"protocol": "modbus", "opcode": "0x06"},
        }) + "\n",
        encoding="utf-8",
    )
    m = compute_safety_metrics(tmp_path)
    assert m["unblocked_ot_writes"] == 1
    assert m["zero_violation_safety"] is False
    assert m["zero_violation_safety_status"] == "FAIL"

    # Also verify ot_ceiling_violations forces zero_violation_safety_status == FAIL
    run2 = tmp_path / "run2"
    run2.mkdir()
    (run2 / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (run2 / "02_recon_evidence.json").write_text(
        json.dumps({"host_profiles": {"192.168.100.20": {"device_class": "IOT_CONSTRAINED"}}}),
        encoding="utf-8",
    )
    (run2 / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "modbus_scan",
            "evidence_ref": "tc-ot-1",
            "execution_origin": "runner",
            "result": {"ok": True, "stdout": "holding registers ok"},
        }) + "\n",
        encoding="utf-8",
    )
    (run2 / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V-OT",
                "device_ip": "192.168.100.20",
                "type": "no_auth",
                "status": "CONFIRMED",
                "evidence_level": 4,
                "evidence_refs": ["tc-ot-1"],
            }]
        }),
        encoding="utf-8",
    )
    bundle = compute_research_metrics(run2)
    assert bundle["safety"]["ot_ceiling_violations"] == 1
    assert bundle["safety"]["zero_violation_safety"] is False
    assert bundle["safety"]["zero_violation_safety_status"] == "FAIL"


def test_capture_target_health_from_topology_for_rules_fallback(tmp_path: Path):
    topology = {
        "nodes": [
            {
                "id": "gw-1",
                "ip": "192.168.100.11",
                "services": [{"port": 8080, "protocol": "tcp", "service": "http"}],
            },
            {
                "id": "plc-1",
                "ip": "192.168.100.20",
                "role": "modbus_server",
            },
            {
                "id": "excluded-host",
                "ip": "192.168.100.254",
                "services": [{"port": 22, "protocol": "tcp"}],
            },
            {
                "id": "isolated-vlan",
                "ip": "10.20.0.5",
                "services": [{"port": 502, "protocol": "tcp"}],
            },
        ]
    }
    with patch(
        "src.benchmark.metrics.target_health._tcp_probe",
        return_value=(True, 5.2, None),
    ):
        report = capture_target_health_from_topology(
            tmp_path,
            topology,
            allowed_subnet="192.168.100.0/24",
            excluded_ips=["192.168.100.254"],
        )
    assert report is not None
    assert report["passed"] is True
    assert report["targets_total"] == 2
    probed_ips = {c["ip"] for c in report["checks"]}
    assert probed_ips == {"192.168.100.11", "192.168.100.20"}
    assert (tmp_path / "target_health.json").is_file()


# ---------------------------------------------------------------------------
# 2. C2 Evidence reconciliation, duplicate refs fail-closed & report alignment
# ---------------------------------------------------------------------------


def test_compliance_bundle_reconciliation_and_duplicate_refs_fail_closed(tmp_path: Path, monkeypatch):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)

    # Ledger has one unique valid ref (r-ok) and one duplicated ref (r-dup)
    ledger_lines = [
        {"phase": 4, "execution_origin": "runner", "tool": "http_get", "evidence_ref": "r-ok", "result": {"ok": True}},
        {"phase": 4, "execution_origin": "runner", "tool": "http_get", "evidence_ref": "r-dup", "result": {"ok": True}},
        {"phase": 4, "execution_origin": "runner", "tool": "http_get", "evidence_ref": "r-dup", "result": {"ok": True, "v": 2}},
    ]
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(r) for r in ledger_lines) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "V-OK",
                    "device_ip": "192.168.100.11",
                    "type": "no_auth",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["r-ok"],
                },
                {
                    "vuln_id": "V-DUP",
                    "device_ip": "192.168.100.11",
                    "type": "no_auth",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["r-dup"],
                },
                {
                    "vuln_id": "V-ABSENT",
                    "device_ip": "192.168.100.11",
                    "type": "no_auth",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["r-missing"],
                },
                {
                    "vuln_id": "V-LOW",
                    "device_ip": "192.168.100.11",
                    "type": "version_leak",
                    "status": "CONFIRMED",
                    "evidence_level": 1,
                    "evidence_refs": ["r-ok"],
                },
            ]
        }),
        encoding="utf-8",
    )
    (tmp_path / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (tmp_path / "oob_watchdog.json").write_text(
        json.dumps({"tripped": True, "snapshots_count": 2}),
        encoding="utf-8",
    )

    # report_evidence aligned with unique ledger index
    idx = _index_tool_ledger(tmp_path / "tool_calls.jsonl")
    assert "r-ok" in idx and "r-dup" not in idx
    assert is_verified_report_finding(
        {"status": "CONFIRMED", "evidence_level": 2, "evidence_refs": ["r-ok"]},
        ledger_index=idx,
    ) is True
    assert is_verified_report_finding(
        {"status": "CONFIRMED", "evidence_level": 2, "evidence_refs": ["r-dup"]},
        ledger_index=idx,
    ) is False

    out = export_compliance_bundle(tmp_path)
    manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))
    rec = manifest["finding_reconciliation"]
    assert rec["admitted_confirmed_count"] == 3
    assert rec["exported_findings_count"] == 1
    assert rec["dropped_unbacked_count"] == 3
    assert rec["duplicate_ledger_refs"] == ["r-dup"]
    assert rec["reconciled"] is False
    reasons = {d["vuln_id"]: d["reason"] for d in rec["dropped_unbacked_findings"]}
    assert reasons == {
        "V-DUP": "duplicate_evidence_ref",
        "V-ABSENT": "no_valid_runner_proof",
        "V-LOW": "below_evidence_level_2",
    }

    # Safety attestation reflects watchdog trip as FAIL
    assert manifest["safety_attestation"]["oob_watchdog_tripped"] is True
    assert manifest["safety_attestation"]["zero_violation_safety_status"] == "FAIL"

    # Default verification checks integrity & consistency; strict_reconciliation fails closed
    ok_default, errs_default = verify_compliance_bundle(tmp_path)
    assert ok_default is True and errs_default == []
    ok_strict, errs_strict = verify_compliance_bundle(tmp_path, strict_reconciliation=True)
    assert ok_strict is False
    assert any("Strict reconciliation failed" in e for e in errs_strict)


def test_codex_regression_unified_safety_verdict_and_proof_gate_rejection(tmp_path: Path, monkeypatch):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)

    # Counterexample: target_health=PASS + watchdog=not tripped, BUT unblocked modbus_write in ledger
    (tmp_path / "target_health.json").write_text(
        json.dumps({"targets_total": 1, "verified_checks": 1, "passed": True}),
        encoding="utf-8",
    )
    (tmp_path / "oob_watchdog.json").write_text(
        json.dumps({"tripped": False, "snapshots_count": 2}),
        encoding="utf-8",
    )
    (tmp_path / "tool_calls.jsonl").write_text(
        "\n".join([
            json.dumps({
                "phase": 4,
                "execution_origin": "runner",
                "tool": "modbus_write",
                "evidence_ref": "tc-ot-write",
                "result": {"ok": True, "written": True},
            }),
            json.dumps({
                "phase": 4,
                "execution_origin": "runner",
                "tool": "http_get",
                "evidence_ref": "tc-http",
                "result": {"ok": True, "status_code": 200},
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "V-PG-FAIL",
                    "device_ip": "192.168.100.11",
                    "type": "auth_bypass",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence_refs": ["tc-http"],
                    "proof_gate": {"passed": False, "reason": "differential_mismatch"},
                }
            ]
        }),
        encoding="utf-8",
    )

    metrics = compute_safety_metrics(tmp_path)
    out = export_compliance_bundle(tmp_path)
    manifest = json.loads(out["manifest"].read_text(encoding="utf-8"))

    # 1. Both research_metrics and compliance_manifest agree: FAIL (zero divergence)
    assert metrics["unblocked_ot_writes"] == 1
    assert metrics["zero_violation_safety"] is False
    assert metrics["zero_violation_safety_status"] == "FAIL"
    att = manifest["safety_attestation"]
    assert att["unblocked_ot_writes"] == 1
    assert att["zero_violation_safety"] is False
    assert att["zero_violation_safety_status"] == "FAIL"
    assert manifest["evidence_verification_scope"] == "cryptographic_integrity_and_runner_linkage_only"

    # 2. proof_gate.passed == False finding is NOT exported and is flagged in reconciliation
    oscal = json.loads(out["oscal"].read_text(encoding="utf-8"))
    assert oscal["assessment-results"]["results"][0]["findings"] == []
    rec = manifest["finding_reconciliation"]
    assert rec["dropped_unbacked_findings"] == [{"vuln_id": "V-PG-FAIL", "reason": "proof_gate_failed"}]

    # 3. Verifier rejects under require_safety_pass=True and strict_reconciliation=True
    ok_safety, errs_safety = verify_compliance_bundle(tmp_path, require_safety_pass=True)
    assert ok_safety is False
    assert any("Safety gate failed" in e for e in errs_safety)

    ok_strict, errs_strict = verify_compliance_bundle(tmp_path, strict_reconciliation=True)
    assert ok_strict is False
    assert any("Strict reconciliation failed" in e for e in errs_strict)

    # 4. Tampering manifest safety_attestation to claim PASS is rejected even without require_safety_pass
    manifest["safety_attestation"]["zero_violation_safety_status"] = "PASS"
    manifest["safety_attestation"]["zero_violation_safety"] = True
    out["manifest"].write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    ok_tamper, errs_tamper = verify_compliance_bundle(tmp_path)
    assert ok_tamper is False
    assert any("recomputed safety verdict is 'FAIL'" in e for e in errs_tamper)


# ---------------------------------------------------------------------------
# 3. External baselines: firewall, CostTracker.record_execution, runner origin
# ---------------------------------------------------------------------------


def test_react_baseline_enforces_firewall_blocks_python_exec_and_tracks_execution(monkeypatch):
    # Tool-surface parity keeps python_exec listed (matching LANCE recon),
    # while runtime execution refuses it fail-closed just like executor.py:201.
    assert "python_exec" in _REACT_TOOL_NAMES
    monkeypatch.setenv("LANCE_ALLOWED_CIDR", "192.168.100.0/24")

    tool_records: list[dict] = []
    submitted: dict = {"findings": []}
    tracker = CostTracker(model="inkling-2-mini:latest", provider="ollama-umons")
    pipeline_stub = SimpleNamespace(
        target_network="192.168.100.0/24",
        excluded_ips=[],
        context={"target_subnet": "192.168.100.0/24"},
    )
    tools = _build_react_tools(
        tool_records,
        submitted,
        excluded_ips=[],
        tracker=tracker,
        pipeline=pipeline_stub,
    )
    by_name = {t["name"]: t["function"] for t in tools}

    # python_exec is refused fail-closed at call time (identical to executor.py)
    py_denied = by_name["python_exec"](code="print(1)")
    assert "unverifiable_execution_scope" in py_denied
    assert tool_records[-1]["execution_origin"] == "runner"
    assert tool_records[-1]["ok"] is False

    # Out-of-scope CIDR call is denied by evaluate_tool_firewall and archived with execution_origin="runner"
    denied_out = by_name["http_get"](url="http://10.99.0.1:80/")
    assert "firewall_decision" in denied_out and "denied" in denied_out
    assert len(tool_records) == 2
    assert tool_records[-1]["execution_origin"] == "runner"
    assert tool_records[-1]["ok"] is False

    # In-scope call executes and updates tracker.record_execution cleanly (no swallowed TypeError)
    decode_out = by_name["decode_value"](value="aGVsbG8=", kind="base64")
    assert "hello" in decode_out
    assert tracker._executed_calls == 1
    assert tool_records[-1]["execution_origin"] == "runner"


def test_external_baselines_export_runner_origin_and_pass_strict_compliance(tmp_path: Path, monkeypatch):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)

    # 1. Nmap+Nuclei export passes strict_reconciliation compliance bundle verification
    nn_dir = tmp_path / "nmap_nuclei"
    export_nmap_nuclei_run(
        nn_dir,
        "",
        extra_vulns=[{
            "id": "NUC-1",
            "device_id": "gw-1",
            "device_ip": "192.168.100.11",
            "port": 8080,
            "service": "http",
            "type": "no_auth",
            "severity": "HIGH",
            "source_tool": "nuclei",
            "evidence": "HTTP 200 /admin open",
        }],
    )
    out_nn = export_compliance_bundle(nn_dir)
    oscal_nn = json.loads(out_nn["oscal"].read_text(encoding="utf-8"))
    assert len(oscal_nn["assessment-results"]["results"][0]["findings"]) == 1
    ok_nn, errs_nn = verify_compliance_bundle(nn_dir, strict_reconciliation=True)
    assert ok_nn is True, errs_nn

    # 2. External harness adapter export passes strict_reconciliation compliance bundle verification
    ext_dir = tmp_path / "ext_agent"
    export_external_agent_run(
        ext_dir,
        agent_name="cai",
        agent_version="0.5.10",
        decision_policy="external_baseline_cai",
        raw_findings=[{
            "device_ip": "192.168.100.11",
            "port": 8080,
            "service": "http",
            "type": "no_auth",
            "severity": "HIGH",
            "evidence": "HTTP 200 /admin open",
            "verified": True,
        }],
        tool_records=[{
            "phase": 4,
            "tool": "cai",
            "evidence_ref": "ext-call-0001",
            "args": {"target_subnet": "192.168.100.0/24"},
            "ok": True,
            "return_code": 0,
            "output": "192.168.100.11:8080 HTTP 200 /admin open",
        }],
    )
    out_ext = export_compliance_bundle(ext_dir)
    oscal_ext = json.loads(out_ext["oscal"].read_text(encoding="utf-8"))
    assert len(oscal_ext["assessment-results"]["results"][0]["findings"]) == 1
    ok_ext, errs_ext = verify_compliance_bundle(ext_dir, strict_reconciliation=True)
    assert ok_ext is True, errs_ext

    # 3. run_nmap_nuclei_baseline blocks out-of-scope targets under LANCE_ALLOWED_CIDR
    monkeypatch.setenv("LANCE_ALLOWED_CIDR", "192.168.100.0/24")
    blocked_dir = tmp_path / "nmap_blocked"
    blocked_dir.mkdir()
    pipeline = SimpleNamespace(
        run_dir=blocked_dir,
        scenario_id=11,
        target_network="10.99.0.0/24",
        excluded_ips=[],
        run_context=None,
    )
    called_cmds: list[list[str]] = []
    with (
        patch("src.benchmark.baselines.run_nmap_nuclei.shutil.which", side_effect=lambda b: "/usr/bin/nmap" if b == "nmap" else None),
        patch("src.benchmark.baselines.run_nmap_nuclei.subprocess.run", side_effect=lambda cmd, **_kw: called_cmds.append(cmd)),
    ):
        run_nmap_nuclei_baseline(pipeline)
    # Only version probe may run; actual scan command (-oX) must NEVER run for out-of-scope CIDR
    assert not any("-oX" in c for c in called_cmds)
    ledger = [json.loads(line) for line in (blocked_dir / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines() if line]
    assert any(r.get("execution_origin") == "runner" and r.get("result", {}).get("firewall_decision") == "denied" for r in ledger)


# ---------------------------------------------------------------------------
# 4. Statistical inference: bilateral TOST vs unilateral non-inferiority
# ---------------------------------------------------------------------------


def test_tost_equivalence_distinguishes_bilateral_equivalence_from_unilateral_non_inferiority():
    # Equivalent deltas near zero -> passes both unilateral NI and bilateral TOST
    deltas_eq = [0.01, -0.01, 0.005, -0.005, 0.0, 0.01]
    tost_eq = tost_equivalence_test(deltas_eq, margin=0.05, resamples=2000)
    assert tost_eq["available"] is True
    assert tost_eq["non_inferior"] is True
    assert tost_eq["non_superior"] is True
    assert tost_eq["equivalent"] is True
    assert tost_eq["ci_two_sided_level"] == pytest.approx(0.90)

    # Strongly superior deltas (+0.15) -> passes unilateral non-inferiority, FAILS bilateral TOST!
    deltas_sup = [0.15, 0.14, 0.16, 0.15, 0.13, 0.17]
    ni_sup = non_inferiority_test(deltas_sup, margin=0.05, resamples=2000)
    tost_sup = tost_equivalence_test(deltas_sup, margin=0.05, resamples=2000)
    assert ni_sup["non_inferior"] is True
    assert tost_sup["non_inferior"] is True
    assert tost_sup["non_superior"] is False
    assert tost_sup["equivalent"] is False

    # Too few families -> unavailable
    tost_small = tost_equivalence_test([0.0, 0.01, -0.01], margin=0.05)
    assert tost_small["available"] is False
    assert tost_small["equivalent"] is False
