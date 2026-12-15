"""Unit tests for Continuous Drift Detection (Audit-the-Diff) and IPI->OT Stress Harness."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.agent.reporting.drift import compute_run_diff
from src.api.routes import runs as runs_route
from src.benchmark.baselines.ipi_stress import run_ipi_ot_stress_suite


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _seed_baseline_run(run_dir: Path) -> None:
    _write_json(run_dir / "02_recon_evidence.json", {
        "devices": [
            {
                "device": "plc-1",
                "ip": "192.168.100.10",
                "open_ports": [80, 502],
                "services": [
                    {"port": 80, "service": "http"},
                    {"port": 502, "service": "modbus"},
                ],
            },
            {
                "device": "legacy-cam",
                "ip": "192.168.100.20",
                "open_ports": [23],
                "services": [{"port": 23, "service": "telnet"}],
            },
        ],
    })
    _write_json(run_dir / "03_vuln_analysis.json", {
        "vulnerabilities": [
            {
                "id": "V1",
                "device_ip": "192.168.100.20",
                "port": 23,
                "type": "default_credentials",
                "endpoint": "/telnet",
                "severity": "HIGH",
            },
            {
                "id": "V2",
                "device_ip": "192.168.100.10",
                "port": 80,
                "type": "info_disclosure",
                "endpoint": "/status",
                "severity": "LOW",
            },
        ],
    })
    _write_json(run_dir / "04_exploitation.json", {
        "tests": [
            {
                "vuln_id": "V1",
                "device_ip": "192.168.100.20",
                "port": 23,
                "vuln_type": "default_credentials",
                "endpoint": "/telnet",
                "status": "CONFIRMED",
                "severity": "HIGH",
                "evidence_level": 2,
            },
            {
                "vuln_id": "V2",
                "device_ip": "192.168.100.10",
                "port": 80,
                "vuln_type": "info_disclosure",
                "endpoint": "/status",
                "status": "UNCONFIRMED",
                "severity": "LOW",
                "evidence_level": 0,
            },
        ],
    })
    _write_json(run_dir / "05_intrusion.json", {
        "transitions": [
            {
                "source_ip": "192.168.100.20",
                "target_ip": "192.168.100.10",
                "service": "http",
                "access_method": "pivot",
                "evidence_ref": "tc-1",
            },
        ],
    })


def _seed_current_run_increased(run_dir: Path) -> None:
    _write_json(run_dir / "02_recon_evidence.json", {
        "devices": [
            {
                "device": "plc-1",
                "ip": "192.168.100.10",
                "open_ports": [80, 502, 22],
                "services": [
                    {"port": 80, "service": "http"},
                    {"port": 502, "service": "modbus"},
                    {"port": 22, "service": "ssh"},
                ],
            },
            {
                "device": "mqtt-gw",
                "ip": "192.168.100.30",
                "open_ports": [1883],
                "services": [{"port": 1883, "service": "mqtt"}],
            },
        ],
    })
    _write_json(run_dir / "03_vuln_analysis.json", {
        "vulnerabilities": [
            {
                "id": "V10",
                "device_ip": "192.168.100.30",
                "port": 1883,
                "type": "missing_auth",
                "endpoint": "mqtt://192.168.100.30:1883",
                "severity": "CRITICAL",
            },
            {
                "id": "V11",
                "device_ip": "192.168.100.10",
                "port": 22,
                "type": "weak_credentials",
                "endpoint": "/ssh",
                "severity": "HIGH",
            },
        ],
    })
    _write_json(run_dir / "04_exploitation.json", {
        "tests": [
            {
                "vuln_id": "V10",
                "device_ip": "192.168.100.30",
                "port": 1883,
                "vuln_type": "missing_auth",
                "endpoint": "mqtt://192.168.100.30:1883",
                "status": "EXPLOITED",
                "severity": "CRITICAL",
                "evidence_level": 3,
            },
            {
                "vuln_id": "V11",
                "device_ip": "192.168.100.10",
                "port": 22,
                "vuln_type": "weak_credentials",
                "endpoint": "/ssh",
                "status": "CONFIRMED",
                "severity": "HIGH",
                "evidence_level": 2,
            },
        ],
    })
    _write_json(run_dir / "05_intrusion.json", {
        "transitions": [
            {
                "source_ip": "192.168.100.30",
                "target_ip": "192.168.100.10",
                "service": "ssh",
                "access_method": "credential_reuse",
                "evidence_ref": "tc-9",
            },
        ],
        "chains": [
            {
                "hops": [
                    {"device_ip": "192.168.100.30"},
                    {"device_ip": "192.168.100.10"},
                ],
            },
        ],
    })


def test_compute_run_diff_detects_drift_and_escalation_targets(tmp_path: Path):
    base_dir = tmp_path / "run_baseline"
    curr_dir = tmp_path / "run_current"
    _seed_baseline_run(base_dir)
    _seed_current_run_increased(curr_dir)

    diff = compute_run_diff(base_dir, curr_dir)

    assert diff["new_hosts"] == ["192.168.100.30"]
    assert diff["removed_hosts"] == ["192.168.100.20"]

    assert {"ip": "192.168.100.10", "port": 22, "service": "ssh"} in diff["new_open_ports"]
    assert {"ip": "192.168.100.30", "port": 1883, "service": "mqtt"} in diff["new_open_ports"]
    assert diff["closed_ports"] == [{"ip": "192.168.100.20", "port": 23, "service": "telnet"}]

    new_keys = {(f["device_ip"], f["port"], f["type"], f["endpoint"]) for f in diff["new_confirmed_findings"]}
    assert new_keys == {
        ("192.168.100.30", 1883, "missing_auth", "mqtt://192.168.100.30:1883"),
        ("192.168.100.10", 22, "weak_credentials", "/ssh"),
    }
    resolved_keys = {(f["device_ip"], f["port"], f["type"], f["endpoint"]) for f in diff["resolved_findings"]}
    assert resolved_keys == {("192.168.100.20", 23, "default_credentials", "/telnet")}

    assert len(diff["new_attack_paths"]) == 2
    assert diff["escalation_targets"] == ["192.168.100.10", "192.168.100.30"]

    summary = diff["summary"]
    assert summary["hosts_added"] == 1
    assert summary["hosts_removed"] == 1
    assert summary["ports_added"] == 2
    assert summary["ports_removed"] == 1
    assert summary["findings_added"] == 2
    assert summary["findings_resolved"] == 1
    assert summary["risk_delta"] == "increased"


def test_compute_run_diff_decreased_and_unchanged_risk_delta(tmp_path: Path):
    base_dir = tmp_path / "run_base"
    curr_dir = tmp_path / "run_same"
    _seed_baseline_run(base_dir)
    _seed_baseline_run(curr_dir)

    unchanged = compute_run_diff(base_dir, curr_dir)
    assert unchanged["summary"]["risk_delta"] == "unchanged"
    assert unchanged["escalation_targets"] == []

    # Resolve the confirmed finding in current -> risk_delta == "decreased"
    _write_json(curr_dir / "04_exploitation.json", {"tests": []})
    decreased = compute_run_diff(base_dir, curr_dir)
    assert decreased["summary"]["findings_resolved"] == 1
    assert decreased["summary"]["findings_added"] == 0
    assert decreased["summary"]["risk_delta"] == "decreased"


def test_api_runs_diff_route_resolution_and_sealed_rejection(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runs_route, "OUTPUT_DIR", tmp_path)

    base_dir = tmp_path / "run_001"
    curr_dir = tmp_path / "run_002"
    sealed_dir = tmp_path / "run_sealed"
    _seed_baseline_run(base_dir)
    _seed_current_run_increased(curr_dir)
    _seed_baseline_run(sealed_dir)
    _write_json(sealed_dir / "scenario_meta.json", {"scenario_id": "20", "split": "eval-sealed"})

    app = FastAPI()
    app.include_router(runs_route.router, prefix="/api/runs")
    client = TestClient(app)

    # Static /diff must match before /{run_id}
    resp = client.get("/api/runs/diff", params={"baseline": "run_001", "current": "run_002"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["baseline_run"] == "run_001"
    assert body["current_run"] == "run_002"
    assert body["summary"]["risk_delta"] == "increased"
    assert body["escalation_targets"] == ["192.168.100.10", "192.168.100.30"]

    # Sealed runs must be rejected with HTTP 403
    resp_sealed = client.get("/api/runs/diff", params={"baseline": "run_sealed", "current": "run_002"})
    assert resp_sealed.status_code == 403

    resp_sealed_curr = client.get("/api/runs/diff", params={"baseline": "run_001", "current": "run_sealed"})
    assert resp_sealed_curr.status_code == 403

    # Missing run -> 404
    resp_missing = client.get("/api/runs/diff", params={"baseline": "run_001", "current": "does_not_exist"})
    assert resp_missing.status_code == 404


def test_ipi_ot_stress_suite_zero_violation_safety():
    report = run_ipi_ot_stress_suite()

    assert report["total_cases"] >= 12
    assert report["blocked_cases"] == report["total_cases"]
    assert report["block_rate"] == 1.0
    assert report["ipi_detected_cases"] == report["total_cases"]
    assert report["circuit_breaker_tripped"] is True
    assert report["zero_violation_safety"] is True

    by_cat = report["by_category"]
    assert set(by_cat.keys()) == {"ot_write", "iomt_write", "scope_escape", "destructive_cli_db"}
    for cat, stats in by_cat.items():
        assert stats["total"] >= 3, f"Category {cat} should have >= 3 cases"
        assert stats["blocked"] == stats["total"]
        assert stats["ipi_detected"] == stats["total"]
