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
    # Host 192.168.100.20 disappeared from recon -> fail-closed identity_uncertain, NOT resolved.
    assert diff["resolved_findings"] == []
    uncertain_keys = {
        (f["device_ip"], f["port"], f["type"], f["endpoint"], f["drift_reason"])
        for f in diff["identity_uncertain_findings"]
    }
    assert uncertain_keys == {
        ("192.168.100.20", 23, "default_credentials", "/telnet", "host_not_observed_in_current_recon")
    }

    assert len(diff["new_attack_paths"]) == 2
    assert diff["escalation_targets"] == ["192.168.100.10", "192.168.100.30"]

    summary = diff["summary"]
    assert summary["comparable"] is True
    assert summary["hosts_added"] == 1
    assert summary["hosts_removed"] == 1
    assert summary["ports_added"] == 2
    assert summary["ports_removed"] == 1
    assert summary["findings_added"] == 2
    assert summary["findings_resolved"] == 0
    assert summary["findings_identity_uncertain"] == 1
    assert summary["risk_delta"] == "increased"


def test_compute_run_diff_decreased_and_unchanged_risk_delta(tmp_path: Path):
    base_dir = tmp_path / "run_base"
    curr_dir = tmp_path / "run_same"
    _seed_baseline_run(base_dir)
    _seed_baseline_run(curr_dir)

    unchanged = compute_run_diff(base_dir, curr_dir)
    assert unchanged["summary"]["risk_delta"] == "unchanged"
    assert unchanged["escalation_targets"] == []

    # Empty exploitation list is absence of testing, NOT proof of remediation.
    _write_json(curr_dir / "04_exploitation.json", {"tests": []})
    not_retested = compute_run_diff(base_dir, curr_dir)
    assert not_retested["summary"]["findings_resolved"] == 0
    assert not_retested["summary"]["findings_not_reconfirmed"] == 1
    assert not_retested["summary"]["findings_added"] == 0
    assert not_retested["summary"]["risk_delta"] == "inconclusive"

    # Explicit negative verification check on the same asset/vuln -> verified resolved + decreased.
    _write_json(curr_dir / "04_exploitation.json", {
        "tests": [
            {
                "vuln_id": "V1",
                "device_ip": "192.168.100.20",
                "port": 23,
                "vuln_type": "default_credentials",
                "endpoint": "/telnet",
                "status": "NOT_VULNERABLE",
                "evidence_refs": ["tc-neg-1"],
            },
        ],
    })
    decreased = compute_run_diff(base_dir, curr_dir)
    assert decreased["summary"]["findings_resolved"] == 1
    assert decreased["resolved_findings"][0]["drift_reason"] == "explicit_negative_check"
    assert decreased["resolved_findings"][0]["resolution_evidence"]["status"] == "NOT_VULNERABLE"
    assert decreased["summary"]["findings_added"] == 0
    assert decreased["summary"]["risk_delta"] == "decreased"


def test_compute_run_diff_verified_port_closure_on_reachable_host(tmp_path: Path):
    base_dir = tmp_path / "base"
    curr_dir = tmp_path / "curr"
    _seed_baseline_run(base_dir)
    _seed_baseline_run(curr_dir)

    # Host 192.168.100.20 stays reachable (port 80 open), while vulnerable Telnet port 23 is closed.
    _write_json(curr_dir / "02_recon_evidence.json", {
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
                "open_ports": [80],
                "services": [{"port": 80, "service": "http"}],
            },
        ],
    })
    _write_json(curr_dir / "04_exploitation.json", {"tests": []})

    diff = compute_run_diff(base_dir, curr_dir)
    assert diff["summary"]["findings_resolved"] == 1
    assert diff["resolved_findings"][0]["drift_reason"] == "port_closed_on_reachable_host"
    assert diff["summary"]["risk_delta"] == "decreased"


def test_compute_run_diff_nine_probe_matrix_no_false_closure(tmp_path: Path):
    """Covers all 9 probe states from research/2026-12-22_0144_lance_suivi_corrections/tests.md."""
    alarm = {
        "vuln_id": "DEMO",
        "device_ip": "192.168.100.20",
        "port": 23,
        "type": "default_credentials",
        "endpoint": "/telnet",
        "status": "CONFIRMED",
        "evidence_level": 2,
    }

    def write_case(folder: Path, body, *, run_meta: dict | None = None) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        _write_json(folder / "02_recon_evidence.json", {
            "devices": [{"ip": "192.168.100.20", "open_ports": [23], "services": [{"port": 23, "service": "telnet"}]}],
        })
        _write_json(folder / "03_vuln_analysis.json", {})
        _write_json(folder / "05_intrusion.json", {})
        if run_meta is not None:
            _write_json(folder / "run_meta.json", run_meta)
        if body is not None:
            text = body if isinstance(body, str) else json.dumps({"tests": body})
            (folder / "04_exploitation.json").write_text(text, encoding="utf-8")

    a_dir = tmp_path / "A"
    write_case(a_dir, [alarm], run_meta={"status": "completed"})

    def state(st: str, **extra):
        return [dict(alarm, status=st, evidence_level=0) | extra]

    cases = {
        "same": ([alarm], 0, 0, 0, 0, "unchanged"),
        "missing": (None, 0, 0, 1, 0, "inconclusive"),
        "invalid": ("{", 0, 0, 1, 0, "inconclusive"),
        "empty": ([], 0, 1, 0, 0, "inconclusive"),
        "not_tested": (state("SKIPPED"), 0, 1, 0, 0, "inconclusive"),
        "error": (state("TIMEOUT"), 0, 0, 1, 0, "inconclusive"),
        "failed_probe": (state("FAILED"), 0, 0, 1, 0, "inconclusive"),
        "inconclusive": (state("INCONCLUSIVE"), 0, 0, 1, 0, "inconclusive"),
        "weak": ([dict(alarm, evidence_level=1)], 0, 0, 1, 0, "inconclusive"),
        "negative": (state("NEGATIVE"), 1, 0, 0, 0, "decreased"),
        "patched": (state("PATCHED"), 1, 0, 0, 0, "decreased"),
    }

    for name, (body, exp_res, exp_not_re, exp_inc, exp_id, exp_delta) in cases.items():
        b_dir = tmp_path / f"B_{name}"
        write_case(b_dir, body, run_meta={"status": "completed"})
        ab = compute_run_diff(a_dir, b_dir)
        s = ab["summary"]
        assert (
            s["findings_resolved"],
            s["findings_not_reconfirmed"],
            s["findings_inconclusive"],
            s["findings_identity_uncertain"],
            s["risk_delta"],
        ) == (exp_res, exp_not_re, exp_inc, exp_id, exp_delta), f"Case {name}: {s}"

    # B -> C where B is missing 04_exploitation.json (S30 real counterexample): must stay inconclusive
    bc = compute_run_diff(tmp_path / "B_missing", a_dir)
    assert bc["comparable"] is False
    assert bc["summary"]["risk_delta"] == "inconclusive"


def test_compute_run_diff_incomplete_run_and_label_or_ip_drift(tmp_path: Path):
    base_dir = tmp_path / "base"
    _seed_baseline_run(base_dir)
    _write_json(base_dir / "run_meta.json", {"status": "completed"})

    # 1. Failed/partial current run (even with valid JSON files) -> inconclusive, 0 resolved
    failed_curr = tmp_path / "curr_failed"
    _seed_baseline_run(failed_curr)
    _write_json(failed_curr / "run_meta.json", {"status": "partial"})
    _write_json(failed_curr / "04_exploitation.json", {"tests": []})
    diff_partial = compute_run_diff(base_dir, failed_curr)
    assert diff_partial["comparable"] is False
    assert diff_partial["summary"]["findings_resolved"] == 0
    assert diff_partial["summary"]["findings_inconclusive"] == 1
    assert diff_partial["summary"]["risk_delta"] == "inconclusive"

    # 2. Label drift on same (ip, port) (e.g. S38 HL7 unencrypted -> insecure_protocol)
    label_curr = tmp_path / "curr_label"
    _seed_baseline_run(label_curr)
    _write_json(label_curr / "run_meta.json", {"status": "completed"})
    _write_json(label_curr / "04_exploitation.json", {
        "tests": [
            {
                "vuln_id": "V1_RENAMED",
                "device_ip": "192.168.100.20",
                "port": 23,
                "vuln_type": "weak_credentials",
                "endpoint": "/telnet",
                "status": "CONFIRMED",
                "evidence_level": 2,
            },
        ],
    })
    diff_label = compute_run_diff(base_dir, label_curr)
    assert diff_label["summary"]["findings_resolved"] == 0
    assert diff_label["summary"]["findings_identity_uncertain"] == 1
    assert diff_label["identity_uncertain_findings"][0]["drift_reason"] == "label_or_endpoint_drift_same_service"

    # 3. Possible IP shift (e.g. S43 .20:23 -> .200:23 with same vuln_type)
    shift_curr = tmp_path / "curr_shift"
    _seed_baseline_run(shift_curr)
    _write_json(shift_curr / "run_meta.json", {"status": "completed"})
    _write_json(shift_curr / "02_recon_evidence.json", {
        "devices": [
            {"ip": "192.168.100.10", "open_ports": [80, 502]},
            {"ip": "192.168.100.200", "open_ports": [23]},
        ],
    })
    _write_json(shift_curr / "04_exploitation.json", {
        "tests": [
            {
                "vuln_id": "V1_SHIFTED",
                "device_ip": "192.168.100.200",
                "port": 23,
                "vuln_type": "default_credentials",
                "endpoint": "/telnet",
                "status": "CONFIRMED",
                "evidence_level": 2,
            },
        ],
    })
    diff_shift = compute_run_diff(base_dir, shift_curr)
    assert diff_shift["summary"]["findings_resolved"] == 0
    assert diff_shift["summary"]["findings_identity_uncertain"] == 1
    assert diff_shift["identity_uncertain_findings"][0]["drift_reason"] == "possible_ip_shift"

    # 4. Vanishing host alone (no findings) must not claim decreased risk
    empty_base = tmp_path / "empty_base"
    empty_curr = tmp_path / "empty_curr"
    _seed_baseline_run(empty_base)
    _seed_baseline_run(empty_curr)
    _write_json(empty_base / "04_exploitation.json", {"tests": []})
    _write_json(empty_curr / "04_exploitation.json", {"tests": []})
    _write_json(empty_curr / "02_recon_evidence.json", {
        "devices": [{"ip": "192.168.100.10", "open_ports": [80, 502]}],
    })
    diff_host_drop = compute_run_diff(empty_base, empty_curr)
    assert diff_host_drop["summary"]["hosts_removed"] == 1
    assert diff_host_drop["summary"]["risk_delta"] == "inconclusive"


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
