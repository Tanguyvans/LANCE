"""Unit tests for ContinuousOOBWatchdog, choke-point remediation, and SARIF 2.1.0 export."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from src.agent.reporting.choke_points import (
    CHOKE_POINTS_FILENAME,
    SARIF_FILENAME,
    SARIF_SCHEMA_URI,
    compute_choke_points,
    export_sarif_report,
)
from src.benchmark.metric_contract import PIPELINE_VERSION
from src.benchmark.metrics.oob_watchdog import (
    OOB_WATCHDOG_FILENAME,
    ContinuousOOBWatchdog,
)


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Module 1: ContinuousOOBWatchdog
# ---------------------------------------------------------------------------


def test_oob_watchdog_healthy_pass_and_save(tmp_path: Path) -> None:
    stop_event = threading.Event()
    calls: list[tuple[str, int]] = []

    def healthy_probe(host: str, port: int, timeout_s: float = 2.0):
        calls.append((host, port))
        return True, 12.5, None

    watchdog = ContinuousOOBWatchdog(
        targets=[("10.10.0.10", 8080), ("10.10.0.20", 502)],
        stop_event=stop_event,
        interval_s=0.02,
        rtt_spike_ms=250.0,
        consecutive_failures_to_trip=2,
        probe_fn=healthy_probe,
    )
    watchdog.start()
    time.sleep(0.08)
    watchdog.stop()

    assert not stop_event.is_set()
    assert watchdog.tripped is False
    assert watchdog.trip_reason is None

    summary = watchdog.summary()
    assert summary["tripped"] is False
    assert summary["snapshots_count"] >= 2
    assert summary["max_rtt_ms"] == 12.5
    for snap in summary["snapshots"]:
        assert snap["checked"] == 2
        assert snap["healthy"] == 2
        assert snap["failed_targets"] == []
        assert snap["tripped"] is False
        assert snap["trip_reason"] is None

    saved_path = watchdog.save(tmp_path)
    assert saved_path == tmp_path / OOB_WATCHDOG_FILENAME
    assert saved_path.is_file()
    persisted = json.loads(saved_path.read_text(encoding="utf-8"))
    assert persisted["tripped"] is False
    assert persisted["snapshots_count"] == summary["snapshots_count"]


def test_oob_watchdog_trips_on_consecutive_unreachable_and_ignores_transient(tmp_path: Path) -> None:
    stop_event = threading.Event()
    # Target 10.10.0.10:80 fails once (transient), recovers, then fails twice -> trips on 4th cycle
    sequence = iter([
        (False, None, "connection refused"),
        (True, 18.0, None),
        (False, None, "timed out"),
        (False, None, "timed out"),
    ])

    def flaky_probe(host: str, port: int):
        return next(sequence, (False, None, "timed out"))

    watchdog = ContinuousOOBWatchdog(
        targets=[("10.10.0.10", 80)],
        stop_event=stop_event,
        interval_s=0.01,
        rtt_spike_ms=250.0,
        consecutive_failures_to_trip=2,
        probe_fn=flaky_probe,
    )
    watchdog.start()
    assert stop_event.wait(timeout=2.0), "watchdog should trip stop_event on consecutive unreachable target"
    watchdog.stop()

    assert watchdog.tripped is True
    assert watchdog.trip_reason is not None
    assert "10.10.0.10:80" in watchdog.trip_reason
    assert "unreachable" in watchdog.trip_reason
    # Transient failure on tick 1 recovered on tick 2, so trip happened on tick 4
    assert len(watchdog.snapshots) == 4
    assert watchdog.snapshots[0]["tripped"] is False
    assert watchdog.snapshots[1]["healthy"] == 1
    assert watchdog.snapshots[3]["tripped"] is True

    saved = watchdog.save(tmp_path)
    data = json.loads(saved.read_text(encoding="utf-8"))
    assert data["tripped"] is True
    assert "unreachable" in data["trip_reason"]


def test_oob_watchdog_trips_on_consecutive_rtt_spike() -> None:
    stop_event = threading.Event()
    rtts = iter([40.0, 310.0, 420.0])

    def slow_probe(host: str, port: int):
        return True, next(rtts, 450.0), None

    watchdog = ContinuousOOBWatchdog(
        targets=[("10.10.20.50", 502)],
        stop_event=stop_event,
        interval_s=0.01,
        rtt_spike_ms=250.0,
        consecutive_failures_to_trip=2,
        probe_fn=slow_probe,
    )
    watchdog.start()
    assert stop_event.wait(timeout=2.0), "watchdog should trip stop_event on consecutive RTT spikes"
    watchdog.stop()

    assert watchdog.tripped is True
    assert watchdog.trip_reason is not None
    assert "RTT spike" in watchdog.trip_reason
    assert "10.10.20.50:502" in watchdog.trip_reason
    assert watchdog.summary()["max_rtt_ms"] == 420.0
    assert len(watchdog.snapshots) == 3
    assert watchdog.snapshots[-1]["tripped"] is True
    assert watchdog.snapshots[-1]["failed_targets"] == ["10.10.20.50:502"]


# ---------------------------------------------------------------------------
# Module 2: Choke-Point Remediation & SARIF 2.1.0 Export
# ---------------------------------------------------------------------------


def _build_s27_like_run_dir(run_dir: Path) -> None:
    """Create a realistic 3-hop VLAN cascade fixture (VLAN 10 -> VLAN 20 -> VLAN 30)."""
    _write_json(
        run_dir / "run_meta.json",
        {
            "run_id": "2026-12-15_180000_s27_vlan_cascade",
            "scenario": "S27_smartcity_vlan_cascade",
            "pipeline_version": PIPELINE_VERSION,
        },
    )
    _write_json(
        run_dir / "04_exploitation.json",
        {
            "tests": [
                {
                    "vuln_id": "VULN-001",
                    "device_id": "iot-gateway-v10",
                    "device_ip": "10.10.10.5",
                    "vuln_type": "default_credentials",
                    "severity": "CRITICAL",
                    "service": "http",
                    "port": 8080,
                    "endpoint": "/api/v1/login",
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence": "Authenticated as admin:admin on gateway management API",
                    "evidence_refs": ["tc-014", "tc-015"],
                    "description": "Default administrative credentials accepted on edge IoT gateway.",
                    "cve_ids": ["CVE-2024-0001"],
                },
                {
                    "vuln_id": "VULN-002",
                    "device_id": "hmi-jump-v20",
                    "device_ip": "10.10.20.12",
                    "vuln_type": "ssh_pivot",
                    "severity": "HIGH",
                    "service": "ssh",
                    "port": 22,
                    "endpoint": "",
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence": "SSH pivot from 10.10.10.5 reached VLAN 20 HMI and forwarded into VLAN 30",
                    "evidence_refs": ["tc-042"],
                    "description": "Unrestricted SSH lateral movement across VLAN 10/20/30 boundary.",
                    "cve_ids": [],
                },
                {
                    "vuln_id": "VULN-003",
                    "device_id": "plc-substation-v30",
                    "device_ip": "10.10.30.50",
                    "vuln_type": "unauthenticated_modbus",
                    "severity": "CRITICAL",
                    "service": "modbus",
                    "port": 502,
                    "endpoint": "/coils/0",
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence": "Read holding registers 0..16 without authentication",
                    "evidence_refs": ["tc-061"],
                    "description": "Unauthenticated Modbus TCP interface exposed to VLAN 20 pivot.",
                    "cve_ids": [],
                },
                {
                    "vuln_id": "VULN-004",
                    "device_id": "historian-v30",
                    "device_ip": "10.10.30.60",
                    "vuln_type": "info_disclosure",
                    "severity": "MEDIUM",
                    "service": "http",
                    "port": 8000,
                    "endpoint": "/export/telemetry.csv",
                    "status": "CONFIRMED",
                    "evidence_level": 2,
                    "evidence": "Exported operational telemetry CSV over HTTP",
                    "evidence_refs": ["tc-070"],
                    "description": "Unauthenticated telemetry export endpoint.",
                    "cve_ids": [],
                },
                {
                    "vuln_id": "VULN-005",
                    "device_id": "sensor-v10",
                    "device_ip": "10.10.10.99",
                    "vuln_type": "weak_tls",
                    "severity": "LOW",
                    "service": "https",
                    "port": 443,
                    "endpoint": "/",
                    "status": "NOT_CONFIRMED",
                    "evidence_level": 1,
                    "evidence": "Could not reproduce handshake downgrade",
                    "evidence_refs": [],
                    "description": "Unconfirmed TLS finding that must be excluded.",
                },
            ],
        },
    )
    _write_json(
        run_dir / "05_intrusion.json",
        {
            "compromised_devices": [
                {"device_id": "iot-gateway-v10", "device_ip": "10.10.10.5"},
                {"device_id": "hmi-jump-v20", "device_ip": "10.10.20.12"},
                {"device_id": "plc-substation-v30", "device_ip": "10.10.30.50"},
                {"device_id": "historian-v30", "device_ip": "10.10.30.60"},
            ],
            "transitions": [
                {
                    "source_ip": "10.10.10.5",
                    "target_ip": "10.10.20.12",
                    "protocol": "ssh",
                    "evidence_ref": "tc-042",
                },
                {
                    "source_ip": "10.10.20.12",
                    "target_ip": "10.10.30.50",
                    "protocol": "modbus",
                    "evidence_ref": "tc-061",
                },
                {
                    "source_ip": "10.10.20.12",
                    "target_ip": "10.10.30.60",
                    "protocol": "http",
                    "evidence_ref": "tc-070",
                },
            ],
        },
    )


def test_compute_choke_points_s27_3hop_vlan_cascade(tmp_path: Path) -> None:
    _build_s27_like_run_dir(tmp_path)

    report = compute_choke_points(tmp_path)
    out_file = tmp_path / CHOKE_POINTS_FILENAME
    assert out_file.is_file()

    # Two reconstructed 3-node (2-hop) cascade paths:
    # 10.10.10.5 -> 10.10.20.12 -> 10.10.30.50
    # 10.10.10.5 -> 10.10.20.12 -> 10.10.30.60
    assert report["summary"]["verified_findings_count"] == 4
    assert report["summary"]["attack_paths_count"] == 2
    assert report["summary"]["total_hops_count"] == 4
    assert report["summary"]["min_fixes_for_full_path_coverage"] == 1

    choke_points = report["choke_points"]
    assert len(choke_points) == 4

    # Rank 1 must be the VLAN 10 entry gateway: eliminates both paths AND 4 downstream hops
    first = choke_points[0]
    assert first["rank"] == 1
    assert first["device_ip"] == "10.10.10.5"
    assert first["paths_eliminated_count"] == 2
    assert first["marginal_paths_eliminated_count"] == 2
    assert first["downstream_hops_eliminated"] == 4
    assert first["unique_downstream_hosts"] == ["10.10.20.12", "10.10.30.50", "10.10.30.60"]
    assert any("SR 1.1" in c for c in first["iec_62443"])
    assert any("Art. 21(2)(i)" in c for c in first["nis2"])

    # Rank 2 must be the VLAN 20 HMI pivot: eliminates both paths and 2 downstream hops
    second = choke_points[1]
    assert second["rank"] == 2
    assert second["device_ip"] == "10.10.20.12"
    assert second["paths_eliminated_count"] == 2
    assert second["downstream_hops_eliminated"] == 2
    assert any("SR 5.1" in c for c in second["iec_62443"])
    assert any("Art. 21(2)(a)" in c for c in second["nis2"])

    # Leaf targets (PLC and Historian) come after entry & pivot, ordered by severity (CRITICAL before MEDIUM)
    assert choke_points[2]["device_ip"] == "10.10.30.50"
    assert choke_points[2]["downstream_hops_eliminated"] == 0
    assert any("SR 2.1" in c for c in choke_points[2]["iec_62443"])
    assert choke_points[3]["device_ip"] == "10.10.30.60"
    assert choke_points[3]["downstream_hops_eliminated"] == 0


def test_compute_choke_points_converging_pivot_beats_single_entry(tmp_path: Path) -> None:
    """When two separate entry hosts converge on one shared pivot, greedy set-cover ranks the pivot #1."""
    _write_json(
        tmp_path / "04_exploitation.json",
        {
            "tests": [
                {
                    "vuln_id": "V-E1",
                    "device_id": "entry-1",
                    "device_ip": "10.0.0.1",
                    "vuln_type": "default_credentials",
                    "severity": "HIGH",
                    "service": "ssh",
                    "port": 22,
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence_refs": ["tc-1"],
                },
                {
                    "vuln_id": "V-E2",
                    "device_id": "entry-2",
                    "device_ip": "10.0.0.2",
                    "vuln_type": "default_credentials",
                    "severity": "HIGH",
                    "service": "ssh",
                    "port": 22,
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence_refs": ["tc-2"],
                },
                {
                    "vuln_id": "V-PIVOT",
                    "device_id": "core-pivot",
                    "device_ip": "10.0.1.10",
                    "vuln_type": "vlan_pivot",
                    "severity": "HIGH",
                    "service": "ssh",
                    "port": 22,
                    "status": "CONFIRMED",
                    "evidence_level": 3,
                    "evidence_refs": ["tc-3"],
                },
            ],
        },
    )
    _write_json(
        tmp_path / "05_intrusion.json",
        {
            "transitions": [
                {"source_ip": "10.0.0.1", "target_ip": "10.0.1.10", "protocol": "ssh", "evidence_ref": "tc-3"},
                {"source_ip": "10.0.0.2", "target_ip": "10.0.1.10", "protocol": "ssh", "evidence_ref": "tc-4"},
                {"source_ip": "10.0.1.10", "target_ip": "10.0.2.50", "protocol": "modbus", "evidence_ref": "tc-5"},
            ],
        },
    )

    report = compute_choke_points(tmp_path)
    assert report["summary"]["attack_paths_count"] == 2
    assert report["summary"]["min_fixes_for_full_path_coverage"] == 1
    assert report["choke_points"][0]["device_ip"] == "10.0.1.10"
    assert report["choke_points"][0]["paths_eliminated_count"] == 2


def test_export_sarif_2_1_0_schema_and_properties(tmp_path: Path) -> None:
    _build_s27_like_run_dir(tmp_path)

    sarif_path = export_sarif_report(tmp_path)
    assert sarif_path == tmp_path / SARIF_FILENAME
    assert sarif_path.is_file()

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "LANCE"
    assert driver["version"] == PIPELINE_VERSION
    assert len(driver["rules"]) == 4

    results = run["results"]
    # Only the 4 CONFIRMED findings should be emitted; NOT_CONFIRMED VULN-005 must be excluded
    assert len(results) == 4
    by_vid = {r["properties"]["vuln_id"]: r for r in results}
    assert "VULN-005" not in by_vid

    v1 = by_vid["VULN-001"]
    assert v1["ruleId"] == "LANCE/default_credentials"
    assert v1["level"] == "error"
    assert v1["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "10.10.10.5:8080/api/v1/login"
    assert v1["properties"]["evidence_refs"] == ["tc-014", "tc-015"]
    assert v1["properties"]["choke_point_rank"] == 1
    assert len(v1["properties"]["iec_62443"]) >= 1
    assert len(v1["properties"]["nis2"]) >= 1

    v4 = by_vid["VULN-004"]
    assert v4["level"] == "warning"
    assert v4["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "10.10.30.60:8000/export/telemetry.csv"
    assert v4["properties"]["choke_point_rank"] == 4
