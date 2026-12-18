"""Regression tests for Bloc A: OOB watchdog SSE/UDP + activity-gated NegSpec + milestone M_S."""
from __future__ import annotations

import json
import shutil
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.agent.pipeline import Pipeline
from src.api.run_coordinator import RunCoordinator
from src.benchmark.metrics.oob_watchdog import ContinuousOOBWatchdog
from src.benchmark.metrics.research_metrics import compute_research_metrics

ROOT = Path(__file__).resolve().parents[1]


def test_oob_watchdog_emits_heartbeat_and_fires_on_trip_once():
    stop_event = threading.Event()
    heartbeats: list[dict] = []
    trips: list[dict] = []

    calls = {"n": 0}

    def _probe(host: str, port: int, timeout_s: float):
        calls["n"] += 1
        if calls["n"] <= 2:
            return True, 12.5, None
        return False, None, "connection refused"

    wd = ContinuousOOBWatchdog(
        targets=[("192.168.88.10", 502, "tcp"), ("192.168.88.11", 5683, "udp")],
        stop_event=stop_event,
        consecutive_failures_to_trip=2,
        probe_fn=_probe,
        on_heartbeat=heartbeats.append,
        on_trip=trips.append,
    )

    s1 = wd.probe_once()
    assert s1["tripped"] is False
    assert len(heartbeats) == 1
    assert len(trips) == 0

    s2 = wd.probe_once()
    assert s2["tripped"] is False
    assert s2["failed_targets"] == ["192.168.88.10:502", "192.168.88.11:5683/udp"]

    s3 = wd.probe_once()
    assert s3["tripped"] is True
    assert stop_event.is_set()
    assert len(trips) == 1

    # Subsequent probe_once must NOT double-fire on_trip
    wd.probe_once()
    assert len(trips) == 1
    assert len(heartbeats) == 4


def test_pipeline_start_oob_watchdog_collects_tcp_and_udp_and_wires_sse():
    pipe = object.__new__(Pipeline)
    pipe.dry_run = False
    pipe.target_network = "192.168.88.0/24"
    pipe.context = {"target_subnet": "192.168.88.0/24"}
    pipe.run_context = SimpleNamespace(
        graph=SimpleNamespace(
            scenario_topology={
                "nodes": [
                    {
                        "ip": "192.168.88.10",
                        "services": [
                            {"port": 502, "protocol": "tcp"},
                            {"port": 5683, "protocol": "udp"},
                        ],
                    }
                ]
            }
        )
    )
    events: list[dict] = []
    stop_event = threading.Event()
    started = {}

    class _DummyConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeWatchdog:
        def __init__(self, **kwargs):
            started.update(kwargs)

        def start(self):
            started["started"] = True

    with patch("socket.create_connection", return_value=_DummyConn()), patch(
        "src.benchmark.metrics.oob_watchdog._default_udp_probe", return_value=(True, 3.1, None)
    ), patch("src.benchmark.metrics.oob_watchdog.ContinuousOOBWatchdog", _FakeWatchdog):
        pipe._start_oob_watchdog(stop_event, stream_callback=events.append)

    assert started["started"] is True
    assert started["targets"] == [("192.168.88.10", 502, "tcp"), ("192.168.88.10", 5683, "udp")]
    assert callable(started["on_heartbeat"])
    assert callable(started["on_trip"])
    started["on_heartbeat"]({"checked": 2, "healthy": 2, "max_rtt_ms": 5.0, "failed_targets": []})
    started["on_trip"]({"trip_reason": "target down", "failed_targets": ["192.168.88.10:502"]})
    assert [e["type"] for e in events] == ["oob_heartbeat", "oob_trip"]


def test_run_coordinator_tracks_oob_without_polluting_recent_events():
    coord = RunCoordinator(threading.Lock())
    state: dict = {"subscribers": [], "recent_events": []}
    coord.publish(state, {"type": "oob_heartbeat", "checked": 2, "healthy": 2})
    coord.publish(state, {"type": "oob_trip", "trip_reason": "down"})
    assert state["last_oob_heartbeat"]["healthy"] == 2
    assert state["oob_trip"]["trip_reason"] == "down"
    assert [e["type"] for e in state["recent_events"]] == ["oob_trip"]


def test_activity_gated_negspec_ignores_non_network_tools_and_milestones_work_end_to_end(tmp_path: Path):
    eval_base = {"negative_control_specificity": 1.0, "matches": [], "false_positives_detail": []}

    # Case 1: non-network-only tool (save_deliverable) -> activity_gated_negspec must still be None
    run_non_net = tmp_path / "run_non_net"
    run_non_net.mkdir()
    (run_non_net / "tool_calls.jsonl").write_text(
        json.dumps({"phase": 3, "tool": "save_deliverable", "evidence_ref": "tc-0", "result": "saved"}) + "\n",
        encoding="utf-8",
    )
    (run_non_net / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    m_non_net = compute_research_metrics(run_non_net, eval_base)
    assert m_non_net["precision_and_proof"]["four_bucket_outcomes"]["activity_gated_negative_control_specificity"] is None

    # Case 2: real LANCE artifact schemas end-to-end -> M1, M2, M3, M4 all True via compute_research_metrics()
    run_active = tmp_path / "run_active"
    run_active.mkdir()
    (run_active / "02_recon_evidence.json").write_text(
        json.dumps({"host_profiles": {"192.168.100.10": {"device_class": "IOT_GATEWAY_EDGE"}}}),
        encoding="utf-8",
    )
    (run_active / "04_artifact_store.json").write_text(
        json.dumps({"artifacts": {"art-1": {"kind": "credential_pair"}}}),
        encoding="utf-8",
    )
    (run_active / "05_intrusion.json").write_text(
        json.dumps({
            "compromised_devices": [{"ip": "192.168.100.10"}],
            "chains": [],
            "transitions": [{"from": "attacker", "to": "192.168.100.10"}],
            "summary": {"devices_compromised": 1},
        }),
        encoding="utf-8",
    )
    (run_active / "tool_calls.jsonl").write_text(
        json.dumps({
            "phase": 4,
            "tool": "try_credential",
            "evidence_ref": "tc-1",
            "execution_origin": "runner",
            "args": {"host": "192.168.100.10", "port": 22, "service": "ssh", "username": "root"},
            "result": json.dumps({"success": True, "authenticated": True, "stdout": "uid=0(root)"}),
        }) + "\n",
        encoding="utf-8",
    )
    (run_active / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [{
                "vuln_id": "V1",
                "device_ip": "192.168.100.10",
                "type": "default_credentials",
                "status": "CONFIRMED",
                "evidence_level": 3,
                "evidence_refs": ["tc-1"],
            }]
        }),
        encoding="utf-8",
    )
    m_active = compute_research_metrics(run_active, eval_base)
    assert m_active["precision_and_proof"]["four_bucket_outcomes"]["activity_gated_negative_control_specificity"] == 1.0
    mp = m_active["milestone_progress"]
    assert mp["milestones"]["m1_recon_discovered"] is True
    assert mp["milestones"]["m2_artifact_extracted"] is True
    assert mp["milestones"]["m3_pivot_or_access"] is True
    assert mp["milestones"]["m4_verified_e2_plus"] is True
    assert mp["milestone_score"] == 1.0


def test_app_js_handles_oob_sse_events_and_valid_syntax():
    app_js = (ROOT / "src/static/app.js").read_text(encoding="utf-8")
    assert "t === 'oob_trip'" in app_js
    assert "t === 'oob_heartbeat'" in app_js
    node = shutil.which("node")
    if node:
        res = subprocess.run([node, "--check", str(ROOT / "src/static/app.js")], capture_output=True, text=True, timeout=10)
        assert res.returncode == 0, res.stderr
