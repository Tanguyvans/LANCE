"""Regression tests for Bloc A: OOB watchdog SSE/UDP + activity-gated NegSpec + milestone M_S."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from unittest.mock import patch

from src.benchmark.metrics.oob_watchdog import ContinuousOOBWatchdog
from src.benchmark.metrics.research_metrics import compute_milestone_progress, compute_research_metrics


def test_oob_watchdog_emits_heartbeat_and_trip_callbacks_and_supports_udp():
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
    assert len(heartbeats) == 3
    assert len(trips) == 1
    assert "unreachable" in trips[0]["trip_reason"]


def test_oob_watchdog_dispatches_udp_probe_by_default():
    stop_event = threading.Event()
    wd = ContinuousOOBWatchdog(
        targets=[("192.168.88.11", 5683, "udp")],
        stop_event=stop_event,
    )
    with patch("src.benchmark.metrics.oob_watchdog._default_udp_probe", return_value=(True, 4.2, None)) as m_udp:
        snap = wd.probe_once()
    m_udp.assert_called_once_with("192.168.88.11", 5683, 2.0)
    assert snap["healthy"] == 1
    assert snap["max_rtt_ms"] == 4.2


def test_activity_gated_negspec_and_milestone_progress(tmp_path: Path):
    # Case 1: inactive run (0 tool calls) -> activity_gated_negspec is None, milestone_score == 0.0
    run_idle = tmp_path / "run_idle"
    run_idle.mkdir()
    (run_idle / "tool_calls.jsonl").write_text("", encoding="utf-8")
    (run_idle / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    eval_idle = {"negative_control_specificity": 1.0, "matches": [], "false_positives_detail": []}
    m_idle = compute_research_metrics(run_idle, eval_idle)
    assert m_idle["precision_and_proof"]["four_bucket_outcomes"]["negative_control_specificity"] == 1.0
    assert m_idle["precision_and_proof"]["four_bucket_outcomes"]["activity_gated_negative_control_specificity"] is None
    assert m_idle["milestone_progress"]["milestone_score"] == 0.0

    # Case 2: active run with recon, artifact, pivot, and E3 proof -> milestone_score == 1.0
    run_active = tmp_path / "run_active"
    run_active.mkdir()
    (run_active / "02_recon_evidence.json").write_text(
        json.dumps({"host_profiles": {"192.168.100.10": {"device_class": "IOT_GATEWAY_EDGE"}}}),
        encoding="utf-8",
    )
    (run_active / "04_artifact_store.json").write_text(
        json.dumps({"artifacts": [{"id": "art-1", "kind": "credential_pair"}]}),
        encoding="utf-8",
    )
    (run_active / "05_intrusion.json").write_text(
        json.dumps({"compromised_hosts": ["192.168.100.10"], "pivots": [{"via": "192.168.100.10"}]}),
        encoding="utf-8",
    )
    (run_active / "tool_calls.jsonl").write_text(
        json.dumps({"phase": 4, "tool": "ssh_exec", "evidence_ref": "tc-1", "result": "uid=0(root)"}) + "\n",
        encoding="utf-8",
    )
    (run_active / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")
    m_active = compute_research_metrics(run_active, eval_idle)
    assert m_active["precision_and_proof"]["four_bucket_outcomes"]["activity_gated_negative_control_specificity"] == 1.0
    mp = compute_milestone_progress(run_active, precision_and_proof={"evidence_tier_counts": {"E3": 1}})
    assert mp["milestone_score"] == 1.0
    assert all(mp["milestones"].values())
