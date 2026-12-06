"""Tests for GET /api/runs/{run_id}/replay and static Replay controls."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.main import app
from src.api.routes import runs as runs_route


def test_run_replay_builds_chronological_timeline(tmp_path, monkeypatch):
    monkeypatch.setattr(runs_route, "OUTPUT_DIR", tmp_path)
    run_id = "2026-12-05_120000"
    run_dir = tmp_path / run_id
    run_dir.mkdir()

    (run_dir / "run_meta.json").write_text(json.dumps({
        "model": "flint:latest",
        "provider": "ollama-umons",
        "status": "done",
        "results": {
            "graph_analysis": "completed",
            "recon": "completed",
            "vuln_analysis": "completed",
            "exploitation": "completed",
            "intrusion": "completed",
            "report": "completed",
        },
    }), encoding="utf-8")

    (run_dir / "tool_calls.jsonl").write_text(
        json.dumps({"phase": 2, "tool": "nmap_scan", "args": {"target": "192.168.100.11"}, "ok": True}) + "\n"
        + json.dumps({"phase": 4, "tool": "mqtt_ws_listen", "args": {"host": "192.168.100.11"}, "ok": True}) + "\n",
        encoding="utf-8",
    )
    (run_dir / "03_vuln_analysis.json").write_text(json.dumps({
        "vulnerabilities": [
            {"device_id": "s1-mqtt", "severity": "HIGH", "title": "Anonymous MQTT broker"},
        ],
    }), encoding="utf-8")
    (run_dir / "04_exploitation.json").write_text(json.dumps({
        "results": [
            {"device_id": "s1-mqtt", "severity": "HIGH", "title": "Anonymous MQTT broker", "status": "confirmed"},
            {"device_id": "s1-web", "severity": "LOW", "title": "Banner leak", "status": "inconclusive"},
        ],
    }), encoding="utf-8")
    (run_dir / "05_intrusion.json").write_text(json.dumps({
        "compromised_devices": [{"device_id": "s1-mqtt", "access_level": "broker_read"}],
    }), encoding="utf-8")
    (run_dir / "06_report.md").write_text("# Report\n", encoding="utf-8")

    client = TestClient(app)
    resp = client.get(f"/api/runs/{run_id}/replay")
    assert resp.status_code == 200
    body = resp.json()
    assert body["run_id"] == run_id
    assert body["model"] == "flint:latest"
    assert body["has_report"] is True

    events = body["events"]
    assert events[-1]["type"] == "replay_done"
    assert events[-1]["summary"] == {
        "total_tools": 2,
        "phase3_findings": 1,
        "confirmed_findings": 1,
        "compromised_devices": 1,
    }
    tool_events = [e for e in events if e["type"] == "tool_call"]
    assert [e["tool"] for e in tool_events] == ["nmap_scan", "mqtt_ws_listen"]
    finding_events = [e for e in events if e["type"] == "finding"]
    assert len(finding_events) == 2
    assert finding_events[1]["verified"] is True
    assert finding_events[1]["severity"] == "HIGH"


def test_run_replay_rejects_sealed_and_missing_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(runs_route, "OUTPUT_DIR", tmp_path)
    sealed_dir = tmp_path / "2026-12-05_130000"
    sealed_dir.mkdir()
    (sealed_dir / "run_meta.json").write_text(
        json.dumps({"benchmark_split": "eval-sealed"}),
        encoding="utf-8",
    )

    client = TestClient(app)
    assert client.get("/api/runs/2026-12-05_130000/replay").status_code == 403
    assert client.get("/api/runs/2026-12-05_999999/replay").status_code == 404


def test_run_replay_extracts_confirmed_from_phase4_tests_schema(tmp_path, monkeypatch):
    monkeypatch.setattr(runs_route, "OUTPUT_DIR", tmp_path)
    run_id = "2026-12-06_090000"
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "run_meta.json").write_text(json.dumps({"status": "done"}), encoding="utf-8")
    (run_dir / "04_exploitation.json").write_text(json.dumps({
        "summary": {"total_tested": 2, "confirmed": 1},
        "tests": [
            {"device_id": "s1-router", "severity": "CRITICAL", "vuln_type": "telnet_root", "status": "CONFIRMED"},
            {"device_id": "s1-web", "severity": "LOW", "vuln_type": "header", "status": "INCONCLUSIVE"},
        ],
    }), encoding="utf-8")

    client = TestClient(app)
    resp = client.get(f"/api/runs/{run_id}/replay")
    assert resp.status_code == 200
    body = resp.json()
    assert "4" in body["phase_offsets"]
    events = body["events"]
    assert events[-1]["summary"]["confirmed_findings"] == 1
    confirmed = [e for e in events if e["type"] == "finding" and e.get("verified")]
    assert len(confirmed) == 1
    assert confirmed[0]["device"] == "s1-router"
    assert confirmed[0]["severity"] == "CRITICAL"


def test_replay_controls_present_in_static_assets():
    root = Path(__file__).resolve().parents[1]
    html = (root / "src" / "static" / "index.html").read_text(encoding="utf-8")
    js = (root / "src" / "static" / "app.js").read_text(encoding="utf-8")
    js3d = (root / "src" / "static" / "topology3d.js").read_text(encoding="utf-8")
    assert 'id="btn-replay-run"' in html
    assert 'id="replay-bar"' in html
    assert 'id="replay-feed"' in html
    assert 'id="replay-chapters"' in html
    assert "function startRunReplay" in js
    assert "function replaySeekTo" in js
    assert "name: ev.tool" in js
    assert "setNodeSeverity" in js3d
    assert "pulseNode" in js3d
    assert "/replay" in js
