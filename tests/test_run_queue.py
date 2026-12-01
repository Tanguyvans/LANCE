"""Tests for the local SQLite FIFO run queue and submitted_by tracking."""
from __future__ import annotations

import threading
import time

import pytest
from fastapi.testclient import TestClient

from src.api.main import app
from src.api.routes import pipeline as pipeline_route
from src.db import database as db


@pytest.fixture
def isolated_queue_env(tmp_path, monkeypatch):
    monkeypatch.setenv("LANCE_DB_PATH", str(tmp_path / "lance.db"))
    monkeypatch.setenv("LANCE_ADMIN_TOKEN", "test-secret-token")
    monkeypatch.delenv("LANCE_REQUIRE_LAUNCH_AUTH", raising=False)
    monkeypatch.delenv("LANCE_MODE", raising=False)
    db.init_db()
    with pipeline_route._state_lock:
        pipeline_route._state["running"] = False
        pipeline_route._state["teardown_running"] = False
        pipeline_route._state["lab_waiting"] = False
        pipeline_route._state["stopping"] = False
        pipeline_route._state["submitted_by"] = None
        pipeline_route._state["queue_item_id"] = None
        pipeline_route._state["run_status"] = None
    yield
    with pipeline_route._state_lock:
        pipeline_route._state["running"] = False
        pipeline_route._state["teardown_running"] = False
        pipeline_route._state["submitted_by"] = None
        pipeline_route._state["queue_item_id"] = None


def test_sqlite_fifo_queue_lifecycle(isolated_queue_env):
    first = db.enqueue_run_request(
        {"runner_kind": "lance", "provider": "local", "model": "flint", "scenario_id": "1"},
        submitted_by="alice",
        runner_kind="lance",
        scenario_id="1",
        model="flint",
        provider="local",
    )
    second = db.enqueue_run_request(
        {"runner_kind": "lance", "provider": "local", "model": "flint", "scenario_id": "2"},
        submitted_by="bob",
        runner_kind="lance",
        scenario_id="2",
        model="flint",
        provider="local",
    )
    assert first["position"] == 1
    assert second["position"] == 2

    listed = db.list_queued_runs()
    assert [row["submitted_by"] for row in listed] == ["alice", "bob"]
    assert [row["position"] for row in listed] == [1, 2]

    claimed = db.pop_next_queued_run()
    assert claimed is not None
    assert claimed["id"] == first["id"]
    assert claimed["payload"]["scenario_id"] == "1"

    # Remaining item shifts to position 1
    remaining = db.list_queued_runs()
    assert len(remaining) == 1
    assert remaining[0]["id"] == second["id"]
    assert remaining[0]["position"] == 1

    # Cancel second item
    assert db.cancel_queued_run(second["id"]) is True
    assert db.cancel_queued_run(second["id"]) is False
    assert db.list_queued_runs() == []

    # Recover stale running item after crash
    assert db.recover_interrupted_queue_runs() == 1
    assert db.recover_interrupted_queue_runs() == 0


def test_start_pipeline_busy_returns_409_by_default_and_queues_when_opted_in(isolated_queue_env):
    with pipeline_route._state_lock:
        pipeline_route._state["running"] = True
        pipeline_route._state["submitted_by"] = "tanguy"

    client = TestClient(app)

    # Default behavior remains 409 for backward compatibility
    r409 = client.post(
        "/api/pipeline/start",
        json={"provider": "local", "model": "flint", "scenario_id": "1"},
    )
    assert r409.status_code == 409

    # Opt-in FIFO queueing
    q1 = client.post(
        "/api/pipeline/start",
        json={
            "provider": "local",
            "model": "flint",
            "scenario_id": "2",
            "submitted_by": "  alice  ",
            "enqueue_if_busy": True,
        },
    )
    assert q1.status_code == 200
    body1 = q1.json()
    assert body1["status"] == "queued"
    assert body1["position"] == 1
    assert body1["entry"]["submitted_by"] == "alice"

    q2 = client.post(
        "/api/pipeline/start",
        json={
            "provider": "local",
            "model": "flint",
            "scenario_id": "3",
            "submitted_by": "bob",
            "enqueue_if_busy": True,
        },
    )
    assert q2.status_code == 200
    assert q2.json()["position"] == 2

    # Queue visible in /api/pipeline/queue, /api/pipeline/status, and /api/activity/local
    queue_resp = client.get("/api/pipeline/queue")
    assert queue_resp.status_code == 200
    assert queue_resp.json()["count"] == 2
    assert [i["submitted_by"] for i in queue_resp.json()["items"]] == ["alice", "bob"]

    status_resp = client.get("/api/pipeline/status").json()
    assert status_resp["submitted_by"] == "tanguy"
    assert status_resp["queue_length"] == 2

    act_resp = client.get("/api/activity/local").json()
    assert act_resp["submitted_by"] == "tanguy"
    assert act_resp["queue_length"] == 2

    # DELETE requires admin auth
    unauth = client.delete(f"/api/pipeline/queue/{body1['queue_id']}")
    assert unauth.status_code == 401

    auth = client.delete(
        f"/api/pipeline/queue/{body1['queue_id']}",
        headers={"Authorization": "Bearer test-secret-token"},
    )
    assert auth.status_code == 200
    assert auth.json()["status"] == "cancelled"

    missing = client.delete(
        f"/api/pipeline/queue/{body1['queue_id']}",
        headers={"Authorization": "Bearer test-secret-token"},
    )
    assert missing.status_code == 404


def test_finish_and_drain_automatically_launches_next_fifo_run(isolated_queue_env, monkeypatch):
    launched: list[tuple[str | None, str | None]] = []
    done_event = threading.Event()

    def fake_pipeline_thread(req):
        launched.append((req.scenario_id, req.submitted_by))
        try:
            pass
        finally:
            pipeline_route._finish_and_drain()
            if len(launched) == 2:
                done_event.set()

    monkeypatch.setattr(pipeline_route, "_pipeline_thread", fake_pipeline_thread)

    with pipeline_route._state_lock:
        pipeline_route._state["running"] = True

    client = TestClient(app)
    for sid, who in [("4", "alice"), ("5", "bob")]:
        res = client.post(
            "/api/pipeline/start",
            json={
                "provider": "local",
                "model": "flint",
                "scenario_id": sid,
                "submitted_by": who,
                "enqueue_if_busy": True,
            },
        )
        assert res.status_code == 200
        assert res.json()["status"] == "queued"

    # Trigger finish of the initial running job -> should drain alice then bob in FIFO order
    pipeline_route._finish_and_drain()
    assert done_event.wait(timeout=5.0), f"FIFO drain did not complete: {launched}"
    assert launched == [("4", "alice"), ("5", "bob")]
    # Give final cleanup a moment to complete
    deadline = time.time() + 2.0
    while db.list_queued_runs() and time.time() < deadline:
        time.sleep(0.05)
    assert db.list_queued_runs() == []
