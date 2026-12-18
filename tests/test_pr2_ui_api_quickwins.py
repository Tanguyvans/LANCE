"""Regression tests for PR 2 UI/API quick wins."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from src.api.main import app, environment
from src.api.routes.runs import _benchmark_candidate
from src.benchmark.metric_contract import LANCE_VERSION

ROOT = Path(__file__).resolve().parents[1]


def test_app_version_matches_lance_version_and_environment_exposes_launch_auth(monkeypatch):
    assert app.version == LANCE_VERSION
    monkeypatch.delenv("LANCE_REQUIRE_LAUNCH_AUTH", raising=False)
    assert environment()["launch_auth_required"] is False
    monkeypatch.setenv("LANCE_REQUIRE_LAUNCH_AUTH", "1")
    assert environment()["launch_auth_required"] is True


def test_benchmark_candidate_includes_nmap_nuclei_and_react_baseline(tmp_path: Path, monkeypatch):
    from src.api.routes import runs as runs_mod

    monkeypatch.setattr(runs_mod, "OUTPUT_DIR", tmp_path)
    for idx, kind in enumerate(("nmap_nuclei", "react_baseline"), start=1):
        run_dir = tmp_path / f"2026-12-18_15000{idx}"
        run_dir.mkdir()
        (run_dir / "run_meta.json").write_text(
            json.dumps({"runner_kind": kind, "audit_mode": kind}),
            encoding="utf-8",
        )
        (run_dir / "scenario_meta.json").write_text(
            json.dumps({"scenario_id": 34, "model": "inkling-2-mini:latest" if kind == "react_baseline" else None}),
            encoding="utf-8",
        )
        cand = _benchmark_candidate(run_dir)
        assert cand is not None
        assert cand["scenario"] == "S34"
        assert cand["audit_mode"] == kind


def test_index_html_defaults_to_hybrid_and_exposes_sota_baselines():
    html = (ROOT / "src/static/index.html").read_text(encoding="utf-8")
    assert 'name="hybrid-routing" value="hybrid" checked' in html
    assert '<option value="nmap_nuclei">' in html
    assert '<option value="react_baseline">' in html


def test_app_js_syntax_and_quickwin_wiring():
    app_js = (ROOT / "src/static/app.js").read_text(encoding="utf-8")
    assert "/api/runs/diff?baseline=" in app_js
    assert "item.paths_eliminated_count" in app_js
    assert "item.choke_point_id" in app_js
    assert "await loadTopology(null, data.topology, false);" in app_js
    assert "'nmap_nuclei', 'react_baseline'" in app_js

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js required")

    check = subprocess.run([node, "--check", str(ROOT / "src/static/app.js")], capture_output=True, text=True, timeout=10)
    assert check.returncode == 0, check.stderr

    # Verify adminFetch forwards X-Lance-Admin-Session on launch when _lanceLaunchAuthRequired is true
    helper = (
        "async function adminFetch"
        + app_js.split("async function adminFetch", 1)[1].split("\nasync function apiSend", 1)[0]
    )
    script = r"""
const assert = require('node:assert/strict');
global.window = {location: {href: 'https://dashboard.test/'}, _lanceLaunchAuthRequired: true};
let captured;
global.fetch = async (url, options) => { captured = {url, options}; return {ok: true, status: 200}; };
(async () => {
  await adminFetch('/api/pipeline/start', {method: 'POST', headers: {'Authorization': 'Bearer tok'}});
  assert.equal(captured.options.headers['X-Lance-Admin-Session'], '1');
  assert.equal(captured.options.headers.Authorization, 'Bearer tok');
  assert.notEqual(captured.options.credentials, 'omit');
})().catch(e => { console.error(e); process.exit(1); });
"""
    res = subprocess.run([node, "-e", helper + script], capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr
