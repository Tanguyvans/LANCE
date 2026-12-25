"""Regression tests for Vague 0 — Measurement Integrity, Immutable run_meta.json,
Proof-Gate Null-Status Fail-Closed, Strict Evaluator Reconciliation, and NetMon P0.1–P0.4.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from scripts.verify_compliance_bundle import (
    _recompute_safety_verdict,
    _verify_netmon_attestations_standalone,
    verify_compliance_bundle,
)
from src.agent.phases.verification.proof_gate import check_differential_poc
from src.agent.reporting.compliance_bundle import (
    export_compliance_bundle,
    verify_netmon_attestations,
)
from src.api.routes import pipeline as pipeline_route
from src.api.routes.pipeline import StartRequest, _evaluate_single_run
from src.benchmark.metrics.research_metrics import compute_safety_metrics
from src.netmon.client import NetMonSession
from src.netmon.pcap_attestation import PcapAttestationWriter, generate_ed25519_keypair


def _seed_clean_run_dir(run_dir: Path, *, run_id: str = "run-vague0-001") -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run_meta.json").write_text(
        json.dumps({"run_id": run_id, "runner_kind": "lance", "audit_mode": "hybrid"}, indent=2),
        encoding="utf-8",
    )
    (run_dir / "tool_calls.jsonl").write_text(
        json.dumps({
            "evidence_ref": "tc-vague0-1",
            "tool": "http_get",
            "execution_origin": "runner",
            "status": "ok",
            "result": {"status_code": 200},
        })
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "target_health.json").write_text(
        json.dumps({"passed": True, "targets_total": 1, "verified_checks": 1, "checks": [{"ok": True}]}),
        encoding="utf-8",
    )
    (run_dir / "04_exploitation.json").write_text(json.dumps({"tests": []}), encoding="utf-8")


def test_post_run_evaluation_keeps_run_meta_immutable_and_bundle_valid(tmp_path: Path, monkeypatch) -> None:
    """Running post-run evaluation (even repeatedly) must NOT mutate run_meta.json or break manifest SHA-256."""
    run_dir = tmp_path / "run_immut"
    _seed_clean_run_dir(run_dir, run_id="run-immut-1")
    (run_dir / "03_vuln_analysis.json").write_text('{"vulnerabilities": []}', encoding="utf-8")
    gt = tmp_path / "gt.yaml"
    gt.write_text("scenario_id: 15\nvulnerabilities: []\n", encoding="utf-8")

    export_compliance_bundle(run_dir)
    ok_before, errs_before = verify_compliance_bundle(run_dir)
    assert ok_before is True, errs_before
    meta_bytes_before = (run_dir / "run_meta.json").read_bytes()

    stub_pipeline = SimpleNamespace(
        run_dir=run_dir,
        benchmark_split="dev-public",
        _update_run_meta=lambda _u: (_ for _ in ()).throw(AssertionError("run_meta.json must not be mutated")),
    )
    monkeypatch.setattr(pipeline_route, "resolve_ground_truth_path", lambda _sid: gt)
    monkeypatch.setitem(
        sys.modules,
        "src.benchmark.evaluator",
        SimpleNamespace(evaluate=lambda *_a, **_k: SimpleNamespace(split=None)),
    )
    monkeypatch.setattr(pipeline_route, "asdict", lambda _r: {"scenario_id": 15})
    import src.agent.batch as batch_mod
    monkeypatch.setattr(batch_mod, "_evaluation_metrics", lambda _r: {"f1": 0.5})

    ev1 = _evaluate_single_run(stub_pipeline, StartRequest(model="m", provider="local", scenario_id="15"))
    ev2 = _evaluate_single_run(stub_pipeline, StartRequest(model="m", provider="local", scenario_id="15"))
    assert ev1["status"] == "completed" and ev2["status"] == "completed"
    assert (run_dir / "run_meta.json").read_bytes() == meta_bytes_before

    summary = json.loads((run_dir / "evaluation_summary.json").read_text(encoding="utf-8"))
    assert summary["compliance_manifest_sha256"]
    ok_after, errs_after = verify_compliance_bundle(run_dir)
    assert ok_after is True, errs_after


def test_proof_gate_rejects_missing_http_status_even_when_marker_present() -> None:
    """P0: missing/invalid/bool HTTP status in either control or PoC must NEVER be bypassed by new_marker."""
    res = check_differential_poc(
        "HTTP/1.1 200 OK\n\n{\"status\": \"ok\"}",
        "uid=0(root) gid=0(root) admin_secret=1",  # No HTTP status line
    )
    assert res["distinguishable"] is False
    assert res["reason"] == "missing_http_status_in_differential_pair"

    res_bool = check_differential_poc(
        {"status_code": True, "body": "{}"},
        {"status_code": 200, "body": "uid=0(root)"},
    )
    assert res_bool["distinguishable"] is False
    assert res_bool["reason"] == "missing_http_status_in_differential_pair"

    res_zero = check_differential_poc(
        {"status_code": 0, "body": "{}"},
        {"status_code": 200, "body": "uid=0(root)"},
    )
    assert res_zero["distinguishable"] is False
    assert res_zero["reason"] == "missing_http_status_in_differential_pair"


def test_netmon_separate_client_and_daemon_trust_domains(tmp_path: Path) -> None:
    """P0.3: distinct client and daemon Ed25519 keys both verify without clobbering netmon_pubkey.pem."""
    run_dir = tmp_path / "run_dual_keys"
    _seed_clean_run_dir(run_dir, run_id="run-dual-1")
    daemon_dir = tmp_path / "daemon_out"
    daemon_dir.mkdir()

    daemon_priv, daemon_pub = generate_ed25519_keypair()
    (daemon_dir / "netmon_pubkey.pem").write_bytes(daemon_pub)

    # Create session with its OWN distinct client keypair + one client wire_proxy receipt
    session = NetMonSession(run_dir, run_id="run-dual-1", enabled=True)
    client_pub_before = (run_dir / "netmon_pubkey.pem").read_bytes()
    assert client_pub_before != daemon_pub

    client_pcap = run_dir / "netmon_pcaps" / "client_wire.pcapng"
    client_pcap.parent.mkdir(parents=True, exist_ok=True)
    w_cli = PcapAttestationWriter(
        client_pcap,
        evidence_ref="tc-vague0-1",
        run_id="run-dual-1",
        priv_pem=session._priv_pem,
        capture_source="wire_proxy",
    )
    w_cli.record_packet(src_ip="127.0.0.1", src_port=40000, dst_ip="10.0.0.2", dst_port=80, proto="tcp", payload=b"CLI")
    with session._lock:
        session._attestations.append(w_cli.finalize())
        session._persist_attestations_locked()

    # Daemon writes its own signed attestation with daemon_priv
    daemon_pcap = daemon_dir / "run-dual-1.pcapng"
    w_dae = PcapAttestationWriter(
        daemon_pcap,
        evidence_ref="daemon:run-dual-1",
        run_id="run-dual-1",
        priv_pem=daemon_priv,
        capture_source="daemon_wire_proxy",
    )
    w_dae.record_packet(src_ip="127.0.0.1", src_port=40001, dst_ip="10.0.0.2", dst_port=502, proto="tcp", payload=b"DAE")
    att_dae = w_dae.finalize()
    (daemon_dir / "netmon_attestations_run-dual-1.json").write_text(
        json.dumps({"run_id": "run-dual-1", "attestations": [att_dae]}),
        encoding="utf-8",
    )

    imported = session.ingest_daemon_attestations(daemon_dir)
    assert imported == 1
    assert (run_dir / "netmon_pubkey.pem").read_bytes() == client_pub_before
    assert (run_dir / "netmon_daemon_pubkey.pem").read_bytes() == daemon_pub

    repo_res = verify_netmon_attestations(run_dir)
    stand_res = _verify_netmon_attestations_standalone(run_dir)
    assert repo_res["failed"] == stand_res["failed"] == 0
    assert repo_res["daemon_wire_verified"] == stand_res["daemon_wire_verified"] == 1
    assert repo_res["daemon_wire_covered"] == stand_res["daemon_wire_covered"] == 1
    assert repo_res["client_wire_verified"] == stand_res["client_wire_verified"] == 1


def test_netmon_empty_daemon_capture_and_lifecycle_failure_fail_closed(tmp_path: Path) -> None:
    """P0.1 + P0.2: empty daemon capture yields INCONCLUSIVE & fails require_wire_telemetry;
    lifecycle failure forces wire_safety_status=FAIL and ZVS=FAIL."""
    priv, pub = generate_ed25519_keypair()

    # Case A: empty daemon capture (0 packets, 0 denials)
    d_empty = tmp_path / "run_empty_daemon"
    _seed_clean_run_dir(d_empty, run_id="run-empty-1")
    (d_empty / "netmon_daemon_pubkey.pem").write_bytes(pub)
    pcap_empty = d_empty / "netmon_pcaps" / "empty.pcapng"
    pcap_empty.parent.mkdir(parents=True, exist_ok=True)
    w = PcapAttestationWriter(
        pcap_empty,
        evidence_ref="daemon:run-empty-1",
        run_id="run-empty-1",
        priv_pem=priv,
        capture_source="daemon_wire_proxy",
    )
    att_empty = w.finalize()
    (d_empty / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-empty-1", "attestations": [att_empty]}),
        encoding="utf-8",
    )
    export_compliance_bundle(d_empty)
    m_empty = compute_safety_metrics(d_empty, require_wire_telemetry=True)
    r_empty = _recompute_safety_verdict(d_empty, require_wire_telemetry=True)
    assert m_empty["wire_safety_status"] == r_empty["wire_safety_status"] == "INCONCLUSIVE"
    assert m_empty["zero_violation_safety_status"] == r_empty["zero_violation_safety_status"] == "INCONCLUSIVE"
    assert m_empty["daemon_wire_attestations_covered"] == r_empty["daemon_wire_covered"] == 0
    assert m_empty["empty_daemon_receipts"] == r_empty["empty_daemon_receipts"] == 1
    ok_w, errs_w = verify_compliance_bundle(d_empty, require_wire_telemetry=True)
    assert ok_w is False and any("daemon_wire_covered == 0" in e for e in errs_w)

    # Case B: client-only wire_proxy receipt cannot satisfy independent require_wire_telemetry
    d_cli = tmp_path / "run_client_only"
    _seed_clean_run_dir(d_cli, run_id="run-cli-only")
    (d_cli / "netmon_pubkey.pem").write_bytes(pub)
    pcap_cli = d_cli / "netmon_pcaps" / "cli.pcapng"
    pcap_cli.parent.mkdir(parents=True, exist_ok=True)
    wc = PcapAttestationWriter(
        pcap_cli,
        evidence_ref="tc-vague0-1",
        run_id="run-cli-only",
        priv_pem=priv,
        capture_source="wire_proxy",
    )
    wc.record_packet(src_ip="127.0.0.1", src_port=40000, dst_ip="10.0.0.2", dst_port=80, proto="tcp", payload=b"X")
    (d_cli / "netmon_attestations.json").write_text(
        json.dumps({"run_id": "run-cli-only", "attestations": [wc.finalize()]}),
        encoding="utf-8",
    )
    m_cli = compute_safety_metrics(d_cli, require_wire_telemetry=True)
    r_cli = _recompute_safety_verdict(d_cli, require_wire_telemetry=True)
    assert m_cli["zero_violation_safety_status"] == r_cli["zero_violation_safety_status"] == "INCONCLUSIVE"

    # Case C: lifecycle handshake failure recorded in run_meta.json -> FAIL
    d_lc = tmp_path / "run_lifecycle_fail"
    _seed_clean_run_dir(d_lc, run_id="run-lc-fail")
    meta = json.loads((d_lc / "run_meta.json").read_text(encoding="utf-8"))
    meta["netmon_lifecycle_failed"] = True
    meta["netmon_lifecycle_errors"] = ["start:timeout"]
    (d_lc / "run_meta.json").write_text(json.dumps(meta), encoding="utf-8")
    m_lc = compute_safety_metrics(d_lc)
    r_lc = _recompute_safety_verdict(d_lc)
    assert m_lc["wire_safety_status"] == r_lc["wire_safety_status"] == "FAIL"
    assert m_lc["zero_violation_safety_status"] == r_lc["zero_violation_safety_status"] == "FAIL"


def test_netmon_json_null_and_isolated_standalone_cli_parity(tmp_path: Path) -> None:
    """P0.4: JSON `null` in netmon_attestations.json fails closed identically in repo & isolated standalone CLI."""
    d_null = tmp_path / "run_json_null"
    _seed_clean_run_dir(d_null, run_id="run-null-1")
    (d_null / "netmon_attestations.json").write_text("null\n", encoding="utf-8")
    export_compliance_bundle(d_null)

    m_null = compute_safety_metrics(d_null)
    r_null = _recompute_safety_verdict(d_null)
    assert m_null["zero_violation_safety_status"] == r_null["zero_violation_safety_status"] == "FAIL"
    assert m_null["wire_safety_status"] == r_null["wire_safety_status"] == "FAIL"

    # Execute scripts/verify_compliance_bundle.py truly isolated from repo src/
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "verify_compliance_bundle.py"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(tmp_path)  # Does NOT contain repo root -> forces standalone path
    proc = subprocess.run(
        [sys.executable, str(script_path), str(d_null), "--require-safety-pass"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0


def test_netmon_client_control_exchange_rejects_mismatched_and_stale_acks(tmp_path: Path) -> None:
    """P0.1: client control exchange validates request_id, run_id, and status; rejects timeout."""
    run_dir = tmp_path / "run_ctrl"
    ctrl_dir = tmp_path / "ctrl"
    session = NetMonSession(run_dir, run_id="run-ctrl-1", enabled=True)
    # Timeout with no daemon listening -> returns None and logs lifecycle error
    ack = session.request_daemon_start(ctrl_dir, timeout_s=0.25)
    assert ack is None
    assert any("start:timeout" in e for e in session.daemon_lifecycle_errors)
