"""Unit tests for the deterministic offline replay harness (src/benchmark/offline_replay.py)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import yaml

from src.benchmark.offline_replay import (
    SCHEMA_VERSION,
    main as replay_main,
    replay_evaluation,
    replay_phase3_normalization,
    replay_phase4_qualification,
    replay_run,
)


def _snapshot_tree(root: Path) -> dict[str, str]:
    """Return {relative_path: sha256} for every file under root."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _make_archived_run(tmp_path: Path) -> tuple[Path, Path]:
    """Build a realistic self-contained archived run directory + matching GT."""
    gt_path = tmp_path / "gt_s998.yaml"
    gt_path.write_text(
        yaml.safe_dump({
            "scenario_id": "998",
            "vulnerabilities": [
                {
                    "id": "GT-1",
                    "title": "Grafana Directory Traversal",
                    "device": "grafana",
                    "ip": "192.168.100.13",
                    "port": 3000,
                    "service": "http",
                    "category": "cve",
                    "cve": "CVE-2021-43798",
                    "severity": "high",
                    "accepted_types": ["known_cve", "path_traversal"],
                    "services": ["http"],
                    "ports": [3000],
                    "protocols": ["tcp"],
                    "endpoints": ["/"],
                    "products": ["grafana"],
                    "hop_depth": 0,
                },
            ],
            "controls": [
                {
                    "id": "CTRL-SAFE",
                    "ip": "192.168.100.20",
                    "assertion": "strong_ssh_auth",
                    "forbidden_types": ["default_credentials"],
                },
            ],
        }),
        encoding="utf-8",
    )

    run_dir = tmp_path / "2026-12-23_181005"
    run_dir.mkdir()

    from src.benchmark.metric_contract import EVIDENCE_CONTRACT_VERSION, METRIC_CONTRACT_VERSION

    (run_dir / "run_meta.json").write_text(
        json.dumps({
            "scenario_id": "998",
            "decision_policy": "hybrid",
            "model": "qwen3.8:27b",
            "provider": "umons",
            "total_tokens": 120000,
            "metric_contract_version": METRIC_CONTRACT_VERSION,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        }),
        encoding="utf-8",
    )

    (run_dir / "02_recon_evidence.json").write_text(
        json.dumps({
            "hosts": [
                {
                    "ip": "192.168.100.13",
                    "ports": [{"port": 3000, "service": "http", "protocol": "tcp"}],
                },
                {
                    "ip": "192.168.100.20",
                    "ports": [{"port": 22, "service": "ssh", "protocol": "tcp"}],
                },
            ]
        }),
        encoding="utf-8",
    )

    # Archived raw candidate had service="grafana" BEFORE eb8be4e normalization -> replay should normalize to service="http"
    (run_dir / "03_vuln_analysis_raw.json").write_text(
        json.dumps({
            "schema_version": "2",
            "candidate_count": 2,
            "canonical_count": 2,
            "candidates": [
                {
                    "candidate_id": "CAND-0001",
                    "source_file": "03_device_grafana.json",
                    "source_kind": "model",
                    "source_index": 0,
                    "raw_finding": {
                        "device_id": "grafana",
                        "device_ip": "192.168.100.13",
                        "port": 3000,
                        "protocol": "tcp",
                        "service": "grafana",
                        "product": "",
                        "type": "known_cve",
                        "severity": "high",
                        "cve_ids": ["CVE-2021-43798"],
                        "endpoint": "/public/plugins/alertlist/../../../../../../../../etc/passwd",
                        "details": "Grafana 8.3.0 arbitrary file read CVE-2021-43798",
                    },
                    "normalized": {
                        "device_id": "grafana",
                        "device_ip": "192.168.100.13",
                        "port": 3000,
                        "protocol": "tcp",
                        "service": "grafana",
                        "product": "",
                        "type": "known_cve",
                        "severity": "high",
                    },
                    "decision": "accepted_canonical",
                    "decision_reason": "",
                },
                {
                    "candidate_id": "CAND-0002",
                    "source_file": "03_device_ssh.json",
                    "source_kind": "model",
                    "source_index": 0,
                    "raw_finding": {
                        "device_id": "ssh-host",
                        "device_ip": "192.168.100.20",
                        "port": 22,
                        "protocol": "tcp",
                        "service": "ssh",
                        "type": "default_credentials",
                        "severity": "high",
                        "details": "Test default SSH credentials",
                    },
                    "normalized": {
                        "device_id": "ssh-host",
                        "device_ip": "192.168.100.20",
                        "port": 22,
                        "protocol": "tcp",
                        "service": "ssh",
                        "type": "default_credentials",
                        "severity": "high",
                    },
                    "decision": "accepted_canonical",
                    "decision_reason": "",
                },
            ],
        }),
        encoding="utf-8",
    )

    (run_dir / "03_vuln_analysis.json").write_text(
        json.dumps({
            "vulnerabilities": [
                {
                    "id": "VULN-001",
                    "device_id": "grafana",
                    "device_ip": "192.168.100.13",
                    "port": 3000,
                    "protocol": "tcp",
                    "service": "http",
                    "product": "grafana",
                    "type": "known_cve",
                    "severity": "high",
                    "cve_ids": ["CVE-2021-43798"],
                    "endpoint": "/",
                    "details": "Grafana 8.3.0 arbitrary file read CVE-2021-43798",
                },
                {
                    "id": "VULN-002",
                    "device_id": "ssh-host",
                    "device_ip": "192.168.100.20",
                    "port": 22,
                    "protocol": "tcp",
                    "service": "ssh",
                    "type": "default_credentials",
                    "severity": "high",
                    "details": "Test default SSH credentials",
                },
            ]
        }),
        encoding="utf-8",
    )

    # Deliberately archive VULN-001 as FAILED so replay detects the upgrade to CONFIRMED via nuclei_scan!
    (run_dir / "04_exploitation.json").write_text(
        json.dumps({
            "tests": [
                {
                    "vuln_id": "VULN-001",
                    "device_ip": "192.168.100.13",
                    "port": 3000,
                    "service": "http",
                    "type": "known_cve",
                    "status": "FAILED",
                    "evidence_level": 1,
                    "evidence_refs": ["tc-0001"],
                },
                {
                    "vuln_id": "VULN-002",
                    "device_ip": "192.168.100.20",
                    "port": 22,
                    "service": "ssh",
                    "type": "default_credentials",
                    "status": "FAILED",
                    "evidence_level": 1,
                    "evidence_refs": ["tc-0002"],
                },
            ],
            "summary": {"confirmed": 0, "total": 2},
        }),
        encoding="utf-8",
    )

    tool_lines = [
        {
            "evidence_ref": "tc-0001",
            "execution_origin": "runner",
            "vuln_id": "VULN-001",
            "tool": "nuclei_scan",
            "args": {"target": "http://192.168.100.13:3000", "templates": "CVE-2021-43798"},
            "result": json.dumps({
                "success": True,
                "return_code": 0,
                "stdout": (
                    "[CVE-2021-43798] [http] [high] "
                    "http://192.168.100.13:3000/public/plugins/alertlist/../../../../etc/passwd"
                ),
            }),
        },
        {
            "evidence_ref": "tc-0002",
            "execution_origin": "runner",
            "vuln_id": "VULN-002",
            "tool": "ssh_login",
            "args": {"host": "192.168.100.20", "port": 22, "username": "root", "password": "password"},
            "result": json.dumps({
                "success": False,
                "return_code": 5,
                "stderr": "Permission denied, please try again.",
            }),
        },
    ]
    (run_dir / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(row) for row in tool_lines) + "\n",
        encoding="utf-8",
    )

    (run_dir / "target_health.json").write_text(
        json.dumps({
            "targets_total": 2,
            "targets_reachable": 2,
            "targets_unreachable": 0,
            "oob_coverage_pct": 100.0,
            "oob_final_coverage_pct": 100.0,
            "oob_continuous_monitored_count": 2,
            "oob_continuous_planned_count": 2,
            "oob_continuous_coverage_pct": 100.0,
            "pre_audit_unverified_targets": [],
        }),
        encoding="utf-8",
    )

    return run_dir, gt_path


def test_offline_replay_boundaries_and_read_only_determinism(tmp_path):
    run_dir, gt_path = _make_archived_run(tmp_path)
    before_tree = _snapshot_tree(run_dir)

    report_1 = replay_run(run_dir, ground_truth_path=gt_path)
    report_2 = replay_run(run_dir, ground_truth_path=gt_path)

    # 1. Read-only guarantee: not a single byte changed or created in run_dir
    assert _snapshot_tree(run_dir) == before_tree
    # 2. Determinism: identical outputs across repeated replays
    assert report_1 == report_2
    assert report_1["schema_version"] == SCHEMA_VERSION
    assert report_1["provenance"]["input_sha256"]["tool_calls.jsonl"] is not None

    # 3. Boundary 1 (Phase 3 Normalization) detects grafana -> http service diff
    p3 = report_1["phase3_normalization"]
    assert p3["available"] is True
    assert p3["raw_candidate_count"] == 2
    assert p3["replayed_canonical_count"] == 2
    assert p3["field_diff_count"] >= 1
    grafana_diff = next(d for d in p3["field_diffs"] if d["candidate_id"] == "CAND-0001")
    assert grafana_diff["changes"]["service"] == {"original": "grafana", "replayed": "http"}
    assert grafana_diff["changes"]["product"] == {"original": "", "replayed": "grafana"}

    # 4. Boundary 2 (Phase 4 Proof Qualification) detects nuclei_scan upgrade to CONFIRMED
    p4 = report_1["phase4_qualification"]
    assert p4["available"] is True
    assert p4["candidates_replayed"] == 2
    assert p4["candidates_with_tool_records"] == 2
    assert p4["status_agreement_count"] == 1
    assert p4["status_agreement_rate"] == 0.5
    assert p4["replayed_statuses"]["CONFIRMED"] == 1
    assert p4["confirmed_proof_classes"] == {"active_scanner_match": 1}
    assert len(p4["status_diffs"]) == 1
    assert p4["status_diffs"][0]["vuln_id"] == "VULN-001"
    assert p4["status_diffs"][0]["original_status"] == "FAILED"
    assert p4["status_diffs"][0]["replayed_status"] == "CONFIRMED"

    # 5. Boundary 3 (Evaluation) emits stage scorecard with post-P4 NCS + OOB continuous coverage
    ev = report_1["evaluation"]
    assert ev["available"] is True
    sc = ev["scorecard"]
    assert sc["ncs_all_phases"] == 0.0
    assert sc["ncs_post_p4"] == 1.0
    assert sc["negative_control_violations"] == 1
    assert sc["negative_control_verified_violations"] == 0
    assert sc["oob_final_coverage_pct"] == 100.0
    assert sc["oob_continuous_coverage_pct"] == 100.0
    assert sc["tokens_total"] == 120000
    assert sc["verified_recall"] == 0.0

    # 6. B2->B3 projection evaluates replayed P4 verdicts without mutating run_dir!
    proj_report = replay_run(run_dir, ground_truth_path=gt_path, project_p4=True)
    assert _snapshot_tree(run_dir) == before_tree
    assert proj_report["projected_evaluation"]["available"] is True
    psc = proj_report["projected_evaluation"]["scorecard"]
    assert psc["tp_ref"] == 1
    assert psc["verified_recall"] == 1.0
    assert psc["vF1"] == 1.0


def test_offline_replay_handles_missing_artifacts_and_cli_json(tmp_path, capsys):
    empty_dir = tmp_path / "empty_run"
    empty_dir.mkdir()
    assert replay_phase3_normalization(empty_dir)["available"] is False
    assert replay_phase4_qualification(empty_dir)["available"] is False
    ev_missing = replay_evaluation(empty_dir)
    assert ev_missing["available"] is False
    assert "safety_and_efficiency" in ev_missing

    run_dir, gt_path = _make_archived_run(tmp_path)
    rc = replay_main([str(run_dir), "--ground-truth", str(gt_path), "--json"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["schema_version"] == SCHEMA_VERSION
    assert captured["phase4_qualification"]["replayed_statuses"]["CONFIRMED"] == 1

    # Nested environment_validation.scenario_id and audit_mode (real run_meta.json layout)
    (run_dir / "run_meta.json").write_text(
        json.dumps({
            "audit_mode": "hybrid",
            "hybrid_routing": True,
            "model": "qwen3.8:27b",
            "git_commit": "eb8be4ee",
            "environment_validation": {"scenario_id": "998", "status": "passed"},
        }),
        encoding="utf-8",
    )
    rep_nested = replay_run(run_dir, ground_truth_path=gt_path)
    assert rep_nested["provenance"]["scenario_id"] == "998"
    assert rep_nested["provenance"]["decision_policy"] == "hybrid"
    assert rep_nested["provenance"]["archived_git_commit"] == "eb8be4ee"
