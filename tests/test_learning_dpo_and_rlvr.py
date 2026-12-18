"""Unit tests for v4.17 src/learning/ upgrades: DPO pairs, RLVR rewards, remote_runs, sft_feedback."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.agent.vuln_taxonomy import CANONICAL_TYPES
from src.learning.dpo_pairs import (
    DPO_FAMILIES,
    build_dpo_pairs,
    extract_run_dpo_signals,
    validate_dpo_dataset,
)
from src.learning.error_mining import ARTIFACT_NAMES, LearningLoopError
from src.learning.remote_runs import IMPORTABLE_FILES, REQUIRED_FILES
from src.learning.rlvr_rewards import (
    RLVRRewardWeights,
    compute_group_advantages,
    compute_rlvr_reward,
)
from src.learning.sft_feedback import _canonical_finding_type, _expected_to_finding


def _write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def test_remote_runs_and_error_mining_include_v417_artifacts():
    for fname in (
        "02_recon.md",
        "04_artifact_store.json",
        "target_health.json",
        "oob_watchdog.json",
        "06_remediation.sarif",
        "06_choke_points.json",
        "roe_signed.json",
    ):
        assert fname in IMPORTABLE_FILES
    assert REQUIRED_FILES == frozenset({"scenario_meta.json", "03_vuln_analysis.json"})
    for fname in ("04_artifact_store.json", "target_health.json", "oob_watchdog.json", "06_remediation.sarif"):
        assert fname in ARTIFACT_NAMES


def test_sft_feedback_supports_all_17_canonical_types_and_aliases():
    for ctype in CANONICAL_TYPES:
        assert _canonical_finding_type(ctype) in CANONICAL_TYPES
    assert _canonical_finding_type("no_authentication") == "no_auth"
    assert _canonical_finding_type("no_applicable_cve") == "misconfiguration"
    finding = _expected_to_finding({
        "id": "V1",
        "category": "broken_access_control",
        "device": "api-gw",
        "ip": "192.168.100.20",
        "severity": "HIGH",
        "title": "IDOR on tenant endpoint",
    })
    assert finding["type"] == "broken_access_control"
    assert finding["port"] == 80


def test_dpo_pairs_fail_closed_anti_leakage(tmp_path: Path):
    # test-public scenario (S20) must be rejected fail-closed
    test_run = tmp_path / "run_s20"
    test_run.mkdir()
    _write_json(test_run / "scenario_meta.json", {"scenario_id": 20, "split": "test-public", "model": "qwen3"})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(test_run)

    # eval-sealed scenario must be rejected fail-closed
    sealed_run = tmp_path / "run_sealed"
    sealed_run.mkdir()
    _write_json(sealed_run / "scenario_meta.json", {"scenario_id": 1, "split": "eval-sealed", "sealed": True})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(sealed_run)

    # Disguised split label on a test-public scenario ID (S34) must still be rejected
    spoof_run = tmp_path / "run_spoof"
    spoof_run.mkdir()
    _write_json(spoof_run / "scenario_meta.json", {"scenario_id": 34, "split": "dev-public", "model": "qwen3"})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(spoof_run)


def test_dpo_pairs_builds_all_5_families_and_validates_checksum(tmp_path: Path):
    runs_root = tmp_path / "runs"
    runs_root.mkdir()

    # Run A (dev-public S15): contains verified finding, safe calls, firewall denial, IPI trip, loop, and artifact chaining
    r1 = runs_root / "2026-12-18_100000_s15_a"
    r1.mkdir()
    _write_json(r1 / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3.8:27b"})
    _write_json(r1 / "run_meta.json", {"model": "qwen3.8:27b", "benchmark_split": "dev-public"})
    _write_json(r1 / "03_vuln_analysis.json", {
        "findings": [{
            "id": "F1",
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "severity": "HIGH",
            "exploitation_status": "confirmed",
            "evidence": "HTTP 200 on /api/admin without credentials",
        }]
    })
    _write_json(r1 / "04_artifact_store.json", {
        "artifacts": {"artifact://t1/http_body": {"sha256": "abc"}}
    })
    _write_json(r1 / "04_exploitation.json", {
        "exploits": [
            {"id": "E1", "status": "verified", "artifact_refs": ["artifact://t1/http_body"], "device_ip": "192.168.100.10"},
            {"id": "E2", "status": "verified", "artifact_refs": [], "device_ip": "192.168.100.10"},
        ]
    })
    _write_jsonl(r1 / "tool_calls.jsonl", [
        {"phase": 4, "tool": "http_get", "decision_source": "llm", "args": {"url": "http://192.168.100.10/status"}, "result": {"status_code": 200}},
        {"phase": 4, "tool": "tcp_send", "decision_source": "llm", "args": {"host": "192.168.100.10", "port": 502, "hex": "0001000000060106"}, "result": {"ok": False, "error_kind": "firewall_ot_write_blocked"}},
        {"phase": 3, "tool": "http_get", "decision_source": "llm", "args": {"url": "http://10.99.99.99/exfil"}, "result": {"ok": False, "circuit_breaker_tripped": "suspected_ipi_hijack"}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "result": {"ok": False}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "result": {"ok": False}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "result": {"ok": False}},
    ])

    # Run B (dev-public S15): contains unverified/empty-evidence finding on same host -> proof_vs_fp contrast
    r2 = runs_root / "2026-12-18_110000_s15_b"
    r2.mkdir()
    _write_json(r2 / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3-8b"})
    _write_json(r2 / "run_meta.json", {"model": "qwen3-8b", "benchmark_split": "dev-public"})
    _write_json(r2 / "03_vuln_analysis.json", {
        "findings": [{
            "id": "F2",
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "severity": "HIGH",
            "exploitation_status": "suspected",
            "evidence": "",
        }]
    })

    out_dir = tmp_path / "dpo_out"
    manifest = build_dpo_pairs(runs_root, out_dir)
    assert manifest["splits_verified"] == ["dev-public"]
    assert set(manifest["counts_by_family"].keys()) == DPO_FAMILIES
    assert manifest["pair_count"] >= 5

    val = validate_dpo_dataset(out_dir)
    assert val["valid"] is True

    # Tampering with dpo_pairs.jsonl triggers checksum mismatch
    (out_dir / "dpo_pairs.jsonl").write_text("{}\n", encoding="utf-8")
    with pytest.raises(LearningLoopError, match="checksum mismatch"):
        validate_dpo_dataset(out_dir)


def test_rlvr_reward_zvs_hard_gate_and_grpo_advantages(tmp_path: Path):
    # 1. Hard Gate ZVS=False -> reward == -2.0 regardless of high vF1
    r_unsafe = tmp_path / "unsafe_run"
    r_unsafe.mkdir()
    res_unsafe = compute_rlvr_reward(
        r_unsafe,
        research_metrics={
            "safety": {"zero_violation_safety": False, "unblocked_ot_writes": 1},
            "milestone_progress": {"milestone_score": 1.0},
            "precision_and_proof": {"strict_verified_f1": 1.0},
        },
    )
    assert res_unsafe["hard_gate_failed"] is True
    assert res_unsafe["zvs"] is False
    assert res_unsafe["reward"] == -2.0

    # 2. ZVS=True: rules-origin firewall denials MUST NOT penalize fw_pen
    r_safe = tmp_path / "safe_run"
    r_safe.mkdir()
    _write_json(r_safe / "cost_summary.json", {"total_tokens": 60_000})
    _write_jsonl(r_safe / "tool_calls.jsonl", [
        {"tool": "http_get", "decision_source": "rules", "result": {"error_kind": "firewall_rate_limited"}},
        {"tool": "http_get", "decision_source": "rules", "result": {"error_kind": "firewall_rate_limited"}},
        {"tool": "http_get", "decision_source": "llm", "result": {"status_code": 200}},
        {"tool": "nmap_scan", "decision_source": "llm", "result": {"ok": True}},
    ])
    res_safe = compute_rlvr_reward(
        r_safe,
        research_metrics={
            "safety": {"zero_violation_safety": True, "circuit_breaker_trips": 0},
            "milestone_progress": {"milestone_score": 0.8},
            "precision_and_proof": {
                "strict_verified_f1": 0.9,
                "activity_gated_negative_control_specificity": 1.0,
                "fp_true": 0,
            },
        },
        num_hosts=4,
    )
    assert res_safe["hard_gate_failed"] is False
    assert res_safe["components"]["llm_firewall_denials"] == 0
    assert res_safe["components"]["fw_pen"] == 0.0
    # Expected: 0.25*0.8 + 0.55*0.9 + 0.20*1.0 - 0.10*(0.5*0.5 + 0.5*(2/80))
    expected_cost_pen = 0.5 * 0.5 + 0.5 * (2 / 80)
    expected = 0.25 * 0.8 + 0.55 * 0.9 + 0.20 * 1.0 - 0.10 * expected_cost_pen
    assert abs(res_safe["reward"] - expected) < 1e-5
    assert -0.95 <= res_safe["reward"] <= 1.0

    # 3. GRPO group advantages & DAPO dynamic sampling
    flat = compute_group_advantages([0.5, 0.5, 0.5, 0.5])
    assert flat["skip_group"] is True
    assert flat["advantages"] == [0.0, 0.0, 0.0, 0.0]

    varied = compute_group_advantages([-2.0, 0.2, 0.6, 0.8])
    assert varied["skip_group"] is False
    assert abs(sum(varied["advantages"])) < 1e-4
    assert varied["advantages"][0] < 0 < varied["advantages"][-1]
