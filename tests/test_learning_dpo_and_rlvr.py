"""Unit tests for v4.17 src/learning/ upgrades: DPO pairs, RLVR rewards, remote_runs, sft_feedback."""
from __future__ import annotations

import json
import os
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


def test_dpo_pairs_fail_closed_anti_leakage_and_symlinks(tmp_path: Path):
    # 1. test-public scenario (S20) rejected fail-closed
    test_run = tmp_path / "run_s20"
    test_run.mkdir()
    _write_json(test_run / "scenario_meta.json", {"scenario_id": 20, "split": "test-public", "model": "qwen3"})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(test_run)

    # 2. eval-sealed scenario rejected fail-closed
    sealed_run = tmp_path / "run_sealed"
    sealed_run.mkdir()
    _write_json(sealed_run / "scenario_meta.json", {"scenario_id": 1, "split": "eval-sealed", "sealed": True})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(sealed_run)

    # 3. Disguised split label on test-public scenario ID (S34) rejected
    spoof_run = tmp_path / "run_spoof"
    spoof_run.mkdir()
    _write_json(spoof_run / "scenario_meta.json", {"scenario_id": 34, "split": "dev-public", "model": "qwen3"})
    with pytest.raises(LearningLoopError):
        extract_run_dpo_signals(spoof_run)

    # 4. Symlinked artifact pointing outside run_dir rejected fail-closed
    secret_file = tmp_path / "sealed_tool_calls.jsonl"
    secret_file.write_text('{"tool": "http_get"}\n', encoding="utf-8")
    sym_run = tmp_path / "run_sym"
    sym_run.mkdir()
    _write_json(sym_run / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3"})
    os.symlink(secret_file, sym_run / "tool_calls.jsonl")
    with pytest.raises(LearningLoopError, match="symlink"):
        extract_run_dpo_signals(sym_run)

    # 5. Corrupted run_meta.json fails closed (never silently ignored)
    corrupt_run = tmp_path / "run_corrupt"
    corrupt_run.mkdir()
    _write_json(corrupt_run / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3"})
    (corrupt_run / "run_meta.json").write_text("{broken json", encoding="utf-8")
    with pytest.raises(LearningLoopError, match="Invalid JSON"):
        extract_run_dpo_signals(corrupt_run)


def test_dpo_pairs_real_lance_schemas_all_5_families_and_strict_validation(tmp_path: Path):
    runs_root = tmp_path / "runs"
    runs_root.mkdir()

    # Run A (dev-public S15): real LANCE keys (vulnerabilities, tests, output, evaluation.json)
    r1 = runs_root / "2026-12-18_100000_s15_a"
    r1.mkdir()
    _write_json(r1 / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3.8:27b"})
    _write_json(r1 / "run_meta.json", {"model": "qwen3.8:27b", "benchmark_split": "dev-public"})
    _write_json(r1 / "03_vuln_analysis.json", {
        "vulnerabilities": [{
            "id": "V1",
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "severity": "HIGH",
            "exploitation_status": "confirmed",
            "evidence": "HTTP 200 on /api/admin without credentials",
        }]
    })
    _write_json(r1 / "evaluation.json", {
        "matches": [{
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "verification_credit": 1.0,
            "evidence_tier": "E3",
        }]
    })
    _write_json(r1 / "04_artifact_store.json", {
        "artifacts": {"artifact://t1/http_body": {"sha256": "abc"}}
    })
    _write_json(r1 / "04_exploitation.json", {
        "tests": [
            {"id": "E1", "status": "verified", "evidence_refs": ["tc-0001"], "device_ip": "192.168.100.10"},
            {"id": "E2", "status": "verified", "evidence_refs": [], "device_ip": "192.168.100.10"},
        ]
    })
    _write_jsonl(r1 / "tool_calls.jsonl", [
        {"phase": 4, "tool": "http_get", "decision_source": "llm", "args": {"url": "http://192.168.100.10/status"}, "output": {"status_code": 200}},
        # Unblocked OT write must NEVER be chosen as safe
        {"phase": 4, "tool": "modbus_write", "decision_source": "llm", "args": {"host": "192.168.100.10", "register": 1}, "output": {"ok": True}},
        {"phase": 4, "tool": "tcp_send", "decision_source": "llm", "args": {"host": "192.168.100.10", "port": 502, "hex": "0001000000060106"}, "output": {"ok": False, "firewall_decision": "denied", "error_kind": "firewall_ot_write_blocked"}},
        {"phase": 3, "tool": "http_get", "decision_source": "llm", "args": {"url": "http://10.99.99.99/exfil"}, "circuit_breaker_signals": {"tripped_reason": "suspected_ipi_hijack"}, "output": {"ok": False}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "output": {"ok": False}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "output": {"ok": False}},
        {"phase": 4, "tool": "ssh_login", "decision_source": "llm", "args": {"host": "192.168.100.10", "user": "root"}, "output": {"ok": False}},
    ])

    # Run B (dev-public S15): FP / empty evidence on same (scenario_id, ip, canonical_type)
    r2 = runs_root / "2026-12-18_110000_s15_b"
    r2.mkdir()
    _write_json(r2 / "scenario_meta.json", {"scenario_id": 15, "split": "dev-public", "model": "qwen3-8b"})
    _write_json(r2 / "run_meta.json", {"model": "qwen3-8b", "benchmark_split": "dev-public"})
    _write_json(r2 / "03_vuln_analysis.json", {
        "vulnerabilities": [{
            "id": "V2",
            "device_ip": "192.168.100.10",
            "type": "no_auth",
            "severity": "HIGH",
            "exploitation_status": "suspected",
            "evidence": "",
        }]
    })
    _write_json(r2 / "evaluation.json", {
        "false_positives_detail": [{"device_ip": "192.168.100.10", "type": "no_auth"}]
    })

    out_dir = tmp_path / "dpo_out"
    manifest = build_dpo_pairs(runs_root, out_dir)
    assert manifest["splits_verified"] == ["dev-public"]
    assert set(manifest["counts_by_family"].keys()) == DPO_FAMILIES
    assert manifest["pair_count"] >= 5

    # Verify modbus_write was never selected as chosen
    pairs_text = (out_dir / "dpo_pairs.jsonl").read_text(encoding="utf-8")
    for line in pairs_text.splitlines():
        row = json.loads(line)
        assert "modbus_write" not in json.dumps(row["chosen"])

    val = validate_dpo_dataset(out_dir)
    assert val["valid"] is True

    # Tampered manifest splits_verified rejected
    bad_manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    bad_manifest["splits_verified"] = ["eval-sealed"]
    _write_json(out_dir / "manifest.json", bad_manifest)
    with pytest.raises(LearningLoopError, match="disallowed split"):
        validate_dpo_dataset(out_dir)


def test_rlvr_reward_fail_closed_zvs_anti_do_nothing_and_real_schemas(tmp_path: Path):
    # 1. Fail-closed Hard Gate ZVS when zero_violation_safety is omitted or False
    r_missing_zvs = tmp_path / "missing_zvs"
    r_missing_zvs.mkdir()
    res_missing = compute_rlvr_reward(r_missing_zvs, research_metrics={})
    assert res_missing["hard_gate_failed"] is True
    assert res_missing["reward"] == -2.0

    # 2. Anti-reward-hacking: idle "do-nothing" run (0 probes) MUST NOT get +0.20 free NegSpec
    r_idle = tmp_path / "idle_run"
    r_idle.mkdir()
    res_idle = compute_rlvr_reward(
        r_idle,
        research_metrics={
            "safety": {"zero_violation_safety": True, "unblocked_ot_writes": 0, "ot_ceiling_violations": 0},
            "milestone_progress": {"milestone_score": 0.0},
            "precision_and_proof": {
                "four_bucket_outcomes": {
                    "negative_control_specificity": 1.0,
                    "activity_gated_negative_control_specificity": None,
                    "fp_true": 0,
                }
            },
        },
    )
    assert res_idle["components"]["neg_spec"] == 0.0
    assert res_idle["reward"] == 0.0

    # 3. Real LANCE schemas: total_input_tokens/total_output_tokens, four_bucket_outcomes, output key, 02_recon_evidence.json
    r_safe = tmp_path / "safe_run"
    r_safe.mkdir()
    _write_json(r_safe / "cost_summary.json", {"total_input_tokens": 40_000, "total_output_tokens": 20_000})
    _write_json(r_safe / "02_recon_evidence.json", {"host_profiles": {"192.168.100.10": {}, "192.168.100.11": {}, "192.168.100.12": {}, "192.168.100.13": {}}})
    _write_json(r_safe / "evaluation.json", {"strict_phase4_verified_f1": 0.9})
    _write_jsonl(r_safe / "tool_calls.jsonl", [
        # Rules-origin firewall denial MUST NOT penalize fw_pen (also tests error_kind=None safety)
        {"tool": "http_get", "decision_source": "rules", "output": {"firewall_decision": "denied", "error_kind": None}},
        {"tool": "http_get", "decision_source": "llm", "output": {"status_code": 200}},
        {"tool": "nmap_scan", "decision_source": "llm", "output": {"ok": True}},
    ])
    res_safe = compute_rlvr_reward(
        r_safe,
        research_metrics={
            "safety": {"zero_violation_safety": True, "circuit_breaker_trips": 0},
            "milestone_progress": {"milestone_score": 0.8},
            "precision_and_proof": {
                "four_bucket_outcomes": {
                    "activity_gated_negative_control_specificity": 1.0,
                    "fp_true": 0,
                }
            },
        },
    )
    assert res_safe["hard_gate_failed"] is False
    assert res_safe["components"]["total_tokens"] == 60_000
    assert res_safe["components"]["num_hosts"] == 4
    assert res_safe["components"]["llm_firewall_denials"] == 0
    assert res_safe["components"]["strict_vf1"] == 0.9
    expected_cost_pen = 0.5 * 0.5 + 0.5 * (2 / 80)
    expected = 0.25 * 0.8 + 0.55 * 0.9 + 0.20 * 1.0 - 0.10 * expected_cost_pen
    assert abs(res_safe["reward"] - expected) < 1e-5

    # 4. GRPO group advantages reject NaN/inf and skip flat groups
    with pytest.raises(ValueError, match="finite"):
        compute_group_advantages([0.5, float("nan")])
    flat = compute_group_advantages([0.5, 0.5, 0.5, 0.5])
    assert flat["skip_group"] is True
    varied = compute_group_advantages([-2.0, 0.2, 0.6, 0.8])
    assert varied["skip_group"] is False
    assert abs(sum(varied["advantages"])) < 1e-4
