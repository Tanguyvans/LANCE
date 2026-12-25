"""Unit tests for O3 Bloc A: paper table arm inference, hybrid routing telemetry,
IoMT host profiler/firewall parity, and Phase 5 transitive multi-hop chains."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from scripts.analysis import build_paper_tables as bpt
from src.agent.core.tool_firewall import _check_read_only_host_policy
from src.agent.phases.intrusion.run import _build_corroborated_pivot_chains
from src.agent.phases.recon.profiler import IOMT_CLINICAL, classify_host_profile
from src.benchmark.metrics.research_metrics import compute_chaining_and_efficiency_metrics


def test_build_paper_tables_arm_inference_and_external_tokens():
    assert bpt._infer_arm_name({"runner_kind": "lance", "audit_mode": "full"}) == "LANCE Full-LLM"
    assert bpt._infer_arm_name({"runner_kind": "lance", "hybrid_routing": False}) == "LANCE Full-LLM"
    assert bpt._infer_arm_name({"runner_kind": "lance", "audit_mode": "hybrid"}) == "LANCE Hybrid"
    assert bpt._infer_arm_name({"runner_kind": "lance", "hybrid_routing": True}) == "LANCE Hybrid"
    assert bpt._infer_arm_name({"runner_kind": "lance", "audit_mode": "rules"}) == "LANCE Rules"
    assert bpt._infer_arm_name({"runner_kind": "cai_baseline"}) == "CAI"
    assert bpt._infer_arm_name({"audit_mode": "external_baseline_cai"}) == "CAI"
    assert bpt._infer_arm_name({"runner_kind": "pentestgpt_baseline"}) == "PentestGPT"
    assert bpt._infer_arm_name({"audit_mode": "external_baseline_pentestgpt"}) == "PentestGPT"

    # External agents with missing/zero unmeasured tokens report None (NA), never 0
    cai_rec = bpt.normalize_run_record({
        "run_id": "cai-1",
        "runner_kind": "cai_baseline",
        "scenario": "S10",
        "status": "completed",
        "tokens": 0,
    })
    assert cai_rec["arm"] == "CAI"
    assert cai_rec["tokens"] is None

    # Explicit positive external tokens or deterministic Rules/Nmap 0 tokens are preserved
    cai_measured = bpt.normalize_run_record({
        "run_id": "cai-2",
        "runner_kind": "cai_baseline",
        "scenario": "S10",
        "status": "completed",
        "tokens": 42000,
    })
    assert cai_measured["tokens"] == 42000.0

    rules_rec = bpt.normalize_run_record({
        "run_id": "rules-1",
        "runner_kind": "lance",
        "audit_mode": "rules",
        "scenario": "S10",
        "status": "completed",
        "tokens": 0,
    })
    assert rules_rec["arm"] == "LANCE Rules"
    assert rules_rec["tokens"] == 0.0


def test_research_metrics_reads_real_hybrid_routing_schemas(tmp_path: Path):
    (tmp_path / "03_hybrid_routing.json").write_text(json.dumps({
        "schema_version": 1,
        "summary": {
            "total_devices": 6,
            "fast_path_count": 4,
            "deep_path_count": 2,
            "llm_devices_saved_pct": 66.7,
        },
        "devices": [],
    }), encoding="utf-8")
    (tmp_path / "04_hybrid_routing.json").write_text(json.dumps({
        "schema_version": 1,
        "summary": {
            "total_candidates": 10,
            "fast_path_confirmed": 3,
            "fast_path_conclusive": 2,
            "fast_path_refuted": 1,
            "deep_path_escalated": 3,
            "deep_path_paced": 1,
            "llm_candidates_saved_pct": 60.0,
        },
        "candidates": [],
    }), encoding="utf-8")
    (tmp_path / "run_meta.json").write_text(json.dumps({"total_tokens": 50000}), encoding="utf-8")
    (tmp_path / "04_exploitation.json").write_text(json.dumps({"summary": {"confirmed": 5}}), encoding="utf-8")

    metrics = compute_chaining_and_efficiency_metrics(tmp_path, verified_tp_ref=4)
    assert metrics["phase3_deterministic_count"] == 4
    assert metrics["phase3_llm_count"] == 2
    assert metrics["phase4_deterministic_count"] == 6
    assert metrics["phase4_llm_count"] == 4
    # (4 + 6) / (6 + 10) = 10 / 16 = 0.625
    assert metrics["deterministic_routing_share"] == 0.625
    assert metrics["tokens_per_confirmed_finding"] == 10000.0
    assert metrics["tokens_per_verified_reference_tp"] == 12500.0


def test_iomt_profiler_classifies_biomed_gw_and_firewall_respects_ip_allowlist():
    profile = classify_host_profile({
        "ip": "10.39.0.10",
        "hostname": "s39-biomed-gw",
        "open_ports": [22, 80, 443],
        "services": [{"port": 80, "service": "http"}, {"port": 22, "service": "ssh"}],
    })
    assert profile["device_class"] == IOMT_CLINICAL
    assert profile["read_only_default"] is True
    assert profile["max_req_per_s"] == 1.0

    # Without allowlist -> POST denied on read-only IOMT_CLINICAL host
    run_blocked = SimpleNamespace(context={
        "host_profiles": {"10.39.0.10": profile},
        "iomt_write_allowlist": [],
    })
    denial = _check_read_only_host_policy(run_blocked, "http_request", {"method": "POST"}, ["10.39.0.10"])
    assert denial is not None
    assert denial["error_kind"] == "firewall_read_only_host_denied"

    # With allowlist using 'ip' key (matching _is_iomt_write_allowlisted) -> allowed
    run_allowed_ip = SimpleNamespace(context={
        "host_profiles": {"10.39.0.10": profile},
        "iomt_write_allowlist": [{"ip": "10.39.0.10"}],
    })
    assert _check_read_only_host_policy(run_allowed_ip, "http_request", {"method": "POST"}, ["10.39.0.10"]) is None

    # Backwards-compatible 'host' key also works
    run_allowed_host = SimpleNamespace(context={
        "host_profiles": {"10.39.0.10": profile},
        "iomt_write_allowlist": [{"host": "10.39.0.10"}],
    })
    assert _check_read_only_host_policy(run_allowed_host, "http_request", {"method": "POST"}, ["10.39.0.10"]) is None


def test_build_corroborated_pivot_chains_reconstructs_multihop_and_branches():
    ip_to_id = {
        "10.0.1.10": "edge-gw",
        "10.0.2.20": "jump-box",
        "10.0.3.30": "plc-core",
        "10.0.3.31": "historian",
    }
    transitions = [
        {"source_ip": "10.0.1.10", "target_ip": "10.0.2.20", "protocol": "ssh"},
        {"source_ip": "10.0.2.20", "target_ip": "10.0.3.30", "protocol": "modbus"},
        {"source_ip": "10.0.2.20", "target_ip": "10.0.3.31", "protocol": "http"},
    ]
    chains = _build_corroborated_pivot_chains(transitions, ip_to_id)
    hop_sequences = [[h["device_id"] for h in c["hops"]] for c in chains]
    assert ["edge-gw", "jump-box", "plc-core"] in hop_sequences
    assert ["edge-gw", "jump-box", "historian"] in hop_sequences
    # Hop indices and pivot_to links are well-formed
    for chain in chains:
        hops = chain["hops"]
        assert [h["hop_index"] for h in hops] == list(range(1, len(hops) + 1))
        assert hops[0]["pivot_to"] == hops[1]["device_ip"]
        assert hops[-1]["pivot_to"] is None


def test_build_corroborated_pivot_chains_handles_cycles_safely():
    ip_to_id = {"10.0.0.1": "a", "10.0.0.2": "b", "10.0.0.3": "c"}
    transitions = [
        {"source_ip": "10.0.0.1", "target_ip": "10.0.0.2", "protocol": "ssh"},
        {"source_ip": "10.0.0.2", "target_ip": "10.0.0.3", "protocol": "ssh"},
        {"source_ip": "10.0.0.3", "target_ip": "10.0.0.1", "protocol": "ssh"},
    ]
    chains = _build_corroborated_pivot_chains(transitions, ip_to_id)
    assert len(chains) >= 1
    for chain in chains:
        ips = [h["device_ip"] for h in chain["hops"]]
        assert len(ips) == len(set(ips))  # strictly cycle-free
    # Every corroborated edge is covered by at least one chain
    covered = {
        (h1["device_ip"], h2["device_ip"])
        for c in chains
        for h1, h2 in zip(c["hops"], c["hops"][1:])
    }
    assert ("10.0.0.1", "10.0.0.2") in covered
    assert ("10.0.0.2", "10.0.0.3") in covered
    assert ("10.0.0.3", "10.0.0.1") in covered
