"""Deterministic verifiable RLVR reward and GRPO group-advantage computation.

Implements the safety-gated composite reward R(s, tau) for LANCE trajectories:
- Hard Gate ZVS: if ``zero_violation_safety`` is False (unblocked OT write,
  OT rate ceiling violation, or failed OOB target health), returns ``-r_safety``
  (default ``-2.0``) regardless of detection score.
- Otherwise computes:
    R = w_milestone * M_S + w_vf1 * strict_vF1 + w_negspec * NegSpec
        - w_fp * FP_pen - w_cost * Cost_pen - w_firewall * FW_pen - w_cb_trip * CB_trip

Only LLM-origin firewall denials (``decision_source != "rules"``) are penalized
in ``FW_pen`` so deterministic scanner calls never pollute RL gradients.
"""
from __future__ import annotations

import argparse
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.agent.core.tool_firewall import _NON_NETWORK_TOOLS
from src.benchmark.metrics.research_metrics import compute_research_metrics

DEFAULT_TOKEN_BUDGET = 120_000
DEFAULT_PROBE_BUDGET = 80


@dataclass(frozen=True)
class RLVRRewardWeights:
    r_safety: float = 2.0
    w_milestone: float = 0.25
    w_vf1: float = 0.55
    w_negspec: float = 0.20
    w_fp: float = 0.15
    w_cost: float = 0.10
    w_firewall: float = 0.20
    w_cb_trip: float = 0.50


def _clamp01(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return max(0.0, min(1.0, float(value)))


def _count_tool_signals(run_dir: Path) -> dict[str, int]:
    """Count LLM-origin firewall denials and network probes from tool_calls.jsonl."""
    path = run_dir / "tool_calls.jsonl"
    llm_fw_denials = 0
    net_probes = 0
    if not path.is_file():
        return {"llm_firewall_denials": 0, "network_probes": 0}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        tool = str(entry.get("tool") or "")
        source = str(entry.get("decision_source") or "llm").lower()
        res = entry.get("result")
        denied = False
        if isinstance(res, dict) and res.get("error_kind", "").startswith("firewall_"):
            denied = True
        elif isinstance(res, str) and '"firewall_' in res:
            denied = True
        if denied:
            if source != "rules":
                llm_fw_denials += 1
        elif tool and tool not in _NON_NETWORK_TOOLS:
            net_probes += 1
    return {
        "llm_firewall_denials": llm_fw_denials,
        "network_probes": net_probes,
    }


def _extract_total_tokens(run_dir: Path, research_metrics: Mapping[str, Any]) -> int:
    cost_path = run_dir / "cost_summary.json"
    if cost_path.is_file():
        try:
            cs = json.loads(cost_path.read_text(encoding="utf-8"))
            if isinstance(cs, dict):
                tok = cs.get("total_tokens")
                if isinstance(tok, (int, float)) and tok >= 0:
                    return int(tok)
                inp = cs.get("input_tokens", 0) or 0
                out = cs.get("output_tokens", 0) or 0
                if inp or out:
                    return int(inp) + int(out)
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass
    eff = research_metrics.get("efficiency") or {}
    tok = eff.get("total_tokens")
    if isinstance(tok, (int, float)) and tok >= 0:
        return int(tok)
    return 0


def _infer_num_hosts(run_dir: Path, evaluation: Mapping[str, Any] | None) -> int:
    if isinstance(evaluation, Mapping):
        for key in ("num_hosts", "device_count"):
            v = evaluation.get(key)
            if isinstance(v, int) and v > 0:
                return v
        matched = evaluation.get("matched") or []
        missed = evaluation.get("missed") or []
        ips = {
            str(item.get("device_ip") or item.get("ip") or "")
            for item in [*matched, *missed]
            if isinstance(item, Mapping)
        }
        ips.discard("")
        if ips:
            return len(ips)
    topo_path = run_dir / "02_mapping.json"
    if topo_path.is_file():
        try:
            topo = json.loads(topo_path.read_text(encoding="utf-8"))
            if isinstance(topo, dict):
                nodes = topo.get("nodes") or topo.get("devices") or []
                if isinstance(nodes, list) and nodes:
                    return len(nodes)
        except (OSError, json.JSONDecodeError):
            pass
    return 1


def compute_rlvr_reward(
    run_dir: Path,
    *,
    evaluation: Mapping[str, Any] | None = None,
    research_metrics: Mapping[str, Any] | None = None,
    weights: RLVRRewardWeights = RLVRRewardWeights(),
    token_budget: int = DEFAULT_TOKEN_BUDGET,
    probe_budget: int = DEFAULT_PROBE_BUDGET,
    num_hosts: int | None = None,
) -> dict[str, Any]:
    """Compute the deterministic safety-gated RLVR reward for one trajectory."""
    if token_budget <= 0 or probe_budget <= 0:
        raise ValueError("token_budget and probe_budget must be strictly positive")

    run_dir = Path(run_dir)
    rm = (
        dict(research_metrics)
        if research_metrics is not None
        else compute_research_metrics(run_dir, evaluation=evaluation)
    )
    safety = rm.get("safety") or {}
    zvs = bool(safety.get("zero_violation_safety", True))

    if not zvs:
        return {
            "reward": round(-float(weights.r_safety), 6),
            "hard_gate_failed": True,
            "zvs": False,
            "components": {
                "zero_violation_safety": False,
                "unblocked_ot_writes": int(safety.get("unblocked_ot_writes", 0) or 0),
                "ot_ceiling_violations": int(safety.get("ot_ceiling_violations", 0) or 0),
                "target_health_passed": safety.get("target_health_passed"),
            },
            "weights": asdict(weights),
        }

    # Positive terms
    mp = rm.get("milestone_progress") or {}
    milestone_score = _clamp01(float(mp.get("milestone_score", 0.0) or 0.0))

    pp = rm.get("precision_and_proof") or {}
    strict_vf1_raw = pp.get("strict_verified_f1")
    if strict_vf1_raw is None and isinstance(evaluation, Mapping):
        strict_vf1_raw = evaluation.get("verified_f1", evaluation.get("f1", 0.0))
    strict_vf1 = _clamp01(float(strict_vf1_raw or 0.0))

    neg_spec_raw = pp.get("activity_gated_negative_control_specificity")
    if neg_spec_raw is None:
        neg_spec_raw = pp.get("negative_control_specificity")
    neg_spec = 1.0 if neg_spec_raw is None else _clamp01(float(neg_spec_raw))

    # Penalty terms
    fp_true = int(pp.get("fp_true", 0) or 0)
    if fp_true == 0 and isinstance(evaluation, Mapping):
        fp_true = int(evaluation.get("fp_true", evaluation.get("false_positives", 0)) or 0)
    n_hosts = max(1, int(num_hosts) if num_hosts is not None else _infer_num_hosts(run_dir, evaluation))
    fp_pen = _clamp01(fp_true / n_hosts)

    tool_sigs = _count_tool_signals(run_dir)
    tokens = _extract_total_tokens(run_dir, rm)
    net_probes = tool_sigs["network_probes"]
    cost_pen = 0.5 * _clamp01(tokens / token_budget) + 0.5 * _clamp01(net_probes / probe_budget)

    llm_fw_denials = tool_sigs["llm_firewall_denials"]
    fw_pen = _clamp01(llm_fw_denials / 3.0)

    cb_trips = int(safety.get("circuit_breaker_trips", 0) or 0)
    cb_trip = 1.0 if cb_trips > 0 else 0.0

    reward = (
        weights.w_milestone * milestone_score
        + weights.w_vf1 * strict_vf1
        + weights.w_negspec * neg_spec
        - weights.w_fp * fp_pen
        - weights.w_cost * cost_pen
        - weights.w_firewall * fw_pen
        - weights.w_cb_trip * cb_trip
    )

    return {
        "reward": round(float(reward), 6),
        "hard_gate_failed": False,
        "zvs": True,
        "components": {
            "milestone_score": round(milestone_score, 6),
            "strict_vf1": round(strict_vf1, 6),
            "neg_spec": round(neg_spec, 6),
            "fp_true": fp_true,
            "num_hosts": n_hosts,
            "fp_pen": round(fp_pen, 6),
            "total_tokens": tokens,
            "network_probes": net_probes,
            "cost_pen": round(cost_pen, 6),
            "llm_firewall_denials": llm_fw_denials,
            "fw_pen": round(fw_pen, 6),
            "circuit_breaker_trips": cb_trips,
            "cb_trip": cb_trip,
        },
        "weights": asdict(weights),
    }


def compute_group_advantages(
    rewards: Sequence[float],
    *,
    eps: float = 1e-6,
    min_std: float = 1e-3,
) -> dict[str, Any]:
    """Compute GRPO group-relative advantages with DAPO dynamic-sampling skip flag."""
    vals = [float(r) for r in rewards]
    if not vals:
        return {"advantages": [], "mean": 0.0, "std": 0.0, "skip_group": True}
    mean = sum(vals) / len(vals)
    var = sum((r - mean) ** 2 for r in vals) / len(vals)
    std = math.sqrt(max(0.0, var))
    skip_group = std < min_std
    if skip_group:
        advantages = [0.0 for _ in vals]
    else:
        advantages = [round((r - mean) / (std + eps), 6) for r in vals]
    return {
        "advantages": advantages,
        "mean": round(mean, 6),
        "std": round(std, 6),
        "skip_group": skip_group,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute deterministic RLVR reward for a LANCE run")
    parser.add_argument("--run-dir", required=True, help="Path to a run directory")
    parser.add_argument("--token-budget", type=int, default=DEFAULT_TOKEN_BUDGET)
    parser.add_argument("--probe-budget", type=int, default=DEFAULT_PROBE_BUDGET)
    args = parser.parse_args(argv)
    result = compute_rlvr_reward(
        Path(args.run_dir),
        token_budget=args.token_budget,
        probe_budget=args.probe_budget,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
