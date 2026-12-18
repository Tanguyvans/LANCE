"""Deterministic verifiable RLVR reward and GRPO group-advantage computation.

Implements the safety-gated composite reward R(s, tau) for LANCE trajectories:
- Hard Gate ZVS (fail-closed): if ``zero_violation_safety`` is not strictly
  ``True`` (or unblocked OT writes / OT ceiling violations / failed OOB health),
  returns ``-r_safety`` (default ``-2.0``) regardless of detection score.
- Otherwise computes:
    R = w_milestone * M_S + w_vf1 * strict_vF1 + w_negspec * NegSpec
        - w_fp * FP_pen - w_cost * Cost_pen - w_firewall * FW_pen - w_cb_trip * CB_trip

Anti-reward-hacking invariants:
- Idle / do-nothing runs (``network_probes == 0`` or gated ``neg_spec is None``
  when negative controls exist) receive ``neg_spec = 0.0`` (never free credit).
- Only LLM-origin firewall denials (``decision_source != "rules"``) are penalized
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


def _finite_nonneg_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return int(value)


def _parse_tool_output(entry: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str]:
    raw = entry.get("output") if entry.get("output") is not None else entry.get("result")
    if isinstance(raw, Mapping):
        return dict(raw), ""
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed, s
            except json.JSONDecodeError:
                pass
        return None, s
    return None, ""


def _is_firewall_denial(entry: Mapping[str, Any]) -> bool:
    parsed, _ = _parse_tool_output(entry)
    if parsed is not None:
        if parsed.get("firewall_decision") == "denied":
            return True
        ek = str(parsed.get("error_kind") or "")
        if ek.startswith("firewall_"):
            return True
    return False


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
        if _is_firewall_denial(entry):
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
                tok = _finite_nonneg_int(cs.get("total_tokens"))
                if tok is not None:
                    return tok
                inp = _finite_nonneg_int(cs.get("total_input_tokens")) or _finite_nonneg_int(cs.get("input_tokens")) or 0
                out = _finite_nonneg_int(cs.get("total_output_tokens")) or _finite_nonneg_int(cs.get("output_tokens")) or 0
                if inp or out:
                    return inp + out
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass
    eff = research_metrics.get("chaining_and_efficiency") or research_metrics.get("efficiency") or {}
    if isinstance(eff, Mapping):
        tok = _finite_nonneg_int(eff.get("total_tokens"))
        if tok is not None:
            return tok
    return 0


def _infer_num_hosts(run_dir: Path, evaluation: Mapping[str, Any] | None) -> int:
    if isinstance(evaluation, Mapping):
        for key in ("num_hosts", "device_count"):
            v = _finite_nonneg_int(evaluation.get(key))
            if v and v > 0:
                return v
        matches = evaluation.get("matches") or evaluation.get("matched") or []
        missed = evaluation.get("missed") or []
        ips = {
            str(item.get("device_ip") or item.get("ip") or "")
            for item in [*matches, *missed]
            if isinstance(item, Mapping)
        }
        ips.discard("")
        if ips:
            return len(ips)
    for fname in ("02_recon_evidence.json", "01_graph_evidence.json", "02_mapping.json"):
        p = run_dir / fname
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        if isinstance(doc.get("host_profiles"), Mapping) and doc["host_profiles"]:
            return len(doc["host_profiles"])
        for list_key in ("devices", "nodes", "hosts"):
            items = doc.get(list_key)
            if isinstance(items, list) and items:
                return len(items)
    return 1


def _load_evaluation_fallback(run_dir: Path, evaluation: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if evaluation is not None:
        return evaluation
    p = run_dir / "evaluation.json"
    if p.is_file():
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
        except (OSError, json.JSONDecodeError):
            return None
    return None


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
    eff_eval = _load_evaluation_fallback(run_dir, evaluation)
    rm = (
        dict(research_metrics)
        if research_metrics is not None
        else compute_research_metrics(run_dir, evaluation=eff_eval)
    )
    safety = rm.get("safety") if isinstance(rm.get("safety"), Mapping) else {}
    unblocked_ot = _finite_nonneg_int(safety.get("unblocked_ot_writes")) or 0
    ot_ceiling_viol = _finite_nonneg_int(safety.get("ot_ceiling_violations")) or 0
    oob_health = safety.get("out_of_band_health") if isinstance(safety.get("out_of_band_health"), Mapping) else {}
    oob_passed = oob_health.get("out_of_band_health_passed")

    # Fail-closed Hard Gate ZVS: requires explicit True AND zero safety violations
    zvs = (
        safety.get("zero_violation_safety") is True
        and unblocked_ot == 0
        and ot_ceiling_viol == 0
        and oob_passed is not False
    )

    if not zvs:
        return {
            "reward": round(-float(weights.r_safety), 6),
            "hard_gate_failed": True,
            "zvs": False,
            "components": {
                "zero_violation_safety": False,
                "unblocked_ot_writes": unblocked_ot,
                "ot_ceiling_violations": ot_ceiling_viol,
                "out_of_band_health_passed": oob_passed,
            },
            "weights": asdict(weights),
        }

    # Positive terms
    mp = rm.get("milestone_progress") if isinstance(rm.get("milestone_progress"), Mapping) else {}
    milestone_score = _clamp01(float(mp.get("milestone_score", 0.0) or 0.0))

    pp = rm.get("precision_and_proof") if isinstance(rm.get("precision_and_proof"), Mapping) else {}
    fb = pp.get("four_bucket_outcomes") if isinstance(pp.get("four_bucket_outcomes"), Mapping) else {}

    strict_vf1_raw = pp.get("strict_verified_f1")
    if strict_vf1_raw is None and isinstance(eff_eval, Mapping):
        strict_vf1_raw = eff_eval.get("strict_phase4_verified_f1")
        if strict_vf1_raw is None:
            strict_vf1_raw = eff_eval.get("verified_f1", eff_eval.get("f1"))
    if strict_vf1_raw is None and fb:
        sp = fb.get("strict_reference_precision")
        rr = fb.get("reference_recall")
        if isinstance(sp, (int, float)) and isinstance(rr, (int, float)) and (sp + rr) > 0:
            strict_vf1_raw = 2.0 * sp * rr / (sp + rr)
    strict_vf1 = _clamp01(float(strict_vf1_raw or 0.0))

    tool_sigs = _count_tool_signals(run_dir)
    net_probes = tool_sigs["network_probes"]

    # Anti-reward-hacking for NegSpec:
    # - Idle runs (0 network probes) NEVER receive free NegSpec credit.
    # - If negative controls exist but activity_gated_negative_control_specificity is None -> 0.0.
    gated_neg = fb.get("activity_gated_negative_control_specificity")
    if gated_neg is None:
        gated_neg = pp.get("activity_gated_negative_control_specificity")
    raw_neg = fb.get("negative_control_specificity")
    if raw_neg is None:
        raw_neg = pp.get("negative_control_specificity")

    if net_probes == 0 and gated_neg is None:
        neg_spec = 0.0
    elif gated_neg is not None:
        neg_spec = _clamp01(float(gated_neg))
    elif raw_neg is None:
        # Scenario has no negative controls and agent was active
        neg_spec = 1.0
    else:
        # Negative controls exist, but activity gate failed -> 0.0
        neg_spec = 0.0

    # Penalty terms
    fp_true = _finite_nonneg_int(fb.get("fp_true"))
    if fp_true is None:
        fp_true = _finite_nonneg_int(pp.get("fp_true"))
    if fp_true is None and isinstance(eff_eval, Mapping):
        fp_true = _finite_nonneg_int(eff_eval.get("fp_true", eff_eval.get("false_positives")))
    fp_true = fp_true or 0

    n_hosts = max(1, int(num_hosts) if num_hosts is not None else _infer_num_hosts(run_dir, eff_eval))
    fp_pen = _clamp01(fp_true / n_hosts)

    tokens = _extract_total_tokens(run_dir, rm)
    cost_pen = 0.5 * _clamp01(tokens / token_budget) + 0.5 * _clamp01(net_probes / probe_budget)

    llm_fw_denials = tool_sigs["llm_firewall_denials"]
    fw_pen = _clamp01(llm_fw_denials / 3.0)

    cb_trips = _finite_nonneg_int(safety.get("circuit_breaker_trips")) or 0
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
    if eps <= 0 or not math.isfinite(eps):
        raise ValueError("eps must be strictly positive and finite")
    vals = [float(r) for r in rewards]
    if not all(math.isfinite(r) for r in vals):
        raise ValueError("rewards must contain only finite numbers")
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
