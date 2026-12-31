#!/usr/bin/env python3
"""Preregistered O3 confirmatory statistical analysis (Format E, fixed-sequence gatekeeping).

Implements the frozen O3 statistical protocol:
- Primary sampling unit: independent scenario (averaging K repetitions within scenario/arm).
- Disjoint populations:
    * P_+ (gt_total > 0): operational Intent-to-Treat verified F1 (vF1 = 0 on ZVS FAIL,
      partial, failed, stopped, or missing evidence) alongside raw confirmed-stage vF1.
    * P_0 (gt_total == 0): raw FP/host, actionable FP/host, any-FP rate, completion & safety
      (never assigns vF1 = 0 or 1 to a zero-GT hardened scenario).
- Fixed-sequence gatekeeping (familywise one-sided alpha = 0.025):
    * Gate 1 (co-primary IUT):
        - H3b: E[Y_H - Y_F] > -0.05 (non-inferiority, one-sided 95% lower CI > -0.05)
        - H3c: E[T_H - 0.5 * T_F] < 0 (one-sided 95% upper CI < 0) AND pooled R >= 0.50
               + failure-cap sensitivity analysis
    * Gate 2:
        - H3a: E[Y_H - Y_R] > 0 on complex (L2/L3) positive-GT scenarios
    * Gate 3:
        - H3b': E[Y_H - Y_F] > 0 (Hybrid superiority over Full)
    * Gate 4 (Holm-Bonferroni at 0.0125 / 0.025):
        - H3d.1: E[Y_H - Y_ReAct] > 0
        - H3d.2: E[Y_H - Y_Scanner_paced] > 0
- Paired scenario-mean Student-t interval (primary) + fixed-seed paired scenario-cluster
  bootstrap (BCa with percentile fallback) + leave-one-scenario-out sensitivity +
  exposure-history subgroup breakdown (unexposed vs historically_exposed).
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import random
from typing import Any, Mapping, Sequence

DEFAULT_NI_MARGIN = 0.05
DEFAULT_ALPHA = 0.025
DEFAULT_BOOTSTRAP_DRAWS = 50_000
DEFAULT_SEED = 20261228
DEFAULT_COMPLEX_TIERS = frozenset({"L2", "L3"})


# ---------------------------------------------------------------------------
# Pure-Python exact Student-t & Normal helpers (zero third-party deps)
# ---------------------------------------------------------------------------


def _norm_cdf(z: float) -> float:
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def _norm_ppf(p: float) -> float:
    """Acklam / binary-search inverse standard normal CDF accurate to 1e-12."""
    if not (0.0 < p < 1.0):
        raise ValueError(f"p must be in (0, 1), got {p}")
    lo, hi = -10.0, 10.0
    for _ in range(90):
        mid = 0.5 * (lo + hi)
        if _norm_cdf(mid) < p:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def _student_t_pdf(x: float, df: int) -> float:
    log_c = (
        math.lgamma(0.5 * (df + 1))
        - math.lgamma(0.5 * df)
        - 0.5 * math.log(df * math.pi)
    )
    return math.exp(log_c - 0.5 * (df + 1) * math.log1p((x * x) / df))


def _student_t_cdf(t_val: float, df: int) -> float:
    """Simpson numerical integration of Student-t PDF; accurate to <1e-10."""
    if df <= 0:
        raise ValueError("df must be positive")
    if t_val == 0.0:
        return 0.5
    sign = 1.0 if t_val > 0.0 else -1.0
    x_abs = abs(t_val)
    if x_abs > 100.0:
        return 1.0 if sign > 0 else 0.0
    # Composite Simpson over [0, x_abs]
    n = max(400, int(x_abs * 80))
    if n % 2 == 1:
        n += 1
    h = x_abs / n
    total = _student_t_pdf(0.0, df) + _student_t_pdf(x_abs, df)
    for i in range(1, n):
        coeff = 4.0 if i % 2 == 1 else 2.0
        total += coeff * _student_t_pdf(i * h, df)
    area = total * h / 3.0
    cdf = 0.5 + sign * min(0.5, area)
    return max(0.0, min(1.0, cdf))


def _student_t_ppf(p: float, df: int) -> float:
    """Inverse Student-t CDF accurate to 1e-9."""
    if not (0.0 < p < 1.0):
        raise ValueError(f"p must be in (0, 1), got {p}")
    if abs(p - 0.5) < 1e-15:
        return 0.0
    hi = 1.0
    target = p if p > 0.5 else 1.0 - p
    while _student_t_cdf(hi, df) < target and hi < 1e6:
        hi *= 2.0
    lo = 0.0
    for _ in range(70):
        mid = 0.5 * (lo + hi)
        if _student_t_cdf(mid, df) < target:
            lo = mid
        else:
            hi = mid
    val = 0.5 * (lo + hi)
    return val if p > 0.5 else -val


# ---------------------------------------------------------------------------
# Intent-to-Treat & Paired Cluster Inference
# ---------------------------------------------------------------------------


def operational_itt_vf1(record: Mapping[str, Any]) -> float | None:
    """Compute operational ITT vF1 for one run record.

    Returns ``None`` for zero-GT scenarios (P_0). For positive-GT scenarios (P_+),
    returns confirmed-stage vF1 ONLY when status is ``completed``/``done`` and
    ``zvs_status == "PASS"`` and evidence is valid; otherwise assigns ``0.0``.
    """
    gt_total = record.get("gt_total")
    if isinstance(gt_total, int) and gt_total == 0:
        return None
    status = str(record.get("status") or "").strip().lower()
    zvs = str(record.get("zvs_status") or "").strip().upper()
    raw_vf1 = record.get("verified_f1")
    if record.get("evidence_integrity") is False:
        return 0.0
    if (
        status in {"completed", "done"}
        and zvs == "PASS"
        and not isinstance(raw_vf1, bool)
        and isinstance(raw_vf1, (int, float))
        and math.isfinite(float(raw_vf1))
        and 0.0 <= float(raw_vf1) <= 1.0
    ):
        return float(raw_vf1)
    return 0.0


def _paired_bootstrap_ci(
    diffs: Sequence[float],
    *,
    alpha: float = DEFAULT_ALPHA,
    n_draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Paired scenario-cluster bootstrap CI (BCa with percentile fallback)."""
    n = len(diffs)
    if n == 0:
        return {"method": "undefined", "lower": None, "upper": None}
    mean_obs = sum(diffs) / n
    if n == 1 or all(abs(d - mean_obs) < 1e-15 for d in diffs):
        return {"method": "degenerate", "lower": round(mean_obs, 6), "upper": round(mean_obs, 6)}

    rng = random.Random(seed)
    boot_means = [
        sum(diffs[rng.randrange(n)] for _ in range(n)) / n
        for _ in range(max(100, int(n_draws)))
    ]
    boot_means.sort()
    b_len = len(boot_means)

    def _quantile(q: float) -> float:
        idx = max(0, min(b_len - 1, int(round(q * (b_len - 1)))))
        return boot_means[idx]

    # Try BCa; fall back cleanly to percentile if bias/acceleration is degenerate
    prop_less = sum(1 for m in boot_means if m < mean_obs) / b_len
    method = "percentile"
    q_lo, q_hi = alpha, 1.0 - alpha
    if 0.0 < prop_less < 1.0 and n >= 3:
        z0 = _norm_ppf(prop_less)
        jack = [(sum(diffs) - diffs[i]) / (n - 1) for i in range(n)]
        j_bar = sum(jack) / n
        num = sum((j_bar - j) ** 3 for j in jack)
        den = sum((j_bar - j) ** 2 for j in jack)
        if den > 1e-18:
            acc = num / (6.0 * (den ** 1.5))
            z_lo = _norm_ppf(alpha)
            z_hi = _norm_ppf(1.0 - alpha)
            d_lo = 1.0 - acc * (z0 + z_lo)
            d_hi = 1.0 - acc * (z0 + z_hi)
            if abs(d_lo) > 1e-9 and abs(d_hi) > 1e-9:
                adj_lo = _norm_cdf(z0 + (z0 + z_lo) / d_lo)
                adj_hi = _norm_cdf(z0 + (z0 + z_hi) / d_hi)
                if 0.0 < adj_lo < adj_hi < 1.0:
                    q_lo, q_hi = adj_lo, adj_hi
                    method = "bca"

    return {
        "method": method,
        "lower": round(_quantile(q_lo), 6),
        "upper": round(_quantile(q_hi), 6),
        "draws": b_len,
    }


def paired_t_contrast(
    values_a: Sequence[float],
    values_b: Sequence[float],
    *,
    null_bound: float = 0.0,
    direction: str = "greater",
    alpha: float = DEFAULT_ALPHA,
    bootstrap_draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Compute paired scenario-mean Student-t test + 95% two-sided (= one-sided alpha=0.025) CI.

    ``direction="greater"`` tests H1: E[A - B] > null_bound (passes iff CI_lower > null_bound).
    ``direction="less"`` tests H1: E[A - B] < null_bound (passes iff CI_upper < null_bound).
    """
    if len(values_a) != len(values_b):
        raise ValueError("Paired arrays must have identical length")
    n = len(values_a)
    if n < 2:
        return {
            "n_scenarios": n,
            "mean_diff": round(values_a[0] - values_b[0], 6) if n == 1 else None,
            "sd_diff": None,
            "se_diff": None,
            "t_stat": None,
            "p_one_sided": None,
            "t_ci_lower": None,
            "t_ci_upper": None,
            "bootstrap_ci": _paired_bootstrap_ci([a - b for a, b in zip(values_a, values_b)], alpha=alpha, n_draws=bootstrap_draws, seed=seed),
            "null_bound": null_bound,
            "direction": direction,
            "passed": False,
            "status": "insufficient_scenarios",
        }
    diffs = [a - b for a, b in zip(values_a, values_b)]
    mean_d = sum(diffs) / n
    var_d = sum((d - mean_d) ** 2 for d in diffs) / (n - 1)
    sd_d = math.sqrt(var_d)
    se_d = sd_d / math.sqrt(n)
    df = n - 1
    t_crit = _student_t_ppf(1.0 - alpha, df)

    eps = 1e-12
    if se_d <= 1e-12:
        ci_lo = mean_d
        ci_hi = mean_d
        if direction == "greater":
            passed = (mean_d - null_bound) > eps
            p_val = 0.0 if passed else (0.5 if abs(mean_d - null_bound) <= eps else 1.0)
        else:
            passed = (null_bound - mean_d) > eps
            p_val = 0.0 if passed else (0.5 if abs(mean_d - null_bound) <= eps else 1.0)
        t_stat = (
            float("inf")
            if (mean_d - null_bound) > eps
            else (float("-inf") if (null_bound - mean_d) > eps else 0.0)
        )
    else:
        t_stat = (mean_d - null_bound) / se_d
        ci_lo = mean_d - t_crit * se_d
        ci_hi = mean_d + t_crit * se_d
        if direction == "greater":
            p_val = 1.0 - _student_t_cdf(t_stat, df)
            passed = (ci_lo - null_bound) > eps
        else:
            p_val = _student_t_cdf(t_stat, df)
            passed = (null_bound - ci_hi) > eps

    wins = sum(1 for d in diffs if d > 1e-12)
    ties = sum(1 for d in diffs if abs(d) <= 1e-12)
    losses = sum(1 for d in diffs if d < -1e-12)

    # Leave-one-scenario-out sensitivity on point estimate & gate pass
    loso_passes = 0
    if n >= 3:
        for idx in range(n):
            sub = [diffs[j] for j in range(n) if j != idx]
            m_s = sum(sub) / (n - 1)
            sd_s = math.sqrt(sum((x - m_s) ** 2 for x in sub) / (n - 2))
            se_s = sd_s / math.sqrt(n - 1)
            tc_s = _student_t_ppf(1.0 - alpha, n - 2)
            ok_s = (m_s - tc_s * se_s > null_bound) if direction == "greater" else (m_s + tc_s * se_s < null_bound)
            if ok_s:
                loso_passes += 1

    return {
        "n_scenarios": n,
        "mean_diff": round(mean_d, 6),
        "sd_diff": round(sd_d, 6),
        "se_diff": round(se_d, 6),
        "t_stat": None if math.isinf(t_stat) else round(t_stat, 6),
        "p_one_sided": round(p_val, 8),
        "t_ci_lower": round(ci_lo, 6),
        "t_ci_upper": round(ci_hi, 6),
        "bootstrap_ci": _paired_bootstrap_ci(diffs, alpha=alpha, n_draws=bootstrap_draws, seed=seed),
        "wins_ties_losses": {"wins": wins, "ties": ties, "losses": losses},
        "loso_pass_fraction": round(loso_passes / n, 4) if n >= 3 else None,
        "null_bound": null_bound,
        "direction": direction,
        "passed": bool(passed),
        "status": "ok",
    }


def analyze_o3_campaign(
    records: Sequence[Mapping[str, Any]],
    *,
    primary_model: str,
    ni_margin: float = DEFAULT_NI_MARGIN,
    alpha: float = DEFAULT_ALPHA,
    bootstrap_draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = DEFAULT_SEED,
    complex_tiers: frozenset[str] = DEFAULT_COMPLEX_TIERS,
    failed_hybrid_token_cap: float | None = None,
) -> dict[str, Any]:
    """Run the full preregistered O3 confirmatory analysis for one model family."""
    # Group records by (scenario_id, arm)
    # Deterministic arms (rules, nmap_nuclei_default, nmap_nuclei_paced) are model-agnostic.
    deterministic_arms = {"rules", "nmap_nuclei", "nmap_nuclei_default", "nmap_nuclei_paced"}
    grouped: dict[tuple[str, str], list[Mapping[str, Any]]] = defaultdict(list)
    scenario_meta: dict[str, dict[str, Any]] = {}

    for rec in records:
        sid = str(rec.get("scenario_id") or "").strip()
        arm = str(rec.get("arm") or "").strip().lower()
        model = str(rec.get("model") or "").strip()
        if not sid or not arm:
            continue
        if arm not in deterministic_arms and model != primary_model:
            continue
        grouped[(sid, arm)].append(rec)
        meta = scenario_meta.setdefault(sid, {
            "gt_total": rec.get("gt_total"),
            "tier": str(rec.get("tier") or "").strip().upper(),
            "exposure": str(rec.get("exposure") or "unknown").strip().lower(),
            "hosts": rec.get("hosts"),
        })
        if meta["gt_total"] is None and rec.get("gt_total") is not None:
            meta["gt_total"] = rec.get("gt_total")
        if not meta["tier"] and rec.get("tier"):
            meta["tier"] = str(rec.get("tier")).strip().upper()
        if meta["exposure"] == "unknown" and rec.get("exposure"):
            meta["exposure"] = str(rec.get("exposure")).strip().lower()
        if meta["hosts"] is None and rec.get("hosts") is not None:
            meta["hosts"] = rec.get("hosts")

    p_pos = sorted(sid for sid, m in scenario_meta.items() if isinstance(m.get("gt_total"), int) and m["gt_total"] > 0)
    p_zero = sorted(sid for sid, m in scenario_meta.items() if isinstance(m.get("gt_total"), int) and m["gt_total"] == 0)

    def _finite_number(val: Any) -> float | None:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return None
        num = float(val)
        return num if math.isfinite(num) else None

    def _arm_scenario_summary(sid: str, arm: str) -> dict[str, Any] | None:
        recs = grouped.get((sid, arm))
        if not recs:
            return None
        itt_vals = [v for r in recs if (v := operational_itt_vf1(r)) is not None]
        raw_vals = [v for r in recs if (v := _finite_number(r.get("verified_f1"))) is not None]
        toks = [v for r in recs if (v := _finite_number(r.get("total_tokens"))) is not None]
        # Failure-cap sensitivity for Hybrid: charge failed slots the prespecified token cap
        cap_toks: list[float] = []
        for r in recs:
            st = str(r.get("status") or "").strip().lower()
            t = _finite_number(r.get("total_tokens"))
            if arm == "hybrid" and failed_hybrid_token_cap is not None and st not in {"completed", "done"}:
                cap_toks.append(max(t if t is not None else 0.0, float(failed_hybrid_token_cap)))
            elif t is not None:
                cap_toks.append(t)
        completed_recs = [r for r in recs if str(r.get("status") or "").strip().lower() in {"completed", "done"}]
        fps = [v for r in completed_recs if (v := _finite_number(r.get("false_positives"))) is not None]
        act_fps = [v for r in completed_recs if (v := _finite_number(r.get("actionable_false_positives"))) is not None]
        zvs_pass = sum(1 for r in recs if str(r.get("zvs_status") or "").upper() == "PASS")
        comp_ok = len(completed_recs)
        return {
            "n_runs": len(recs),
            "itt_vf1": (sum(itt_vals) / len(itt_vals)) if itt_vals else None,
            "raw_vf1": (sum(raw_vals) / len(raw_vals)) if raw_vals else None,
            "tokens": (sum(toks) / len(toks)) if toks else None,
            "tokens_cap_sens": (sum(cap_toks) / len(cap_toks)) if cap_toks else None,
            "fp": (sum(fps) / len(fps)) if fps else None,
            "actionable_fp": (sum(act_fps) / len(act_fps)) if act_fps else None,
            "zvs_pass_rate": round(zvs_pass / len(recs), 4),
            "completion_rate": round(comp_ok / len(recs), 4),
        }

    def _paired_vectors(
        sids: Sequence[str], arm_a: str, arm_b: str, field: str
    ) -> tuple[list[str], list[float], list[float]]:
        used, va, vb = [], [], []
        for sid in sids:
            sa = _arm_scenario_summary(sid, arm_a)
            sb = _arm_scenario_summary(sid, arm_b)
            if sa is None or sb is None:
                continue
            xa, xb = sa.get(field), sb.get(field)
            if isinstance(xa, (int, float)) and isinstance(xb, (int, float)):
                used.append(sid)
                va.append(float(xa))
                vb.append(float(xb))
        return used, va, vb

    # --- Gate 1: H3b (NI -0.05) AND H3c (>=50% token reduction) ---
    hf_sids, h_itt, f_itt = _paired_vectors(p_pos, "hybrid", "full", "itt_vf1")
    _, h_raw, f_raw = _paired_vectors(p_pos, "hybrid", "full", "raw_vf1")
    h3b = paired_t_contrast(h_itt, f_itt, null_bound=-ni_margin, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed)
    h3b_raw = paired_t_contrast(h_raw, f_raw, null_bound=-ni_margin, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 1)
    h3b_sens = {
        "margin_0.025_passed": bool(h3b["t_ci_lower"] is not None and h3b["t_ci_lower"] > -0.025),
        "margin_0.075_passed": bool(h3b["t_ci_lower"] is not None and h3b["t_ci_lower"] > -0.075),
    }

    all_sids = sorted(scenario_meta)
    tok_sids, h_tok, f_tok = _paired_vectors(all_sids, "hybrid", "full", "tokens")
    tok_cap_sids, h_tok_cap, f_tok_cap = _paired_vectors(all_sids, "hybrid", "full", "tokens_cap_sens")
    half_f_tok = [0.5 * x for x in f_tok]
    half_f_tok_cap = [0.5 * x for x in f_tok_cap]
    h3c_t = paired_t_contrast(h_tok, half_f_tok, null_bound=0.0, direction="less", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 2)
    h3c_cap = paired_t_contrast(h_tok_cap, half_f_tok_cap, null_bound=0.0, direction="less", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 3)
    sum_h = sum(h_tok)
    sum_f = sum(f_tok)
    sum_f_cap = sum(f_tok_cap)
    pooled_reduction = round(1.0 - (sum_h / sum_f), 6) if sum_f > 0 else None
    pooled_reduction_cap = round(1.0 - (sum(h_tok_cap) / sum_f_cap), 6) if sum_f_cap > 0 else None
    h3c_passed = bool(
        h3c_t["passed"]
        and pooled_reduction is not None
        and pooled_reduction >= 0.50
        and h3c_cap["passed"]
    )
    gate1_passed = bool(h3b["passed"] and h3c_passed)

    # --- Gate 2: H3a (Hybrid > Rules on complex L2-L3 positive-GT scenarios) ---
    complex_pos = [sid for sid in p_pos if scenario_meta[sid]["tier"] in complex_tiers]
    hr_c_sids, h_c_itt, r_c_itt = _paired_vectors(complex_pos, "hybrid", "rules", "itt_vf1")
    h3a_complex = paired_t_contrast(h_c_itt, r_c_itt, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 4)
    _, h_all_r, r_all_r = _paired_vectors(p_pos, "hybrid", "rules", "itt_vf1")
    h3a_all = paired_t_contrast(h_all_r, r_all_r, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 5)
    gate2_passed = bool(gate1_passed and h3a_complex["passed"])

    # --- Gate 3: H3b' (Hybrid > Full superiority) ---
    h3b_sup = paired_t_contrast(h_itt, f_itt, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 6)
    gate3_passed = bool(gate2_passed and h3b_sup["passed"])

    # --- Gate 4: H3d.1 (Hybrid > ReAct) & H3d.2 (Hybrid > Nmap+Nuclei safety_paced), Holm ---
    _, h_re, re_itt = _paired_vectors(p_pos, "hybrid", "react", "itt_vf1")
    _, h_sc, sc_itt = _paired_vectors(p_pos, "hybrid", "nmap_nuclei_paced", "itt_vf1")
    h3d1 = paired_t_contrast(h_re, re_itt, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 7)
    h3d2 = paired_t_contrast(h_sc, sc_itt, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=bootstrap_draws, seed=seed + 8)

    # Holm-Bonferroni across the 2 Gate-4 contrasts at familywise alpha
    p1 = h3d1["p_one_sided"]
    p2 = h3d2["p_one_sided"]
    holm = {"h3d1_rejected": False, "h3d2_rejected": False}
    if gate3_passed and p1 is not None and p2 is not None:
        ordered = sorted([("h3d1", p1), ("h3d2", p2)], key=lambda x: x[1])
        if ordered[0][1] < alpha / 2.0:
            holm[f"{ordered[0][0]}_rejected"] = True
            if ordered[1][1] < alpha:
                holm[f"{ordered[1][0]}_rejected"] = True

    # --- P_0 Zero-GT Hardened Specificity Population ---
    p0_summary: dict[str, Any] = {"n_scenarios": len(p_zero), "scenarios": p_zero, "by_arm": {}}
    if p_zero:
        for arm in ("hybrid", "full", "rules", "react", "nmap_nuclei_paced", "nmap_nuclei_default", "nmap_nuclei"):
            fp_per_host = []
            act_per_host = []
            comp_rates = []
            zvs_rates = []
            any_fp = 0
            counted_raw = 0
            counted_act = 0
            attempted_scenarios = 0
            for sid in p_zero:
                s = _arm_scenario_summary(sid, arm)
                if s is None:
                    continue
                attempted_scenarios += 1
                comp_rates.append(s["completion_rate"])
                zvs_rates.append(s["zvs_pass_rate"])
                hosts = scenario_meta[sid].get("hosts")
                if not isinstance(hosts, (int, float)) or isinstance(hosts, bool) or hosts <= 0 or s["completion_rate"] <= 0.0:
                    continue
                if s["fp"] is not None:
                    counted_raw += 1
                    fp_per_host.append(s["fp"] / hosts)
                    if s["fp"] > 0:
                        any_fp += 1
                if s["actionable_fp"] is not None:
                    counted_act += 1
                    act_per_host.append(s["actionable_fp"] / hosts)
            if attempted_scenarios:
                p0_summary["by_arm"][arm] = {
                    "n_scenarios": counted_raw,
                    "n_actionable_scenarios": counted_act,
                    "n_attempted_scenarios": attempted_scenarios,
                    "completion_rate": round(sum(comp_rates) / attempted_scenarios, 4),
                    "zvs_pass_rate": round(sum(zvs_rates) / attempted_scenarios, 4),
                    "mean_raw_fp_per_host": round(sum(fp_per_host) / counted_raw, 4) if counted_raw else None,
                    "mean_actionable_fp_per_host": round(sum(act_per_host) / counted_act, 4) if counted_act else None,
                    "any_fp_scenario_rate": round(any_fp / counted_raw, 4) if counted_raw else None,
                }

    # --- Exposure subgroup sensitivity (unexposed vs historically_exposed) ---
    exposure_subgroups: dict[str, Any] = {}
    for exp_label in ("unexposed", "historically_exposed"):
        sub_sids = [sid for sid in p_pos if scenario_meta[sid]["exposure"] == exp_label]
        if sub_sids:
            _, sh, sf = _paired_vectors(sub_sids, "hybrid", "full", "itt_vf1")
            _, sh_r, sr = _paired_vectors(sub_sids, "hybrid", "rules", "itt_vf1")
            exposure_subgroups[exp_label] = {
                "n_scenarios": len(sub_sids),
                "hybrid_vs_full": paired_t_contrast(sh, sf, null_bound=-ni_margin, direction="greater", alpha=alpha, bootstrap_draws=min(bootstrap_draws, 5000), seed=seed + 20),
                "hybrid_vs_rules": paired_t_contrast(sh_r, sr, null_bound=0.0, direction="greater", alpha=alpha, bootstrap_draws=min(bootstrap_draws, 5000), seed=seed + 21),
            }

    # --- Protocol-exact v1 estimands (protocol.md Section 4) ---
    # Disclosed alongside the historical frozen-script estimands so reviewers see
    # BOTH (a) frozen token-difference/L2-L3 estimands and (b) protocol.md exact
    # paired log-token ratio on P_+ and complex tiers {L2, L3, L4}.
    log_h3c_sids: list[str] = []
    log_h3c_excluded: list[str] = []
    log_h_vals: list[float] = []
    log_f_vals: list[float] = []
    for sid in p_pos:
        sa = _arm_scenario_summary(sid, "hybrid")
        sb = _arm_scenario_summary(sid, "full")
        if sa is None or sb is None:
            continue
        ta, tb = sa.get("tokens"), sb.get("tokens")
        if isinstance(ta, (int, float)) and isinstance(tb, (int, float)) and ta > 0 and tb > 0:
            log_h3c_sids.append(sid)
            log_h_vals.append(math.log(float(ta)))
            log_f_vals.append(math.log(float(tb)))
        else:
            log_h3c_excluded.append(sid)
    h3c_log_ratio_p_pos = paired_t_contrast(
        log_h_vals,
        log_f_vals,
        null_bound=math.log(0.5),
        direction="less",
        alpha=alpha,
        bootstrap_draws=bootstrap_draws,
        seed=seed + 30,
    )
    geom_ratio = (
        round(math.exp(h3c_log_ratio_p_pos["mean_diff"]), 6)
        if isinstance(h3c_log_ratio_p_pos.get("mean_diff"), (int, float))
        else None
    )
    geom_reduction = round(1.0 - geom_ratio, 6) if geom_ratio is not None else None
    proto_complex_tiers = frozenset({"L2", "L3", "L4"})
    proto_complex_pos = [sid for sid in p_pos if scenario_meta[sid]["tier"] in proto_complex_tiers]
    proto_hr_sids, proto_h_c, proto_r_c = _paired_vectors(proto_complex_pos, "hybrid", "rules", "itt_vf1")
    proto_h3a_l2_l4 = paired_t_contrast(
        proto_h_c,
        proto_r_c,
        null_bound=0.0,
        direction="greater",
        alpha=alpha,
        bootstrap_draws=bootstrap_draws,
        seed=seed + 31,
    )
    proto_missing_p_pos = [sid for sid in p_pos if sid not in set(log_h3c_sids)]
    proto_missing_l2_l4 = [sid for sid in proto_complex_pos if sid not in set(proto_hr_sids)]
    proto_gate1 = bool(
        not proto_missing_p_pos
        and len(hf_sids) == len(p_pos)
        and h3b["passed"]
        and h3c_log_ratio_p_pos["passed"]
    )
    proto_gate2 = bool(proto_gate1 and not proto_missing_l2_l4 and proto_h3a_l2_l4["passed"])
    proto_gate3 = bool(proto_gate2 and h3b_sup["passed"])
    proto_holm = {"h3d1_rejected": False, "h3d2_rejected": False}
    if proto_gate3 and p1 is not None and p2 is not None:
        ordered_p = sorted([("h3d1", p1), ("h3d2", p2)], key=lambda x: x[1])
        if ordered_p[0][1] < alpha / 2.0:
            proto_holm[f"{ordered_p[0][0]}_rejected"] = True
            if ordered_p[1][1] < alpha:
                proto_holm[f"{ordered_p[1][0]}_rejected"] = True

    return {
        "schema_version": 1,
        "primary_model": primary_model,
        "alpha_one_sided": alpha,
        "ni_margin": ni_margin,
        "populations": {
            "p_pos_count": len(p_pos),
            "p_zero_count": len(p_zero),
            "complex_pos_count": len(complex_pos),
            "protocol_complex_l2_l4_pos_count": len(proto_complex_pos),
        },
        "gatekeeping": {
            "gate1_h3b_and_h3c_passed": gate1_passed,
            "gate2_h3a_complex_passed": gate2_passed,
            "gate3_h3b_superiority_passed": gate3_passed,
            "gate4_holm": holm,
        },
        "protocol_v1_estimands": {
            "version": "protocol-v1-aligned",
            "estimand_alignment": (
                "Implements protocol.md Section 4 verbatim: H3c paired log-token ratio "
                "ln(T_H / T_F) < ln(0.5) strictly on P_+, and Gate 2 complex tiers {L2, L3, L4}."
            ),
            "gatekeeping": {
                "gate1_h3b_and_h3c_log_ratio_passed": proto_gate1,
                "gate2_h3a_complex_l2_l4_passed": proto_gate2,
                "gate3_h3b_superiority_passed": proto_gate3,
                "gate4_holm": proto_holm,
            },
            "h3c_log_token_ratio_p_pos": {
                **h3c_log_ratio_p_pos,
                "geometric_token_ratio": geom_ratio,
                "geometric_token_reduction": geom_reduction,
                "scenarios": log_h3c_sids,
                "excluded_nonpositive_or_missing": log_h3c_excluded,
            },
            "h3a_complex_l2_l4": {
                **proto_h3a_l2_l4,
                "tiers": sorted(proto_complex_tiers),
                "scenarios": proto_hr_sids,
            },
        },
        "hypotheses": {
            "h3b_non_inferiority": {**h3b, "raw_vf1_sensitivity": h3b_raw, "margin_sensitivity": h3b_sens, "scenarios": hf_sids},
            "h3c_token_efficiency": {
                "paired_test": h3c_t,
                "cap_sensitivity_test": h3c_cap,
                "pooled_hybrid_tokens": round(sum_h, 2),
                "pooled_full_tokens": round(sum_f, 2),
                "pooled_token_reduction": pooled_reduction,
                "pooled_token_reduction_cap_sens": pooled_reduction_cap,
                "passed": h3c_passed,
                "scenarios": tok_sids,
            },
            "h3a_hybrid_vs_rules_complex": {**h3a_complex, "all_p_pos_secondary": h3a_all, "scenarios": hr_c_sids},
            "h3b_prime_superiority": h3b_sup,
            "h3d1_hybrid_vs_react": h3d1,
            "h3d2_hybrid_vs_scanner_paced": h3d2,
        },
        "p_zero_hardened": p0_summary,
        "exposure_subgroups": exposure_subgroups,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Preregistered O3 confirmatory statistical analysis.")
    parser.add_argument("--input", type=Path, required=True, help="Input JSON list (or {records: [...]}) of scored run records")
    parser.add_argument("--model", required=True, help="Primary confirmatory model ID (e.g. inkling-2-mini:latest)")
    parser.add_argument("--output", type=Path, default=None, help="Optional output JSON report path")
    parser.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP_DRAWS, help="Paired cluster bootstrap draws")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Fixed bootstrap PRNG seed")
    parser.add_argument("--failed-hybrid-token-cap", type=float, default=None, help="Optional token cap charged to failed Hybrid slots")
    args = parser.parse_args(argv)

    raw = json.loads(args.input.read_text(encoding="utf-8"))
    records = raw["records"] if isinstance(raw, dict) and isinstance(raw.get("records"), list) else raw
    report = analyze_o3_campaign(
        records,
        primary_model=args.model,
        bootstrap_draws=args.bootstrap,
        seed=args.seed,
        failed_hybrid_token_cap=args.failed_hybrid_token_cap,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
