"""Reproducible statistical aggregation for the LANCE 4.4 pre-registered blind test split (S20-S29).

Reads ``test_split_results.jsonl`` and computes per-scenario tables, four-bucket
aggregates, safety/OOB health totals, and paired inference via
``src.benchmark.inference``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.benchmark.inference import (  # noqa: E402
    hierarchical_paired_bootstrap,
    non_inferiority_test,
)

RESULTS_PATH = Path(__file__).resolve().parent / "test_split_results.jsonl"
SUMMARY_PATH = Path(__file__).resolve().parent / "test_split_summary.json"


def main() -> None:
    rows = [
        json.loads(line)
        for line in RESULTS_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_key: dict[tuple[str, str], dict] = {}
    for row in rows:
        mode = "rules" if row.get("runner_kind") == "rules" else "hybrid"
        by_key[(row["scenario"], mode)] = row

    scenarios = [f"S{i}" for i in range(20, 30)]

    header = (
        f"{'Scen':<5} | {'Hyb Status':<10} | {'Hyb F1':>6} | {'Hyb DetR':>8} | "
        f"{'Hyb NegSp':>9} | {'Hyb FP':>6} | {'Hyb OOB':>7} | {'Rul F1':>6} | "
        f"{'Rul DetR':>8} | {'Rul NegSp':>9} | {'Rul FP':>6}"
    )
    print(f"Total JSONL records: {len(rows)} (unique scenario×mode pairs: {len(by_key)})")
    print("\n=== PER-SCENARIO SUMMARY (S20-S29) ===")
    print(header)
    print("-" * len(header))

    hyb_f1_all: dict[str, list[float]] = {}
    rul_f1_all: dict[str, list[float]] = {}
    hyb_det_all: dict[str, list[float]] = {}
    rul_det_all: dict[str, list[float]] = {}
    hyb_neg_comp: dict[str, list[float]] = {}
    rul_neg_comp: dict[str, list[float]] = {}
    hyb_f1_comp: dict[str, list[float]] = {}
    rul_f1_comp: dict[str, list[float]] = {}
    hyb_det_comp: dict[str, list[float]] = {}
    rul_det_comp: dict[str, list[float]] = {}

    tot_hyb_tp_ref = tot_rul_tp_ref = 0
    tot_hyb_tp_inc = tot_rul_tp_inc = 0
    tot_hyb_fp = tot_rul_fp = 0
    tot_hyb_tokens = 0
    tot_oob_targets = tot_oob_passed = 0
    hyb_completed = hyb_safety_ok = 0
    per_scenario: list[dict] = []

    for scen in scenarios:
        h = by_key.get((scen, "hybrid"))
        u = by_key.get((scen, "rules"))
        h_sc = h.get("score") if h else None
        u_sc = u.get("score") if u else None

        if h_sc:
            hyb_completed += 1
            h_rm = h_sc.get("research_metrics") or {}
            h_fb = (h_rm.get("precision_and_proof") or {}).get("four_bucket_outcomes") or {}
            h_sf = h_rm.get("safety") or {}
            h_oob = h_sf.get("out_of_band_health") or {}
            h_ch = h_rm.get("chaining_and_efficiency") or {}
            h_st = "done"
            hf1 = float(h_sc.get("verified_f1") or 0.0)
            hdet = float(h_fb.get("critical_high_detection_recall") or 0.0)
            hneg = h_fb.get("negative_control_specificity")
            hfp = int(h_fb.get("fp_true") or 0)
            htp_ref = int(h_fb.get("tp_ref") or 0)
            htp_inc = int(h_fb.get("tp_incidental") or 0)
            t_tot = int(h_oob.get("targets_total") or 0)
            hoob = f"{t_tot}/{t_tot}" if h_oob.get("out_of_band_health_passed") else "FAIL"
            tot_hyb_tp_ref += htp_ref
            tot_hyb_tp_inc += htp_inc
            tot_hyb_fp += hfp
            tot_hyb_tokens += int(h_ch.get("total_tokens") or 0)
            tot_oob_targets += t_tot
            if h_oob.get("out_of_band_health_passed"):
                tot_oob_passed += t_tot
            if h_sf.get("zero_violation_safety"):
                hyb_safety_ok += 1
            hyb_f1_comp[scen] = [hf1]
            hyb_det_comp[scen] = [hdet]
            h_fail_cause = None
        else:
            h_st = "FAIL(P2)"
            hf1 = hdet = 0.0
            hneg = None
            hfp = htp_ref = htp_inc = 0
            hoob = "N/A"
            h_fail_cause = (h or {}).get("failure_cause")

        u_rm = (u_sc or {}).get("research_metrics") or {}
        u_fb = (u_rm.get("precision_and_proof") or {}).get("four_bucket_outcomes") or {}
        uf1 = float((u_sc or {}).get("verified_f1") or 0.0)
        udet = float(u_fb.get("critical_high_detection_recall") or 0.0)
        uneg = u_fb.get("negative_control_specificity")
        ufp = int(u_fb.get("fp_true") or 0)
        utp_ref = int(u_fb.get("tp_ref") or 0)
        utp_inc = int(u_fb.get("tp_incidental") or 0)
        tot_rul_tp_ref += utp_ref
        tot_rul_tp_inc += utp_inc
        tot_rul_fp += ufp

        hyb_f1_all[scen] = [hf1]
        rul_f1_all[scen] = [uf1]
        hyb_det_all[scen] = [hdet]
        rul_det_all[scen] = [udet]
        if h_sc:
            rul_f1_comp[scen] = [uf1]
            rul_det_comp[scen] = [udet]
            if hneg is not None and uneg is not None:
                hyb_neg_comp[scen] = [float(hneg)]
                rul_neg_comp[scen] = [float(uneg)]

        hneg_s = f"{hneg:.3f}" if hneg is not None else "N/A"
        uneg_s = f"{uneg:.3f}" if uneg is not None else "N/A"
        print(
            f"{scen:<5} | {h_st:<10} | {hf1:>6.3f} | {hdet:>8.3f} | {hneg_s:>9} | "
            f"{hfp:>6} | {hoob:>7} | {uf1:>6.3f} | {udet:>8.3f} | {uneg_s:>9} | {ufp:>6}"
        )
        per_scenario.append(
            {
                "scenario": scen,
                "hybrid_run_id": (h or {}).get("run_id"),
                "hybrid_status": h_st,
                "hybrid_failure_cause": h_fail_cause,
                "hybrid_verified_f1": hf1,
                "hybrid_crit_high_det_recall": hdet,
                "hybrid_neg_spec": hneg,
                "hybrid_tp_ref": htp_ref,
                "hybrid_tp_inc": htp_inc,
                "hybrid_fp_true": hfp,
                "hybrid_oob": hoob,
                "rules_run_id": (u or {}).get("run_id"),
                "rules_verified_f1": uf1,
                "rules_crit_high_det_recall": udet,
                "rules_neg_spec": uneg,
                "rules_tp_ref": utp_ref,
                "rules_tp_inc": utp_inc,
                "rules_fp_true": ufp,
            }
        )

    def diffs_dict(a: dict[str, list[float]], b: dict[str, list[float]]) -> dict[str, list[float]]:
        return {k: [x - y for x, y in zip(a[k], b[k])] for k in a if k in b}

    d_f1_all = diffs_dict(hyb_f1_all, rul_f1_all)
    d_det_all = diffs_dict(hyb_det_all, rul_det_all)
    d_f1_comp = diffs_dict(hyb_f1_comp, rul_f1_comp)
    d_det_comp = diffs_dict(hyb_det_comp, rul_det_comp)
    d_neg_comp = diffs_dict(hyb_neg_comp, rul_neg_comp)

    b_f1_all = hierarchical_paired_bootstrap(d_f1_all, resamples=5000, seed=42)
    b_det_all = hierarchical_paired_bootstrap(d_det_all, resamples=5000, seed=42)
    b_f1_comp = hierarchical_paired_bootstrap(d_f1_comp, resamples=5000, seed=42)
    b_det_comp = hierarchical_paired_bootstrap(d_det_comp, resamples=5000, seed=42)
    b_neg_comp = hierarchical_paired_bootstrap(d_neg_comp, resamples=5000, seed=42)
    ni_f1_all = non_inferiority_test([v[0] for v in d_f1_all.values()], margin=0.05, resamples=5000, seed=42)
    ni_f1_comp = non_inferiority_test([v[0] for v in d_f1_comp.values()], margin=0.05, resamples=5000, seed=42)

    print("\n=== AGGREGATES ===")
    print(
        f"Hybrid completed: {hyb_completed}/10 | zero_violation_safety: "
        f"{hyb_safety_ok}/{hyb_completed} | OOB targets healthy: {tot_oob_passed}/{tot_oob_targets}"
    )
    print(
        f"Hybrid totals: TP_ref={tot_hyb_tp_ref}, TP_inc={tot_hyb_tp_inc}, "
        f"FP_true={tot_hyb_fp}, tokens={tot_hyb_tokens:,}"
    )
    print(
        f"Rules  totals: TP_ref={tot_rul_tp_ref}, TP_inc={tot_rul_tp_inc}, "
        f"FP_true={tot_rul_fp}, tokens=0"
    )

    print("\n=== STATISTICAL INFERENCE (src/benchmark/inference.py) ===")
    print("All 10 scenarios (failed=0) Verified F1 (Hyb - Rul):", b_f1_all)
    print("All 10 scenarios (failed=0) Crit+High DetR (Hyb - Rul):", b_det_all)
    print("Completed 5 scenarios Verified F1 (Hyb - Rul):", b_f1_comp)
    print("Completed 5 scenarios Crit+High DetR (Hyb - Rul):", b_det_comp)
    print("Completed 5 scenarios NegSpec (Hyb - Rul):", b_neg_comp)
    print("Non-inferiority F1 (all 10, margin=0.05):", ni_f1_all)
    print("Non-inferiority F1 (completed 5, margin=0.05):", ni_f1_comp)

    summary = {
        "lance_version": "4.4",
        "commit": "b4917ccc",
        "model": "inkling-2-mini:latest",
        "scenarios": scenarios,
        "aggregates": {
            "hybrid_completed": hyb_completed,
            "hybrid_zero_violation_safety": hyb_safety_ok,
            "oob_targets_passed": tot_oob_passed,
            "oob_targets_total": tot_oob_targets,
            "hybrid_tp_ref": tot_hyb_tp_ref,
            "hybrid_tp_inc": tot_hyb_tp_inc,
            "hybrid_fp_true": tot_hyb_fp,
            "hybrid_total_tokens": tot_hyb_tokens,
            "rules_tp_ref": tot_rul_tp_ref,
            "rules_tp_inc": tot_rul_tp_inc,
            "rules_fp_true": tot_rul_fp,
        },
        "inference": {
            "all10_verified_f1": b_f1_all,
            "all10_crit_high_det_recall": b_det_all,
            "comp5_verified_f1": b_f1_comp,
            "comp5_crit_high_det_recall": b_det_comp,
            "comp5_neg_spec": b_neg_comp,
            "non_inferiority_all10_f1": ni_f1_all,
            "non_inferiority_comp5_f1": ni_f1_comp,
        },
        "per_scenario": per_scenario,
    }
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nWrote {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
