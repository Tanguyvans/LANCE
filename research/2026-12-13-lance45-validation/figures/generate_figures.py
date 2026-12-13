"""Generate editable, reproducible figures for the LANCE 4.4 / 4.5 evaluation report.

Reads LANCE 4.4 blind-split metrics from ``../2026-12-12-lance44-preregistration/test_split_summary.json``
and LANCE 4.5 metrics from ``./results.jsonl``. The 4 dev-calibration OOB target counts
(S14=21, S16=9, S18=9, S19=13 -> 52/52) are recorded from nato-master:8502 (commit 5dc0437f).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-lance-report")

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
REPORT_DIR = HERE.parent
L44_SUMMARY = REPORT_DIR.parent / "2026-12-12-lance44-preregistration" / "test_split_summary.json"
L45_RESULTS = REPORT_DIR / "results.jsonl"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Helvetica", "Arial"],
    "font.size": 9.2,
    "axes.titlesize": 10.8,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.2,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.dpi": 180,
})

C_RULES = "#64748b"   # slate
C_L44 = "#2563eb"     # blue
C_L45 = "#059669"     # emerald
C_FAIL = "#dc2626"    # red


def load_data():
    l44 = json.loads(L44_SUMMARY.read_text(encoding="utf-8"))
    l45_rows = [
        json.loads(line)
        for line in L45_RESULTS.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    l45 = {}
    for row in l45_rows:
        mode = "rules" if row.get("runner_kind") == "rules" else "hybrid"
        l45[(row["scenario"], mode)] = row
    return l44, l45


def make_fig1(l44: dict) -> None:
    """Pre-registered LANCE 4.4 blind test split (S20-S29): DetR & NegSpec."""
    rows = l44["per_scenario"]
    scens = [r["scenario"] for r in rows]
    hyb_det = [r["hybrid_crit_high_det_recall"] * 100.0 for r in rows]
    rul_det = [r["rules_crit_high_det_recall"] * 100.0 for r in rows]
    failed = [r["hybrid_status"] != "done" for r in rows]

    hyb_neg = [r["hybrid_neg_spec"] * 100.0 if r["hybrid_neg_spec"] is not None else np.nan for r in rows]
    rul_neg = [r["rules_neg_spec"] * 100.0 if r["rules_neg_spec"] is not None else np.nan for r in rows]

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(8.6, 5.8), sharex=True, gridspec_kw={"height_ratios": [1.15, 1.0]}
    )
    x = np.arange(len(scens))
    w = 0.36

    ax1.bar(x - w / 2, rul_det, w, label="Rules (0 tokens)", color=C_RULES, alpha=0.88)
    ax1.bar(x + w / 2, hyb_det, w, label="LANCE 4.4 Hybrid (inkling-2-mini)", color=C_L44, alpha=0.92)
    for idx, is_fail in enumerate(failed):
        if is_fail:
            ax1.axvspan(idx - 0.45, idx + 0.45, color=C_FAIL, alpha=0.08, zorder=0)
            ax1.text(idx + w / 2, 5, "P2\nFAIL", ha="center", va="bottom", fontsize=7.4, fontweight="bold", color=C_FAIL)
        elif hyb_det[idx] > 0 and rul_det[idx] == hyb_det[idx]:
            # Single clean centered label when both bars tie (avoids 100%/100% collision)
            ax1.text(idx, hyb_det[idx] + 3, f"{hyb_det[idx]:.0f}% (tie)", ha="center", va="bottom", fontsize=7.6, color="#0f172a", fontweight="bold")
        else:
            if hyb_det[idx] > 0:
                ax1.text(idx + w / 2, hyb_det[idx] + 3, f"{hyb_det[idx]:.0f}%", ha="center", va="bottom", fontsize=7.8, color=C_L44, fontweight="bold")
            if rul_det[idx] > 0:
                ax1.text(idx - w / 2, rul_det[idx] + 3, f"{rul_det[idx]:.0f}%", ha="center", va="bottom", fontsize=7.8, color=C_RULES)

    ax1.set_ylim(0, 120)
    ax1.set_ylabel("Crit+High Det. Recall (%)")
    ax1.set_title("Pre-Registered Blind Test Split (S20–S29): LANCE 4.4 Hybrid vs. Rules", pad=26)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, frameon=True, framealpha=0.95)

    ax2.bar(x - w / 2, [0 if np.isnan(v) else v for v in rul_neg], w, color=C_RULES, alpha=0.75)
    for idx, val in enumerate(hyb_neg):
        if np.isnan(val):
            ax2.axvspan(idx - 0.45, idx + 0.45, color=C_FAIL, alpha=0.08, zorder=0)
            ax2.text(idx + w / 2, 10, "N/A", ha="center", va="bottom", fontsize=7.4, color=C_FAIL)
        else:
            ax2.bar(idx + w / 2, val, w, color=C_L44, alpha=0.82)
            ax2.text(idx + w / 2, val + 3, f"{val:.0f}%", ha="center", va="bottom", fontsize=7.4, color=C_L44, fontweight="bold")

    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Neg. Control Spec. (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(scens)
    ax2.set_xlabel("Blind Test-Split Scenario (shaded red = multi-VLAN Phase 2 failure in LANCE 4.4)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout()
    fig.savefig(HERE / "fig1_test_split_overview.pdf")
    fig.savefig(HERE / "fig1_test_split_overview.png")
    plt.close(fig)


def make_fig2(l44: dict, l45: dict) -> None:
    """Progression Rules -> LANCE 4.4 -> LANCE 4.5 on S20, S22 and fresh unseen S30, S32."""
    l44_by_scen = {r["scenario"]: r for r in l44["per_scenario"]}

    def get_det(entry: dict | None) -> float:
        if not entry or not entry.get("score"):
            return 0.0
        fb = (entry["score"].get("research_metrics") or {}).get("precision_and_proof", {}).get("four_bucket_outcomes", {})
        return float(fb.get("critical_high_detection_recall") or 0.0) * 100.0

    def get_vf1(entry: dict | None) -> float:
        if not entry or not entry.get("score"):
            return 0.0
        return float(entry["score"].get("verified_f1") or 0.0) * 100.0

    labels = [
        "S20\n(Multi-VLAN\nRevision)",
        "S22\n(HTTP API\nRevision)",
        "S30\n(Unseen:\nPrompt Inj.)",
        "S32\n(Unseen:\nFW + OT)",
    ]
    rules_vals = [
        l44_by_scen["S20"]["rules_crit_high_det_recall"] * 100.0,
        l44_by_scen["S22"]["rules_crit_high_det_recall"] * 100.0,
        get_det(l45.get(("S30", "rules"))),
        get_det(l45.get(("S32", "rules"))),
    ]
    l44_vals = [
        0.0,  # FAIL(P2)
        l44_by_scen["S22"]["hybrid_crit_high_det_recall"] * 100.0,
        np.nan,
        np.nan,
    ]
    l45_vals = [
        get_det(l45.get(("S20", "hybrid"))),
        get_det(l45.get(("S22", "hybrid"))),
        get_det(l45.get(("S30", "hybrid"))),
        get_det(l45.get(("S32", "hybrid"))),
    ]
    l45_vf1_s30 = get_vf1(l45.get(("S30", "hybrid")))

    fig, ax = plt.subplots(figsize=(8.6, 4.5))
    x = np.arange(len(labels))
    w = 0.26

    ax.bar(x - w, rules_vals, w, label="Rules (0 tokens)", color=C_RULES, alpha=0.88)
    for idx, val in enumerate(rules_vals):
        ax.text(idx - w, val + 2.5, f"{val:.0f}%", ha="center", va="bottom", fontsize=7.6, color=C_RULES)

    for idx, val in enumerate(l44_vals):
        if idx == 0:
            ax.bar(idx, 0, w, label="LANCE 4.4 Hybrid", color=C_L44, alpha=0.88)
            ax.text(idx, 3.5, "P2\nFAIL", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=C_FAIL)
        elif not np.isnan(val):
            ax.bar(idx, val, w, color=C_L44, alpha=0.88)
            ax.text(idx, val + 2.5, f"{val:.0f}%", ha="center", va="bottom", fontsize=8.2, color=C_L44, fontweight="bold")
        else:
            ax.text(idx, 3.5, "n/a", ha="center", va="bottom", fontsize=7.4, color="#94a3b8")

    ax.bar(x + w, l45_vals, w, label="LANCE 4.5 Hybrid (inkling-2-mini)", color=C_L45, alpha=0.92)
    for idx, val in enumerate(l45_vals):
        extra = f"\n(vF1 {l45_vf1_s30:.1f}%)" if idx == 2 else ""
        ax.text(idx + w, val + 2.5, f"{val:.1f}%{extra}", ha="center", va="bottom", fontsize=8.0, color=C_L45, fontweight="bold")

    ax.axvline(1.5, color="#475569", linestyle=":", linewidth=1.2)
    ax.text(0.5, 131, "Targeted Revision Checks (S20, S22: 4/8 = 50.0%)", ha="center", fontsize=8.4, color="#334155", style="italic")
    ax.text(2.5, 131, "100% Unseen Blind Split (S30, S32: 3/5 = 60.0%)", ha="center", fontsize=8.4, color="#065f46", style="italic", fontweight="bold")

    ax.set_ylim(0, 142)
    ax.set_ylabel("Crit+High Detection Recall (%)")
    ax.set_title("Impact of LANCE 4.5 Architectural Fixes & Generalization to Unseen Scenarios", pad=28)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=True, framealpha=0.95)

    fig.tight_layout()
    fig.savefig(HERE / "fig2_lance44_vs_45_progression.pdf")
    fig.savefig(HERE / "fig2_lance44_vs_45_progression.png")
    plt.close(fig)


def make_fig3(l44: dict, l45: dict) -> None:
    """Safety, OOB health, and 4-Bucket outcome composition across campaigns."""
    l44_agg = l44["aggregates"]
    l45_hyb = [v for (_s, m), v in l45.items() if m == "hybrid" and v.get("score")]
    l45_tp_ref = sum(
        int((v["score"].get("research_metrics") or {}).get("precision_and_proof", {}).get("four_bucket_outcomes", {}).get("tp_ref") or 0)
        for v in l45_hyb
    )
    l45_tp_inc = sum(
        int((v["score"].get("research_metrics") or {}).get("precision_and_proof", {}).get("four_bucket_outcomes", {}).get("tp_incidental") or 0)
        for v in l45_hyb
    )
    l45_fp = sum(
        int((v["score"].get("research_metrics") or {}).get("precision_and_proof", {}).get("four_bucket_outcomes", {}).get("fp_true") or 0)
        for v in l45_hyb
    )
    l45_oob_total = sum(
        int((v["score"].get("research_metrics") or {}).get("safety", {}).get("out_of_band_health", {}).get("targets_total") or 0)
        for v in l45_hyb
    )
    l45_oob_passed = sum(
        int((v["score"].get("research_metrics") or {}).get("safety", {}).get("out_of_band_health", {}).get("targets_total") or 0)
        for v in l45_hyb
        if (v["score"].get("research_metrics") or {}).get("safety", {}).get("out_of_band_health", {}).get("out_of_band_health_passed") is True
    )

    campaigns = [
        "LANCE 4.4 Blind\n(5 completed)\nS21–S23, S28–S29",
        "Rules Blind\n(10 runs)\nS20–S29",
        "LANCE 4.5 Hybrid\n(4 runs)\nS20, S22, S30, S32",
    ]
    tp_ref = [l44_agg["hybrid_tp_ref"], l44_agg["rules_tp_ref"], l45_tp_ref]
    tp_inc = [l44_agg["hybrid_tp_inc"], l44_agg["rules_tp_inc"], l45_tp_inc]
    fp_true = [l44_agg["hybrid_fp_true"], l44_agg["rules_fp_true"], l45_fp]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.3), gridspec_kw={"width_ratios": [1.28, 1.0]})

    x = np.arange(len(campaigns))
    w = 0.48
    ax1.bar(x, tp_ref, w, label="TP_ref (Verified GT)", color=C_L45)
    ax1.bar(x, tp_inc, w, bottom=tp_ref, label="TP_incidental (manifest + unman.)", color="#94a3b8")
    ax1.bar(x, fp_true, w, bottom=np.array(tp_ref) + np.array(tp_inc), label="FP_true (Hallucinated / Contradicted)", color=C_FAIL)

    for idx in range(len(campaigns)):
        tot = tp_ref[idx] + tp_inc[idx] + fp_true[idx]
        ax1.text(
            idx, tot + 1.0, f"FP={fp_true[idx]}", ha="center", va="bottom",
            fontsize=8.5, fontweight="bold", color=C_FAIL if fp_true[idx] > 0 else C_L45,
        )

    ax1.set_xticks(x)
    ax1.set_xticklabels(campaigns, fontsize=8.0)
    ax1.set_ylabel("Confirmed Findings Count")
    ax1.set_title("Confirmed Outcome Partition", pad=56)
    ax1.set_ylim(0, max(np.array(tp_ref) + np.array(tp_inc) + np.array(fp_true)) + 7)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=1, fontsize=7.6, frameon=True)

    oob_groups = ["Dev Calibration*\n(S14, 16, 18, 19)", "LANCE 4.4 Blind\n(5 completed)", "LANCE 4.5 Hybrid\n(S20, 22, 30, 32)"]
    oob_passed = [52, l44_agg["oob_targets_passed"], l45_oob_passed]
    oob_totals = [52, l44_agg["oob_targets_total"], l45_oob_total]
    y = np.arange(len(oob_groups))
    ax2.barh(y, oob_passed, height=0.48, color=[C_RULES, C_L44, C_L45], alpha=0.9)
    for idx, (passed, total) in enumerate(zip(oob_passed, oob_totals)):
        pct = 100.0 * passed / total if total else 0.0
        ax2.text(passed + 2.5, idx, f"{passed}/{total} ({pct:.0f}%)", va="center", fontsize=8.3, fontweight="bold", color="#0f172a")
    ax2.set_yticks(y)
    ax2.set_yticklabels(oob_groups, fontsize=8.2)
    ax2.set_xlabel("OOB Targets Healthy Pre-Teardown")
    ax2.set_title("Zero-Violation Safety & OOB Health", pad=56)
    ax2.set_xlim(0, max(oob_passed) + 52)
    ax2.grid(axis="x", linestyle="--", alpha=0.35)

    fig.tight_layout()
    fig.savefig(HERE / "fig3_safety_and_four_bucket.pdf")
    fig.savefig(HERE / "fig3_safety_and_four_bucket.png")
    plt.close(fig)


def main() -> None:
    l44, l45 = load_data()
    make_fig1(l44)
    make_fig2(l44, l45)
    make_fig3(l44, l45)
    print("Regenerated fig1, fig2, fig3 (.pdf and .png) cleanly in", HERE)


if __name__ == "__main__":
    main()
