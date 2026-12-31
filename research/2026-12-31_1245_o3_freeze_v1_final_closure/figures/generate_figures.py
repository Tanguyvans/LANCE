#!/usr/bin/env python3
"""Generate vector PDF figures for the O3-FREEZE-v1 Final Closure report (336/336 runs)."""
from __future__ import annotations

from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT_DIR = Path(__file__).resolve().parent

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "legend.fontsize": 8.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


def make_fig1_wave2_sovereign() -> None:
    """Two-panel comparison across the 4 stratified scenarios (S22, S34, S40, S42):
    (a) ITT vF1 & completion across API inkling, L40 inkling, L40 qwen3.8;
    (b) Mean wall-clock duration (min) and token reduction (%) on single sovereign L40."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 3.9), dpi=300)

    groups = ["API\ninkling-2-mini\n(Wave 1 subset)", "Local L40\ninkling-2-mini\n(Wave 2, $0)", "Local L40\nqwen3.8:27b\n(Wave 2, $0)"]
    x = np.arange(len(groups))
    w = 0.34

    h_vf1 = [0.314, 0.325, 0.333]
    f_vf1 = [0.308, 0.356, 0.275]
    b1 = ax1.bar(x - w / 2, h_vf1, w, label="LANCE Hybrid (12/12 comp.)", color="#1B6CA8", edgecolor="#103E63", linewidth=0.7)
    b2 = ax1.bar(x + w / 2, f_vf1, w, label="LANCE Full LLM", color="#D97724", edgecolor="#8F480F", linewidth=0.7)

    for bar, note in zip(b1, ["12/12", "12/12\n0 aFP", "12/12"]):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.012, f"{bar.get_height():.3f}\n({note})", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#103E63")
    for bar, note in zip(b2, ["12/12", "12/12", "10/12*"]):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.012, f"{bar.get_height():.3f}\n({note})", ha="center", va="bottom", fontsize=7.8, color="#8F480F")

    ax1.set_xticks(x)
    ax1.set_xticklabels(groups)
    ax1.set_ylim(0, 0.56)
    ax1.set_ylabel("Macro Operational ITT vF1 (S22, S34, S40, S42)")
    ax1.set_title("(a) Quality & API-to-Local Parity (48 Wave 2 runs)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper right", frameon=True, framealpha=0.92)
    ax1.text(0.01, -0.24, "*Full qwen3.8:27b had 1 partial timeout (56.4m) on S22 and 1 blocked run on S42.", transform=ax1.transAxes, fontsize=7.5, color="#555555")

    h_dur = [13.0, 23.8, 21.6]
    f_dur = [17.7, 45.0, 37.6]
    speedups = ["1.36x\n(-64.2% tok)", "1.89x\n(-64.0% geom)", "1.74x\n(-63.7% geom)"]

    ax2.bar(x - w / 2, h_dur, w, label="LANCE Hybrid", color="#1B6CA8", edgecolor="#103E63", linewidth=0.7)
    ax2.bar(x + w / 2, f_dur, w, label="LANCE Full LLM", color="#D97724", edgecolor="#8F480F", linewidth=0.7)

    for i in range(len(groups)):
        ax2.text(x[i] - w / 2, h_dur[i] + 1.0, f"{h_dur[i]:.1f}m", ha="center", va="bottom", fontsize=8, fontweight="bold", color="#103E63")
        ax2.text(x[i] + w / 2, f_dur[i] + 1.0, f"{f_dur[i]:.1f}m", ha="center", va="bottom", fontsize=8, color="#8F480F")
        ax2.text(x[i], max(h_dur[i], f_dur[i]) + 6.5, speedups[i], ha="center", va="bottom", fontsize=7.8, fontweight="bold", bbox=dict(boxstyle="round,pad=0.22", facecolor="#EEF6FC", edgecolor="#1B6CA8", linewidth=0.6))

    ax2.set_xticks(x)
    ax2.set_xticklabels(groups)
    ax2.set_ylim(0, 62)
    ax2.set_ylabel("Mean Wall-Clock Duration per Run (minutes)")
    ax2.set_title("(b) Sovereign Local L40 Speedup & Token Savings")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig1_wave2_sovereign_l40.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig2_dual_estimands() -> None:
    """Forest plot of H3c log-token ratio across Wave 1 + Wave 2 models and Gate 1-2 vF1 contrasts."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 3.6), dpi=300)

    # Panel (a): H3c protocol-exact log-token ratio ln(T_H / T_F) vs threshold ln(0.5) = -0.6931
    labels_a = [
        "Wave 1 API\ninkling-2-mini (N=23)",
        "Wave 2 Local L40\ninkling-2-mini (N=4)",
        "Wave 2 Local L40\nqwen3.8:27b (N=4)",
    ]
    means_a = [-1.0056, -1.0219, -1.0147]
    ci_hi_a = [-0.8418, -0.8168, -0.8979]
    ci_lo_a = [2 * m - hi for m, hi in zip(means_a, ci_hi_a)]
    y_a = np.arange(len(labels_a))[::-1]

    ax1.axvline(np.log(0.5), color="#B91C1C", linestyle="--", linewidth=1.2, label="H3c bound: ln(0.50) = -0.693 (-50%)")
    ax1.axvspan(-1.35, np.log(0.5), color="#ECFDF5", alpha=0.65)
    for y, m, lo, hi, p_txt in zip(y_a, means_a, ci_lo_a, ci_hi_a, ["p=0.00034", "p=0.00729", "p=0.00157"]):
        ax1.errorbar(m, y, xerr=[[m - lo], [hi - m]], fmt="o", color="#047857", ecolor="#047857", capsize=4, linewidth=1.8, markersize=6)
        red = 100.0 * (1.0 - np.exp(m))
        ax1.text(m, y + 0.18, f"{m:.3f} (-{red:.1f}% geom, {p_txt})", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#065F46")

    ax1.set_yticks(y_a)
    ax1.set_yticklabels(labels_a)
    ax1.set_xlim(-1.35, -0.52)
    ax1.set_ylim(-0.5, 2.75)
    ax1.set_xlabel("Mean Paired Log-Token Ratio  ln(T_Hybrid / T_Full)  (95% t-CI)")
    ax1.set_title("(a) H3c Protocol-Exact Token Reduction (PASS on all 3)")
    ax1.grid(axis="x", linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", frameon=True, framealpha=0.92)

    # Panel (b): Wave 1 Gate 1-2 paired ITT vF1 contrasts (Frozen vs Protocol-Exact)
    labels_b = [
        "H3b: Hybrid - Full\n(P+, N=23, NI bound -0.05)",
        "H3a Frozen: Hybrid - Rules\n(L2-L3, N=15)",
        "H3a Protocol: Hybrid - Rules\n(L2-L4, N=17)",
    ]
    means_b = [0.0181, 0.2875, 0.2646]
    ci_lo_b = [-0.0210, 0.1066, 0.1066]
    ci_hi_b = [0.0572, 0.4684, 0.4225]
    y_b = np.arange(len(labels_b))[::-1]

    ax2.axvline(0.0, color="#374151", linestyle="-", linewidth=1.0, label="Zero difference (0.00)")
    ax2.axvline(-0.05, color="#B91C1C", linestyle="--", linewidth=1.1, label="H3b NI margin (-0.05)")
    for idx, (y, m, lo, hi, p_txt) in enumerate(zip(y_b, means_b, ci_lo_b, ci_hi_b, ["p=0.00078", "p=0.00429", "p=0.00114"])):
        ax2.errorbar(m, y, xerr=[[m - lo], [hi - m]], fmt="s", color="#1D4ED8", ecolor="#1D4ED8", capsize=4, linewidth=1.8, markersize=5.5)
        if idx == 0:
            ax2.text(hi + 0.015, y, f"+{m:.4f}\n(CI_lo={lo:+.4f}, {p_txt})", ha="left", va="center", fontsize=7.5, fontweight="bold", color="#1E3A8A")
        else:
            ax2.text(m, y + 0.18, f"+{m:.4f} (CI_lo={lo:+.4f}, {p_txt})", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#1E3A8A")

    ax2.set_yticks(y_b)
    ax2.set_yticklabels(labels_b)
    ax2.set_xlim(-0.10, 0.52)
    ax2.set_ylim(-0.5, 2.75)
    ax2.set_xlabel("Paired Scenario-Mean ITT vF1 Difference (95% t-CI)")
    ax2.set_title("(b) Wave 1 Gates 1 & 2 (Frozen & Protocol-Exact Agree)")
    ax2.grid(axis="x", linestyle="--", alpha=0.35)
    ax2.legend(loc="lower right", frameon=True, framealpha=0.92)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig2_dual_estimands_336.pdf", bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_wave2_sovereign()
    make_fig2_dual_estimands()
    print("Generated fig1_wave2_sovereign_l40.pdf and fig2_dual_estimands_336.pdf")
