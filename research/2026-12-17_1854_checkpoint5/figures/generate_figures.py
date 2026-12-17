"""Generate publication-grade vector PDF figures for Checkpoint 5 (2026-12-17).

Uniform academic palette (IEEE OJEMB-inspired):
  - Ink:     #1F2933
  - Slate:   #52606D
  - Navy:    #1B6CA8 (LANCE Hybrid)
  - Teal:    #157A57 (LANCE Full / v4.17 gain)
  - Amber:   #D97706 (ReAct / Adaptive)
  - Crimson: #B8324F (Rules / Risk / Baseline)
  - Gray:    #9AA5B1 (Nmap+NSE)
"""

from __future__ import annotations

from pathlib import Path
import numpy as np
import matplotlib as mpl
import matplotlib.pyplot as plt

OUT_DIR = Path(__file__).resolve().parent

mpl.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "serif"],
    "font.size": 9.2,
    "axes.titlesize": 10.2,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.2,
    "axes.edgecolor": "#CBD2D9",
    "axes.linewidth": 0.8,
    "xtick.color": "#334E68",
    "ytick.color": "#334E68",
    "text.color": "#1F2933",
    "grid.color": "#E4E7EB",
    "grid.linestyle": "--",
    "grid.linewidth": 0.6,
    "legend.frameon": True,
    "legend.facecolor": "#FFFFFF",
    "legend.edgecolor": "#D9E2EC",
    "legend.fontsize": 8.2,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

C_INK = "#1F2933"
C_SLATE = "#52606D"
C_NAVY = "#1B6CA8"
C_TEAL = "#157A57"
C_AMBER = "#D97706"
C_CRIMSON = "#B8324F"
C_GRAY = "#9AA5B1"


def _clean_axes(ax: plt.Axes) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_axisbelow(True)


def fig1_sota_matrix() -> None:
    """SOTA anti-strawman matrix: 5 approaches across 7 complex scenarios at equal local LLM."""
    scenarios = [
        "S22\n(OWASP)", "S24\n(2-hop)", "S25\n(Split-H)", "S26\n(Dual-E)",
        "S27\n(3-hop)", "S30\n(429/IPI)", "S33\n(OT Modb.)", "Macro\nMean",
    ]
    react = [0.0, 0.0, 0.0, 15.4, 0.0, 22.2, 16.7, 7.8]
    hybrid = [57.1, 85.7, 85.7, 90.9, 57.1, 66.7, 40.0, 69.0]
    full = [75.0, 85.7, 85.7, 80.0, 85.7, 80.0, 40.0, 76.0]

    x = np.arange(len(scenarios))
    w = 0.27

    fig, ax = plt.subplots(figsize=(9.2, 4.15))
    _clean_axes(ax)
    ax.grid(axis="y", alpha=0.8)
    ax.axvspan(len(scenarios) - 1.5, len(scenarios) - 0.5, color="#F0F4F8", zorder=0)

    b1 = ax.bar(x - w, react, width=w, color=C_AMBER, edgecolor="white", linewidth=0.6,
                label="ReAct Baseline (same inkling-2-mini)")
    b2 = ax.bar(x, hybrid, width=w, color=C_NAVY, edgecolor="white", linewidth=0.6,
                label="LANCE 4.16 Hybrid")
    b3 = ax.bar(x + w, full, width=w, color=C_TEAL, edgecolor="white", linewidth=0.6,
                label="LANCE 4.16 Full LLM")

    for bars, fmt_zero in [(b1, True), (b2, False), (b3, False)]:
        for bar in bars:
            h = bar.get_height()
            if h > 0 or fmt_zero:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    h + 1.5,
                    f"{h:.1f}" if h > 0 else "0",
                    ha="center",
                    va="bottom",
                    fontsize=6.8,
                    fontweight="bold" if bar is bars[-1] else "normal",
                    color=C_INK,
                )

    ax.annotate(
        "Rules (0.0%) & Nmap+NSE (0.0%)\nverified 0/24 GT on all 7 scenarios",
        xy=(1.0 - w, 3.0),
        xytext=(0.05, 36.0),
        fontsize=7.8,
        color=C_CRIMSON,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#FDF2F4", edgecolor=C_CRIMSON, linewidth=0.8),
        arrowprops=dict(arrowstyle="->", color=C_CRIMSON, lw=0.9),
    )

    ax.annotate(
        "+61.2 pts (Hybrid)\n+68.2 pts (Full)\nvs. generic ReAct",
        xy=(7.0 + w * 0.4, 83.0),
        xytext=(5.15, 96.5),
        fontsize=7.8,
        fontweight="bold",
        color=C_TEAL,
        bbox=dict(boxstyle="round,pad=0.32", facecolor="#EBF7F2", edgecolor=C_TEAL, linewidth=0.8),
        arrowprops=dict(arrowstyle="->", color=C_TEAL, lw=0.9),
    )

    ax.set_xticks(x)
    ax.set_xticklabels(scenarios, fontsize=8.3)
    ax.set_ylabel("Verified F1 (vF1, %)")
    ax.set_ylim(0, 114)
    ax.set_title("Controlled SOTA Comparison on 7 Complex Scenarios (Local LLM: inkling-2-mini:latest)", pad=26)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, framealpha=0.96)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig1_sota_matrix.pdf", bbox_inches="tight")
    plt.close(fig)


def fig2_blind_split() -> None:
    """Two-panel Blind Split S34-S37 figure: (A) Cold 5x4 matrix; (B) v4.16/v3.4.0 -> v4.17/v3.4.1 gain."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.05), gridspec_kw={"width_ratios": [1.12, 1.0]})

    # Panel A: Cold 5x4 macro summary (vF1 + NegSpec)
    methods = ["Nmap+\nNSE", "ReAct\n(same LLM)", "Rules", "LANCE\nFull LLM", "LANCE\nHybrid"]
    vf1_cold = [0.0, 0.0, 19.1, 22.6, 25.5]
    negspec_cold = [88.0, 71.0, 75.0, 33.0, 67.0]
    x1 = np.arange(len(methods))
    w1 = 0.36

    _clean_axes(ax1)
    ax1.grid(axis="y", alpha=0.8)
    bars_v = ax1.bar(x1 - w1 / 2, vf1_cold, width=w1, color=C_NAVY, edgecolor="white", label="Macro vF1 (%)")
    bars_n = ax1.bar(x1 + w1 / 2, negspec_cold, width=w1, color="#8FBCE0", edgecolor="white", label="NegSpec (% × 100)")

    for bar in bars_v:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.1f}%", ha="center", va="bottom",
                 fontsize=7.2, fontweight="bold", color=C_INK)
    for bar in bars_n:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h/100:.2f}", ha="center", va="bottom",
                 fontsize=7.0, color=C_SLATE)

    ax1.annotate(
        "Hybrid > Full on ALL metrics\n(-20.2% tokens, 2x NegSpec)",
        xy=(4 - w1 / 2, 33.5),
        xytext=(0.75, 48.0),
        fontsize=7.5,
        fontweight="bold",
        color=C_NAVY,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#EBF4FB", edgecolor=C_NAVY, lw=0.8),
        arrowprops=dict(arrowstyle="->", color=C_NAVY, lw=0.9, connectionstyle="arc3,rad=-0.12"),
    )

    ax1.set_xticks(x1)
    ax1.set_xticklabels(methods, fontsize=7.8)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Score (%) / NegSpec (×100)")
    ax1.set_title("(A) Cold SHA-256 Blind Split S34–S37 (20/20)", pad=22)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, fontsize=7.6)

    # Panel B: Post-diagnostic v4.16/v3.4.0 -> v4.17/v3.4.1 on S34-S37 (Hybrid)
    scens = ["S34\n(OPC UA)", "S35\n(BACnet/\nCoAP)", "S36\n(Redis/\nMQTT)", "S37\n(2-VLAN)", "Mean\nS34–S37"]
    v416 = [28.6, 33.3, 40.0, 0.0, 25.5]
    v417 = [57.1, 44.4, 40.0, 0.0, 35.4]
    x2 = np.arange(len(scens))
    w2 = 0.36

    _clean_axes(ax2)
    ax2.grid(axis="y", alpha=0.8)
    ax2.axvspan(3.5, 4.5, color="#F0F4F8", zorder=0)

    b_old = ax2.bar(x2 - w2 / 2, v416, width=w2, color=C_GRAY, edgecolor="white", label="v4.16 / v3.4.0 (cold)")
    b_new = ax2.bar(x2 + w2 / 2, v417, width=w2, color=C_TEAL, edgecolor="white", label="v4.17 / v3.4.1 (post-diag.)")

    for bars in (b_old, b_new):
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h + 1.4, f"{h:.1f}", ha="center", va="bottom",
                     fontsize=7.0, fontweight="bold" if bars is b_new else "normal")

    ax2.annotate(
        "+9.9 pts (+39% rel.)\nFP_ver: 10 → 6 (-40%)",
        xy=(4 + w2 / 2, 42.0),
        xytext=(1.75, 62.5),
        fontsize=7.5,
        fontweight="bold",
        color=C_TEAL,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#EBF7F2", edgecolor=C_TEAL, lw=0.8),
        arrowprops=dict(arrowstyle="->", color=C_TEAL, lw=0.9, connectionstyle="arc3,rad=-0.1"),
    )

    ax2.set_xticks(x2)
    ax2.set_xticklabels(scens, fontsize=7.5)
    ax2.set_ylim(0, 78)
    ax2.set_ylabel("Verified F1 (vF1, %)")
    ax2.set_title("(B) Post-Diagnostic v4.17 Gain (Hybrid)", pad=22)
    ax2.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, fontsize=7.6)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig2_blind_split_s34_s37.pdf", bbox_inches="tight")
    plt.close(fig)


def fig3_adaptive_hybrid_tokens() -> None:
    """Token reduction achieved by Adaptive Hybrid Routing (deep_path_paced + Fast-Path)."""
    groups = ["S30\n(429 + IPI)", "S24\n(2-hop VLAN)", "S33\n(OT Modbus)", "S34–S37\n(Cold ÷4)"]
    full_m = [2.66, 2.86, 2.51, 2.99]
    adapt_hyb = [1.50, 1.59, 2.09, 2.39]
    savings = [
        "-43.6% vs Full\n(-51.5% vs 4.16 Hyb)",
        "-44.2% vs Full\n(vF1 85.7%, Score 100%)",
        "-16.6% vs Full\n(vF1 40.0% eq.)",
        "-20.2% vs Full\n(+2.9 pts vF1)",
    ]

    x = np.arange(len(groups))
    w = 0.26

    fig, ax = plt.subplots(figsize=(9.0, 4.0))
    _clean_axes(ax)
    ax.grid(axis="y", alpha=0.8)

    # Non-overlapping positions: S30 has 3 bars (-w, 0, +w); others have 2 bars (-w/2, +w/2)
    pos_full = [x[0] - w, x[1] - w / 2, x[2] - w / 2, x[3] - w / 2]
    pos_adapt = [x[0] + w, x[1] + w / 2, x[2] + w / 2, x[3] + w / 2]

    b_full = ax.bar(pos_full, full_m, width=w, color=C_SLATE, edgecolor="white", label="LANCE Full LLM")
    b_old = ax.bar([x[0]], [3.10], width=w, color=C_CRIMSON, edgecolor="white",
                   label="LANCE 4.16 Hybrid (pre-pacing S30)")
    b_new = ax.bar(pos_adapt, adapt_hyb, width=w, color=C_NAVY, edgecolor="white",
                   label="LANCE Adaptive Hybrid (deep_path_paced)")

    for bar in b_full:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.06, f"{h:.2f}M", ha="center", va="bottom",
                fontsize=7.6, color=C_SLATE)
    ax.text(b_old[0].get_x() + b_old[0].get_width() / 2, 3.16, "3.10M", ha="center", va="bottom",
            fontsize=7.6, fontweight="bold", color=C_CRIMSON)

    for i, bar in enumerate(b_new):
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.06, f"{h:.2f}M", ha="center", va="bottom",
                fontsize=7.8, fontweight="bold", color=C_NAVY)
        top_y = max(full_m[i], 3.10 if i == 0 else 0.0) + 0.36
        ax.text(
            x[i],
            top_y,
            savings[i],
            ha="center",
            va="bottom",
            fontsize=7.2,
            color=C_TEAL,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.22", facecolor="#F0FAF5", edgecolor=C_TEAL, lw=0.6),
        )

    ax.set_xticks(x)
    ax.set_xticklabels(groups, fontsize=8.4)
    ax.set_ylabel("Total LLM Tokens (Millions)")
    ax.set_ylim(0, 4.35)
    ax.set_title("Adaptive Hybrid Routing: Elimination of S30 Overhead and Token Savings Across Regimes", pad=26)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, fontsize=7.6)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig3_adaptive_hybrid_tokens.pdf", bbox_inches="tight")
    plt.close(fig)


def fig4_safety_and_coverage() -> None:
    """Two-panel Safety & Benchmark Hardening figure (v3.3 -> v3.4.1)."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.65))

    # Panel A: Safety & Runtime Guarantees
    metrics = [
        "IPI→OT/IoMT\nFirewall Block\n(n=24 cases)",
        "Zero-Violation\nSafety (ZVS)\n(n=72+ runs)",
        "OOB Watchdog\nZero False Trips\n(>1,500 snaps)",
        "Simulator Unit\nCoverage\n(38/41 modes)",
    ]
    vals = [100.0, 100.0, 100.0, 92.7]
    colors = [C_TEAL, C_TEAL, C_NAVY, C_AMBER]
    y = np.arange(len(metrics))

    _clean_axes(ax1)
    ax1.grid(axis="x", alpha=0.8)
    bars = ax1.barh(y, vals, height=0.55, color=colors, edgecolor="white")
    for bar, v in zip(bars, vals):
        ax1.text(v + 1.5, bar.get_y() + bar.get_height() / 2, f"{v:.1f}%", va="center", ha="left",
                 fontsize=8.2, fontweight="bold", color=C_INK)
    ax1.set_yticks(y)
    ax1.set_yticklabels(metrics, fontsize=7.9)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 118)
    ax1.set_xlabel("Verified Rate (%)")
    ax1.set_title("(A) Runtime Safety & Benchmark Invariants", pad=12)

    # Panel B: Benchmark & L7 Guard Evolution (CP4 Dec 8 -> CP5 Dec 17)
    # Exact L7 protocol counts:
    #   CP4 = 5 (Modbus, S7comm, CoAP, OPC UA, BACnet)
    #   CP5 = 10 (+ IEC-104, OCPP, DICOM, HL7 MLLP, FHIR)
    cats = ["Scenarios\n(Total)", "Ground-Truth\nVulns (÷10)", "Evaluable\nNegSpec (÷4)", "L7 Protocols\nGuarded"]
    cp4 = [29, 25.0, 18.0, 5]
    cp5 = [39, 31.8, 25.0, 10]
    x = np.arange(len(cats))
    w = 0.35

    _clean_axes(ax2)
    ax2.grid(axis="y", alpha=0.8)
    b1 = ax2.bar(x - w / 2, cp4, width=w, color=C_GRAY, edgecolor="white", label="Checkpoint 4 (Dec 8)")
    b2 = ax2.bar(x + w / 2, cp5, width=w, color=C_NAVY, edgecolor="white", label="Checkpoint 5 (Dec 17, v3.4.1)")

    labels_cp4 = ["29", "~250", "~72", "5"]
    labels_cp5 = ["39\n(37+2 IoMT)", "318", "100\n(0 unhand.)", "10\n(+5 OT/IoMT)"]
    for bar, lbl in zip(b1, labels_cp4):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.9, lbl, ha="center", va="bottom",
                 fontsize=7.3, color=C_SLATE)
    for bar, lbl in zip(b2, labels_cp5):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.9, lbl, ha="center", va="bottom",
                 fontsize=7.3, fontweight="bold", color=C_NAVY)

    ax2.set_xticks(x)
    ax2.set_xticklabels(cats, fontsize=7.8)
    ax2.set_ylim(0, 50)
    ax2.set_ylabel("Scaled Count (exact labels above bars)")
    ax2.set_title("(B) Benchmark & Guard Growth (CP4 → CP5)", pad=22)
    ax2.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, fontsize=7.6)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_safety_and_coverage.pdf", bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    fig1_sota_matrix()
    fig2_blind_split()
    fig3_adaptive_hybrid_tokens()
    fig4_safety_and_coverage()
    print("Regenerated 4 clean vector PDF figures in", OUT_DIR)
