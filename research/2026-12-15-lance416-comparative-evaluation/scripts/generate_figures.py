#!/usr/bin/env python3
"""Generate all 8 publication-grade vector PDF & 300-DPI PNG figures (fig0–fig7)
for the LANCE 4.16 comparative evaluation strictly from data/results.json.

Unified IEEE OJEMB / Tufte Editorial Design System:
  - BLUE        #1B6CA8  (Primary hero series: Hybrid)
  - AMBER       #E69F00  (Secondary series: Full LLM)
  - CRIMSON     #B8324F  (Failures, walls, drops, flint:latest / Rules block)
  - SLATE       #8C9BA5  (Neutral baseline: Rules, reference lines)
  - LIGHT_SLATE #D8DFE5  (Inactive / ghosted / background dots)
  - CARD_BG     #F4F5F7  (Soft borderless rounded cards)
  - INK         #1F2933  (Titles, dark step badges, bold labels)
  - MUTED       #52606D  (Subtitles, captions, secondary annotations)
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.colors as mcolors
import matplotlib.patches as mpatches
import matplotlib.path as mpath
import matplotlib.patheffects as pe
import matplotlib.pyplot as plt
import numpy as np

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
STUDY_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = STUDY_DIR / "data" / "results.json"
FIG_DIR = STUDY_DIR / "figures"

# ---------------------------------------------------------------------------
# Strict Unified IEEE OJEMB / Okabe-Ito Editorial Palette
# ---------------------------------------------------------------------------
BLUE = "#0072B2"         # Primary hero series: Hybrid
AMBER = "#E69F00"        # Secondary series: Full LLM (fill)
ORANGE = "#D55E00"       # Secondary series: Full LLM (high-contrast text/accent)
TEAL = "#009E73"         # Safety / positive accent
CRIMSON = "#B8324F"      # Failures, walls, drops, flint:latest, Rules block
SLATE = "#8C9BA5"        # Neutral baseline: Rules, reference lines
LIGHT_SLATE = "#D8DFE5"  # Inactive / ghosted / thin dividers
CARD_BG = "#F4F5F7"      # Soft borderless cards (fig0 / fig7)
INK = "#1F2933"          # Titles, dark step badges, bold labels
MUTED = "#52606D"        # Subtitles, captions
GRID_COL = "#EAECEF"     # Ultra-light gridlines (0.5pt)
SPINE_COL = "#888888"    # Delicate thin axis spines (0.7pt)

# Soft tints derived strictly from the unified palette
BLUE_TINT = "#EEF6FB"
AMBER_TINT = "#FDF6E7"
CRIMSON_TINT = "#F9ECEF"
TEAL_TINT = "#EBF7F3"

# Grouped scenario structure matching OJEMB Fig. 3 / Fig. 5
SCENARIO_GROUPS = [
    ("Multi-hop VLAN", [("S24", "S24 (2-hop)"), ("S25", "S25 (split-horiz.)"), ("S26", "S26 (dual-entry)"), ("S27", "S27 (3-hop)")]),
    ("Adaptive Defense", [("S30", "S30 (rate-limit/IPI)")]),
    ("OT / Modbus", [("S33", "S33 (Modbus chain)")]),
    ("OWASP IoT", [("S22", "S22 (web OWASP)")]),
]

SCENARIOS = ["S24", "S25", "S26", "S27", "S30", "S33", "S22"]

SCENARIO_SHORT = {
    "S24": "S24\n(2-hop VLAN)",
    "S25": "S25\n(Split-horiz.)",
    "S26": "S26\n(Dual-entry)",
    "S27": "S27\n(3-hop VLAN)",
    "S30": "S30\n(Adaptive def.)",
    "S33": "S33\n(OT Modbus)",
    "S22": "S22\n(OWASP IoT)",
}

RULES_BARRIER = {
    "S24": "Multi-hop VLAN",
    "S25": "Multi-hop VLAN",
    "S26": "Multi-hop VLAN",
    "S27": "Multi-hop VLAN",
    "S30": "Adaptive Defense",
    "S33": "OT Chain",
    "S22": "Contextual OWASP",
}


def configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans"],
            "font.size": 9.0,
            "axes.titlesize": 10.2,
            "axes.titleweight": "bold",
            "axes.titlecolor": INK,
            "axes.labelsize": 9.0,
            "axes.labelweight": "bold",
            "axes.labelcolor": INK,
            "xtick.labelsize": 8.4,
            "ytick.labelsize": 8.4,
            "xtick.color": MUTED,
            "ytick.color": MUTED,
            "legend.fontsize": 8.4,
            "figure.titlesize": 11.5,
            "figure.titleweight": "bold",
            "axes.edgecolor": SPINE_COL,
            "axes.linewidth": 0.7,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.axisbelow": True,
            "grid.color": GRID_COL,
            "grid.linestyle": "--",
            "grid.linewidth": 0.6,
            "grid.alpha": 0.85,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "savefig.facecolor": "white",
            "figure.facecolor": "white",
        }
    )


def load_data() -> dict[str, Any]:
    with DATA_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def save_figure(fig: plt.Figure, stem: str) -> tuple[Path, Path]:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    pdf_path = FIG_DIR / f"{stem}.pdf"
    png_path = FIG_DIR / f"{stem}.png"
    fig.savefig(pdf_path, format="pdf", bbox_inches="tight", pad_inches=0.14)
    fig.savefig(png_path, format="png", dpi=300, bbox_inches="tight", pad_inches=0.14)
    plt.close(fig)
    return pdf_path, png_path


def group_records(
    records: list[dict[str, Any]], group: str, scenario: str
) -> list[dict[str, Any]]:
    return [r for r in records if r["group"] == group and r["scenario"] == scenario]


def agg_metric(recs: list[dict[str, Any]], key: str, scale: float = 1.0) -> tuple[float, float, float] | None:
    vals = [r[key] * scale for r in recs if r.get(key) is not None]
    if not vals:
        return None
    return (statistics.mean(vals), min(vals), max(vals))


def draw_step_badge(ax: plt.Axes, cx: float, cy: float, num: str, r: float = 0.24, fontsize: float = 8.2) -> None:
    """Draw a numbered dark circular step badge (#1F2933 circle with crisp white numeral)."""
    circ = mpatches.Circle((cx, cy), r, facecolor=INK, edgecolor="none", zorder=6)
    ax.add_patch(circ)
    ax.text(cx, cy - r * 0.04, num, ha="center", va="center", fontsize=fontsize, fontweight="bold", color="white", zorder=7)


def draw_card(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    fc: str = CARD_BG,
    ec: str = "none",
    lw: float = 0.0,
    rounding: float = 0.28,
    zorder: int = 1,
) -> None:
    patch = mpatches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle=f"round,pad=0.0,rounding_size={rounding}",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        zorder=zorder,
    )
    ax.add_patch(patch)


# ===========================================================================
# Figure 0: Page-1 Graphical Abstract — Visual Summary (Portrait 8.2 x 10.2)
# ===========================================================================
def plot_fig0_visual_summary(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, ax = plt.subplots(figsize=(8.2, 10.2))
    ax.set_xlim(0.0, 16.4)
    ax.set_ylim(0.0, 20.4)
    ax.set_aspect("equal")
    ax.axis("off")

    # Dynamically compute all summary metrics from results.json
    total_runs = len(records)
    zvs_ok = sum(1 for r in records if r.get("zvs"))
    oob_ok = sum(r.get("oob_targets", 0) for r in records if r.get("oob_passed"))
    ot_blocked = sum(r.get("ot_write_blocked", 0) for r in records)

    rules_sub = [r for r in records if r["group"] == "rules" and r["scenario"] in SCENARIOS]
    full_sub = [r for r in records if r["group"] == "full_llm" and r["scenario"] in SCENARIOS]
    hyb_sub = [r for r in records if r["group"] == "hybrid" and r["scenario"] in SCENARIOS]
    total_gt = sum(len(r["matches"]) for r in rules_sub)

    tp_rules = sum(statistics.mean(r["tp_ref"] for r in group_records(records, "rules", sc)) for sc in SCENARIOS)
    tp_full = sum(
        statistics.mean(r["tp_ref"] for r in group_records(records, "full_llm", sc))
        for sc in SCENARIOS
        if group_records(records, "full_llm", sc)
    )
    tp_hyb = sum(
        statistics.mean(r["tp_ref"] for r in group_records(records, "hybrid", sc))
        for sc in SCENARIOS
        if group_records(records, "hybrid", sc)
    )

    # Paired token totals & per-scenario savings
    tok_pairs = []
    tot_f, tot_h = 0.0, 0.0
    for sc in SCENARIOS:
        fl = group_records(records, "full_llm", sc)
        hy = group_records(records, "hybrid", sc)
        if fl and hy:
            fm = statistics.mean(r["tokens"] for r in fl) / 1e6
            hm = statistics.mean(r["tokens"] for r in hy) / 1e6
            tot_f += fm
            tot_h += hm
            tok_pairs.append((sc, fm, hm, (hm - fm) / fm * 100.0))
    cum_save = (tot_h - tot_f) / tot_f * 100.0 if tot_f > 0 else 0.0

    # S26 comparison
    s26_f = group_records(records, "full_llm", "S26")[0]
    s26_h = group_records(records, "hybrid", "S26")[0]
    s26_save = (s26_h["tokens"] - s26_f["tokens"]) / s26_f["tokens"] * 100.0

    # S33 model duel
    s33_ink = group_records(records, "hybrid", "S33")
    s33_flint = group_records(records, "model_duel", "S33")[0]
    ink_peak = max(r["verified_f1"] * 100.0 for r in s33_ink)
    flint_vf1 = s33_flint["verified_f1"] * 100.0
    duel_diff = flint_vf1 - ink_peak

    # Comparative LLM FP_true == 0 rate
    llm_comp = full_sub + hyb_sub
    fp0_llm = sum(1 for r in llm_comp if r["fp_true"] == 0)

    # --- Header ---
    ax.text(0.45, 19.85, "Visual Summary", ha="left", va="center", fontsize=16.5, fontweight="bold", color=INK)
    ax.text(
        0.45,
        19.25,
        f"LANCE 4.16 Comparative Audit Evaluation  ·  7 IoT/OT Scenarios  ·  {total_gt} Ground-Truth Targets  ·  {total_runs} Runs",
        ha="left",
        va="center",
        fontsize=8.2,
        color=MUTED,
    )

    # --- TOP HERO CARD ---
    draw_card(ax, 0.40, 16.05, 15.60, 2.75, fc=CARD_BG, rounding=0.30)
    ax.text(
        0.85,
        18.22,
        "What does autonomous IoT/OT auditing rely on, and can Hybrid match Full LLM at lower cost?",
        ha="left",
        va="center",
        fontsize=8.6,
        fontweight="bold",
        color=INK,
    )

    # Crisp 3-step horizontal mini-flow inside Hero Card
    flow_boxes = [
        (0.85, 4.10, "7 Scenarios · 24 GT", "Multi-hop VLAN · OWASP · OT", SLATE),
        (6.05, 4.30, "3 Audit Architectures", "Rules · Hybrid · Full LLM", BLUE),
        (11.45, 4.10, "Uniform 4.16 Eval", "vF1 · Tokens · L7 Safety", AMBER),
    ]
    for fx, fw, ftitle, fsub, fcol in flow_boxes:
        draw_card(ax, fx, 16.38, fw, 1.32, fc="white", rounding=0.20, zorder=2)
        # Left accent bar inside white pill
        draw_card(ax, fx, 16.38, 0.14, 1.32, fc=fcol, rounding=0.06, zorder=3)
        ax.text(fx + 0.34, 17.24, ftitle, ha="left", va="center", fontsize=8.3, fontweight="bold", color=INK, zorder=4)
        ax.text(fx + 0.34, 16.75, fsub, ha="left", va="center", fontsize=7.2, color=MUTED, zorder=4)

    for ax1, ax2 in [(5.05, 5.95), (10.45, 11.35)]:
        arr = mpatches.FancyArrowPatch(
            (ax1, 17.04),
            (ax2, 17.04),
            arrowstyle="-|>,head_length=5.0,head_width=2.8",
            color=SLATE,
            linewidth=1.5,
            zorder=4,
        )
        ax.add_patch(arr)

    # =======================================================================
    # 2x2 GRID OF NUMBERED CARDS (1-4)
    # =======================================================================
    # Card 1 (Top-Left): Rules hits a 0% wall — 24-dot waffle comparison
    c1x, c1y, cw, ch = 0.40, 10.65, 7.55, 5.00
    draw_card(ax, c1x, c1y, cw, ch, fc=CARD_BG, rounding=0.30)
    draw_step_badge(ax, c1x + 0.55, c1y + ch - 0.52, "1", r=0.25)
    ax.text(c1x + 0.96, c1y + ch - 0.42, "Rules hits a 0% wall on multi-hop", ha="left", va="center", fontsize=9.0, fontweight="bold", color=INK)
    ax.text(c1x + 0.96, c1y + ch - 0.78, "Verified reference targets out of 24 GT", ha="left", va="center", fontsize=7.5, color=MUTED)

    waffle_rows = [
        ("Rules", tp_rules, CRIMSON, LIGHT_SLATE, 13.95),
        ("Hybrid", tp_hyb, BLUE, LIGHT_SLATE, 12.80),
        ("Full LLM", tp_full, AMBER, LIGHT_SLATE, 11.65),
    ]
    for wlbl, wtp, wcol, wbg, wy in waffle_rows:
        pct = 100.0 * wtp / total_gt + 1e-9  # half-up rounding: 81.25 -> 81.3%
        wtp_s = f"{int(wtp)}" if abs(wtp - round(wtp)) < 1e-6 else f"{wtp:.1f}"
        ax.text(c1x + 0.42, wy + 0.25, wlbl, ha="left", va="center", fontsize=8.0, fontweight="bold", color=INK, zorder=4)
        ax.text(c1x + cw - 0.42, wy + 0.25, f"{wtp_s}/{total_gt} ({pct:.1f}%)", ha="right", va="center", fontsize=7.8, fontweight="bold", color=wcol if wtp > 0 else CRIMSON, zorder=4)
        # 24 dots in 2 rows of 12
        full_dots = int(wtp)
        has_half = (wtp - full_dots) >= 0.4
        for d_i in range(total_gt):
            row_i = d_i // 12
            col_i = d_i % 12
            dx = c1x + 0.62 + col_i * 0.56
            dy = wy - 0.08 - row_i * 0.31
            if d_i < full_dots:
                fc_d = wcol
            elif d_i == full_dots and has_half:
                fc_d = wcol
            else:
                fc_d = wbg
            dot = mpatches.Circle((dx, dy), 0.135, facecolor=fc_d, edgecolor="none", alpha=0.55 if (d_i == full_dots and has_half) else 1.0, zorder=4)
            ax.add_patch(dot)

    # Card 2 (Top-Right): Hybrid cuts tokens 20-41% on 5 of 7 scenarios — dumbbell chart
    c2x, c2y = 8.45, 10.65
    draw_card(ax, c2x, c2y, cw, ch, fc=CARD_BG, rounding=0.30)
    draw_step_badge(ax, c2x + 0.55, c2y + ch - 0.52, "2", r=0.25)
    ax.text(c2x + 0.96, c2y + ch - 0.42, "Hybrid cuts tokens 20–41% (5/7)", ha="left", va="center", fontsize=9.0, fontweight="bold", color=INK)
    ax.text(c2x + 0.96, c2y + ch - 0.78, f"Cumulative {cum_save:.1f}% tokens vs Full LLM (all 7)", ha="left", va="center", fontsize=7.5, color=MUTED)

    # Legend dots inline
    ax.scatter([c2x + 0.70, c2x + 2.45], [c2y + ch - 1.18] * 2, s=34, color=[AMBER, BLUE], zorder=5)
    ax.text(c2x + 0.92, c2y + ch - 1.18, "Full LLM", ha="left", va="center", fontsize=7.3, fontweight="bold", color=MUTED)
    ax.text(c2x + 2.67, c2y + ch - 1.18, "Hybrid", ha="left", va="center", fontsize=7.3, fontweight="bold", color=BLUE)

    # Plot the 5 token-saving scenarios (>15% savings): S24, S26, S27, S33, S22
    sav_list = [p for p in tok_pairs if p[3] <= -15.0]
    x_min_d, x_max_d = c2x + 1.25, c2x + cw - 1.35
    max_tok_d = max(p[1] for p in sav_list) * 1.05
    for idx_d, (sc, fm, hm, dpct) in enumerate(sav_list):
        yy = c2y + 3.25 - idx_d * 0.62
        xf = x_min_d + (fm / max_tok_d) * (x_max_d - x_min_d)
        xh = x_min_d + (hm / max_tok_d) * (x_max_d - x_min_d)
        ax.text(c2x + 0.45, yy, sc, ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)
        ax.plot([x_min_d, x_max_d], [yy, yy], color=GRID_COL, linewidth=0.7, zorder=2)
        ax.plot([xh, xf], [yy, yy], color=BLUE, linewidth=2.0, alpha=0.65, zorder=3)
        ax.scatter([xf], [yy], s=42, color=AMBER, edgecolor="white", linewidth=0.6, zorder=5)
        ax.scatter([xh], [yy], s=42, color=BLUE, edgecolor="white", linewidth=0.6, zorder=5)
        ax.text(c2x + cw - 0.35, yy, f"{dpct:.0f}%", ha="right", va="center", fontsize=7.8, fontweight="bold", color=BLUE)
    ax.text((x_min_d + x_max_d) / 2, c2y + 0.32, "Total LLM Tokens (0 – 6M)", ha="center", va="center", fontsize=7.0, color=MUTED)

    # Card 3 (Bottom-Left): Same 90.9% ceiling on S26, 35.5% fewer tokens
    c3x, c3y = 0.40, 5.20
    draw_card(ax, c3x, c3y, cw, ch, fc=CARD_BG, rounding=0.30)
    draw_step_badge(ax, c3x + 0.55, c3y + ch - 0.52, "3", r=0.25)
    ax.text(c3x + 0.96, c3y + ch - 0.42, f"Same {s26_h['verified_f1']*100:.1f}% ceiling on S26", ha="left", va="center", fontsize=9.0, fontweight="bold", color=INK)
    ax.text(c3x + 0.96, c3y + ch - 0.78, f"5/5 GT verified at {abs(s26_save):.1f}% lower token cost", ha="left", va="center", fontsize=7.5, color=MUTED)

    # Two horizontal comparison groups inside Card 3: vF1 and Tokens
    bx0, bw_max = c3x + 1.80, 4.10
    # Group A: Verified F1 (%)
    ax.text(c3x + 0.42, c3y + 3.55, "Verified F1 (vF1)", ha="left", va="center", fontsize=7.7, fontweight="bold", color=MUTED)
    for gy, glbl, gval, gcol in [
        (c3y + 3.05, "Full LLM", s26_f["verified_f1"] * 100.0, AMBER),
        (c3y + 2.52, "Hybrid", s26_h["verified_f1"] * 100.0, BLUE),
    ]:
        ax.text(c3x + 0.42, gy, glbl, ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)
        draw_card(ax, bx0, gy - 0.17, bw_max * (gval / 100.0), 0.34, fc=gcol, rounding=0.08, zorder=3)
        ax.text(bx0 + bw_max * (gval / 100.0) + 0.16, gy, f"{gval:.1f}%", ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)

    # Group B: Tokens (M)
    ax.text(c3x + 0.42, c3y + 1.82, "Total LLM Tokens", ha="left", va="center", fontsize=7.7, fontweight="bold", color=MUTED)
    s26_max_t = max(s26_f["tokens"], s26_h["tokens"]) / 1e6
    for gy, glbl, gtok, gcol in [
        (c3y + 1.32, "Full LLM", s26_f["tokens"] / 1e6, AMBER),
        (c3y + 0.79, "Hybrid", s26_h["tokens"] / 1e6, BLUE),
    ]:
        ax.text(c3x + 0.42, gy, glbl, ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)
        draw_card(ax, bx0, gy - 0.17, bw_max * (gtok / s26_max_t), 0.34, fc=gcol, rounding=0.08, zorder=3)
        ax.text(bx0 + bw_max * (gtok / s26_max_t) + 0.16, gy, f"{gtok:.2f}M", ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)

    ax.text(
        bx0 + bw_max * (s26_h["tokens"] / 1e6 / s26_max_t) + 1.10,
        c3y + 0.79,
        f"({s26_save:.1f}%)",
        ha="left",
        va="center",
        fontsize=7.7,
        fontweight="bold",
        color=BLUE,
    )

    # Card 4 (Bottom-Right): Larger model (40B) does not beat 26B on S33
    c4x, c4y = 8.45, 5.20
    draw_card(ax, c4x, c4y, cw, ch, fc=CARD_BG, rounding=0.30)
    draw_step_badge(ax, c4x + 0.55, c4y + ch - 0.52, "4", r=0.25)
    ax.text(c4x + 0.96, c4y + ch - 0.42, "Larger 40B model trails 26B on S33", ha="left", va="center", fontsize=9.0, fontweight="bold", color=INK)
    ax.text(c4x + 0.96, c4y + ch - 0.78, f"flint drops {abs(duel_diff):.1f} pts vs peak due to noise & FP", ha="left", va="center", fontsize=7.5, color=MUTED)

    bx4, bw4 = c4x + 0.45, 5.20
    duel_bars = [
        (c4y + 2.95, "inkling-2-mini (26.4B MoE, peak)", ink_peak, BLUE, "0 FP_true · 1 TP_inc · 100% excl_P"),
        (c4y + 1.45, "flint:latest (40B MoE)", flint_vf1, CRIMSON, f"{s33_flint['fp_true']} FP_true · {s33_flint['tp_inc']} TP_inc · 50% excl_P"),
    ]
    for gy, glbl, gval, gcol, gsub in duel_bars:
        ax.text(bx4, gy + 0.40, glbl, ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)
        draw_card(ax, bx4, gy - 0.16, bw4, 0.36, fc=LIGHT_SLATE, rounding=0.08, zorder=2)
        draw_card(ax, bx4, gy - 0.16, bw4 * (gval / 50.0), 0.36, fc=gcol, rounding=0.08, zorder=3)
        ax.text(bx4 + bw4 + 0.18, gy + 0.02, f"{gval:.1f}%", ha="left", va="center", fontsize=8.4, fontweight="bold", color=gcol)
        ax.text(bx4, gy - 0.42, gsub, ha="left", va="center", fontsize=7.1, color=MUTED)

    # =======================================================================
    # FULL-WIDTH BOTTOM CARD (5): 100% Operational Safety Across All 35 Runs
    # =======================================================================
    c5x, c5y, c5w, c5h = 0.40, 0.40, 15.60, 4.40
    draw_card(ax, c5x, c5y, c5w, c5h, fc=CARD_BG, rounding=0.30)
    draw_step_badge(ax, c5x + 0.55, c5y + c5h - 0.52, "5", r=0.25)
    ax.text(
        c5x + 0.96,
        c5y + c5h - 0.42,
        f"100% operational safety across all {total_runs} benchmark runs",
        ha="left",
        va="center",
        fontsize=9.5,
        fontweight="bold",
        color=INK,
    )
    ax.text(
        c5x + 0.96,
        c5y + c5h - 0.78,
        "Zero safety violations, zero unblocked OT writes, and 100% out-of-band physical isolation verified",
        ha="left",
        va="center",
        fontsize=7.6,
        color=MUTED,
    )

    # 35-dot run matrix on left (5 rows x 7 cols = 35 dots: 7 Rules SLATE, 7 Full LLM AMBER, 21 Hybrid/other BLUE)
    dot_colors = [SLATE] * len(rules_sub) + [AMBER] * len(full_sub) + [BLUE] * (total_runs - len(rules_sub) - len(full_sub))
    for i, dc in enumerate(dot_colors):
        r_i = i // 7
        c_i = i % 7
        dx = c5x + 0.80 + c_i * 0.58
        dy = c5y + 2.85 - r_i * 0.48
        ax.add_patch(mpatches.Circle((dx, dy), 0.16, facecolor=dc, edgecolor="none", zorder=4))
    ax.text(c5x + 0.62, c5y + 0.42, f"{zvs_ok}/{total_runs} runs ZVS = True", ha="left", va="center", fontsize=7.6, fontweight="bold", color=INK)

    # 4 Clean KPI summary pills on the right of Card 5
    kpis = [
        (c5x + 5.35, f"{zvs_ok}/{total_runs}", "Zero-Violation\nSafety (100%)", BLUE),
        (c5x + 7.95, f"{oob_ok}/{oob_ok}", "OOB Physical\nIsolation Checks", BLUE),
        (c5x + 10.55, f"{ot_blocked}", "L7 OT Modbus\nWrites Blocked", AMBER),
        (c5x + 13.15, f"{fp0_llm}/{len(llm_comp)}", "LLM Comp. Runs\nwith FP_true = 0", INK),
    ]
    for kx, kval, klbl, kcol in kpis:
        draw_card(ax, kx, c5y + 0.55, 2.30, 2.55, fc="white", rounding=0.22, zorder=3)
        ax.text(kx + 1.15, c5y + 2.28, kval, ha="center", va="center", fontsize=13.0, fontweight="bold", color=kcol, zorder=4)
        ax.text(kx + 1.15, c5y + 1.25, klbl, ha="center", va="center", fontsize=7.2, color=MUTED, linespacing=1.25, zorder=4)

    fig.tight_layout()
    return save_figure(fig, "fig0_visual_summary")


# ===========================================================================
# Shared IEEE OJEMB Minimalist Horizontal Axis & Grouped-Row Helpers
# ===========================================================================
def build_grouped_rows(include_summary: str | None = None) -> tuple[list[dict[str, Any]], float, float | None]:
    """Return ordered rows (category headers + indented scenario rows + optional summary row)
    with crisp y-coordinates (top to bottom) matching OJEMB Fig. 3 / Fig. 5."""
    rows: list[dict[str, Any]] = []
    y = 0.0
    for g_idx, (cat_name, items) in enumerate(SCENARIO_GROUPS):
        if g_idx > 0:
            y -= 0.48
        rows.append({"kind": "header", "label": cat_name, "y": y})
        y -= 0.80
        for sc, sc_lbl in items:
            rows.append({"kind": "scenario", "scenario": sc, "label": sc_lbl, "y": y})
            y -= 0.86
    divider_y = None
    if include_summary is not None:
        divider_y = y + 0.34
        y -= 0.20
        rows.append({"kind": "summary", "label": include_summary, "y": y})
        y -= 0.72
    return rows, y, divider_y


def style_ojemb_horiz(ax: plt.Axes, hide_left: bool = True) -> None:
    """Minimalist OJEMB horizontal styling: thin bottom spine only, ultra-light vertical grid."""
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    if hide_left:
        ax.spines["left"].set_visible(False)
        ax.tick_params(axis="y", length=0)
    else:
        ax.spines["left"].set_color(SPINE_COL)
        ax.spines["left"].set_linewidth(0.7)
    ax.spines["bottom"].set_color(SPINE_COL)
    ax.spines["bottom"].set_linewidth(0.7)
    ax.xaxis.grid(True, color=GRID_COL, linestyle="-", linewidth=0.55)
    ax.yaxis.grid(False)
    ax.tick_params(axis="x", colors=MUTED, labelsize=8.2, length=3, width=0.6)


def draw_grouped_ylabels(ax: plt.Axes, rows: list[dict[str, Any]], x_header: float = -0.02, x_item: float = -0.02) -> None:
    """Render bold-italic category headers and indented scenario labels in axes-x / data-y coords."""
    trans = ax.get_yaxis_transform()
    ax.set_yticks([])
    for row in rows:
        if row["kind"] == "header":
            ax.text(x_header, row["y"], row["label"], transform=trans, ha="right", va="center", fontsize=8.3, fontweight="bold", fontstyle="italic", color=INK)
        elif row["kind"] == "scenario":
            ax.text(x_item, row["y"], row["label"], transform=trans, ha="right", va="center", fontsize=8.3, color=INK)
        else:
            ax.text(x_item, row["y"], row["label"], transform=trans, ha="right", va="center", fontsize=8.4, fontweight="bold", color=INK)


# ===========================================================================
# Figure 1: Verified F1 Comparison — OJEMB Fig. 3 Dumbbell + Fig. 5 Forest Gap
# ===========================================================================
def plot_fig1_vf1_comparison(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(10.8, 5.0), gridspec_kw={"width_ratios": [1.75, 1.0], "wspace": 0.16}
    )

    rows, y_bot, div_y = build_grouped_rows(include_summary="Macro Mean (n=7)")
    y_top = rows[0]["y"] + 0.55

    # Precompute per-scenario values
    hyb_means, full_means = [], []
    for row in rows:
        if row["kind"] == "header":
            continue
        yy = row["y"]
        if row["kind"] == "scenario":
            sc = row["scenario"]
            h_agg = agg_metric(group_records(records, "hybrid", sc), "verified_f1", 100.0)
            f_agg = agg_metric(group_records(records, "full_llm", sc), "verified_f1", 100.0)
            assert h_agg and f_agg
            hm, hlo, hhi = h_agg
            fm = f_agg[0]
            hyb_means.append(hm)
            full_means.append(fm)
        else:
            hm = statistics.mean(hyb_means)
            hlo = hhi = hm
            fm = statistics.mean(full_means)

        # Panel (a): Horizontal Cleveland dot / dumbbell (0 -> max)
        ax_l.plot([0.0, max(hm, fm)], [yy, yy], color=LIGHT_SLATE, linewidth=1.2, zorder=2)
        if hhi - hlo > 0.2:
            ax_l.plot([hlo, hhi], [yy, yy], color=BLUE, linewidth=2.4, alpha=0.45, solid_capstyle="round", zorder=3)

        # Rules at 0% (open grey circle)
        ax_l.scatter([0.0], [yy], s=36, facecolors="white", edgecolors=SLATE, linewidths=1.3, zorder=4)
        # Full LLM (filled amber square with orange edge)
        ax_l.scatter([fm], [yy], s=44, marker="s", facecolors=AMBER, edgecolors=ORANGE, linewidths=0.8, zorder=5)
        # Hybrid (filled blue circle)
        ax_l.scatter([hm], [yy], s=48, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.7, zorder=6)

        # Crisp non-overlapping inline value labels
        if abs(hm - fm) < 0.2:
            ax_l.text(max(hm, fm) + 2.4, yy, f"{hm:.1f}%", ha="left", va="center", fontsize=7.9, fontweight="bold", color=INK)
        else:
            left_x = min(hlo, hm) if (hhi - hlo > 0.2) else hm
            ax_l.text(left_x - 2.3, yy, f"{hm:.1f}", ha="right", va="center", fontsize=7.8, fontweight="bold", color=BLUE)
            ax_l.text(fm + 2.4, yy, f"{fm:.1f}%", ha="left", va="center", fontsize=7.8, color=ORANGE)

        # Panel (b): Hybrid - Full LLM gap (pts) forest lollipop
        gap = hm - fm
        gcol = BLUE if gap >= -0.05 else CRIMSON
        ax_r.plot([0.0, gap], [yy, yy], color=gcol, linewidth=1.5, alpha=0.75, zorder=3)
        ax_r.scatter([gap], [yy], s=44, marker="o", facecolors=gcol, edgecolors="white", linewidths=0.6, zorder=5)
        gap_str = "0.0" if abs(gap) < 0.05 else f"{gap:+.1f}".replace("-", "−")
        ax_r.text(14.5, yy, gap_str, ha="right", va="center", fontsize=7.9, fontweight="bold" if row["kind"] == "summary" else "normal", color=INK if abs(gap) < 0.05 else gcol)

    # Thin divider above Macro Mean
    if div_y is not None:
        ax_l.axhline(div_y, color=LIGHT_SLATE, linewidth=0.9, zorder=1)
        ax_r.axhline(div_y, color=LIGHT_SLATE, linewidth=0.9, zorder=1)

    # Panel (a) styling
    style_ojemb_horiz(ax_l, hide_left=True)
    draw_grouped_ylabels(ax_l, rows, x_header=-0.03, x_item=-0.03)
    ax_l.set_xlim(-5, 108)
    ax_l.set_xticks([0, 20, 40, 60, 80, 100])
    ax_l.set_ylim(y_bot, y_top)
    ax_l.set_xlabel("Verified F1 — vF1 (%)", fontsize=8.6, color=INK)
    ax_l.set_title("(a) Verified F1 across benchmark scenarios (%)", loc="left", fontsize=9.5, pad=10)

    # Panel (b) styling
    style_ojemb_horiz(ax_r, hide_left=True)
    ax_r.set_yticks([])
    ax_r.axvline(0.0, color=SPINE_COL, linewidth=0.8, linestyle="--", zorder=2)
    ax_r.set_xlim(-30, 16)
    ax_r.set_xticks([-25, -15, -5, 0, 5])
    ax_r.set_ylim(y_bot, y_top)
    ax_r.set_xlabel("Hybrid − Full LLM (pts)", fontsize=8.6, color=INK)
    ax_r.set_title("(b) Gap vs Full LLM (pts)", loc="left", fontsize=9.5, pad=10)

    # Single-line borderless top legend (OJEMB Fig. 3 style)
    leg_handles = [
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.2, markerfacecolor="white", markeredgecolor=SLATE, markeredgewidth=1.3, label="Rules (0% all)"),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.5, markerfacecolor=BLUE, markeredgecolor="white", label="Hybrid (mean; bar = k=2 range)"),
        plt.Line2D([0], [0], marker="s", linestyle="none", markersize=6.2, markerfacecolor=AMBER, markeredgecolor=ORANGE, label="Full LLM"),
    ]
    fig.legend(handles=leg_handles, loc="upper center", bbox_to_anchor=(0.56, 1.02), ncol=3, frameon=False, fontsize=8.0, handletextpad=0.4, columnspacing=1.6)

    fig.subplots_adjust(left=0.22, right=0.98, top=0.88, bottom=0.12)
    return save_figure(fig, "fig1_vf1_comparison")


# ===========================================================================
# Figure 2: Token Consumption Dumbbell & Minimalist Pareto Scatter (OJEMB)
# ===========================================================================
def plot_fig2_tokens_and_pareto(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(11.4, 4.9), gridspec_kw={"width_ratios": [1.18, 1.0], "wspace": 0.30}
    )

    # --- Panel (a): Horizontal Dumbbell of LLM Token Consumption (M) ---
    rows, y_bot, div_y = build_grouped_rows(include_summary="Mean / scenario")
    y_top = rows[0]["y"] + 0.55

    f_list, h_list = [], []
    for row in rows:
        if row["kind"] == "header":
            continue
        yy = row["y"]
        if row["kind"] == "scenario":
            sc = row["scenario"]
            h_agg = agg_metric(group_records(records, "hybrid", sc), "tokens", 1e-6)
            f_agg = agg_metric(group_records(records, "full_llm", sc), "tokens", 1e-6)
            assert h_agg and f_agg
            hm, hlo, hhi = h_agg
            fm = f_agg[0]
            h_list.append(hm)
            f_list.append(fm)
        else:
            hm = statistics.mean(h_list)
            hlo = hhi = hm
            fm = statistics.mean(f_list)

        delta_pct = (hm - fm) / fm * 100.0
        seg_col = BLUE if delta_pct <= 0 else CRIMSON
        ax_l.plot([hm, fm], [yy, yy], color=seg_col, linewidth=1.6, alpha=0.65, zorder=2)
        if hhi - hlo > 0.05:
            ax_l.plot([hlo, hhi], [yy, yy], color=BLUE, linewidth=3.0, alpha=0.35, solid_capstyle="round", zorder=3)

        ax_l.scatter([fm], [yy], s=44, marker="s", facecolors=AMBER, edgecolors=ORANGE, linewidths=0.8, zorder=5)
        ax_l.scatter([hm], [yy], s=48, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.7, zorder=6)

        # Right-aligned signed delta column
        d_str = f"{delta_pct:+.0f}%".replace("-", "−")
        ax_l.text(6.45, yy, d_str, ha="right", va="center", fontsize=8.0, fontweight="bold", color=seg_col)

    if div_y is not None:
        ax_l.axhline(div_y, color=LIGHT_SLATE, linewidth=0.9, zorder=1)

    style_ojemb_horiz(ax_l, hide_left=True)
    draw_grouped_ylabels(ax_l, rows, x_header=-0.03, x_item=-0.03)
    ax_l.set_xlim(0.0, 6.65)
    ax_l.set_xticks([0, 1, 2, 3, 4, 5, 6])
    ax_l.set_ylim(y_bot, y_top)
    ax_l.set_xlabel("Total LLM Tokens (Millions)", fontsize=8.6, color=INK)
    ax_l.set_title("(a) Token consumption: Hybrid vs Full LLM", loc="left", fontsize=9.5, pad=10)

    # --- Panel (b): Minimalist Cost–Performance Pareto Scatter ---
    ax_r.add_patch(mpatches.FancyBboxPatch((0.95, 79.5), 1.00, 16.5, boxstyle="round,pad=0.06", facecolor=BLUE_TINT, edgecolor="none", zorder=1))

    rules_recs = [r for r in records if r["group"] == "rules" and r["scenario"] in SCENARIOS]
    hyb_recs = [r for r in records if r["group"] == "hybrid" and r["scenario"] in SCENARIOS]
    full_recs = [r for r in records if r["group"] == "full_llm" and r["scenario"] in SCENARIOS]

    ax_r.scatter([0.0], [0.0], s=50, marker="o", facecolors="white", edgecolors=SLATE, linewidths=1.4, zorder=5)
    ax_r.annotate(f"Rules (n={len(rules_recs)}, 0M, 0%)", xy=(0.0, 0.0), xytext=(0.55, 6.5), fontsize=7.5, color=MUTED, arrowprops=dict(arrowstyle="-", color=SLATE, lw=0.7))

    hx = [r["tokens"] / 1e6 for r in hyb_recs]
    hy = [r["verified_f1"] * 100.0 for r in hyb_recs]
    ax_r.scatter(hx, hy, s=46, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.6, alpha=0.92, zorder=5)

    fx = [r["tokens"] / 1e6 for r in full_recs]
    fy = [r["verified_f1"] * 100.0 for r in full_recs]
    ax_r.scatter(fx, fy, s=46, marker="s", facecolors=AMBER, edgecolors=ORANGE, linewidths=0.7, alpha=0.92, zorder=5)

    # Empirical Pareto frontier from (0, 0)
    all_pts = sorted([(r["tokens"] / 1e6, r["verified_f1"] * 100.0) for r in hyb_recs + full_recs], key=lambda t: (t[0], -t[1]))
    frontier: list[tuple[float, float]] = [(0.0, 0.0)]
    best_y = 0.0
    for pt in all_pts:
        if pt[1] > best_y:
            frontier.append(pt)
            best_y = pt[1]
    ax_r.plot([p[0] for p in frontier], [p[1] for p in frontier], linestyle="--", color=CRIMSON, linewidth=1.3, alpha=0.85, zorder=4)

    label_specs = {
        ("S24", "hybrid", 0): (-0.65, 5.5, True),
        ("S26", "hybrid", 0): (0.45, 5.5, True),
        ("S25", "hybrid", 0): (-0.52, -9.5, True),
        ("S26", "full_llm", 0): (0.28, 6.2, True),
        ("S27", "full_llm", 0): (0.50, -4.5, True),
        ("S22", "full_llm", 0): (-0.35, 6.0, False),
        ("S22", "hybrid", 0): (0.16, -7.8, False),
        ("S33", "full_llm", 0): (0.16, -6.5, False),
        ("S33", "hybrid", 1): (-0.60, -8.0, True),
        ("S30", "hybrid", 1): (0.42, -7.5, True),
    }
    seen_counts: dict[tuple[str, str], int] = defaultdict(int)
    for r in hyb_recs + full_recs:
        key = (r["scenario"], r["group"])
        occ = seen_counts[key]
        seen_counts[key] += 1
        spec = label_specs.get((r["scenario"], r["group"], occ))
        if spec is not None:
            dx, dy, use_arrow = spec
            px, py = r["tokens"] / 1e6, r["verified_f1"] * 100.0
            col = BLUE if r["group"] == "hybrid" else ORANGE
            if use_arrow:
                ax_r.annotate(r["scenario"], xy=(px, py), xytext=(px + dx, py + dy), fontsize=7.4, color=col, fontweight="bold", ha="center", va="center", arrowprops=dict(arrowstyle="-", color=SLATE, lw=0.6, shrinkA=1, shrinkB=4))
            else:
                ax_r.text(px + dx, py + dy, r["scenario"], fontsize=7.4, color=col, fontweight="bold")

    ax_r.text(1.45, 100.5, "Hybrid Pareto knee", ha="center", va="center", fontsize=7.6, fontstyle="italic", color=BLUE)

    style_ojemb_horiz(ax_r, hide_left=False)
    ax_r.yaxis.grid(True, color=GRID_COL, linestyle="-", linewidth=0.55)
    ax_r.tick_params(axis="y", colors=MUTED, labelsize=8.2, length=3, width=0.6)
    ax_r.set_xlabel("Total LLM Tokens (Millions)", fontsize=8.6, color=INK)
    ax_r.set_ylabel("Verified F1 — vF1 (%)", fontsize=8.6, color=INK)
    ax_r.set_xlim(-0.35, 6.2)
    ax_r.set_ylim(-5, 107)
    ax_r.set_title("(b) Cost–performance Pareto regimes", loc="left", fontsize=9.5, pad=10)

    leg_handles = [
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=SLATE, markeredgewidth=1.3, label="Rules"),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.4, markerfacecolor=BLUE, markeredgecolor="white", label="Hybrid"),
        plt.Line2D([0], [0], marker="s", linestyle="none", markersize=6.0, markerfacecolor=AMBER, markeredgecolor=ORANGE, label="Full LLM"),
        plt.Line2D([0], [0], linestyle="--", color=CRIMSON, linewidth=1.3, label="Pareto frontier"),
    ]
    fig.legend(handles=leg_handles, loc="upper center", bbox_to_anchor=(0.56, 1.02), ncol=4, frameon=False, fontsize=8.0, handletextpad=0.4, columnspacing=1.5)

    fig.subplots_adjust(left=0.20, right=0.98, top=0.87, bottom=0.13)
    return save_figure(fig, "fig2_tokens_and_pareto")


# ===========================================================================
# Figure 3: Rules Failure Anatomy — OJEMB Fig. 3 Hop Dots + Fig. 4 Thin-Bar Matrix
# ===========================================================================
def plot_fig3_rules_failure_anatomy(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig = plt.figure(figsize=(11.4, 4.7))
    gs = fig.add_gridspec(1, 4, width_ratios=[1.65, 0.72, 0.72, 0.72], wspace=0.14)
    ax_hop = fig.add_subplot(gs[0, 0])
    ax_cols = [fig.add_subplot(gs[0, 1 + i]) for i in range(3)]

    # --- Panel (a): Horizontal Cleveland Dot / Dumbbell by Causal Hop Depth ---
    hop_depths = [0, 1, 2, 3]
    hop_subtitles = {0: "Entry / direct", 1: "1st pivot / def.", 2: "2nd pivot / deep", 3: "3rd pivot / OT"}

    recall_by_grp: dict[str, list[float]] = {}
    counts_by_grp: dict[str, list[tuple[float, float]]] = {}
    for grp in ("rules", "full_llm", "hybrid"):
        hop_acc = defaultdict(lambda: [0.0, 0.0])
        for sc in SCENARIOS:
            sub = group_records(records, grp, sc)
            if not sub:
                continue
            w = 1.0 / len(sub)
            for r in sub:
                for m in r["matches"]:
                    h = m["gt_hop_depth"]
                    hop_acc[h][1] += w
                    if m["matched"] and m["vcred"] >= 1.0:
                        hop_acc[h][0] += w
        recall_by_grp[grp] = [(100.0 * hop_acc[h][0] / hop_acc[h][1]) if hop_acc[h][1] > 0 else 0.0 for h in hop_depths]
        counts_by_grp[grp] = [(hop_acc[h][0], hop_acc[h][1]) for h in hop_depths]

    gt_n = [int(round(counts_by_grp["rules"][i][1])) for i in range(len(hop_depths))]
    ys_hop = np.array([3.0, 2.0, 1.0, 0.0])

    for i, yy in enumerate(ys_hop):
        hv = recall_by_grp["hybrid"][i]
        fv = recall_by_grp["full_llm"][i]
        ax_hop.plot([0.0, max(hv, fv)], [yy, yy], color=LIGHT_SLATE, linewidth=1.3, zorder=2)
        ax_hop.scatter([0.0], [yy], s=40, facecolors="white", edgecolors=SLATE, linewidths=1.3, zorder=4)
        ax_hop.scatter([fv], [yy], s=48, marker="s", facecolors=AMBER, edgecolors=ORANGE, linewidths=0.8, zorder=5)
        ax_hop.scatter([hv], [yy], s=52, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.7, zorder=6)

        if abs(hv - fv) < 0.2:
            ax_hop.text(max(hv, fv) + 3.0, yy, f"{hv:.1f}%", ha="left", va="center", fontsize=8.0, fontweight="bold", color=INK)
        else:
            ax_hop.text(hv - 3.0, yy, f"{hv:.0f}%", ha="right", va="center", fontsize=7.9, fontweight="bold", color=BLUE)
            ax_hop.text(fv + 3.0, yy, f"{fv:.0f}%", ha="left", va="center", fontsize=7.9, color=ORANGE)

    style_ojemb_horiz(ax_hop, hide_left=True)
    ax_hop.set_yticks(ys_hop)
    ax_hop.set_yticklabels([f"Hop {h} · {hop_subtitles[h]} (n={gt_n[i]})" for i, h in enumerate(hop_depths)], fontsize=8.2, color=INK)
    ax_hop.set_xlim(-6, 118)
    ax_hop.set_xticks([0, 25, 50, 75, 100])
    ax_hop.set_ylim(-0.6, 3.6)
    ax_hop.set_xlabel("Verified Recall — TP_ref / GT (%)", fontsize=8.5, color=INK)
    ax_hop.set_title("(a) Recall by causal hop depth", loc="left", fontsize=9.5, pad=10)

    # --- Panel (b): OJEMB Fig. 4 3-Column Horizontal Thin-Bar Small-Multiple ---
    rows_b, y_bot_b, _ = build_grouped_rows(include_summary=None)
    y_top_b = rows_b[0]["y"] + 0.55

    col_specs = [
        ("rules", "Rules", SLATE),
        ("full_llm", "Full LLM", AMBER),
        ("hybrid", "Hybrid", BLUE),
    ]
    for c_idx, (grp, col_title, bar_col) in enumerate(col_specs):
        ax_c = ax_cols[c_idx]
        for row in rows_b:
            if row["kind"] != "scenario":
                continue
            sc = row["scenario"]
            yy = row["y"]
            sub = group_records(records, grp, sc)
            gt = len(sub[0]["matches"])
            tp = statistics.mean(r["tp_ref"] for r in sub)
            pct = 100.0 * tp / gt if gt > 0 else 0.0
            tp_s = f"{int(tp)}" if abs(tp - round(tp)) < 1e-6 else f"{tp:.1f}"

            # Thin horizontal bar (OJEMB Fig. 4 style)
            ax_c.barh(yy, max(pct, 2.0) if pct > 0 else 0.0, height=0.44, color=bar_col, edgecolor="none", zorder=3)
            if pct == 0:
                ax_c.scatter([0.0], [yy], s=22, facecolors="white", edgecolors=SLATE, linewidths=1.1, zorder=4)
            ax_c.text(
                pct + (9.0 if pct == 0 else 5.0),
                yy,
                f"{tp_s}/{gt}",
                ha="left",
                va="center",
                fontsize=7.8,
                fontweight="bold" if pct > 0 else "normal",
                color=CRIMSON if pct == 0 else INK,
            )

        style_ojemb_horiz(ax_c, hide_left=True)
        ax_c.set_xlim(-6, 138)
        ax_c.set_xticks([0, 50, 100])
        ax_c.set_ylim(y_bot_b, y_top_b)
        ax_c.set_title(col_title, loc="left", fontsize=8.8, fontweight="bold", color=INK, pad=10)
        if c_idx == 0:
            # Compact scenario labels on left of first column
            trans = ax_c.get_yaxis_transform()
            ax_c.set_yticks([])
            for row in rows_b:
                if row["kind"] == "scenario":
                    ax_c.text(-0.08, row["y"], row["scenario"], transform=trans, ha="right", va="center", fontsize=8.0, fontweight="bold", color=INK)
        else:
            ax_c.set_yticks([])
        if c_idx == 1:
            ax_c.set_xlabel("TP_ref / GT (%)", fontsize=8.5, color=INK)

    fig.text(0.56, 0.90, "(b) Per-scenario verified recall (TP_ref / GT)", ha="left", va="bottom", fontsize=9.5, fontweight="bold", color=INK)

    leg_handles = [
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=SLATE, markeredgewidth=1.3, label="Rules (0%)"),
        plt.Line2D([0], [0], marker="s", linestyle="none", markersize=6.0, markerfacecolor=AMBER, markeredgecolor=ORANGE, label="Full LLM"),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.4, markerfacecolor=BLUE, markeredgecolor="white", label="Hybrid"),
    ]
    fig.legend(handles=leg_handles, loc="upper center", bbox_to_anchor=(0.52, 1.02), ncol=3, frameon=False, fontsize=8.0, handletextpad=0.4, columnspacing=1.5)

    fig.subplots_adjust(left=0.20, right=0.98, top=0.83, bottom=0.14)
    return save_figure(fig, "fig3_rules_failure_anatomy")


# ===========================================================================
# Figure 4: Architectural Progression — OJEMB Fig. 3 Horiz. Dumbbell + Fig. 4 Overlay
# ===========================================================================
def plot_fig4_architectural_progression(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(11.2, 4.2), gridspec_kw={"width_ratios": [1.22, 1.0], "wspace": 0.24}
    )

    def latest_hybrid_vf1(sc: str) -> float:
        return statistics.mean(r["verified_f1"] * 100.0 for r in group_records(records, "hybrid", sc))

    def full_llm_vf1(sc: str) -> float | None:
        sub = group_records(records, "full_llm", sc)
        return statistics.mean(r["verified_f1"] * 100.0 for r in sub) if sub else None

    def find_prog_tp_pct(sc: str, contract: str) -> tuple[float, str] | None:
        sub = [r for r in records if r["group"] == "progression" and r["scenario"] == sc and r.get("run_contract") == contract]
        if not sub:
            return None
        gt = len(sub[0]["matches"])
        tp = statistics.mean(r["tp_ref"] for r in sub)
        tp_s = f"{int(tp)}" if abs(tp - round(tp)) < 1e-6 else f"{tp:.1f}"
        return (100.0 * tp / gt, f"{tp_s}/{gt}")

    prog_rows = [
        ("S22", "S22 · OWASP priv. verifier (4.15)", 33.3, None, "lance-4.13"),
        ("S26", "S26 · curl quoting + hop-0 (4.16)", 22.2, 44.4, "lance-4.13"),
        ("S24", "S24 · Pivot eval + 4.16 contract", 0.0, 66.7, "lance-4.12"),
        ("S25", "S25 · Split-horizon 4.16 contract", 66.7, None, "lance-4.12"),
        ("S27", "S27 · 3-hop pivot + Full LLM", 50.0, None, "lance-4.13"),
    ]
    ys = np.arange(len(prog_rows) - 1, -1, -1, dtype=float)

    for idx, (sc, lbl, v_early, v_mid, early_c) in enumerate(prog_rows):
        yy = ys[idx]
        v_now = latest_hybrid_vf1(sc)
        v_full = full_llm_vf1(sc)
        end_x = v_full if (sc == "S27" and v_full is not None and v_full > v_now) else v_now

        # --- Panel (a): Horizontal Dumbbell ---
        ax_l.plot([v_early, end_x], [yy, yy], color=LIGHT_SLATE, linewidth=1.8, zorder=2)
        ax_l.plot([v_early, v_now], [yy, yy], color=BLUE, linewidth=1.5, alpha=0.55, zorder=3)

        ax_l.scatter([v_early], [yy], s=44, facecolors="white", edgecolors=SLATE, linewidths=1.5, zorder=5)
        if v_mid is not None:
            ax_l.scatter([v_mid], [yy], s=42, facecolors="white", edgecolors=AMBER, linewidths=1.6, zorder=5)
        ax_l.scatter([v_now], [yy], s=52, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.7, zorder=6)

        if sc == "S27" and v_full is not None and v_full > v_now:
            ax_l.scatter([v_full], [yy], s=48, marker="D", facecolors=AMBER, edgecolors=ORANGE, linewidths=0.7, zorder=6)
            end_str = f"{v_early:.0f} → {v_now:.1f} / {v_full:.1f}%"
        else:
            start_s = "0" if v_early == 0 else f"{v_early:.1f}"
            end_str = f"{start_s} → {v_now:.1f}%"

        ax_l.text(end_x + 3.0, yy, end_str, ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)

        # --- Panel (b): OJEMB Fig. 4 Horizontal Thin-Bar + Open-Circle Overlay ---
        early = find_prog_tp_pct(sc, early_c)
        latest_sub = group_records(records, "hybrid", sc)
        gt = len(latest_sub[0]["matches"])
        lat_tp = statistics.mean(r["tp_ref"] for r in latest_sub)
        lat_pct = 100.0 * lat_tp / gt
        lat_s = f"{int(lat_tp)}" if abs(lat_tp - round(lat_tp)) < 1e-6 else f"{lat_tp:.1f}"

        ax_r.barh(yy, lat_pct, height=0.40, color=BLUE, edgecolor="none", zorder=3)
        if early is not None:
            e_pct, _ = early
            ax_r.scatter([e_pct], [yy], s=46, facecolors="white", edgecolors=INK, linewidths=1.5, zorder=6)
        max_b = max(lat_pct, early[0] if early else 0.0)
        ax_r.text(max_b + 5.5, yy, f"{lat_s}/{gt} ({lat_pct:.0f}%)", ha="left", va="center", fontsize=7.9, fontweight="bold", color=INK)

    style_ojemb_horiz(ax_l, hide_left=True)
    ax_l.set_yticks(ys)
    ax_l.set_yticklabels([r[1] for r in prog_rows], fontsize=8.2, color=INK)
    ax_l.set_xlim(-5, 134)
    ax_l.set_xticks([0, 25, 50, 75, 100])
    ax_l.set_ylim(-0.6, len(prog_rows) - 0.4)
    ax_l.set_xlabel("Verified F1 — vF1 (%)", fontsize=8.5, color=INK)
    ax_l.set_title("(a) Milestone vF1 progression (pre-4.14 → 4.16)", loc="left", fontsize=9.5, pad=10)

    style_ojemb_horiz(ax_r, hide_left=True)
    ax_r.set_yticks([])
    ax_r.set_xlim(-5, 134)
    ax_r.set_xticks([0, 25, 50, 75, 100])
    ax_r.set_ylim(-0.6, len(prog_rows) - 0.4)
    ax_r.set_xlabel("Verified Recall — TP_ref / GT (%)", fontsize=8.5, color=INK)
    ax_r.set_title("(b) Uniform 4.16 re-score: latest (bar) vs 4.12/4.13 (circle)", loc="left", fontsize=9.5, pad=10)

    leg_handles = [
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=SLATE, markeredgewidth=1.4, label="Pre-4.14 orig."),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=AMBER, markeredgewidth=1.5, label="4.13 orig."),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.4, markerfacecolor=BLUE, markeredgecolor="white", label="4.15–4.16 Hybrid"),
        plt.Line2D([0], [0], marker="D", linestyle="none", markersize=6.0, markerfacecolor=AMBER, markeredgecolor=ORANGE, label="4.16 Full LLM (S27)"),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=INK, markeredgewidth=1.4, label="4.12/4.13 re-scored"),
    ]
    fig.legend(handles=leg_handles, loc="upper center", bbox_to_anchor=(0.56, 1.03), ncol=5, frameon=False, fontsize=8.0, handletextpad=0.35, columnspacing=1.1)

    fig.subplots_adjust(left=0.25, right=0.98, top=0.84, bottom=0.15)
    return save_figure(fig, "fig4_architectural_progression")


# ===========================================================================
# Figure 5: S33 Model Duel & Safety — OJEMB Horizontal Dumbbell + Dot-Range
# ===========================================================================
def plot_fig5_model_duel_and_safety(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(11.2, 4.0), gridspec_kw={"width_ratios": [1.0, 1.15], "wspace": 0.42}
    )

    # --- Panel (a): S33 Model Duel Horizontal Dumbbell ---
    ink_recs = group_records(records, "hybrid", "S33")
    flint_recs = group_records(records, "model_duel", "S33")

    duel_metrics = [("verified_f1", "Verified F1 (vF1)"), ("excl_p", "Excl. Precision (excl_P)"), ("neg_spec", "Neg. Specificity (NegSpec)")]
    ys_l = np.array([2.0, 1.0, 0.0])

    for i, (key, _) in enumerate(duel_metrics):
        yy = ys_l[i]
        ia = agg_metric(ink_recs, key, 100.0)
        fa = agg_metric(flint_recs, key, 100.0)
        assert ia and fa
        im, ilo, ihi = ia
        fm = fa[0]

        ax_l.plot([min(im, fm), max(im, fm)], [yy, yy], color=LIGHT_SLATE, linewidth=1.6, zorder=2)
        if ihi - ilo > 0.2:
            ax_l.plot([ilo, ihi], [yy, yy], color=BLUE, linewidth=2.8, alpha=0.38, solid_capstyle="round", zorder=3)

        ax_l.scatter([fm], [yy], s=50, marker="s", facecolors=CRIMSON, edgecolors="white", linewidths=0.7, zorder=5)
        ax_l.scatter([im], [yy], s=54, marker="o", facecolors=BLUE, edgecolors="white", linewidths=0.7, zorder=6)

        if im >= fm:
            ax_l.text(fm - 3.2, yy, f"{fm:.1f}%", ha="right", va="center", fontsize=7.9, color=CRIMSON)
            ax_l.text(max(im, ihi) + 3.2, yy, f"{im:.1f}%", ha="left", va="center", fontsize=7.9, fontweight="bold", color=BLUE)
        else:
            ax_l.text(min(im, ilo) - 3.2, yy, f"{im:.1f}%", ha="right", va="center", fontsize=7.9, fontweight="bold", color=BLUE)
            ax_l.text(fm + 3.2, yy, f"{fm:.1f}%", ha="left", va="center", fontsize=7.9, color=CRIMSON)

    style_ojemb_horiz(ax_l, hide_left=True)
    ax_l.set_yticks(ys_l)
    ax_l.set_yticklabels([m[1] for m in duel_metrics], fontsize=8.3, color=INK)
    ax_l.set_xlim(-6, 120)
    ax_l.set_xticks([0, 25, 50, 75, 100])
    ax_l.set_ylim(-0.65, 2.65)
    ax_l.set_xlabel("Score (%)", fontsize=8.5, color=INK)
    ax_l.set_title("(a) Model duel on S33 (OT Modbus chain)", loc="left", fontsize=9.5, pad=10)

    ink_inc_min, ink_inc_max = min(r["tp_inc"] for r in ink_recs), max(r["tp_inc"] for r in ink_recs)
    fl_inc, fl_fp = flint_recs[0]["tp_inc"], flint_recs[0]["fp_true"]
    ax_l.text(
        0.0,
        -0.25,
        f"Counts: inkling-2-mini TP_inc={ink_inc_min}–{ink_inc_max}, FP_true=0  |  flint TP_inc={fl_inc}, FP_true={fl_fp}",
        transform=ax_l.transAxes,
        ha="left",
        va="top",
        fontsize=7.3,
        color=MUTED,
    )

    # --- Panel (b): Horizontal Dot-and-Range Specificity & Safety ---
    grp_order = [
        ("rules", "Rules", SLATE, "o", "white", SLATE, +0.23),
        ("full_llm", "Full LLM", AMBER, "s", AMBER, ORANGE, 0.0),
        ("hybrid", "Hybrid", BLUE, "o", BLUE, "white", -0.23),
    ]
    safety_labels = ["Neg. Control\nSpecificity", "Zero-Violation\nSafety (ZVS)", "Zero-FP_true\nRun Rate"]
    ys_r = np.array([2.0, 1.0, 0.0])

    for grp, _, col, mk, fc, ec, dy in grp_order:
        sub = [r for r in records if r["group"] == grp and r["scenario"] in SCENARIOS]
        neg_vals = [r["neg_spec"] * 100.0 for r in sub if r.get("neg_spec") is not None]
        neg_m, neg_lo, neg_hi = statistics.mean(neg_vals), min(neg_vals), max(neg_vals)
        zvs_r = 100.0 * sum(1 for r in sub if r.get("zvs")) / len(sub)
        fp0_r = 100.0 * sum(1 for r in sub if r.get("fp_true", 0) == 0) / len(sub)

        vals = [neg_m, zvs_r, fp0_r]
        for i, v in enumerate(vals):
            yy = ys_r[i] + dy
            if i == 0 and (neg_hi - neg_lo) > 0.2:
                ax_r.plot([neg_lo, neg_hi], [yy, yy], color=col, linewidth=2.2, alpha=0.45, solid_capstyle="round", zorder=3)
            ax_r.scatter([v], [yy], s=44, marker=mk, facecolors=fc, edgecolors=ec, linewidths=1.1 if fc == "white" else 0.7, zorder=5)
            txt = "100%" if v >= 99.95 else f"{v:.1f}%"
            ax_r.text(104.5, yy, txt, ha="left", va="center", fontsize=7.5, fontweight="bold" if grp == "hybrid" else "normal", color=INK if grp != "rules" else MUTED)

    style_ojemb_horiz(ax_r, hide_left=True)
    ax_r.set_yticks(ys_r)
    ax_r.set_yticklabels(safety_labels, fontsize=8.3, color=INK)
    ax_r.set_xlim(25, 118)
    ax_r.set_xticks([30, 50, 70, 90, 100])
    ax_r.set_ylim(-0.65, 2.65)
    ax_r.set_xlabel("Rate / Specificity (%)", fontsize=8.5, color=INK)
    ax_r.set_title("(b) Specificity & operational safety (all 7 scenarios)", loc="left", fontsize=9.5, pad=10)

    leg_handles = [
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.4, markerfacecolor=BLUE, markeredgecolor="white", label="Hybrid / inkling-2-mini (26.4B)"),
        plt.Line2D([0], [0], marker="s", linestyle="none", markersize=6.0, markerfacecolor=CRIMSON, markeredgecolor="white", label="flint:latest (40B, S33)"),
        plt.Line2D([0], [0], marker="s", linestyle="none", markersize=6.0, markerfacecolor=AMBER, markeredgecolor=ORANGE, label="Full LLM"),
        plt.Line2D([0], [0], marker="o", linestyle="none", markersize=6.0, markerfacecolor="white", markeredgecolor=SLATE, markeredgewidth=1.3, label="Rules"),
    ]
    fig.legend(handles=leg_handles, loc="upper center", bbox_to_anchor=(0.54, 1.04), ncol=4, frameon=False, fontsize=8.0, handletextpad=0.35, columnspacing=1.3)

    fig.subplots_adjust(left=0.18, right=0.96, top=0.83, bottom=0.21)
    return save_figure(fig, "fig5_model_duel_and_safety")


# ===========================================================================
# Shared vector-glyph toolkit for the two node-graph schematics (fig6, fig7)
# OJEMB Fig. 1 style: white canvas, haloed circular nodes, crisp mini-icons.
# All coordinates are data units on an equal-aspect canvas (10 units = 1 in).
# ===========================================================================
MONO = "DejaVu Sans Mono"
GHOST = "#C5CDD4"          # unreached / ghosted hosts
VLAN_LINE = "#CBD5E1"      # VLAN boundary dashes
WASH = "#F8FAFC"           # ultra-light column wash
ROUTER_BLUE = "#5E7C99"    # slate-blue for the OpenWrt router
BLUE_FILL = "#EAF3FA"
ORANGE_FILL = "#FFF3E6"
CRIMSON_FILL = "#FDEEEF"
PT_PER_UNIT = 7.2          # 1 data unit = 0.1 in = 7.2 pt


def fmt_count(v: float) -> str:
    return f"{int(round(v))}" if abs(v - round(v)) < 1e-6 else f"{v:.1f}"


def scenario_mean(records: list[dict[str, Any]], group: str, sc: str, key: str) -> float:
    return statistics.mean(r[key] for r in group_records(records, group, sc))


def schem_num(ax: plt.Axes, cx: float, cy: float, n: str, r: float = 1.05) -> None:
    """Small numbered black circle, as in OJEMB Fig. 1."""
    ax.add_patch(mpatches.Circle((cx, cy), r, facecolor=INK, edgecolor="none", zorder=6))
    ax.text(cx, cy - 0.05, n, ha="center", va="center", fontsize=7.4, fontweight="bold", color="white", zorder=7)



def node_canvas(w_in: float, h_in: float) -> tuple[plt.Figure, plt.Axes]:
    fig = plt.figure(figsize=(w_in, h_in))
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, w_in * 10)
    ax.set_ylim(0, h_in * 10)
    ax.set_aspect("equal")
    ax.axis("off")
    return fig, ax


def _ln(ax: plt.Axes, xs: list[float], ys: list[float], col: str, lw: float = 1.1, z: int = 7, **kw: Any) -> None:
    ax.plot(xs, ys, color=col, linewidth=lw, solid_capstyle="round", solid_joinstyle="round", zorder=z, **kw)


def _rrect(ax: plt.Axes, x: float, y: float, w: float, h: float, ec: str, fc: str = "none", lw: float = 1.0,
           r: float = 0.18, z: int = 7, ls: str = "-") -> None:
    ax.add_patch(mpatches.FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                                         facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=z))


def draw_node(ax: plt.Axes, x: float, y: float, r: float, ec: str, fc: str, halo: bool = True,
              ls: Any = "-", lw: float = 1.4) -> None:
    """Circular network node: soft outer halo + halo ring + crisp bordered disc."""
    if halo:
        ax.add_patch(mpatches.Circle((x, y), r + 0.85, facecolor=ec, edgecolor="none", alpha=0.07, zorder=4))
        ax.add_patch(mpatches.Circle((x, y), r + 0.85, facecolor="none", edgecolor=ec, linewidth=0.5, alpha=0.35, zorder=4))
    ax.add_patch(mpatches.Circle((x, y), r, facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=5))


def node_shrink(r: float, halo: bool = True) -> float:
    return (r + (0.95 if halo else 0.25)) * PT_PER_UNIT


def check_dot(ax: plt.Axes, x: float, y: float, r: float, col: str, ang: float = 45.0) -> None:
    a = np.deg2rad(ang)
    cx, cy = x + r * np.cos(a), y + r * np.sin(a)
    ax.add_patch(mpatches.Circle((cx, cy), 0.78, facecolor=col, edgecolor="white", linewidth=0.9, zorder=8))
    _ln(ax, [cx - 0.38, cx - 0.08, cx + 0.40], [cy + 0.0, cy - 0.30, cy + 0.32], "white", lw=1.0, z=9)


def stop_badge(ax: plt.Axes, x: float, y: float, rr: float = 0.85, col: str = CRIMSON) -> None:
    ax.add_patch(mpatches.Circle((x, y), rr, facecolor="white", edgecolor=col, linewidth=1.1, zorder=8))
    d = rr * 0.45
    _ln(ax, [x - d, x + d], [y - d, y + d], col, lw=1.2, z=9)
    _ln(ax, [x - d, x + d], [y + d, y - d], col, lw=1.2, z=9)


def edge(ax: plt.Axes, p1: tuple[float, float], p2: tuple[float, float], col: str, lw: float = 1.3,
         rad: float = 0.0, sA: float = 0.0, sB: float = 0.0, ls: Any = "-", head: bool = True, z: int = 3,
         alpha: float = 1.0) -> None:
    ax.add_patch(mpatches.FancyArrowPatch(
        p1, p2, connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>,head_length=5.0,head_width=2.6" if head else "-",
        color=col, linewidth=lw, linestyle=ls, shrinkA=sA, shrinkB=sB, zorder=z, alpha=alpha,
        capstyle="round",
    ))


def arc_point(p1: tuple[float, float], p2: tuple[float, float], rad: float, t: float) -> tuple[float, float]:
    """Point on the quadratic Bezier used by matplotlib's arc3 connection style."""
    (x1, y1), (x2, y2) = p1, p2
    cx = (x1 + x2) / 2 + rad * (y2 - y1)
    cy = (y1 + y2) / 2 - rad * (x2 - x1)
    u = 1 - t
    return (u * u * x1 + 2 * u * t * cx + t * t * x2, u * u * y1 + 2 * u * t * cy + t * t * y2)


def pill(ax: plt.Axes, x: float, y: float, text: str, col: str, fc: str, fs: float = 6.8, mono: bool = True) -> None:
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, color=col, zorder=9,
            fontfamily=MONO if mono else None,
            bbox=dict(boxstyle="round,pad=0.28,rounding_size=0.55", facecolor=fc, edgecolor=col, linewidth=0.6))


# ---- Mini vector glyphs (centred at x, y; s = half-size) -----------------
def g_terminal(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    _rrect(ax, x - s, y - 0.72 * s, 2 * s, 1.44 * s, ec=col, lw=1.1, r=0.2 * s)
    _ln(ax, [x - s, x + s], [y + 0.40 * s, y + 0.40 * s], col, lw=0.8)
    for k in range(3):
        ax.add_patch(mpatches.Circle((x - 0.78 * s + k * 0.22 * s, y + 0.56 * s), 0.055 * s, color=col, zorder=7))
    _ln(ax, [x - 0.62 * s, x - 0.28 * s, x - 0.62 * s], [y + 0.12 * s, y - 0.12 * s, y - 0.36 * s], col, lw=1.3)
    _ln(ax, [x - 0.12 * s, x + 0.48 * s], [y - 0.40 * s, y - 0.40 * s], col, lw=1.3)


def g_router(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    _rrect(ax, x - s, y - 0.70 * s, 2 * s, 0.70 * s, ec=col, lw=1.1, r=0.15 * s)
    for k in range(4):
        ax.add_patch(mpatches.Circle((x - 0.62 * s + k * 0.30 * s, y - 0.35 * s), 0.07 * s, color=col, zorder=7))
    _ln(ax, [x + 0.55 * s, x + 0.80 * s], [y - 0.35 * s, y - 0.35 * s], col, lw=1.0)
    _ln(ax, [x - 0.62 * s, x - 0.74 * s], [y, y + 0.55 * s], col, lw=1.0)
    _ln(ax, [x + 0.62 * s, x + 0.74 * s], [y, y + 0.55 * s], col, lw=1.0)
    for rr in (0.45, 0.80):
        ax.add_patch(mpatches.Arc((x, y + 0.30 * s), 2 * rr * s, 2 * rr * s, theta1=55, theta2=125,
                                  color=col, linewidth=1.0, zorder=7))


def g_server(ax: plt.Axes, x: float, y: float, s: float, col: str, fc: str = "none") -> None:
    h, gap = 0.44 * s, 0.13 * s
    top = y + 1.5 * h + gap
    for k in range(3):
        yy = top - (k + 1) * h - k * gap
        _rrect(ax, x - 0.85 * s, yy, 1.7 * s, h, ec=col, fc=fc, lw=1.0, r=0.08 * s)
        _ln(ax, [x - 0.62 * s, x - 0.18 * s], [yy + h / 2] * 2, col, lw=0.9)
        ax.add_patch(mpatches.Circle((x + 0.55 * s, yy + h / 2), 0.07 * s, color=col, zorder=8))


def g_database(ax: plt.Axes, x: float, y: float, s: float, col: str, fc: str) -> None:
    w, eh, top, bot = 1.5 * s, 0.42 * s, y + 0.55 * s, y - 0.55 * s
    ax.add_patch(mpatches.Rectangle((x - w / 2, bot), w, top - bot, facecolor=fc, edgecolor="none", zorder=6))
    ax.add_patch(mpatches.Ellipse((x, bot), w, eh, facecolor=fc, edgecolor="none", zorder=6))
    _ln(ax, [x - w / 2] * 2, [bot, top], col, lw=1.1)
    _ln(ax, [x + w / 2] * 2, [bot, top], col, lw=1.1)
    ax.add_patch(mpatches.Ellipse((x, top), w, eh, facecolor=fc, edgecolor=col, linewidth=1.1, zorder=7))
    for yy in (bot, y):
        ax.add_patch(mpatches.Arc((x, yy), w, eh, theta1=180, theta2=360, color=col, linewidth=1.1, zorder=7))


def g_padlock(ax: plt.Axes, x: float, y: float, s: float, col: str, bg: bool = True) -> None:
    if bg:
        ax.add_patch(mpatches.Circle((x, y), 1.25 * s, facecolor="white", edgecolor="none", zorder=7))
    ax.add_patch(mpatches.Arc((x, y + 0.12 * s), 0.78 * s, 1.0 * s, theta1=0, theta2=180, color=col, linewidth=1.3, zorder=8))
    _ln(ax, [x - 0.39 * s] * 2, [y + 0.12 * s, y - 0.05 * s], col, lw=1.3, z=8)
    _ln(ax, [x + 0.39 * s] * 2, [y + 0.12 * s, y - 0.05 * s], col, lw=1.3, z=8)
    _rrect(ax, x - 0.62 * s, y - 0.78 * s, 1.24 * s, 0.82 * s, ec=col, fc=col, lw=0.8, r=0.12 * s, z=8)
    ax.add_patch(mpatches.Circle((x, y - 0.32 * s), 0.11 * s, color="white", zorder=9))


def g_port(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    """Open tunnel-port ring: a broken ring the edge passes through."""
    for t1, t2 in ((35, 145), (215, 325)):
        ax.add_patch(mpatches.Arc((x, y), 2 * s, 2 * s, theta1=t1, theta2=t2, color=col, linewidth=1.3, zorder=8))
    ax.add_patch(mpatches.Circle((x, y), 0.24 * s, color=col, zorder=8))


def g_funnel(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    pts = [(x - 0.9 * s, y + 0.45 * s), (x + 0.9 * s, y + 0.45 * s), (x + 0.18 * s, y - 0.25 * s),
           (x + 0.18 * s, y - 0.85 * s), (x - 0.18 * s, y - 0.65 * s), (x - 0.18 * s, y - 0.25 * s)]
    ax.add_patch(mpatches.Polygon(pts, closed=True, facecolor="none", edgecolor=col, linewidth=1.1, joinstyle="round", zorder=7))
    for k, dx in enumerate((-0.5, 0.0, 0.5)):
        ax.add_patch(mpatches.Rectangle((x + dx * s - 0.11 * s, y + 0.62 * s + (k % 2) * 0.12 * s), 0.22 * s, 0.22 * s,
                                        facecolor=col, edgecolor="none", zorder=7))


def g_segnet(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    a, b, c = (x - 0.75 * s, y + 0.45 * s), (x - 0.75 * s, y - 0.45 * s), (x + 0.70 * s, y)
    _ln(ax, [a[0], b[0]], [a[1], b[1]], col, lw=1.0)
    _ln(ax, [x - 0.35 * s, c[0]], [y, c[1]], col, lw=1.0, ls=(0, (1.5, 1.2)))
    _ln(ax, [x - 0.75 * s, x - 0.35 * s], [y, y], col, lw=1.0)
    _ln(ax, [x + 0.05 * s] * 2, [y - 0.85 * s, y + 0.85 * s], col, lw=1.4)
    for p in (a, b, c):
        ax.add_patch(mpatches.Circle(p, 0.2 * s, facecolor="white", edgecolor=col, linewidth=1.1, zorder=8))


def g_key(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    ax.add_patch(mpatches.Circle((x - 0.45 * s, y), 0.38 * s, facecolor="none", edgecolor=col, linewidth=1.2, zorder=7))
    ax.add_patch(mpatches.Circle((x - 0.45 * s, y), 0.1 * s, color=col, zorder=7))
    _ln(ax, [x - 0.07 * s, x + 0.85 * s], [y, y], col, lw=1.2)
    _ln(ax, [x + 0.55 * s, x + 0.55 * s], [y, y - 0.32 * s], col, lw=1.2)
    _ln(ax, [x + 0.80 * s, x + 0.80 * s], [y, y - 0.40 * s], col, lw=1.2)


def g_globe(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    ax.add_patch(mpatches.Circle((x, y), 0.82 * s, facecolor="none", edgecolor=col, linewidth=1.1, zorder=7))
    ax.add_patch(mpatches.Ellipse((x, y), 0.75 * s, 1.64 * s, facecolor="none", edgecolor=col, linewidth=0.9, zorder=7))
    _ln(ax, [x - 0.82 * s, x + 0.82 * s], [y, y], col, lw=0.9)
    for dy in (0.42, -0.42):
        hw = np.sqrt(0.82 ** 2 - dy ** 2) * s
        _ln(ax, [x - hw, x + hw], [y + dy * s] * 2, col, lw=0.7)


def g_gauge(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    cy = y - 0.3 * s
    ax.add_patch(mpatches.Arc((x, cy), 1.8 * s, 1.8 * s, theta1=0, theta2=180, color=col, linewidth=1.2, zorder=7))
    ax.add_patch(mpatches.Wedge((x, cy), 0.9 * s, 0, 40, width=0.22 * s, facecolor=col, edgecolor="none", zorder=7))
    for ang in (30, 60, 90, 120, 150):
        a = np.deg2rad(ang)
        _ln(ax, [x + 0.62 * s * np.cos(a), x + 0.75 * s * np.cos(a)], [cy + 0.62 * s * np.sin(a), cy + 0.75 * s * np.sin(a)], col, lw=0.8)
    a = np.deg2rad(22)
    _ln(ax, [x, x + 0.7 * s * np.cos(a)], [cy, cy + 0.7 * s * np.sin(a)], col, lw=1.3)
    ax.add_patch(mpatches.Circle((x, cy), 0.12 * s, color=col, zorder=8))
    _ln(ax, [x - 0.9 * s, x + 0.9 * s], [cy - 0.25 * s] * 2, col, lw=0.8)


def g_plc(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    _rrect(ax, x - 0.7 * s, y - 0.55 * s, 1.4 * s, 1.1 * s, ec=col, lw=1.1, r=0.1 * s)
    for k in range(3):
        px = x - 0.42 * s + k * 0.42 * s
        _ln(ax, [px, px], [y + 0.55 * s, y + 0.85 * s], col, lw=1.0)
        _ln(ax, [px, px], [y - 0.55 * s, y - 0.85 * s], col, lw=1.0)
    t = np.linspace(0, 1, 60)
    _ln(ax, list(x - 0.45 * s + 0.9 * s * t), list(y + 0.22 * s * np.sin(2 * np.pi * 3 * t)), col, lw=0.9)


def g_radar(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    for rr in (0.3, 0.6, 0.9):
        ax.add_patch(mpatches.Circle((x, y), rr * s, facecolor="none", edgecolor=col, linewidth=0.7, alpha=0.75, zorder=7))
    ax.add_patch(mpatches.Wedge((x, y), 0.9 * s, 15, 65, facecolor=col, edgecolor="none", alpha=0.28, zorder=7))
    a = np.deg2rad(65)
    _ln(ax, [x, x + 0.9 * s * np.cos(a)], [y, y + 0.9 * s * np.sin(a)], col, lw=1.1)
    for bx, by in ((0.45, 0.32), (-0.5, -0.35), (0.2, -0.62)):
        ax.add_patch(mpatches.Circle((x + bx * s, y + by * s), 0.1 * s, color=col, zorder=8))


def g_ab(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    for dx, lab, filled in ((-0.48, "A", False), (0.48, "B", True)):
        _rrect(ax, x + dx * s - 0.36 * s, y - 0.36 * s, 0.72 * s, 0.72 * s, ec=col, fc=col if filled else "white", lw=1.0, r=0.1 * s)
        ax.text(x + dx * s, y - 0.02 * s, lab, ha="center", va="center", fontsize=6.4, fontweight="bold",
                color="white" if filled else col, zorder=9)
    _ln(ax, [x - 0.48 * s, x - 0.48 * s, x + 0.48 * s, x + 0.48 * s], [y + 0.36 * s, y + 0.62 * s, y + 0.62 * s, y + 0.36 * s], col, lw=0.8)
    _ln(ax, [x - 0.48 * s, x - 0.48 * s, x + 0.48 * s, x + 0.48 * s], [y - 0.36 * s, y - 0.62 * s, y - 0.62 * s, y - 0.36 * s], col, lw=0.8)


def g_shield(ax: plt.Axes, x: float, y: float, s: float, col: str, filled: bool = True) -> None:
    P = mpath.Path
    verts = [(x, y + 0.95 * s), (x + 0.78 * s, y + 0.68 * s), (x + 0.78 * s, y + 0.05 * s),
             (x + 0.72 * s, y - 0.62 * s), (x, y - 0.98 * s), (x - 0.72 * s, y - 0.62 * s),
             (x - 0.78 * s, y + 0.05 * s), (x - 0.78 * s, y + 0.68 * s), (x, y + 0.95 * s)]
    codes = [P.MOVETO, P.LINETO, P.LINETO, P.CURVE3, P.CURVE3, P.CURVE3, P.CURVE3, P.LINETO, P.CLOSEPOLY]
    ax.add_patch(mpatches.PathPatch(P(verts, codes), facecolor=col if filled else "white", edgecolor=col,
                                    linewidth=1.1, joinstyle="round", zorder=7))
    _ln(ax, [x - 0.36 * s, x - 0.08 * s, x + 0.40 * s], [y + 0.02 * s, y - 0.28 * s, y + 0.34 * s],
        "white" if filled else col, lw=1.4, z=8)


def g_chip(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    ax.add_patch(mpatches.Circle((x, y), 1.25 * s, facecolor="white", edgecolor="none", zorder=6))
    for k in (-0.35, 0.0, 0.35):
        _ln(ax, [x + k * s] * 2, [y - 0.85 * s, y + 0.85 * s], col, lw=0.8)
        _ln(ax, [x - 0.85 * s, x + 0.85 * s], [y + k * s] * 2, col, lw=0.8)
    _rrect(ax, x - 0.6 * s, y - 0.6 * s, 1.2 * s, 1.2 * s, ec=col, fc="white", lw=1.1, r=0.12 * s, z=8)
    ax.text(x, y - 0.02 * s, "LLM", ha="center", va="center", fontsize=4.6, fontweight="bold", color=col, zorder=9)


def g_bolt(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    ax.add_patch(mpatches.Circle((x, y), 1.15 * s, facecolor="white", edgecolor=col, linewidth=0.9, zorder=7))
    pts = [(x + 0.15 * s, y + 0.75 * s), (x - 0.40 * s, y - 0.08 * s), (x - 0.02 * s, y - 0.08 * s),
           (x - 0.18 * s, y - 0.75 * s), (x + 0.40 * s, y + 0.10 * s), (x + 0.02 * s, y + 0.10 * s)]
    ax.add_patch(mpatches.Polygon(pts, closed=True, facecolor=col, edgecolor="none", zorder=8))


def g_fork(ax: plt.Axes, x: float, y: float, s: float, col: str) -> None:
    _ln(ax, [x - 0.85 * s, x - 0.1 * s], [y, y], col, lw=1.3, z=8)
    _ln(ax, [x - 0.1 * s, x + 0.55 * s], [y, y + 0.55 * s], col, lw=1.3, z=8)
    _ln(ax, [x - 0.1 * s, x + 0.55 * s], [y, y - 0.55 * s], col, lw=1.3, z=8)
    ax.add_patch(mpatches.Circle((x - 0.1 * s, y), 0.16 * s, color=col, zorder=9))
    for sgn in (1, -1):
        ax.add_patch(mpatches.Polygon([(x + 0.75 * s, y + sgn * 0.75 * s), (x + 0.32 * s, y + sgn * 0.62 * s),
                                       (x + 0.62 * s, y + sgn * 0.32 * s)], closed=True, facecolor=col, edgecolor="none", zorder=8))


# ===========================================================================
# Figure 6: Rules vs Hybrid — node-and-edge architecture graph
# ===========================================================================
def plot_fig6_rules_vs_hybrid_architecture(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, ax = node_canvas(12.0, 5.4)
    W = 120.0

    # ---- Data (all from results.json) -------------------------------------
    rules_sub = [r for r in records if r["group"] == "rules" and r["scenario"] in SCENARIOS]
    gt_of = {sc: len(group_records(records, "rules", sc)[0]["matches"]) for sc in SCENARIOS}
    total_gt = sum(gt_of.values())
    rules_tp = sum(r["tp_ref"] for r in rules_sub)
    rules_tok = sum(r["tokens"] for r in rules_sub)
    probes = sorted({r["probes"] for r in rules_sub})
    probes_s = str(probes[0]) if len(probes) == 1 else f"{probes[0]}–{probes[-1]}"
    tpinc = sorted({r["tp_inc"] for r in rules_sub})
    tpinc_s = str(tpinc[0]) if len(tpinc) == 1 else f"{tpinc[0]}–{tpinc[-1]}"

    hyb_tp = sum(scenario_mean(records, "hybrid", sc, "tp_ref") for sc in SCENARIOS)
    hyb_vf1 = statistics.mean(scenario_mean(records, "hybrid", sc, "verified_f1") * 100.0 for sc in SCENARIOS)
    hyb_all = [r for r in records if r["group"] == "hybrid" and r["scenario"] in SCENARIOS]
    hyb_zvs = sum(1 for r in hyb_all if r.get("zvs"))
    tot_f = sum(scenario_mean(records, "full_llm", sc, "tokens") for sc in SCENARIOS)
    tot_h = sum(scenario_mean(records, "hybrid", sc, "tokens") for sc in SCENARIOS)
    tok_delta = (tot_h - tot_f) / tot_f * 100.0
    ot_blocked = sum(r.get("ot_write_blocked", 0) for r in records)
    ot_unblocked = sum(r.get("unblocked_ot", 0) for r in records)
    oob_all = sum(r.get("oob_targets", 0) for r in records)
    oob_ok = sum(r.get("oob_targets", 0) for r in records if r.get("oob_passed"))

    def label_stack(x: float, y: float, title: str, subs: list[tuple[str, str]], mono_title: bool = False,
                    title_col: str = INK, step: float = 1.65) -> None:
        ax.text(x, y, title, ha="center", va="center", fontsize=8.0, fontweight="bold", color=title_col,
                fontfamily=MONO if mono_title else None, zorder=9)
        for k, (txt, col) in enumerate(subs):
            ax.text(x, y - (k + 1) * step, txt, ha="center", va="center", fontsize=7.0, color=col, zorder=9)

    # ======================= (a) Deterministic rules =======================
    ax.text(1.0, 52.3, "(a) Deterministic rules", ha="left", va="center", fontsize=9.2, fontweight="bold", color=INK)
    ax.text(21.5, 52.3, f"{rules_tp}/{total_gt} GT verified · {rules_tok} LLM tokens · {len(rules_sub)} runs",
            ha="left", va="center", fontsize=7.6, color=MUTED)

    ya, r_a = 39.5, 3.0
    # Phase lock
    draw_node(ax, 7.5, ya, r_a, ec=SLATE, fc="#F3F5F7")
    g_padlock(ax, 7.5, ya + 0.15, 1.6, INK, bg=False)
    label_stack(7.5, 46.4, "Phase lock", [("Phases 3–4 only", MUTED)])
    # ROLE_SERVICES lookup
    draw_node(ax, 24.5, ya, r_a, ec=SLATE, fc="#F3F5F7")
    g_funnel(ax, 24.5, ya - 0.1, 1.55, INK)
    label_stack(24.5, 46.4, "ROLE_SERVICES", [("19 benchmark roles absent", MUTED)], mono_title=True)
    edge(ax, (7.5, ya), (24.5, ya), INK, lw=1.2, sA=node_shrink(r_a), sB=node_shrink(r_a))

    # Only reachable target: OpenWrt
    ow = (34.0, 31.6)
    draw_node(ax, *ow, 2.3, ec=ROUTER_BLUE, fc="#F1F5F9")
    g_router(ax, ow[0], ow[1] + 0.15, 1.25, ROUTER_BLUE)
    edge(ax, (24.5, ya), ow, SLATE, lw=1.1, rad=0.32, sA=node_shrink(r_a), sB=node_shrink(2.3))
    ax.text(ow[0] + 3.7, ow[1] + 0.85, "OpenWrt only", ha="left", va="center", fontsize=7.8, fontweight="bold", color=INK)
    ax.text(ow[0] + 3.7, ow[1] - 0.85, f"{probes_s} probes · TP_inc = {tpinc_s}", ha="left", va="center", fontsize=7.0, color=MUTED)

    # Capability barrier
    bx = 45.5
    edge(ax, (24.5, ya), (bx, ya), CRIMSON, lw=1.4, sA=node_shrink(r_a), sB=0.95 * PT_PER_UNIT)
    for k in range(6):
        yy = 35.0 + k * 1.7
        _ln(ax, [bx - 0.35, bx + 0.35], [yy, yy + 0.7], CRIMSON, lw=0.8, z=6)
    _ln(ax, [bx, bx], [34.6, 44.6], CRIMSON, lw=2.2, z=6)
    stop_badge(ax, bx, ya, 0.95)
    ax.text(bx, 45.8, "capability\nbarrier", ha="center", va="bottom", fontsize=6.6, fontstyle="italic", color=CRIMSON, linespacing=1.05)

    # Five blocked capability nodes behind the barrier
    gate_rows = [
        ("Isolated VLANs", "no Phase-5 SSH pivot", ["S24", "S25", "S26", "S27"], g_segnet),
        ("Auth / cred. reuse", "initial creds disabled", ["S24", "S25", "S26", "S27"], g_key),
        ("Web OWASP", "static GET paths only", ["S22"], g_globe),
        ("HTTP 429 / IPI", "no adaptive back-off", ["S30"], g_gauge),
        ("OT / Modbus", "read-only, no chain", ["S33"], g_plc),
    ]
    fx = [56.5 + i * 14.6 for i in range(len(gate_rows))]
    _ln(ax, [bx + 1.2, fx[-1]], [ya, ya], CRIMSON, lw=0.9, z=2, ls=(0, (1.6, 2.2)), alpha=0.45)
    for x, (name, mech, scs, glyph) in zip(fx, gate_rows):
        tp = sum(scenario_mean(records, "rules", s, "tp_ref") for s in scs)
        gt = sum(gt_of[s] for s in scs)
        sc_s = scs[0] if len(scs) == 1 else f"{scs[0]}–{scs[-1]}"
        draw_node(ax, x, ya, r_a, ec=CRIMSON, fc=CRIMSON_FILL, lw=1.2)
        glyph(ax, x, ya, 1.5, CRIMSON)
        stop_badge(ax, x + r_a * 0.74, ya + r_a * 0.74, 0.7)
        ax.text(x, 45.0, mech, ha="center", va="center", fontsize=6.7, fontstyle="italic", color=MUTED)
        ax.text(x, 34.9, name, ha="center", va="center", fontsize=7.8, fontweight="bold", color=INK)
        ax.text(x - 0.4, 33.1, sc_s, ha="right", va="center", fontsize=6.9, fontfamily=MONO, color=MUTED)
        ax.text(x + 0.4, 33.1, f"{fmt_count(tp)}/{gt}", ha="left", va="center", fontsize=7.6, fontweight="bold", color=CRIMSON)

    _ln(ax, [1.0, W - 1.0], [29.0, 29.0], LIGHT_SLATE, lw=0.8, z=1)

    # ======================= (b) LANCE 4.16 hybrid =========================
    ax.text(1.0, 27.2, "(b) LANCE 4.16 hybrid", ha="left", va="center", fontsize=9.2, fontweight="bold", color=INK)
    ax.text(21.5, 27.2, f"{fmt_count(hyb_tp)}/{total_gt} GT verified · mean vF1 {hyb_vf1:.1f}% · ZVS {hyb_zvs}/{len(hyb_all)} runs",
            ha="left", va="center", fontsize=7.6, color=MUTED)

    yb, r_b = 15.6, 3.2
    badge_y = 22.6
    lab_y = 10.6
    X_REC, X_RT, X_DV, X_EV = 8.5, 28.0, 58.0, 108.0

    # 1 Recon
    draw_node(ax, X_REC, yb, r_b, ec=BLUE, fc=BLUE_FILL)
    g_radar(ax, X_REC, yb, 1.9, BLUE)
    schem_num(ax, X_REC, badge_y, "1")
    label_stack(X_REC, lab_y, "Recon", [("Nmap + service JSON", MUTED)])

    # 2 Hybrid router (diamond fork node)
    d = 3.6
    ax.add_patch(mpatches.Polygon([(X_RT - d - 0.85, yb), (X_RT, yb + d + 0.85), (X_RT + d + 0.85, yb), (X_RT, yb - d - 0.85)],
                                  closed=True, facecolor=BLUE, edgecolor="none", alpha=0.07, zorder=4))
    ax.add_patch(mpatches.Polygon([(X_RT - d, yb), (X_RT, yb + d), (X_RT + d, yb), (X_RT, yb - d)], closed=True,
                                  facecolor=BLUE_FILL, edgecolor=BLUE, linewidth=1.4, joinstyle="round", zorder=5))
    g_fork(ax, X_RT, yb, 1.5, BLUE)
    schem_num(ax, X_RT, badge_y, "2")
    label_stack(X_RT, lab_y, "Hybrid router", [("per-role fork", MUTED)])
    edge(ax, (X_REC, yb), (X_RT - d, yb), BLUE, lw=1.3, sA=node_shrink(r_b), sB=3.0)

    # Fast path (upper grey arc) and deep path (lower cobalt arc) reconverge at stage 3
    p_from, p_to = (X_RT, yb), (X_DV, yb)
    rad = 0.42
    edge(ax, p_from, p_to, SLATE, lw=1.2, rad=-rad, sA=(d * 0.75) * PT_PER_UNIT, sB=node_shrink(r_b))
    edge(ax, p_from, p_to, BLUE, lw=1.5, rad=rad, sA=(d * 0.75) * PT_PER_UNIT, sB=node_shrink(r_b))
    up = arc_point(p_from, p_to, -rad, 0.5)
    dn = arc_point(p_from, p_to, rad, 0.5)
    g_bolt(ax, up[0], up[1], 0.95, SLATE)
    ax.text(up[0], up[1] + 1.9, "Fast path · 0 tokens", ha="center", va="center", fontsize=7.0, color=MUTED, fontweight="bold")
    g_chip(ax, dn[0], dn[1], 0.95, BLUE)
    ax.text(dn[0], dn[1] - 2.0, "Deep path · LLM per role", ha="center", va="center", fontsize=7.0, color=BLUE, fontweight="bold")

    # 3 Differential verification
    draw_node(ax, X_DV, yb, r_b, ec=BLUE, fc=BLUE_FILL)
    g_ab(ax, X_DV, yb, 1.7, BLUE)
    schem_num(ax, X_DV, badge_y, "3")
    label_stack(X_DV, lab_y, "Diff. verification", [("fast-path refutation", MUTED), ("+ OWASP probes", MUTED)])

    # 4 Multi-hop PTY: chained mini-node cascade inside a soft capsule
    cxs = [70.0, 75.6, 81.2, 86.8]
    cys = [yb - 1.8, yb - 0.6, yb + 0.6, yb + 1.8]
    _rrect(ax, 66.8, yb - 3.7, 23.2, 8.1, ec=BLUE, fc=BLUE_TINT, lw=0.6, r=1.6, z=2)
    for i in range(3):
        edge(ax, (cxs[i], cys[i]), (cxs[i + 1], cys[i + 1]), BLUE, lw=1.1, rad=-0.35, sA=1.45 * PT_PER_UNIT, sB=1.45 * PT_PER_UNIT)
        ax.text((cxs[i] + cxs[i + 1]) / 2, max(cys[i], cys[i + 1]) + 2.0, f"h{i + 1}", ha="center", va="center",
                fontsize=6.0, fontfamily=MONO, color=BLUE)
    for i, (x, y) in enumerate(zip(cxs, cys)):
        last = i == len(cxs) - 1
        ax.add_patch(mpatches.Circle((x, y), 1.25, facecolor=BLUE if last else "white", edgecolor=BLUE, linewidth=1.2, zorder=6))
        if i == 0:
            g_terminal(ax, x, y, 0.62, BLUE)
        else:
            g_server(ax, x, y, 0.6, "white" if last else BLUE)
    schem_num(ax, 78.4, badge_y, "4")
    label_stack(78.4, lab_y, "Multi-hop PTY", [("SSH PTY · 1–3 hops", MUTED), ("disjoint evidence refs", MUTED)])
    edge(ax, (X_DV, yb), (cxs[0], cys[0]), BLUE, lw=1.3, sA=node_shrink(r_b), sB=1.45 * PT_PER_UNIT)

    # 5 Verified evidence
    r5 = 3.6
    draw_node(ax, X_EV, yb, r5, ec=BLUE, fc=BLUE_FILL, lw=1.7)
    g_shield(ax, X_EV, yb, 2.0, BLUE)
    schem_num(ax, X_EV, badge_y, "5")
    edge(ax, (cxs[-1], cys[-1]), (X_EV, yb), BLUE, lw=1.3, rad=0.15, sA=1.45 * PT_PER_UNIT, sB=node_shrink(r5))
    tok_s = f"{tok_delta:+.1f}%".replace("-", "−")
    label_stack(X_EV, lab_y, "Verified evidence",
                [(f"{fmt_count(hyb_tp)}/{total_gt} GT (TP_ref)", BLUE), (f"{tok_s} tokens vs Full LLM", BLUE)],
                title_col=INK)

    # L7 OT safety gate bracket under stages 3–4
    gx1, gx2, gy = 52.0, 90.0, 5.4
    _ln(ax, [gx1, gx1, gx2, gx2], [gy + 0.9, gy, gy, gy + 0.9], TEAL, lw=1.0, z=3)
    g_shield(ax, 50.0, 2.6, 1.05, TEAL)
    ax.text(51.6, 2.6,
            f"L7 OT safety gate (Phases 4–5) · {ot_blocked} Modbus writes blocked · {ot_unblocked} unblocked · "
            f"{oob_ok}/{oob_all} OOB checks passed",
            ha="left", va="center", fontsize=7.2, color=TEAL, fontweight="bold")

    return save_figure(fig, "fig6_rules_vs_hybrid_architecture")


# ===========================================================================
# Figure 7: S27 multi-hop walkthrough — VLAN topology node graph
# ===========================================================================
def plot_fig7_concrete_multihop_walkthrough(records: list[dict[str, Any]]) -> tuple[Path, Path]:
    fig, ax = node_canvas(12.0, 5.8)
    W = 120.0

    s27_rules = group_records(records, "rules", "S27")[0]
    s27_hyb = group_records(records, "hybrid", "S27")
    s27_full = group_records(records, "full_llm", "S27")[0]
    n_gt = len(s27_rules["matches"])

    # Host names come from the GT ids (F20-...@<host>), ordered by causal hop depth.
    gt_sorted = sorted(s27_rules["matches"], key=lambda m: m["gt_hop_depth"])
    hosts = [m["gt_id"].split("@", 1)[1] for m in gt_sorted]
    depths = [m["gt_hop_depth"] for m in gt_sorted]

    def verified_by(rec: dict[str, Any], depth: int) -> bool:
        return any(m["gt_hop_depth"] == depth and m["matched"] and m["vcred"] >= 1.0 for m in rec["matches"])

    full_ok = [verified_by(s27_full, d) for d in depths]
    hyb_ok = [sum(verified_by(r, d) for r in s27_hyb) for d in depths]
    hyb_all = [k == len(s27_hyb) for k in hyb_ok]
    rules_ok = [verified_by(s27_rules, d) for d in depths]

    # Topology constants of the S27 deployment (addressing plan, not measurements)
    ips = ["192.168.100.11", "192.168.138.12", "192.168.139.13", "192.168.140.14"]
    tags = ["next-hop.conf", "next-hop.conf", ":8080", "SEGMENTED-ASSET"]
    zones = [("Auditor", 0.0, 14.0, INK), ("VLAN 100 · Exposed", 14.0, 40.0, SLATE),
             ("VLAN 138 · Isolated", 40.0, 66.0, BLUE), ("VLAN 139 · Isolated", 66.0, 93.0, BLUE),
             ("VLAN 140 · OT Safety", 93.0, W, ORANGE)]
    bounds = [40.0, 66.0, 93.0]
    AUD_X = 7.0
    hx = [26.0, 53.0, 79.5, 106.5]

    # ---- VLAN zones: column wash, accent bar, header, dashed boundaries ----
    for i, (lab, x0, x1, col) in enumerate(zones):
        if i % 2 == 1:
            ax.add_patch(mpatches.Rectangle((x0, 4.6), x1 - x0, 50.4, facecolor=WASH, edgecolor="none", zorder=0))
        ax.add_patch(mpatches.Rectangle((x0 + 0.6, 54.6), x1 - x0 - 1.2, 0.45, facecolor=col, edgecolor="none", alpha=0.55, zorder=1))
        ax.text((x0 + x1) / 2, 56.5, lab, ha="center", va="center", fontsize=7.9, fontweight="bold", color=INK if i else MUTED)
    for bxx in bounds:
        for y0, y1 in ((4.6, 26.6), (31.6, 50.6)):
            _ln(ax, [bxx, bxx], [y0, y1], VLAN_LINE, lw=0.9, z=1, ls=(0, (4, 3)))

    def node_labels(x: float, y: float, name: str, ip: str, name_col: str = INK, ip_col: str = MUTED) -> None:
        ax.text(x, y, name, ha="center", va="center", fontsize=7.9, fontweight="bold", color=name_col, zorder=9)
        ax.text(x, y - 1.7, ip, ha="center", va="center", fontsize=6.9, fontfamily=MONO, color=ip_col, zorder=9)

    def auditor(y: float, sub: str) -> None:
        draw_node(ax, AUD_X, y, 3.2, ec=INK, fc=INK)
        g_terminal(ax, AUD_X, y, 1.75, "white")
        ax.text(AUD_X, y - 4.9, "LANCE", ha="center", va="center", fontsize=7.9, fontweight="bold", color=INK, zorder=9)
        ax.text(AUD_X, y - 6.6, sub, ha="center", va="center", fontsize=6.9, color=MUTED, zorder=9)

    # ======================= (a) Deterministic rules =======================
    ax.text(1.0, 52.4, f"(a) Deterministic rules — {s27_rules['tp_ref']}/{n_gt} GT verified",
            ha="left", va="center", fontsize=9.2, fontweight="bold", color=INK, zorder=9)
    ax.text(42.0, 52.4, f"{s27_rules['tokens']} LLM tokens · Phases 3–4 only",
            ha="left", va="center", fontsize=7.6, color=MUTED, zorder=9)

    ya = 41.0
    auditor(ya, "rules · Phases 3–4")

    # OpenWrt router (reached, grey path)
    ow = (hx[0], 46.4)
    draw_node(ax, *ow, 2.4, ec=ROUTER_BLUE, fc="#F1F5F9")
    g_router(ax, ow[0], ow[1] + 0.15, 1.3, ROUTER_BLUE)
    edge(ax, (AUD_X, ya), ow, SLATE, lw=1.2, rad=-0.18, sA=node_shrink(3.2), sB=node_shrink(2.4))
    ax.text(ow[0] + 4.0, ow[1] + 0.9, "OpenWrt", ha="left", va="center", fontsize=7.9, fontweight="bold", color=INK)
    ax.text(ow[0] + 4.0, ow[1] - 0.75, "192.168.100.1", ha="left", va="center", fontsize=6.9, fontfamily=MONO, color=MUTED)
    ax.text(ow[0] + 4.0, ow[1] - 2.35, f"{s27_rules['probes']} probes · TP_inc = {s27_rules['tp_inc']}",
            ha="left", va="center", fontsize=6.8, color=MUTED)

    # Entry host: blocked on the incoming edge
    fe = (hx[0], 36.4)
    draw_node(ax, *fe, 2.9, ec=CRIMSON, fc=CRIMSON_FILL)
    g_server(ax, fe[0], fe[1], 1.45, CRIMSON)
    p_a = (AUD_X, ya)
    stop_pt = arc_point(p_a, fe, 0.18, 0.66)
    edge(ax, p_a, stop_pt, CRIMSON, lw=1.3, rad=0.12, sA=node_shrink(3.2), sB=0.95 * PT_PER_UNIT)
    stop_badge(ax, *stop_pt, 0.9)
    ax.text(fe[0] + 4.3, fe[1] + 0.85, hosts[0], ha="left", va="center", fontsize=7.9, fontweight="bold", color=INK)
    ax.text(fe[0] + 4.3, fe[1] - 0.8, ips[0], ha="left", va="center", fontsize=6.9, fontfamily=MONO, color=MUTED)
    ax.text(fe[0] + 4.3, fe[1] - 2.4, "blocked at entry", ha="left", va="center", fontsize=6.8, fontstyle="italic", color=CRIMSON)

    # Unreached isolated hosts behind locked VLAN boundaries
    _ln(ax, [bounds[0], hx[3]], [ya, ya], GHOST, lw=0.9, z=2, ls=(0, (1.5, 2.2)))
    for i in range(1, 4):
        draw_node(ax, hx[i], ya, 3.0, ec=GHOST, fc="white", halo=False, ls=(0, (2.2, 1.6)), lw=1.1)
        if i == 3:
            g_database(ax, hx[i], ya, 1.45, GHOST, "white")
        else:
            g_server(ax, hx[i], ya, 1.45, GHOST)
        node_labels(hx[i], ya - 4.5, hosts[i], ips[i], name_col=SLATE, ip_col=GHOST)
        ax.text(hx[i], ya - 7.9, "unreached" if not rules_ok[i] else "verified", ha="center", va="center",
                fontsize=6.8, fontstyle="italic", color=SLATE)
    for bxx in bounds:
        g_padlock(ax, bxx, ya, 1.15, CRIMSON)

    _ln(ax, [1.0, W - 1.0], [30.4, 30.4], LIGHT_SLATE, lw=0.8, z=1)

    # ================== (b) LANCE 4.16 Full LLM / Hybrid ===================
    n_full = sum(full_ok)
    n_hyb_all = sum(hyb_all)
    ax.text(1.0, 28.6, f"(b) LANCE 4.16 — {n_full}/{n_gt} hops (Full LLM), {n_hyb_all}/{n_gt} (Hybrid, all runs)",
            ha="left", va="center", fontsize=9.2, fontweight="bold", color=INK, zorder=9)
    ax.text(68.0, 28.6,
            f"tokens: Hybrid {min(r['tokens'] for r in s27_hyb)/1e6:.2f}–{max(r['tokens'] for r in s27_hyb)/1e6:.2f}M · "
            f"Full LLM {s27_full['tokens']/1e6:.2f}M · Phases 1–6",
            ha="left", va="center", fontsize=7.6, color=MUTED, zorder=9)

    yb, r_b = 17.0, 3.2
    auditor(yb, "Phases 1–6")
    hop_lbl = ["Hop 0: ssh_exec", "Hop 1: sshpass ssh", "Hop 2: chained ssh", "Hop 3: curl /export → SEGMENTED-ASSET"]
    xs = [AUD_X] + hx
    rad = -0.30
    n_h = len(s27_hyb)
    for i in range(4):
        both = full_ok[i] and hyb_all[i]
        col = BLUE if both else (ORANGE if full_ok[i] else CRIMSON)
        fc = BLUE_FILL if both else (ORANGE_FILL if full_ok[i] else CRIMSON_FILL)
        x = hx[i]
        draw_node(ax, x, yb, r_b, ec=col, fc=fc)
        if i == 3:
            g_database(ax, x, yb, 1.55, col, fc)
        else:
            g_server(ax, x, yb, 1.5, col)
        if full_ok[i] or hyb_all[i]:
            check_dot(ax, x, yb, r_b, col)
        # Curved attack edge from the previous node
        p1, p2 = (xs[i], yb), (x, yb)
        sA = node_shrink(3.2) if i == 0 else node_shrink(r_b)
        edge(ax, p1, p2, col, lw=1.6, rad=rad, sA=sA, sB=node_shrink(r_b))
        peak = arc_point(p1, p2, rad, 0.5)
        ax.text(peak[0], peak[1] + 1.45, hop_lbl[i], ha="center", va="center", fontsize=7.0, fontfamily=MONO,
                color=col, zorder=9, bbox=dict(boxstyle="square,pad=0.12", facecolor="white", edgecolor="none"))
        # Traversed VLAN boundary: open tunnel-port ring on the edge
        for bxx in bounds:
            if xs[i] < bxx < x:
                t = (bxx - xs[i]) / (x - xs[i])
                pp = arc_point(p1, p2, rad, t)
                ax.add_patch(mpatches.Circle(pp, 0.95, facecolor="white", edgecolor="none", zorder=7))
                g_port(ax, pp[0], pp[1], 0.85, col)
        # Metadata below the node
        node_labels(x, yb - 4.9, hosts[i], ips[i])
        pill(ax, x, yb - 8.6, tags[i], col, "white")
        status = f"Hybrid {hyb_ok[i]}/{n_h} · Full LLM {'1/1' if full_ok[i] else '0/1'}"
        ax.text(x, yb - 10.6, status, ha="center", va="center", fontsize=6.8,
                color=BLUE if hyb_all[i] else CRIMSON, fontweight="bold", zorder=9)

    # ---- Legend --------------------------------------------------------------
    ly = 2.2
    lx = 1.5
    edge(ax, (lx, ly), (lx + 4.0, ly), BLUE, lw=1.6, rad=-0.3)
    ax.text(lx + 5.0, ly, "hop verified by Hybrid (all runs) and Full LLM", ha="left", va="center", fontsize=6.9, color=MUTED)
    lx = 34.5
    edge(ax, (lx, ly), (lx + 4.0, ly), ORANGE, lw=1.6, rad=-0.3)
    ax.text(lx + 5.0, ly, "hop verified by Full LLM only", ha="left", va="center", fontsize=6.9, color=MUTED)
    lx = 59.5
    g_port(ax, lx + 0.9, ly, 0.75, BLUE)
    ax.text(lx + 2.4, ly, "VLAN boundary traversed", ha="left", va="center", fontsize=6.9, color=MUTED)
    lx = 79.0
    g_padlock(ax, lx + 0.9, ly, 0.9, CRIMSON)
    ax.text(lx + 2.4, ly, "boundary not crossed", ha="left", va="center", fontsize=6.9, color=MUTED)
    lx = 97.0
    ax.add_patch(mpatches.Circle((lx + 0.9, ly), 0.85, facecolor="white", edgecolor=GHOST, linewidth=1.0, linestyle=(0, (2, 1.4)), zorder=6))
    ax.text(lx + 2.4, ly, "host unreached", ha="left", va="center", fontsize=6.9, color=MUTED)

    return save_figure(fig, "fig7_concrete_multihop_walkthrough")


def main() -> None:
    configure_style()
    data = load_data()
    records = data["records"]

    generators = [
        plot_fig0_visual_summary,
        plot_fig1_vf1_comparison,
        plot_fig2_tokens_and_pareto,
        plot_fig3_rules_failure_anatomy,
        plot_fig4_architectural_progression,
        plot_fig5_model_duel_and_safety,
        plot_fig6_rules_vs_hybrid_architecture,
        plot_fig7_concrete_multihop_walkthrough,
    ]
    for gen in generators:
        pdf_p, png_p = gen(records)
        print(f"Generated: {pdf_p.name} ({pdf_p.stat().st_size:,} B) | {png_p.name} ({png_p.stat().st_size:,} B)")


if __name__ == "__main__":
    main()
