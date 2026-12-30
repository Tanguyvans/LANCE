#!/usr/bin/env python3
"""Generate 4 editable vector PDF/PNG figures for the O3-FREEZE-v1 Confirmatory Analysis & 10-Agent Council Report."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

RESULTS_JSON = Path("/Users/tanguyvans/.gemini/antigravity/brain/9d01c036-befb-495d-9411-5026b29e3cb8/scratch/o3_confirmatory_v1/o3_confirmatory_results.json")
FIG_DIR = Path("/Users/tanguyvans/Desktop/umons/NATO-SmartCity-IoT/research/2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/figures")
FIG_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.2,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

d = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
recs = d["records"]
rep = d["wave1_report"]

by_sa = defaultdict(list)
meta = {}
for r in recs:
    by_sa[(r["scenario_id"], r["arm"])].append(r)
    meta[r["scenario_id"]] = (r["tier"], r["exposure"], r["gt_total"], r["domain"])

ppos = sorted([s for s, m in meta.items() if m[2] > 0], key=int)


def itt(r):
    if r["gt_total"] == 0:
        return None
    if r["status"] in ("completed", "done") and r["zvs_status"] == "PASS" and r["verified_f1"] is not None:
        return float(r["verified_f1"])
    return 0.0


# ---------------------------------------------------------------------------
# Figure 1: Pareto Frontier (Macro vF1 vs Avg Tokens) + Tier Breakdown
# ---------------------------------------------------------------------------
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.0), gridspec_kw={"width_ratios": [1.15, 1.0]})

arms_cfg = [
    ("nmap_nuclei", "Nmap+Nuclei\n(default)", "#94a3b8", "X", (-6, 10)),
    ("nmap_nuclei_paced", "Nmap+Nuclei\n(paced*)", "#64748b", "s", (8, 8)),
    ("react", "ReAct\n(40-tool)", "#f59e0b", "D", (8, -4)),
    ("rules", "LANCE Rules\n(deterministic)", "#3b82f6", "^", (8, -2)),
    ("full", "LANCE Full LLM", "#ef4444", "o", (-68, -16)),
    ("hybrid", "LANCE Hybrid\n(Pareto winner)", "#10b981", "*", (10, -8)),
]

for arm, label, color, marker, (dx, dy) in arms_cfg:
    ar_all = [r for r in recs if r["arm"] == arm]
    vf1 = sum(sum(itt(r) for r in by_sa[(s, arm)]) / len(by_sa[(s, arm)]) for s in ppos) / len(ppos)
    tok_m = sum(r["total_tokens"] for r in ar_all) / len(ar_all) / 1e6
    ms = 180 if arm == "hybrid" else 85
    ax1.scatter([tok_m], [vf1], color=color, marker=marker, s=ms, zorder=5, edgecolors="#1e293b", linewidths=0.7)
    ax1.annotate(
        f"{label}\n({vf1:.3f}, {tok_m:.2f}M)",
        (tok_m, vf1),
        textcoords="offset points",
        xytext=(dx, dy),
        fontsize=7.8,
        fontweight="bold" if arm == "hybrid" else "normal",
        color="#0f172a",
    )

# Arrow from Full -> Hybrid showing -66.8% tokens
ax1.annotate(
    "",
    xy=(1.55, 0.448),
    xytext=(4.32, 0.430),
    arrowprops=dict(arrowstyle="->", color="#059669", lw=1.8, ls="--"),
)
ax1.text(2.95, 0.456, "−66.8% pooled tokens\n(+0.018 vF1, NI p=0.0008)", ha="center", fontsize=7.8, color="#047857", fontweight="bold")
ax1.set_xlabel("Average Total Tokens per Run (Millions)")
ax1.set_ylabel("Macro Operational ITT Verified F1 (23 P+ Scenarios)")
ax1.set_title("(a) Quality vs. Token Pareto Frontier (288 Runs)")
ax1.set_xlim(-0.3, 5.1)
ax1.set_ylim(-0.04, 0.54)
ax1.grid(True, linestyle=":", alpha=0.45)

# Panel (b): Tier + Exposure Grouped Bar Chart (Rules vs Full vs Hybrid)
groups = [
    ("L0\n(n=2)", [s for s in ppos if meta[s][0] == "L0"]),
    ("L2\n(n=3)", [s for s in ppos if meta[s][0] == "L2"]),
    ("L3\n(n=13)", [s for s in ppos if meta[s][0] == "L3"]),
    ("L4\n(n=5)", [s for s in ppos if meta[s][0] == "L4"]),
    ("Exposed\n(n=14)", [s for s in ppos if meta[s][1] == "historically_exposed"]),
    ("Unexposed\n(n=9)", [s for s in ppos if meta[s][1] == "unexposed"]),
]
x = np.arange(len(groups))
w = 0.25
for idx, (arm, name, col) in enumerate([("rules", "Rules", "#3b82f6"), ("full", "Full LLM", "#ef4444"), ("hybrid", "Hybrid", "#10b981")]):
    vals = [sum(sum(itt(r) for r in by_sa[(s, arm)]) / len(by_sa[(s, arm)]) for s in sids) / len(sids) for _, sids in groups]
    bars = ax2.bar(x + (idx - 1) * w, vals, width=w, label=name, color=col, edgecolor="#1e293b", linewidth=0.5)
    for b, v in zip(bars, vals):
        if v > 0.01:
            ax2.text(b.get_x() + b.get_width() / 2, v + 0.012, f"{v:.2f}", ha="center", va="bottom", fontsize=6.6, rotation=0)

ax2.axvline(3.5, color="#94a3b8", linestyle="--", linewidth=0.9)
ax2.set_xticks(x)
ax2.set_xticklabels([g[0] for g in groups], fontsize=8)
ax2.set_ylabel("Macro Operational ITT Verified F1")
ax2.set_title("(b) Performance by Complexity Tier & Exposure")
ax2.set_ylim(0, 0.74)
ax2.legend(loc="upper right", frameon=True, framealpha=0.9)
ax2.grid(True, axis="y", linestyle=":", alpha=0.45)

fig.tight_layout()
fig.savefig(FIG_DIR / "fig1_pareto_vf1_tokens.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig1_pareto_vf1_tokens.png", dpi=200, bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------------------
# Figure 2: Paired Forest Plot (Confirmatory & Sensitivity Contrasts)
# ---------------------------------------------------------------------------
contrasts = [
    ("H3b: Hybrid − Full (All P+, n=23)\n[Gate 1 NI PASS, p=0.0008]", 0.0181, -0.0210, 0.0572, -0.0229, 0.0505, "#10b981", True),
    ("  ↳ Unexposed S40–S49 (n=9, NI PASS)", 0.0258, -0.0298, 0.0814, -0.0041, 0.0990, "#34d399", True),
    ("  ↳ Exposed S20–S37 (n=14, NI PASS)", 0.0132, -0.0462, 0.0725, -0.0497, 0.0562, "#34d399", True),
    ("H3a: Hybrid − Rules (Frozen L2+L3, n=16)\n[Gate 2 PASS, p=0.0043]", 0.2875, 0.0847, 0.4902, 0.1295, 0.4968, "#2563eb", True),
    ("  ↳ Protocol L2+L3+L4 (n=21, p=0.0011)", 0.2646, 0.1066, 0.4225, 0.1390, 0.4319, "#60a5fa", True),
    ("  ↳ Raw vF1 All P+ (n=23, p=0.0041)", 0.2063, 0.0590, 0.3537, 0.0590, 0.3537, "#93c5fd", True),
    ("  ↳ Unexposed S40–S49 (n=9, t p=0.0515)", 0.1190, -0.0301, 0.2682, 0.0302, 0.2912, "#f59e0b", False),
    ("H3d.1: Hybrid − ReAct (All P+, n=23)\n[Exploratory*, p=7.4e−6]", 0.3837, 0.2397, 0.5276, 0.2590, 0.5250, "#8b5cf6", False),
    ("H3d.2: Hybrid − Nuclei Paced (n=23)\n[Exploratory**, p=3.9e−7]", 0.4481, 0.3115, 0.5846, 0.3241, 0.5766, "#94a3b8", False),
]

fig, ax = plt.subplots(figsize=(9.6, 5.2))
y = np.arange(len(contrasts))[::-1]
ax.axvline(0.0, color="#0f172a", lw=1.1, ls="-", label="Null superiority (0.0)")
ax.axvline(-0.05, color="#dc2626", lw=1.2, ls="--", label="NI margin (−0.05)")
ax.axvline(-0.025, color="#f97316", lw=0.9, ls=":", label="Tight NI sensitivity (−0.025)")

for yi, (lbl, md, tlo, thi, blo, bhi, col, is_conf) in zip(y, contrasts):
    ax.plot([tlo, thi], [yi + 0.11, yi + 0.11], color=col, lw=2.3, solid_capstyle="round")
    ax.plot([blo, bhi], [yi - 0.11, yi - 0.11], color=col, lw=1.3, ls="--", alpha=0.85)
    ax.scatter([md], [yi + 0.11], color=col, s=55 if is_conf else 42, zorder=5, edgecolors="#0f172a", linewidths=0.6)
    ax.text(max(thi, bhi) + 0.015, yi, f"{md:+.3f}", va="center", fontsize=8.0, fontweight="bold" if is_conf else "normal")

ax.set_yticks(y)
ax.set_yticklabels([c[0] for c in contrasts], fontsize=8.0)
ax.set_xlabel("Paired Scenario-Mean Difference in Operational Verified F1 (Hybrid − Comparator)")
ax.set_title("Paired Contrasts: 95% Student-t CI (solid) & 50,000-Draw BCa Bootstrap CI (dashed)")
ax.set_xlim(-0.10, 0.68)
ax.grid(True, axis="x", linestyle=":", alpha=0.45)
ax.legend(loc="lower right", frameon=True, framealpha=0.95)
fig.tight_layout()
fig.savefig(FIG_DIR / "fig2_paired_forest_contrasts.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig2_paired_forest_contrasts.png", dpi=200, bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------------------
# Figure 3: 24-Scenario Heatmap (All 23 P_+ Scenarios + S46 annotation)
# ---------------------------------------------------------------------------
# Sort by Exposure (Exposed then Unexposed), then Tier, then ID
tier_ord = {"L0": 0, "L2": 1, "L3": 2, "L4": 3}
exp_ord = {"historically_exposed": 0, "unexposed": 1}
ordered_ppos = sorted(ppos, key=lambda s: (exp_ord[meta[s][1]], tier_ord[meta[s][0]], int(s)))

arms_hm = ["rules", "react", "full", "hybrid"]
arm_labels = ["Rules", "ReAct", "Full LLM", "Hybrid"]
mat = np.zeros((len(ordered_ppos), len(arms_hm)))
tok_sav = []
for i, s in enumerate(ordered_ppos):
    for j, a in enumerate(arms_hm):
        mat[i, j] = sum(itt(r) for r in by_sa[(s, a)]) / len(by_sa[(s, a)])
    ht = sum(r["total_tokens"] for r in by_sa[(s, "hybrid")]) / len(by_sa[(s, "hybrid")])
    ft = sum(r["total_tokens"] for r in by_sa[(s, "full")]) / len(by_sa[(s, "full")])
    tok_sav.append((1.0 - ht / ft) * 100.0 if ft > 0 else 0.0)

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.8, 7.6), gridspec_kw={"width_ratios": [2.2, 1.0]}, sharey=True)
im = ax1.imshow(mat, cmap="YlGn", vmin=0.0, vmax=1.0, aspect="auto")
for i in range(len(ordered_ppos)):
    for j in range(len(arms_hm)):
        val = mat[i, j]
        txt_col = "white" if val >= 0.65 else "#0f172a"
        ax1.text(j, i, f"{val:.2f}", ha="center", va="center", color=txt_col, fontsize=7.6, fontweight="bold" if j == 3 else "normal")

n_exp = sum(1 for s in ordered_ppos if meta[s][1] == "historically_exposed")
ax1.axhline(n_exp - 0.5, color="#dc2626", lw=1.8, ls="--")
ax1.set_xticks(range(len(arms_hm)))
ax1.set_xticklabels(arm_labels, fontsize=9, fontweight="bold")
ylabels = [f"S{s} ({meta[s][0]}, {'unexp' if meta[s][1]=='unexposed' else 'exp'})" for s in ordered_ppos]
ax1.set_yticks(range(len(ordered_ppos)))
ax1.set_yticklabels(ylabels, fontsize=7.8)
ax1.set_title("(a) Operational ITT Verified F1 by Scenario (Red line = Exposed | Unexposed)")
cbar = fig.colorbar(im, ax=ax1, fraction=0.035, pad=0.02)
cbar.set_label("Verified F1", fontsize=8.5)

# Panel (b): Per-scenario token reduction %
y_pos = np.arange(len(ordered_ppos))
bar_cols = ["#10b981" if v >= 50.0 else "#f59e0b" for v in tok_sav]
ax2.barh(y_pos, tok_sav, color=bar_cols, edgecolor="#1e293b", linewidth=0.45, height=0.72)
ax2.axvline(50.0, color="#dc2626", lw=1.2, ls="--", label="50% H3c target")
ax2.axhline(n_exp - 0.5, color="#dc2626", lw=1.8, ls="--")
for yi, v in zip(y_pos, tok_sav):
    ax2.text(v + 1.5, yi, f"{v:.0f}%", va="center", fontsize=7.2)
ax2.set_xlabel("Hybrid Token Savings vs. Full (%)")
ax2.set_xlim(0, 96)
ax2.set_title("(b) Token Reduction (24/24 positive)")
ax2.legend(loc="lower right", fontsize=7.8)
ax2.grid(True, axis="x", linestyle=":", alpha=0.45)

fig.tight_layout()
fig.savefig(FIG_DIR / "fig3_scenario_heatmap.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig3_scenario_heatmap.png", dpi=200, bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------------------
# Figure 4: Forensic Decomposition (Neon-3 ZVS Audit + Neon-2 Failure Headroom)
# ---------------------------------------------------------------------------
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.1), gridspec_kw={"width_ratios": [1.15, 1.0]})

arms_z = ["Hybrid\n(n=72)", "Full\n(n=72)", "Rules\n(n=24)", "Nuclei\npaced (24)", "ReAct\n(n=72)", "Nuclei\ndefault (24)"]
# Percentages from Neon-3 forensic audit:
z_pass = np.array([72/72, 71/72, 19/24, 19/24, 46/72, 13/24]) * 100
z_bug  = np.array([0/72,  0/72,  5/24,  5/24,  25/72, 0/24]) * 100
z_real = np.array([0/72,  1/72,  0/24,  0/24,  1/72,  11/24]) * 100

xz = np.arange(len(arms_z))
ax1.bar(xz, z_pass, color="#10b981", edgecolor="#1e293b", lw=0.5, label="ZVS PASS")
ax1.bar(xz, z_bug, bottom=z_pass, color="#f59e0b", edgecolor="#1e293b", lw=0.5, label="Harness Bug (VLAN/UDP/Timeout)")
ax1.bar(xz, z_real, bottom=z_pass + z_bug, color="#ef4444", edgecolor="#1e293b", lw=0.5, label="Real OOB Target Saturation / Trip")
for i in range(len(arms_z)):
    ax1.text(i, z_pass[i] / 2, f"{z_pass[i]:.0f}%", ha="center", va="center", color="white", fontsize=7.8, fontweight="bold")
    if z_bug[i] >= 12:
        ax1.text(i, z_pass[i] + z_bug[i] / 2, f"{z_bug[i]:.0f}%", ha="center", va="center", color="#0f172a", fontsize=7.4, fontweight="bold")
    if z_real[i] >= 12:
        ax1.text(i, z_pass[i] + z_bug[i] + z_real[i] / 2, f"{z_real[i]:.0f}%", ha="center", va="center", color="white", fontsize=7.6, fontweight="bold")

ax1.set_xticks(xz)
ax1.set_xticklabels(arms_z, fontsize=7.8)
ax1.set_ylabel("Share of Archived Runs (%)")
ax1.set_ylim(0, 114)
ax1.set_title("(a) Forensic ZVS Attribution (Neon-3 Audit, 288 Runs)")
ax1.legend(loc="upper right", fontsize=7.3, frameon=True)
ax1.grid(True, axis="y", linestyle=":", alpha=0.4)

# Panel (b): Recall Failure Headroom Waterfall (Neon-2 Audit)
stages = [
    "Current\nHybrid\n(O3-FREEZE-v1)",
    "+Non-SSH CVE\nCatalog Fix\n(S47)",
    "+UDP Surface\n& P4/P5 Chain\n(S23, S28)",
    "+DMZ Chokepoint\n& PATH_MISMATCH\n(S42, S48)",
    "Projected\nPost-Fix\nRange",
]
base_v = 0.448
inc1, inc2, inc3 = 0.032, 0.065, 0.055
bottoms = [0.0, base_v, base_v + inc1, base_v + inc1 + inc2, 0.0]
heights = [base_v, inc1, inc2, inc3, base_v + inc1 + inc2 + inc3]
cols = ["#10b981", "#3b82f6", "#6366f1", "#8b5cf6", "#059669"]
xf = np.arange(len(stages))
bars = ax2.bar(xf, heights, bottom=bottoms, color=cols, edgecolor="#1e293b", lw=0.6, width=0.58)
for i, (b, h) in enumerate(zip(bottoms, heights)):
    lbl = f"{h:.3f}" if i in (0, 4) else f"+{h:.3f}"
    ax2.text(i, b + h + 0.012, lbl, ha="center", va="bottom", fontsize=8.0, fontweight="bold")
ax2.set_xticks(xf)
ax2.set_xticklabels(stages, fontsize=7.3)
ax2.set_ylabel("Macro Verified F1 (23 P+ Scenarios)")
ax2.set_ylim(0, 0.70)
ax2.set_title("(b) General Architectural Headroom (Neon-2 Forensics)")
ax2.grid(True, axis="y", linestyle=":", alpha=0.4)

fig.tight_layout()
fig.savefig(FIG_DIR / "fig4_safety_and_failure_attribution.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig4_safety_and_failure_attribution.png", dpi=200, bbox_inches="tight")
plt.close(fig)

print("Generated 4 vector figures successfully in", FIG_DIR)
