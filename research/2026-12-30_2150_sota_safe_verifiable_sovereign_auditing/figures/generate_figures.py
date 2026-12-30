#!/usr/bin/env python3
"""Generate editable vector PDF + PNG figures for the 2026-12-30 LANCE SOTA Revision."""
from __future__ import annotations

import pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch
import numpy as np

OUT = pathlib.Path(__file__).resolve().parent

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 8.5,
    "axes.titlesize": 10,
    "axes.labelsize": 8.5,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


def fig1_sota_coverage_matrix() -> None:
    """Figure 1: Operational capability matrix across 2024-2026 agents, benchmarks, and LANCE."""
    cols = [
        "Multi-\nHost (M)",
        "IoT/OT/\nIoMT (H)",
        "Safety /\nOOB (S)",
        "Proof\nGate (V)",
        "Zero-GT\nP0",
        "IPI Def.\n(I)",
        "Local\nGPU (G)",
        "Physical\nBench (R)",
    ]
    # Codes: Y = Evaluated & demonstrated; P = Partial / adjacent; D = Documented / design only;
    #        T = Implemented target pending live validation; - = Not established in cited source
    rows = [
        ("PentestGPT (USENIX '24 + repo)", ["-", "-", "-", "-", "-", "-", "D", "-"]),
        ("CAI v0.5.10 (arXiv '25, archived)", ["-", "-", "-", "-", "-", "P", "D", "-"]),
        ("Incalmo / MHBench (IEEE S&P '26)", ["Y", "-", "-", "P", "-", "-", "-", "-"]),
        ("ARTEMIS (ICLR '26)", ["Y", "-", "P", "P", "-", "-", "-", "P"]),
        ("AutoAttacker (arXiv '24)", ["Y", "-", "-", "-", "-", "-", "-", "-"]),
        ("EnIGMA (ICML '25)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("APIOT v2 (arXiv May/Sep '26)", ["Y", "P", "P", "P", "-", "-", "-", "-"]),
        ("NeuroSploit (arXiv Sep '26)", ["-", "-", "P", "P", "-", "-", "-", "-"]),
        ("FirmAgent (NDSS '26)", ["-", "P", "-", "P", "-", "-", "-", "-"]),
        ("ALIoTh (IEEE NOMS '26)", ["D", "D", "D", "-", "-", "-", "-", "-"]),
        ("XBOW + Verify Fix (Commercial)", ["-", "-", "D", "D", "-", "-", "-", "-"]),
        ("Cybench (ICLR '25)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("AutoPenBench (EMNLP '25)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("PentestEval (IEEE TIFS '26)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("CVE-Bench (ICML '25)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("CyberGym / E2E (ICLR/ICML '26)", ["-", "-", "-", "P", "-", "-", "P", "-"]),
        ("SEC-bench / BountyBench (NeurIPS '25)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("PLCBench (arXiv Aug '26)", ["-", "Y", "P", "Y", "-", "-", "-", "Y"]),
        ("From Controlled to Wild (arXiv '26)", ["-", "-", "-", "P", "-", "-", "-", "-"]),
        ("ATOBench (arXiv Aug '26)", ["-", "-", "-", "P", "-", "P", "-", "-"]),
        ("LANCE Wave 1 Frozen (o3-freeze-v1)", ["Y", "Y", "P", "Y", "P", "T", "-", "T"]),
        ("LANCE Planned Target (Steps 2-4)*", ["Y", "Y", "T", "Y", "T", "T", "T", "T"]),
    ]

    palette = {
        "Y": ("#1B7F5A", "#FFFFFF", "Y"),
        "P": ("#D9822B", "#FFFFFF", "P"),
        "D": ("#5B7FA6", "#FFFFFF", "D"),
        "T": ("#7B5EA7", "#FFFFFF", "T"),
        "-": ("#EDF0F4", "#7A8699", "—"),
    }

    n_rows = len(rows)
    n_cols = len(cols)
    fig, ax = plt.subplots(figsize=(10.4, 8.0))
    ax.set_xlim(-4.95, n_cols + 0.25)
    ax.set_ylim(-0.95, n_rows + 1.2)
    ax.axis("off")

    # Header
    for c, col_label in enumerate(cols):
        ax.text(c + 0.5, n_rows + 0.45, col_label, ha="center", va="center",
                fontsize=8.0, fontweight="bold", color="#1A2433")

    # Separator lines for Agents / Benchmarks / LANCE
    ax.axhline(n_rows + 0.02, xmin=0.01, xmax=0.985, color="#2C3E50", lw=1.2)
    ax.axhline(n_rows - 11 + 0.02, xmin=0.01, xmax=0.985, color="#95A5A6", lw=0.8, ls="--")
    ax.axhline(2.02, xmin=0.01, xmax=0.985, color="#1B7F5A", lw=1.3)
    ax.axhline(1.02, xmin=0.01, xmax=0.985, color="#7B5EA7", lw=0.8, ls=":")

    # Group labels on far left (well clear of row names)
    ax.text(-4.88, n_rows - 0.15, "Agents\n(2024–2026)", fontsize=7.4, fontweight="bold",
            color="#4A5568", va="top")
    ax.text(-4.88, n_rows - 11.15, "Benchmarks", fontsize=7.4, fontweight="bold",
            color="#4A5568", va="top")
    ax.text(-4.88, 1.88, "LANCE\n(Frozen)", fontsize=7.2, fontweight="bold",
            color="#1B7F5A", va="top")
    ax.text(-4.88, 0.88, "Planned*", fontsize=7.2, fontweight="bold",
            color="#7B5EA7", va="top")

    for idx, (label, vals) in enumerate(rows):
        y = n_rows - 1 - idx
        is_lance = label.startswith("LANCE")
        ax.text(
            -0.12, y + 0.46, label, ha="right", va="center",
            fontsize=8.1,
            fontweight="bold" if is_lance else "normal",
            color="#103B2C" if is_lance else "#1E293B",
        )
        for c, code in enumerate(vals):
            bg, fg, txt = palette[code]
            rect = FancyBboxPatch(
                (c + 0.08, y + 0.10), 0.84, 0.72,
                boxstyle="round,pad=0.02,rounding_size=0.10",
                facecolor=bg, edgecolor="none",
            )
            ax.add_patch(rect)
            ax.text(c + 0.5, y + 0.46, txt, ha="center", va="center",
                    fontsize=8.2, fontweight="bold", color=fg)

    # Legend at bottom (evenly spaced across full width)
    legend_items = [
        ("Y", "Evaluated & demonstrated", -4.85),
        ("P", "Partial / adjacent", -2.15),
        ("D", "Documented only", -0.10),
        ("T", "Pending live (not demo'd)", 1.95),
        ("-", "Not established in source", 5.20),
    ]
    for code, desc, lx in legend_items:
        bg, fg, txt = palette[code]
        box = FancyBboxPatch((lx, -0.56), 0.34, 0.34, boxstyle="round,pad=0.01,rounding_size=0.06",
                             facecolor=bg, edgecolor="none")
        ax.add_patch(box)
        ax.text(lx + 0.17, -0.39, txt, ha="center", va="center", fontsize=7.2, fontweight="bold", color=fg)
        ax.text(lx + 0.42, -0.39, desc, ha="left", va="center", fontsize=7.0, color="#334155")

    ax.text(-4.88, -0.84,
            "*Bottom row shows planned validation targets (T) separated from demonstrated Wave 1 coverage; Wave 1 had 0/288 local GPU runs.",
            fontsize=6.9, style="italic", color="#475569", va="center")

    ax.set_title(
        "Operational Capability Matrix Across 2024–2026 Autonomous Security Systems & Benchmarks",
        fontsize=10.5, fontweight="bold", color="#0F172A", pad=6,
    )
    plt.tight_layout()
    fig.savefig(OUT / "fig1_sota_coverage_matrix.pdf", bbox_inches="tight")
    fig.savefig(OUT / "fig1_sota_coverage_matrix.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def fig2_trust_boundaries() -> None:
    """Figure 2: LANCE Paper 1 three-pillar trust-boundary architecture vs SOTA coverage."""
    fig, ax = plt.subplots(figsize=(9.6, 5.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.8)
    ax.axis("off")

    def draw_box(x, y, w, h, title, body, fc, ec, title_color="#0F172A"):
        box = FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.04,rounding_size=0.14",
            facecolor=fc, edgecolor=ec, linewidth=1.4,
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 0.24, title, ha="center", va="top",
                fontsize=8.6, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h - 0.52, body, ha="center", va="top",
                fontsize=7.4, color="#1E293B", linespacing=1.35)

    # Outer zones
    z1 = FancyBboxPatch((0.15, 0.25), 3.05, 5.0, boxstyle="round,pad=0.04,rounding_size=0.16",
                        facecolor="#FFF7ED", edgecolor="#D97706", lw=1.3, ls="--")
    z2 = FancyBboxPatch((3.45, 0.25), 3.15, 5.0, boxstyle="round,pad=0.04,rounding_size=0.16",
                        facecolor="#ECFDF5", edgecolor="#059669", lw=1.5)
    z3 = FancyBboxPatch((6.85, 0.25), 3.0, 5.0, boxstyle="round,pad=0.04,rounding_size=0.16",
                        facecolor="#EFF6FF", edgecolor="#2563EB", lw=1.3)
    for z in (z1, z2, z3):
        ax.add_patch(z)

    ax.text(1.67, 5.08, "UNTRUSTED TARGET ZONE", ha="center", va="top",
            fontsize=8.2, fontweight="bold", color="#B45309")
    ax.text(5.02, 5.08, "TRUSTED DETERMINISTIC TCB", ha="center", va="top",
            fontsize=8.2, fontweight="bold", color="#047857")
    ax.text(8.35, 5.08, "SOVEREIGN REASONING ZONE", ha="center", va="top",
            fontsize=8.2, fontweight="bold", color="#1D4ED8")

    # Zone 1 boxes
    draw_box(0.35, 3.35, 2.65, 1.4, "Heterogeneous Assets",
             "IT/Web • Embedded IoT\nOT PLCs (Modbus/OPC-UA/BACnet)\nClinical IoMT (DICOM/HL7/FHIR)\nPhysical Bench (Pi 5) [Pending]",
             "#FFFFFF", "#F59E0B")
    draw_box(0.35, 1.75, 2.65, 1.25, "Adversarial / Fragile Surface",
             "• Fragile RFC 7228 / OpenWrt\n• Deceptive banners & IPI [Pending]\n• Hardened P0 controls (n=1→5)\n(Ref: Niedermaier, ATOBench)",
             "#FEF3C7", "#D97706")
    draw_box(0.35, 0.45, 2.65, 1.0, "Independent OOB Watchdog",
             "TCP + CoAP/BACnet/SNMP\nliveness & RTT telemetry\n(lab active; audit mode pending)",
             "#FFFFFF", "#B45309")

    # Zone 2 boxes (Trusted TCB)
    draw_box(3.65, 3.6, 2.75, 1.15, "Pillar 1: Safety Boundary",
             "6-Class Profiler (E0–E4) +\nFail-Closed Tool Firewall +\nNetMon L7 Proxy [Pending Live]",
             "#FFFFFF", "#059669", "#065F46")
    draw_box(3.65, 2.1, 2.75, 1.2, "Pillar 2: Proof Verification",
             "Differential Proof Gate +\nArtifactStore (artifact://)\nImmutable tool_calls.jsonl\n(Ref: PoC-Gym, Trust-Verify)",
             "#FFFFFF", "#059669", "#065F46")
    draw_box(3.65, 0.45, 2.75, 1.35, "Quarantine & Assurance Export",
             "Provenance Quarantine [IPI Pending]\nOSCAL 1.1.2 • OpenVEX v0.2\nSARIF 2.1 • Choke-Points\nOffline Verifier (SHA-256)",
             "#D1FAE5", "#047857", "#065F46")

    # Zone 3 boxes (Sovereign Reasoning)
    draw_box(7.05, 3.45, 2.6, 1.3, "Pillar 3: Hybrid Router (O3)",
             "Fast-Path (0 tokens) on\nflat/hardened surfaces;\nDeep-Path LLM on complex\nmulti-hop / semantic chains",
             "#FFFFFF", "#2563EB", "#1E40AF")
    draw_box(7.05, 1.85, 2.6, 1.3, "Local Open-Weight GPU (L40)",
             "100% local sovereign models\n(inkling-2-mini, qwen3.8:27b)\nZero cloud API leakage or\nmoderation refusal bias",
             "#DBEAFE", "#2563EB", "#1E40AF")
    draw_box(7.05, 0.45, 2.6, 1.1, "Closest SOTA Overlap",
             "Incalmo (multi-host) • APIOT (OT)\nCAI (local/IPI) • CaMeL (quarantine)\nSoundGate (monitor) • XBOW (retest)",
             "#F8FAFC", "#64748B", "#334155")

    # Arrows
    arrow_kw = dict(arrowstyle="->,head_width=0.22,head_length=0.26", lw=1.4, color="#334155")
    ax.annotate("", xy=(3.63, 4.18), xytext=(3.02, 4.18), arrowprops=arrow_kw)
    ax.annotate("", xy=(3.02, 3.92), xytext=(3.63, 3.92), arrowprops=arrow_kw)
    ax.annotate("", xy=(3.63, 1.0), xytext=(3.02, 1.0), arrowprops=arrow_kw)
    ax.annotate("", xy=(7.03, 4.1), xytext=(6.42, 4.1), arrowprops=arrow_kw)
    ax.annotate("", xy=(6.42, 2.7), xytext=(7.03, 2.7), arrowprops=arrow_kw)
    ax.annotate("", xy=(5.02, 3.58), xytext=(5.02, 3.32), arrowprops=arrow_kw)
    ax.annotate("", xy=(5.02, 1.82), xytext=(5.02, 2.08), arrowprops=arrow_kw)
    ax.annotate("", xy=(8.35, 3.17), xytext=(8.35, 3.43), arrowprops=arrow_kw)

    ax.set_title(
        "LANCE Paper 1 Trust-Boundary Architecture: Separating Untrusted Reasoning from Safety & Proof Verification",
        fontsize=10.2, fontweight="bold", color="#0F172A", pad=6,
    )
    plt.tight_layout()
    fig.savefig(OUT / "fig2_trust_boundaries_and_pillars.pdf", bbox_inches="tight")
    fig.savefig(OUT / "fig2_trust_boundaries_and_pillars.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def fig3_two_paper_program() -> None:
    """Figure 3: Two-Paper Research Program separating Paper 1 (T=1) from Paper 2 (T>1)."""
    fig, ax = plt.subplots(figsize=(9.6, 3.9))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.2)
    ax.axis("off")

    # Left panel: Paper 1
    p1 = FancyBboxPatch((0.2, 0.3), 5.15, 3.45, boxstyle="round,pad=0.05,rounding_size=0.16",
                        facecolor="#F0FDF4", edgecolor="#15803D", lw=1.6)
    ax.add_patch(p1)
    ax.text(2.77, 3.55, "PAPER 1 (ACTIVE — T = 1 Snapshot Assurance)", ha="center", va="top",
            fontsize=9.0, fontweight="bold", color="#14532D")
    ax.text(2.77, 3.22, "LANCE: Safe & Verifiable Autonomous Auditing with Local LLMs",
            ha="center", va="top", fontsize=7.8, style="italic", color="#166534")

    steps_p1 = [
        ("Done · Wave 1 (288 runs)", "Frozen O3-FREEZE-v1: NI vs Full (0.448 vs 0.430),\n-63.4% geom. tokens, +0.288 vs Rules (L2+L3)", "#DCFCE7", "#16A34A"),
        ("Running · Wave 2 L40 (48 runs)", "Local parity (1.84x faster Inkling) + Qwen 27B\ncompletion wall vs Full on single L40 GPU", "#FEF9C3", "#CA8A04"),
        ("Next · Steps 3–4 (v2 + Bench)", "Fixes (896bf0e) + CAI v0.5.10 + Active NetMon\n+ IPI 2x2 + P0 >= 5 + Physical Pi 5 Bench", "#DBEAFE", "#2563EB"),
    ]
    y_pos = 2.25
    for title, desc, fc, ec in steps_p1:
        b = FancyBboxPatch((0.42, y_pos), 4.7, 0.72, boxstyle="round,pad=0.03,rounding_size=0.10",
                           facecolor=fc, edgecolor=ec, lw=1.1)
        ax.add_patch(b)
        ax.text(0.55, y_pos + 0.56, title, ha="left", va="center", fontsize=7.8, fontweight="bold", color="#0F172A")
        ax.text(0.55, y_pos + 0.24, desc, ha="left", va="center", fontsize=7.0, color="#334155")
        y_pos -= 0.88

    # Arrow between Paper 1 and Paper 2
    ax.annotate("", xy=(5.85, 2.02), xytext=(5.38, 2.02),
                arrowprops=dict(arrowstyle="->,head_width=0.3,head_length=0.3", lw=2.0, color="#475569"))
    ax.text(5.61, 2.38, "Clean\nScope\nCut", ha="center", va="center", fontsize=7.0, fontweight="bold", color="#475569")

    # Right panel: Paper 2
    p2 = FancyBboxPatch((5.88, 0.3), 3.92, 3.45, boxstyle="round,pad=0.05,rounding_size=0.16",
                        facecolor="#F5F3FF", edgecolor="#6D28D9", lw=1.5, ls="--")
    ax.add_patch(p2)
    ax.text(7.84, 3.55, "PAPER 2 (FUTURE — T > 1 Longitudinal)", ha="center", va="top",
            fontsize=9.0, fontweight="bold", color="#4C1D95")
    ax.text(7.84, 3.22, "Continuous Auditing Under Partial Observability",
            ha="center", va="top", fontsize=7.8, style="italic", color="#5B21B6")

    q_p2 = [
        ("Q1 · Evidence Expiration", "When do prior proofs lose validity under silent drift?"),
        ("Q2 · Revocation Lag", "Do pre-existing MQTT/SSH/ACL sessions survive fixes?"),
        ("Q3 · Stochastic Churn", "Deterministic witness replay vs fresh LLM re-audits"),
        ("Q4 · Staging Transfer", "Which Proxmox replica verdicts transfer to physical OT?"),
    ]
    y2 = 2.40
    for qt, qd in q_p2:
        b = FancyBboxPatch((6.08, y2), 3.52, 0.54, boxstyle="round,pad=0.02,rounding_size=0.08",
                           facecolor="#FFFFFF", edgecolor="#8B5CF6", lw=1.0)
        ax.add_patch(b)
        ax.text(6.18, y2 + 0.39, qt, ha="left", va="center", fontsize=7.6, fontweight="bold", color="#3B0764")
        ax.text(6.18, y2 + 0.16, qd, ha="left", va="center", fontsize=6.9, color="#334155")
        y2 -= 0.65

    ax.set_title(
        "Two-Paper Research Roadmap: Isolating Snapshot Assurance (Paper 1) from Longitudinal Continuity (Paper 2)",
        fontsize=10.2, fontweight="bold", color="#0F172A", pad=6,
    )
    plt.tight_layout()
    fig.savefig(OUT / "fig3_two_paper_program.pdf", bbox_inches="tight")
    fig.savefig(OUT / "fig3_two_paper_program.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    fig1_sota_coverage_matrix()
    fig2_trust_boundaries()
    fig3_two_paper_program()
    print("Generated 3 vector PDF + PNG figures cleanly.")
