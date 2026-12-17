"""Vector plates for Checkpoint 5. Units are points at report width."""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

plt.rcParams.update({"pdf.fonttype": 42, "font.family": "DejaVu Sans"})
INK, BLUE, GREEN, RED = "#182D44", "#225E91", "#006D63", "#AA2646"
GREY, LINE = "#516376", "#D2DDE5"


def plate(name, height):
    fig = plt.figure(figsize=(480/72, height/72))
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, 480), ylim=(height, 0))
    ax.set_axis_off()

    def label(x, y, string, color=INK, size=9, bold=False, align="left"):
        ax.text(x, y, string, color=color, fontsize=size, va="center", ha=align,
                weight="bold" if bold else "normal")

    def save():
        fig.savefig(Path(__file__).with_name(name+".pdf"), transparent=True,
                    metadata={"CreationDate": None})
        plt.close(fig)
    return ax, label, save


def overview():
    ax, label, save = plate("fig0_overview", 176)
    for i, (date, title, value, note, footer, color) in enumerate([
        ("08 DEC", "Hybrid prototype", "S15 / S17", "Two-step cases", "Internal comparison", GREY),
        ("15–16 DEC", "Known scenarios", "69.0%", "Hybrid on seven cases", "Full 76.0%  ·  ReAct 7.8%", BLUE),
        ("16–17 DEC", "Cold test", "25.5%", "Hybrid on S34–S37", "Full 22.6%  ·  20/20 runs", GREEN),
        ("17 DEC", "After diagnosis", "35.4%", "Same four cases", "No longer blind", RED),
    ]):
        x = i*121+2
        label(x, 12, date, color, 9, True)
        ax.plot([x, x+114], [31, 31], color=color, lw=1.3)
        ax.plot(x+3, 31, "o", color=color, ms=6)
        label(x, 54, title, INK, 9.5, True)
        label(x, 86, value, color, 19, True)
        label(x, 111, note, INK, 8.6)
        label(x, 128, footer, GREY, 8.3)
    label(2, 160, "Different scenario sets", BLUE, 9, True)
    label(244, 160, "Same cases, revised code and fixtures", RED, 9, True)
    save()


def architecture():
    ax, label, save = plate("architecture", 188)

    def node(x, y, w, title, detail, color=BLUE):
        ax.add_patch(Rectangle((x, y), w, 44, ec=color, fc=color+"09", lw=.85))
        label(x+w/2, y+14, title, color, 9.2, True, "center")
        label(x+w/2, y+30, detail, INK, 8.4, False, "center")

    def arrow(x, y, xx, yy, dashed=False):
        ax.annotate("", (xx, yy), (x, y), arrowprops=dict(
            arrowstyle="-|>", color=GREY, lw=1, ls="--" if dashed else "-",
            shrinkA=1, shrinkB=1))

    node(1, 4, 125, "Full", "Model-led review")
    node(1, 76, 125, "Adaptive Hybrid", "Rules first, then model", GREEN)
    node(158, 40, 100, "Executor", "Proposed action")
    node(280, 40, 100, "L7 firewall", "Deny unsafe calls", RED)
    node(402, 40, 77, "Lab", "Target", GREEN)
    for y in (26, 98):
        ax.plot([126, 141, 141], [y, y, 62], c=GREY, lw=1)
    arrow(141, 62, 158, 62)
    arrow(258, 62, 280, 62)
    arrow(380, 62, 402, 62)
    label(332, 24, "OT / isolated IoMT", RED, 8.6, True, "center")
    node(158, 139, 100, "Proof review", "Verify or refute")
    arrow(208, 84, 208, 139)
    label(215, 111, "Evidence", GREY, 8)
    node(327, 139, 152, "Out-of-band Watchdog", "Independent health checks", GREEN)
    arrow(440, 139, 440, 84, True)
    save()


def comparison(name, headers, rows, maximum, colors, suffix="", step=22):
    """Fixed columns keep exact labels apart even for ties."""
    ax, label, save = plate(name, 32+step*len(rows))
    positions = [342, 404, 472] if len(colors) == 3 else [382, 469]
    label(2, 11, headers[0], GREY, 8.8, True)
    for x, title, color in zip(positions, headers[1:], colors):
        label(x, 11, title, color, 8.7, True, "right")
    for i, (name, *values) in enumerate(rows):
        y = 33+i*step
        ax.axhline(y-step/2, color=LINE, lw=.5)
        label(2, y, name, INK, 8.9, True)
        xs = [120 + v/maximum*178 for v in values]
        ax.plot([120, 298], [y, y], c=LINE, lw=.65)
        ax.plot([min(xs), max(xs)], [y, y], c=GREY, lw=1.2)
        for j, (x, pos, value, color) in enumerate(zip(xs, positions, values, colors)):
            marker = ("s", "o", "D")[j]
            ax.plot(x, y, marker, ms=(7, 6.8, 3.2)[j], mec=color,
                    mfc="white" if j == 0 else color, mew=.75, zorder=3+j)
            val = f"{value:.1f}%" if suffix == "%" else f"{value:.2f}"
            label(pos, y, val, color, 9, j == 1, "right")
    save()


if __name__ == "__main__":
    overview()
    architecture()
    comparison("fig1_sota_matrix", ["Verified F1", "□ ReAct", "● Hybrid", "◆ Full"], [
        ("S22   Web", 0, 57.1, 75), ("S24   Two hops", 0, 85.7, 85.7),
        ("S25   Split horizon", 0, 85.7, 85.7), ("S26   Dual entry", 15.4, 90.9, 80),
        ("S27   Three hops", 0, 57.1, 85.7), ("S30   Rate limit", 22.2, 66.7, 80),
        ("S33   Modbus", 16.7, 40, 40), ("Macro mean", 7.8, 69, 76)
    ], 100, [GREY, GREEN, BLUE], "%")
    comparison("fig2_blind_split_s34_s37", ["Hybrid vF1", "□ Cold", "● Post-fix"], [
        ("S34   OPC UA", 28.6, 57.1), ("S35   BACnet / CoAP", 33.3, 44.4),
        ("S36   Redis / MQTT", 40, 40), ("S37   Two VLANs", 0, 0),
        ("Macro mean", 25.5, 35.4)
    ], 60, [BLUE, RED], "%")
    comparison("fig3_adaptive_hybrid_tokens", ["Million tokens", "□ Full", "● Adaptive"], [
        ("S30   429 / IPI  #2", 2.66, 1.50), ("S24   Two hops", 2.86, 1.59),
        ("S33   Modbus", 2.51, 2.09), ("S34–37   Cold mean", 2.99, 2.39)
    ], 3, [GREY, GREEN])
    ax, label, save = plate("fig4_safety_and_coverage", 126)
    for i, (title, old, new, detail) in enumerate([
        ("Scenarios", "29", "39", "37 city / industrial + 2 clinical"),
        ("Ground truth", "≈250", "318", "Reference vulnerabilities"),
        ("Negative controls", "≈72", "100", "Evaluable out of 112"),
        ("Protected protocols", "5", "10", "Grid, charging and clinical additions")
    ]):
        y = 35+25*i
        ax.axhline(y-12, c=LINE, lw=.6)
        label(2, y, title, INK, 9, True)
        label(145, y, old, GREY, 11, False, "center")
        label(185, y, "→", GREY, 12)
        label(233, y, new, GREEN, 11, True, "center")
        label(280, y, detail, INK, 9)
    for x, title in [(145, "08 DEC"), (233, "17 DEC")]:
        label(x, 10, title, GREY, 8.5, True, "center")
    save()
