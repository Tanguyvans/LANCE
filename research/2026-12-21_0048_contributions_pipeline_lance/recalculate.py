"""Relecture descriptive de deux archives. Aucun appel au pipeline ou au réseau."""
from pathlib import Path
import json
import re
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
DEV = ROOT / "2026-12-15-lance416-comparative-evaluation/data/results.json"
COLD = ROOT / "2026-12-15_2048_blind_split_s34_s37/README.md"
records = json.loads(DEV.read_text())["records"]
assert len({r["run_id"] for r in records}) == len(records)
for native in (False, True):
    print("Development", "4.16 labels only" if native else "rescored cohort")
    rows = []
    for case in sorted({r["scenario"] for r in records if r["group"] == "full_llm"}):
        groups = [[r for r in records if r["group"] == arm and r["scenario"] == case
                   and (not native or r["label"].endswith("(4.16)"))]
                  for arm in ("full_llm", "hybrid")]
        if not all(groups):
            print("excluded", case)
            continue
        f, h, ft, ht = [mean(r[key] for r in group)
                        for key in ("verified_f1", "tokens") for group in groups]
        rows.append((f, h, ft, ht))
        print(case, *(len(g) for g in groups), f, h, round((1-ht/ft)*100, 2))
    assert len(rows) == (6 if native else 7)
    f, h, ft, ht = zip(*rows)
    print("Full, Hybrid, gap (pp), saving (%)", mean(f), mean(h),
          round(100*(mean(h)-mean(f)), 3), round(100*(1-sum(ht)/sum(ft)), 3))

waves = COLD.read_text().split("### Vague 4A", 1)[1].split("### Synthèse comparative", 1)[0]
def parse_wave(section):
    rows = {}
    for line in section.splitlines():
        match = re.match(r"^\| \*\*`(S3[4-7])`", line)
        if match:
            assert match[1] not in rows
            rows[match[1]] = line.split("|")[3:-1]
    assert set(rows) == {"S34", "S35", "S36", "S37"}
    return rows

a, b = map(parse_wave, waves.split("### Vague 4B"))
scores = {}
for case in a:
    scores[case] = [float(re.search(r"([0-9.]+) %", col)[1]) for col in a[case]+b[case]]
    assert len(scores[case]) == 5
    print(case, "Rules, Nmap, ReAct, Hybrid, Full", scores[case])
for omit in [None, *a]:
    selected = [s for c, s in scores.items() if c != omit]
    print("Omit", omit, "H-R, H-F (pp)",
          *(round(mean(s[3]-s[i] for s in selected), 3) for i in (0, 4)))
react = sum(float(re.search(r"([0-9.]+)k", a[c][2])[1]) for c in a)/1000
hybrid = sum(float(re.search(r"([0-9.]+)M", b[c][0])[1]) for c in b)
print("Hybrid / ReAct tokens (M)", hybrid, react, round(hybrid/react, 2))
for arm, cells in (("Rules", [a[c][0] for c in a]), ("Hybrid", [b[c][0] for c in b])):
    print(arm, "verified FP", sum(int(re.search(r"(\d+) FP", cell)[1]) for cell in cells))
