"""Finite-panel rank sensitivity and small-sample controls. Offline, no agent calls."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path

from scripts.analysis.audit_score_availability import V416
from src.benchmark.inference import non_inferiority_test

STUDY = Path(__file__).resolve().parents[2] / "research/2026-12-21_2331_sensibilite_classements"
ANCHOR = "20240721_amazon-q-developer-agent-20240719-dev"
FIELDS = {"no_generation", "no_logs", "resolved"}
DEMO = ("20240728_sweagent_gpt4o", "20240820_epam-ai-run-gpt-4o")


def load_exports(folder: Path) -> dict:
    panels = {"lite": {}, "verified": {}}
    for line in (STUDY / "inputs.sha256").read_text().splitlines():
        digest, name = line.split()
        split, run = Path(name).stem.split("_", 1)
        if name != Path(name).name or run in panels[split]:
            raise ValueError(f"invalid or duplicate input: {name}")
        content = (folder / name).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"changed input: {name}")
        panels[split][run] = json.loads(content)
    return panels


def admissible(row: dict, frame: set[str]) -> dict | None:
    if set(row) != FIELDS:
        return None
    ids = set()
    for values in row.values():
        if not isinstance(values, list):
            raise ValueError("expected lists of task IDs")
        for task in values:
            if task not in frame or task in ids:
                raise ValueError("unknown, duplicate or overlapping task ID")
            ids.add(task)
    return {k: set(v) for k, v in row.items()}


def contrast(a, b, n: int, remove: tuple[str, ...], *, separate=False):
    """Integer comparison, including exact ties. Keep the two denominators explicit."""
    x = set().union(*(a[key] for key in remove))
    y = set().union(*(b[key] for key in remove))
    if not separate:
        x = y = x | y
    na, nb = n - len(x), n - len(y)
    if min(na, nb) <= 0:
        return None
    left, right = a["resolved"] - x, b["resolved"] - y
    return [len(left), na, len(right), nb, len(left & right)]


def direction(counts):
    a, n, b, m, _ = counts
    return (a*m > b*n) - (a*m < b*n)


POLICIES = {
    "shared": (("no_generation", "no_logs"), False),
    "generation": (("no_generation",), False),
    "logs": (("no_logs",), False),
    "separate": (("no_generation", "no_logs"), True),
}


def preserved(lead: int, trailing_flags: int) -> bool:
    """Strict order guaranteed for every alignment with these marginal counts."""
    return lead > trailing_flags


def compare(panel, n):
    counts = {name: Counter() for name in POLICIES}
    gaps = {name: Counter() for name in ("up_to_1pp", "over_1_to_5pp", "over_5pp")}
    flips = []
    screen = {"preserved": Counter(), "review": Counter()}
    for (i, a), (j, b) in combinations(sorted(panel.items()), 2):
        baseline = contrast(a, b, n, ())
        sign = direction(baseline)
        gap = abs(baseline[0] - baseline[2]) * 100
        for name, (remove, separate) in POLICIES.items():
            after = contrast(a, b, n, remove, separate=separate)
            new = direction(after) if after is not None else None
            outcome = ("initial_tie" if not sign else "undefined" if new is None else
                       "new_tie" if not new else
                       "same" if sign == new else "flip")
            counts[name][outcome] += 1
            if name == "shared" and sign:
                band = "up_to_1pp" if gap <= n else "over_1_to_5pp" if gap <= 5*n else "over_5pp"
                gaps[band][outcome] += 1
                behind = b if sign > 0 else a
                flags = len(behind["no_generation"] | behind["no_logs"])
                group = "preserved" if preserved(abs(baseline[0] - baseline[2]), flags) else "review"
                screen[group][outcome] += 1
                if outcome == "flip":
                    flips.append([i, j, baseline, after])
    return {"size": len(panel), "policies": counts, "by_gap": gaps, "screen": screen, "flips": flips}


def external(folder: Path):
    panels, frames, results = {}, {}, {}
    for split, exports in load_exports(folder).items():
        anchor = exports[ANCHOR]
        frame = set(anchor["generated"]) | set(anchor["no_generation"])
        if len(frame) != {"lite": 300, "verified": 500}[split]:
            raise ValueError("unexpected task frame")
        frames[split] = frame
        panel = {k: v for k, row in exports.items() if (v := admissible(row, frame)) is not None}
        panels[split] = panel
        results[split] = {"files": len(exports), "tasks": len(frame),
                          "included": sorted(panel), **compare(panel, len(frame))}
    matched = panels["lite"].keys() & panels["verified"].keys()
    for split, panel in panels.items():
        results[split]["matched_names"] = compare({k: panel[k] for k in matched}, len(frames[split]))
    results["task_overlap"] = len(frames["lite"] & frames["verified"])
    a, b = [panels["verified"][k] for k in DEMO]
    results["example"] = {name: contrast(a, b, 500, fields, separate=separate)
                          for name, (fields, separate) in {**POLICIES, "all": ((), False)}.items()}
    return results


def lance():
    rows = json.loads((V416 / "data/results.json").read_text())["records"]
    pairs = {}
    for row in rows:
        arm = row["group"]
        if arm in {"hybrid", "full_llm"} and row["run_contract"] == "lance-4.16":
            cell = pairs.setdefault(row["scenario"], {})
            if arm in cell or row["compat"] is not True:
                raise ValueError("ambiguous native cell")
            cell[arm] = round(1000 * row["verified_f1"])
    cases = sorted(s for s in pairs if len(pairs[s]) == 2)
    a = {s: pairs[s]["hybrid"] for s in cases}
    b = {s: pairs[s]["full_llm"] for s in cases}
    by_loss = []
    for k in range(len(cases)):
        line = Counter()
        for lost in combinations(cases, k):
            chosen = [s for s in cases if s not in lost]
            sa, sb = sum(a[s] for s in chosen), sum(b[s] for s in chosen)
            line["masks"] += 1
            if sa*len(cases) > sum(b.values())*len(chosen):
                line["ahead_separate"] += 1
                if sa < sb:
                    line["strict_reversal"] += 1
            if sa > sb:
                line["ahead_paired"] += 1
        by_loss.append(dict(lost=k, **line))
    return {"hybrid_milli": a, "full_milli": b, "by_loss": by_loss}


def calibration():
    # A zero difference with probability 1-p, a loss of one with probability p.
    # Enumerate loss counts in ten independent families; no Monte Carlo data generation.
    accepted = []
    for losses in range(11):
        values = [-1.] * losses + [0.] * (10-losses)
        if non_inferiority_test(values, margin=.05, seed=42, resamples=5000)["non_inferior"]:
            accepted.append(losses)
    return {"accepted_loss_counts": accepted,
            "all_ties_chance": {str(p): (1-p)**10 for p in (.05, .06)},
            "all_ties_e": (1/.95)**10,
            "first_n": math.ceil(math.log(.05)/math.log(.95))}


def report(folder: Path):
    return {"external": external(folder), "native": lance(), "synthetic": calibration()}


if __name__ == "__main__":
    print(json.dumps(report(Path(sys.argv[1])), indent=2, sort_keys=True))
