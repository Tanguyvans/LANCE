"""Reproduce the December 2026 study of score availability from fixed archives.

Only normalized scores enter the calculations. No model, network or lab access.
A mask removes an existing score, never a row from the planned denominator.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from itertools import combinations
from pathlib import Path
from statistics import fmean

from src.benchmark.inference import non_inferiority_test

ROOT = Path(__file__).resolve().parents[2] / "research"
V44 = ROOT / "2026-12-12-lance44-preregistration"
V45 = ROOT / "2026-12-13-lance45-validation"
V416 = ROOT / "2026-12-15-lance416-comparative-evaluation"
Scores = dict[str, float | None]


def read_panel(rows, plan: dict[str, set[str]], contract: str) -> dict[str, Scores]:
    """Accept the two archive schemas. Distinguish an explicit failure from a missing row."""
    panel = {arm: {} for arm in plan}
    seen = set()
    for row in rows:
        arm = row.get("audit_mode", row.get("group"))
        if arm not in plan:
            continue
        scenario = row["scenario"]
        if scenario in panel[arm] or not row["run_id"] or row["run_id"] in seen:
            raise ValueError("duplicate cell or invalid run identity")
        seen.add(row["run_id"])
        score = row.get("score", row)
        if score is None and row.get("status") == "failed" and row.get("failure_cause"):
            value = None
        else:
            if not isinstance(score, dict) or row.get("status") == "failed":
                raise ValueError("ambiguous failure")
            version = score.get("metric_contract_version", score.get("run_contract"))
            compatible = score.get("evidence_contract_compatible", score.get("compat"))
            if version != contract or compatible is not True:
                raise ValueError("incompatible contract")
            value = score.get("verified_f1")
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError("invalid verified F1")
        panel[arm][scenario] = value
    if any(set(panel[arm]) != cases for arm, cases in plan.items()):
        raise ValueError("observed cells differ from archive design")
    return panel


def decision(candidate: Scores, reference: Scores) -> dict:
    """Replay the historical composite endpoint, leaving the source nulls intact."""
    if not candidate or candidate.keys() != reference.keys() or None in reference.values():
        raise ValueError("expected matched cases with a fully scored reference")
    differences = [
        (candidate[s] if candidate[s] is not None else 0.0) - reference[s]
        for s in sorted(candidate)
    ]
    return non_inferiority_test(differences, margin=0.05, seed=42, resamples=5000)


def stress(candidate: Scores, reference: Scores) -> dict:
    """Uniform enumeration is a sensitivity analysis, not a model of failure rates."""
    available = sorted(s for s, value in candidate.items() if value is not None)
    baseline = decision(candidate, reference)
    if not baseline["available"]:
        raise ValueError("too few scenarios to replay the decision")
    by_loss = []
    for k in range(len(available) + 1):
        outcomes = Counter()
        for subset in combinations(available, k):
            masked = {s: None if s in subset else value for s, value in candidate.items()}
            verdict = decision(masked, reference)
            outcomes["accepted"] += int(verdict["non_inferior"])
            outcomes["identical"] += int(verdict == baseline)
        by_loss.append(dict(lost=k, masks=math.comb(len(available), k), **outcomes))
    return {"baseline": baseline, "by_loss": by_loss}


def _lines(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def audit() -> dict:
    frozen = json.loads((V44 / "preregistration_manifest.json").read_text())
    cases = {Path(p).stem for p in frozen["frozen_trees"]["scenarios_test"]["files"]}
    early = read_panel(_lines(V44 / "test_split_results.jsonl"),
                       {"hybrid": cases, "rules": cases}, "lance-4.4")
    h, r = early["hybrid"], early["rules"]
    paired = {s: x for s, x in h.items() if x is not None}
    followup = read_panel(_lines(V45 / "results.jsonl"),
                          {"hybrid": {"S20", "S22", "S30", "S32"},
                           "rules": {"S30", "S32"}}, "lance-4.5")
    export = json.loads((V416 / "data/results.json").read_text())
    common = {"S22", "S24", "S25", "S26", "S27", "S30", "S33"}
    late = read_panel(export["records"], {"rules": common, "full_llm": common}, "lance-4.16")
    full = late["full_llm"]
    return {
        "4.4": {
            "scores": early,
            "scored_only": decision(paired, {s: r[s] for s in paired}),
            "failure_as_zero": stress(h, r),
            "means_scored_separately": [fmean(paired.values()), fmean(r.values())],
        },
        "4.5": {"scores": followup},
        "4.16": {
            "scores": late,
            "masked_full_vs_rules": stress(full, late["rules"]),
            "masked_full_vs_full": stress(full, full),
        },
    }


if __name__ == "__main__":
    print(json.dumps(audit(), indent=2, sort_keys=True))
