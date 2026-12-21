"""Finite-panel identities, archived evidence, and optional offline recomputation."""
import json
import math
import os
from collections import defaultdict
from itertools import product
from pathlib import Path

import pytest

from scripts.analysis import paired_rank_sensitivity as study


def _states(n):
    for state in product("RFX", repeat=n):  # resolved, flagged, other
        yield {"resolved": {i for i, s in enumerate(state) if s == "R"},
               "no_generation": {i for i, s in enumerate(state) if s == "F"},
               "no_logs": set()}


@pytest.mark.parametrize("n", range(1, 6))
def test_exact_marginal_condition(n):
    """For every realizable set of margins, check both directions by enumeration."""
    outcomes = defaultdict(set)
    for a, b in product(_states(n), repeat=2):
        ra, rb = len(a["resolved"]), len(b["resolved"])
        if ra <= rb:
            continue
        ma, mb = len(a["no_generation"]), len(b["no_generation"])
        retained = study.contrast(a, b, n, ("no_generation", "no_logs"))
        outcomes[ra, rb, ma, mb].add(retained is not None and study.direction(retained) == 1)
    assert outcomes
    for (ra, rb, ma, mb), choices in outcomes.items():
        assert study.preserved(ra - rb, mb) == (choices == {True})


def test_undefined_coverage_and_initial_ties_are_separate():
    cases = list(_states(1))
    result = study.compare(dict(enumerate(cases)), 1)
    assert result["policies"]["shared"] == {"initial_tie": 1, "same": 1, "undefined": 1}
    assert result["policies"]["logs"] == {"initial_tie": 1, "same": 2}


@pytest.mark.parametrize("labels", [
    (["a", "a"], [], []), (["a"], ["a"], []), (["a"], [], ["a"]), ([], [], ["b"])
])
def test_reject_ambiguous_or_foreign_task_ids(labels):
    with pytest.raises(ValueError):
        study.admissible(dict(zip(("resolved", "no_generation", "no_logs"), labels)), {"a"})
    assert study.admissible({"resolved": []}, {"a"}) is None


def test_replay_archives_and_synthetic_calibration():
    saved = json.loads((study.STUDY / "results.json").read_text())
    assert study.lance() == saved["native"]
    assert study.calibration() == saved["synthetic"]
    assert saved["synthetic"]["accepted_loss_counts"] == [0]
    assert .95**58 > .05 > .95**59
    rows = saved["native"]["by_loss"]
    assert sum(row["masks"] for row in rows) == 63
    assert sum(row.get("strict_reversal", 0) for row in rows) == 5
    assert all(not row.get("ahead_paired") for row in rows)


def test_published_panel_accounting():
    ext = json.loads((study.STUDY / "results.json").read_text())["external"]
    for split in ("lite", "verified"):
        panel = ext[split]
        assert panel["size"] == len(set(panel["included"]))
        assert len(panel["flips"]) == panel["policies"]["shared"]["flip"]
        assert set(panel["screen"]["preserved"]) == {"same"}
        for row in panel["policies"].values():
            assert sum(row.values()) == math.comb(panel["size"], 2)
        for key in ("screen", "by_gap"):
            counts = panel["policies"]["shared"]
            for label in ("same", "flip", "new_tie", "undefined"):
                assert sum(r.get(label, 0) for r in panel[key].values()) == counts.get(label, 0)
    for _, _, before, after in ext["verified"]["flips"] + ext["lite"]["flips"]:
        assert study.direction(before) * study.direction(after) == -1


@pytest.mark.skipif("SWE_RESULTS_DIR" not in os.environ, reason="external archive not supplied")
def test_public_archives_offline():
    assert study.report(Path(os.environ["SWE_RESULTS_DIR"])) == json.loads(
        (study.STUDY / "results.json").read_text()
    )
