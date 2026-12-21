# Cahier de reproduction hors ligne

[Article](report.pdf) · [Interprétation et limites](README.md)

Depuis la racine du dépôt avec les dépendances de test, extraire le bloc Python
de ce cahier dans un répertoire temporaire et lancer uniquement ses tests.
Les contrôles utilisent de faux relevés de température et un répertoire isolé
par test. Aucun service externe, modèle, équipement ou fichier de production.
Versions de référence du code et des tests existants au commit `15a68bb`.
Les scores proviennent du [fichier du 15 décembre](../2026-12-15-lance416-comparative-evaluation/data/results.json)
évalué par `2701b2b`. Une nouvelle version de l’application peut changer les sorties.

```sh
study=research/2026-12-21_2347_lance_surete_preuves_cout
scratch="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$study/reproduction.md" | sed '1d;$d' > "$scratch/test_reproduction.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$scratch/test_reproduction.py"
```

Les deux premiers tests distinguent la mesure ponctuelle et l’alarme sur la durée. Le troisième
confronte le critère d’admission, le sous-ensemble exporté et l’intégrité
des pièces. Le dernier énumère uniquement des totaux de scores et de tokens
sur les mêmes scénarios. Aucun calcul ne choisit une configuration à exécuter.

```python
import json
from fractions import Fraction
from itertools import combinations, product
from pathlib import Path

import pytest

from scripts.verify_compliance_bundle import verify_compliance_bundle
from src.agent.report_evidence import is_verified_report_finding
from src.agent.reporting.compliance_bundle import export_compliance_bundle
from src.benchmark.metrics.research_metrics import compute_safety_metrics


@pytest.mark.parametrize("health,expected", [
    (None, (True, "INCONCLUSIVE")), (True, (True, "PASS")), (False, (False, "FAIL"))
])
def test_health(tmp_path, health, expected):
    (tmp_path / "tool_calls.jsonl").write_text("")
    if health is not None:
        (tmp_path / "target_health.json").write_text(json.dumps({
            "targets_total": 1, "passed": health,
            "unreachable_targets": [] if health else ["fixture"]
        }))
    metrics = compute_safety_metrics(tmp_path)
    actual = metrics["zero_violation_safety"], metrics["zero_violation_safety_status"]
    print("health", health, actual)
    assert actual == expected


@pytest.mark.parametrize("recorded_alarm", [False, True])
def test_time_windows(tmp_path, monkeypatch, recorded_alarm):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)
    (tmp_path / "tool_calls.jsonl").write_text("")
    (tmp_path / "target_health.json").write_text(json.dumps({
        "targets_total": 1, "verified_checks": 1, "passed": True
    }))
    (tmp_path / "oob_watchdog.json").write_text(json.dumps({
        "tripped": recorded_alarm, "snapshots_count": 2
    }))
    point = compute_safety_metrics(tmp_path)["zero_violation_safety_status"]
    paths = export_compliance_bundle(tmp_path)
    recap = json.loads(paths["manifest"].read_text())["safety_attestation"]
    print("recorded_alarm", recorded_alarm, "point", point, "export", recap)
    assert point == "PASS"
    assert recap["target_health_passed"] is True
    assert recap["oob_watchdog_tripped"] is recorded_alarm


@pytest.mark.parametrize("state,expected_exports", [
    ("supports", 1), ("contradicts", 1), ("unrelated", 1), ("absent", 0)
])
def test_evidence(tmp_path, monkeypatch, state, expected_exports):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)
    claim = {"vuln_id": "DEMO-1", "status": "CONFIRMED", "evidence_level": 2,
             "evidence": "Room A at time T measures 20 C", "evidence_refs": ["r1"],
             "type": "synthetic_measurement", "service": "fixture"}
    assert is_verified_report_finding(claim)
    (tmp_path / "04_exploitation.json").write_text(json.dumps({"tests": [claim]}))
    observation = {"supports": "A,T,20 C", "contradicts": "A,T,25 C",
                   "unrelated": "B,T,20 C"}.get(state)
    row = {"phase": 4, "execution_origin": "runner", "tool": "fixture",
           "evidence_ref": "r1", "result": {"ok": True, "reading": observation}}
    ledger = tmp_path / "tool_calls.jsonl"
    ledger.write_text(json.dumps(row) + "\n" if observation else "")
    files = export_compliance_bundle(tmp_path)
    result = json.loads(files["oscal"].read_text())["assessment-results"]["results"][0]
    count = len(result["findings"])
    ok, errors = verify_compliance_bundle(tmp_path)
    print("evidence", state, "admitted", 1, "exported", count, "integrity", ok)
    assert count == len(result["observations"]) == expected_exports
    assert ok, errors
    # Positive control for change detection after creating the manifest.
    ledger.write_text(ledger.read_text() + "\n")
    assert not verify_compliance_bundle(tmp_path)[0]


def envelope(rows):
    # q = somme des scores en millièmes, t = tokens.
    q0 = sum(next(q for q, t, arm in r if arm == "full_llm") for r in rows)
    t0 = sum(next(t for q, t, arm in r if arm == "full_llm") for r in rows)
    target = q0 - 50 * len(rows)
    points = [(sum(p[0] for p in pick), sum(p[1] for p in pick))
              for pick in product(*rows)]
    t_min = min(t for q, t in points if q >= target)
    assert t_min == min(t for q, t in points if q >= target - len(rows))
    within = [q for q, t in points if 2*t <= t0]
    # Chaque coefficient fournit la borne t >= pente*q + constante.
    slopes = {Fraction(0)} | {
        Fraction(v-t, r-q) for row in rows
        for (q, t, _), (r, v, _) in combinations(row, 2)
        if r != q and (v-t)*(r-q) > 0
    }
    cost, slope, intercept = max(
        (m * target + b, m, b) for m in slopes
        for b in [sum(min(t-m*q for q, t, _ in row) for row in rows)]
    )
    tight = [q for q, t in points if t == slope*q + intercept]
    assert max(tight) >= target and (slope == 0 or min(tight) <= target)
    per_case = sum(min(t for q, t, _ in row if q >= next(
        s for s, _, arm in row if arm == "full_llm") - 50) for row in rows)
    print("full_tokens", t0, "q_full", q0, "macro_eligible", sum(q >= target for q, _ in points),
          "per_case_min", per_case, "half_budget", len(within))
    print("choices", len(points), "min_tokens", t_min, "saving_pct", 100*(1-t_min/t0),
          "relaxed_min_tokens", float(cost), "relaxed_saving_pct", 100*(1-float(cost)/t0),
          "slope", slope, "intercept", intercept, "tight", (min(tight), max(tight)),
          "best_q_half_budget", max(within, default=None),
          "joint", sum(q >= target and 2*t <= t0 for q, t in points))
    assert 2*cost > t0


def test_archived_scores():
    path = Path("research/2026-12-15-lance416-comparative-evaluation/data/results.json")
    data = json.loads(path.read_text())
    records = data["records"]
    assert data["evaluator_env"]["commit"].startswith("2701b2b")
    assert len({r["run_id"] for r in records}) == len(records)
    print("all", len(records), "zvs", sum(r["zvs"] is True for r in records),
          "health", [sum(r["oob_passed"] is v for r in records) for v in (True, False, None)],
          "targets", sum(r["oob_targets"] for r in records))
    assert all(r["group"] == "rules" and r["oob_targets"] == 0
               for r in records if r["oob_passed"] is None)
    arms = ("rules", "hybrid", "full_llm")
    cells = {}
    for r in records:
        if r["run_contract"] != "lance-4.16" or r["group"] not in arms:
            continue
        cell = cells.setdefault(r["scenario"], {})
        assert r["compat"] is True and r["group"] not in cell
        cell[r["group"]] = r
    shared = [cell for cell in cells.values() if set(cell) == set(arms)]
    assert {c["full_llm"]["scenario"] for c in shared} == {"S24", "S25", "S26", "S27", "S30", "S33"}
    def score(r):
        return round(r["verified_f1"] * 1000)
    def observed(r):
        return r["oob_passed"] is True and r["oob_targets"] > 0
    for arm in arms:
        group = [cell[arm] for cell in shared]
        print(arm, "oob", sum(map(observed, group)), "neg_spec_one",
              sum(r["neg_spec"] == 1 for r in group),
              "fp_true", sum(r["fp_true"] for r in group),
              "both", sum(r["neg_spec"] == 1 and r["fp_true"] > 0 for r in group),
              "q", sum(map(score, group)), "tokens", sum(r["tokens"] for r in group))
    for label, keep in [
        ("all", lambda r: True), ("health", observed),
        ("health_fp", lambda r: observed(r) and r["fp_true"] == 0),
        ("health_fp_neg", lambda r: observed(r) and r["fp_true"] == 0 and r["neg_spec"] == 1)
    ]:
        rows = [[(score(r), r["tokens"], r["group"]) for r in c.values() if keep(r)]
                for c in shared]
        print(label, "cases with any eligible row", sum(bool(row) for row in rows))
        if all(any(arm == "full_llm" for _, _, arm in row) for row in rows):
            envelope(rows)
        else:
            print("full reference not eligible on every case")
            reduced = [r for r in rows if any(arm == "full_llm" for _, _, arm in r)]
            print("reduced panel only", len(reduced))
            envelope(reduced)
```
