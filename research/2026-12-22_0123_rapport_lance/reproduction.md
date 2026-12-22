# Vérifier le rapport à partir des archives LANCE

Depuis la racine du dépôt avec les dépendances de test. Python 3.11.9, pytest 9.0.2.
Le test ci-dessous vérifie les chiffres du rapport sur les exports 4.4 et 4.16 du 12 et du 15 décembre 2026. Il énumère les sous-ensembles sur des scores déjà calculés. Aucun accès aux équipements, aux modèles ou au réseau. Code de référence à `4635bfa`.

```sh
d=research/2026-12-22_0123_rapport_lance
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$d/reproduction.md" | sed '1d;$d' > "$out/test_report.py"
old=research/2026-12-21_2347_lance_surete_preuves_cout
sed -n '/^```python$/,/^```$/p' "$old/reproduction.md" | sed '1d;$d' > "$out/test_controls.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$out/test_report.py" "$out/test_controls.py" tests/test_score_availability_study.py
```

Le [cahier antérieur](../2026-12-21_2347_lance_surete_preuves_cout/reproduction.md) fournit les contrôles de santé et d’export, puis la comparaison par recombinaison. Le calcul du présent rapport garde les méthodes fixes et retire les mêmes dossiers des deux côtés. L’unité de qualité est le millième de vF1 stocké. Les seuils sont testés en entiers avant tout arrondi. Les frais réels des dossiers écartés ne disparaissent pas. L’économie calculée après retrait décrit uniquement le sous-ensemble.

```python
import json
from itertools import combinations
from fractions import Fraction
from scripts.analysis.audit_score_availability import V44, V416, read_panel


def test_recorded_availability():
    manifest = json.loads((V44 / "preregistration_manifest.json").read_text())
    files = manifest["frozen_trees"]["scenarios_test"]["files"]
    from pathlib import Path
    cases = {Path(p).stem for p in files}
    data = [json.loads(x) for x in (V44 / "test_split_results.jsonl").read_text().splitlines() if x]
    panel = read_panel(data, {"hybrid": cases, "rules": cases}, "lance-4.4")
    h, r = panel["hybrid"], panel["rules"]
    paired = {s for s in cases if h[s] is not None}
    assert None not in r.values() and (len(paired), len(cases)) == (5, 10)
    assert sum(x == 0 for x in h.values()) == 3
    assert all(r[s] == 0 for s in cases - paired)
    for name, a, b in [("available", paired, cases), ("common", paired, paired),
                       ("failure_as_zero", cases, cases)]:
        x = sum((h[i] or 0) for i in a) / len(a)
        y = sum(r[i] for i in b) / len(b)
        print(name, round(100*x, 3), round(100*y, 3), round(100*(x-y), 3))


def test_matched_deletions():
    export = json.loads((V416 / "data/results.json").read_text())
    assert export["evaluator_env"]["commit"].startswith("2701b2b")
    arms = ("hybrid", "full_llm", "rules")
    rows = {a: {} for a in arms}
    seen = set()
    for r in export["records"]:
        arm, s = r["group"], r["scenario"]
        if arm not in arms or r["run_contract"] != "lance-4.16":
            continue
        assert r["compat"] is True and s not in rows[arm]
        assert r["run_id"] and r["run_id"] not in seen
        seen.add(r["run_id"])
        rows[arm][s] = r
    shared = set.intersection(*(set(xs) for xs in rows.values()))
    assert shared == {"S24", "S25", "S26", "S27", "S30", "S33"}
    assert set(rows["hybrid"]) == shared
    assert set(rows["full_llm"]) == set(rows["rules"]) == shared | {"S22"}
    gaps, tokens = {}, {}
    for s in sorted(shared):
        h, f, r = (rows[a][s] for a in arms)
        assert r["oob_passed"] is None and r["oob_targets"] == 0
        assert all(v["oob_passed"] is True and v["oob_targets"] > 0 for v in (h, f))
        scores = [Fraction(str(v["verified_f1"])) * 1000 for v in (h, f)]
        assert all(x.denominator == 1 for x in scores)
        gaps[s] = int(scores[0] - scores[1])
        tokens[s] = h["tokens"], f["tokens"]
        print(s, "change_pp", gaps[s]/10, "saving_pct", 100*(1-h["tokens"]/f["tokens"]))
    print("totals", *(sum(x[i] for x in tokens.values()) for i in (0,1)))
    for arm in ("hybrid","full_llm"):
        print(arm, "mean_vF1_pct", sum(rows[arm][s]["verified_f1"] for s in shared)*100/len(shared))
    order = sorted(gaps.values())
    n = len(order)
    for k in range(n):
        values = []
        passing = []
        for keep in combinations(sorted(shared), n-k):
            delta = sum(gaps[s] for s in keep)
            h, f = (sum(tokens[s][j] for s in keep) for j in (0, 1))
            assert f > 0
            values.append((delta, Fraction(f-h, f)))
            if delta >= -50 * (n-k):
                passing.append(sorted(shared - set(keep)))
        lo, hi = min(x for x, _ in values), max(x for x, _ in values)
        assert (lo, hi) == (sum(order[:n-k]), sum(order[k:]))
        margin = sum(x >= -50*(n-k) for x, _ in values)
        cost = sum(2*y >= 1 for _, y in values)
        assert not cost
        assert margin == [0, 0, 1, 4, 6, 3][k]
        if k == 2:
            print("omitted for margin", passing)
            assert passing == [["S27", "S30"]]
        print("removed", k, "subsets", len(values), "gap_pp", lo/(10*(n-k)), hi/(10*(n-k)),
              "quality_ok", margin, "budget_ok", cost, "saving_pct",
              float(100*min(y for _, y in values)), float(100*max(y for _, y in values)))
    for s in sorted(shared):
        change = sum(gaps.values()) - gaps[s]
        print("omit_one", s, "mean_gap_pp", change/50)
    assert min(-x for x in order if x < 0) > 50
```

Pour compiler le rapport, lancer `latexmk -pdf report.tex` dans le dossier du rapport. Les données de la figure TikZ correspondent aux colonnes `gap_pp` et `quality_ok`. Ne pas ajouter le retrait des six dossiers aux moyennes, car il ne resterait aucun dénominateur.
