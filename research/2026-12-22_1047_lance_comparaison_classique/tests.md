# Contrôles de comparaison du 22 décembre 2026

[Note](README.md) · [Protocole prospectif](protocole.md)

Depuis la racine du dépôt, sur la base `43cacee`, Python 3.11.9, pytest 9.0.2. Les deux cahiers sont versionnés dans ce dépôt. Extraire leurs tests dans un dossier temporaire permet de reprendre la grille précédente sans la modifier. Aucun appel de modèle, d’équipement ou de service réseau. Les tests de format caractérisent cette révision. Si le comportement évolue, examiner les assertions avant de les actualiser.

```sh
d=research/2026-12-22_1047_lance_comparaison_classique
prev=research/2026-12-22_1031_lance_preuves_budget
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$prev/tests.md" | sed '1d;$d' > "$out/grid.py"
sed -n '/^```python$/,/^```$/p' "$d/tests.md" | sed '1d;$d' > "$out/test_fair.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$out/test_fair.py" "$out/grid.py" tests/test_report_semantics_boundary.py tests/test_single_evaluation_policy.py
```

## Les comparaisons vérifiées

- **Archive.** Relire les [vagues 4A et 4B](../2026-12-15_2048_blind_split_s34_s37/README.md#L47-L63), garder chaque scénario une fois. Les valeurs publiées sont arrondies. Rechercher un nombre entier de vrais positifs permettant de reconstruire chaque vF1 *si* le FP publié désignait le même ensemble que le F1 final. Aucun champ TP de forme x/y n’est interprété. L’absence de compte FP reste explicite.
- **Format.** Une pièce fictive « salle A, instant T, 20 °C » possède une référence constante. Faire varier la casse et les espaces du statut. Comparer le drapeau d’admissibilité du [chargeur](../../src/benchmark/evaluator.py#L1958-L2017) et la présence dans l’[export OSCAL](../../src/agent/reporting/compliance_bundle.py#L340-L382), puis appliquer aux deux le même nettoyage syntaxique. Un statut inattendu, un niveau insuffisant et un lien absent vers le dossier précédent servent de témoins. Le test ne calcule aucun score d’audit.
- **Plafond.** Les [deux pièces du pilote](../2026-12-22_1031_lance_preuves_budget/tests.md) sont toutes ouvertes. Pour chaque dossier, énumérer toutes les réponses fermes et tous les sous-ensembles de citations. Contrôler si une réponse justifiable existe et si la règle la trouve. Ce plafond concerne la définition du jeu.
- **Attribution.** Sur six dossiers fictifs pour le renvoi et quatre pour le filtre, les vecteurs C et L sont des indicateurs de décision correcte et citée, saisis à la main. Le calcul vérifie la décomposition entre gain et régression, l’espérance sous renvoi aléatoire et le cas où le filtre seul crée un écart. Aucun de ces vecteurs ne représente un résultat expérimental sur un lecteur.

```python
import json
import re
from collections import Counter
from fractions import Fraction
from itertools import combinations
from pathlib import Path
from statistics import mean

import pytest

import grid
from src.benchmark.evaluator import _load_llm_findings
from src.agent.reporting.compliance_bundle import export_compliance_bundle


def wave(text):
    rows = {}
    for line in text.splitlines():
        match = re.match(r"^\| \*\*`(S3[4-7])`", line)
        if match:
            name = match[1]
            assert name not in rows
            parts = line.split("|")
            rows[name] = (int(parts[2]), parts[3:-1])
    assert set(rows) == {"S34", "S35", "S36", "S37"}
    return rows


def test_cold_comparison():
    archive = Path("research/2026-12-15_2048_blind_split_s34_s37/README.md")
    text = archive.read_text().split("### Vague 4A", 1)[1].split("### Synthèse comparative", 1)[0]
    a, b = map(wave, text.split("### Vague 4B"))
    methods = ["Rules", "Nmap", "ReAct", "Hybrid", "Full"]
    diff, incompatible, missing = {}, [], []
    counts = Counter()
    for case in sorted(a):
        gt, first = a[case]
        assert gt == b[case][0] and len(first) == 3 and len(b[case][1]) == 2
        scores = {}
        for arm, col in zip(methods, first + b[case][1]):
            score = Fraction(re.search(r"([0-9.]+) %", col)[1])
            scores[arm] = score
            field = re.search(r"(\d+) FP", col)
            if field is None:
                missing.append((case, arm))
                continue
            fp = int(field[1])
            counts[arm] += fp
            possible = [round(100 * round(2*t/(t+fp+gt), 3), 1) for t in range(gt+1)]
            if float(score) not in possible:
                incompatible.append((case, arm))
                print("different counts?", case, arm, float(score), fp, possible)
        diff[case] = scores["Hybrid"] - scores["Rules"]
    assert missing == [(s, "Nmap") for s in sorted(a)]
    assert counts == {"Rules": 9, "Hybrid": 10, "ReAct": 5, "Full": 14}
    assert incompatible == [("S34", "Hybrid"), ("S35", "Full")]
    assert mean(diff.values()) == Fraction(51, 8)
    assert mean(v for k,v in diff.items() if k != "S34") == Fraction(-31, 30)
    print("FP totals", counts, "Hybrid minus Rules (pp)", diff)


def observe(folder, status, level=2, linked=True):
    folder.mkdir()
    finding = {"id": "DEMO-1", "type": "synthetic_measurement"}
    tests = [{"vuln_id": finding["id"], "type": finding["type"], "status": status,
              "evidence_level": level, "evidence_refs": ["r1"],
              "evidence": "Room A at time T measures 20 C", "service": "fixture"}]
    ledger = {"phase": 4, "execution_origin": "runner", "tool": "fixture",
              "evidence_ref": "r1", "result": {"ok": True, "reading": "A,T,20 C"}}
    (folder / "03_vuln_analysis.json").write_text(json.dumps({
        "vulnerabilities": [finding] if linked else []}))
    (folder / "04_exploitation.json").write_text(json.dumps({"tests": tests}))
    (folder / "tool_calls.jsonl").write_text(json.dumps(ledger) + "\n")
    loaded = _load_llm_findings(folder)
    files = export_compliance_bundle(folder)
    result = json.loads(files["oscal"].read_text())["assessment-results"]["results"][0]
    return (any(x.get("_report_eligible") for x in loaded), len(result["findings"]))


@pytest.fixture
def offline(tmp_path, monkeypatch):
    for suffix in ("", "_FILE"):
        monkeypatch.delenv("LANCE_ATTESTATION_PRIVATE_KEY" + suffix, raising=False)
    return tmp_path


@pytest.mark.parametrize("s,expected", [
    ("CONFIRMED", True), ("confirmed", True), (" confirmed ", False)
])
def test_spelling(offline, s, expected):
    raw = observe(offline/"raw", s)
    clean = observe(offline/"clean", s.strip().upper())
    print("spelling", repr(s), raw, clean)
    assert raw == (expected, 1)
    assert clean == (True, 1)


@pytest.mark.parametrize("s,level,linked", [
    ("unknown", 2, True), (" confirmed ", 1, True), (" confirmed ", 2, False)
])
def test_normalization_does_not_create_admission(offline, s, level, linked):
    assert not observe(offline/"clean", s.strip().upper(), level, linked)[0]


def test_room_for_improvement():
    counts = Counter()
    for key, ref, opened, answer, cited, status in grid.audit(grid.STATES):
        outcomes = [
            grid.score(label, refs, opened, ref) == "justified"
            for label in ("+", "-")
            for n in range(len(opened)+1)
            for refs in combinations(opened, n)
        ]
        assert len(outcomes) == 8
        possible = any(outcomes)
        counts[possible, status] += 1
        assert possible == (status == "justified"), key
    assert counts == {(True, "justified"): 20, (False, "abstain"): 12}
    print("full-file ceiling", counts)


def change(c, l, routed):
    assert len(c) == len(l) and len(c) > 0
    assert len(set(routed)) == len(routed)
    delta = [l[i]-c[i] for i in routed]
    return delta.count(1), delta.count(-1), Fraction(sum(delta), len(c))


def test_routing_accounting():
    c, l = (0, 0, 1, 1, 1, 0), (1, 1, 0, 1, 1, 0)
    n, k = len(c), 3
    assert change(c, l, (0, 1, 2)) == (2, 1, Fraction(1, 6))
    random_gain = mean(change(c, l, r)[2] for r in combinations(range(n), k))
    assert random_gain == Fraction(k, n)*change(c, l, range(n))[2] == Fraction(1, 12)
    assert change(c, c, range(n))[2] == 0


def test_filter_interaction():
    # Equal raw totals, different losses when a common filter checks formatting.
    c, l = (1, 1, 0, 1), (1, 0, 1, 1)
    c_final, l_final = (1, 0, 0, 1), (1, 0, 1, 1)
    raw = change(c, l, range(4))[2]
    final = change(c_final, l_final, range(4))[2]
    interaction = change(l, l_final, range(4))[2] - change(c, c_final, range(4))[2]
    assert raw == 0 and final == interaction == Fraction(1, 4)
```
