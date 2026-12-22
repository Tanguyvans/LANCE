# Pilote hors ligne du 22 décembre 2026

[Note de travail](README.md) · [Plan de validation](protocole.md)

Depuis la racine du dépôt. Python 3.11.9, pytest 9.0.2, base LANCE `90b0f4c`. Ces tests unitaires ne dépendent ni du moteur d’audit ni d’un modèle. Le cahier fournit les entrées, la référence et toutes les règles de lecture. Les résultats décrivent ces règles fictives.

```sh
d=research/2026-12-22_1031_lance_preuves_budget
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$d/tests.md" | sed '1d;$d' > "$out/test_budget.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$out/test_budget.py"
```

## Corpus et correction

Deux questions fictives à l’instant 100 s, chacune déclinée selon les deux sources A et B. Le thermomètre de la salle indique-t-il plus de 24 °C ? Le compteur de la ligne dépasse-t-il 100 cycles ? Chaque source peut répondre oui (+), non (−, valeur exactement au seuil), manquer (M), ou fournir une pièce irrecevable (X). X désigne une mesure vieille de 6 s pour la salle et un autre équipement pour la ligne. L’âge admissible va de 0 à 5 s inclus. Les seuils sont conventionnels. La grille équilibre délibérément les types de cas.

**Référence explicite** établie sur les deux pièces, avec A en ligne et B en colonne. Une seule pièce recevable suffit, sauf contradiction. C désigne le conflit et I l’insuffisance. La référence est fixée par les auteurs du test, sans annotation tierce. Les deux exemples utilisent la même grille.

| A / B | + | − | M | X |
| --- | --- | --- | --- | --- |
| + | + | C | + | + |
| − | C | − | − | − |
| M | + | − | I | I |
| X | + | − | I | I |

La règle voit la pièce A et peut demander B. Elle ignore la référence, l’identifiant du cas et le contenu de B avant sa demande. Chaque requête compte, même si la pièce manque. Une décision doit citer une pièce consultée qui la soutient et rester défendable au vu du dossier complet. Un conflit non consulté invalide donc la décision au sens du protocole. Une abstention (?) est distincte du motif réel C ou I. Aucun état physique caché n’est simulé.

```python
from collections import Counter
from itertools import product
from fractions import Fraction
from math import comb

import pytest

STATES = "+-MX"
KEY = ("+C++", "C---", "+-II", "+-II")
CLAIMS = (("room", 24), ("line", 100))


def record(asset, limit, state):
    if state == "M":
        return None
    other = state == "X" and asset == "line"
    old = state == "X" and asset == "room"
    return ("other" if other else asset, 94 if old else 95, limit + int(state != "-"))


def classify(asset, limit, observation):
    if observation is None:
        return "M"
    name, timestamp, value = observation
    if name != asset or not 0 <= 100 - timestamp <= 5:
        return "X"
    return "+" if value > limit else "-"


def review(asset, limit, request, triggers):
    first = classify(asset, limit, request("A"))
    seen = {"A": first}
    if first in triggers:
        seen["B"] = classify(asset, limit, request("B"))
    votes = {v for v in seen.values() if v in "+-"}
    if len(votes) != 1:
        return "?", ()
    decision = votes.pop()
    return decision, tuple(k for k, v in seen.items() if v == decision)


def score(decision, cited, opened, reference):
    if decision == "?":
        assert not cited
        return "abstain"
    valid = (decision in ("+", "-") and decision == reference and cited
             and all(opened.get(k) == decision for k in cited))
    return "justified" if valid else "unsupported"


def audit(triggers):
    for asset, limit in CLAIMS:
        for i, j in product(range(4), repeat=2):
            pair = dict(A=STATES[i], B=STATES[j])
            opened = {}

            def request(source):
                assert source not in opened
                opened[source] = pair[source]
                return record(asset, limit, pair[source])

            decision, cited = review(asset, limit, request, triggers)
            reference = KEY[i][j]
            result = score(decision, cited, opened, reference)
            yield (asset, i, j), reference, opened, decision, cited, result


def totals(triggers):
    rows = list(audit(triggers))
    assert len({r[0] for r in rows}) == len(rows) == 32
    counts = Counter(r[-1] for r in rows)
    costs = sum(len(r[2]) for r in rows)
    missing = sum(v == "M" for r in rows for v in r[2].values())
    return costs, counts["justified"], counts["unsupported"], counts["abstain"], missing


def test_budget_grid():
    histogram = Counter()
    for bits in product([False, True], repeat=4):
        triggers = "".join(s for s, active in zip(STATES, bits) if active)
        values = totals(triggers)
        histogram[values[:4]] += 1
        print(triggers or "A only", values)
        # Each valid state checked exposes two conflicts.
        # Each invalid state revisited recovers four decisions.
        x, y = sum(bits[:2]), sum(bits[2:])
        assert values[:4] == (32 + 8*(x+y), 12 + 4*y, 4 - 2*x, 16 - 4*y + 2*x)
    assert sum(histogram.values()) == 16 and len(histogram) == 9
    assert totals("MX") == (48, 20, 4, 8, 12)
    assert totals("+-") == (48, 12, 0, 20, 12)
    assert totals(STATES) == (64, 20, 0, 12, 16)


def test_full_review_of_random_subset():
    rows = list(audit(STATES))
    n = len(rows)
    good = sum(r[-1] == "justified" for r in rows)
    assert all(r[-1] != "unsupported" for r in rows)
    for budget in (32, 40, 48, 56, 64):
        size = budget // 2
        distribution = {
            k: Fraction(comb(good, k) * comb(n-good, size-k), comb(n, size))
            for k in range(max(0, size-(n-good)), min(size, good)+1)
        }
        assert sum(distribution.values()) == 1
        mean = sum(k*p for k, p in distribution.items())
        assert mean == Fraction(good * size, n)
        print("subset", budget, mean, min(distribution), max(distribution))
        if budget == 48:
            assert (mean, min(distribution), max(distribution)) == (15, 12, 20)
            assert all(k >= totals("+-")[1] for k in distribution)
            print("tie probability", distribution[12])


def test_random_second_requests():
    single = {row[0]: row[-1] for row in audit("")}
    double = {row[0]: row[-1] for row in audit(STATES)}
    assert single.keys() == double.keys()
    changes = Counter((single[k], double[k]) for k in single)
    assert changes == {("justified", "justified"): 12, ("abstain", "abstain"): 8,
                       ("unsupported", "abstain"): 4, ("abstain", "justified"): 8}
    # Choose 16 of 32 cases for a second request without replacement.
    # Eight benefit, four expose conflicts, twenty leave the decision unchanged.
    weights = Counter()
    for gain, caught in product(range(9), range(5)):
        weights[12+gain, 4-caught] += comb(8, gain)*comb(4, caught)*comb(20, 16-gain-caught)
    total = sum(weights.values())
    assert total == comb(32, 16)
    mean = tuple(Fraction(sum(k[i]*w for k,w in weights.items()), total) for i in (0,1))
    risk_free = Fraction(sum(w for (_,u),w in weights.items() if not u), total)
    print("random second: means J,U and probability of zero U", *mean, risk_free)
    assert mean == (16, 2)
    assert risk_free == Fraction(comb(28, 12), total)


def test_reference_and_abstention():
    rows = list(audit(STATES))
    assert Counter(r[1] for r in rows) == {"+": 10, "-": 10, "C": 4, "I": 8}
    for _, ref, _, answer, _, _ in rows:
        assert answer == (ref if ref in "+-" else "?")
    assert score("?", (), {}, "+") == "abstain"


@pytest.mark.parametrize("citations,opened,ref", [
    ((), {"A": "+"}, "+"), (("B",), {"A": "+"}, "+"),
    (("A",), {"A": "X"}, "+"), (("A",), {"A": "+"}, "C"),
    (("A",), {"A": "-"}, "-"),
])
def test_bad_proof(citations, opened, ref):
    assert score("+", citations, opened, ref) == "unsupported"


@pytest.mark.parametrize("time,expected", [(94,"X"), (95,"+"), (100,"+"), (101,"X")])
def test_time_boundary(time, expected):
    assert classify("room", 24, ("room", time, 25)) == expected
```

Les cinq colonnes imprimées donnent les demandes, les décisions justifiées, les décisions injustifiées, les abstentions et les demandes sans pièce. Pour examiner les décisions individuelles, ajouter `print(*audit("MX"), sep="\n")` dans le premier test. Chaque ligne restitue la clé (exemple, ligne, colonne à partir de zéro), la référence, les pièces demandées codées, le verdict, les sources citées et le score.

Les quatre indicateurs du masque correspondent à +, −, M et X. Cocher une case autorise B pour cet état de A. La vérification algébrique tient à la composition de la grille. Elle ne s’étend pas à une distribution quelconque. Les tests de citation simulent aussi une bonne réponse donnée sans justificatif ou appuyée par une pièce jamais ouverte.

## Témoin à budget identique

Tirer uniformément 24 dossiers parmi 32, lire les deux sources de chacun, s’abstenir sur les huit autres. Chaque dossier a une probabilité 24/32 d’être inclus. Par linéarité de l’espérance, les 20 décisions justifiables donnent donc 15 décisions justifiées en moyenne. On vérifie aussi la distribution exacte en comptant les sous-ensembles qui contiennent k dossiers décidables. Les 32 dossiers prévus restent au dénominateur.

Cette loi décrit le tirage sur la grille fixe. Elle ne fournit aucun intervalle de confiance pour des équipements réels. Le témoin n’est admissible que si laisser des dossiers intacts est autorisé. Il lit au moins une source sur 24 dossiers contre 32 pour les règles adaptatives. Le coût d’une décision de ne pas ouvrir un dossier est fixé à zéro dans ce calcul.

## Contrôle complémentaire avec couverture imposée

Après la lecture de A partout, attribuer les 16 demandes de B au hasard sans remise. Le test `test_random_second_requests` énumère la loi exacte. Sur les 32 dossiers, B apporte 8 décisions possibles, révèle 4 conflits et ne change rien aux 20 autres. Chaque dossier a une chance sur deux de recevoir B. On attend donc 12 + 8/2 = 16 décisions justifiées et 4 − 4/2 = 2 injustifiées. La probabilité d’intercepter tous les conflits est C(28,12)/C(32,16) = 91/1798, soit environ 5,1 %. Cette probabilité concerne uniquement la loterie sur les dossiers fixes.

Ce témoin ajouté après la fiche donne les mêmes moyennes que la règle mixte. Celle-ci produit exactement 16 décisions justifiées et 2 injustifiées sur la grille. L’égalité des moyennes masque la variabilité du tirage.
