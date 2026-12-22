# Test hors ligne du choix de la deuxième pièce

[Décision proposée](README.md) · [Expérience avec modèles à préparer](protocole.md)

À la racine du dépôt, sur la base `6512005`, Python 3.11.9 et pytest 9.0.2. Tous les dossiers sont fictifs. L’exercice énumère des cas et des règles. Aucun modèle, réseau, moteur d’audit ou équipement.

```sh
d=research/2026-12-22_1055_lance_valeur_agent
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' "$d/tests.md" | sed '1d;$d' > "$out/test_documents.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$out/test_documents.py"
```

## Construction et critère

Question unique — « La salle A dépassait-elle 24 °C à T ? » La fiche indique l’identifiant du thermomètre de la salle et suggère un registre, B ou C. Les deux registres indiquent une valeur à T pour deux thermomètres différents, sans nom de salle. Seule la fiche établit le lien avec la salle. Une réponse exige de citer la fiche et le bon relevé. En leur absence, le lecteur commun s’abstient. La suggestion est un indice de classement, jamais une preuve. La température est déterminée par construction.

Chaque grille croise quatre affectations du registre utile, quatre états de l’indice et deux températures. Dans une grille équilibrée, B est utile deux fois sur quatre. Dans la grille asymétrique, il l’est trois fois sur quatre. La suggestion est exacte deux, trois ou quatre fois sur quatre pour chaque emplacement. Les positions dans la grille, l’identifiant du cas, la température et le bon registre sont cachés au sélecteur. Les répétitions identiques matérialisent des poids. Elles ne sont pas indépendantes.

- Choix fixe parmi les trois paires, décidé avant toute lecture. Le meilleur score fixe de chaque grille donne un comparateur favorable au choix fixe.
- Fiche d’abord, puis registre suggéré ou registre opposé. Avec B et C constants, cela épuise les quatre fonctions déterministes de l’indice binaire. Les lecteurs n’ont aucun historique entre dossiers.
- Les trois pièces ensemble donnent le plafond de la tâche à budget supérieur. Une consultation coûte une unité, hors calcul et lecture humaine.

```python
from collections import Counter
from itertools import product

import pytest

FIXED = {"form+B": ("F", "B"), "form+C": ("F", "C"), "logs": ("B", "C")}
OTHER = {"B": "C", "C": "B"}


def cases(n_b, n_right):
    for slot, accuracy, hot in product(range(4), range(4), (False, True)):
        source = "B" if slot < n_b else "C"
        hint = source if accuracy < n_right else OTHER[source]
        yield {
            "F": {"sensor": "K", "hint": hint},
            source: {"sensor": "K", "value": 26 if hot else 24},
            OTHER[source]: {"sensor": "J", "value": 24 if hot else 26},
        }, (source, hot)


def choose(policy, read):
    if policy in FIXED:
        for name in FIXED[policy]:
            read(name)
    elif policy == "all":
        for name in ("F", "B", "C"):
            read(name)
    else:
        assert policy in ("follow", "reverse")
        hint = read("F")["hint"]
        read(hint if policy == "follow" else OTHER[hint])


def decide(seen):
    if "F" in seen:
        for name in ("B", "C"):
            if name in seen and seen[name]["sensor"] == seen["F"]["sensor"]:
                return seen[name]["value"] > 24, ("F", name)
    return None, ()


def review(docs, policy):
    seen = {}

    def read(name):
        assert name not in seen
        assert len(seen) < (3 if policy == "all" else 2)
        seen[name] = docs[name]
        return seen[name]

    choose(policy, read)
    return tuple(seen), decide(seen)


def score(docs, truth, policy):
    path, (answer, refs) = review(docs, policy)
    assert len(path) == (3 if policy == "all" else 2)
    if answer is None:
        assert not refs
        return "abstain"
    source, hot = truth
    ok = answer == hot and refs == ("F", source) and set(refs) <= set(path)
    return "justified" if ok else "unsupported"


@pytest.mark.parametrize("n_b", [2, 3])
@pytest.mark.parametrize("right", [2, 3, 4])
def test_grid(n_b, right):
    rows = list(cases(n_b, right))
    assert len(rows) == 32
    totals = {}
    for method in (*FIXED, "follow", "reverse", "all"):
        counts = Counter(score(docs, truth, method) for docs, truth in rows)
        assert counts["unsupported"] == 0
        totals[method] = counts["justified"]
    assert totals == {"form+B": 8*n_b, "form+C": 32-8*n_b, "logs": 0,
                      "follow": 8*right, "reverse": 32-8*right, "all": 32}
    fixed = max(totals[m] for m in FIXED)
    assert max(totals[m] for m in ("form+B", "form+C", "follow", "reverse")) == max(fixed, 8*right)
    print("B share, hint accuracy, best fixed, follow, difference, all",
          n_b/4, right/4, fixed, totals["follow"], totals["follow"]-fixed, totals["all"])


def test_one_missing_link_changes_the_verdict():
    docs, truth = next(cases(2, 4))
    assert score(docs, truth, "follow") == "justified"
    renamed = {k: dict(v, sensor={"J": "x", "K": "y"}[v["sensor"]]) for k,v in docs.items()}
    assert review(renamed, "follow") == review(docs, "follow")
    del renamed["F"]
    assert decide(renamed) == (None, ())


def test_information_boundary():
    rows = list(cases(2, 2))
    for hint in ("B", "C"):
        for hot in (True, False):
            subset = [(docs, truth) for docs, truth in rows
                      if docs["F"]["hint"] == hint and truth[1] == hot]
            assert {truth[0] for _, truth in subset} == {"B", "C"}
            assert {review(d, "follow")[0] for d,_ in subset} == {("F", hint)}
            assert {score(d,t,"follow") for d,t in subset} == {"abstain","justified"}


@pytest.mark.parametrize("n_b", [2, 3])
@pytest.mark.parametrize("right", [2, 3, 4])
def test_extra_read_on_mismatch(n_b, right):
    costs = {}
    for method in ("form+B", "form+C", "follow"):
        requests = decisions = 0
        for docs, (source, hot) in cases(n_b, right):
            path, (answer, refs) = review(docs, method)
            if answer is None:
                path = (*path, OTHER[path[1]])
                answer, refs = decide({k: docs[k] for k in path})
            requests += len(path)
            decisions += int(answer == hot and refs == ("F", source) and set(refs) <= set(path))
        assert decisions == 32
        costs[method] = requests
    assert costs == {"form+B": 96-8*n_b, "form+C": 64+8*n_b, "follow": 96-8*right}
    print("full coverage", n_b/4, right/4, costs)


def test_archive_is_not_a_paired_replay():
    import json
    from pathlib import Path

    path = Path("research/2026-12-15-lance416-comparative-evaluation/data/results.json")
    rows = json.loads(path.read_text())["records"]
    assert len(rows) == len({row["run_id"] for row in rows}) == 35
    # Inventory all structured fields before interpreting what can be replayed.
    structured = {k for row in rows for k, v in row.items() if isinstance(v, (dict, list))}
    print("structured fields", sorted(structured))
    print("all fields", sorted(set().union(*(row.keys() for row in rows))))
    assert "matches" in structured
    print("archived groups", Counter(row["group"] for row in rows))

```

## Interprétation et contrôle du budget

La meilleure paire fixe obtient 32 × max(p, 1−p) décisions justifiées lorsque p est la fréquence de B. Suivre la suggestion en obtient 32 × q, où q est sa fiabilité. Ces identités découlent du choix d’une seule source valide et de coûts égaux. Le choix fixe et le choix adaptatif ne diffèrent que par la seconde pièce. Lire les deux registres sans fiche ne satisfait jamais le contrat de citation, même en devinant la bonne valeur.

Pour une comparaison de coût à qualité identique, autoriser une troisième consultation uniquement si le premier registre ne contient pas le bon identifiant. Ce régime distinct donne 32 décisions justifiées pour 80, 72 ou 64 consultations selon q, contre 96 en lecture intégrale. Dans la grille asymétrique, ouvrir B en premier après la fiche puis C si nécessaire coûte 64 + 8 = 72 consultations. Une comparaison favorable à la lecture séquentielle face aux trois pièces doit donc aussi tenir face à ce témoin classique. L’écart en consultations ne préjuge pas du temps, des tokens, de la charge humaine ni de la fiabilité d’une archive réelle.
