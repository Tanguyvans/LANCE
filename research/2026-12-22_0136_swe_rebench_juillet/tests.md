# Rejouer les tests de juillet

[Note et limites](README.md) · [Données réduites](grille.md) · [Résultats](resultats.md)

Depuis ce dossier, avec Python 3.11 et pytest, extraire le bloc de test et exécuter les contrôles hors ligne. Aucune inférence. Les données compactes suffisent. Pour vérifier aussi la source, définir `JULY_PARQUET` avec le chemin du répertoire contenant les neuf fichiers Parquet originaux de la [révision du 16 novembre](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories/tree/ed7fa382d5a6bbdd1524a0fde184f76fc88982e8/data/multilingual_2026_07). Cette vérification optionnelle utilise PyArrow 16.1.0.

```sh
out="$(mktemp -d)"
sed -n '/^```python$/,/^```$/p' tests.md | sed '1d;$d' > "$out/test_juillet.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q "$out/test_juillet.py"
```

Le test reconstruit les tableaux et les compare aux fichiers versionnés. Pour produire une copie dans un dossier vide, définir `JULY_EXPORT` avec ce chemin en plus de `JULY_PARQUET`. Les fichiers Parquet restent hors du dépôt.

```python
import os
from collections import Counter
from itertools import combinations, product
from math import comb
from pathlib import Path
import pytest

CLIS = ["claude-code", "codex", "cursor"]
ERROR = "agent/agent_proxy/inference_server/prompt_too_long"
grid_head = """# Grille de juillet 2026

[Tests](tests.md) · [Lecture des résultats](README.md)

Données adaptées de [Nebius, SWE-rebench leaderboard trajectories](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories/tree/ed7fa382d5a6bbdd1524a0fde184f76fc88982e8), I. Badertdinov et A. Golubev, 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Projection du lot multilingual_2026_07, réordonnée par tâche et configuration. Chaque cellule contient les résultats binaires des indices 0 à 4. 1 signifie résolu, 0 échec enregistré, X échec enregistré avec le statut prompt_too_long. Les trois dernières colonnes utilisent chacune une interface distincte. Les autres utilisent swelike. Aucune conversation ni aucun correctif.

~~~text
"""


def from_parquet(folder):
    import pyarrow.parquet as pq
    files = sorted(Path(folder).glob("train-*-of-00009.parquet"))
    assert len(files) == 9
    cells = {}
    fields = ["agent_config_id", "instance_id", "scaffold", "run_index", "resolved", "exit_status"]
    for path in files:
        for row in pq.ParquetFile(path).read(columns=fields).to_pylist():
            c, t, s, i, v, status = (row[k] for k in fields)
            assert s == (c if c in CLIS else "swelike")
            assert type(v) is int and v in (0, 1)
            assert type(i) is int and i in range(5) and (t,c,i) not in cells
            if status == ERROR:
                assert v == 0
            else:
                assert status == ("submitted" if c in CLIS else "submit")
            cells[t,c,i] = "X" if status == ERROR else str(v)
    tasks = sorted({t for t,c,i in cells})
    configs = sorted({c for t,c,i in cells} - set(CLIS)) + CLIS
    assert (len(tasks), len(configs), len(cells)) == (111,16,8880)
    assert set(cells) == set(product(tasks, configs, range(5)))
    body = ["task " + " ".join(configs)]
    for t in tasks:
        body.append(t + " " + " ".join("".join(cells[t,c,i] for i in range(5)) for c in configs))
    return grid_head + "\n".join(body) + "\n~~~\n"


def parse(text):
    rows = text.split("~~~text\n")[1].split("~~~")[0].splitlines()
    configs = rows[0].split()[1:]
    assert len(set(configs)) == len(configs) == 16 and configs[-3:] == CLIS
    data = {}
    for line in rows[1:]:
        task, *values = line.split()
        assert task not in data and len(values) == 16
        assert all(len(v) == 5 and set(v) <= set("01X") for v in values)
        data[task] = dict(zip(configs, values))
    assert len(data) == 111
    return data, configs


def scores(data, config):
    runs = [row[config] for row in data.values()]
    n = [s.count("1") for s in runs]
    return [sum(s[i] == "1" for s in runs) for i in range(5)] + [
        sum(s[:3].count("1") for s in runs), sum("1" in s[:3] for s in runs),
        sum(n), sum(10-comb(5-x,3) for x in n), sum(x > 0 for x in n),
        sum(x == 5 for x in n)]


def compare(table, a, b):
    counts, flips = Counter(), []
    for x,y in combinations(table,2):
        u, v = table[x][a]-table[y][a], table[x][b]-table[y][b]
        if u*v < 0:
            counts["flip"] += 1
            flips.append((x,y) if u>0 else (y,x))
        else:
            counts["tie_both" if u==v==0 else "tie_old" if not u else
                   "tie_new" if not v else "same"] += 1
    assert sum(counts.values()) == comb(len(table),2)
    return [counts[k] for k in ["same","flip","tie_old","tie_new","tie_both"]], flips


def results(data, configs):
    lines = ["# Résultats de juillet 2026", "", "[Méthode](README.md) · [Recalcul](tests.md) · [Grille](grille.md)", "",
             "Les cinq premières colonnes chiffrées comptent les tâches résolues par indice sur 111. M3 est le nombre de succès sur les 333 premières tentatives cumulées (trois par tâche), P3 le nombre de tâches résolues au moins une fois parmi ces trois. M5 compte les succès sur 555, P5 les tâches résolues au moins une fois sur cinq et T5 celles réussies cinq fois. E3 additionne les triplets gagnants sur les 1 110 triplets possibles, dix par tâche.", ""]
    primary = {c:scores(data,c) for c in configs[:-3]}
    for title, group in [("Environnement commun swelike",configs[:-3]),("Interfaces distinctes, hors comparaison principale",CLIS)]:
        lines += ["## "+title, "", "| Configuration | 0 | 1 | 2 | 3 | 4 | M3 | P3 | M5 | E3 | P5 | T5 |",
                  "| --- |"+" ---: |"*11]
        for c in sorted(group, key=lambda x:-scores(data,x)[7]):
            lines.append("| "+c+" | "+" | ".join(map(str,scores(data,c)))+" |")
        lines.append("")
    lines += ["## Comparaisons par paire dans swelike", "",
              "Les égalités sont séparées des inversions strictes. Chaque ligne porte sur les mêmes paires, sauf le dernier contrôle qui écarte les mêmes tâches pour toutes les configurations.", "",
              "| Critères | Ordre strict conservé | Inversion | Égalité initiale seule | Égalité finale seule | Deux égalités |",
              "| --- | ---: | ---: | ---: | ---: | ---: |"]
    notes = []
    for name,i,j in [("Indice 0 → P3",0,6),("M3 → P3",5,6),("M5 → E3",7,8),("M5 → P5",7,9),("E3 → P5",8,9)]:
        counts, flips = compare(primary,i,j)
        lines.append("| "+name+" | "+" | ".join(map(str,counts))+" |")
        notes += ["", "### "+name, ""] + [f"- {x} devance {y} selon le premier critère, puis passe derrière." for x,y in flips]
        if not flips:
            notes.append("Aucune inversion stricte.")
    reduced = {t:r for t,r in data.items() if not any("X" in v for v in r.values())}
    clean = {c:scores(reduced,c) for c in primary}
    counts, _ = compare(clean,7,9)
    lines += ["| M5 → P5 sur "+str(len(reduced))+" tâches | "+" | ".join(map(str,counts))+" |",
              "", "## Détail des inversions sur le panel complet"] + notes
    lines += ["", "## Statuts prompt_too_long conservés comme échecs", ""]
    for t,row in data.items():
        for c,s in row.items():
            for i,v in enumerate(s):
                if v == "X":
                    lines.append(f"- {t}, {c}, indice {i}")
    return "\n".join(lines)+"\n"


def test_reproduction():
    source = os.getenv("JULY_PARQUET")
    text = from_parquet(source) if source else Path("grille.md").read_text()
    data, configs = parse(text)
    assert sum(v.count("1") for r in data.values() for v in r.values()) == 4408
    assert sum(v.count("X") for r in data.values() for v in r.values()) == 3
    for name, body in [("grille.md",text), ("resultats.md", results(data,configs))]:
        if os.getenv("JULY_EXPORT"):
            assert source
            with (Path(os.environ["JULY_EXPORT"])/name).open("x") as target:
                target.write(body)
        else:
            assert Path(name).read_text() == body


def test_triplets_and_ties():
    for s in product("01", repeat=5):
        assert 10-comb(s.count("0"),3) == sum("1" in trio for trio in combinations(s,3))
    assert compare({"a":[0,1],"b":[1,0]},0,1) == ([0,1,0,0,0],[("b","a")])
    assert compare({"a":[1,1],"b":[1,0]},0,1)[0] == [0,0,1,0,0]


def test_reject_duplicate_task():
    text = Path("grille.md").read_text()
    with pytest.raises(AssertionError):
        parse(text.replace("\n~~~\n","\n"+text.splitlines()[-2]+"\n~~~\n"))
```
