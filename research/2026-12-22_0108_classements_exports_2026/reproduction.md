# Vérifier les exports de SWE-bench Verified en 2026

Le [rapport](report.pdf) décrit les hypothèses. Le contrôle réutilise la [validation des identifiants](../../scripts/analysis/paired_rank_sensitivity.py) de LANCE à `1ecd8b1`. Python 3.11.9, pytest 9.0.2, dépendances du dépôt. Le test utilise exclusivement les fichiers de résultats et les métadonnées. Aucune trajectoire ni instruction externe exécutée.

## Entrées

La [liste des dossiers](https://github.com/SWE-bench/experiments/tree/40f164d5b8f1d249bf95a6df8b74b577fd8e519d/evaluation/verified) à la révision du 3 septembre 2026 fournit la population. Prendre tous les noms commençant par 2026, indépendamment du modèle. La [soumission Codex](https://github.com/SWE-bench/experiments/tree/40f164d5b8f1d249bf95a6df8b74b577fd8e519d/evaluation/verified/20260219_mini-v2.0.0_gpt-5-2-codex) ne fournit que la fiche et le logo à cet emplacement. La liste Amazon Q reconstruit les identifiants attendus, comme dans [l’étude initiale](../2026-12-21_2331_sensibilite_classements/README.md). Le [manifeste](inputs.sha256) fixe les fichiers utilisés. Les contrôles de contenu se font hors ligne après récupération.

```sh
d=research/2026-12-22_0108_classements_exports_2026
work="$(mktemp -d)"
rev=40f164d5b8f1d249bf95a6df8b74b577fd8e519d
base=https://raw.githubusercontent.com/SWE-bench/experiments/$rev/evaluation/verified
gh api "repos/SWE-bench/experiments/contents/evaluation/verified?ref=$rev" --jq '.[]|select(.name|startswith("2026"))|.name' | sort > "$work/panel"
sed -n 's/^.*  \(2026.*\)\.yaml$/\1/p' "$d/inputs.sha256" | sort | diff -u "$work/panel" -
while read -r hash file; do
  case "$file" in
    *.yaml) path=metadata.yaml ;;
    202602*.json) path=per_instance_details.json ;;
    *) path=results/results.json ;;
  esac
  curl -fsSL --retry 2 "$base/${file%.*}/$path" -o "$work/$file" || break
done < "$d/inputs.sha256"
sed -n '/^```python$/,/^```$/p' "$d/reproduction.md" | sed '1d;$d' > "$work/test_2026.py"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s "$work/test_2026.py"
```

## Analyse reproductible

Les deux extrêmes attribuent à A aucune absence ou uniquement les tâches réussies par B mais non réussies par A. Ce sont des complétions logiquement possibles du champ non publié. Elles ne décrivent aucune panne constatée. Le contrôle énumère aussi les configurations sur trois tâches pour vérifier les bornes indépendamment des données publiques.

```python
import hashlib
import json
from itertools import product
from pathlib import Path
import re

from scripts.analysis.paired_rank_sensitivity import admissible, contrast

folder = Path(__file__).parent
manifest = Path("research/2026-12-22_0108_classements_exports_2026/inputs.sha256")


def bounds(a, b, flags_b):
    low = len(a - flags_b) - len(b)
    return low, low + len(b - a)


def test_bounds():
    tasks = set(range(3))
    subsets = [{i for i in tasks if mask & (1 << i)} for mask in range(8)]
    for a, b, flags_b in product(subsets, repeat=3):
        if b & flags_b or not (a or b):
            continue
        margins = set()
        for flags_a in subsets:
            if a & flags_a:
                continue
            keep = tasks - flags_a - flags_b
            if keep:
                margins.add(len(a & keep) - len(b & keep))
        lo, hi = bounds(a, b, flags_b)
        if a & b:
            assert margins == set(range(lo, hi + 1))
        else:
            assert all(lo <= x <= hi for x in margins)


def test_exports():
    rows, scores = {}, {}
    for line in manifest.read_text().splitlines():
        digest, name = line.split()
        raw = (folder / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        key = Path(name).stem
        if name.endswith(".yaml"):
            value, = re.findall(r"^  resolved: ([0-9.]+)$", raw.decode(), re.M)
            scores[key] = round(float(value) * 5)
            assert scores[key] / 5 == float(value)
        else:
            rows[key] = json.loads(raw)
    anchor = rows.pop("20240721_amazon-q-developer-agent-20240719-dev")
    frame = set(anchor["generated"]) | set(anchor["no_generation"])
    assert len(frame) == 500 and len(scores) == 14
    assert scores.keys() - rows.keys() == {"20260219_mini-v2.0.0_gpt-5-2-codex"}
    ref = "20260901_mini-v2.4.2_gemini-3-5-flash"
    flash = admissible(rows.pop(ref), frame)
    b = flash["resolved"]
    flags_b = flash["no_generation"] | flash["no_logs"]
    assert len(b) == scores[ref] == 359
    assert len(flags_b) == 59 and not flash["no_logs"]
    excluded, compatible, leads = [], 0, 0
    for name, row in sorted(rows.items()):
        assert set(row) == frame
        assert all(set(v) == {"api_calls", "resolved", "cost"} and
                   type(v["resolved"]) is bool for v in row.values())
        a = {k for k, v in row.items() if v["resolved"]}
        if len(a) != scores[name]:
            excluded.append((name, len(a), scores[name]))
            continue
        assert a & b
        low, high = bounds(a, b, flags_b)
        for missing, expected in [(set(), low), (b - a, high)]:
            candidate = {"resolved": a, "no_generation": missing, "no_logs": set()}
            left, n, right, m, _ = contrast(candidate, flash, 500, ("no_generation", "no_logs"))
            assert n == m > 0 and left - right == expected
        print(name, len(a), len(a & flags_b), low, high)
        assert low < 0 < high
        compatible += 1
        leads += len(a) > len(b)
    print("excluded", excluded, "comparisons", compatible, "initial leads", leads)
    assert excluded == [("20260226_mini-v2.0.0_gemini-3-pro-high", 0, 348)]
    assert (compatible, leads) == (11, 6)
```
