# Quand les classements dépendent-ils des tâches retenues ?

**Conclu** le 2026-12-21 pour l’analyse exploratoire. Ouverture à 23:31.
Dernière révision de l’article le **2026-12-21 23:41 (Europe/Brussels, UTC+01:00)**.

[Article en anglais](report.pdf) · [LaTeX et figure éditable](report.tex) ·
[Résultats calculés](results.json) · [Empreintes des entrées](inputs.sha256) ·
[Calcul](../../scripts/analysis/paired_rank_sensitivity.py) ·
[Tests](../../tests/test_paired_rank_sensitivity.py)

## Ce que la règle permet de décider

Les organisateurs d’un benchmark publient le nombre de tâches résolues par
chaque système. Peut-on garantir que celui qui arrive en tête le restera après
retrait commun des tâches sans proposition ou sans sortie de test ?

Pour des tâches binaires de poids égal sur un même ensemble, comparer **l’avance
en nombre de réussites** au **nombre de tâches signalées chez le second**.
Si l’avance est strictement supérieure, l’ordre est garanti. Sinon les totaux
seuls ne suffisent pas. Il faut regarder les identifiants avant de conclure.
La section 3 démontre les deux sens et les tests énumèrent les configurations
possibles pour des ensembles de une à cinq tâches.

L’intérêt pratique est de concentrer la vérification sur les comparaisons
ambiguës. Le tableau 1 donne le bilan complet, y compris les comparaisons
devenues impossibles. La figure 1 montre que les inversions concernent
surtout les écarts serrés. Une inversion change le résultat de la comparaison
descriptive. Elle ne démontre ni erreur du classement officiel, ni différence
statistiquement significative entre modèles.

## Origine et limites

Cette révision prolonge [l’étude sur la disponibilité](../2026-12-21_2254_disponibilite_et_non_inferiorite/README.md)
et l’[analyse des contributions de LANCE](../2026-12-21_0048_contributions_pipeline_lance/README.md).
Elle s’appuie sur la [photographie publique de SWE-bench au 25 février 2025](https://github.com/SWE-bench/experiments/tree/8d251e57301d531db9862ca77029d721292c5dd7/evaluation)
et sur son [script de calcul](https://github.com/SWE-bench/experiments/blob/8d251e57301d531db9862ca77029d721292c5dd7/analysis/get_results.py).
Seuls les résultats et les métadonnées ont été examinés. Les sorties brutes,
correctifs et trajectoires ne sont ni exécutés ni redistribués.

La sélection a évolué pendant l’exploration. Nous avons commencé par les
soumissions SWE-agent communes aux deux jeux, puis étudié les noms communs de
même schéma et enfin toutes les entrées admissibles de chaque jeu. Le manifeste
fige les entrées pour reproduction après sélection. L’étude n’a pas été
pré-enregistrée. Seul le schéma contenant exactement les trois listes
`resolved`, `no_generation` et `no_logs` est retenu. Les doublons, recouvrements
et identifiants étrangers aux univers reconstruits provoquent une erreur.
Le fichier Amazon Q du 21 juillet 2024 fournit l’univers de chaque jeu par
union de `generated` et `no_generation`. Le nombre de tâches est contrôlé
contre les descriptions officielles de [Lite](https://www.swebench.com/lite.html)
et [Verified](https://openai.com/index/introducing-swe-bench-verified/).

Les différences d’outils, de versions, de budgets et de conditions d’essai
restent confondues. Les paires partagent des tâches et des soumissions. Les
deux jeux se recoupent également. Une tâche non signalée peut encore être
incomplète. Les absences de résultat ne révèlent pas leur cause.

## Lecture des résultats

- `external` décrit les observations sur les deux archives. `shared` retire
  les deux catégories de chaque côté, `logs` ou `generation` en retire une seule
  en commun, `separate` utilise un dénominateur propre à chaque soumission.
  Les inversions dans `flips` donnent les deux noms et les comptes avant et
  après retrait, dans l’ordre réussites A, dénominateur A, réussites B,
  dénominateur B, réussites communes. Les compteurs absents valent zéro.
  `matched_names` restreint la comparaison aux noms communs aux deux exports.
- `native` utilise les [scores natifs de LANCE 4.16 du 15 décembre](../2026-12-15-lance416-comparative-evaluation/data/results.json)
  sur les seuls cas communs, en millièmes. Les retraits sont simulés. Le
  critère binaire ne s’applique pas directement à ces scores continus.
- `synthetic` étudie l’[inférence historique](../../src/benchmark/inference.py)
  sur une distribution construite. La probabilité calculée est une borne
  dans ce contre-exemple. Elle ne mesure pas le taux d’erreur réel de LANCE.
  Aucun changement de la fonction d’inférence ou des objectifs du projet.

## Reproduction

Depuis la racine du dépôt, ces commandes récupèrent les seules listes publiques
dans un répertoire temporaire puis les contrôlent localement. Le test de
reproduction vérifie les empreintes avant de recalculer les résultats et de
comparer l’intégralité de la sortie au JSON versionné. Hors connexion, réutiliser
le répertoire déjà téléchargé. Sans `SWE_RESULTS_DIR`, le test des archives
externes est explicitement ignoré.

```sh
study=research/2026-12-21_2331_sensibilite_classements
base=https://raw.githubusercontent.com/SWE-bench/experiments/8d251e57301d531db9862ca77029d721292c5dd7/evaluation
export SWE_RESULTS_DIR="$(mktemp -d)"
while read -r digest file; do
  split=${file%%_*}
  run=${file#*_}
  curl --fail --silent --show-error --location --retry 2 \
    "$base/$split/${run%.json}/results/results.json" -o "$SWE_RESULTS_DIR/$file" || break
done < "$study/inputs.sha256"
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q tests/test_paired_rank_sensitivity.py
```

Compiler dans le dossier de l’étude avec `latexmk -pdf report.tex`.
La source du graphique TikZ se trouve dans le fichier LaTeX. Les effectifs
se recalculent depuis `external.[lite|verified].by_gap`.

## Questions ouvertes

L’expérience suivante proposée en section 6 consiste à figer un panel ultérieur,
à comparer le temps de revue avec et sans la règle puis à faire qualifier les
absences à l’aveugle. Il reste à établir la valeur de ce contrôle pour des
utilisateurs et à calibrer séparément l’inférence sur de petites cohortes
indépendantes. La littérature citée dans le PDF documente des travaux voisins.
Nous ne revendiquons pas une première mondiale.

## Validation du 21 décembre 2026

Trois agents ont examiné séparément la littérature, les données publiques
et la statistique. Leurs pistes ont été confrontées aux sources. Le calcul
final utilise exclusivement le manifeste du 25 février 2025 pour SWE-bench.
Les tests hors ligne ont notamment vérifié les deux sens de la règle et le
recalcul du JSON sur les archives externes. Le relecteur distinct `relecture`
a examiné la source, la preuve, les résultats et les cinq pages rendues. Il a
revérifié la version de 23:41 après clarification des exclusions en page 3
et des cas sans support commun en page 5. Aucune réserve restante sur le
rendu et la cohérence interne. Cette relecture par agent ne constitue pas
une évaluation scientifique externe.
