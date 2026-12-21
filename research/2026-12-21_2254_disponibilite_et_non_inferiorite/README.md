# La non-infériorité peut-elle masquer un audit sans résultat ?

**Conclu** le 2026-12-21 pour la réanalyse hors ligne. Ouverture à 22:54.
Dernière révision de l’article le **2026-12-21 22:59 (Europe/Brussels, UTC+01:00)**.

[Article en anglais](report.pdf) · [LaTeX et figure TikZ](report.tex) ·
[Calcul](../../scripts/analysis/audit_score_availability.py) ·
[Tests](../../tests/test_score_availability_study.py)

## Résultat et contribution

La comparaison historique 4.4 indiquait explicitement les échecs. Nous avons
reproduit ses deux tests de non-infériorité, puis posé une question différente.
Combien de résultats supplémentaires pourraient manquer sans que la décision
fondée sur le score composite change ?

**Observation.** Sur les dix cas prévus, Hybrid a produit cinq scores et Rules
dix. Comparer les moyennes disponibles séparément donne un avantage apparent
à Hybrid. Sur les cas communs, le signe s’inverse. Le tableau 1 expose les
trois calculs sur les mêmes données.

**Expérience synthétique.** En retirant les trois zéros effectivement mesurés,
il ne reste que deux scores Hybrid. Le test qui attribue zéro aux échecs rend
exactement la même sortie, borne et valeur de queue comprises. Le test sur
paires complètes manquerait alors de données. La figure 1 énumère tous les
retraits possibles. Le témoin sans aucun score de la section 3 est construit
à partir du panel 4.16. Il ne décrit aucune panne observée de cette version.

La contribution est un contrôle reproductible de la décision. Un résultat
comparatif doit préciser le nombre d’essais prévus, la part réellement évaluée
et la qualité à cas communs. La disponibilité d’un score reste un indicateur
imparfait de la remise d’un rapport utilisable. Aucune conclusion sur la
fiabilité de la version actuelle ni sur la supériorité d’un modèle.

## Expériences à privilégier

| Priorité proposée | Test | Résultat qui changerait la conclusion |
| --- | --- | --- |
| 1 | Partir d’un registre gelé des scénarios, bras, répétitions et versions. Retirer une répétition, un bras puis un scénario commun. | Si une perte passe inaperçue, suspendre toute conclusion de fiabilité. Le test synthétique de la section 4 montre pourquoi le tableau par scénario ne suffit pas. |
| 2 | Comparer en aveugle le triage de dossiers inertes avec échec explicite, résultat nul ou constat vérifié. | Si le temps de décision et la justesse restent équivalents dans des marges fixées avec les analystes, reconsidérer la pénalité de temps. |
| 3 | Évaluer conjointement disponibilité au premier essai, utilité de la référence, qualité appariée et coût des reprises sur des familles indépendantes. | En l’absence d’une référence utile ou si un seuil prédéfini échoue, limiter la conclusion à la statistique descriptive. |

Les deux dernières expériences et le registre prospectif restent proposés.
Cette étude complète la [revue O1–O5](../2026-12-21_0028_revue_preuves_o1_o5/README.md)
et l’[analyse des contributions](../2026-12-21_0048_contributions_pipeline_lance/README.md).
Elle ne modifie ni les priorités du projet ni le contrat de production.

## Sources et reproduction

Depuis la racine, avec les dépendances de test du dépôt, la commande suivante
imprime le détail des calculs et vérifie les sorties historiques.

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q -s tests/test_score_availability_study.py
```

- [4.4, 12 décembre](../2026-12-12-lance44-preregistration/README.md) fournit le manifeste, les enregistrements JSONL, la convention de calcul et la synthèse originale. Le manifeste sert à retrouver la liste des cas. Sa propriété `git.dirty` vaut `true`. Nous n’attestons pas l’intégrité de l’environnement d’origine.
- [4.5, 13 décembre](../2026-12-13-lance45-validation/results.jsonl) contrôle la distinction entre absence d’une ligne dans cet export et échec déclaré. Aucun emprunt de résultats à une autre version.
- [4.16, 15 décembre](../2026-12-15-lance416-comparative-evaluation/data/results.json) fournit uniquement les lignes natives Full et Rules de la comparaison. Les retraits sont exhaustifs sur ce petit panel et ne modélisent aucune distribution de pannes.
- Au commit `feefd64`, [inférence](../../src/benchmark/inference.py) et [tableaux](../../scripts/analysis/build_paper_tables.py) répondent à deux questions distinctes. La première fonction reçoit les différences déjà calculées. La seconde reçoit ici des lignes normalisées. Un scénario absent partout est invisible sans plan indépendant. Les tests ne rejouent ni l’import de traces ni le pipeline.

Compiler depuis ce dossier avec `latexmk -pdf report.tex`. Le 21 décembre,
l’agent de relecture indépendant `relecture` a examiné la source et les quatre
pages rendues. Après clarification de la formule et du périmètre du test
composite, il a revérifié la version de 22:59, sommaire, tableau et figure
compris, sans réserve sur ce périmètre. Aucun modèle ni laboratoire sollicité
pour les calculs, aucune relecture des preuves brutes, aucune évaluation par
un comité scientifique externe.
