# Rapport scientifique LANCE — quels résultats résistent aux dossiers manquants ?

[Lire le rapport en anglais](report.pdf) · [Source LaTeX et graphique TikZ](report.tex) · [Calculs et tests](reproduction.md)

**Conclu** pour l’analyse rétrospective. Ouverture le 2026-12-22 à 01:23. Dernière révision du rapport le **2026-12-22 01:25 (Europe/Brussels, UTC+01:00)**. Revue du 2026-12-22. Le pilote reste proposé.

## Question et résultat

Le choix des dossiers retenus peut-il faire paraître une méthode plus fiable ou plus économique ? La comparaison principale garde toutes les paires compatibles. La figure de la page 3 montre ce que deviendrait le résultat si certains dossiers manquaient des deux côtés.

- **Page 2, échecs observés** — dans [LANCE 4.4](../2026-12-12-lance44-preregistration/README.md), les moyennes calculées séparément et la comparaison sur les cas communs donnent des classements opposés. La présence d’un score et la remise d’un rapport utilisable sont deux observations distinctes.
- **Page 3, sensibilité simulée** — sur les paires natives de [LANCE 4.16](../2026-12-15-lance416-comparative-evaluation/data/results.json), un seul retrait ne suffit jamais à rentrer dans la marge descriptive de qualité. Le seul double retrait qui y parvient écarte S27 et S30, deux cas effectivement mesurés. Aucune sélection non vide ne permet de diviser les tokens par deux. Les chiffres se recalculent avec le [cahier](reproduction.md) sur l’export du 15 décembre 2026.
- **Pages 4 et 5, portée opérationnelle** — les indicateurs de santé, la justification des constats et le coût complet doivent être reliés aux mêmes dossiers prévus. La [proposition de pilote](../2026-12-21_2347_lance_surete_preuves_cout/protocole.md) détaille les témoins et l’arbitrage à l’aveugle.

Ce résultat porte sur des cas complexes de développement. Il ne tranche pas l’[objectif O3](../../objectifs/README.md) sur une population mixte. Les retraits sont des calculs de sensibilité, sans estimation de la fréquence des pannes. Le travail ne modifie ni le pipeline ni le [contrat d’évaluation](../../docs/benchmark/v1/evaluation.md).

## Place dans les travaux antérieurs

Ce manuscrit prolonge l’[analyse du pipeline](../2026-12-21_0048_contributions_pipeline_lance/README.md), l’[étude de disponibilité](../2026-12-21_2254_disponibilite_et_non_inferiorite/README.md) et les [contrôles de sûreté, preuves et coût](../2026-12-21_2347_lance_surete_preuves_cout/README.md). L’étude précédente faisait varier la méthode retenue pour chaque cas. Ici les méthodes sont fixes et la population varie. Ces deux calculs répondent à des questions différentes.

La [règle pour scores binaires](../2026-12-21_2331_sensibilite_classements/README.md) et la [vérification des exports 2026](../2026-12-22_0108_classements_exports_2026/README.md) justifient la conservation des identifiants. Le rapport traite directement les différences de vF1 continues de LANCE. Les classements externes n’entrent pas dans les résultats.

## Vérification et suite

Sur le code `4635bfa`, les 26 tests ciblés du [cahier de reproduction](reproduction.md) ont réussi le 22 décembre, sous Python 3.11.9 et pytest 9.0.2. Un agent distinct a examiné la source et les cinq pages rendues, puis vérifié les écarts et les économies sur les sous-ensembles. Aucune réserve de présentation ou de cohérence interne. Cette vérification ne constitue pas une expertise scientifique externe.

Restent à mesurer sur une nouvelle population la livraison effective, la continuité fonctionnelle, la qualité des décisions des lecteurs et l’énergie des reprises. Aucun nouveau modèle, équipement ou participant mobilisé.
