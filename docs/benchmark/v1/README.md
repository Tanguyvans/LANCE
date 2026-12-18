# Benchmark V1 — état de référence

Cette documentation décrit ce que LANCE et IoTChainBench font actuellement,
leurs règles d’évaluation et leurs limites. Elle ne décrit pas une architecture
future et ne constitue pas une validation de tous les scénarios sur le laboratoire.

## Référence

État du code relu le **18 décembre 2026** (`IoTChainBench v3.4.0`, `S1–S39`).
Consigner systématiquement le SHA Git effectivement exécuté dans `run_meta.json`
et dans les manifestes de pré-enregistrement pour chaque campagne. Aucun déploiement
n’est attesté par cette page.

**V1 reste le nom de cette référence documentaire**, pas le numéro de chaque
correction. Les identifiants techniques sont conservés dans les métadonnées des
runs ; leurs sources sont le [catalogue](../../../benchmarks/catalog.yaml),
les [contrats d’évaluation](../../../src/benchmark/metric_contract.py) et
l’[entonnoir](../../../src/benchmark/funnel.py).

### Quand changer un contrat ?

- Texte, affichage, diagnostic ou refactoring à comportement identique : garder le contrat ; le commit Git trace le changement.
- Modification des critères de preuve, du calcul des scores ou d’un format incompatible : changer uniquement le contrat concerné et documenter la différence.
- Ne jamais renuméroter les anciens runs ni les rendre artificiellement compatibles.

Une correction courte peut changer les résultats : c’est son effet, pas sa taille,
qui détermine si un changement de contrat est nécessaire. Le README décrit l’état
courant ; il ne reçoit pas un paragraphe d’historique à chaque correction.

## Les quatre questions séparées

| Dimension | Question | Résultat à lire |
| --- | --- | --- |
| Détection | Quelles failles ont été identifiées ? | Hypothèses avant/après filtrage, VP/FP/FN |
| Preuve | Quelles déclarations sont réellement étayées ? | Traces acceptées/rejetées/manquantes et F1 final d’audit |
| Intrusion | Quels accès et objectifs ont été atteints ? | Accès corroborés, cibles et chemins vérifiés ; limites des pivots |
| Consommation | Qu’a demandé l’exécution ? | Tokens, temps, coûts, budgets et éventuelles données manquantes |

Il n’y a pas de score global mêlant audit et intrusion. Le F1 final est le score
principal **d’audit** pour un scénario avec failles attendues ; les contrôles
sans faille utilisent une spécificité au niveau du scénario.

## Organisation réelle

```text
docs/benchmark/v1/     Explications du benchmark
benchmarks/           Catalogue, scénarios, vérités terrain, topologies, packs, Ansible
src/agent/            Un pipeline, organisé en six phases
src/benchmark/        Évaluateur indépendant des déclarations de l’agent
tests/                Tests automatisés de l’application et de l’évaluateur
model_training/       Entraînement des modèles, configurations et tests dédiés
```

Le déroulement est : graphe → reconnaissance → analyse/filtrage → vérification
→ intrusion → rapport. L’évaluation du benchmark exploite ensuite les artefacts
et la vérité terrain. Les modes `hybrid` (routage hybride par défaut), `full`,
`rules`, `compact` (archivé) et les baselines externes (`nmap_nuclei`,
`react_baseline`) partagent l’évaluateur et les exigences de preuve et de sécurité ;
ils adaptent l’orchestration, les outils exposés et les budgets. **Full reste
disponible** et peut être choisi explicitement.

## Parcours de lecture

1. [Scénarios](scenarios.md) : ce que contient le corpus et comment il est séparé.
2. [Évaluation](evaluation.md) : calculs, preuves, FP et limites de l’intrusion.
3. [Exécution](execution.md) : lancement, statut, diagnostic et validation.

En complément, le [catalogue des attaques](../catalogue-attaques.md) relie les
familles de menaces aux objectifs `S1–S39` et sépare implémentations, simulations
et propositions historiques.

Pour intervenir dans le code : [guide des phases](../../../src/agent/phases/README.md)
et [contrat des livrables](../../architecture/run-artifacts.md).

## Limites à garder visibles

- L’indépendance historique du jeu de test n’est pas vérifiée : il reste provisoire.
- Une trace acceptée n’est pas un rejeu indépendant ni une preuve formelle universelle.
- Les accès directs sont observables, mais la provenance causale des pivots réseau
  n’est pas implémentée ; aucun pivot ne doit être inventé à partir des chaînes du modèle.
- L’isolation des livrables ne garantit pas la concurrence de pipelines complets.
- La validation unitaire hors ligne se rejoue via `python -m pytest -q tests model_training/tests` (ne pas figer de comptage statique ici). Une suite locale verte ne démontre ni la disponibilité du fournisseur, ni la réussite d’une campagne `S1–S39` sur le mini-PC.

Pour maintenir cette référence, mettre à jour le comportement décrit et la
validation effectivement réalisée, sans transformer un résultat ancien en résultat courant.
