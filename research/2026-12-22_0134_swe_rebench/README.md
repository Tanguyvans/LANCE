# SWE-rebench — le classement tient-il à nombre de tentatives égal ?

**Note de travail · 2026-12-22 à 01:34 (Europe/Brussels, UTC+01:00)**

**Proposition** · Revue du 22 décembre 2026. Les sources et les métadonnées ont été vérifiées. Les tests ci-dessous restent à faire.

## Quelle source pour quelle question ?

- [SWE-rebench V2, Nebius, 27 février 2026](https://arxiv.org/abs/2602.23866) — le résumé décrit la collecte de plus de 32 000 tâches dans 20 langages. Ce volume concerne les tâches construites, pas les essais d’un modèle.
- [Trajectoires SWE-rebench, révision du 16 novembre](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories/tree/ed7fa382d5a6bbdd1524a0fde184f76fc88982e8) — la [fiche](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories) décrit 27 348 trajectoires sur 221 tâches. En juillet, 16 configurations ont chacune cinq essais sur 111 tâches. Au printemps, les budgets diffèrent et quatre configurations ont des trajectoires manquantes.
- [Classement du 15 décembre](https://swe-rebench.com/) — trois essais par modèle sur 100 tâches. GPT-6.3 Astra devance GPT-6.2 en réussite moyenne, puis l’ordre s’inverse en réussite au moins une fois sur trois. Cet exemple motive le test. Le détail de cette campagne ne figure pas dans la révision inspectée.
- [SWE-Bench Pro V2, Scale et Reflection, 22 septembre](https://labs.scale.com/leaderboard/swe_bench_pro_public_v2?tab=full) — axe complémentaire sur la stabilité du jugement après réévaluation. Vérifier la disponibilité des deux notes par tâche avant de comparer. [SWE-bench Multimodal v2](https://www.swebench.com/multimodal.html) concerne encore un autre ensemble de tâches.

## Tests proposés pour LANCE

1. **Juillet, à budget égal.** Vérifier l’unicité des triplets tâche, configuration et numéro d’essai, puis retrouver les 8 880 lignes attendues. Comparer à environnement identique le premier essai, la réussite moyenne des trois premiers essais et la réussite au moins une fois parmi ces trois. Publier les changements de rang, les égalités et les identifiants concernés. Si les rangs changent sur une grille complète, les absences ne peuvent pas expliquer ce changement.
2. **Printemps, à couverture variable.** Isoler les configurations prévues pour cinq essais. Distinguer une tentative non planifiée, une trace absente et un échec mesuré. Demander confirmation des trous de collecte avant toute attribution. Calculer les bornes puis les classements sur les tâches communes. Conserver les cas indéterminés.
3. **Retour à LANCE.** Pour les rapports prévus, publier la livraison au premier essai, la livraison après reprises et le coût cumulé. Mesurer séparément la qualité sur les cas comparables. Une hausse du succès après reprises doit être accompagnée du surcoût.

**Passage en actif** lors de la revue de la grille de juillet et du choix des configurations comparables. Les analyses de [classements incomplets](../2026-12-22_0108_classements_exports_2026/README.md) et les [tests proposés pour LANCE](../2026-12-22_0130_idees_tests_lance/README.md) donnent le contexte. Sources consultées le 22 décembre 2026.
