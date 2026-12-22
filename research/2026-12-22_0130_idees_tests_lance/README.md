# LANCE — idées et tests à faire

**Note de travail · 2026-12-22 à 01:30 (Europe/Brussels, UTC+01:00)**

**Proposition** · Revue du 22 décembre 2026. Aucun des essais ci-dessous n’a été lancé dans cette note.

**Question** — Hybrid conserve-t-il son avantage de coût quand on compte les dossiers manquants, les reprises et le temps de vérification ?

## Ce qu’on a déjà vérifié

- [Disponibilité des résultats](../2026-12-21_2254_disponibilite_et_non_inferiorite/README.md) — comparer des moyennes calculées sur des dossiers différents peut inverser le classement.
- [Retraits simulés sur LANCE 4.16](../2026-12-22_0123_rapport_lance/reproduction.md) — le choix des dossiers change la conclusion sur la qualité. Les retraits sont hypothétiques.
- [Exports SWE-bench](../2026-12-22_0108_classements_exports_2026/README.md) — garder les identifiants des tâches manquantes permet de vérifier quelles comparaisons restent possibles.

## Tests à faire, dans l’ordre proposé

| Idée à vérifier | Test | Ce qui ferait revoir la conclusion |
| --- | --- | --- |
| 1. Le bilan signale chaque dossier absent. | Geler une liste de dossiers fictifs. Retirer une sortie, puis toutes les sorties d’un même cas. Conserver un vrai score nul comme témoin. | Le cas disparaît du total prévu ou le bilan confond absence et zéro. |
| 2. Un lecteur peut vérifier le constat. | Faire juger à l’aveugle une même affirmation avec une pièce qui la confirme, la contredit, concerne une autre salle ou manque. Mesurer décision et temps de lecture. | Une pièce contradictoire suffit à faire accepter l’affirmation, ou le lecteur ne peut pas signaler l’incertitude. |
| 3. Le suivi distingue arrêt et perte de mesure. | Sur simulateur, garder le service joignable et croiser progression ou arrêt du procédé avec mesure fraîche ou périmée. | Le bilan déclare une continuité pendant un arrêt ou donne un verdict certain sur une mesure périmée. |
| 4. L’économie persiste après les reprises. | Comparer Rules, Hybrid et Full sur les mêmes cas simples et complexes. Compter chaque tentative, les tokens, les joules et les rapports livrés à temps et jugés corrects. | Le gain disparaît à qualité et livraison comparables. Si les mesures d’énergie manquent, laisser le coût énergétique indéterminé. |

**Premier essai à préparer** — reprendre le [pilote sur dossiers fictifs](../2026-12-21_2347_lance_surete_preuves_cout/protocole.md). Passer la note en actif lors de la revue de la liste des cas et des verdicts attendus, avant le premier essai.

**Point ouvert** — pour les [interruptions HTTP 403](../2026-12-19_0107_cadrage_article_systeme_usenix/README.md), retrouver les identifiants, le modèle et le nombre d’essais prévus avant de publier un taux. Conserver les échecs dans le calcul de disponibilité.
