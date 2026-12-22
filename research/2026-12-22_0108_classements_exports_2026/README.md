# Les exports 2026 permettent-ils de répliquer la règle de classement de LANCE ?

**Conclu** pour l’examen des sources et le calcul des bornes. Ouverture le 2026-12-22 à 01:08 et revue le 2026-12-22. Dernière révision du rapport le **2026-12-22 01:11 (Europe/Brussels, UTC+01:00)**.

[Article](report.pdf) · [LaTeX et graphique TikZ](report.tex) · [Reproduction hors ligne](reproduction.md) · [Empreintes des entrées](inputs.sha256)

## Décision proposée pour l’article LANCE

Conserver la [règle initiale](../2026-12-21_2331_sensibilite_classements/README.md) dans la méthode avec son domaine précis. Pour deux scores binaires de même poids sur les mêmes tâches, elle garantit qu’une avance stricte survit à un retrait commun lorsque l’avance dépasse le nombre d’absences chez le second. Une tâche réussie par une méthode doit être distincte des absences de cette méthode. Une avance insuffisante demande de regarder les identifiants. Le vF1 continu de LANCE relève d’une analyse séparée.

Le **résultat supplémentaire** est la borne de la section 3 lorsque seul un système publie les absences. Le graphique montre, pour chaque comparaison exploitable, de combien le classement peut bouger à réussites fixées. Le signe reste indéterminé dans toute cette sélection. Le [cahier](reproduction.md) recalcule chaque intervalle et contrôle les extrêmes avec le code de l’étude précédente. Il s’agit d’une étude exploratoire sur les informations disponibles. Aucune conclusion sur la qualité relative des modèles ou une inversion effective.

## Ce que les sources permettent de citer

- **Verified** — [révision du 3 septembre 2026](https://github.com/SWE-bench/experiments/tree/40f164d5b8f1d249bf95a6df8b74b577fd8e519d/evaluation/verified). Le [dernier ajout multilingue](https://github.com/SWE-bench/experiments/commit/8fa0575cea71b5258b6cd211ee0a3f42a2f5fa1e) est distinct du dossier Verified. Le dépôt ne donne pas la cause du silence ultérieur. Les deux taux de 96–97 % avancés pour Astra et Opus 5.5 n’ont pas été établis. La [position d’OpenAI](https://openai.com/index/why-we-no-longer-evaluate-swe-bench-verified/) porte sur la contamination et la validité des tests.
- **Qualité des données** — la [fiche Gemini 3 Pro](https://github.com/SWE-bench/experiments/blob/40f164d5b8f1d249bf95a6df8b74b577fd8e519d/evaluation/verified/20260226_mini-v2.0.0_gemini-3-pro-high/metadata.yaml) et ses [résultats détaillés](https://github.com/SWE-bench/experiments/blob/40f164d5b8f1d249bf95a6df8b74b577fd8e519d/evaluation/verified/20260226_mini-v2.0.0_gemini-3-pro-high/per_instance_details.json) divergent. Traiter le désaccord comme une exclusion motivée en attendant une clarification de provenance. Le contrôle n’établit pas quel fichier est correct.
- **SWE-rebench** — le [classement de décembre](https://swe-rebench.com/) distingue taux moyen et réussite au moins une fois en trois essais. La [publication des trajectoires inspectée](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories/tree/ed7fa382d5a6bbdd1524a0fde184f76fc88982e8) couvre les campagnes du printemps et de juillet. Nous n’y avons pas trouvé le détail du duel de décembre. Le rapport cite aussi les limites des comparaisons entre versions de Terminal-Bench.
- **LANCE** — le [compte rendu historique, section 4.2](../2026-12-19_0107_cadrage_article_systeme_usenix/README.md) mentionne quatre blocages HTTP 403. Il ne justifie ni dix interruptions sur dix tentatives, ni leur attribution à un seul modèle. Le [protocole P2](../2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/02_p2_souverainete_moderation_antimem.md) décrit une proposition. Même si toutes les tentatives d’un bras étaient interrompues, leur retrait commun laisserait une comparaison indéfinie. Mesurer la [disponibilité](../2026-12-21_2254_disponibilite_et_non_inferiorite/README.md) sur tous les essais prévus.

## Validation et suite

Le 22 décembre, contrôle des noms des répertoires contre le manifeste, vérification des empreintes, des identifiants et des agrégats. Tests hors ligne sur `1ecd8b1`. Les deux tests du cahier et les treize tests de [l’analyse initiale](../../tests/test_paired_rank_sensitivity.py) ont réussi, y compris le recalcul avec les entrées historiques. Pour les rejouer ensemble, préparer les entrées de 2025 selon l’étude initiale, conserver `SWE_RESULTS_DIR` puis ajouter `tests/test_paired_rank_sensitivity.py` à la commande pytest du cahier. Aucun parcours d’agent, modèle ou équipement sollicité.

Prochain test proposé pour une publication autonome — figer la grille des essais attendus du printemps 2026 et faire qualifier les trajectoires manquantes avant de calculer les inversions. Vérifier si la règle réduit le travail de revue à conclusions inchangées. Ce test n’a pas été réalisé. Aucune modification du produit ni des objectifs.

Un agent distinct a examiné la source, le cahier et les trois pages rendues. Après clarification de l’indétermination dans le résumé et du dénominateur de livraison dans la conclusion, il a vérifié la version finale de 01:11. Cette relecture interne ne vaut pas évaluation externe.
