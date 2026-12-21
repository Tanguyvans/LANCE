# Où le pipeline LANCE apporte-t-il une valeur mesurable ?

**Statut conclu** pour la revue et la réanalyse. Ouverture le 2026-12-21 à 00:48. Dernière révision du rapport le **2026-12-21 00:53 (Europe/Brussels, UTC+01:00)**. Les études proposées restent à mener.

[Rapport scientifique en anglais](report.pdf) · [LaTeX et graphique TikZ](report.tex) · [Calculs reproductibles](recalculate.py)

## Avis pour la discussion scientifique

**LANCE mérite d’être étudié comme système qui permet de mesurer quand l’assistance d’un modèle vaut son coût.** Les données montrent des cas où l’hybride conserve la qualité pour moins de tokens, d’autres où les scores chutent, et un cas où coût et qualité se dégradent ensemble. Aucune comparaison commune avec les principaux systèmes de la littérature ne permet de classer LANCE à leur égard.

Le contraste le plus utile pour ouvrir l’article se trouve page 2. Sur S24 et S27, les économies se ressemblent mais la qualité évolue différemment. La profondeur du scénario pourrait l’expliquer. La couverture des outils, la version et la variabilité des exécutions restent des explications concurrentes.

La page 3 montre pourquoi le classement à froid est fragile. Face à Rules, l’avantage moyen d’Hybrid change de signe quand on retire S34. Face à Full, il reste positif à chaque retrait. Ces retraits explorent la dépendance au choix des cas. Ils ne constituent pas des répétitions indépendantes. La consommation observée de ReAct est aussi bien inférieure à celle d’Hybrid, ce qui empêche d’isoler l’effet de l’orchestration.

## Sept pistes et objections à traiter

| Piste | Question que poserait un reviewer | Pièce qui ferait avancer la réponse |
| --- | --- | --- |
| Routage hybride | Sur quels cas le gain se répète-t-il ? | Courbes qualité et coût par famille sous budgets communs |
| Architecture et modèle | L’ordre des systèmes survit-il à un changement de modèle ? | Comparaison croisée avec versions fixes et répétitions appariées |
| Exécution locale | Le service reste-t-il autonome et utilisable sous charge ? | Inventaire des dépendances, latence, mémoire, énergie et débit utile |
| Sûreté OT | Une action bloquée peut-elle masquer une omission ? | Verdicts séparés sur l’effet, le rapport et la fonction physique |
| Preuve et analyste | La présentation seule explique-t-elle le gain ? | Rapport structuré témoin et décisions correctes par heure |
| IoTChainBench | À preuve identique, le format favorise-t-il un outil ? | Matrice des désaccords par format, origine masquée |
| Généralisation | A-t-on changé les instances, la topologie ou la famille ? | Résultats séparés par type de nouveauté |

**Priorité proposée.** Vérifier d’abord la neutralité du juge sur des dossiers expurgés. Si une même preuve change de verdict selon le format, suspendre toute conclusion comparative entre outils et examiner le désaccord. Si le verdict est stable, vérifier aussi qu’une preuve incomplète perd son crédit. Ensuite seulement, mesurer l’effet sur le lecteur et comparer les configurations. Les critères détaillés figurent page 5. Aucune priorité officielle n’a été modifiée.

## Sources et reproduction

Cette étude complète la [revue O1–O5](../2026-12-21_0028_revue_preuves_o1_o5/README.md), le [cadrage scientifique](../2026-12-19_0107_cadrage_article_systeme_usenix/README.md) et l’[audit des contributions](../2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md). Trois agents ont joué les rôles de reviewers. La bibliographie cliquable, page 6, précise la date et les sections consultées pour chaque publication. La recherche est ciblée, plusieurs sources sont des prépublications lues sur résumé. Aucune réplication des études externes.

- A — [Objectifs O1–O5](../../objectifs/README.md) et [contrat d’évaluation](../../docs/benchmark/v1/evaluation.md).
- B — [Étude 4.16](../2026-12-15-lance416-comparative-evaluation/README.md) et [export du 15 décembre](../2026-12-15-lance416-comparative-evaluation/data/results.json), évaluateur 2701b2b.
- C — [Campagne à froid, tableaux 4A et 4B](../2026-12-15_2048_blind_split_s34_s37/README.md), gel 4fbbd12.
- D — [Étude des premiers scénarios](../2026-12-07-routage-hybride-vs-regles-llm/README.md).
- E — [Validation OT et IoMT](../2026-12-18_1322_validation_pivot_ot_et_iomt/README.md), ligne S39.

Depuis ce dossier, `python3 recalculate.py` relit uniquement B et C avec la bibliothèque standard. Le premier calcul agrège les répétitions par scénario, le deuxième filtre les libellés de version, le dernier retire successivement chaque scénario à froid. Les chiffres de C sont arrondis dans la source. Le script ne sollicite ni modèle, ni API, ni réseau. Le PDF se compile avec `latexmk -pdf report.tex`. Aucun essai de laboratoire, accès aux traces brutes ou contrôle du déploiement dans cette étude.
