# Quand confier le choix d’une pièce à un agent ?

[Résultats du pilote](README.md) · [Calculs](tests.md) · [Comparer les lecteurs](../2026-12-22_1047_lance_comparaison_classique/protocole.md)

**Plan proposé le 22 décembre 2026 pour O2, O3 et O5.** L’agent étudié consulte uniquement des documents déjà archivés. Il peut choisir une pièce autorisée, s’arrêter ou demander une revue humaine. Le protocole porte sur l’utilité de cette liberté de choix pour un analyste.

## Où essayer en priorité dans LANCE

| Situation dans un rapport | Premier choix à comparer | Raison et test décisif |
| --- | --- | --- |
| Référence explicite, identité de l’équipement, date et unité sans ambiguïté | Règles documentaires | La grille fictive permet déjà de choisir par condition simple. Vérifier les changements d’identifiants et d’ordre. |
| Quelques pièces courtes, toutes accessibles ensemble | Lecture en une passe, avec et sans modèle | Si le dossier tient en mémoire et que tout lire coûte peu, la boucle doit justifier ses appels supplémentaires. |
| Audit-the-Diff, alerte disparue entre deux rapports et journal de maintenance en prose | Candidat prioritaire pour un agent de lecture | L’historique peut révéler un changement de référence ou une interruption de collecte. Mesurer si la pièce choisie distingue réellement ces situations à budget égal. |
| Pièces hétérogènes, plusieurs noms pour un équipement, comptes rendus rectificatifs | Règles, recherche textuelle classique puis choix séquentiel | Comparer les citations nécessaires retrouvées, les confusions d’équipement et les minutes de vérification. |
| Pièce déterminante indisponible ou sources inconciliables | Verdict indéterminé et revue humaine | Un appel supplémentaire ne peut pas produire la pièce manquante. Contrôler les affirmations injustifiées et la bonne orientation vers un lecteur. |

### Premier lot proposé pour Audit-the-Diff

Réutiliser la [question de clôture](../2026-12-22_0144_lance_suivi_corrections/README.md) sur des dossiers anonymisés et inertes. Une alerte fictive de température est présente lundi, absente mardi et présente mercredi. Le lecteur voit les deux bilans et un inventaire de pièces aux identifiants opaques. L’extrait du journal de mardi peut mentionner un renommage du capteur, une perte de collecte ou une mesure conforme. L’agent doit choisir, parmi les pièces accessibles, celle qui permettra de justifier la conclusion sur mardi.

1. Constituer des variantes avec mesure valide, pièce périmée, homonyme, rupture de collecte et vraie contradiction. Prévoir des cas où les mêmes pièces visibles correspondent à des histoires physiques différentes. Une réponse exacte par hasard ne gagne aucun crédit documentaire.
2. Deux annotateurs indépendants travaillent sur le dossier complet et indiquent **tous** les ensembles minimaux de pièces suffisants. Un relevé indépendant et masqué établit les faits quand il existe. Un changement ponctuel de température ne suffit jamais à attribuer une réparation. Conserver votes, désaccords et arbitrage.
3. Scinder les lots par équipement et provenance avant réglage. Garder les variantes ensemble. Masquer toute réponse dans les noms de fichier et vérifier le comportement après permutation. Rendre l’inventaire initial identique et journaliser ce qui est visible à chaque décision. Geler par avance budgets, délais, versions et critères d’arrêt.

## Séparer choix, arrêt et lecture

Le même lecteur final, aveugle à l’origine du lot de pièces, reçoit les références choisies dans un ordre canonique. Le modèle sélectionneur ne rédige pas la réponse de ce premier essai. Noter aussi si le lot choisi contient au moins un ensemble suffisant selon les juges. Cet indicateur reste calculable même si le lecteur final se trompe.

| Bras proposé | Décision sur les pièces | Ce que la comparaison isole |
| --- | --- | --- |
| Ordre fixe | Choix fréquent appris sur développement et gelé | Avantage d’une bonne source par défaut |
| Règle conditionnelle | Identité, date, références croisées et recherche lexicale sur les textes déjà visibles | Valeur d’une adaptation classique |
| Même LLM, plan initial | Choix des pièces en une fois d’après l’inventaire | Effet du modèle avant retour d’information |
| Même LLM, plan conditionnel initial | Le modèle fournit à l’avance une règle de choix parmi des conditions prédéfinies, appliquée sans nouvel appel | Une règle préparée suffit-elle ? |
| Même LLM, choix séquentiel | Le modèle revoit son choix après lecture de la première pièce | Valeur d’une nouvelle décision après observation |
| Dossier complet | Toutes les pièces en une passe si elles tiennent dans le contexte | Référence à budget distinct, avec coût réel affiché |

Pour isoler le bénéfice du retour d’information, ajouter un témoin à même nombre d’appels où le modèle peut réexaminer son plan sans lire la pièce intermédiaire. Ne pas lui donner un contenu factice trompeur. Comparer ensuite les mêmes choix avec arrêt anticipé activé ou désactivé. À budget fixe, faire commencer tous les dossiers. Pour l’étude économique, fixer une qualité cible et compter aussi les consultations infructueuses, la gestion des échecs et la revue humaine.

## Quand retenir l’agent

Sur les cas décidables à référence connue, publier la différence appariée de décisions exactes et justifiées par dossier prévu. Sur tous les cas, distinguer couverture, abstentions, clôtures sans justification et défauts de livraison. Imposer les mêmes limites de coût et d’erreur. Publier temps total et humain, appels, tokens et énergie lorsque mesurable. Un prix identique par consultation est une hypothèse du pilote. Deux lectures groupées et deux consultations successives n’ont pas nécessairement la même latence.

Fixer sur développement l’effet pratique minimal, le meilleur comparateur classique, la marge de qualité et le budget principal. Dimensionner le lot réservé selon la dispersion entre familles. Comparer les écarts avec intervalles appariés par famille, conserver reprises et cas sans réponse. Rapporter les résultats par famille et les changements de classement lorsqu’on en retire une. Ne jamais dimensionner l’étude à partir des répétitions artificielles de la grille.

- **Gain contre le plan fixe seul.** L’information intermédiaire paraît utile. Vérifier la règle conditionnelle avant de justifier un agent.
- **Égalité avec la règle à marges établies.** Conserver la règle si elle coûte moins cher.
- **Gain face à la règle et au modèle sans retour d’information.** Retenir le choix séquentiel pour les familles où l’avantage reste supérieur au seuil utile sur le lot réservé, sans dégrader la couverture ni dépasser le plafond d’erreurs. Si le coût augmente, publier le surcoût par décision supplémentaire.
- **Résultat imprécis.** Conclure que la valeur de l’agent reste indéterminée. Aucune extrapolation à l’audit complet ni à la sûreté du procédé.

L’évaluation conjointe de la qualité, du coût et du risque de surapprentissage suit les questions soulevées par [Kapoor et al., AI Agents That Matter, v1, 1er juillet 2024](https://arxiv.org/abs/2407.01502v1), résumé consulté le 22 décembre 2026. Le plan proposé ici reste à exécuter sur le mini-PC autorisé.
