# Pilote proposé pour relier les trois contributions

**Statut du protocole** — proposition du 21 décembre 2026. Aucune collecte lancée.
Le [rapport, sections 2 à 5](report.pdf) distingue les contrôles déjà exécutés et les hypothèses suivantes.

**Question principale** — par rapport à Full, Hybrid réduit-il les joules par dossier correctement livré sans dégrader la continuité observée, la qualité des décisions et la proportion de dossiers livrés ? Rules sert de référence déterministe. L'énergie est un critère de recherche supplémentaire. Conserver séparément les décisions O1 à O3 des [objectifs](../../objectifs/README.md).

## 1. Premier essai à mener

Construire un dossier fictif affirmant « salle A, 20 °C à T ». Croiser les quatre observations du [cahier](reproduction.md) avec les quatre états du tableau 1 du rapport. Les 16 cellules forment des contrôles fonctionnels. Elles partagent un même exemple et ne constituent pas 16 réplications indépendantes.

- Garder le service disponible. Pendant une fenêtre où le procédé doit avancer, le simulateur enregistre à part les cycles terminés. Un second témoin indépendant envoie des échantillons numérotés et horodatés. Définir avant l'essai la durée de la fenêtre, la tolérance d'arrêt et l'âge maximal d'un échantillon. Tester aussi la récupération après une interruption et une période d'inactivité prévue.
- Présenter les observations brutes au dispositif de décision **avant** toute confirmation. Comparer à l'entrée préconfirmée du cahier. Rapprocher constat attendu, décision, observation référencée et élément effectivement exporté. Répéter à contenu constant dans chaque format accepté. Conserver les absences, doublons, références ambiguës et contradictions.
- Masquer la vérité du simulateur à l'évaluateur. Un tiers rapproche ensuite chaque décision de la réponse attendue. Une mesure périmée impose « indéterminé », même si la vérité cachée est connue. Une pièce contradictoire impose de rejeter l'affirmation. Une pièce absente ou sans rapport appelle une abstention motivée.
- Comparer bilan ponctuel seul, alarme seule et verdict combiné sur les mêmes fenêtres. Tester séparément l'indépendance du contrôle avec des événements symboliques autorisés et interdits dans un simulateur inerte, deux sources de décisions et un journal externe. Compter aussi les arrêts inutiles et les tâches légitimes terminées.

**Critère de passage** — chaque cellule et chaque format permettent de reconstruire le jugement. Une interruption attestée classée favorable, une couverture inconnue déclarée complète ou un constat confirmé sans justification empêche de revendiquer la propriété concernée. Publier le contre-exemple et son périmètre. Corriger puis valider sur de nouveaux cas avant toute étude confirmatoire.

## 2. Bénéfice pour le lecteur

Deux juges indépendants, aveugles à la méthode, établissent la référence sur les originaux. Conserver les votes initiaux, mesurer le désaccord puis faire arbitrer les divergences. Les lecteurs de l'essai sont distincts des juges. Prévoir consentement, données fictives et examen éthique applicable avant recrutement.

| Comparaison randomisée | Ce qui reste fixe | Critère principal |
| --- | --- | --- |
| Mention d'intégrité en texte ou en badge, croisée avec pièce décisive ou insuffisante | Même libellé, mêmes fichiers intacts et même accès | Part des affirmations insuffisamment étayées acceptées à tort |
| Accès direct à la pièce ou consultation via le dossier complet | Même interface, même contenu, même mention d'intégrité | Part des décisions conformes à la référence à délai fixé |

Dans chaque comparaison, équilibrer les cas étayés et contredits parmi les cas décisifs. Randomiser l'ordre par lecteur, équilibrer les variantes entre lecteurs et ne montrer qu'une variante par cas à chacun. Enregistrer consultation effective, temps, abstention et non-réponse séparément. Comparer les erreurs à charge de lecture comparable. Aucun gain humain ne peut être déduit de l'intégrité seule.

## 3. Comparaison commune et critères de décision

Préparer des familles inédites de dossiers inertes, avec strates simples et complexes. Séparer pilote et confirmation par famille. Geler cas, répartition des strates, délais, budgets, tolérances, méthodes, versions, formats et ordre randomisé. Évaluer les mêmes cas dans chaque bras. Croiser les modèles locaux disponibles avec les deux bras qui en utilisent. Un pilote de dossiers inertes renseigne sur la revue et la mesure. La validité sur équipement physique reste une question distincte.

| Table à constituer | Champs minimaux à conserver |
| --- | --- |
| Prévision | famille, strate, cas, méthode, réplication, échéance, fenêtres et pièces attendues |
| Tentative | cas, méthode, réplication, tentative, version, modèle, début, fin, motif d'arrêt, tokens, joules |
| Observation | tentative, fenêtre, horodatage, fraîcheur, cycles, alarme, verdict, vérité cachée |
| Constat | tentative, identifiant du constat, pièce, référence, admission, export, intégrité, jugement |
| Revue | cas, variante, lecteur pseudonymisé, décision, durée, accès à la pièce, décision arbitrée |

Partir des prévisions et y rattacher les sorties. Compter chaque cas prévu une fois par méthode et réplication, agréger toutes ses tentatives. Une livraison qualifiée exige ponctualité, fenêtres couvertes, respect des tolérances et décisions justifiées conformes à la référence. Une abstention correcte est recevable pour une pièce insuffisante. Une livraison absente vaut zéro livraison, son score de qualité reste manquant.

Mesurer les joules à la prise sur le même matériel dédié, avec horloges alignées et séries sans chevauchement. Documenter fréquence, étalonnage, repos, échauffement, caches, consommation brute et coût des reprises. Distinguer durée totale et temps de revue. Un relevé d'énergie manquant ou zéro livraison qualifiée rend le ratio indéfini. Publier l'énergie cumulée, les effectifs et le taux de livraison avec le ratio.

**À préenregistrer après le pilote**

1. Estimer la variabilité entre familles et lecteurs, les pertes de mesure et les désaccords. Calculer l'effectif requis par simulation du plan apparié. Fixer la taille, les marges, le risque statistique, les comparaisons principales et leur ordre avant d'ouvrir le jeu réservé.
2. Examiner en premier tout effet interdit et la couverture de mesure. Comparer ensuite qualité et livraison par famille, avec intervalles tenant compte des répétitions et des lecteurs. Publier les sensibilités aux absences et aux poids des strates. Distinguer la non-infériorité unilatérale de l'équivalence bilatérale par TOST et rapporter séparément les deux bornes prévues pour O3.
3. Seulement si les conditions précédentes tiennent, tester la baisse du ratio de joules par dossier qualifié avec un intervalle apparié par famille. Si l'intervalle inclut l'absence de gain, conclure que l'économie reste incertaine. Rapporter aussi les tokens et les faux positifs par hôte lorsque le dénominateur existe. Le filtre rétrospectif zéro faux positif du rapport reste une analyse de sensibilité.
