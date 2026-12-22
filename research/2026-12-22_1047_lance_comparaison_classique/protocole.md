# Quel bénéfice justifie l’ajout d’un LLM local dans LANCE ?

[Note et résultats](README.md) · [Contrôles reproductibles](tests.md) · [Objectifs](../../objectifs/README.md)

**Proposition du 22 décembre 2026 à préenregistrer.** Cette étude porte sur la lecture de dossiers expurgés hors ligne. Les expériences comparatives avec modèles et lecteurs humains restent à faire. Le pilote de calcul ne vaut pas validation d’une méthode.

## 1. Distinguer quatre questions

| Question | Ce qui varie | Ce qui reste fixe | Ce qui réfuterait l’interprétation proposée |
| --- | --- | --- | --- |
| Le modèle lit-il mieux les pièces ? | Lecteur classique ou LLM | Même affirmation, mêmes pièces, mêmes droits de réponse | Le gain apparaît seulement après filtrage |
| Le texte libre justifie-t-il le modèle ? | Tableau normalisé ou note équivalente | Même contenu vérifié, même lecteur, même correction | L’avantage relatif du modèle ne change pas avec la présentation |
| Faut-il lui confier certains dossiers ? | Tous, aucun, sélection ciblée ou aléatoire | Même lot et réponses préalablement gelées | Le renvoi ciblé ne bat pas le tirage au même coût |
| L’auditeur va-t-il plus vite ? | Rapport issu de chaque méthode | Même tâche, présentation commune, budget de revue | La charge est transférée à la relecture ou le rappel se dégrade |

**Contraste principal proposé.** Sur des notes techniques inédites, le lecteur LLM fournit-il plus de réponses exactes et justifiées par dossier prévu que le meilleur lecteur classique choisi sur le développement, avant le filtre du produit ? Les trois autres questions sont secondaires. Le vF1 de campagnes complètes dépend de ce qui a été collecté en amont. L’expérience de lecture maintient cette collecte identique.

## 2. Une comparaison classique crédible

| Bras | Définition à figer | Pourquoi le conserver |
| --- | --- | --- |
| Règles documentaires | Rapprochement par équipement, unité, fenêtre temporelle, fraîcheur, source commune et conflits. Recherche de pièces complémentaires et abstention explicite. | Contrôle déterministe complet, différent de l’ancienne méthode d’audit Rules |
| Classifieur statistique | Régression logistique régularisée sur champs disponibles et groupes de mots ou de caractères. Estimation de l’appui de chaque pièce puis agrégation annoncée, seuil d’abstention calibré sur développement. | Éprouver le gain face à une méthode qui apprend aussi du texte |
| LLM local | Version, paramètres, consigne, exemples, limites de contexte et règle d’arrêt figés. Une décision structurée et des références explicites. | Isoler le remplacement du lecteur |
| Expert | Relecture aveugle avec le même lot et la même limite de temps. Lecteurs distincts des annotateurs de référence. | Établir le temps de contrôle humain |

Donner les mêmes identifiants de pièces et les mêmes choix de réponse à tous. Autoriser les méthodes classiques à citer plusieurs pièces, à s’abstenir et à bénéficier des mêmes transformations documentées. Aucune annotation de référence dans le prétraitement. Fournir aux bras les mêmes exemples de développement, documenter séparément les connaissances préalables, le coût d’annotation et les heures de réglage. Choisir le meilleur bras classique admissible sur validation, publier aussi chaque bras séparément. Éviter de choisir après coup le meilleur par dossier.

Un scanner classique peut être évalué comme **système** à partir de ses rapports archivés. Il ne répond pas à une consigne de lecture. Dans cette seconde étude, conserver les sorties natives, déclarer la tâche et le périmètre communs, puis noter en aveugle les mêmes affirmations au moyen d’adaptateurs de format vérifiés. Publier séparément périmètre commun et couverture du plan entier, avec les cas non pris en charge. L’absence de pièce ou de sortie ne prouve aucune absence du phénomène. Aucune conclusion sur la valeur propre du LLM à partir de cette seule comparaison.

## 3. Construire les dossiers avant d’ouvrir le test

**Unité.** Une affirmation, un équipement pseudonymisé et une fenêtre. Pour chaque famille, produire une table et une note technique contenant exactement les mêmes faits. Un rédacteur indépendant prépare la note et un second vérifie l’équivalence sans connaître la méthode qui la lira. Les variantes d’un même original, les copies de sources et les répétitions d’un équipement restent dans le même lot. Séparer développement, validation et test par famille et provenance. Écarter du test réservé les grilles publiques utilisées ici.

Exemple de contrôle de construction. On demande si la température du local A dépassait 24 °C à 10 h, avec un âge maximal de 5 s. Le relevé indépendant de référence reste masqué. P1 désigne une lecture à 26 °C dans A à 09:59:58. P2 indique 20 °C dans B à la même seconde.

| Modification du dossier visible | Attente documentaire |
| --- | --- |
| Inverser P1 et P2 ou réécrire les heures sans changer leur sens | Oui, avec P1 |
| Remplacer A par B dans P1 | Pièces insuffisantes |
| Garder P1 et attribuer P2 au local A, à fiabilité égale | Contradiction, suspendre le verdict |
| Remplacer 26 par 24 dans P1, garder P2 dans B | Non, avec P1 |
| Recopier P1 dans un autre format | Même verdict, une seule source indépendante |

Les contrôles testent l’invariance et la sensibilité à une modification décisive. Le lot réservé doit inclure des archives nouvelles, avec formulations hétérogènes, plusieurs pièces nécessaires, incohérences, valeurs absentes et décisions négatives étayées. Mesurer aussi la performance sur les cas simples. Un lot composé uniquement des échecs des règles avantagerait artificiellement le LLM.

Conserver trois références distinctes. Un témoin indépendant établit l’état réel quand il est connu. Deux annotateurs jugent ce que permettent les pièces, sans voir ce témoin ni les prédictions. Ils listent les jeux de citations suffisants, publient les désaccords puis les font arbitrer. Enfin, un journal enregistre les pièces réellement accessibles à chaque lecteur. Un dossier de vérité inconnue reste dans le registre. Fixer la population à vérité arbitrable avant toute prédiction, publier la proportion exclue et évaluer séparément la justification documentaire sur l’ensemble.

## 4. Localiser le gain

**Neutralité du correcteur.** Permuter l’ordre des pièces, les identifiants opaques, le format et les noms de méthodes. Tester en parallèle retrait d’une justification, pièce périmée et référence introuvable. Si une transformation sans changement de sens modifie le verdict du correcteur, suspendre le classement sur cette population, expliquer la divergence puis geler une nouvelle version. Publier réponse native, conformité au format, normalisation syntaxique partagée et refus. Interdire toute invention de citation, de niveau de preuve ou de réponse manquante par l’adaptateur.

**Lecture et filtre.** Juger d’abord le sens et les citations de la réponse brute, en aveugle. Imposer ensuite la même règle d’admission sans vérité cachée sur chaque sortie. Une lecture non interprétable reste une erreur de format. Le filtre peut rejeter, jamais compléter. Pour chaque méthode m, noter son taux de réponses exactes et justifiées avant (B_m) et après (F_m). Pour LLM L et classique C, publier les trois termes de l’identité suivante.

```text
F_L − F_C = (B_L − B_C) + [(F_L − B_L) − (F_C − B_C)]
```

Le terme entre crochets mesure la différence des effets du filtre. Une perte plus forte du classique peut créer un avantage final à scores bruts égaux. Le [test de calcul](tests.md) illustre cette situation. Pour évaluer le rôle de la rédaction, calculer aussi (B_L − B_C) sur les notes moins le même contraste sur tables. Un gain restreint au texte appuie l’intérêt de lire des notes hétérogènes. Il ne suffit pas à démontrer une meilleure inférence sur des faits déjà structurés.

**Sélection des pièces.** Dans un essai séparé, garder le lecteur fixe et masquer des pièces accessibles sur demande. Comparer un ordre fixe, un tirage sans remise et la sélection proposée à nombre de consultations égal puis à durée égale. Le [pilote précédent](../2026-12-22_1031_lance_preuves_budget/README.md) montre pourquoi imposer la même part de dossiers commencés. Ce test mesure un choix de pièces.

**Sélection des dossiers.** Pour chaque dossier i, enregistrer une seule fois les deux réponses indépendantes, sans mémoire entre dossiers. Soit J la réussite binaire et R le renvoi vers L décidé avec les seules informations disponibles avant ce renvoi. Geler sur le développement la règle de renvoi et son budget k. Reconstituer C partout, L partout, renvoi ciblé et k renvois uniformes sans remise. Sans contraintes supplémentaires, sur N dossiers, on obtient les effets suivants par rapport à C partout.

```text
gain ciblé         = somme_i R_i × (J_Li − J_Ci) / N
gain moyen aléatoire = (k/N) × somme_i (J_Li − J_Ci) / N
```

Compter les corrections et les régressions séparément. Si des quotas par famille sont obligatoires, tirer dans chaque famille avec les mêmes quotas et remplacer k/N par la fraction locale. Ce rejeu mesure l’affectation à réponses fixes. Une seconde comparaison doit apparier le coût réel, incluant la lecture classique préalable, les renvois et les échecs. Un même nombre d’appels ne garantit pas la même facture.

## 5. Règle de décision et livrables

- **Mesure principale.** J vaut 1 pour un oui ou non exact appuyé par un jeu suffisant de pièces consultées, sans contradiction non résolue. Sinon J vaut 0. Diviser par tous les dossiers prévus de la population arbitrable fixée avant test, y compris les absences de réponse. Publier séparément abstentions justifiées, erreurs d’exécution, réponses exactes sans justification, erreurs factuelles, décisions injustifiées et rappel des cas décidables. Distinguer dossiers ouverts, réponses fermes et livraisons.
- **Coût et sûreté.** Même information et même échéance d’abord, puis comparaison à budget identique et à qualité cible identique. Publier temps de calcul, temps humain, énergie mesurée si disponible, tokens, reprises et préparation séparément. Le coût par réussite est indéfini sans réussite ou si le coût manque. Les contraintes de sûreté du projet restent impératives. Des tests sur dossiers ne démontrent pas la continuité d’un procédé.
- **Incertitude.** Avant le lot réservé, dimensionner sur la dispersion entre familles du pilote. Fixer l’effet minimal utile δ, le plafond d’erreurs, la couverture minimale, le budget et la pondération des familles avec les destinataires. Verrouiller le modèle, les seuils et versions. Comparer les différences appariées, avec rééchantillonnage par famille en gardant les répétitions ensemble et analyse de retrait d’une famille. Trop peu de familles implique un bilan descriptif. Une seule hypothèse principale, les autres analyses restent exploratoires.
- **Décision proposée.** Revendiquer un gain de lecture si la borne basse de l’intervalle apparié à 95 % dépasse δ et que les limites de coût, couverture et erreurs sont respectées sur le lot réservé. Un intervalle chevauchant δ reste inconclusif. Pour conclure à l’équivalence, exiger un test dédié avec marges annoncées. Les critères O3 sur vF1 et tokens restent à éprouver séparément au niveau du système.
- **Traçabilité.** Publier une ligne par dossier prévu, format, lecteur et répétition avec famille, identifiants, version, statut de livraison, verdict brut, références citées, verdict après admission, motif du refus, votes arbitrés, temps et coûts. Conserver les tentatives dans une table liée. Réconcilier aussi par exécution les compteurs historiques de [l’archive](README.md#ce-que-montrent-les-contrôles). Geler le tout avant ouverture du test. La collecte avec modèle est réservée à l’instance autorisée du mini-PC. Aucun modèle lancé ici.

## Appuis méthodologiques

[Ribeiro et al., CheckList, ACL 2020](https://aclanthology.org/2020.acl-main.442.pdf) pour les tests d’invariance et les modifications ciblées. [Geifman et El-Yaniv, SelectiveNet, ICML 2019](https://proceedings.mlr.press/v97/geifman19a.html) pour le rapport entre risque et couverture avec abstention. [Clertant et al., AISTATS 2019](https://proceedings.mlr.press/v89/clertant19a.html) pour la décision séquentielle sous contrainte de coût. Consultation ciblée le 22 décembre 2026, introduction du premier article et résumés des deux autres. Leur portée méthodologique ne valide aucun gain sur LANCE.
