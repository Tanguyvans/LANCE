# De la grille fictive au benchmark de preuves IoT/OT

[Retour à la note](README.md) · [Grille et tests](tests.md) · [Objectifs O2, O3 et O5](../../objectifs/README.md)

**Plan proposé le 22 décembre 2026.** Les contrôles de calcul sont terminés. Les dossiers indépendants, les mesures humaines et la comparaison de LANCE restent à produire. Deux contributions sont évaluables séparément.

## 1. Un benchmark qu’un tiers peut corriger

**Unité.** Une affirmation datée sur un équipement et une fenêtre, avec des pièces consultables séparément. Exemple de suivi d’une correction, inspiré du [pilote précédent](../2026-12-22_0144_lance_suivi_corrections/README.md) — « Le dépassement signalé hier avait disparu à 10 h ». Un enregistrement valide à 10 h 30 ne tranche pas ce point. Distinguer une mesure ponctuelle d’une preuve de retour durable à la normale.

**Trois jugements distincts.**

1. Un enregistrement de référence indépendant et masqué indique ce qui s’est réellement passé, quand on le sait. Si la référence manque, conserver le cas et déclarer la vérité inconnue.
2. Deux personnes évaluent indépendamment les pièces complètes disponibles pour l’audit. Elles ignorent la méthode et la vérité cachée. Elles codent « étayé », « réfuté », « contradictoire » ou « insuffisant », avec les justifications minimales admises. Publier leurs accords, désaccords et arbitrages.
3. Le correcteur rapproche la réponse des pièces effectivement consultées et citées. Il distingue une décision défendable au moment de la lecture, une contradiction ailleurs dans le dossier et une réponse exacte par hasard. Consigner séparément abstention volontaire, erreur d’exécution et dossier non traité.

| Élément à publier après anonymisation | Contenu minimal |
| --- | --- |
| Plan figé | Identifiant opaque, équipement pseudonymisé, famille, affirmation, fenêtre, unité et tolérance |
| Pièces consultables | Source et origine commune éventuelle, équipement, mesure, unité, horodatage, statut de disponibilité |
| Journal de consultation | Méthode, dossier, ordre, requête, réponse ou échec, coût et nouvelle tentative |
| Réponse | Oui, non ou abstention, motif, identifiants des pièces et passages cités |
| Référence séparée | Vérité cachée, votes initiaux, justification arbitrée, jeux de pièces acceptables |

**Cas à conserver.** Apparier une mesure recevable à une variante périmée, absente, contradictoire, attribuée au mauvais équipement ou recopiée d’une source commune. Déplacer une pièce valide entre A et B. Inclure des dossiers où plusieurs pièces sont indispensables. Les variantes d’un même original restent dans le même lot. Séparer le développement et l’évaluation par famille d’équipement et par provenance des traces. Réserver les pièces à un lecteur hors ligne avec accès journalisé. Vérifier qu’aucun nom, ordre fixe ou identifiant ne prédit le verdict à lui seul.

**Critère de publication.** Faire reconstruire les scores par une autre équipe à partir des entrées, de la référence et des journaux seuls. Publier les contre-exemples et le désaccord des juges. Si la référence change selon le lecteur, isoler les cas ambigus et présenter les deux lectures. Le pilote partage une même grille entre deux exemples. Il ne valide ni la diversité des cas ni la reproductibilité interéquipes.

## 2. Combien de conclusions obtient-on à coût égal ?

Comparer sur les mêmes archives inertes une règle fixe, une règle simple de fraîcheur et d’identité, une sélection aléatoire et une sélection adaptative. Appliquer le même correcteur à toutes. Comparer d’abord le choix des pièces à règle de décision constante. Puis fixer les pièces pour comparer les lecteurs. Utiliser les sorties archivées Rules, Hybrid et Full uniquement lorsque l’affirmation, la fenêtre et les sources sont appariables. Documenter les pertes sur le plan initial.

- **Couverture imposée.** Tous les dossiers doivent recevoir une première consultation. Le témoin répartit uniformément les demandes restantes sans remise entre les dossiers, sans voir la réponse initiale. Vérifier la répartition par famille et par criticité.
- **Couverture libre.** Autoriser les dossiers intacts et ajouter le témoin qui lit entièrement un sous-ensemble uniforme. Signaler explicitement les familles omises. Les deux régimes répondent à des besoins différents.
- **Coût.** Verrouiller le budget avant lecture. Débiter aussi les demandes infructueuses et les reprises. Mesurer séparément temps humain, temps machine, tokens et énergie lorsque disponibles. Faire varier le prix relatif des sources et la fréquence des contradictions. Une hypothèse de coût unitaire ne remplace aucune mesure en secondes.

Pour N dossiers prévus, publier les nombres de dossiers commencés R, de décisions fermes D, de décisions justifiées J et de décisions injustifiées U. Rapporter R/N, D/N, J/N et U/N. Donner aussi U/D si D est positif. Une absence de réponse ne compte jamais comme une réussite. Si la vérité est connue, publier séparément les décisions exactes et justifiées, les erreurs factuelles malgré preuve recevable et les réponses exactes sans preuve. Donner le taux de vérité inconnue par méthode. Ne pas calculer le coût par conclusion exacte et justifiée si ce nombre est nul ou le coût incomplet.

**Hypothèse à réfuter.** À budget, couverture minimale et plafond de décisions injustifiées fixés avant collecte, la sélection adaptative augmente J/N face au meilleur témoin admissible prédéfini sur le lot de développement. Sur le lot réservé, comparer les différences appariées avec intervalles tenant compte des familles et des répétitions. Séparer au préalable budgets exploratoires et budget principal. Dimensionner le test à partir de la variabilité entre familles indépendantes. Ne pas traiter les variantes comme des réplications. Un zéro observé sur quelques cas ne garantit aucun risque nul.

**Décision.** Si l’avantage disparaît face au tirage aléatoire admissible, à coût humain égal ou sur familles inédites, le gain de la méthode reste à établir. Le corpus annoté et reproductible garde un intérêt propre si d’autres équipes peuvent s’en servir pour départager les approches.

## Positionnement à vérifier plus largement

[FEVER, Thorne et al., NAACL 2018](https://aclanthology.org/N18-1074/) évalue déjà une étiquette accompagnée de preuves textuelles. [Clertant et al., AISTATS 2019](https://proceedings.mlr.press/v89/clertant19a.html) étudient les décisions séquentielles sous contrainte de coût. La [RFC 9334, section 10, janvier 2023](https://www.rfc-editor.org/rfc/rfc9334.html#section-10) traite la fraîcheur des preuves dans le contexte de l’attestation à distance. Cette analogie ne certifie pas une mesure de capteur. Pages consultées le 22 décembre 2026, résumés pour les deux articles. Cette lecture ciblée laisse ouverte la nouveauté du couplage entre provenance industrielle, couverture minimale et budget de revue.
