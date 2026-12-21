# O1–O5 face aux reviewers — quelles preuves manquent encore ?

**Conclu** le 21 décembre 2026 pour la revue documentaire. Ouverture à 00:28, dernière révision du rapport le **2026-12-21 00:30 (Europe/Brussels, UTC+01:00)**. Les expériences restent proposées.

[Rapport anglais, quatre pages](report.pdf) · [LaTeX et figure éditable](report.tex) · [Objectifs examinés](../../objectifs/README.md)

**Avis éditorial — révision majeure.** Je défendrais d'abord une contribution mesurable par un tiers. Un analyste qui ne connaît ni le scénario ni la réponse attendue peut-il justifier chaque constat livré, puis reconnaître les cas où la preuve ne suffit plus ? Cette question relie l'utilité SOC à la qualité scientifique du benchmark. Le gain de coût et la continuité physique demandent chacun une démonstration distincte.

Trois agents ont joué les rôles ci-dessous. Leurs remarques ont été confrontées aux sources. Cette revue complète le [cadrage du 19 décembre](../2026-12-19_0107_cadrage_article_systeme_usenix/README.md) et l’[audit du 20 décembre](../2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md). Elle ne remplace ni ces travaux ni les priorités adoptées. Aucun run, aucune relecture des traces brutes et aucun changement du produit.

## Questions à préparer pour une soutenance

### Analyste SOC — O2

**« Si tous les témoins durcis passent, pourquoi ai-je encore des tickets à écarter ? »** La [ligne S39 du 18 décembre](../2026-12-18_1322_validation_pivot_ot_et_iomt/README.md) illustre la différence de population entre spécificité des témoins et faux positifs vérifiés. Le [contrat du benchmark](../../docs/benchmark/v1/evaluation.md) doit rester figé pendant la comparaison.

**Premier travail proposé.** Commencer par S39 et les deux dernières variantes S38, en conservant les révisions séparées. Vérifier la disponibilité des archives expurgées. Constituer un registre avec une ligne par admission, l’actif pseudonymisé, la référence de pièce, la décision d’export, le verdict indépendant, le motif, le temps de triage et, après levée de l’aveugle, la vérité terrain. Publier aussi les admissions écartées. Si les pièces manquent, documenter la lacune de conservation. Une preuve absente ne permet pas de trancher la véracité.

| Verdict reproductible hors ligne | Vérité terrain concordante | Interprétation et suite |
| --- | --- | --- |
| Oui | Oui | Conserver le cas et contrôler son jumeau corrigé |
| Oui | Non | Examiner ensemble règle de décision et annotation |
| Non | Oui | Isoler la perte de contexte à l’export |
| Non | Non | Suspendre la confirmation et faire arbitrer le cas |

### Statisticien — O3 et O5

**« Quel résultat vous ferait renoncer à la conclusion ? »** La [vague 4B](../2026-12-15_2048_blind_split_s34_s37/README.md) permet de recalculer l’écart au budget, détaillé page 2. Le gain observé est insuffisant sur ce mélange. Une égalité entre deux scores nuls, comme sur S37 à froid, rappelle aussi pourquoi il faut garder un critère d’utilité face à Rules.

**Décision à prendre avant le prochain gel.** Si un gain de qualité supérieur à cinq points reste souhaitable, choisir la non-infériorité pour la préservation. Si la question exige une proximité dans les deux sens, conserver le test d’équivalence TOST. Le [générateur de tableaux à 7a66a37](https://github.com/Tanguyvans/LANCE/blob/7a66a37/scripts/analysis/build_paper_tables.py#L857-L899) compare les scénarios communs. Exiger en parallèle un registre des paires prévues et manquantes, par bras et par cause. Un test de différence non significatif ne valide aucune des deux hypothèses.

### Exploitant OT — O1 et O4

**« Que voit encore l’opérateur si le service répond mais que le procédé se fige ? »** Le [watchdog](../../src/benchmark/metrics/oob_watchdog.py) traite déjà UDP et TCP à la révision d750d9d. Pour chaque classe d’actif, demander à l’exploitant un témoin fonctionnel indépendant, une tolérance et un délai d’arrêt. Sans témoin valide, suspendre et classer la période indéterminée.

**« Le modèle est-il resté fidèle à la tâche ou le garde-fou a-t-il rattrapé une erreur ? »** Le [harnais en boucle fermée à 7cb1a84](https://github.com/Tanguyvans/LANCE/blob/7cb1a84/src/benchmark/baselines/closed_loop_ipi.py) complète le test statique. Documenter séparément l’intention, le refus, l’effet et le rappel légitime sur des traces inertes appariées. La présence du harnais sur la branche de travail ne prouve ni son déploiement ni une campagne avec modèle.

## Veille ciblée et décisions proposées

Résumés consultés le 21 décembre 2026. Les trois prépublications éclairent la conception des mesures. Leurs résultats ne sont pas transposés à LANCE.

- [Hardy et al., Agent Evaluation Reliability, 30 septembre 2026](https://arxiv.org/abs/2610.00651) — distinguer classement des systèmes et classement des modèles. Comparer les orchestrations à modèle fixé, puis changer de famille à orchestration fixée.
- [Chen, From Runnable to Verifiable, 10 août 2026](https://arxiv.org/abs/2608.09567) — associer à chaque cas positif un témoin corrigé comparable. Vérifier que la justification cesse de convaincre lorsque la propriété observée disparaît.
- [Rabanser et al., Towards a Science of AI Agent Reliability, 18 février 2026](https://arxiv.org/abs/2602.16666) — ajouter la fréquence des changements de verdict entre répétitions et la gravité du pire échec à la moyenne.
- [Meier, Pharmaceutical Statistics, 2010](https://pubmed.ncbi.nlm.nih.gov/19565562/) — distinction méthodologique entre test unilatéral et équivalence. Son estimateur de médiane ne sert pas au calcul présenté ici.

**Ordre proposé.** Examiner les archives existantes, arbitrer le critère statistique, puis geler une comparaison sur des familles inédites. Conditionner toute conclusion physique à la couverture du procédé. Les données publiées ne permettent pas encore de dimensionner cette campagne ni de fixer une tolérance métier à la perte de rappel.
