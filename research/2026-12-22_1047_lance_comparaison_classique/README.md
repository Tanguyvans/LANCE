# LANCE — quelle part du résultat revient au modèle de langage ?

**Conclu** pour les contrôles hors ligne. Revue du 22 décembre 2026. La comparaison de lecteurs sur dossiers inédits reste proposée.
Ouverture le 2026-12-22 à 10:47. Dernière révision du rapport le 2026-12-22 10:50 (Europe/Brussels, UTC+01:00).

[Protocole des expériences](protocole.md) · [Calculs et tests reproductibles](tests.md) · [Synthèse PDF](report.pdf) · [LaTeX et schéma](report.tex) · [Objectifs O2, O3 et O5](../../objectifs/README.md)

**Pourquoi envisager un LLM ?** Pour lire des notes hétérogènes lorsque les informations utiles sont réparties entre plusieurs pièces. Si un tableau normalisé et des règles produisent une qualité équivalente à moindre coût, cette voie est préférable. Le premier test doit déterminer si le modèle améliore la décision sur les mêmes pièces, avant le filtre du produit.

## Ce que montrent les contrôles

Les valeurs ci-dessous se recalculent avec le [cahier du 22 décembre](tests.md). La comparaison historique et les contrôles fictifs répondent à des questions distinctes.

1. **Le résultat moyen dépend de S34.** Sur les [quatre premiers essais par méthode](../2026-12-15_2048_blind_split_s34_s37/README.md#L47-L63), Hybrid gagne une fois contre Rules, perd une fois et fait deux égalités. L’écart moyen de vF1 calculé sur les valeurs publiées passe de +6,38 points à −1,03 si on retire S34. Les quatre cas restent inclus. Ce contraste porte sur deux systèmes complets.
2. **Les faux positifs publiés ne suffisent pas à reconstruire le score.** Sur 16 cellules renseignées, S34 Hybrid et S35 Full sont incompatibles avec l’hypothèse d’une seule population de comptage. Le code gelé [incrémente un compteur distinct](https://github.com/Tanguyvans/LANCE/blob/4fbbd12/src/benchmark/evaluator.py#L2632-L2648) et [prend le vF1 de l’étape finale](https://github.com/Tanguyvans/LANCE/blob/4fbbd12/src/benchmark/evaluator.py#L3018-L3028), selon [sa propre définition](https://github.com/Tanguyvans/LANCE/blob/4fbbd12/src/benchmark/funnel.py#L66-L84). Les sommes FP affichées sont bien 9 pour Rules, 10 pour Hybrid, 14 pour Full et 5 pour ReAct. Nmap est non renseigné. Il reste à rapprocher chaque ligne de son export original, avec identifiant, version, compteur vérifié et matrice finale VP/FP/FN. Aucune valeur historique corrigée ni erreur de score établie.
3. **Le format peut modifier l’admission.** À mesure identique, la présence d’espaces autour de `confirmed` rend la déclaration inéligible dans le chargeur. L’export OSCAL la conserve. Une normalisation syntaxique commune supprime cette divergence sur le témoin. Son incidence historique est inconnue. Le [contrat de score](../../docs/benchmark/v1/evaluation.md) distingue admission et crédit final.
4. **La grille précédente est déjà au plafond.** Avec toutes les pièces, la règle retrouve les 20 décisions justifiables sur 32 dossiers, les 12 autres appellent une abstention. L’énumération des réponses et citations le confirme. La grille sert à contrôler le correcteur. D’autres cas sont nécessaires pour tester un bénéfice de lecture.

## Premier essai à mener

Sur des familles inédites, comparer des règles documentaires complètes, un classifieur statistique et un LLM local. Montrer les mêmes pièces sous forme de tableau puis de note équivalente, en sessions indépendantes et dans un ordre équilibré. Noter les réponses brutes puis filtrées. Comparer ensuite le renvoi ciblé vers le modèle à un renvoi aléatoire de même volume et à coût égal. Le [plan détaillé](protocole.md) précise les témoins, coûts et critères de décision à geler. La collecte et la sûreté d’un audit complet demandent une évaluation distincte.

## Filiation et validation

Cette révision prolonge la [réanalyse du pipeline](../2026-12-21_0048_contributions_pipeline_lance/README.md), les [contrôles de preuves](../2026-12-21_2347_lance_surete_preuves_cout/reproduction.md) et le [pilote sous budget](../2026-12-22_1031_lance_preuves_budget/README.md). Aucun changement du produit ni lancement de modèle ou de laboratoire.

Trois analyses indépendantes ont porté sur l’archive, l’attribution des gains et les contrats de notation. Le 22 décembre 2026, l’agent `equite_relecture` a validé la source de 10:50 et les deux pages rendues, tableau, schéma et limites inclus. Après relecture, le cahier distingue les tailles des deux exemples et vérifie explicitement les huit combinaisons par dossier.
