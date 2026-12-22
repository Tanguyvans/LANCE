# LANCE — quand laisser un agent choisir la prochaine pièce ?

**Conclu** pour le pilote synthétique. Revue du 22 décembre 2026. La comparaison de modèles sur archives indépendantes reste proposée.
Ouverture le 2026-12-22 à 10:55. Dernière révision du rapport le 2026-12-22 10:57 (Europe/Brussels, UTC+01:00).

[Où tester un agent dans LANCE](protocole.md) · [Grilles et tests](tests.md) · [Synthèse PDF](report.pdf) · [LaTeX et figure](report.tex) · [Objectifs O2, O3 et O5](../../objectifs/README.md)

**Premier candidat proposé — Audit-the-Diff.** Quand une alerte disparaît, le contenu d’une note de maintenance peut déterminer quelle autre pièce consulter. Tester si un agent retrouve une justification suffisante plus souvent qu’une règle documentaire et que le même modèle avec un plan fixé d’avance. Si toutes les pièces sont courtes et peu coûteuses à lire, inclure une lecture complète en une passe.

## Le choix séquentiel vaut-il son coût ?

Une fiche relie une salle à son thermomètre et indique où chercher la mesure. Deux registres sont disponibles. Chaque dossier exige la fiche et le relevé du bon appareil. Le [cahier du 22 décembre](tests.md) croise six grilles fictives de 32 cas pondérés. Les cas répétés ne sont pas des observations indépendantes. Voici trois contrastes pour deux consultations par dossier.

| Fréquence du registre habituel | Indication correcte | Décisions justifiées avec un ordre fixe | En suivant l’indication | Écart |
| --- | --- | ---: | ---: | ---: |
| 50 % | 75 % | 16 | 24 | +8 |
| 75 % | 75 % | 24 | 24 | 0 |
| 75 % | 50 % | 24 | 16 | −8 |

Les autres dossiers entraînent une abstention. Dans cette construction, suivre l’indication aide uniquement si elle est plus fiable que le registre le plus fréquent. Une condition simple suffit à obtenir ce résultat.

**À qualité identique**, on autorise une troisième lecture en cas de mauvais registre. Pour la première ligne, lire les trois pièces coûte 96 consultations. S’arrêter à la bonne pièce en ordre fixe en coûte 80. Suivre l’indication avec le même arrêt en coûte 72. Attribuer toute l’économie au choix de la seconde pièce surestimerait donc sa contribution.

## Ce qui reste à prouver

L’[archive LANCE 4.16](../2026-12-15-lance416-comparative-evaluation/data/results.json) contient des scores, des correspondances et des compteurs. L’inventaire des champs des 35 exécutions ne permet pas de rejouer la séquence de pièces visibles à chaque décision. Cette limite concerne cet export. Aucun bénéfice d’un LLM, aucune économie de temps et aucune propriété de sûreté ne sont établis ici. Le [protocole](protocole.md) précise les comparaisons nécessaires.

Cette étude prolonge la [comparaison avec les lecteurs classiques](../2026-12-22_1047_lance_comparaison_classique/README.md), les [budgets de preuve](../2026-12-22_1031_lance_preuves_budget/README.md) et le [suivi des corrections](../2026-12-22_0144_lance_suivi_corrections/README.md). Aucun changement applicatif, appel de modèle ou lancement de laboratoire.

Le 22 décembre 2026, l’agent indépendant `lecture_agent` a relu la source de 10:57 et les deux pages rendues. Chiffres, tableau, figure, portée et renvois validés sans réserve de présentation.
