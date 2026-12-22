# LANCE — quelles preuves vérifier à budget fixé ?

**Conclu** pour le pilote synthétique. Revue du 22 décembre 2026. La validation sur des archives IoT/OT indépendantes reste ouverte.
Ouverture le 2026-12-22 à 10:31. Dernière révision du rapport le 2026-12-22 10:34 (Europe/Brussels, UTC+01:00).

[Tests et données reproductibles](tests.md) · [Protocole proposé](protocole.md) · [Fiche PDF](report.pdf) · [Source LaTeX et figure](report.tex) · [Objectifs O2, O3 et O5](../../objectifs/README.md)

## Deux contributions possibles

1. **Un benchmark de preuves IoT/OT** où un tiers peut retrouver quelle pièce justifie une conclusion, quelle pièce la contredit et quand il faut s’abstenir.
2. **Une comparaison à budget fixé** qui mesure les décisions justifiées, les erreurs et la couverture. La seconde contribution dépend du gain face à des règles simples. La première peut rester utile si aucune méthode ne l’emporte.

## Ce que montre le pilote

Sur la [grille du 22 décembre](tests.md), on dispose de **48 consultations pour 32 dossiers fictifs** de température et de comptage. Chaque demande compte, même sans réponse. Une décision justifiée cite une pièce consultée et reste défendable au vu du dossier complet. La vérité physique est inconnue.

| Emploi du budget | Dossiers ouverts | Décisions justifiées | Injustifiées | Abstentions |
| --- | ---: | ---: | ---: | ---: |
| Compléter les premières pièces absentes ou invalides | 32 | 20 | 4 | 8 |
| Vérifier les premières pièces recevables | 32 | 12 | 0 | 20 |
| Règle mixte du rapport | 32 | 16 | 2 | 14 |
| Répartir au hasard les secondes consultations, en moyenne | 32 | 16 | 2 | 14 |
| Examiner à fond un sous-ensemble aléatoire, en moyenne | 24 | 15 | 0 | 17 |

**Ce qui change la comparaison.** Si l’on exige zéro décision injustifiée sur cette grille, la revue aléatoire complète donne en moyenne trois décisions justifiées de plus que la règle qui recoupe chaque première pièce recevable. Elle laisse huit dossiers intacts. Si tous les dossiers doivent être ouverts, ce témoin devient inadmissible. Le [tirage des secondes consultations](tests.md#contrôle-complémentaire-avec-couverture-imposée), ajouté après le PDF, égale alors la règle mixte en moyenne.

Les deux exemples partagent la même grille. Ces décomptes dépendent du nombre de contradictions choisi et du coût unitaire. Ils ne mesurent ni la performance de LANCE ni le temps humain. Le [plan de validation](protocole.md) sépare vérité physique, justification documentaire et consultation effective, avec des critères pour abandonner une hypothèse de gain.

## Continuité et validation

Prolonge le [pilote sur la clôture des alertes](../2026-12-22_0144_lance_suivi_corrections/README.md) et le [protocole sur preuve et coût](../2026-12-21_2347_lance_surete_preuves_cout/protocole.md). Contrôles unitaires hors ligne uniquement. Aucun lancement en laboratoire.

Le 22 décembre 2026, l’agent indépendant `lecture_budget` a relu la source de 10:34 et les deux pages rendues, vérifié le tableau et la figure avec le cahier et validé les limites annoncées. Le contrôle complémentaire à couverture imposée a été ajouté ensuite au cahier seul.
