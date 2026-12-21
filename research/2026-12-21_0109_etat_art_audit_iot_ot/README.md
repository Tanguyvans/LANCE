# État de l’art international de l’audit de sécurité IoT et OT

**Conclu** le 21 décembre 2026. Ouverture à 01:09. Dernière révision du rapport le **2026-12-21 01:14 (Europe/Brussels, UTC+01:00)**.

[Rapport en français](report.pdf) · [Source LaTeX et figure éditable](report.tex) · [Registre des lectures](sources.md)

**Question.** Que mesurent réellement les recherches sur l’audit automatisé, depuis l’identification des objets jusqu’aux agents industriels autonomes ? Dans quelles conditions leurs résultats sont-ils comparables ?

## Lecture rapide

- **Pages 2 à 5.** L’identification d’un appareil, l’attribution d’une vulnérabilité et la continuité d’un procédé dépendent d’observations différentes. Les bancs physiques, les traces et les jumeaux numériques permettent des inférences différentes.
- **Pages 6 et 7.** Les systèmes généralistes et industriels sont évalués tantôt sur des sous-tâches, tantôt sur des missions entières. La comparaison directe des taux publiés serait trompeuse. La page 7 regroupe les cinq travaux spécialisés les plus proches du sujet.
- **Pages 8 et 9.** Les travaux de sûreté distinguent l’effet d’une décision de son utilité. Les travaux sur l’efficacité séparent coût facturé, énergie, qualité du plan et temps humain. Le positionnement de LANCE se limite à la conclusion.
- **Pages 10 et 11.** Références cliquables, dans l’ordre des citations.

**Point ouvert.** Dans le corpus examiné, on dispose de mesures partielles sur la qualité des preuves, le coût de calcul, les décisions humaines et la continuité industrielle. Leur évaluation conjointe sur des équipements nouveaux reste à documenter. Une recherche ciblée ne suffit pas à démontrer l’absence de travaux sur ce sujet.

## Périmètre et travaux antérieurs

Cette synthèse thématique complète l’[état de l’art du 10 décembre](../2026-12-10-sota-autonomous-iot-ot-pentesting/README.md), qui conserve son rôle pour les taxonomies et l’agenda scientifique. Elle se distingue de la [revue des contributions de LANCE](../2026-12-21_0048_contributions_pipeline_lance/README.md) et de la [revue des preuves](../2026-12-21_0028_revue_preuves_o1_o5/README.md). Les [objectifs](../../objectifs/README.md) restent inchangés.

Six agents ont procédé à des recherches thématiques en deux vagues. La synthèse a ajouté des vérifications sur les publications spécialisées, les micrologiciels et les travaux de fin 2026. Le registre décrit les limites de lecture. Aucun essai logiciel ou industriel. Compilation avec `latexmk -pdf report.tex` depuis ce dossier.
