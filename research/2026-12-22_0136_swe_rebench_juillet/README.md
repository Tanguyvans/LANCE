# SWE-rebench de juillet 2026 — le classement dépend-il du nombre d’essais ?

**Note de travail · 22 décembre 2026 à 01:36 (Europe/Brussels, UTC+01:00)**
**Conclu** pour le panel de juillet, revue du 22 décembre. Fiche révisée le 2026-12-22 à 01:40 (Europe/Brussels, UTC+01:00).

[Résultats et inversions](resultats.md) · [Grille par tâche](grille.md) · [Tests hors ligne](tests.md) · [Fiche PDF](report.pdf) · [Source TikZ et LaTeX](report.tex)

## Idée

Avec les mêmes tentatives, quelle configuration choisir pour réussir en moyenne, pour résoudre le plus de tâches distinctes ou pour obtenir un succès à chaque essai ? La [note initiale](../2026-12-22_0134_swe_rebench/README.md) distingue les campagnes. Ce dossier ne contient que le lot multilingue de juillet. Aucun résultat de LANCE, du printemps ou du classement de décembre n’entre dans les calculs.

## Ce qu’on a testé

- **Grille complète.** Une seule ligne par tâche, configuration et indice de 0 à 4. Les 8 880 lignes attendues sont présentes. Les trois erreurs de longueur de contexte portent un score nul explicite.
- **Comparaison principale.** Les 13 configurations qui utilisent `swelike` sont comparées sur les mêmes 111 tâches. Trois autres interfaces figurent à part. Les indices désignent l’ordre du fichier source par numéro d’essai, sans supposer que le modèle apprenne entre les essais.
- **Sensibilité.** Comparer les trois premiers indices, puis toutes les combinaisons de trois indices parmi cinq. Refaire la comparaison à cinq essais après retrait commun des tâches touchées par les erreurs de contexte.

## Ce qu’on observe

Selon le [tableau recalculable du 22 décembre](resultats.md), **Fable 5** cumule le plus de réussites (358 sur 555), **GLM-5.2** résout le plus de tâches au moins une fois (90 sur 111) et **Opus 5** réussit le plus de tâches cinq fois sur cinq (58 sur 111).

Passer du taux moyen à au moins un succès en cinq essais inverse sept des 78 comparaisons, en laisse 70 dans le même ordre et crée une égalité. Six inversions subsistent sur les 108 tâches restantes après le retrait commun. Le fait de disposer de toutes les lignes ne suffit donc pas à garantir un classement stable.

**Limite.** Une réussite parmi cinq n’aide l’utilisateur que s’il peut la reconnaître. Les tentatives n’ont pas nécessairement le même coût. Les écarts ne prouvent ni supériorité statistique ni généralisation à une nouvelle population.

## Provenance et vérification

[Nebius, SWE-rebench leaderboard trajectories](https://huggingface.co/datasets/nebius/SWE-rebench-leaderboard-trajectories/tree/ed7fa382d5a6bbdd1524a0fde184f76fc88982e8/data/multilingual_2026_07), révision du 16 novembre 2026, consultée le 22 décembre. Attribution et licence dans la [grille](grille.md). Seuls les identifiants, les indices, l’environnement, le verdict et le statut de sortie sont lus pour le calcul. Les correctifs et les conversations ne sont pas inclus. Aucune exécution d’agent du benchmark.

Calculs hors ligne sur le dépôt à `4babf7a`, Python 3.11.9, PyArrow 16.1.0, pytest 9.0.2. Les tests comparent les tableaux aux données compactes et vérifient la projection des colonnes Parquet. Un second comptage direct par tâche confirme les inversions. Relecture indépendante de la source et des deux pages de la fiche. Pour la recompiler, lancer `latexmk -pdf report.tex` dans ce dossier.

**Question ouverte** — sur un autre panel, les mêmes inversions persistent-elles à budget de temps ou de tokens égal ? Conserver ce prochain test dans un dossier distinct.
