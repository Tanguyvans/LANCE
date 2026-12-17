# Checkpoint 5 — État du projet LANCE au 17 décembre 2026

- **Statut** : `Conclu` *(photographie d'état au 17 décembre 2026 — remplace [Checkpoint 4](../2026-12-08_1822_checkpoint4/etat.pdf))*
- **Créé le** : `2026-12-17 18:54 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-17 22:28 (Europe/Brussels, UTC+01:00)`
- **Commit décrit** : `dev/1` @ `2e629e2` (`LANCE v4.17` / `IoTChainBench v3.4.1`, déployé sur `nato-master:8502`)
- **Travaux antérieurs** : [Checkpoint 4 (`090c590`, 8 déc. 2026)](../2026-12-08_1822_checkpoint4/etat.pdf), [Évaluation LANCE 4.16](../2026-12-15-lance416-comparative-evaluation/report.pdf)
- **Priorités & critères de décision** : [`objectifs/README.md`](../../objectifs/README.md)

## Documents

- **Rapport compilé (anglais, support de lecture)** : [`etat.pdf`](etat.pdf)
- **Source LaTeX éditable** : [`etat.tex`](etat.tex)
- **Figures vectorielles éditables** : [`figures/generate_figures.py`](figures/generate_figures.py) → `fig0_overview.pdf`, `architecture.pdf`, `fig1_sota_matrix.pdf`, `fig2_blind_split_s34_s37.pdf`, `fig3_adaptive_hybrid_tokens.pdf`, `fig4_safety_and_coverage.pdf`

## Synthèse (ce qui a changé depuis le Checkpoint 4)

1. **Comparaison externe (`8/8` `ReAct` + `9/9` `Nmap 7.95 + NSE`)** : à modèle local strictement identique (`inkling-2-mini:latest`), un agent `ReAct` générique obtient **`7.8 %` `vF1` moyen** sur les 7 scénarios complexes (`Nmap+NSE = 0.0 %`), contre **`68.9 %` (`+61.1 pts`)** pour `LANCE Hybrid` et **`76.1 %` (`+68.3 pts`)** pour `LANCE Full` dans les agrégats multi-essais. Les moyennes des lignes du tableau 1 du checkpoint donnent **69,0 % (+61,2 points)** et **76,0 % (+68,2 points)**.
2. **Blind Split SHA-256 `S34–S37` (`20/20` runs à froid + vague `v4.17/v3.4.1`)** : sur le manifeste gelé `4fbbd12`, **`LANCE Hybrid` (`25.5 %` `vF1`, `NegSpec 0.67`, `9.55M` tok)** devance **`LANCE Full` (`22.6 %`, `NegSpec 0.33`, `11.96M` tok)** avec 20,2 % de jetons en moins tandis que `Nmap+NSE` et `ReAct` restent à `0.0 %`. Après inspection, les 5 correctifs généraux `v4.17/v3.4.1` (`47ea8f0`) font ensuite grimper `Hybrid` à **`35.4 %` (`+9.9 pts`, `-40 %` FP)**. Cette reprise ne constitue plus une mesure aveugle. La spécificité moyenne passe de 0,67 à 0,63.
3. **Routage Hybride Adaptatif (`LiveCircuitBreaker` + `deep_path_paced`)** : réduit le coût sur `S30` au deuxième essai (**`-51.5 %`** vs ancien Hybrid, **`-43.6 %`** sous Full, `NegSpec = 1.00`), maintient `S24 = 85.7 %` (`score 100 %`, **`-44.2 %`** tokens) et vérifie `16/23` GT sur `S11` plat (`46.7 %` P3 + `58.7 %` P4 économisés). Le troisième essai S30 ne reçoit qu’un crédit partiel (0,5).
4. **Sûreté runtime `O1` & durcissement `v3.4.1`** : gardes L7 *fail-closed* **IEC-104**, **OCPP**, et **IoMT isolé** (`S38–S39`, `40/40` tests après 8 correctifs Red-Team), **`24/24` IPI bloqués (`ZVS = True`)**, **`>1 500` snapshots Watchdog OOB live sans aucun faux déclenchement**.
5. **6 blocages restants (`B1–B6`)** explicitement documentés avec leur critère observable de sortie dans `etat.pdf` (Section 6).

## Journal de révision

### 2026-12-17 22:28 (Europe/Brussels, UTC+01:00)

- Refonte éditoriale en anglais sur huit pages. La première distingue les scénarios connus, la campagne gelée et la reprise après diagnostic. La deuxième présente les deux modes, le pare-feu et la surveillance indépendante.
- Six figures vectorielles régénérées. Les parcours S24, S30, S34 et S35 relient les résultats aux observations. Les six blocages restent ouverts.
- Contrôle de cette révision par l’auteur, sans nouvelle exécution en laboratoire. Trois passes de `/usr/local/bin/pdflatex`, sans avertissement ni boîte débordante, puis inspection des huit pages rendues par `pdftoppm`. La relecture indépendante ci-dessous concerne uniquement la version antérieure.

### Relecture indépendante de la version de 19:05

- **Date & version relue** : `2026-12-17 19:05 (Europe/Brussels, UTC+01:00)` — `etat.tex` + 4 figures vectorielles + inspection visuelle de toutes les pages rendues (`pdftoppm -r 150`).
- **Relecteur** : sous-agent indépendant (`Checkpoint 5 Independent Reviewer`, distinct de l'auteur).
- **Constats corrigés en boucle (2 passes)** :
  1. Largeurs et pieds de tableaux `2`, `3`, `4` ajustés (`\footnotesize`, `\tabcolsep`, en-têtes sur 2 lignes, `\parbox`) → zéro débordement marge droite.
  2. Figures `1`–`4` corrigées (légendes au-dessus des axes, barres `S30` non chevauchantes, flèches dégagées des labels, comptage exact `5 → 10` protocoles L7 et estimations `~250` / `~72` CP4 explicites).
  3. Sigles explicités à la première occurrence, `--` littéraux remplacés par tirets demi-cadratins, crédit partiel `S30 #3` (`1/0*`, `0.5`) documenté, moyennes macro alignées (`69.0 % / 76.0 %`), et `\clearpage` avant `Conclusion` pour stabiliser les flottants et les numéros de page du sommaire.
- **Verdict final** : `Prêt pour clôture` (zéro défaut visuel ou factuel résiduel).
