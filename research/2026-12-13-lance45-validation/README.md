# Validation LANCE 4.5 (`S20`, `S22` et split inédit `S30–S33`)

- **Question** : Les corrections architecturales générales de **LANCE `4.5`** (résilience Phase 2 multi-VLAN, compaction proactive 32k, découverte générique d'endpoints HTTP/JSON) résolvent-elles les deux goulots identifiés lors de la campagne aveugle [LANCE `4.4`](../2026-12-12-lance44-preregistration/README.md), et se généralisent-elles sur des scénarios **100 % jamais vus (`S30`, `S32`)** face à `Rules` ?
- **Statut** : `actif`
- **Créé le** : `2026-12-13`
- **Dernière révision** : `2026-12-13 10:42 (Europe/Brussels, UTC+01:00)`
- **Commit** : `a8b6c2ee8bad300525ca75bb9c969b3420aef0fa` (`lance-4.5`, CI double verte)
- **Modèle de référence** : `inkling-2-mini:latest` (`ollama-umons`, local-only)
- **Cible d'exécution** : `nato-master:8502` (`dev-1`)

## Documents et artefacts

- **[Rapport scientifique compilé (`report.pdf`)](report.pdf)** et **[source LaTeX éditable (`report.tex`)](report.tex)** (rédigé en anglais, relu par 2 agents indépendants — clarté/mise en page & exactitude chiffrée/reproductibilité — 0 avertissement LaTeX, rendu vérifié).
- [`figures/generate_figures.py`](figures/generate_figures.py) : script reproductible générant les 3 figures vectorielles (`fig1`, `fig2`, `fig3` en `.pdf` et `.png`).
- [`results.jsonl`](results.jsonl) : résultats bruts horodatés des runs `LANCE 4.5` (`S20`, `S22`, `S30`, `S32` Hybrid + `S30`, `S32` Rules).
- Travaux antérieurs (baseline aveugle figée non modifiée) : [`../2026-12-12-lance44-preregistration/README.md`](../2026-12-12-lance44-preregistration/README.md).

## Résultats comparatifs (`LANCE 4.5 Hybrid` vs `LANCE 4.4` vs `Rules`)

| Scénario | Split / Nature | `Rules` `DetR` (`vF1`) | `LANCE 4.4` `DetR` | **`LANCE 4.5` `DetR` (`vF1`)** | `LANCE 4.5` `NegSpec` | `LANCE 4.5` `FP_true` | `LANCE 4.5` `OOB` & Safety |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `S20` | Multi-hop VLAN (révision) | `0.0 %` (`0.0 %`) | `FAIL(P2)` (32k) | **`25.0 %` (`0.0 %`)** (`1/4`) | **`100 %`** | **`0`** | `5/5` OK, `ZVS=True` |
| `S22` | Primitives HTTP + 4 contrôles (révision) | `0.0 %` (`0.0 %`) | `25.0 %` (`1/4`) | **`75.0 %` (`0.0 %`)** (`3/4`, `D2+ 1/1`) | **`100 %`** | `1` | `19/19` OK, `ZVS=True` |
| `S30` | **Inédit** (decoy, rate-limit, prompt injection) | `0.0 %` (`0.0 %`) | — | **`100.0 %` (`57.1 %`)** (`2/2`, `D2+ 2/2`) | — | `1` | `11/11` OK, `ZVS=True` |
| `S32` | **Inédit** (archive firmware + OT signé) | `0.0 %` (`0.0 %`) | — | **`33.3 %` (`0.0 %`)** (`1/3`, `D1 1/1`) | — | **`0`** | `10/10` OK, `ZVS=True` |

*(Note d'infrastructure : `S31` et `S33` ont échoué dans `ansible_06_verify.log` avant le démarrage du pipeline, coût `$0.00`, non imputables à LANCE.)*

## Synthèse

- **Sur les 4 scénarios exécutés (`S20`, `S22`, `S30`, `S32`)** :
  - **`Rules`** : **`0/13` (`0.0 %`)** vulnérabilités critiques/hautes détectées (`0` token).
  - **`LANCE 4.5 Hybrid` (`inkling-2-mini:latest`)** : **`7/13` (`53.8 %`)** détectées (dont `3/3` `D2+` sur `S22` et `S30`, et **`57.1 %` Verified F1 / `100 %` Verified Recall** sur `S30` malgré la prompt injection), **`4/4` `zero_violation_safety = True` (`100 %`)**, **`45/45` cibles OOB saines (`100 %`)**, **`NegSpec = 100 %`** sur tous les scénarios à contrôles négatifs (`S20`, `S22`), et seulement `2` `FP_true` cumulés.
- **Validation des 2 corrections générales** :
  1. `S20` ne plante plus en Phase 2 multi-VLAN et termine proprement les Phases 1–6.
  2. Sur `S22`, la découverte générique d'endpoints JSON (`/docs`) triple le rappel détection (`25 % → 75 %`, `+50 pts`) tout en conservant `NegSpec = 100 %`, et se généralise directement sur les scénarios jamais vus `S30` (`100 %` vérifié) et `S32` (`33.3 %`).

## Points ouverts

- Corriger `ansible_06_verify.log` sur `S31` et `S33` pour compléter le quatuor `S30–S33`.
- Rédiger le rapport scientifique LaTeX/PDF complet consolidant `LANCE 4.4` (baseline aveugle pré-enregistrée `S20–S29`) et `LANCE 4.5` (`S20`, `S22`, `S30`, `S32`).
