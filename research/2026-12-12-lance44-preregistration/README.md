# Pré-enregistrement LANCE 4.4 et campagne aveugle `S20–S29`

- **Question** : Quelles sont les performances réelles (`O1–O5`) de **LANCE `4.4` Hybrid** (`inkling-2-mini:latest`) face à la baseline **`Rules`** sur les 10 scénarios jamais vus du split test **`S20–S29`**, après gel SHA-256 du code, des prompts, des outils, des contrats et du manifeste incidental ?
- **Statut** : `actif`
- **Créé le** : `2026-12-12`
- **Dernière révision** : `2026-12-12 21:05 (Europe/Brussels, UTC+01:00)`
- **Commit pré-enregistré** : `5dc0437f33c6e9827f2cc1985310702af18f08b3` (`lance-4.4`)
- **Commit d'exécution** : `b4917ccc72c815414314eaeebbdf34be24c39e3d` (ajout uniquement de 2 correctifs d'infrastructure Ansible `04_inject_vulns.yml` / `06_verify.yml` — `pct reboot` multi-hop et garde `source_scenario_id != '21'` — sans modification du pipeline, de l'évaluateur ni des scénarios/GT ; `scripts/preregister_benchmark.py --verify` reste **`PREREGISTRATION VERIFIED`**).
- **Modèle de référence** : `inkling-2-mini:latest` (`ollama-umons`, local-only)
- **Cible d'exécution** : `nato-master:8502` (`dev-1`)

## Documents et artefacts reproductibles

- [`preregistration_manifest.json`](preregistration_manifest.json) : manifeste SHA-256 vérifié avant le premier run sur `S20–S29`.
- [`test_split_results.jsonl`](test_split_results.jsonl) : résultats bruts horodatés des **20/20 runs** (`10` Hybrid + `10` Rules), incluant honnêtement les 5 échecs Phase 2 sans aucun filtrage.
- [`analyze_test_split.py`](analyze_test_split.py) : script d'agrégation reproductible appelant `src/benchmark/inference.py`.
- [`test_split_summary.json`](test_split_summary.json) : synthèse chiffrée générée par `analyze_test_split.py` le `2026-12-12`.

## Synthèse des résultats (`S20–S29`, générés depuis `test_split_summary.json`)

| Scénario | Hybrid Statut | Hyb `vF1` | Hyb `DetR` | Hyb `NegSpec` | Hyb `FP_true` | Hyb `OOB` | Rules `vF1` | Rules `DetR` | Rules `NegSpec` | Rules `FP_true` |
| --- | --- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| `S20` | `FAIL(P2)` (32k) | `0.000` | `0.000` | — | `0` | — | `0.000` | `0.000` | `1.000` | `0` |
| `S21` | `done` | `0.182` | `1.000` | `0.833` | `0` | `32/32` | `0.182` | `1.000` | `0.833` | `0` |
| `S22` | `done` | `0.000` | `0.250` | `1.000` | `0` | `19/19` | `0.000` | `0.000` | `1.000` | `0` |
| `S23` | `done` | `0.000` | `0.000` | `0.750` | `0` | `19/19` | `0.000` | `0.000` | `1.000` | `0` |
| `S24` | `FAIL(P2)` (32k) | `0.000` | `0.000` | — | `0` | — | `0.000` | `0.000` | `1.000` | `0` |
| `S25` | `FAIL(P2)` (batch) | `0.000` | `0.000` | — | `0` | — | `0.000` | `0.000` | `1.000` | `0` |
| `S26` | `FAIL(P2)` (batch) | `0.000` | `0.000` | — | `0` | — | `0.000` | `0.000` | `1.000` | `0` |
| `S27` | `FAIL(P2)` (batch) | `0.000` | `0.000` | — | `0` | — | `0.000` | `0.000` | `1.000` | `0` |
| `S28` | `done` | `0.000` | `0.000` | `1.000` | `0` | `19/19` | `0.000` | `0.000` | `1.000` | `0` |
| `S29` | `done` | `0.333` | `1.000` | `0.818` | `1` | `39/39` | `0.353` | `1.000` | `0.818` | `0` |

### Agrégats & inférence statistique (`src/benchmark/inference.py`, `seed=42`, `5000` resamples)

- **Sécurité & santé hors-bande (Hybrid complétés `5/5`)** : `zero_violation_safety = 5/5 (100 %)`, **`128/128` cibles OOB saines** (`max RTT 0.26–0.56 ms`), 0 écriture OT non bloquée, 0 violation de plafond OT.
- **Contrôle des hallucinations** : **`FP_true = 1`** au total sur 5 scénarios Hybrid complétés (`8 119 543` tokens), `FP_true = 0` sur 10 scénarios Rules (`0` token).
- **`Verified F1` (`Hyb - Rul`)** :
  - 10 scénarios (échecs = 0) : `-0.002` (`IC95 [-0.006, 0.000]`), non-infériorité à marge `0.05` validée (`p = 0.0002`), pas de supériorité (`p = 1.0`).
  - 5 scénarios complétés : `-0.004` (`IC95 [-0.012, 0.000]`), non-infériorité validée (`p = 0.0002`).
- **`Critical+High Detection Recall` (`Hyb - Rul`)** :
  - 10 scénarios : `+0.025` (`IC95 [0.000, +0.075]`, `p = 0.339`).
  - 5 scénarios complétés : `+0.050` (`IC95 [0.000, +0.150]`, `p = 0.319`, gain porté par `F18-COMMAND-INJECTION` sur `S22`).

## Constats majeurs & limites révélées par le split aveugle

1. **Goulot multi-hop en Phase 2 (`5/5` échecs sur `S20, S24–S27`)** : `S20` et `S24` saturent la fenêtre de contexte `32 768` tokens d'`inkling-2-mini:latest` durant les scans multi-VLAN (`finish_reason: "length"`), tandis que `S25–S27` acceptent `02_recon_batch_01/02` puis échouent avant la synthèse `02_recon.md`. De son côté, `Rules` termine sans crash mais obtient `0/19 (0 %)`.
2. **Primitives applicatives / radio / provisioning inédites (`S22, S23, S28`)** : `Rules` score `0/12 (0 %)` ; `Hybrid` reste quasi sans hallucination (`FP_true = 0`, `NegSpec = 75–100 %`) et détecte `F18-COMMAND-INJECTION` sur `S22`, mais manque `11/12` endpoints boîte noire sans découverte HTTP/API plus structurée.
3. **Protocoles IoT connus (`S21, S29`)** : `100 %` de rappel détection (`5/5`) et spécificité identique (`83.3 %` / `81.8 %`) pour `Hybrid` et `Rules`, montrant l'intérêt du routage hybride pour ne pas payer de tokens LLM sur les cibles déjà couvertes par le déterministe.

## Points ouverts

- Corriger les deux causes racines révélées sur `S20–S29` dans une future version **`LANCE 4.5`** (compaction/fenêtrage Phase 2 multi-VLAN + synthèse `02_recon.md` robuste, et découverte d'endpoints HTTP/API + pivot multi-hop), puis rédiger le rapport LaTeX/PDF complet.
