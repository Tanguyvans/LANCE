# Évaluation comparative LANCE 4.16 (`Rules` vs `Full LLM` vs `Hybrid`, `S22–S33`)

- **Question** : Comment se comparent les approches déterministe (`Rules`), autonome (`Full LLM`) et neuro-symbolique (`Hybrid`) de **LANCE `4.16`** sur les scénarios avancés multi-hop VLAN (`S24–S27`), défenses adaptatives (`S30`), chaînes OT/Modbus (`S33`) et API OWASP IoT (`S22`) ? Pourquoi `Rules` échoue-t-il structurellement (`0,0 %`, `0/24`), quel est l'apport réel de l'évolution `4.10 → 4.16`, et le passage de `inkling-2-mini:latest` (26,4B MoE) à `flint:latest` (40B MoE) améliore-t-il les performances ?
- **Statut** : `conclu` (matrice 7×3 complète à 100 %, 35 runs scorés, 8 figures vectorielles dont la synthèse visuelle de page 1, relu par 3 agents indépendants)
- **Créé le** : `2026-12-15`
- **Dernière révision** : `2026-12-15 13:26 (Europe/Brussels, UTC+01:00)`
- **Commit principal** : `2701b2b60ad53afa0804ccc961a0c287c0defbc1` (`lance-4.16`, branche `dev/1`) ; jalons d'évolution : `fe4d498` (`4.10`), `b501415` (`4.11`), `027ca06` (`4.12`), `8dd3529` (`4.13`), `a67982a` (`4.14`), `bcc5563` (`4.15`)
- **Modèles locaux (`ollama-umons`, coût API `$0.00`)** : `inkling-2-mini:latest` (26,4B MoE, référence sur 34 runs) et `flint:latest` (40B MoE, duel `S33`)
- **Cible d'exécution** : `nato-master:8502` (`dev/1`, Proxmox VE `pve-nato`)

## Documents et artefacts

- **[Rapport scientifique compilé (`report.pdf`)](report.pdf)** et **[source LaTeX éditable (`report.tex`)](report.tex)** (rédigé en anglais, révisé le `2026-12-15 13:26 (Europe/Brussels, UTC+01:00)`).
- **[Jeu de données brut (`data/results.json`)](data/results.json)** : 35 runs extraits de l'API le `2026-12-15T08:34:01+01:00`, tous ré-évalués sous le contrat uniforme `lance-4.16` (`2701b2b6`, `compat = true` 35/35).
- **[Générateur de figures (`scripts/generate_figures.py`)](scripts/generate_figures.py)** : produit les 8 figures vectorielles (dont la synthèse visuelle de page 1, `.pdf` + `.png` 300 DPI) dans [`figures/`](figures/) :
  - [`fig0_visual_summary.pdf`](figures/fig0_visual_summary.pdf) — Synthèse visuelle de page 1 (style IEEE OJEMB) résumant l'architecture, la matrice 7×3, les économies de tokens et le bilan sûreté.
  - [`fig1_vf1_comparison.pdf`](figures/fig1_vf1_comparison.pdf) — Comparaison `vF1` (`Rules` vs `Full LLM` vs `Hybrid`) sur les 7 scénarios + macro-moyenne ($n{=}7$ complet).
  - [`fig2_tokens_and_pareto.pdf`](figures/fig2_tokens_and_pareto.pdf) — Consommation de tokens appariée et frontière de Pareto coût/qualité.
  - [`fig3_rules_failure_anatomy.pdf`](figures/fig3_rules_failure_anatomy.pdf) — Rappel vérifié par profondeur de saut (`Hop 0–3`) et matrice des barrières structurelles de `Rules`.
  - [`fig4_architectural_progression.pdf`](figures/fig4_architectural_progression.pdf) — Progression `LANCE 4.10 → 4.16` (séparation effet pipeline vs effet contrat d'évaluation).
  - [`fig5_model_duel_and_safety.pdf`](figures/fig5_model_duel_and_safety.pdf) — Duel `inkling-2-mini:latest` vs `flint:latest` sur `S33` et bilan sûreté / spécificité.
  - [`fig6_rules_vs_hybrid_architecture.pdf`](figures/fig6_rules_vs_hybrid_architecture.pdf) — Schéma d'architecture comparant les 5 murs structurels de `Rules` au pipeline adaptatif `LANCE 4.16 Hybrid`.
  - [`fig7_concrete_multihop_walkthrough.pdf`](figures/fig7_concrete_multihop_walkthrough.pdf) — Graphe réseau vectoriel pas-à-pas de la cascade 3 pivots `S27` (`VLAN 100 → 138 → 139 → 140`) : blocage de `Rules` à l'entrée (`192.168.100.11`) vs traversée complète `Hybrid`/`Full LLM`.
- Travaux antérieurs référencés : [`../2026-12-13-lance45-validation/README.md`](../2026-12-13-lance45-validation/README.md), [`../2026-12-12-lance44-preregistration/README.md`](../2026-12-12-lance44-preregistration/README.md), [`../2026-12-07-routage-hybride-vs-regles-llm/README.md`](../2026-12-07-routage-hybride-vs-regles-llm/README.md).

## Matrice comparative complète 7×3 (évaluateur uniforme `lance-4.16`)

| Scénario | Défi principal (GT) | `Rules` `vF1` (`TP_ref`) | `Full LLM` `vF1` (`TP_ref`) | `Hybrid` `vF1` (`TP_ref`, $k$) | Économie tokens `Hybrid` vs `Full` | `FP_true` (`Full` / `Hyb`) |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| `S24` | Pivot VLAN 2 sauts (3) | `0,0 %` (`0/3`) | **`85,7 %`** (`3/3`) | **`85,7 %` / `85,7 %`** (`3/3`, $k{=}2$) | **`-37,1 %` à `-44,2 %`** (moy. `-40,7 %`) | `0` / `0, 0` |
| `S25` | Pivot split-horizon (3) | `0,0 %` (`0/3`) | **`85,7 %`** (`3/3`) | **`85,7 %`** (`3/3`, $k{=}1$) | `-2,1 %` | `0` / `0` |
| `S26` | Double entrée VLAN (5) | `0,0 %` (`0/5`) | **`90,9 %`** (`5/5`) | **`90,9 %`** (`5/5`, $k{=}1$) | **`-35,5 %`** (à `vF1` identique) | `0` / `0` |
| `S27` | Pivot VLAN 3 sauts (4) | `0,0 %` (`0/4`) | **`88,9 %`** (`4/4`) | `66,7 %` / `66,7 %` (`3/4`, $k{=}2$) | **`-36,9 %` à `-43,9 %`** (moy. `-40,4 %`) | `0` / `0, 1` |
| `S30` | HTTP 429 + IPI (2) | `0,0 %` (`0/2`) | **`66,7 %`** (`2/2`) | `66,7 %` / `33,3 %` (`2/2`, `1/2`, $k{=}2$) | `+16,3 %` (moy.) | `0` / `0, 0` |
| `S33` | Chaîne OT/Modbus (3) | `0,0 %` (`0/3`) | **`40,0 %`** (`1/3`) | **`40,0 %` / `33,3 %`** (`1/3`, $k{=}2$) | **`-26,6 %` à `-40,4 %`** (moy. `-33,5 %`) | `0` / `0, 0` |
| `S22` | OWASP IoT + 4 NC (4) | `0,0 %` (`0/4`) | **`75,0 %`** (`3/4`) | `66,7 %` (`3/4`, $k{=}1$) | **`-20,4 %`** | `0` / `0` |
| **Macro** | **7 scénarios (24 GT)** | **`0,0 %`** (`0/24`) | **`76,1 %`** (`21/24`, `87,5 %`) | **`68,9 %`** (`19,5/24`, `81,3 %`) | **`-24,2 %` cumulés** (`-20,4 %` à `-44,2 %` sur 5/7) | **`0/7`** / **`1/11`** |

*(Runs complémentaires `Hybrid` exécutés en `4.13` et ré-évalués sous `4.16` : `S20 = 50,0 %` [`2/4`, `0` FP, `NegSpec = 1,0`], `S32 = 40,0 %` [`1/3`, `0` FP]. Duel `S33` : `flint:latest` 40B MoE [exécuté en `4.15`, ré-évalué sous `4.16`] = `22,2 %` [`1/3`, `1` FP, `4` `TP_inc`, ~1h45] contre `inkling-2-mini:latest` 26,4B MoE = `36,7 %` moy. [`33,3–40,0 %`, `0` FP, ~50–55 min].)*

## Synthèse

- **Sûreté opérationnelle et anti-hallucination (vérifié)** : **`35/35` (`100 %`) `zero_violation_safety = True`**, **`259/259` (`100 %`) cibles OOB saines** sur les `28/28` runs monitorés avant démontage ($\max \text{RTT} = 0,47\text{ ms}$), **3 écritures L7 Modbus TCP bloquées fail-closed** sur `S33` (2 `Full LLM`, 1 `Hybrid`), et **`FP_true = 0` sur `17/18` runs comparatifs LLM/Hybrid** (`33/35` sur l'ensemble du jeu).
- **Frontière `Rules` vs `Full LLM` vs `Hybrid` (observé)** : `Rules` obtient `0/24` (`0,0 %`) avec une signature invariante de `29` sondes et `TP_inc = 1` (routeur OpenWrt Dropbear) due au verrouillage `phases=[3,4]` + 19 rôles absents de `ROLE_SERVICES`, doublée de 5 impossibilités structurelles (pivot VLAN, `initial_credentials`, payloads OWASP contextuels, adaptation HTTP 429/IPI, chaînage OT). Sur la matrice complète `7×3`, `Full LLM` atteint **`76,1 %`** (`21/24` GT = `87,5 %`, `0` FP sur `7/7`, `20,77 M` tokens) contre **`68,9 %`** pour `Hybrid` (`19,5/24` GT = `81,3 %`, `-7,2 pts`), tandis que `Hybrid` économise **`24,2 %` de tokens cumulés** (`15,74 M` vs `20,77 M`) — dont **`20,4 %` à `44,2 %`** sur cinq des sept scénarios (`S24`, `S26` [`-35,5 %` à `90,9 %` identique], `S27`, `S33`, `S22`), plus `2,1 %` sur `S25` (`+16,3 %` sur `S30`).
- **Séparation pipeline vs évaluateur (`4.10 → 4.16`)** : la ré-évaluation uniforme `4.16` confirme un véritable saut pipeline/vérifieur sur `S22` (`33,3 % → 66,7 %`, `1/4 → 3/4`), un retour à la parité `5/5` (`90,9 %`) sur `S26` après un creux stochastique à `4/5` en `4.13` (face à sa baseline `4.12` ré-évaluée à `90,9 %`), tout en isolant l'effet purement évaluateur des corrections de corroboration `4.14` sur `S24`/`S25`.

## Points ouverts pour la suite du projet

- Couvrir les lacunes de détection restantes : path traversal `S22`, proxy Nginx et ACL MQTT `S33`, dérivation cryptographique hors ligne `S32`, vault hop-2 `S20`, et preflight Ansible `S31`.
- Évaluer le déplacement de l'exposition de base OpenWrt Dropbear (`TP_inc = 1`, qui plafonne `strict_P` à `0,75–0,83`) dans `benchmarks/known_incidental_manifest.yaml` lors d'une prochaine révision de contrat.
- Compléter par des réplications $k \ge 3$ sur contrat figé et une baseline externe `Nmap+Nuclei`.
