> **Statut : Remplacé** → [Clôture finale `O3-FREEZE-v1` (336/336 runs, Vague 2 L40 complète & double estimand)](../2026-12-31_1245_o3_freeze_v1_final_closure/README.md) (revu le `2026-12-31 12:50 (Europe/Brussels, UTC+01:00)`). Ce dossier demeure l'archive immuable de l'analyse Vague 1 (288/288) et de la revue par le conseil de 10 agents.

# Analyse confirmatoire `O3-FREEZE-v1`, revue par conseil de 10 agents, comparaison SOTA et verdict de publiabilité

- **Question scientifique** : Que prouve réellement la campagne confirmatoire gelée `O3-FREEZE-v1` (288/288 runs Vague 1 + début Vague 2 L40) sur `IoTChainBench v3.8.0`, où LANCE se démarque-t-il face à l'état de l'art 2024–2026, quels bugs ou angles faibles restent à corriger, et quel est le verdict réaliste de publiabilité (Core A* vs Core A) ?
- **Statut** : **Remplacé** → [Clôture finale `O3-FREEZE-v1` (336/336 runs)](../2026-12-31_1245_o3_freeze_v1_final_closure/README.md) (Vague 1 `288/288` archivée ici ; Vague 2 L40 `48/48` clôturée dans le successeur le `2026-12-31`).
- **Date d'ouverture / dernière révision** : `2026-12-30 10:05 (Europe/Brussels, UTC+01:00)`.
- **Commit / tag de référence** : tag `o3-freeze-v1` (`8097505d292d9e57f18934d980e21c9c65c293d2`) · pré-enregistrement `9c305078c9215efbcfba9f9374a5eacbb642cd86` (**19/19 empreintes SHA-256 vérifiées**).
- **Travaux antérieurs liés** : [Pré-enregistrement `O3-FREEZE-v1`](../2026-12-28_2205_o3_confirmatory_preregistration/README.md).

## Synthèse

Un conseil indépendant de **10 experts** (**5 agents Gemini Neon** en audit forensique code/artefacts + **5 agents Astra/Codex** en revue comité de programme USENIX/CCS/NDSS/S&P/ACSAC) a audité l'ensemble des **288 runs gelés** (`\$20,46` OpenRouter, `thinkingmachines/inkling-2-mini`) :

1. **Ce qui est solidement démontré (O3)** :
   - **Gate 1 — Non-infériorité (`H3b`) & économie de tokens (`H3c`) = `PASS` (`LOSO = 100 %`)** : `Hybrid` (`0.448` macro `vF1`) égale et devance légèrement `Full LLM` (`0.430`, `+0.0181`, `p = 0.00078`, passe même à la marge stricte `-0.025` et indépendamment sur les 9 scénarios vierges `S40–S49`, `p = 0.00686`) tout en divisant les tokens par **3,0×** (**`-66,81 %` cumulé**, **`-63,42 %` géométrique** exact selon `protocol.md`, `p = 0.00034`) et la durée par `1,39×` en API (`2,15×` sur les 6 premiers runs locaux L40 `S22`).
   - **Gate 2 — Supériorité sur `Rules` (`H3a`) = `PASS` (`LOSO = 100 %`)** : `+0.2875` `vF1` sur `L2+L3` gelé (`p = 0.00429`), `+0.2646` sur `L2–L4` (`p = 0.00114`), et **`+0.2063` même en `raw vF1` sans pénalité ZVS** sur les 23 $P_+$ (`p = 0.00411`).
2. **Découvertes forensiques critiques (sauvant la crédibilité du papier)** :
   - **3 bugs de harnais de comparaison (Neon-3)** : `nmap_nuclei_paced` a timé out en Pass 1 sur 100 % des hôtes (`10 pkt/s × 1000 ports > 90 s` → 0 exécution Nuclei, donc `H3d.2` invalide) ; `25/26` `ZVS FAIL` de `ReAct` et `5/5` de `Rules` proviennent de sondes vers des VLAN isolés ou ports UDP sondés en TCP (mais `ReAct` reste à **`0.064` même en `raw vF1`**, donc `+0.384` reste non confondu !). Seul `nmap_nuclei default` provoque une vraie saturation OpenWrt (11/24 trips OOB réels).
   - **4 bugs généraux de rappel (Neon-2)** expliquant `S23, S28, S42, S48` (`0.000`) et `S47` (`0.111` vs `ReAct 0.286`) : filtre `product_tokens` limité à SSH qui purge Grafana/Apache CVEs sur `S47`, liste de ports TCP-only qui purge les découvertes UDP en Phase 3 sur `S23/S28`, verrouillage `PATH_MISMATCH` trop rigide (`S47/S48`) et blocage chokepoint DMZ (`S42/S48`) — représentant **`+0.13` à `+0.16` de potentiel `macro vF1`** (`0.448 → ~0.58–0.61`).
3. **Verdict de publiabilité unanime** :
   - **Core A (`ACSAC`, `RAID`, `IEEE TDSC`, `Computers & Security`)** : **Weak Accept (50–65 %)** après **Tier A** (fin Vague 2 L40 + correctif des 3 bugs harnais comparateurs + réconciliation documentée).
   - **Top-4 Core A\* (`USENIX Security`, `NDSS`, `ACM CCS`, `IEEE S&P`)** : **Weak Reject (5–15 %)** en l'état ; devient un **vrai candidat (45–65 %)** après **Tier B** (correctifs rappel Neon-2 + `NetMon` filaire `nft_tproxy` + ≥ 1 agent SOTA externe `CAI`/`PentestGPT` + ablation composants + `P_0 ≥ 5`).

## Documents

- [report.pdf](report.pdf) : rapport scientifique complet compilé en anglais (revue 2026-12-30 10:05 UTC+01:00).
- [report.tex](report.tex) : source LaTeX éditable du rapport.
- [figures/generate_figures.py](figures/generate_figures.py) : script générateur des 4 figures vectorielles modifiables (`fig1_pareto_vf1_tokens.pdf`, `fig2_paired_forest_contrasts.pdf`, `fig3_scenario_heatmap.pdf`, `fig4_safety_and_failure_attribution.pdf`).

## Points encore ouverts

- Terminer la **Vague 2 locale L40** (`6/48` en cours sur `nato-master`) et intégrer le tableau final API vs L40 + `qwen3.8:27b`.
- Décider avec l'équipe entre une soumission rapide **Core A (Tier A : ACSAC / RAID)** ou un sprint de renforcement **Core A\* (Tier B : USENIX / NDSS / CCS)**.
