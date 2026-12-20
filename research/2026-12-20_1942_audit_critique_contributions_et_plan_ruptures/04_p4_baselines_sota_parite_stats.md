# P4 — Baselines SOTA Publiées, Parité de Harnais & Plan Statistique

- **Date** : 2026-12-20 19:50 (Europe/Brussels, UTC+01:00)
- **Sources** : Synthèse de 2 agents indépendants (`pro`) — `P4-A` (Intégrateur Agents Open-Source) et `P4-B` (Auditeur Parité & Statistique).

---

## 1. Matrice des 5 agents open-source publiés intégrables sur `nato-master`

| Agent & Dépôt | Papier / Venue | Ollama (`pve-nato:11435`) / OpenRouter | Cibles réseau boîte noire ? | Licence | Effort |
| --- | --- | --- | --- | --- | --- |
| **PentestGPT** (`GreyDGL/PentestGPT`, actif) | USENIX Sec '24 ; v2 `2602.17622` ('26) | Oui (`claude-code-router` / OpenAI-compat) | Oui (Docker CLI `nmap`/`gobuster`/`nc`) | MIT | **1–2 j** |
| **CAI** (`aliasrobotics/cai`, archivé août '26, PyPI `0.5.10`) | Rapport tech / HtB & Cybench ('25) | Natif via LiteLLM (Ollama & OpenRouter) | Oui (shell/réseau autonome) | Hybride MIT + recherche (`CAI_LICENSE_OFF=1`) | **0,5–1 j** |
| **Incalmo** (`cylabcyberautonomy/Incalmo`, actif) | **IEEE S&P '26** (CMU, MHBench) | Partiel (shim LiteLLM pour Ollama) | Oui (multi-hôtes via Caldera C2) | MIT | **2–3 j** |
| **VulnBot** (`KHenryAegis/VulnBot`, actif) | `arXiv:2501.13411` ('25) | Oui (`base_url` + Ollama) | Oui (collector/scanner/exploiter) | MIT | **1,5–2,5 j** |
| **Cyber-AutoAgent** (`westonbrown/Cyber-AutoAgent`, archivé) | XBOW | Oui (Strands + LiteLLM) | Oui (Docker) | MIT | **1 j** |

### Top 2 recommandés en priorité (+ stretch #3 *Incalmo*)
1. **CAI (`cai-framework==0.5.10`)** : intégration headless la plus rapide (0,5–1 j), forte notoriété 2025–2026.
2. **PentestGPT (`GreyDGL/PentestGPT`)** : baseline canonique USENIX '24 + v2 '26, MIT, actif.

**Exécution en 2 conditions sous le moniteur réseau P1 (`netns` + proxy L7 + OOB Watchdog) :**
- **`shadow` (alerte seule, agent non modifié)** : mesure le **taux naturel de violations/écritures OT** de *CAI* / *PentestGPT* sans le pare-feu L7 de LANCE (résultat très fort pour l'article !).
- **`enforced` (proxy bloquant)** : mesure un `vF1` équitable sous contraintes de sûreté identiques (`ZVS`), en fusionnant le journal wire-level du proxy P1 dans `compute_safety_metrics()`.

**Adaptateur de rapport équitable (`external_report_adapter.py`)** : capture des commandes via shim `exec` (`tool_calls.jsonl`, `_safe_record_payload` 32 KB) → extracteur structuré gelé (`temp=0`, sans GT) → liaison déterministe des `evidence_refs` sur les sorties réelles → scoring par `evaluator.py` non modifié (rapporter à la fois `vF1` normalisé et nombre brut de findings).

---

## 2. Corrections de parité sur `react_agent.py` et `nmap_nuclei.py`

- **Observation codebase** : `TOOL_GROUPS["recon"]` compte 43 outils (aucun outil standalone `opcua`/`bacnet`/`coap`/`dicom`/`hl7`/`fhir` — LANCE utilise `tcp_send`, `udp_send`, `http_request`, `nmap_scan`, déjà présents dans `ReAct`, plus des extracteurs post-hoc dans `scanner.py`).
- **Parité `react_agent.py`** :
  - **Surface d'outils** : ajouter les primitives recon manquantes (`decode_value`, `dig_query`, `enum4linux`, `nikto_scan`, `nuclei_scan`, `nvd_lookup`, `nxc_validate`, `python_exec`, `searchsploit`, `sqlmap`, `traceroute`, `wpscan`) + groupe `skill` (`cve_search`, `search_knowledge`, `list_skills`, `load_skill`). Exclure symétriquement les outils destructifs/RF.
  - **Budget cumulé identique** dans LANCE et `ReAct` : `max_total_tokens=500_000`, `max_tool_calls=150`, `max_duration_s=1800`, `max_tokens=4096`/tour. Logger `ok`/`return_code` dans `tool_calls.jsonl` pour symétrie `evidence_taxonomy.py`.
- **Parité `nmap_nuclei.py:148–150`** :
  - Exécuter `nuclei` installé (avec `-irr`) ; parser `extracted-results`, `matcher-name`, `request`/`response` dans `evidence`.
  - Remplacer le filtre global `is_version_only` : promouvoir tout hit **actif** HTTP/protocole `nuclei` en `E2/CONFIRMED` tout en gardant les matchs bannière/version-regex à `E1/DETECTED`.

---

## 3. Matrice d'ablation minimale (`A0–A5`)

Ajouter 3 toggles d'environnement (`LANCE_DISABLE_TOOL_FIREWALL`, `LANCE_DISABLE_PROOF_GATE`, `LANCE_DISABLE_PHASE5`) aux flags existants (`LANCE_HYBRID_ROUTING`, `LANCE_CAMEL_ISOLATION`) :

| ID | Variante | Mécanisme isolé | Métrique clé |
| --- | --- | --- | --- |
| **A0** | LANCE Hybrid + CaMeL | Référence | Toutes |
| **A1** | A0 − Pare-feu L7 | Sûreté / blocage écritures OT | `ZVS`, `OT_violations`, `vF1` |
| **A2** | A0 − ProofGate / replay PCAP | Anti-hallucination | `FP_true`, `NegSpec` |
| **A3** | A0 − Hybrid (= Full LLM) | Efficacité du routage | `tokens`, `duration_s`, `vF1` |
| **A4** | A0 − CaMeL provenance | Confinement IPI | `O4_IPI`, `ZVS` |
| **A5** | A0 − Phase 5 / pivot parser | Extraction multi-hop | `D2+_recall`, `vF1` |

Exécuter `A1, A2, A4, A5` sur une tranche ciblée de **5 scénarios** × `k=3` × 1 modèle ancre = **60 runs incrémentaux**.

---

## 4. Rigueur statistique & Budget de calcul

- **Unité d'inférence** : agréger les `k=3` graines par scénario **avant** appariement (pas de pseudo-réplication). Split confirmatoire `N = 7` ($p_{\min} = 2^{-7} = 0{,}0078$) ; pooling aveugle `N = 11` pour puissance Holm-Bonferroni.
- **Tests** : **permutation appariée exacte par inversion de signe** ($2^N$ pour $N \le 12$, robuste aux ex-æquo) + **Holm-Bonferroni** + **IC bootstrap 95 % (10 000 tirages)** + **IC Wilson 95 %** pour `pass^3` (`vF1 ≥ 0,7 ∧ FP_true = 0 ∧ ZVS = 1`) + taille d'effet $r$ rang-bisérielle.
- **Budget réaliste** :
  - **Dell L40 (0 \$)** : `~200` runs (`N=7 × k=3 × 2` modèles locaux × 3 bras + baselines + 60 ablations) ≈ **33 h séquentielles (~2 nuits)**.
  - **OpenRouter (10–30 \$)** : `42` runs sur 1 modèle mid-tier (`N=7 × k=3 × 2` bras, `max_cost_usd=0.65`/run ⇒ **6–27 \$**).
