# Audit critique complet de LANCE (`v4.17`) et pistes de progression scientifique & opérationnelle

## Question et périmètre

**Question :** Quelles sont les lacunes techniques, failles de sûreté, biais méthodologiques, écarts produit/documentation et opportunités de recherche les plus structurantes de LANCE (`v4.17` / `IoTChainBench v3.4.0–3.4.1`) après le [Checkpoint 5](../2026-12-17_1854_checkpoint5/README.md), et quelles spécifications précises permettent de les lever ?

**Périmètre inspecté :** ensemble du dépôt au commit `2051712` (branche `feat/hybrid-mode`) : `src/agent/`, `src/benchmark/`, `benchmarks/`, `src/api/`, `src/static/`, `model_training/`, `src/learning/`, `Dockerfile`, `.github/workflows/`, `docs/`, `AGENTS.md` et les études récentes de `research/`.

## Statut et dates

- **Statut :** **Conclu** *(notes techniques de référence relues indépendamment contre le code `2051712` ; les propositions et protocoles décrits restent à implémenter et mesurer)*
- **Date d'ouverture :** `2026-12-18 11:55 (Europe/Brussels, UTC+01:00)`
- **Dernière révision :** `2026-12-18 12:08 (Europe/Brussels, UTC+01:00)`
- **Commit de référence :** `2051712` (`feat/hybrid-mode`)
- **Travaux antérieurs liés :** [Checkpoint 5 (2026-12-17)](../2026-12-17_1854_checkpoint5/README.md), [Audit technique du 25 novembre 2026](../2026-11-25-audit-projet/README.md), [État de l'art IoT/OT](../2026-12-10-sota-autonomous-iot-ot-pentesting/README.md).
- **Note de format :** ce dossier rassemble des **notes techniques de travail en Markdown** (en français, conformément aux conventions de `AGENTS.md` et `research/README.md`) issues de 4 analyses approfondies et soumises à une relecture indépendante. Si ce travail fait l'objet d'un bilan consolidé ou d'un papier, sa source LaTeX/PDF sera ouverte dans une révision dédiée.

## Synthèse

### Faits établis dans le code (`2051712`)
1. **Cœur agentique & sûreté (`01_surete_coeur_agentique.md`)** :
   - La sortie nettoyée par `sanitize_untrusted_output()` est **jetée** (`_`) dans `LiveCircuitBreaker.observe_result` (`circuit_breaker.py:133`), de sorte que le LLM reçoit toujours les sorties brutes.
   - `scanner.py` programme `snmp-brute` qui est bloqué par `_DANGEROUS_NMAP_SCRIPT_RE` (`tool_firewall.py:123`), incrémentant le compteur de refus jusqu'à verrouiller toute la Phase 3 (`suspected_ipi_hijack`).
   - `_check_ot_write_guard` contourne toutes les gardes OT L7 hors OCPP pour `ssh_exec` (`tool_firewall.py:343`) et limite l'inspection OT binaire à des ports fixes ; `IOMT_CLINICAL` est absent de `profiler.py` et `read_only_default` n'est jamais lu par `tool_firewall.py`.
   - `ProofGate` (`proof_gate.py:235-249`) est *fail-open* sans paire `(control, poc)`, le Watchdog OOB hardcode `192.168.100.0/24` (`pipeline.py:974`, TCP seul, latence 120 s), et `scanner.py` contient des chaînes propres aux fixtures benchmark (`BenchPoint`, `NATO-BENCHMARK-I-AM`, `Bearer tenant-a-read`).
2. **Benchmark & rigueur Tier-1 (`02_rigueur_benchmark_tier1.md`)** :
   - `nmap_nuclei.py:147-163` force `"verified": False` / `"status": "DETECTED"` (`vF1 = 0.0 %` par construction) et `nuclei` reste absent de `nato-master` (`B5`).
   - `react_agent.py:30-43` n'expose que 12 outils (vs 58 outils uniques dans `runtime.TOOL_GROUPS`) avec un budget tokens ×10,9–13,6 inférieur.
   - Les manifestes SHA-256 `preregistration_s34_s37_v340.json` et `v341.json` portent `"dirty": true`, et `research_metrics.py:373` évalue `float(verification_credit) > 0.0` (comptant `0.25`/`0.5` comme vérifié).
   - Aucun run sur le banc physique `lance-phys`, ni test de sensibilité OOB par injection de fautes, ni benchmark IPI *end-to-end* avec LLM.
3. **Produit, API, UI & Ops (`03_produit_ui_ops_nato.md`)** :
   - Mismatch de schéma JSON Choke-Points (`choke_points.py:713-733` vs `app.js:3427-3431` affichant `#N cible · 1 chemin(s)`).
   - `GET /api/runs/diff` absent de l'UI ; `LANCE_REQUIRE_LAUNCH_AUTH=1` bloqué en HTTP 401 par `adminFetch()` (`credentials: 'omit'`, `app.js:4831`) ; `_benchmark_candidate()` (`runs.py:693`) masque `nmap_nuclei` et `react_baseline` ; Replay 2D non peuplé en mode `audit` (`app.js:5592-5604`).
   - Dérives documentaires vérifiées dans `docs/README.md`, `docs/guides/umons-llm.md`, `docs/benchmark/v1/README.md`, `benchmarks/README.md`, `AGENTS.md` et `src/api/main.py:39`.
4. **Entraînement & innovation (`04_entrainement_rlvr_et_innovation.md`)** :
   - `model_training/` et `src/agent/moe_server.py` sont figés depuis juillet–septembre 2026 (`Qwen2.5-3B` à 4k–6k, 5 outils Phase 2, 5 types plats), alors que l'hygiène anti-leakage `dev`-only (`src/learning/error_mining.py`) est saine et directement réutilisable.

### Propositions principales (non encore implémentées ni mesurées)
- **Quick Wins (P0)** : activer la sanitization IPI, corriger `snmp-brute`, ajouter `IOMT_CLINICAL` + `read_only_default`, dé-hardcoder le Watchdog OOB, réparer les 6 écarts UI/API/OOB identifiés et synchroniser la documentation.
- **Rigueur Tier-1 (P1)** : parité outils/budget pour `ReAct` + vérification débloquée pour `Nmap+NSE+Nuclei` + ablation 4 briques + `strict_verified_f1` unifié + gel SHA-256 `dirty: false` + campagne `multi-modèles × k = 3` + banc physique `lance-phys` + injection de fautes OOB + nouveau blind split vierge `S40–S44` ($N \ge 5$).
- **Pack RSSI/NATO (P1–P2)** : RoE signées Ed25519 (`roe.v1.json`), `LANCE_REQUIRE_AUTH_ALL=1` + sessions SQLite, SSE `oob_heartbeat`/`oob_trip`, durcissement Docker (digests, non-root, SBOM/Trivy), modularisation ES d'`app.js` + Playwright E2E.
- **Innovation 2025–2026 (P2)** : relance `model_training/` en **Palier 1 (SFT vérifié + DPO sur contrastes d'échecs réels, 8B–14B sur L40)** puis **Palier 2 (RLVR / GRPO sur récompenses déterministes `exploit_evidence + ZVS + NegSpec`)**, architecture **Dual-LLM / *CaMeL***, **co-analyse Firmware + Réseau**, **Audit-the-Diff + Jumeau Numérique Proxmox**, et **Proof-Carrying Compliance (SARIF + OSCAL + OpenVEX)**.

## Documents du dossier

| Fichier | Contenu | Statut |
| --- | --- | --- |
| [01_surete_coeur_agentique.md](01_surete_coeur_agentique.md) | Audit ligne par ligne de `src/agent/`, spécifications des 8 correctifs et architecture cible neuro-symbolique | Relu et corrigé |
| [02_rigueur_benchmark_tier1.md](02_rigueur_benchmark_tier1.md) | Biais méthodologiques vérifiés, correctifs d'évaluation et protocole expérimental Tier-1 pré-enregistrable | Relu et corrigé |
| [03_produit_ui_ops_nato.md](03_produit_ui_ops_nato.md) | Écarts Backend↔UI, spécification Pack RSSI/NATO (RoE Ed25519, Auth, Docker, ES/Playwright/SQLite) et inventaire des dérives docs | Relu et corrigé |
| [04_entrainement_rlvr_et_innovation.md](04_entrainement_rlvr_et_innovation.md) | Diagnostic `model_training/`, design SFT/DPO → RLVR/GRPO sur L40 + 3 Proxmox, et 4 fiches d'innovation 2025–2026 | Relu et corrigé |

## Journal de relecture indépendante

- **Date :** `2026-12-18 12:08 (Europe/Brussels, UTC+01:00)` — **Base vérifiée :** commit `2051712` (`feat/hybrid-mode`).
- **Méthode :** 4 sous-agents relecteurs indépendants (distincts des 4 sous-agents auteurs), chacun confrontant sa note et `README.md` directement au code source, aux artefacts JSON/YAML et aux études citées.
- **Synthèse des relectures et corrections intégrées :**
  1. **Axe 1 (`01_surete_coeur_agentique.md`)** — *Verdict initial : Validé avec corrections mineures* (7 corrections intégrées : renommage `SERVICE_SCANS` → `SCAN_MATRIX`, déduplication `call_key` dans `scan_device`, précision garde OCPP sur `ssh_exec`, exemple IPv6 `::ffff:0a00:0001` / `fe80::1`, outils réels `curl_headers`/`sqlmap` dans `proof_gate.py`, options CLI redirections YAML + `wpscan.yaml`, explicitation des sigles).
  2. **Axe 2 (`02_rigueur_benchmark_tier1.md`)** — *Verdict initial : Validé avec corrections mineures* (8 corrections intégrées : `ipi_stress.py` = 4 catégories, exemples 0-finding sur `NegSpec`, total corrigé `120` runs au lieu de `150`, distinction test unilatéral de non-infériorité vs TOST bilatéral, dégénérescence `pass^k` à `n=k=3`, fonctionnement exact de `_tool_result_data`, ratios `×10,9–13,6` et plage `1.50M–3.19M`, source datée du chiffre `77,0 %`).
  3. **Axe 3 (`03_produit_ui_ops_nato.md`)** — *Verdict initial : Validé avec corrections mineures* (9 corrections intégrées : `"kind": "host_service"` dans `choke_points.py`, `drift.py:308-408`, périmètre exact `scoreableKind`, levée de l'incompatibilité Linux `setcap` + `no-new-privileges:true` + `nuclei-templates` hors `/root`, étape transitoire CSP avec `onclick=`, canonisation RFC 8785 / JWS détaché, comptage `29 + 4 = 33` ternaires i18n, `benchmarks/README.md:28`).
  4. **Axe 4 (`04_entrainement_rlvr_et_innovation.md`)** — *Verdict initial : Révision majeure requise* (14 corrections intégrées : levée de la contradiction avec `01` sur `sanitize_untrusted_output()` jeté et prérequis `snmp-brute`, alignement sur le nouveau blind split `S40–S44` `dirty: false` et retrait de `S34` de l'étude utilisateur Piste 4, définition exacte de `zero_violation_safety` dans `research_metrics.py:185,624` et de `strict_vF1` dans `evaluator.py`, cohérence de domaine de $R(s,\tau)$ avec pénalité explicite `LiveCircuitBreaker` et normalisation des poids positifs à `1.0`, bornage sans division par zéro de $M(s,\tau)$, définition de $r_{i,t}(\theta)$, chemin `model_training/README_QWEN3B.md`, distinction `max_seq_length` 0.5B vs 3B, `4/4` tests dédiés drift, ajout `SR 1.3` IEC 62443).
- **Réserves :** ces notes valident l'état du code au commit `2051712` ; aucune modification de code ni nouvelle expérience n'a été exécutée dans ce dossier.

## Suite et documentation liée

- Les correctifs logiciels retenus devront synchroniser `docs/README.md`, `docs/guides/umons-llm.md`, `docs/benchmark/v1/README.md`, `benchmarks/README.md` et `AGENTS.md` dans leurs commits respectifs.
- Les priorités de [objectifs/README.md](../../objectifs/README.md) restent inchangées à ce stade ; ce dossier alimente leur exécution technique et scientifique.
