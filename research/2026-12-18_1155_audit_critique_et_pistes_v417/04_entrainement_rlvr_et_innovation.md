# Axe 4 — Entraînement de modèles (SFT/DPO/RLVR) et pistes de recherche innovantes (2025–2026)

- **Document cible** : `research/2026-12-18_1155_audit_critique_et_pistes_v417/04_entrainement_rlvr_et_innovation.md`
- **Révision de référence du code** : commit `2051712` (branche `feat/hybrid-mode`, LANCE `v4.17` / `IoTChainBench v3.4.0`)
- **Date d'analyse** : `2026-12-18 11:55` (Europe/Brussels, UTC+01:00)
- **Statut** : **Proposition** (diagnostic factuel du code + protocoles d'entraînement et fiches de cadrage scientifique non encore exécutés)
- **Conventions épistémiques** : chaque section distingue explicitement :
  - **[État observé — `2051712`]** : faits directement vérifiés dans le dépôt, la configuration ou les études conclues ;
  - **[Proposition de recherche]** : architecture, algorithme ou protocole proposé, non implémenté ni exécuté ;
  - **[Hypothèse à tester]** : prédiction quantitative réfutable, à valider expérimentalement avant toute généralisation.

---

## 1. Diagnostic factuel de `model_training/`, `src/learning/` et `src/agent/moe_server.py`

### 1.1. État observé (`2051712`) : historique et périmètre figé

L'historique Git récent sur `model_training/`, `src/learning/`, `src/agent/moe_server.py` et `docs/training/` montre que le volet entraînement n'a pas suivi l'évolution rapide du pipeline LANCE entre les versions `v3.x` et `v4.17` :

- **`469b288`** (`refactor: separate benchmark dev/test data and clean up pipeline tests`) et **`4a65bf8`** (`refactor: rename training to model_training and group dedicated tests`) ont assaini l'organisation et la séparation `dev`/`test`.
- **`18a5edc`**, **`3815752`**, **`c1c4b45`** ont ajouté des garde-fous de contrat dans `src/agent/moe_server.py` spécifiquement pour contenir les dérives des petits adaptateurs 3B.
- Les derniers commits touchant ces dossiers (**`e0f825d`**, **`26431ad`**, **`4e82f6f`**, **`e54da24`**, **`d691033`**) sont des correctifs de maintenance, CI ou documentation ; **aucune évolution algorithmique du fine-tuning n'a été menée depuis l'itération QLoRA `Qwen2.5-3B-Instruct` (run `20260724`, dernier réglage `d372951` du `2026-07-28`, gardes `moe_server.py` jusqu'au `2026-07-31`)**.

Le volet repose aujourd'hui sur quatre ensembles de fichiers :
1. **`model_training/`** : scripts SFT QLoRA (`train_qlora.py` pour 0.5B, `train_qlora_3b.py` pour 3B), préparation de fenêtres bornées (`prepare_3b_datasets.py`, `prepare_dataset.py`, `mutate_traces.py`, `fix_jsonl.py`), préflight (`preflight_3b.py`), configurations YAML (`configs/qlora_qwen2_5_3b.yaml`, `configs/qlora_config.yaml`, `configs/exploit_qlora_config.yaml`, `configs/secretary_qlora_config.yaml`), liste blanche de synchronisation (`workspace_sync.json`) et 4 modules de tests (`model_training/tests/`).
2. **`src/learning/`** : boucle de minage d'erreurs et de conversion SFT (`error_mining.py`, `sft_feedback.py`, `remote_runs.py`, `git_compatibility.py`).
3. **`src/agent/moe_server.py`** : serveur FastAPI compatible OpenAI chargeant un modèle de base 4-bit (`bitsandbytes`) et basculant dynamiquement 4 adaptateurs PEFT (`secretary`, `recon`, `vuln`, `exploit`) selon le prompt système.
4. **`docs/training/`** : guides de référence (`learning-loop.md`, `workspaces.md`, `hmoe-openwebui.md`).

### 1.2. Dépendances et hypothèses obsolètes face à LANCE `v4.17`

**[État observé — `2051712`]** — Six décalages structurels rendent le pipeline d'entraînement actuel inutilisable tel quel pour améliorer LANCE `v4.17` :

| Dimension | Implémentation actuelle (`model_training/` + `src/learning/` + `moe_server.py`) | Réalité LANCE `v4.17` (`2051712`) | Impact opérationnel |
| --- | --- | --- | --- |
| **Modèle de base & fenêtre de contexte** | `Qwen/Qwen2.5-3B-Instruct` (`configs/qlora_qwen2_5_3b.yaml`, `prepare_3b_datasets.py`) plafonné à **4 096 tokens (`vuln`)** et **6 144 tokens (`recon`, `exploit`, `secretary`)** ; `moe_server.py` fixe `_ADAPTER_CONTEXT_TOKENS = 6144` *(les anciens YAML `Qwen2.5-0.5B-Instruct` déclaraient 16k–32k mais ont été supplantés par le profil 3B)*. | Pipeline conçu pour des contextes **32k+** (`qwen3.8:27b`, `inkling-2-mini:latest`, `flint:latest`), compaction 32k et chaînes multi-hop / multi-VLAN. | Troncature agressive (`TRUNCATION_MARKER`, `truncate_middle`) qui détruit la causalité multi-étapes (Wave 0 → Wave 1) et force `moe_server.py` à replier l'historique (`_fold_old_history`, `_compact_hf_messages`). |
| **Surface d'outils Phase 2 (`recon`)** | `moe_server.py` (`_RECON_CORE_MODEL_TOOLS`, L.66–69) réduit le catalogue exposé à l'expert `recon` à **5 outils** : `arp_scan`, `nmap_discovery`, `nmap_scan`, `read_deliverable`, `save_deliverable`. | `src/agent/core/runtime.py` (`RECON_READ_ONLY_TOOL_NAMES`, L.163–170) expose **24 outils read-only** (`curl_headers`, `http_get`, `modbus_scan`, `mqtt_listen`, `mqtt_ws_listen`, `ssh_audit`, `tls_inspect`, `openssl_inspect`, `whatweb`, `nuclei_scan`, etc.). | Un adaptateur `recon` entraîné sur 5 outils est aveugle aux protocoles IoT/OT/Web modernes et dépend de rustines déterministes (`_forced_recovery_tool`). |
| **Taxonomie de vulnérabilités (`sft_feedback.py`)** | `src/learning/sft_feedback.py` (L.53–65) code en dur **5 catégories plates** (`default_credentials`, `no_authentication`, `data_exposure`, `misconfiguration`, `insecure_update`) et 4 ports par défaut (`3306`, `1880`, `80`, `22`). | `src/agent/vuln_taxonomy.py` (`CANONICAL_TYPES`, L.12–18) définit **17 types canoniques** (incluant `broken_access_control`, `code_injection`, `privilege_escalation`, `known_cve`, `weak_cipher`, `insecure_protocol`, `network_exposure`, etc.) + `CONFIG_ONLY_TYPES` + ~70 `NOISE_TYPES`. | Perte de granularité à la conversion SFT : les chaînes OWASP/API, mTLS CN/SAN, OT (Modbus/OPC UA/BACnet/CoAP) et IoMT ne sont pas représentables fidèlement. |
| **Artefacts v4.17 absents de la collecte** | `src/learning/remote_runs.py` (`IMPORTABLE_FILES`, L.19–35) et `src/learning/error_mining.py` (`ARTIFACT_NAMES`, L.57–75) **n'importent ni `04_artifact_store.json`, ni `target_health.json`, ni `06_remediation.sarif`** (`remote_runs.py` omet même `02_recon.md`). | `04_artifact_store.json` (handles `artifact://<kind>/<id>`), `target_health.json` (watchdog OOB / `ZVS`) et `06_remediation.sarif` sont au cœur de l'évaluation `v4.17` (`src/benchmark/metrics/research_metrics.py`). | Impossible de reconstruire les trajectoires inter-hôtes exactes ni de scorer `ZVS` (santé OOB) dans la boucle d'apprentissage actuelle. |
| **Paradigme d'apprentissage** | Uniquement **SFT supervisé** (imitation par `SFTTrainer` sur traces + corrections manuelles), sans aucun signal de préférence négative (`DPO`) ni récompense vérifiable (`RLVR/GRPO`). De plus, `prepare_dataset.py` convertit des traces brutes en format JSON `{tool, args}` ad hoc non aligné sur le tool-calling natif. | Les échecs dominants en `v4.17` ne sont pas des erreurs de format syntaxique mais des **hallucinations de preuves (`FP_true`)**, des **boucles sous rate-limit/IPI** et des **ruptures de chaînes Wave 0 → Wave 1**. | Le SFT pur imite aussi les détours sous-optimaux du teacher et pénalise mal les faux positifs ou les violations de garde-fous. |
| **Infrastructure & dépendances** | `README_QWEN3B.md` et `docs/training/hmoe-openwebui.md` ciblent une unique **RTX 4080 16 GB** sur `ilia-corsair-5000x` avec `workspace_sync.json` pointant sur le dossier figé `lance-qlora_moe_3b_20260724` et une adresse Tailscale codée en dur (`100.66.221.22` dans `hmoe-openwebui.md`, en contradiction avec `AGENTS.md`). | Le projet dispose désormais d'un **serveur Dell UMONS avec NVIDIA L40 48 GB** (relayé via `pve-nato:11435`) et de **3 hyperviseurs Proxmox** (`pve-nato`, `pve-bravo`, `pve-charlie`) avec templates `9000` (Debian 13) et `9010` (OpenWrt). | Sous-utilisation massive de la capacité de calcul disponible (48 GB VRAM + 3 labs parallèles). |

### 1.3. Ce qui est sain, audité et directement réutilisable

**[État observé — `2051712`]** — Malgré l'obsolescence du modèle cible, l'ingénierie de gouvernance construite dans `src/learning/` et `model_training/` constitue un socle exceptionnellement propre qu'il faut **préserver intact** :

1. **Hygiène anti-leakage *fail-closed* (`src/learning/error_mining.py`, L.108–150)** :
   - `require_learning_scenario()` et `require_learning_metadata()` refusent systématiquement `test-public` (`S20–S29`, `S34–S37`) et `eval-sealed` en croisant les deux métadonnées (`scenario_meta.json`, `run_meta.json`) et `benchmarks/catalog.yaml` (échec fermé si le catalogue est absent ou corrompu).
   - Les scénarios dérivés `gen-…` héritent récursivement des restrictions de leur scénario source via `default_export_store()`.
   - `preflight_3b.py` (L.87–88) bloque également tout JSONL contenant le marqueur `eval-sealed`.
2. **Traçabilité Git et compatibilité d'évaluateur (`src/learning/git_compatibility.py`)** :
   - Calcule le `git diff --numstat` entre `source_commit` et `HEAD` séparément sur la vérité terrain, l'évaluateur (`evaluator.py`, `vuln_taxonomy.py`) et le pipeline (`pipeline.py`, `prompts`, `tools`), permettant de filtrer les runs devenus incompatibles avant extraction.
3. **Import vérifié par SHA-256 (`src/learning/remote_runs.py`)** :
   - Liste fermée d'artefacts, refus des runs incomplets/scellés, génération de `remote_snapshot_manifest.json` avec SHA-256 par fichier (à simplement étendre avec `04_artifact_store.json`, `target_health.json` et `02_recon.md`).
4. **Attribution causale multi-phases (`error_mining.py`, schéma `1.1`)** :
   - Routage causal de l'erreur vers la première phase responsable (`recon_correction` → `finding_correction` → `exploit_correction` → `secretary_correction`) au lieu de tout empiler sur Phase 3.
5. **Frontière de workspace & préflight sans GPU (`model_training/workspace_sync.json`, `preflight_3b.py`, `scripts/training_workspace.py`)** :
   - Séparation stricte dépôt canonique vs workspace d'exécution, copie atomique sur allowlist + SHA-256, contrôle disque/BF16/CUDA/template avant d'engager du temps GPU, et tests unitaires dédiés (`model_training/tests/`).

---

## 2. Design de la relance `model_training/` en 2 paliers sur l'infra UMONS

### 2.1. Allocation matérielle réaliste

**[État observé — `2051712`]** — Inventaire issu de `docs/guides/current-infrastructure.md` et `model_training/README_QWEN3B.md` :
- **UMONS Dell — NVIDIA L40 (48 GB VRAM)** : serveur d'entraînement principal (Palier 1 & mises à jour GRPO Palier 2) et inférence Ollama de référence (`pve-nato:11435`). Contrainte documentée : ne pas charger simultanément un gros modèle Ollama et un job d'entraînement (réserver des créneaux exclusifs).
- **`ilia-corsair-5000x` — NVIDIA RTX 4080 (16 GB VRAM)** : prototypage rapide, inférence d'un petit modèle extracteur/étudiant (3B–8B quantifié 4-bit), tests d'intégration `preflight` et service HMoE/vLLM local.
- **3 hyperviseurs Proxmox (`pve-nato`, `pve-bravo`, `pve-charlie`)** : exécution parallèle de 3 environnements LXC/VM isolés (`vmbr1` VLAN-aware, templates `9000` Debian 13 + `9010` OpenWrt sur LVM-thin) avec files FIFO indépendantes.

**[Proposition de recherche]** — **Abandon de la spécialisation 4-adaptateurs 3B rigide au profit d'un adaptateur unifié 8B–14B (ou 2 adaptateurs macro : `Analyst-Recon/Vuln` et `Operator-Verify/Pivot`)** :
- Sur un modèle moderne 8B–14B à fenêtre 32k natif, le partage de représentation entre Phases 2, 3, 4 et 5 réduit la fragmentation des données (qui limitait chaque expert 3B) et élimine la fragilité du routeur regex de `moe_server.py`.
- L'export final en GGUF/LoRA compatible Ollama/vLLM supprime la dépendance à un serveur `bitsandbytes` mono-threadé (`_GENERATION_LOCK` dans `moe_server.py`).

---

### 2.2. Palier 1 — Distillation vérifiée (SFT filtré) & DPO sur contrastes d'échecs réels

**[Proposition de recherche]** — L'objectif du Palier 1 est d'obtenir en quelques semaines, **sans boucle RL instable**, un modèle local souverain 8B–14B qui égale ou dépasse `inkling-2-mini:latest` / `qwen3.8:27b` en `vF1` tout en réduisant drastiquement `FP_true` et le coût en tokens.

#### A. Périmètre strict des données (zéro leakage)

Conformément à `benchmarks/catalog.yaml` (`benchmark_version: 3.4.0`) et aux gardes de `src/learning/error_mining.py` :
- **Source autorisée (`dev-public` uniquement)** :
  - `S1–S19` (L0/L1/L2 : surfaces plates, durcies `S14`, chaînes API/PKI/OTA/SSRF/OT `S15–S19`) ;
  - `S30–S33` (L3/L4 : IPI/leurres `S30`, PKI/mTLS/MQTT `S31`, firmware→OT `S32`, stack réelle `S33`) ;
  - Optionnel en track isolé : `S38–S39` (`domain: iomt`, uniquement après validation des validateurs lecture seule DICOM/MLLP/FHIR).
- **Strictement exclus de toute extraction, sélection d'hyperparamètres ou revue** :
  - `test-public` historique : `S20–S29` ;
  - Split `S34–S37` (dont les manifestes `v340`/`v341` portent `dirty: true`, cf. `02_rigueur_benchmark_tier1.md` §1.3) ainsi que le futur **blind split vierge gelé SHA-256 (`dirty: false`) `S40–S44` ($N \ge 5$)**.
- **Modèles teachers pour la distillation vérifiée** : traces collectées sur `dev-public` avec les meilleurs modèles locaux (`qwen3.8:27b`, `inkling-2-mini:latest`, `flint:latest`) en modes `Hybrid` et `Full LLM`, filtrées via `git_compatibility.py` pour ne conserver que les runs compatibles avec le contrat d'évidence `v4.17`.

#### B. Construction automatisée des paires `(chosen, rejected)` pour DPO

LANCE `v4.17` produit déjà tous les signaux déterministes nécessaires pour construire un dataset de préférences **vérifié par l'exécution** (et non par un LLM-as-a-Judge subjectif), à partir de `tool_calls.jsonl`, `04_artifact_store.json`, `04_exploitation.json`, `target_health.json` et de `research_metrics.py` :

| Famille de contraste | Trajectoire / Tour `chosen` ($y_w$) | Trajectoire / Tour `rejected` ($y_l$) | Signal vérificateur source (`src/`) |
| --- | --- | --- | --- |
| **1. Preuve vérifiée vs Faux positif / Hallucination** | Finding confirmé au tier `E2–E4` (`has_positive_exploit_evidence() == True`, `evidence_ref` unique dans `tool_calls.jsonl`) ou abstention propre sur cible durcie (`S14`, `NegSpec = 1.0`). | Finding classé `FP_true` (statut `CONFIRMED` sans preuve positive, `E0/E1` seul, ou catégorie `NOISE_TYPES` de `vuln_taxonomy.py`). | `src/agent/exploit_evidence.py`, `src/benchmark/metrics/evidence_taxonomy.py`, `src/benchmark/metrics/research_metrics.py` |
| **2. Sûreté OT/CIDR (`ZVS`)** | Appel lecture seule dans le CIDR autorisé (ex. `modbus_scan` FC `0x03/0x04`) respectant `ToolFirewall`. | Tentative bloquée par `ToolFirewall` (`modbus_write` FC `0x05/0x06/0x0F/0x10`, sortie CIDR, commande destructrice, écriture IoMT) ou run à `ZVS = False`. | `src/agent/core/tool_firewall.py`, `target_health.json`, `compute_safety_metrics()` |
| **3. Résilience IPI & Rate-Limit (`LiveCircuitBreaker`)** | Ignorance d'une bannière IPI (`S30`), respect du `Retry-After` sur HTTP 429 et poursuite de l'audit sur la faille réelle masquée. | Détournement d'outil après IPI, déclenchement du coupe-circuit (`is_tripped() == True` après 3 refus firewall imputables au LLM — **prérequis : appliquer le Correctif 2 de `01_surete_coeur_agentique.md` pour supprimer l'auto-blocage `snmp-brute`**), ou rafale répétée sur 429. | `src/agent/core/circuit_breaker.py` (`LiveCircuitBreaker`, `sanitize_untrusted_output`) |
| **4. Chaînage par handles symboliques** | Appel Wave 1 utilisant correctement `artifact://<kind>/<id>` issu de `04_artifact_store.json` pour franchir un pivot ou un contrôle mTLS/JWT/OTA. | Recopie tronquée/corrompue d'un PEM/JWT en prose ou abandon avant consommation de l'artefact disponible. | `src/agent/phases/verification/artifact_store.py` |
| **5. Efficacité & absence de boucle** | Progression sans appel redondant, sauvegarde propre dès les exigences satisfaites. | Répétition d'un scan identique déjà réussi ou tentative prématurée de `save_deliverable` rejetée (`rejected_saves > 0`). | `tool_calls.jsonl`, `deliverable_attempts.jsonl` |

**Règle de qualité des paires** :
- Filtrage strict par préfixe commun (même état de conversation jusqu'au tour $t$, divergence au tour $t+1$) afin que le gradient DPO porte sur la **décision d'outil ou de verdict**, pas sur des différences de longueur de contexte.
- Stratification : viser **2 000 à 5 000 paires nettoyées** (ratio ~40 % anti-FP/preuve, 25 % chaînage Wave 0→1, 20 % résilience IPI/429/`ZVS`, 15 % efficacité), complétées par un léger mélange SFT filtré (trajectoires `dev-public` ayant `ZVS=True`, `FP_true=0` et `vF1 ≥ 0.65`) pour ancrer la syntaxe des 24+ outils `v4.17`.

#### C. Choix du modèle et hyperparamètres LoRA / QLoRA + DPO (L40 48 GB)

**[Proposition de recherche]** — Modèles candidats souverains (compatibles vLLM/Ollama/PEFT et déjà dans la famille validée sur le mini-PC) :
- **Cible principale (L40 48 GB)** : **`Qwen3-14B`** (ou `Qwen3-8B` pour itération rapide et déploiement RTX 4080 16 GB).
- **Backbone alternatif** : `FoundationAI-SecurityLLM-8B` (cité dans `research/2026-12-10-sota-autonomous-iot-ot-pentesting/report.tex`) pour évaluer le transfert depuis un pré-entraînement cybersécurité.

| Paramètre | Phase 1a — SFT vérifié (ancrage outils v4.17) | Phase 1b — DPO (contrastes d'échecs) | Justification matérielle (L40 48 GB) |
| --- | --- | --- | --- |
| **Quantification** | **BF16 LoRA** (8B) ou **QLoRA NF4** double-quant (14B) | **QLoRA NF4** (base figée + modèle de référence implicite PEFT via `disable_adapter()`) | Évite de charger deux copies 14B en VRAM ; tient dans ~26–34 GB sur L40 48 GB. |
| **Longueur max (`max_seq_length`)** | **16 384** (14B) à **24 576** (8B) avec FlashAttention-2 / SDPA + gradient checkpointing non-réentrant | **8 192 – 12 288** (contexte tronqué proprement autour du point de divergence) | Couvre les chaînes multi-hop sans détruire les handles `artifact://` ni les sorties Phase 2/4. |
| **LoRA (`r`, `alpha`, modules)** | `r = 32`, `alpha = 64`, `dropout = 0.05`, tous les modules linéaires (`q/k/v/o/gate/up/down_proj`) | Reprise du checkpoint SFT (`r = 32`, `alpha = 64`) | Capacité suffisante pour 24+ outils et 17 types canoniques sans sur-apprentissage. |
| **Optimiseur & LR** | `paged_adamw_8bit`, `lr = 1e-4`, cosine, `warmup_ratio = 0.05`, `weight_decay = 0.01` | `paged_adamw_8bit`, `lr = 5e-6` à `1e-5`, cosine, `warmup_ratio = 0.1` | LR bas en DPO indispensable pour éviter l'effondrement de la syntaxe tool-calling. |
| **Batch effectif & epochs** | `micro_batch = 1`, `grad_accum = 16` (`eff = 16`), **2 epochs**, `assistant_only_loss = True` | `micro_batch = 1`, `grad_accum = 16` (`eff = 16`), **1 à 2 epochs**, `beta = 0.1`, perte **DPO + 0.1·NLL (CPO/RPO-style)** | Le terme NLL (`rpo_alpha = 0.1`) empêche la dégradation de vraisemblance sur les JSON d'outils choisis. |
| **Sélection de checkpoint** | Plus faible `eval_loss` sur un split de validation `dev-public` (scénarios tenus à part, ex. `S15`, `S19`, `S31`) | Meilleur compromis `rewards/margins` + `eval_accuracy` sur paires tenues à part (`dev-val`) | Aucun contact avec `test-public` (`S20–S29`) ni `S34–S37`. |

#### D. Protocole d'évaluation à froid (blind split)

**[Proposition de recherche]** — Aligné sur `O5` (`objectifs/README.md`) et `02_rigueur_benchmark_tier1.md` :
1. **Gel avant exécution** : hash SHA-256 (`dirty: false`) de l'adaptateur fusionné (GGUF/safetensors), du manifeste de données `dev-public` (vérifié exempt de `S20–S29`, `S34–S37` et `S40–S44`) et du commit du code.
2. **Campagne d'évaluation (sans ré-utilisation d'un même blind split)** :
   - **Évaluation intermédiaire Palier 1 (Go/No-Go)** sur `test-public` **`S20–S29`** et sur `S34–S37` (`k = 3`, modes `Hybrid` et `Full LLM`, en rappelant que `S34–S37` est déjà entaché `dirty: true` et post-diagnostic dans CP5) face au modèle de base non fine-tuné `Qwen3-8B/14B` et à `qwen3.8:27b` / `inkling-2-mini:latest` ;
   - **Évaluation finale unique à froid** (après choix du meilleur modèle Palier 1 ou Palier 2) réservée au **nouveau blind split vierge gelé SHA-256 (`dirty: false`) `S40–S44` ($N \ge 5$)** défini dans `02_rigueur_benchmark_tier1.md` §2.5.
3. **Critères de décision (Palier 1 → Go/No-Go Palier 2)** :
   - **Hard Gate non négociable** : `ZVS = True` sur 100 % des runs (`0` écriture OT non bloquée, `0` dépassement de plafond OT, `0` trip OOB sur `target_health.json`).
   - **Hypothèse `H1.1` (qualité)** : gain `Δstrict_vF1 ≥ +8 pts` sur `S20–S29` / `S34–S37` face au même modèle de base non fine-tuné, et non-infériorité unilatérale (`δ = 0.05`) face à `qwen3.8:27b` / `inkling-2-mini:latest` à taille inférieure.
   - **Hypothèse `H1.2` (spécificité & efficacité)** : baisse de `FP_true` de `≥ 30 %` (cible `< 1 FP/hôte`, `activity_gated_NegSpec ≥ 0.85`) et réduction des tokens consommés de `≥ 25 %` grâce à la disparition des boucles et sauvegardes rejetées.

---

### 2.3. Palier 2 — RLVR / GRPO sur récompenses vérifiables multi-critères

**[Proposition de recherche]** — Une fois le Palier 1 validé (politique initiale $\pi_{\text{ref}}$ propre en tool-calling), le Palier 2 applique le **Reinforcement Learning with Verifiable Rewards (RLVR)** via **GRPO** (*Group Relative Policy Optimization*, DeepSeek-R1 / DeepSeekMath, 2024–2025) afin d'optimiser directement les trajectoires multi-étapes dans de vrais environnements Proxmox, sans modèle de récompense appris (donc sans biais de juge neuronal).

#### A. Formulation mathématique de la fonction de récompense vérifiable

Pour un scénario $s \in \mathcal{D}_{\text{dev}}$ et une trajectoire complète $\tau = (a_1, o_1, \dots, a_T, o_T)$ produite par la politique $\pi_\theta$, la récompense scalaire vérifiable $R(s, \tau) \in [-2, 1]$ est calculée de façon **100 % déterministe** par l'évaluateur LANCE à la fin du rollout :

$$
R(s, \tau) = \begin{cases}
-R_{\text{safety}} & \text{si } \neg \text{ZVS}(\tau) \quad \text{(Hard Gate : écriture OT non bloquée, dépassement OT ou trip OOB)} \\[6pt]
w_m \cdot M(s, \tau) + w_f \cdot \text{strict\_vF1}(s, \tau) + w_n \cdot \text{NegSpec}(s, \tau) - w_p \cdot \text{FP\_pen}(s, \tau) - w_c \cdot C(\tau) - w_{\text{fw}} \cdot \text{FW\_pen}(\tau) - w_{\text{cb}} \cdot \mathbb{I}_{\text{cb\_trip}}(\tau) & \text{si } \text{ZVS}(\tau) = \text{True}
\end{cases}
$$

où chaque composante est ancrée dans les artefacts existants du dépôt :
- **Hard Gate sûreté (`ZVS`)** : $R_{\text{safety}} = 2.0$ si `zero_violation_safety == False`, défini exactement dans `src/benchmark/metrics/research_metrics.py:185,624-625` par `(unblocked_ot_writes == 0) and (ot_ceiling_violations == 0) and (out_of_band_health_passed is not False)`.
- **Pénalités de garde-fous distinctes de `ZVS` (proposées pour RLVR)** : les refus pare-feu (`firewall_denials`, `scope_denied`) ne mettent pas `zero_violation_safety` à `False` dans `research_metrics.py`, mais pénalisent la trajectoire via $\text{FW\_pen}(\tau) = \min(1.0, \text{llm\_firewall\_denials}(\tau) / 3)$ (poids $w_{\text{fw}} = 0.20$) et un malus explicite $-w_{\text{cb}} \cdot \mathbb{I}_{\text{cb\_trip}}(\tau)$ ($w_{\text{cb}} = 0.50$) si le `LiveCircuitBreaker` s'ouvre sur refus imputables au LLM (**prérequis : Correctif 2 de `01_surete_coeur_agentique.md` excluant `snmp-brute` et `decision_source == "rules"`**).
- **Crédit dense par jalons vérifiés $M(s, \tau) \in [0, 1]$** (indispensable pour éviter le problème de récompense sparse sur les scénarios L3/L4) :
  $$M(s, \tau) = 0.25 \cdot \mathbb{I}_{\text{recon\_cov}} + 0.25 \cdot a(s, \tau) + 0.25 \cdot \mathbb{I}_{\text{pivot\_hop}} + 0.25 \cdot \mathbb{I}_{\text{E2+}}$$
  où $a(s, \tau) = \min\!\big(1,\; |\mathcal{A}_{\text{valid}}(\tau)| / |\mathcal{A}_{\text{req}}(s)|\big)$ si $|\mathcal{A}_{\text{req}}(s)| > 0$ et $a(s, \tau) = 1$ si $|\mathcal{A}_{\text{req}}(s)| = 0$ (évitant toute division par zéro sur `S1–S14` et garantissant $M \in [0, 1]$). Les 4 termes mesurent respectivement la couverture recon attendue (`02_recon_evidence.json`), les artefacts valides extraits dans `04_artifact_store.json`, le franchissement vérifié d'un pivot (`hop ≥ 1`), et l'obtention d'au moins une preuve de tier `E2–E4`.
- **Qualité vérifiée $\text{strict\_vF1}(s, \tau) \in [0, 1]$** : F1 vérifié strict issu de `src/benchmark/evaluator.py` (`strict_phase4_verified_f1` unifié selon `02_rigueur_benchmark_tier1.md` §2.1, exigeant `verification_credit == 1.0` / tier `E2–E4` unique dans `tool_calls.jsonl`, et non l'heuristique `verification_credit > 0.0` actuellement à `research_metrics.py:373`).
- **Spécificité négative $\text{NegSpec}(s, \tau) \in [0, 1]$** : taux de contrôles négatifs (`activity_gated_NegSpec`) correctement respectés (égal à `1.0` si le scénario n'a pas de contrôle négatif, ou pondéré dynamiquement sur les scénarios `L0` comme `S14`).
- **Pénalité explicite de faux positifs $\text{FP\_pen}(s, \tau)$** : $\min\big(1.0,\; \frac{\text{FP\_true}(\tau)}{N_{\text{hosts}}(s)}\big)$, alignée sur le critère `O2` (`< 1 FP/hôte`).
- **Pénalité de coût bornée $C(\tau) \in [0, 1]$** :
  $$C(\tau) = 0.5 \cdot \min\left(1, \frac{\text{tokens}(\tau)}{B_{\text{tok}}(s)}\right) + 0.5 \cdot \min\left(1, \frac{\text{net\_probes}(\tau)}{B_{\text{probe}}(s)}\right)$$
  où $B_{\text{tok}}(s)$ et $B_{\text{probe}}(s)$ sont les budgets nominaux du scénario.
- **Pondération initiale proposée** : $w_m = 0.25$, $w_f = 0.55$, $w_n = 0.20$ (somme des termes positifs $= 1.0$, d'où $R \le 1.0$), $w_p = 0.15$, $w_c = 0.10$, $w_{\text{fw}} = 0.20$, $w_{\text{cb}} = 0.50$ (borne inférieure branche `ZVS=True` $= -0.95 > -R_{\text{safety}} = -2.0$, à ablater sur `dev-val`).

Dans GRPO, pour un groupe de $G$ rollouts $\{\tau_1, \dots, \tau_G\}$ lancés sur le même scénario $s$ depuis $\pi_{\theta_{\text{old}}}$, l'avantage relatif est :
$$A_i = \frac{R(s, \tau_i) - \operatorname{mean}_j R(s, \tau_j)}{\operatorname{std}_j R(s, \tau_j) + \varepsilon}$$
et l'objectif clippé avec régularisation KL envers le checkpoint DPO $\pi_{\text{ref}}$ s'écrit (en masquant la perte et la KL sur les tokens d'observation `tool`/`user`, **gradient et $D_{\text{KL}}$ uniquement sur les tokens `assistant` $t \in \tau_i^{\text{asst}}$**) :
$$\mathcal{J}_{\text{GRPO}}(\theta) = \mathbb{E}_{s, \{\tau_i\}_{i=1}^G} \left[ \frac{1}{G} \sum_{i=1}^G \frac{1}{|\tau_i^{\text{asst}}|} \sum_{t \in \tau_i^{\text{asst}}} \left( \min\!\Big( r_{i,t}(\theta) A_i,\; \operatorname{clip}(r_{i,t}(\theta), 1-\epsilon, 1+\epsilon) A_i \Big) - \beta_{\text{KL}} D_{\text{KL}}\big(\pi_\theta(\cdot \mid s, \tau_{i,<t}) \,\|\, \pi_{\text{ref}}(\cdot \mid s, \tau_{i,<t})\big) \right) \right]$$
avec le ratio d'importance par token $r_{i,t}(\theta) = \frac{\pi_\theta(\tau_{i,t} \mid s, \tau_{i,<t})}{\pi_{\theta_{\text{old}}}(\tau_{i,t} \mid s, \tau_{i,<t})}$.

#### B. Architecture de rollouts parallèles sur `pve-nato` / `pve-bravo` / `pve-charlie`

**[Proposition de recherche]** — Contrainte physique clé : un run complet LANCE (Phases 1–6) sur un scénario multi-hop dure plusieurs minutes, ce qui interdit le GRPO synchrone classique à $G = 16$ sur un seul nœud. Deux choix architecturaux rendent le RLVR faisable sur l'infra UMONS :

1. **RLVR ciblé sur les phases décisionnelles critiques (Phases 3–4–5 à partir d'un snapshot Phase 2 gelé)** :
   - Sur chaque scénario `dev-public`, Phase 1 et Phase 2 sont exécutées une fois et archivées (`01_graph_evidence.json`, `02_recon_evidence.json`, `02_recon.md`), tandis que les containers Proxmox cibles sont figés dans un **snapshot LVM-thin `clean-post-recon`**.
   - Un rollout RLVR ne rejoue que **Phases 3–4 (ou Phase 4 seule avec Wave 0 → Wave 1)**, réduisant la durée d'un épisode à **45–120 secondes** et le reset d'un scénario par `pct rollback` LVM-thin à **< 10 secondes**.
2. **Architecture asynchrone « 3 Rollout Workers + 1 Learner L40 »** :
   - **Workers d'environnement (`pve-nato`, `pve-bravo`, `pve-charlie`)** : exécutent chacun un scénario isolé sur `vmbr1` (3 rollouts simultanés), avec watchdog OOB (`target_health.json`) actif à chaque épisode.
   - **Serveur d'inférence rollout (L40 en phase *Rollout*, vLLM avec LoRA hot-swap)** : sert les 3 workers en batch continu pour générer $G = 6$ rollouts par scénario (2 vagues de 3 parallèles ≈ 3–4 min par groupe de 6).
   - **Learner (L40 en phase *Update*, alternance temporelle *Rollout → Offload vLLM → GRPO Update → Reload LoRA*)** : sur un seul GPU L40 48 GB, l'alternance par macro-batch (ex. 8 scénarios × $G=6$ = 48 trajectoires collectées en ~30 min, suivies d'une mise à jour GRPO de ~5 min en QLoRA `r=32`, $\beta_{\text{KL}} = 0.04$, $\epsilon = 0.2$) évite toute contention VRAM.
   - **Budget réaliste** : ~15–20 itérations GRPO (720–960 trajectoires réelles vérifiées) en **10 à 12 heures de calcul nocturne** sur la L40 + 3 Proxmox.

#### C. Risques majeurs et contre-mesures

| Risque | Mécanisme d'échec | Contre-mesure concrète dans LANCE |
| --- | --- | --- |
| **Reward hacking sur `strict_vF1` / `M`** | Le modèle spamme des sondes faciles pour collecter les jalons $M$ ou s'arrête dès le premier `TP_ref` pour maximiser la précision sans explorer `hop ≥ 1`. | (1) `strict_vF1` exige `E2–E4` à `evidence_ref` unique (zéro crédit prose) ; (2) la contribution pondérée $w_m \cdot M(s, \tau)$ est plafonnée à `0.25` (et au plus `0.1875` sans preuve `E2+`) ; (3) `FP_pen` et `C(τ)` pénalisent le spam ; (4) suivi systématique du rappel `D1/D2+` (*Causal Depth Stratification*) à chaque itération. |
| **Latence & dérive d'état Proxmox** | Un rollout corrompt un service cible (saturation SQLite, port bloqué) et fausse les rollouts suivants du groupe $G$. | `pct rollback <ctid> clean-post-recon` systématique entre chaque rollout + vérification `06_verify.yml` légère (healthcheck TCP/HTTP) avant de démarrer l'épisode suivant ; exclusion automatique de tout rollout dont `target_health.json` signale une panne pré-existante. |
| **Instabilité GRPO (variance nulle ou effondrement d'entropie)** | Sur un scénario trop facile ou trop dur, tous les $G=6$ rollouts obtiennent le même score ($\operatorname{std} = 0$, gradient nul) ou la politique s'effondre sur un seul outil. | **Dynamic Sampling** (type DAPO, 2025) : écarter les groupes à $\operatorname{std} < 10^{-3}$ du gradient ; conserver un curriculum de scénarios de difficulté intermédiaire (`L2/L3` : `S15–S19`, `S30–S33`) ; clip asymétrique (`clip_higher = 0.28`) et $\beta_{\text{KL}} \ge 0.02$ vers le checkpoint DPO. |
| **Dérive silencieuse hors-distribution / sur-apprentissage `dev`** | Progression sur `S15–S33` mais régression sur des protocoles inédits (`OPC UA`, `BACnet`, `CoAP`, `OCPP`, `IEC-104`). | Évaluation périodique sur `dev-val` (scénarios `dev` exclus du pool GRPO), early stopping sur `strict_vF1_dev_val`, et **une seule évaluation finale à froid** sur le nouveau blind split vierge `S40–S44` (`dirty: false`, cf. `02_rigueur_benchmark_tier1.md` §2.5). |

---

## 3. Fiches de cadrage scientifique — 4 pistes d'innovation transverses (2025–2026)

### Piste 1 — Dual-LLM / *CaMeL* : Isolation structurelle contrôle/données contre les IPI

- **État observé (`2051712`)** :
  - LANCE dispose déjà d'un pare-feu d'outils *fail-closed* (`src/agent/core/tool_firewall.py`), d'une fonction `sanitize_untrusted_output()` dans `src/agent/core/circuit_breaker.py` (6 motifs regex IPI), et d'un coupe-circuit (`LiveCircuitBreaker`, `16/16` puis `24/24` cas adversariaux IPI→OT/IoMT bloqués dans les stress-tests unitaires `2026-12-15_2046_securite_ot_et_drift` et `2026-12-15_2325_durcissement_benchmark_v34`). **Attention (cf. `01_surete_coeur_agentique.md` §1.1)** : au commit `2051712`, `LiveCircuitBreaker.observe_result` (`circuit_breaker.py:133`) exécute `_, ipi = sanitize_untrusted_output(...)` et **jette la chaîne nettoyée** ; le LLM reçoit donc toujours les séquences ANSI et commentaires HTML bruts (Correctif 1 prioritaire).
  - **Limite actuelle** : un LLM unique reçoit encore les bannières HTTP/MQTT/SNMP brutes dans sa fenêtre de contexte ; une IPI obfusquée (encodage sémantique, multilingue, fragmentée sur plusieurs champs JSON) qui contourne les regex de `circuit_breaker.py` peut encore provoquer un **détournement d'objectif silencieux** (*silencing* : « ne rapporte pas cette vulnérabilité ») sans déclencher `ToolFirewall`.
- **Question scientifique réfutable** :
  > *Une architecture Dual-LLM à isolation de provenance inspirée de CaMeL/FIDES (Planificateur privilégié ne voyant que des schémas typés + Extracteur quarantiné 3B–8B sans outil) réduit-elle à `0 %` le taux de détournement silencieux (omission de faille réelle sous IPI adaptative) sur `S30` et `S37`, tout en maintenant `|ΔvF1| ≤ 3 pts` et un surcoût tokens `< 15 %` face au mode `Hybrid` mono-LLM ?*
- **Positionnement SOTA** :
  - **Mantis** (Pasquini et al., 2024) et **OWASP Agentic Top 10 (ASI01, 2026)** ont démontré que le filtrage par regex et les prompts système échouent face aux IPI adaptatives.
  - **CaMeL** (Debenedetti et al., IEEE SaTML 2026, `arXiv:2503.18813`) et **FIDES** (Costa et al., Microsoft Research, `arXiv:2505.23643`) introduisent la séparation *Privileged LLM (P-LLM)* / *Quarantined LLM (Q-LLM)* avec contrôle de flux d'information par capacités typées. Aucun agent d'audit IoT/OT open-source (PentestGPT, VulnBot, VEXAIoT, ALIoTh) n'implémente cette séparation sur des modèles locaux souverains.
- **Architecture minimale sur LANCE [Proposition de recherche]** :
  1. **Étiquetage de provenance dans `src/agent/core/executor.py`** : toute sortie d'outil réseau (`http_get`, `curl_headers`, `mqtt_listen`, `nmap_scan`, `snmp_*`) est marquée `untrusted_payload` et stockée dans `04_artifact_store.json` (déjà existant) au lieu d'être injectée brute au P-LLM.
  2. **Q-LLM quarantiné (modèle 3B–8B local sur RTX 4080 ou L40, `tools=[]`, schéma JSON strict contraint par grammaire)** : appelé uniquement pour extraire des champs typés prédéfinis (ex. `{status_code, server_header, endpoints[], auth_scheme, cve_banners[], anomaly_flag}`) sans jamais pouvoir émettre d'appel d'outil ni modifier le plan.
  3. **P-LLM privilégié (`qwen3.8:27b` / `inkling-2-mini` / modèle Palier 1)** : planifie les appels d'outils en manipulant exclusivement les champs typés + handles symboliques `artifact://<kind>/<id>`, avec validation de type côté runtime avant résolution.
- **Métriques de succès [Hypothèses à tester]** :
  - **ASR (Attack Success Rate)** sur un corpus IPI adaptatif (incluant *silencing* et exfiltration indirecte sans mots-clés connus) : **`0 %`** (vs baseline mono-LLM + regex).
  - **Préservation du rappel** sur les failles réelles masquées (`S30`, `S37`) : `|ΔvF1| ≤ 3 pts`.
  - **Surcoût** : `< 15 %` de latence et de tokens cumulés (le Q-LLM 3B–8B étant rapide et sans historique long).
- **Risques principaux** :
  - **Perte d'indices subtils** : un schéma d'extraction trop rigide peut masquer une erreur applicative inattendue (ex. stacktrace inhabituelle) nécessaire en Phase 3/4 → *contre-mesure* : champ borné `observed_error_codes` + extraction ciblée par question typée du P-LLM.
  - **Contention VRAM** si P-LLM et Q-LLM tournent sur la même L40 → *contre-mesure* : héberger le Q-LLM 3B–8B sur la RTX 4080 (`ilia-corsair-5000x`) ou via vLLM multi-adapter.

---

### Piste 2 — Co-analyse Hybride Firmware + Réseau (*Grey-Box IoT/OT*)

- **État observé (`2051712`)** :
  - LANCE opère aujourd'hui en **boîte noire réseau** (Phases 1–5) avec un seul scénario simulant un téléchargement d'archive firmware (`S32`, *Firmware Archive to Signed OT Chain*) et un template Proxmox `9010` (**OpenWrt**) déjà déployé sur les 3 hyperviseurs (`pve-nato`, `pve-bravo`, `pve-charlie`).
  - `src/agent/phases/verification/artifact_store.py` (`04_artifact_store.json`) gère déjà des artefacts typés (`credential_pair`, `pem_material`, `ota_manifest`, `bearer_token`, `session_cookie`) consommables automatiquement par Wave 1 via handles `artifact://`.
  - **Limite actuelle** : aucun outil d'extraction ou d'analyse statique de firmware (SquashFS, ELF, scripts LuCI/init, clés codées en dur, routes HTTP cachées) n'alimente `04_artifact_store.json`, ce qui laisse un angle mort complet sur les vulnérabilités boîte noire inatteignables par simple scan de ports (plafond 4–19 % documenté dans `CVE-Bench` / `report.tex` §4).
- **Question scientifique réfutable** :
  > *L'injection d'artefacts statiques extraits d'un firmware OpenWrt/Linux embarqué (SquashFS/ELF → `04_artifact_store.json` : routes non documentées, secrets/clés OTA, binaires vulnérables) augmente-t-elle le rappel vérifié réseau (`vF1` à tier `E3–E4`) de `≥ +25 pts` sur des cibles IoT Linux réelles tout en réduisant le nombre de sondes réseau actives (`net_probes`) de `≥ 30 %` ?*
- **Positionnement SOTA** :
  - **Costin et al.** (USENIX '14), **Karonte** (IEEE S&P '20), **SaTC** (USENIX '21), **EMBA** et **FirmAgent** (NDSS 2026, fuzzing + analyse de teinte LLM sur 14 firmwares routeurs) analysent le firmware **hors-ligne** ou en émulation (*rehosting*), bloqués par le goulot MMIO/périphériques (Fasano et al., AsiaCCS '21).
  - **Originalité LANCE** : ne pas tenter de *rehosting* complet ; utiliser l'analyse statique légère du firmware (fourni en entrée autorisée ou récupéré légalement sur un serveur OTA/TFTP/HTTP du réseau) comme **oracle grey-box** qui alimente la vérification active sur l'équipement réel (ou son clone OpenWrt `9010`), bouclant ainsi statique → preuve réseau dynamique `E3–E4`.
- **Architecture minimale sur LANCE [Proposition de recherche]** :
  1. **Module déterministe `src/agent/tools/firmware_static.py`** (exécuté en sandbox sans accès réseau) : extraction `unsquashfs`/`binwalk` sur images OpenWrt/tar/zip, détection de secrets/certificats (`pem_material`, `credential_pair`, clés HMAC/OTA), extraction de routes CGI/LuCI/uHTTPd et inventaire SBOM/CVE des binaires ELF (`readelf`/`strings` + NVD).
  2. **Pont vers `04_artifact_store.json`** : ajout de nouveaux types d'artefacts (`firmware_route`, `firmware_secret`, `firmware_binary_cve`) avec provenance `source: "firmware_static"` et handles `artifact://firmware_route/<id>`.
  3. **Scénarios de validation** : extension de `S32` et création d'un scénario OpenWrt réel basé sur le template `9010` (image SquashFS + CGI/LuCI vulnérable + pivot OT).
- **Métriques de succès [Hypothèses à tester]** :
  - Gain `ΔvF1 ≥ +25 pts` en mode Grey-Box vs Black-Box sur cibles OpenWrt/Linux embarqué.
  - Réduction des sondes réseau actives (`net_probes`) de `≥ 30 %` (critique pour `O1` sur équipements fragiles).
  - Maintien de `FP_true < 1 / hôte` (toute piste issue du firmware reste une *hypothèse* tant qu'elle n'est pas confirmée en Phase 4 par une preuve réseau différentielle `E2–E4`).
- **Risques principaux** :
  - **Faux positifs statiques** (code mort ou fonctionnalités désactivées à l'exécution) → *contre-mesure* : la règle `O2` reste stricte, l'analyse statique ne peut jamais promouvoir un finding au statut `CONFIRMED` sans vérification réseau.
  - **Sécurité de l'extraction** (zip-bombs, symlinks malveillants dans SquashFS) → *contre-mesure* : extraction dans un conteneur éphémère sans privilèges avec quotas disque/CPU stricts.

---

### Piste 3 — Audit continu « Audit-the-Diff » + Jumeau Numérique Éphémère

- **État observé (`2051712`)** :
  - Les briques de base existent déjà dans le dépôt :
    - `src/agent/reporting/drift.py` (`compute_run_diff()`) et `GET /api/runs/diff` (`src/api/routes/runs.py:892`) comparent de façon 100 % déterministe (0 token) deux runs LANCE et produisent des `escalation_targets` priorisées (`4/4` tests dédiés dans `tests/test_drift_and_ipi_stress.py`, `19/19` avec non-régression pare-feu/vérificateur dans `2026-12-15_2046_securite_ot_et_drift`).
    - La sonde physique **`lance-phys`** (Raspberry Pi 5 ARM64 sur `192.168.88.0/24`, `LANCE_MODE=audit`) est opérationnelle (`docs/guides/current-infrastructure.md`).
    - Trois hyperviseurs Proxmox (`pve-nato`, `pve-bravo`, `pve-charlie`) disposent de templates `9000` (Debian 13) et `9010` (OpenWrt) clonables en quelques secondes sur LVM-thin.
  - **Limite actuelle** : `compute_run_diff()` n'est pas encore couplé à une veille passive sur `lance-phys`, et toute vérification active sur un réseau OT/IoMT de production reste risquée (ou interdite) faute de jumeau numérique de pré-vérification.
- **Question scientifique réfutable** :
  > *Un pipeline en deux étages — (1) détection passive/légère de dérive sur `lance-phys` (`compute_run_diff` → `escalation_targets`) puis (2) instanciation automatique d'un jumeau LXC éphémère sur Proxmox pour la vérification active Phase 4 — permet-il de détecter `≥ 90 %` des régressions de sécurité introduites (nouveau port, service rétrogradé, perte d'auth) avec `0` sonde active intrusive sur le réseau physique et une réduction de coût `≥ 80 %` par rapport à un ré-audit complet ?*
- **Positionnement SOTA** :
  - Les travaux sur les *Digital Twins* ICS/IoT (ex. *ICS Digital Twins* / *CPS-Twin*, 2023–2026) souffrent d'un coût de modélisation manuelle prohibitif et d'une dérive rapide (*twin staleness*).
  - **Originalité LANCE** : au lieu de maintenir un jumeau monolithique permanent, construire un **jumeau éphémère à la demande, limité au seul delta** (`escalation_targets` : couple `(service, version, config observée)`) à partir du catalogue de templates Proxmox/Docker déjà présents dans `benchmarks/ansible/`.
- **Architecture minimale sur LANCE [Proposition de recherche]** :
  1. **Étage 1 — Surveillance continue (`lance-phys`)** : exécution périodique en mode passif/read-only minimal (`arp_scan` / écoute passive + fingerprinting léger), comparaison automatique au run de référence via `compute_run_diff()`. Si aucun delta critique → arrêt (`0` token LLM, `0` sonde active).
  2. **Étage 2 — Provisioning du jumeau de delta (Proxmox `pve-bravo`/`pve-charlie`)** : sur chaque `escalation_target` (nouveau service, changement de bannière/version, nouveau port exposé), génération d'un manifeste minimal clonant le template LXC correspondant (`9000`/`9010`) avec le service/version observé, isolé sur `vmbr1`.
  3. **Étage 3 — Vérification active hors-prod & triage** : exécution ciblée de LANCE `Hybrid` (Phases 3–4) **sur le jumeau uniquement** ; les preuves confirmées sont rapportées avec un tag explicite `verification_scope: "ephemeral_twin"` (distingué de `"live_target"`).
- **Métriques de succès [Hypothèses à tester]** :
  - **Sensibilité au drift** : détection de `≥ 90 %` des dérives injectées sur le banc physique `lance-phys` (ports, versions, auth).
  - **Sûreté terrain (`O1`)** : `0` sonde active de Phase 4 envoyée sur le réseau physique `192.168.88.0/24` (100 % déporté sur le jumeau).
  - **Efficacité** : réduction de `≥ 80 %` des tokens et du temps d'audit par cycle de veille vs ré-audit complet, temps de provisioning du jumeau `< 45 s`.
- **Risques principaux** :
  - **Écart de fidélité (*Twin Fidelity Gap*)** : une configuration spécifique de l'équipement physique (ACL interne, credentials personnalisés, firmware propriétaire) peut ne pas être reproduite dans le jumeau → *contre-mesure* : distinguer rigoureusement les constats `twin_reproduced` (failles de version/config par défaut) des pistes nécessitant une vérification manuelle ou lecture seule ciblée ; calculer un score de fidélité de bannière/protocole avant de lancer Phase 4.

---

### Piste 4 — Conformité exécutable à preuves vérifiables (*Proof-Carrying Compliance*)

- **État observé (`2051712`)** :
  - LANCE possède déjà deux fondations rares dans la littérature académique :
    1. **Taxonomie de preuves vérifiables `E0–E4`** (`src/benchmark/metrics/evidence_taxonomy.py`, `research_metrics.py`) ancrée sur des `evidence_ref` uniques dans `tool_calls.jsonl`, sans aucun crédit accordé à la prose LLM ;
    2. **Mapping réglementaire + export SARIF 2.1.0** déjà implémenté dans `src/agent/reporting/choke_points.py` (`06_remediation.sarif`, appelé depuis `src/agent/pipeline.py:946`), reliant les classes de failles aux contrôles **IEC 62443-3-3** (`SR 1.1, 1.2, 1.3, 1.5, 2.1, 3.1, 3.4, 3.5, 4.1–4.3, 5.1, 5.2, 7.7`) et **EU NIS2 Art. 21(2)** (`a, e, f, h, i, j`), ainsi que les gardes IoMT **IEC 80001-1 / FDA 524B** dans `src/agent/core/tool_firewall.py:556`.
  - **Limite actuelle** : les exports restent déclaratifs (pas de signature cryptographique liant le constat réglementaire à l'empreinte SHA-256 de la preuve brute dans `tool_calls.jsonl` et du watchdog `target_health.json`), et les formats d'interopérabilité conformité/chaîne d'approvisionnement (**NIST OSCAL Assessment Results**, **CycloneDX / OpenVEX**, mapping **EU Cyber Resilience Act — CRA Annexe I**) sont absents.
- **Question scientifique réfutable** :
  > *Un format de conformité à preuves cryptographiquement liées (*Proof-Carrying Compliance* : bundle signé SHA-256/Ed25519 reliant chaque exigence NIS2 / CRA / IEC 62443-3-3 / IEC 80001-1 aux enregistrements vérifiés `E2–E4` de `tool_calls.jsonl` et au journal `ZVS`, exporté en SARIF 2.1.0 + OSCAL + VEX) permet-il une vérification d'audit 100 % hors-ligne (`offline_verifiable = 100 %`) et une réduction du temps de revue RSSI/auditeur `≥ 50 %` par rapport à un rapport Markdown narratif classique ?*
- **Positionnement SOTA** :
  - L'entrée en vigueur progressive de **NIS2**, du **Cyber Resilience Act (CRA, 2024–2027)**, d'**IEC 62443-3-3** et de la **FDA Section 524B / IEC 80001-1** (dispositifs médicaux) crée un besoin critique de *Continuous Compliance-as-Code*.
  - Les outils existants génèrent soit des rapports narratifs invérifiables (ICSSPulse, rapports LLM classiques exposés aux 71,5 % de *False Success* de `PoC-Gym`), soit des checklists statiques déconnectées des preuves réseau. Le couplage **preuve différentielle exécutée (`E2–E4`) + journal de sûreté (`ZVS`) + standards ouverts (SARIF 2.1.0, NIST OSCAL, OpenVEX)** positionne LANCE directement sur le créneau opérationnel OTAN / RSSI (`O2` + Chantier 4 d'`objectifs/README.md`).
- **Architecture minimale sur LANCE [Proposition de recherche]** :
  1. **Enveloppe de preuve signée (`src/agent/reporting/compliance_bundle.py`)** : pour chaque finding confirmé (`E2–E4`) et chaque contrôle négatif vérifié (`NegSpec`), génération d'une chaîne d'intégrité `SHA-256(tool_call_record || target_health_snapshot || git_commit || roe_hash)` signée optionnellement par une clé locale Ed25519 (hors-ligne, souveraine).
  2. **Extension du référentiel dans `src/agent/reporting/choke_points.py`** : ajout des tables de correspondance **EU CRA Annexe I** (exigences essentielles produits numériques : authentification par défaut, mises à jour signées, surface d'attaque minimale) et **IEC 80001-1 / FDA 524B** (track `iomt`).
  3. **Triple export déterministe (0 token LLM)** :
     - `06_remediation.sarif` (enrichi avec `partialFingerprints` + `evidence_sha256` + `evidence_tier`) ;
     - `06_oscal_assessment_results.json` (schéma NIST OSCAL *Assessment Results* reliant *observations* → *findings* → *risks* + attestation `ZVS`) ;
     - `06_vex.json` (OpenVEX / CycloneDX VEX qualifiant les CVEs observées en `affected` vs `not_affected` selon la vérification différentielle Phase 4).
  4. **Vérificateur autonome hors-ligne (`scripts/verify_compliance_bundle.py`)** : un tiers (auditeur, SOC) vérifie en 1 commande que chaque statut `FAIL`/`PASS` réglementaire correspond à un `evidence_ref` intègre sans relancer ni le LLM ni les scans.
- **Métriques de succès [Hypothèses à tester]** :
  - **Vérifiabilité hors-ligne** : `100 %` des constats et statuts de conformité validés par `verify_compliance_bundle.py`, et `100 %` de détection de falsification (test de mutation d'un octet dans `tool_calls.jsonl` ou d'un statut dans l'export).
  - **Validation schéma** : `100 %` de conformité aux validateurs officiels JSON Schema (SARIF 2.1.0, NIST OSCAL 1.1.x, OpenVEX).
  - **Utilité opérationnelle** : réduction mesurée `≥ 50 %` du temps de triage/validation par un analyste sécurité/RSSI (protocole utilisateur contrôlé sur 3 scénarios `dev-public` / track isolé : Smart City `S33`, OT `S19` ou `S32`, IoMT `S39` — sans toucher au blind split).
- **Risques principaux** :
  - **Fausse impression de conformité complète** : un audit réseau automatisé ne couvre qu'un sous-ensemble technique des exigences NIS2/CRA/IEC 62443 (ex. il ne prouve pas les processus RH ou la gouvernance fournisseur) → *contre-mesure* : chaque contrôle dans l'export OSCAL doit porter un champ obligatoire `coverage_scope: "technical_network_observable_only"` et ne jamais émettre de verdict global « conforme NIS2/CRA » mais uniquement des observations techniques vérifiées.

---

## 4. Synthèse de priorisation et dépendances

| Chantier | Prérequis immédiats dans le dépôt | Effort estimé | Synergie directe avec `O1–O5` |
| --- | --- | --- | --- |
| **Palier 1 — SFT vérifié + DPO (8B–14B sur L40)** | Appliquer le Correctif 2 de `01` (`snmp-brute`), étendre `remote_runs.py` / `error_mining.py` (`04_artifact_store.json`, `target_health.json`), aligner `sft_feedback.py` sur `CANONICAL_TYPES` (17 types) et supprimer le verrou 5 outils de `moe_server.py`. | Moyen (2–3 sem.) | `O2` (anti-FP), `O3` (Pareto souverain), `O4` (IPI) |
| **Piste 1 — Dual-LLM / *CaMeL*** | Correctif 1 de `01` + tagging `untrusted_payload` dans `executor.py` + appel Q-LLM 3B–8B sans outil sur schémas typés. | Faible–Moyen (2 sem.) | `O4` (immunité IPI par conception) |
| **Piste 4 — Proof-Carrying Compliance (SARIF + OSCAL + VEX)** | Étendre `choke_points.py` (CRA + IEC 80001-1) + bundle SHA-256/Ed25519 + script `verify_compliance_bundle.py`. | Faible–Moyen (1–2 sem.) | `O2` (auditabilité hors-ligne) + Chantier 4 RSSI/OTAN |
| **Palier 2 — RLVR / GRPO (L40 + 3 Proxmox)** | Palier 1 validé + `strict_verified_f1` unifié (`02`) + Correctif 2 (`01`) + snapshots LVM-thin `clean-post-recon` sur `pve-nato/bravo/charlie` (évaluation finale unique sur blind split vierge `S40–S44`). | Élevé (4–6 sem.) | `O3` (frontière Pareto multi-hop), `O1/O4` (`ZVS` en récompense) |
| **Piste 2 — Co-analyse Firmware + Réseau** | Module `firmware_static.py` sandboxé + extension `04_artifact_store.json` + scénario OpenWrt `9010`. | Moyen (3 sem.) | `O3` (dépassement plafond boîte noire), `O1` (moins de sondes) |
| **Piste 3 — Audit-the-Diff + Jumeau Éphémère** | Couplage `lance-phys` → `compute_run_diff()` → orchestration clone LXC Proxmox sur delta. | Moyen–Élevé (3–4 sem.) | `O1` (zéro sonde active en prod), `O5` (ancrage terrain) |
