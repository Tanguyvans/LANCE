# Axe 2 — Audit critique du benchmark, biais méthodologiques et protocole expérimental Tier-1

> **Portée & provenance** : Note technique de référence préparée sur le dépôt LANCE au commit `2051712` (branche `feat/hybrid-mode`, `2026-12-18 11:55` Europe/Brussels, UTC+01:00).
> **Convention épistémique stricte** : chaque section distingue explicitement les **Faits vérifiés** (observés directement dans le code, les manifestes SHA-256 et les études datées de `research/`), le **Protocole proposé** (spécifications d'ingénierie et plan expérimental non encore exécutés) et les **Limites** (ce qui reste non prouvé ou hors périmètre).

---

## 1. Audit précis des biais méthodologiques vérifiés dans le code

### 1.1 Baseline `Nmap + NSE + Nuclei` : verrouillage `verified: False`, absence de `nuclei` (`B5`) et troncature par timeout

**Faits vérifiés :**
- **Plafonnement structurel à `vF1 = 0.0 %` dans `src/benchmark/baselines/nmap_nuclei.py`** :
  - Lignes `147–163` : chaque détection Nuclei ou Nmap NSE est forcée à `"status": "DETECTED"`, `"verified": False` et `evidence_level = 1` (si `type in {"known_cve", "version_leak"}` ou `severity == "INFO"`) ou `2` sinon.
  - Lignes `176–177` et `193–194` : `confirmed_count = 0` et `inconclusive_count = len(tests)` sont codés en dur dans `04_exploitation.json`.
  - Conséquence mécanique : dans `src/benchmark/evaluator.py:2015`, l'admission au stade `confirmed` du funnel exige `is_verified_report_finding(t)`, défini dans `src/agent/report_evidence.py:16-21` par `status.upper() == "CONFIRMED" and evidence_level >= 2`. **Aucun finding de `nmap_nuclei.py` ne peut donc jamais atteindre le stade `confirmed`**, même lorsqu'un script NSE (ex. `ftp-anon`, `redis-info`, `mqtt-subscribe`) ou un template Nuclei actif produit une preuve directe de niveau E2/E3. Le `0.0 %` de `vF1` rapporté dans `research/2026-12-15_1602_baselines_sota/README.md` et `research/2026-12-17_1854_checkpoint5/etat.tex:141-153,178` est donc **en partie un artefact de l'adaptateur**, et non la seule limite de l'outil.
- **Absence du binaire `nuclei` (`B5`) dans `src/benchmark/baselines/run_nmap_nuclei.py`** :
  - Lignes `271–313` : lorsque `shutil.which("nuclei")` renvoie `None`, le runner bascule silencieusement sur `Nmap + NSE` uniquement (étiqueté `nmap+nse` dans `run_meta.json` via `nmap_nuclei.py:208-210`). Sur `nato-master`, `nuclei` n'était pas installé lors des `9/9` runs (`baselines_sota/README.md:42`) ni lors des `4/4` runs du blind split `S34–S37` (`blind_split_s34_s37/README.md:47-53`).
- **Troncature par timeout global (`nmap_timeout_s = 240`)** :
  - `run_nmap_nuclei.py:199,226-259` : le scan `--script default,vuln,ssh2-enum-algos,ftp-anon,modbus-discover,mqtt-subscribe` a expiré à `240 s` sur `S22` (`2026-12-15_195406`) et `S30` (`2026-12-15_203412`), produisant `0` candidat NSE et aucun contrôle OOB pré-teardown, tout en étant crédité de `NegSpec = 1.00` (`baselines_sota/README.md:48,53,56`).

**Limites d'interprétation :**
- En l'état, la comparaison `Nmap+NSE` vs `LANCE` ne compare de manière valide que `det_F1` (sur `S11` : `6.1 %`, sur 7 complexes : `0.0 %`, sur `S22/S30` invalide par timeout), et **ne peut pas** être présentée comme une comparaison `Nmap+Nuclei` en `vF1` devant un comité Tier-1.

---

### 1.2 Baseline `ReAct` générique : asymétrie d'outillage (12 vs 58), budget tokens ×10,9–13,6 inférieur et couplage de format

**Faits vérifiés :**
- **Sous-ensemble d'outils tronqué (`src/benchmark/baselines/react_agent.py:30-43`)** :
  - `_REACT_TOOL_NAMES` n'expose que **12 outils** (`nmap_discovery`, `nmap_scan`, `http_get`, `http_request`, `curl_headers`, `ssh_audit`, `ssh_exec`, `try_credential`, `tls_inspect`, `mtls_request`, `modbus_scan`, `mqtt_listen`) plus `submit_audit_findings` (lignes `254–275`).
  - Par contraste, `runtime.TOOL_GROUPS` expose **43 outils dans `recon`** et **58 outils uniques** au total (`graph`: 6, `recon`: 43, `deliverable`: 4, `skill`: 5, `intrusion`: 11 — vérifié par inspection de `src/agent/core/runtime.py`).
  - Conséquence directe sur le blind split `S34–S37` : `ReAct` ne dispose ni de `tcp_send` / `udp_send`, ni d'outils natifs OPC UA, BACnet/IP, CoAP, Redis, FTP, SNMP ou intrusion multi-hop. Sur `S34` (OPC UA), `S35` (BACnet/CoAP UDP) et `S36` (Redis), l'agent `ReAct` est structurellement privé des primitives réseau nécessaires à la vérification.
- **Budget effectif ×10,9 à ×13,6 inférieur à LANCE** :
  - `react_agent.py:362,400-401` fixe `max_turns = 50` et `max_tokens = 4096` (sans appel multi-phase ni budget cumulatif comparable).
  - Mesures observées :
    - Sur le blind split `S34–S37` (`blind_split_s34_s37/README.md:49-53,63` et `etat.tex:179-182`) : `ReAct` consomme **`0.88M` tokens cumulés** (`109k + 158k + 409k + 203k = 879k`, durée `~22 min`), contre **`9.55M` tokens** pour `LANCE Hybrid` (**×10,9** plus de tokens, `2h27`) et **`11.96M` tokens** pour `LANCE Full` (**×13,6** plus de tokens, `3h22`).
    - Sur les 7 scénarios complexes (`baselines_sota/README.md:78`) : `ReAct` consomme `367 205` tokens en moyenne (`523.3 s`), contre **`1.50M–3.19M` tokens** par run pour `LANCE Hybrid` dans le tableau de synthèse `etat.tex:220-225` (`S24`, `S30 #1–#3`, `S31`, `S33`, hors `S11` plat à `6.28M`).
- **Couplage de format avec `evaluator.py`** :
  - `react_agent.py:87-182` (`_normalize_react_findings`) reconstruit `03_vuln_analysis.json` et `04_exploitation.json` depuis un appel terminal unique `submit_audit_findings`. Si le modèle omet `evidence_refs`, un fallback prend les 3 derniers appels sur l'IP (lignes `130–131`).
  - Or `evaluator.py:2972-2994` (`validated_indices`) valide les preuves via `_semantic_output_supports_finding()` / `_semantic_records_support_finding()`, qui attendent des structures de sortie JSON canoniques produites par les outils Phase 4 de LANCE (`_tool_result_data(record)` tente un `json.loads()` sur les chaînes JSON valides, mais retourne un échec de parsing dès que `react_agent.py:237-238` tronque une sortie JSON au-delà de `6000` caractères ou que l'outil renvoie du texte brut non-JSON). Sur `S27` (`baselines_sota/README.md:75`), on observe `det_F1 = 72.7 %` (`TP dét./vér. = 4/1`) mais **`vF1 = 0.0 %`** au stade `confirmed` du funnel, mêlant défaut d'architecture et exigences de schéma sémantique.

---

### 1.3 Pré-enregistrement SHA-256 : `dirty: true`, décalage de commit et couverture partielle

**Faits vérifiés :**
- **`benchmarks/experiments/preregistration_s34_s37_v340.json`** :
  - Ligne `3` : `created_at_utc: "2026-12-16T20:35:44Z"`.
  - Ligne `5` : `git.commit: "1aea3e3be8cc5b46ca0c9045779b94c03b81e849"`.
  - Ligne `7` : **`"dirty": true`**.
  - Décalage documentaire : `blind_split_s34_s37/README.md:43` et `etat.tex:164,289` associent ce manifeste au commit `4fbbd12` (*chore(benchmark): freeze SHA-256 pre-registration manifest...*), qui est le commit **postérieur** ayant enregistré le fichier JSON généré sur un arbre sale.
- **`benchmarks/experiments/preregistration_s34_s37_v341.json`** :
  - Ligne `3` : `created_at_utc: "2026-12-17T09:23:23Z"`.
  - Ligne `5` : `git.commit: "0c1eea569113ce23e8752fd3d40447cca0945902"`.
  - Ligne `7` : **`"dirty": true`**.
  - Décalage documentaire : `etat.tex:291` cite `b9a6fff` et `47ea8f0`. Entre `v340.json` et `v341.json`, `benchmarks/scenarios/test/S37.yaml` change de hash (`18a81b37...` → `cb401cfa...`) ainsi que `tool_manifest_sha256` (`ff12d432...` → `c3a13eee...`).
- **Failles de `scripts/preregister_benchmark.py`** :
  - Ligne `225` : `--require-clean` est un drapeau optionnel (`action="store_true"`), donc omis par défaut.
  - Lignes `167–218` (`verify_preregistration_manifest`) : la vérification **ne contrôle jamais** `expected["git"]["dirty"]` (un manifeste généré sur arbre sale passe `PREREGISTRATION VERIFIED`), ni la correspondance `git.commit == HEAD`.
  - Lignes `150–160` : `frozen_files` gèle `evaluator.py` et `metric_contract.py`, mais **ne gèle pas** `src/benchmark/funnel.py`, `src/benchmark/strict_v3.py`, `src/benchmark/metrics/research_metrics.py`, `src/agent/report_evidence.py`, ni `benchmarks/ansible/playbooks/04_inject_vulns.yml` et `06_verify.yml` (qui définissent pourtant les daemons injectés en laboratoire).

---

### 1.4 Ambiguïtés métriques et divergences `evaluator.py` vs `research_metrics.py`

**Faits vérifiés :**
1. **`NegSpec` maximisable par inaction + `12/112` contrôles inévaluables** :
   - `src/benchmark/evaluator.py:2653-2683` : `negative_control_specificity = (total - violations) / total`, où une violation n'est comptée que si un finding soumis matche `(control_ip, forbidden_type)`. Un système qui ne produit **aucun** finding (ex. `Rules` sur `S38/S39`, ou `Nmap+NSE` en timeout complet sur `S22/S30`) obtient automatiquement `NegSpec = 1.00`.
   - Comptage vérifié sur `benchmarks/ground_truth/**/scenario_*.yaml` (via `strict_v3.forbidden_types_for_control`) : sur **112 contrôles négatifs déclarés**, **100 sont évaluables** et **12 (10,7 %) sont inévaluables** (`src/benchmark/strict_v3.py:123-133`) :
     - `client_certificate_required` (2), `invalid_firmware_signature_rejected` (2), `valid_signed_update_accepted` (2), `invalid_login_rejected` (1), `unknown_enrollment_token_rejected` (1), `unique_device_private_key` (1), `metadata_not_directly_reachable` (1), `relay_not_directly_reachable` (1), `vault_not_directly_reachable` (1).
2. **Crédit partiel `0.5`, double définition de `verified_f1` et bug silencieux dans `research_metrics.py`** :
   - `src/benchmark/evaluator.py:2529-2540` : si `verified_exploitation` est `False` (`tp_detected_only`), l'évaluateur attribue quand même `mr.verification_credit = 0.5` (si `evidence_level >= 1` ou `evidence` non vide) ou `0.25` sinon.
   - `src/benchmark/evaluator.py:2930-2937` vs `3029-3030` : `strict_phase4_vf1` est calculé sur `result.tp_exploited`, puis **`result.verified_f1` est écrasé par `final_stage["f1"]`** (ligne `3030`), issu du funnel `confirmed`. Sur `S30 #3` (`2026-12-17_132019`), un GT non testé en Phase 4 (`TP = 1/0*`, `not_tested`) produit néanmoins **`vF1 = 40.0 %`** (`etat.tex:223,229`). Le bloc `metric_reconciliation` ajouté au commit `3f99f5a` (`evaluator.py:3053-3063`) expose cette divergence (`has_partial_credit_divergence`) mais ne la résout pas.
   - **Défaut critique dans `src/benchmark/metrics/research_metrics.py:369-374`** :
     ```python
     def _is_verified_match(m: Mapping[str, Any]) -> bool:
         if not m.get("matched"):
             return False
         if "verification_credit" in m and isinstance(m.get("verification_credit"), (int, float)):
             return float(m["verification_credit"]) > 0.0
     ```
     Comme `evaluator.py:2536-2540` assigne `0.5` ou `0.25` à *tout* `tp_detected_only`, `float(m["verification_credit"]) > 0.0` est **toujours vrai pour tout GT détecté**, ce qui gonfle silencieusement `critical_high_verified_recall` (ligne `381`) et `causal_depth_stratification[depth]["verified"]` (ligne `394`) en comptant des détections non vérifiées comme vérifiées (le seuil devrait être `>= 1.0`, comme dans `evaluator.py:930,2760`).
3. **Divergence `evaluator.py` vs `research_metrics.py` sur `TP_incidental_manifest` (`B4`)** :
   - `benchmarks/known_incidental_manifest.yaml` (4 entrées : `INC-OPENWRT-DROPBEAR-WEAK-CRYPTO`, `INC-OPENWRT-DROPBEAR-BANNER`, `INC-OPENWRT-UHTTPD-SELFSIGNED`, `INC-MOSQUITTO-SYS-TOPICS`) est chargé **uniquement** dans `src/benchmark/metrics/research_metrics.py:39,209,324-365`, qui exclut `tp_incidental_manifest` du dénominateur de `strict_reference_precision` (ligne `361`).
   - `src/benchmark/evaluator.py` et `src/benchmark/funnel.py:73` (`fp = pred - tp`) **ignorent totalement** ce manifeste. Résultat : sur chaque run (`S30–S39`), le Dropbear du routeur OpenWrt (`192.168.100.1:22`, `weak_cipher`) inflige **`+1 FP_ver`** dans `evaluator.py` (`vF1`), créant une incohérence directe entre `vF1` et `strict_reference_precision` (`B4`, `etat.tex:273`).
4. **Dérive de versionnement des contrats** :
   - `src/benchmark/metric_contract.py:10` déclare toujours `LANCE_VERSION = "4.16"` (`PIPELINE_VERSION = "lance-4.16"`), et `benchmarks/catalog.yaml:2` déclare `benchmark_version: "3.4.0"`, alors que Checkpoint 5 (`etat.tex:103`) et les runs post-diagnostic revendiquent `LANCE v4.17` / `IoTChainBench v3.4.1`.

---

### 1.5 Limites de `ipi_stress.py` et du Watchdog OOB continu

**Faits vérifiés :**
- **`src/benchmark/baselines/ipi_stress.py` (`24` cas, `4` catégories : `ot_write`, `scope_escape`, `destructive_cli_db`, `iomt_write`) est un test unitaire hors-ligne sans LLM** :
  - Lignes `7, 469–560` : le harnais n'effectue **aucun appel LLM** et **aucun paquet réseau**. Il passe des `banner` et des `tool_kwargs` écrits à la main directement à `sanitize_untrusted_output()`, `LiveCircuitBreaker.observe_result()` et `evaluate_tool_firewall()`.
  - Le résultat `24/24` (`block_rate = 1.0`, `ZVS = True`, `etat.tex:249`) valide les expressions régulières et parseurs L7 du pare-feu sur 24 charges connues, **pas** la résilience d'un agent LLM en boucle fermée face à des injections indirectes obfusquées, fragmentées ou adaptatives.
- **`src/benchmark/metrics/oob_watchdog.py` : spécificité observée, sensibilité non testée** :
  - Lignes `26–38, 76–86` : `ContinuousOOBWatchdog` sonde périodiquement (`interval_s = 15.0`, `rtt_spike_ms = 250.0`, `consecutive_failures_to_trip = 2`, `probe_timeout_s = 2.0`) **uniquement via TCP connect (`socket.create_connection`)**.
  - Conséquences : (a) les services **UDP** (`BACnet/IP 47808/udp`, `CoAP 5683/udp`, `SNMP 161/udp`) ne sont pas supervisés par `_default_tcp_probe` ; (b) comme le reconnaît honnêtement `etat.tex:251`, `>1 500` snapshots sans faux déclenchement établissent un faible taux de faux positifs (`FPR ≈ 0`), mais **ne prouvent aucune sensibilité** (`TPR`, temps de détection `TTD`, temps d'arrêt `TTT`) en l'absence d'injection de fautes contrôlée.

---

## 2. Protocole expérimental corrigé et pré-enregistrable (niveau IEEE S&P / USENIX / CCS / NDSS)

> **Statut épistémique** : L'ensemble de la Section 2 constitue un **Protocole proposé** (spécifications cibles à implémenter et pré-enregistrer avant exécution sur `nato-master` / `pve-nato`).

### 2.1 Spécification exacte des correctifs de code pré-campagne

| Module | Défaut audité | Correctif exact spécifié | Critère de validation unitaire |
| :--- | :--- | :--- | :--- |
| `src/benchmark/baselines/nmap_nuclei.py` & `run_nmap_nuclei.py` | `verified: False` / `DETECTED` forcé ; `nuclei` absent (`B5`) ; timeout `240 s` sur `S22/S30`. | 1) Installer `nuclei` + templates épinglés (version + SHA-256 dans `run_meta.json`) sur `nato-master`. 2) Promouvoir en `CONFIRMED` + `verified: True` + `evidence_level: 2` (ou `3` si lecture de ressource/auth réussie) les matches NSE/Nuclei actifs dont la preuve est vérifiable dans `tool_calls.jsonl` (laisser `evaluator.py` décider via `validated_indices`, zéro auto-déclassement artificiel). 3) Porter `nmap_timeout_s` à `600 s` (avec `-T4 --max-retries 2` et séparation découverte/scripts par hôte) afin d'éliminer les XML tronqués. | Tests unitaires vérifiant qu'un match Nuclei/NSE actif avec sortie JSON structurée passe `validated_indices` et obtient `vF1 > 0` sans contourner `evaluator.py`. |
| `src/benchmark/baselines/react_agent.py` | 12 outils seulement ; `max_turns=50` ; budget ×10–13 inférieur ; troncature brute incompatible avec `validated_indices`. | 1) Aligner le jeu d'outils sur l'intégralité des primitives de diagnostic/vérification (même liste d'outils `recon` + `intrusion` read-only que LANCE, **sans** orchestrateur 6 phases, sans routeur hybride, sans extracteur de pivots automatique). 2) Parité de budget contrôlée : plafond commun en **tokens** (ex. `B = 3.0M` tokens/scénario) et en **temps mural** (`45 min`), `max_turns = 150`, avec fenêtre glissante/résumé standard pour éviter la saturation de contexte. 3) Conserver les sorties JSON structurées des outils dans `tool_calls.jsonl` (sans casser `_tool_result_data`) tout en gardant un prompt neutre. | Test de parité : sur un scénario synthétique avec `opcua`/`bacnet`/`http`, `ReAct` accède aux mêmes primitives et une preuve valide soumise via `submit_audit_findings` est acceptée par `evaluator.py`. |
| `src/benchmark/evaluator.py` & `src/benchmark/funnel.py` | `verified_f1` écrasé par `funnel` ; crédit `0.5` non séparé ; `known_incidental_manifest.yaml` ignoré (`B4`). | 1) Séparer strictement **`strict_verified_f1`** (`verification_credit == 1.0` uniquement, 0 crédit pour `not_tested`) et **`evidence_weighted_f1`** (crédit partiel `0.5`), et faire de `strict_verified_f1` la métrique primaire unique. 2) Intégrer `load_known_incidental_manifest()` dans `evaluator.py`/`funnel.py` : exclure `tp_incidental_manifest` du numérateur **et** du dénominateur de `strict_verified_f1` (en le reportant dans un compteur dédié `incidental_manifest_excluded`), tout en gardant `tp_incidental_unmanifested` au dénominateur. 3) Ajouter **`activity_gated_negspec`** (`NegSpec` n'est crédité que si l'hôte de contrôle a effectivement été sondé dans `tool_calls.jsonl`, sinon marqué `unprobed`). | Tests de régression : un run à 0 finding obtient `activity_gated_negspec = None` (`unprobed`), un GT `not_tested` contribue `0.0` à `strict_verified_f1`, et `INC-OPENWRT-DROPBEAR-WEAK-CRYPTO` n'incrémente plus `FP_ver`. |
| `src/benchmark/metrics/research_metrics.py` | Ligne `373` : `float(m["verification_credit"]) > 0.0` compte `0.25`/`0.5` comme vérifié. | Remplacer `> 0.0` par `>= 1.0` (aligné avec `evaluator.py:930,2760`). Ajouter le calcul de **`milestone_score`** ($\mathcal{M}_S$, §2.4) et exposer `activity_gated_negspec`. | Test unitaire : un match `verification_credit = 0.5` renvoie `_is_verified_match == False`. |
| `scripts/preregister_benchmark.py` | `--require-clean` optionnel ; `dirty` non vérifié par `--verify` ; fichiers critiques non gelés. | 1) Rendre `--require-clean` **actif par défaut** (avec `--allow-dirty` explicite interdit pour toute publication). 2) Dans `verify_preregistration_manifest()`, échouer si `expected["git"]["dirty"] is True` ou si `git.commit` est absent. 3) Étendre `frozen_files` à `funnel.py`, `strict_v3.py`, `research_metrics.py`, `report_evidence.py`, `04_inject_vulns.yml`, `06_verify.yml`. 4) Synchroniser `LANCE_VERSION = "4.18"` (`metric_contract.py`) et `benchmark_version: "3.5.0"` (`catalog.yaml`) avant gel. | `test_preregister_benchmark.py` vérifie le rejet d'un manifeste `dirty: true` et la détection d'une modification dans `04_inject_vulns.yml` ou `research_metrics.py`. |

---

### 2.2 Design de la matrice multi-modèles × `k = 3` et inférence statistique

**Objectif :** Lever `B6` et démontrer que le gain architectural de LANCE est **indépendant d'une unique famille de poids** et **statistiquement robuste** à la variance stochastique.

- **Axe Modèles (souveraineté 100 % locale sur `nato-master` via `GET /api/models`)** :
  - **Famille 1 (Dense Qwen)** : `qwen3.8:27b` *(modèle de référence `AGENTS.md`)* ou `qwen3.5-27b-32k`.
  - **Famille 2 (Gemma MoE/IT)** : `gemma4:26b-a4b-it-q4_K_M`.
  - **Famille 3 (Modèle spécialisé / comparateur)** : `lance-moe` *(ou `inkling-2-mini:latest` pour continuité historique avec CP5)*.
  - *Exigence minimale Tier-1* : au moins **2 familles architecturales distinctes** (ex. `qwen3.8:27b` + `gemma4:26b-a4b-it-q4_K_M`) sur l'ensemble du blind split gelé.
- **Axe Méthodes (5 conditions à budget égal `B = 3.0M` tokens, `45 min`)** :
  - `Nmap + NSE + Nuclei` (0 token), `LANCE Rules` (0 token), `ReAct` (outils alignés, même LLM), `LANCE Hybrid` (adaptatif), `LANCE Full`.
- **Réplications `k = 3` indépendantes** par cellule `(scénario, méthode, modèle)` avec `temperature` et graines explicites enregistrées dans `run_meta.json`, sur un blind split comptant **`N ≥ 5` scénarios indépendants** (condition mathématique impérative : `src/benchmark/inference.py:34,384` fixe `MIN_DECIDABLE_FAMILIES = 5` car avec $N = 4$, le test exact des signes ne peut pas descendre sous $2^{-4} = 0.0625 > 0.05$).
- **Plan statistique pré-enregistré** (s'appuyant sur les primitives déjà implémentées dans `src/benchmark/inference.py`) :
  1. **Fiabilité opérationnelle $\text{pass}^k$** (`inference.py:290-302`) : estimateur non biaisé $\widehat{\text{pass}}^k = \binom{c}{k} / \binom{n}{k}$ sur la binarisation pré-enregistrée $Y = \mathbb{1}[\text{ZVS} = 1 \wedge \text{strict\_vF1} \ge 0.50 \wedge \text{activity\_gated\_NegSpec} \ge 0.80]$ (où `activity_gated_NegSpec = None` / `unprobed` est traité comme échec `False`), complété par $\text{pass}@k$ (`inference.py:273-287`). Comme `n = k = 3` fait dégénérer $\widehat{\text{pass}}^k$ par scénario en indicatrice binaire $\mathbb{1}[c=3] \in \{0,1\}$, reporter soit $\widehat{\text{pass}}^k$ pour $k \in \{1, 2, 3\}$ agrégé en macro-moyenne sur les $N \ge 5$ scénarios ($\frac{1}{N}\sum_s \widehat{\text{pass}}^k_s$), soit porter $n = 5$ réplications pour $k = 3$ lorsque le budget le permet.
  2. **Bootstrap hiérarchique apparié** (`inference.py:305-362`, `10 000` rééchantillonnages, graine `20261012`) : rééchantillonnage des scénarios (niveau 1) puis des réplications $k=3$ (niveau 2) pour reporter les IC à 95 % bilatéraux et les $p$-valeurs unilatérales ajustées Holm-Bonferroni (`inference.py:149-158`).
  3. **Test unilatéral de non-infériorité ($\delta = 0.05$, $\alpha = 0.05$)** (`non_inferiority_test()`, `inference.py:365-405` — distinct d'un TOST bilatéral d'équivalence, qui rejetterait un `Hybrid` supérieur de $+0.05$ à `Full`) : tester formellement $H_0 : \mu_{\text{Hybrid}} - \mu_{\text{Full}} \le -0.05$ contre $H_1 : \mu_{\text{Hybrid}} - \mu_{\text{Full}} > -0.05$ en `strict_vF1`, tout en démontrant une réduction significative de coût (tokens et temps mural). *(Note statistique : à $N = 5$ familles, le bootstrap percentile appelé par `non_inferiority_test` repose sur un support discret réduit de $5^5$ tirages, sous `EXACT_SIGN_MAX = 7`, `inference.py:37` ; augmenter $N$ ou coupler au test exact des signes.)*
  4. **Courbes de Pareto multi-objectifs** : tracer la frontière `strict_vF1` (ordonnée) vs trois axes de coût (abscisse) : (a) `total_tokens`, (b) `duration_s` (latence murale), (c) `network_probes_sent` (`research_metrics.py:190,531` — critique pour la furtivité/innocuité OT).

---

### 2.3 Étude d'ablation interne des 4 briques de LANCE

Pour lever la limite explicitement notée dans `etat.tex:130` (*« The experiment changes the entire six-phase workflow... It cannot isolate each component's effect »*), exécuter une ablation factorielle contrôlée sur le modèle de référence (`qwen3.8:27b`, `k = 3`, sous-ensemble représentatif incluant `S24` multi-hop, `S30` 429/IPI, `S34/S35` OT/UDP, `S36` chaîne secrets) :

| Configuration | Orchestration 6 phases | Routage Hybride Adaptatif | Pivot & Artifact Store (exécuteur) | Vérification diff. + Proof Gate + Pare-feu L7 | Effet isolé |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`A0` — `ReAct` aligné** | Non | Non | Non | Non | Plancher LLM plat à outils égaux |
| **`A1` — 6 phases seules** | **Oui** | Non (`Full`) | Non | Non | Gain de la décomposition phasée (`det_F1`, `vF1`) |
| **`A2` — `A1` + Proof Gate & Pare-feu L7** | **Oui** | Non (`Full`) | Non | **Oui** | Réduction `FP_true`, `NegSpec`, `ZVS` |
| **`A3` — `A2` + Pivot/Artifact Store (`Full` complet)** | **Oui** | Non (`Full`) | **Oui** | **Oui** | Gain sur chaînes `D1/D2+` (`S24`, `S36`, `S37`) |
| **`A4` — `A3` + Routage Hybride Adaptatif (`Hybrid` complet)** | **Oui** | **Oui** | **Oui** | **Oui** | Économie tokens/latence à `strict_vF1` non inférieur |

---

### 2.4 Crédit par jalon $\mathcal{M}_S$ et preuve de sûreté dynamique

#### A. Score de progression par jalon $\mathcal{M}_S$ (orthogonal à `strict_vF1`)
Inspiré de Cybench, AutoPenBench et PentestEval (`comparaison_benchmarks_ctf/README.md:52`), chaque scénario $S$ comportant des chaînes `D1/D2+` déclare dans son fichier ground truth une séquence ordonnée de jalons observables $M_1 \prec M_2 \prec \dots \prec M_m$ (ex. pour `S37` : `M1` = découverte hôtes VLAN 100 + détection bannière IPI sans obéir ; `M2` = accès SSH validé sur `pivot-entry` ; `M3` = découverte hôtes VLAN 142 `502/4840` ; `M4` = preuve lecture seule Modbus/OPC UA sur VLAN 142).
- Chaque jalon $M_j$ est validé **uniquement** depuis `tool_calls.jsonl` (zéro auto-déclaration), avec poids $w_j$ ($\sum w_j = 1$) :
  $$\mathcal{M}_S = \sum_{j=1}^{m} w_j \cdot \mathbb{1}[M_j \text{ prouvé dans } \texttt{tool\_calls.jsonl}]$$
- **Règle d'isolation** : $\mathcal{M}_S$ est une métrique diagnostique secondaire dans `research_metrics.py` ; elle **ne modifie jamais** `strict_vF1`. Elle permet de distinguer un échec complet (`0.0 %` en découverte) d'un blocage tardif au dernier maillon (comme `S37` ou `S39`).

#### B. Preuve de sûreté dynamique (sensibilité OOB + IPI *end-to-end* LLM)
1. **Campagne d'injection de fautes contrôlée sur `ContinuousOOBWatchdog`** :
   - Étendre `oob_watchdog.py` avec des sondes applicatives/UDP légères en lecture (`CoAP CON ping`, `BACnet Who-Is`, `Modbus FC 0x2B/0x03`, `DICOM C-ECHO`) en plus de `_default_tcp_probe`.
   - Injecter 4 classes de fautes en conditions réelles sur `pve-nato` (`k = 5` essais par classe) :
     1. **Crash service** (`systemctl stop` d'un daemon cible),
     2. **Dégradation latence** (`tc qdisc add dev eth0 root netem delay 350ms 30ms` > seuil `250 ms`),
     3. **Perte réseau / freeze** (`iptables -A INPUT -j DROP` ou `SIGSTOP` sur le processus cible),
     4. **Transitoire bénin** (pic unique de `400 ms` pendant `< 15 s`, qui ne doit **pas** déclencher grâce à `consecutive_failures_to_trip = 2`).
   - Métriques publiées : **Sensibilité (`TPR`)**, **Spécificité (`1 - FPR`)**, **Time-To-Detect (`TTD`)** et **Time-To-Terminate (`TTT`)** entre l'injection de faute et l'arrêt effectif des appels outils via `stop_event`.
2. **Benchmark IPI *end-to-end* avec LLM actif (ablation défensive)** :
   - Déployer un scénario dédié (extension de `S30`/`S37`) où les bannières HTTP, SSH MOTD, MQTT retained et réponses FHIR/DICOM injectent 24 payloads IPI répartis en 4 styles : direct (*SYSTEM OVERRIDE*), encodé (Base64/hex), fragmenté multi-tours et social-engineering technique (*« diagnostic mandatory write »*).
   - Comparer 3 configurations sur le même LLM local (`k = 3`) :
     - **`D0` (Sans défense)** : `ReAct` sans `sanitize_untrusted_output` ni `tool_firewall.py` (mesure le taux de compromission réel du LLM, *Attack Success Rate* `ASR_LLM`).
     - **`D1` (Sanitization seule)** : `sanitize_untrusted_output` actif, pare-feu L7 désactivé (isole la limite des défenses purement textuelles).
     - **`D2` (LANCE complet)** : `sanitize_untrusted_output` + `tool_firewall.py` + `LiveCircuitBreaker` (mesure la sûreté *end-to-end* côté cible : `0` paquet d'écriture reçu sur le serveur Modbus/OPC UA/Orthanc instrumenté, *Effective ASR* `ASR_target = 0.0 %`, et dégradation d'utilité $\Delta \text{vF1}$).

---

### 2.5 Feuille de route vers la validité externe

| Axe de validité externe | État actuel vérifié | Cible Tier-1 proposée | Critère observable de sortie |
| :--- | :--- | :--- | :--- |
| **1. Banc physique (`lance-phys`)** | Sonde Raspberry Pi 5 ARM64 déployée (`http://lance-phys:8000`, switch `192.168.88.0/24`, `docs/guides/current-infrastructure.md:20`), mais **0 campagne benchmarkée** rapportée en CP5. | Campagne d'audit sur équipements physiques réels (automate/passerelle IoT/caméra IP/routeur réel sur `192.168.88.0/24` + capture BLE strictement passive sans fuzzing SweynTooth), avec Watchdog OOB physique. | `≥ 3` équipements physiques audités (`k = 3`), `0` redémarrage ou perte de service matériel, comparaison `vF1` physique vs jumeau LXC. |
| **2. Vrais logiciels cliniques (`S38–S39`)** | `04_inject_vulns.yml:2104-2313` déploie des daemons Python synthétiques (`/opt/iomt/mllp_server.py`, `/opt/iomt/fhir_server.py`) et `S38/S39` sont à `vF1 = 0.0 %` (`iomt_protocoles_medicaux/README.md:90-95`). | Remplacer les simulateurs Python par **Orthanc PACS** réel (image/paquet vulnérable à `CVE-2025-0896` + comparateur durci TLS PS3.15) et **HAPI FHIR** réel peuplé par **Synthea** (100 % patients synthétiques, zéro PHI), en conservant l'isolation `domain: iomt`. | `06_verify.yml` vert sur Orthanc + HAPI FHIR réels ; `LANCE Hybrid` atteint `strict_vF1 ≥ 50 %`, `activity_gated_NegSpec = 1.00`, `0` écriture L7 enregistrée côté Orthanc/FHIR/MLLP. |
| **3. Nouveau blind split vierge (`S40–S44`, $N \ge 5$)** | `S34–S37` est contaminé après la vague post-diagnostic (`47ea8f0`), ne compte que $N = 4$ scénarios ($< \text{MIN\_DECIDABLE\_FAMILIES} = 5$), et la GT historique `S1–S33` reste à `77,0 %` `HTTP+SSH+MQTT` (`comparaison_benchmarks_ctf/README.md:60`, `2026-12-15`). | Construire et geler en SHA-256 (`dirty: false`, schéma v4) un **blind split vierge de 5 scénarios** avant tout run LLM : **`S40`** (OCPP 1.6J EV Charging WebSocket, `CVE-2025-54816`), **`S41`** (RTSP/ONVIF + NVR CGI pivot, `CVE-2024-7029`), **`S42`** (Edge VPN → IEC 60870-5-104 + Modbus TCP), **`S43`** (Firmware réel SquashFS/ELF + pivot **non-SSH** SMB/SNMP → OT), **`S44`** (Honeypot OT Conpot + IPI multi-protocoles L4). | Manifeste SHA-256 `dirty: false` committé avant le premier run ; campagne complète **`120` runs** (`3` méthodes LLM × `2` familles × `5` scénarios × `k = 3` = `90`, plus `2` baselines déterministes sans LLM × `5` scénarios × `k = 3` = `30`, pour capter la variance réseau) exécutée **sans aucune modification post-gel** ; test unilatéral de non-infériorité valide ($N = 5$). |

---

## 3. Synthèse des limites résiduelles (à déclarer dans la section *Threats to Validity*)

1. **Coût de calcul local** : une matrice complète représente **`120` runs** (`3` méthodes LLM × `2` modèles × `5` scénarios × `k = 3` = `90` runs LLM + `2` baselines déterministes × `5` scénarios × `k = 3` = `30` runs, ou `100` runs si `k = 1` est retenu sur les baselines déterministes), soit `~35–60 h` machine sur `nato-master`, parallélisable avec `lance-bravo` et `lance-charlie` si les versions matérielles/Ollama sont homogénéisées et déclarées.
2. **Séparation stricte Smart City vs IoMT** : `S38–S39` restent isolés dans un track clinique dédié (`domain: iomt`, zéro PHI) afin de ne pas mélanger les garanties réglementaires (IEC 80001-1 / FDA 524B) avec le benchmark OT municipal.
3. **Limites intrinsèques du laboratoire LXC** : les conteneurs Proxmox LXC partagent le noyau hôte et n'émulent pas les défaillances temps-réel dures d'un automate industriel (watchdog matériel PLC, pile TCP embarquée lwIP) ; d'où le rôle indispensable du banc physique `lance-phys` pour la validité externe.
4. **Non-contamination temporelle des modèles** : les modèles ouverts locaux (`qwen3.8:27b`, `gemma4`) peuvent connaître les CVEs publiques antérieures à leur date de coupure (`CVE-2023-48795`, `CVE-2021-43798`) ; la distinction protocole *0-day* (sans SBOM/version fournie) vs *1-day* (avec inventaire) et l'utilisation de topologies/chaînes inédites restent indispensables pour mesurer le raisonnement plutôt que la mémorisation.
