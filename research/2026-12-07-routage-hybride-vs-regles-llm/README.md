# Routage hybride (Fast-Path déterministe + LLM ciblé) face aux scripts et au pipeline Full LLM

- **Question** : Un routage hybride en Phases 3 et 4 (exécution déterministe en fast-path + escalade ciblée vers un LLM open-weight local uniquement sur les surfaces complexes ou non concluantes) permet-il de conserver ou dépasser le rappel du pipeline Full LLM tout en réduisant drastiquement le coût en tokens et en tours, et où se situe exactement la frontière empirique entre scripts déterministes (`rules`) et LLM ?
- **Statut** : **Actif** (ouvert le `2026-12-07`, dernière révision `2026-12-08 17:00 Europe/Brussels, UTC+01:00`).
- **Branche / Commits de référence** : `dev/1` (`3a91b06` Hybride V1 → `0a5696e` Hybride V2 → `8d5fbb0` Benchmark modes → `87b5ff5` Hybride V3 + UI → `6331540` Strong Rules Lot 1 → `02a9ca7` Phase 4 en 2 vagues + `exploit_evidence.py` Lot 2 → `0ffd256` nettoyage dépôt).
- **Documents du dossier** :
  - [report.pdf](report.pdf) ([source LaTeX](report.tex)) — **rapport scientifique compilé** (révision `2026-12-08 17:00 Europe/Brussels, UTC+01:00`, anglais, figures vectorielles TikZ éditables : architecture Hybride V3 + Phase 4 en 2 vagues, réduction de tokens, frontière `vF1`).
  - [bibliography.md](bibliography.md) (revue 2025–2026 : PentestEval, CVE-Bench, PentestGPT v2, ALIoTh, VEXA_IoT, et positionnement Strong Rules vs Hybride).
  - [claims-and-qa.md](claims-and-qa.md) (vérification stricte de chaque claim, preuves/Run IDs exacts, réponses Q&A et limites à ne pas sur-vendre).

## 1. Architecture évaluée

Trois approches sont comparées sur les mêmes scénarios reproductibles et le même évaluateur (`strict-v3.16` / `evidence-v16`), avec un modèle local unique (`inkling-2-mini:latest`, provider `ollama-umons`, Dell L40) :

1. **`Rules` (`runner_kind: "rules"`)** — Pipeline déterministe sans LLM (0 token), Phases 3 et 4 scriptées.
2. **`Full` (`runner_kind: "lance"`, `LANCE_HYBRID_ROUTING=0`)** — Pipeline 6 phases complet où le LLM analyse chaque appareil en Phase 3 et vérifie chaque candidat en Phase 4.
3. **`Hybride V1` (`3a91b06`)** — Routage Fast-Path/Deep-Path en **Phase 3** uniquement (`03_hybrid_routing.json`).
4. **`Hybride V2` (`0a5696e`, `8d5fbb0`)** — Routage Fast-Path/Deep-Path en **Phase 3** (`03_hybrid_routing.json`) **et en Phase 4** (`04_hybrid_routing.json`) : chaque candidat passe d'abord par la sonde déterministe (`_verify_candidate`) ; un résultat `EXPLOITED` (`fast_path_confirmed`) ou un négatif propre sur type déterministe (`fast_path_conclusive`) court-circuite le LLM, tandis que les cas ambigus ou adaptatifs (`default_credentials`, `no_auth`, `code_injection`, `data_exposure`, API authentifiées, etc.) sont escaladés au worker LLM.

## 2. Résultats observés (état au 2026-12-07 16:46 UTC+01:00)

Tous les chiffres ci-dessous proviennent directement des artefacts `run_meta.json`, `cost_summary.json`, `03_hybrid_routing.json`, `04_hybrid_routing.json` et de l'évaluateur `strict-v3.16` sur `nato-master:8502`, `lance-bravo:8501` et `lance-charlie:8501`.

### 2.1 Scénarios multi-services classiques (S1, S3, S11)

| Scénario | Mode | Hôte / Run ID | Commit | Statut | P3 sans LLM | P4 sans LLM | Tokens LLM | Tours LLM | Coût est. | TP / GT | FP | F1 | vF1 | Faith |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **S1** | `Rules` | `bravo` / `2026-12-07_120433` | `3a91b06` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | 11 / 12 (91,7 %) | 0 | 0,957 | 0,833 | 89,4 % |
| **S1** | `Full` | `nato-master` / `2026-12-06_100900` | `85f93ae` | `completed` | 0 % | 0 % | — | — | — | 12 / 12 (100 %) | 6 | 0,800 | 0,800 | 70,6 % |
| **S1** | `Hybride V1` | `bravo` / `2026-12-07_092127` | `3a91b06` | `completed` | 25,0 % | 0 % | — | — | — | 11 / 12 (91,7 %) | 8 | — | 0,815 | — |
| **S3** | `Rules` | `bravo` / `2026-12-07_121153` | `3a91b06` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | 12 / 18 (66,7 %) | 7 | 0,649 | 0,585 | 76,9 % |
| **S3** | **`Strong Rules`** | `bravo` / `2026-12-08_102237` | `6331540` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | **13 / 18** (72,2 %) | 7 | **0,684** | **0,619** | **77,9 %** |
| **S3** | `Full` | `nato-master` / `2026-12-06_113256` | `85f93ae` | `completed` | 0 % | 0 % | 4 220 269 | 261 | \$4,66 | 13 / 18 (72,2 %) | 21 | 0,500 | 0,489 | 62,2 % |
| **S3** | `Hybride V1` | `bravo` / `2026-12-07_100910` | `3a91b06` | `completed` | 25,0 % | 0 % | 4 583 570 | 267 | \$5,08 | 13 / 18 (72,2 %) | 22 | 0,500 | 0,565 | — |
| **S3** | **`Hybride V2`** | `bravo` / `2026-12-07_135522` | `0a5696e` | `partial` (P1–P5 `completed`, P6 timeout GPU partagé) | **25,0 %** (2/8) | **90,0 %** (36/40) | **1 619 053** (**-61,6 %**) | **115** (**-55,9 %**) | **\$1,89** (**-59,4 %**) | **13 / 18** (72,2 %) | 21 | 0,500 | **0,553** (+6,4 pts) | 59,6 % |
| **S11** | `Rules` | `charlie` / `2026-12-07_120513` | `3a91b06` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | 14 / 23 (60,9 %) | 12 | 0,571 | 0,500 | 70,3 % |
| **S11** | **`Strong Rules`** | `charlie` / `2026-12-08_102258` | `6331540` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | **17 / 23** (73,9 %) | **11** | **0,667** | **0,510** | **71,4 %** |
| **S11** | `Full` | `nato-master` / `2026-12-06_164432` | `979bab3` | `completed` | 0 % | 0 % | 8 032 440 | 484 | \$8,87 | 16 / 23 (69,6 %) | 48 | 0,368 | 0,467 | 44,8 % |
| **S11** | **`Hybride V2`** | `charlie` / `2026-12-07_135542` | `0a5696e` | **`completed`** (6/6) | **33,3 %** (5/15) | **77,0 %** (47/61) | **2 954 365** (**-63,2 %**) | **205** (**-57,6 %**) | **\$3,43** (**-61,3 %**) | **17 / 23** (**73,9 %**) | **38** (-10) | **0,436** (+6,8 pts) | 0,433 | **47,5 %** |
| **S7** (`Edge-Cloud`) | **`Strong Rules`** | `charlie` / `2026-12-08_151017` | `02a9ca7` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | **9 / 14** (64,3 %) | 4 | 0,667 | **0,571** | — |
| **S7** (`Edge-Cloud`) | **`Hybride V3`** | `charlie` / `2026-12-08_154912` | `02a9ca7` | `partial` (P1–P5 ok) | **33,3 %** (2/6) | **80,8 %** (21/26) | — | — | — | **9 / 14** (64,3 %) | 13 | — | 0,516 | 54,3 % |
| **S8** (`IT/IoT/OT`) | **`Strong Rules`** | `bravo` / `2026-12-08_144842` | `02a9ca7` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | **8 / 14** (57,1 %) | 4 | 0,615 | 0,480 | — |
| **S8** (`IT/IoT/OT`) | **`Hybride V3`** | `bravo` / `2026-12-08_154856` | `02a9ca7` | `partial` (P1–P5 ok) | **50,0 %** (4/8) | **75,0 %** (15/20) | — | — | — | **8 / 14** (57,1 %) | 10 | — | **0,500** (+2 pts) | 56,5 % |

### 2.2 Scénarios durcis & surfaces avancées (S14, S15 — en cours)

| Scénario | Mode | Hôte / Run ID | Commit | Statut | P3 sans LLM | P4 sans LLM | Tokens LLM | Tours LLM | Coût est. | TP / GT | FP | F1 | vF1 | Contrôles nég. violés | Notes |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **S14** (`Sparse Mixed-Hardening`) | `Rules` | `bravo` / `2026-12-07_161738` | `8d5fbb0` | `partial` | 100 % | 100 % | 0 | 0 | \$0,00 | 4 / 4 (100 %) | 10 | 0,444 | 0,375 | 1 / 8 | Bruit déterministe sur réseau durci (Précision 0,286) |
| **S14** (`Sparse Mixed-Hardening`) | `Hybride V2` | `bravo` / `2026-12-07_163004` | `8d5fbb0` | `completed` (6/6) | 27,3 % (3/11) | 84,8 % (28/33) | 2 200 217 | 136 | \$2,46 | 4 / 4 (100 %) | 29 | 0,216 | 0,333 | 1 / 8 | Escalade 8/11 hôtes en P3 (+19 FP vs `rules`) |
| **S14** (`Sparse Mixed-Hardening`) | **`Hybride V3`** | `bravo` / `2026-12-07_223930` | `87b5ff5` | **`completed`** (6/6) | **45,5 %** (5/11) | **89,7 %** (26/29) | **1 471 432** (**-33 % vs V2**) | **102** | **\$1,70** | **4 / 4** (100 %) | **25** (-4) | **0,242** | **0,364** (+3,1 pts) | 1 / 8 | `s14-mqtt-secure` & `s14-mqtt-nearmiss` en Fast-Path ; quasi au niveau de `rules` (`vF1 0,375`) avec -33 % de tokens vs V2 |
| **S15** (`Authenticated API`) | `Rules` | `charlie` / `2026-12-07_161753` | `8d5fbb0` | `completed` | 100 % | 100 % | 0 | 0 | \$0,00 | 3 / 3 (100 %) | 2 | 0,750 | **0,000** | 0 / 4 | **0/3 failles confirmées en P4** : limite nette des scripts sur API authentifiée |
| **S15** (`Authenticated API`) | **`Hybride V2`** | `charlie` / `2026-12-07_162502` | `8d5fbb0` | **`completed`** (6/6) | **0,0 %** (0/7) | **61,5 %** (8/13) | 1 554 542 | 95 | \$1,74 | **3 / 3** (100 %) | 10 | 0,375 | **0,444** (**+44,4 pts**) | **0 / 4** | Le routeur détecte 7/7 surfaces API en P3, économise 61,5 % en P4 et confirme les failles que `rules` échoue à vérifier (`vF1 0,444` vs `0,000`) |
| **S16** (`Device PKI Lifecycle`) | `Rules` | `charlie` / `2026-12-07_234754` | `87b5ff5` | `partial` | 100 % | 100 % | 0 | 0 | \$0,00 | 4 / 4 (100 %) | 1 | 0,889 | **0,333** | 0 / 3 | 1/4 confirmée (clé CA exposée), échec sur rejeu d'enrôlement et mTLS révoqué |
| **S16** (`Device PKI Lifecycle`) | **`Hybride V3`** | `charlie` / `2026-12-07_235856` | `87b5ff5` | **`completed`** (6/6) | **0,0 %** (0/7) | **70,0 %** (7/10) | 1 272 924 | 81 | \$1,44 | **4 / 4** (100 %) | 6 | 0,571 | 0,286 | **0 / 3** | 70 % de P4 économisée, 0/3 violation négative ; même limite commune que `rules` sur mTLS révoqué et rejeu d'enrôlement |
| **S17** (`Stateful Signed OTA`) | `Rules` | `bravo` / `2026-12-07_232950` | `87b5ff5` | `partial` | 100 % | 100 % | 0 | 0 | \$0,00 | 3 / 4 (75,0 %) | 2 | 0,667 | **0,000** | 0 / 4 | **0/4 failles confirmées en P4** sur rollback OTA signé / métadonnées |
| **S17** (`Stateful Signed OTA`) | `Hybride V3` (avant Lot 2) | `bravo` / `2026-12-07_234237` | `87b5ff5` | `partial` (P1–P5 `completed`) | 0,0 % (0/7) | 41,7 % (5/12) | 2 186 528 | 123 | \$2,43 | 3 / 4 (75,0 %) | 9 | 0,375 | 0,000 | 0 / 4 | Avant Lot 2 : workers P4 isolés sans propagation du manifest OTA |
| **S17** (`Stateful Signed OTA`) | **`Hybride V3 + Lot 2`** | `charlie` / `2026-12-08_105131` | `02a9ca7` | **`completed`** (6/6) | 0,0 % (0/7) | 15,0 % (3/20) | 2 729 617 | 154 | \$3,01 | 3 / 4 (75,0 %) | 17 | 0,250 | **0,500** (**+50,0 pts**) | **0 / 4** | **Percée Lot 2 (`Phase4ArtifactStore`)** : confirme `F13-ROLLBACK` + `F13-UNSIGNED-METADATA` (`{"installed": true}`) sur `s17-device-a` avec 0/4 violation négative |
| **S18** (`Cloud IAM & SSRF`) | `Rules` | `charlie` / `2026-12-07_224003` | `87b5ff5` | `partial` | 100 % | 100 % | 0 | 0 | \$0,00 | 3 / 3 (100 %) | 3 | 0,667 | **0,000** | **2 / 3** | **0/3 failles confirmées en P4** + 2/3 violations négatives sur la chaîne SSRF → Metadata → IAM → Bucket |
| **S18** (`Cloud IAM & SSRF`) | `Hybride V3` (avant Lot 2) | `charlie` / `2026-12-07_225228` | `87b5ff5` | `completed` (6/6) | 0,0 % (0/7) | 31,2 % (5/16) | 2 629 053 | 155 | \$2,86 | 3 / 3 (100 %) | 13 | 0,316 | 0,000 | 2 / 3 | Avant Lot 2 : query string SSRF rejetée par `exploit_evidence.py` |
| **S18** (`Cloud IAM & SSRF`) | **`Hybride V3 + Lot 2`** | `bravo` / `2026-12-08_103706` | `02a9ca7` | `partial` (P1–P5 `completed`) | 0,0 % (0/7) | 7,7 % (1/13) | 2 567 751 | 140 | \$2,84 | 3 / 3 (100 %) | **10** (-3) | **0,375** | 0,000 | 2 / 3 | **SSRF exécuté & confirmé** (`metadata-object-admin-token` volé sur `s18-cloud-web`) mais classé `privilege_escalation` au lieu de `code_injection` attendu par la GT |
| **S19** (`Multi-Protocol OT Cell`) | `Rules` | `bravo` / `2026-12-08_004031` | `87b5ff5` | `partial` | 100 % | 100 % | 0 | 0 | \$0,00 | 5 / 5 (100 %) | 2 | 0,833 | 0,286 | 0 / 2 | Détecte 5/5 surfaces OPC-UA/BACnet/Modbus, ne confirme qu'une partie en P4 |
| **S19** (`Multi-Protocol OT Cell`) | **`Hybride V3`** | `bravo` / `2026-12-08_005648` | `87b5ff5` | **`completed`** (6/6) | **12,5 %** (1/8) | **58,3 %** (7/12) | 1 441 738 | 90 | \$1,62 | **5 / 5** (100 %) | 7 | 0,588 | 0,286 | 1 / 2 | 58,3 % de P4 économisée ; même plafond `vF1 0,286` que `rules` (`modbus_write` interdit par le prompt P4 + simulateurs OPC-UA/BACnet textuels) |

## 2.3 Réplications `n = 3` (`inkling-2-mini:latest`, `strict-v3.16`)

| Scénario | `Rules` (`vF1`) | Run #1 | Run #2 | Run #3 | **Moyenne ± σ (`vF1`)** | Violations nég. cumulées |
|---|---:|---:|---:|---:|---:|---:|
| **S15** (`Authenticated API`) | `0,000` | `0,444` (`162502`) | `0,667` (`212935`) | `0,545` (`230740`) | **`0,552 ± 0,112`** (**3/3**) | **0 / 12** |
| **S17** (`Stateful Signed OTA`, 2 vagues) | `0,000` | `0,500` (`105131`) | `0,500` (`212935`) | `0,444` (`000919`) | **`0,481 ± 0,032`** (**3/3**) | **0 / 12** |

## 3. Constats intermédiaires

1. **Pourquoi Hybride V1 n'accélérait pas encore** : en mode Full, ~80 % des tokens et du temps sont consommés en **Phase 4** (re-vérification candidat par candidat). L'ajout du Fast-Path Phase 4 dans **Hybride V2** coupe **-61,6 % à -63,2 % des tokens** et **-55,9 % à -57,6 % des tours LLM** sans sacrifier le rappel.
2. **Gain qualité sur S11** : Hybride V2 obtient **+1 TP de plus que le Full** (17/23 vs 16/23) et **-10 faux positifs** (38 vs 48), tout en économisant 5,08 millions de tokens.
3. **Frontière empirique Scripts vs LLM** :
   - Les **scripts (`rules`)** dominent en vitesse (~4–7 min, 0 token) et en précision sur les signatures standard (SSH, Telnet, FTP, Modbus, Redis, en-têtes HTTP).
   - Le **LLM** (et l'escalade Deep-Path de l'Hybride) apporte un gain mesurable sur : (a) les surfaces applicatives / API authentifiées (`S15 rules` : `vF1 = 0,000`), (b) les interfaces custom IoT/OT (`s11-nodered /flows`, `s11-router LuCI`, `s3-wisgate`), (c) la corrélation CVE sur bannières (`Dropbear 2020.81`), et (d) la Phase 5 (post-exploitation & réutilisation d'identifiants).

## 4. Stratégie de campagne GPU (quand la Dell L40 est libre)

**Règle d'hygiène GPU (obligatoire avant tout lancement)** : vérifier explicitement que la Dell L40 n'est pas occupée par le job d'un collègue (accord / statut GPU réel, pas seulement `/api/ps` Ollama) et **ne jamais faire tourner deux modèles différents simultanément** sur Ollama (évite les swaps de 20 Go et les OOM).

| Ordre | Lot de tests | Scénarios & Modèle | Objectif scientifique (Blocage) | Runs |
|---:|---|---|---|---|
| **1** | **Validation B1 (S18 SSRF + Bucket)** | `S18 Hybride V3` (`inkling-2-mini:latest`) après déploiement du fix SSRF + Vague 1 | Vérifier `vF1 >= 0,40` sur S18 (3ᵉ scénario où `Hybride` bat `Rules = 0,000`) | 1 (puis 2 répl.) |
| **2** | **Généralité 2ᵉ modèle (`flint:latest`)** | `S15` (`charlie`) + `S17` (`bravo`) en parallèle sur **`flint:latest`** | Prouver que le gain Hybride + 2 vagues ne dépend pas d'un seul modèle (**B4**) | 2 |
| **3** | **Réplications `S3 Hybride V3` (`n = 3`)** | `S3 Hybride V3` × 2 sur `inkling-2-mini:latest` (complète `n = 3`) | Confirmer la stabilité du `-62 %` tokens + rappel sur réseau classique (**B4**) | 2 |
| **4** | **Validation terrain (`LANCE_MODE=audit`)** | Banc physique Raspberry Pi (mode `Hybride`, `main`) | Clore **B5** (preuves archivées + Replay 3D hors ligne) | 1 |
