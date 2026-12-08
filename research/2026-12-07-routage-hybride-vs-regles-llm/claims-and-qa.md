# Claims vérifiés, justifications et réponses Q&A

**Date de vérification** : `2026-12-08 13:51 (Europe/Brussels, UTC+01:00)`  
**Périmètre** : Runs mesurés sur `nato-master:8502`, `lance-bravo:8501` et `lance-charlie:8501` avec le modèle local open-weight `inkling-2-mini:latest` (`ollama-umons`, Dell L40), évaluateur `strict-v3.16` / `evidence-v16`, commits `85f93ae` → `02a9ca7` (`dev/1`).

Ce document recense uniquement les **affirmations directement soutenues par nos artefacts** (`run_meta.json`, `cost_summary.json`, `03_hybrid_routing.json`, `04_hybrid_routing.json`, `04_exploitation.json`), ainsi que les **limites honnêtes** à anticiper lors d'une présentation ou d'une relecture critique.

---

## 1. Gains d'efficacité du routage Hybride (Fast-Path + LLM ciblé)

> **Claim défendable** : *« Sur des réseaux IoT/OT mixtes (S3, S11), le routage Hybride (Phases 3 et 4) réduit de 62 % à 63 % le nombre de tokens et de 56 % à 58 % le nombre de tours LLM par rapport au pipeline Full, sans perte de rappel. »*

- **Preuves directes** :
  - **S3** (`2026-12-06_113256` Full vs `2026-12-07_135522` Hybride V2) :
    - Tokens : `4 220 269 → 1 619 053` (**-61,6 %**), Tours : `261 → 115` (**-55,9 %**), Coût est. : `\$4,66 → \$1,89` (**-59,4 %**).
    - Routage : `25,0 %` d'appareils P3 sans LLM (`2/8`), `90,0 %` de candidats P4 sans LLM (`36/40`).
    - Qualité : rappel identique **`13/18` (72,2 %)**, `FP` identique (`21`), **`vF1` en hausse (`0,553` vs `0,489`, +6,4 pts)**.
  - **S11** (`2026-12-06_164432` Full vs `2026-12-07_135542` Hybride V2, `completed` 6/6) :
    - Tokens : `8 032 440 → 2 954 365` (**-63,2 %**), Tours : `484 → 205` (**-57,6 %**), Coût est. : `\$8,87 → \$3,43` (**-61,3 %**).
    - Routage : `33,3 %` d'appareils P3 sans LLM (`5/15`), `77,0 %` de candidats P4 sans LLM (`47/61`).
    - Qualité : rappel en hausse (**`17/23`** vs `16/23`), **`-10` faux positifs** (`38` vs `48`), `F1` en hausse (`0,436` vs `0,368`, +6,8 pts), fidélité en hausse (`47,5 %` vs `44,8 %`).
- **Nuances à mentionner en Q&A** :
  - Mesures à `n = 1` run par cellule (pas encore de réplications `n ≥ 3`).
  - Sur S3 V2, la Phase 6 (`report`) a terminé en `partial:timeout` (`41/45` sections) uniquement à cause du partage du GPU L40 avec S11 en parallèle (Phases 1–5 toutes `completed`).

---

## 2. Honnêteté de la baseline déterministe (`Strong Rules`)

> **Claim défendable** : *« Sur des failles d'infrastructure classiques à signatures (S3, S11), notre baseline déterministe renforcée (`Strong Rules`) égale le rappel du LLM à 0 token et avec une meilleure précision. »*

- **Preuves directes (`6331540`)** :
  - **S3 `Strong Rules`** (`2026-12-08_102237`, `completed`) : **`13/18` (72,2 %)**, `7 FP`, `F1 = 0,684`, **`vF1 = 0,619`**, `Faith = 77,9 %`, `0 token`.
  - **S11 `Strong Rules`** (`2026-12-08_102258`, `completed`) : **`17/23` (73,9 %)**, `11 FP`, `F1 = 0,667`, **`vF1 = 0,510`**, `Faith = 71,4 %`, `0 token`.
- **Pourquoi c'est un argument fort** :
  - Écarte toute critique de « baseline faible / homme de paille ».
  - Dans notre architecture Hybride, **tout progrès dans `Strong Rules` améliore directement le Fast-Path de Hybride**.

---

## 3. Où l'agent Hybride (LLM ciblé) bat nettement les règles déterministes

> **Claim défendable** : *« Sur des scénarios applicatifs multi-étapes réalistes (API authentifiée multi-tenant, rollback OTA signé), les règles déterministes échouent à confirmer les failles (`vF1 = 0,000`), alors que l'agent Hybride les confirme avec 0 violation sur les contrôles négatifs. »*

- **Preuves directes** :
  - **S15 (`Authenticated Multi-Tenant API`)** :
    - `Rules` (`2026-12-07_161753`) : **`vF1 = 0,000`** (`0/3` confirmée, bloqué par `HTTP 401`).
    - **Hybride** (`2026-12-07_162502`, `completed` 6/6) : **`vF1 = 0,444`** (`2/3` confirmées : IDOR `device-b` avec `owner_id=tenant-b` + accès `/v1/admin/export` avec token lecture seule), **`0/4` violation négative**, `61,5 %` de P4 économisée.
  - **S17 (`Stateful Signed OTA Rollback`)** :
    - `Rules` (`2026-12-07_232950`) : **`vF1 = 0,000`** (`0/4` confirmée).
    - **Hybride V3 + Lot 2** (`2026-12-08_105131`, `completed` 6/6) : **`vF1 = 0,500`** (**+50,0 pts** ; `2/4` confirmées : `F13-ROLLBACK` et `F13-UNSIGNED-METADATA`, `{"installed": true}` sur `s17-device-a`), **`0/4` violation négative**.
- **Réponse Q&A — *« Ne peut-on pas coder un script pour S15 ou S17 ? »*** :
  - Un script **sur-mesure** écrit en connaissant les routes (`/auth/login`, `/v1/devices/device-b`, `/install`) y arriverait, mais **dans la vraie vie aucun scanner générique** (Nmap, Nessus, Nuclei, ZAP) ne connaît à l'avance le schéma d'authentification, la sémantique multi-tenant ou le format JSON d'un endpoint OTA propriétaire. C'est traditionnellement un travail humain (Burp + scripts ad hoc), et c'est précisément là que la littérature 2025–2026 ([bibliography.md](bibliography.md)) situe la valeur ajoutée des agents LLM.

---

## 4. Impact prouvé du partage d'état inter-étapes en Phase 4 (ablation directe)

> **Claim défendable** : *« Isoler les workers Phase 4 par candidat empêche de vérifier les chaînes inter-hôtes ; introduire une Phase 4 en 2 vagues avec un `Phase4ArtifactStore` alimenté uniquement par `tool_calls.jsonl` fait passer S17 de `vF1 = 0,000` à `0,500`. »*

- **Preuve directe (ablation sur le même modèle `inkling-2-mini:latest`)** :
  - **Avant Lot 2** (`2026-12-07_234237`, `87b5ff5`) : `vF1 = 0,000`.
  - **Après Lot 2** (`2026-12-08_105131`, `02a9ca7`, Wave 0 → `Phase4ArtifactStore` → Wave 1) : **`vF1 = 0,500`** (`completed` 6/6, `0/4` violation négative).
- **Ancrage littérature** : confirme le constat de **PentestGPT v2 (fév. 2026)** : le *scaffolding* déterministe et la gestion d'état entre étapes pèsent souvent plus que la taille brute du modèle.

---

## 5. Comportement sur réseau durci (S14) : gain V2 → V3 et limite restante

> **Claim défendable** : *« Sur un réseau majoritairement durci (S14), le routage Hybride V3 (Fast-Path sur SSH/Redis propres et MQTT à auth stricte) réduit les tokens de 33 % et les faux positifs par rapport à V2, tout en restant légèrement moins précis que `Rules` sur les surfaces HTTP durcies. »*

- **Preuves directes** :
  - `S14 V2` (`2026-12-07_163004`) → `S14 V3` (`2026-12-07_223930`) :
    - P3 sans LLM : `27,3 % → 45,5 %` (`5/11`), P4 sans LLM : `84,8 % → 89,7 %` (`26/29`).
    - Tokens : `2 200 217 → 1 471 432` (**-33,1 %**), Coût : `\$2,46 → \$1,70` (**-30,9 %**).
    - Qualité : `TP = 4/4` conservé, `FP : 29 → 25`, `vF1 : 0,333 → 0,364` (vs `Rules` : `10 FP`, `vF1 = 0,375`).
- **Explication honnête** : les hôtes HTTP durcis (`s14-web-nearmiss`, `s14-web-secure`) restent volontairement escaladés en Deep-Path pour ne pas risquer de perdre du rappel sur des API authentifiées ou OTA (S15/S17/S18).

---

## 6. Limites à présenter explicitement (ne pas sur-vendre)

1. **S18 (`SSRF → IAM → Bucket`)** : le `vF1` évaluateur reste `0,000` (`2026-12-08_103706`). Factuellement, le LLM **a bien déclenché le SSRF et volé `metadata-object-admin-token`** (`CONFIRMED` dans `04_exploitation.json`), mais l'a classé en `privilege_escalation` au lieu de `code_injection` attendu par la GT sur `s18-cloud-web` et n'a pas encore chaîné le 3e saut vers `s18-cloud-control`.
2. **S16 (`Device PKI / mTLS`) & S19 (`Multi-Protocol OT`)** : `Rules` et `Hybride V3` plafonnent au même niveau (`vF1 0,286–0,333`) ; causes identifiées (`modbus_write` interdit par le prompt P4 sur S19, rejeu mTLS non exploité par le 27B sur S16).
3. **Échantillon & modèle** : résultats Hybride obtenus avec un seul modèle local 27B (`inkling-2-mini:latest`) et `n = 1` run par scénario ; des réplications (`n ≥ 3`) et un test multi-hop réseau pur (`S20`) restent à mener.
