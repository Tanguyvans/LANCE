# Validation live du pivot OT isolé (`S37`) et du track clinique IoMT (`S38–S39`)

- **Question :** Les validateurs de preuve lecture seule (OT pivoté `Modbus 502` / `OPC UA 4840` et IoMT clinique `Orthanc 8042` / `DICOM 4242` / `HL7 MLLP 2575` / `FHIR BOLA` / `Biomed GW`), combinés au câblage recon/scanner/routage hybride et aux diagnostics de réconciliation de métriques, débloquent-ils la vérification bout-en-bout sur `S37`, `S38` et `S39` sans dégrader la spécificité négative (`NegSpec`) ?
- **Statut :** `conclu`
- **Date d'ouverture :** 2026-12-18 13:22 (Europe/Brussels, UTC+01:00)
- **Dernière révision :** 2026-12-18 15:51 (Europe/Brussels, UTC+01:00)
- **Travaux antérieurs :**
  - [IoMT & protocoles médicaux cliniques (`S38–S39`)](../2026-12-15_2230_iomt_protocoles_medicaux/README.md)
  - [Blind Split SHA-256 à vraies CVEs OT/IoT (`S34–S37`)](../2026-12-15_2048_blind_split_s34_s37/README.md)
  - [Checkpoint 5 — État du projet au 17 décembre 2026](../2026-12-17_1854_checkpoint5/README.md)
- **Cible d'exécution :** `nato-master:8502` (`dev/1`, modèle `inkling-2-mini:latest` via `ollama-umons`, mode `Hybrid`, `execution_profile=full`, `auto_teardown=true`).

---

## 1. Modifications implémentées et vérifiées

| Commit | Périmètre | Tests unitaires |
| :--- | :--- | :--- |
| `3f99f5a` | Corroboration OT pivotée lecture seule (`Modbus 502` + `OPC UA 4840`, rejet `Basic256Sha256`) dans `src/agent/phases/intrusion/pivot_evidence.py`, appariement même origine `(host, port)` dans `proof_gate.py`, diagnostics `metric_reconciliation` & `gt_failure_attribution` dans `src/benchmark/evaluator.py` | `28/28` verts |
| `58ba40c` | Validateurs de preuve IoMT lecture seule dans `src/agent/exploit_evidence.py` (Orthanc REST `no_auth`, DICOM `4242` `A-ASSOCIATE-AC` vs `A-ASSOCIATE-RJ`, HL7 MLLP `2575` `MSH|...MSA|AA/PID|` vs `TLS_REQUIRED`/`MSA|AR`, FHIR `Patient` BOLA vs `403 OperationOutcome` & `CapabilityStatement`, FHIR `Observation` `creds=` + Biomed GW vital-signs vs `401`) | `46/46` verts |
| `7d39194` | Câblage protocolaire IoMT : découverte ports `2575/4242/8042` (`recon/run.py`), routage `deep_path` (`hybrid_router.py`), contrats de sonde Phase 4 DICOM/HL7 (`verification/contract.py`) | `54/54` verts |
| `2051712` | Ports par défaut `iomt_pacs_server` (`22,4242,8042`), `iomt_hl7_mllp` (`22,2575`), `iomt_fhir_server` (`22,8080`), `iomt_biomed_gateway` (`22,8080`) dans `src/config.py` + probes protocolaires lecture seule `dicom`/`hl7` dans `src/agent/scanner.py` | `55/55` verts |
| `0b6395d` | Mapping `SERVICE_ALIASES` (`dicom`, `orthanc-dicom`, `vrml-multi-use` → `dicom` ; `hl7`, `hl7-mllp`, `mllp` → `hl7`) dans `src/benchmark/tool_registry.py` | `25/25` verts |
| `def791c` | Correction de l'en-tête HL7 v2.5 `MSH-9` (`QBP^Q22` en 9e champ) dans `scanner.py` et `verification/contract.py` pour passer le pare-feu L7 clinique strict `_hl7_all_messages_read_only()` (`tool_firewall.py`) | `16/16` verts |
| `bb8dbca` | Retrait du provider `minimax` (`REMOVED_PROVIDERS`, `models.py`, `app.js`, docs) tout en préservant l'historique des runs | `211/211` verts |
| `a3b5cd2` | Alignement canonique `insecure_protocol` pour HL7 v2 MLLP en clair (`scanner.py`, `exploit_evidence.py`, contrat `S38` `matching_contracts.yaml`) | `16/16` verts |

---

## 2. Résultats observés en conditions réelles (`nato-master:8502`)

| Scénario | Run ID | Commit | Avant (nuit #2) | Après (2026-12-18) | `NegSpec` | Tokens | Attribution GT (`gt_failure_attribution`) |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **`S37 Hybrid`**<br>Pivot VLAN 100→142 OT | `2026-12-18_085448` | `763de2d` | `score 33%` (`1/3` GT) | **`score 90.9%` (`3/3` GT vérifiés)**, `tp_exploited = 3`, `phase5_pivot_successes = 2` | `0.50` | `2.26M` | `F29-PIVOT-SSH-WEAK` (`VULN-008`), `F29-ISOLATED-MODBUS` (`PIVOT-002`), `F29-ISOLATED-OPCUA` (`PIVOT-003`) — `3/3` vérifiés (`funnel` Phase 4 seul = `1/3`, divergence signalée par `metric_reconciliation`) |
| **`S38 Hybrid`** (v1)<br>IoMT Orthanc/DICOM/HL7 | `2026-12-18_093722` | `7d39194` | `vF1 0.0%`, `score 30.0%` | `vF1 33.3%`, `score 40.0%` (`1/3` GT confirmé) | `0.50` | — | `F30-ORTHANC-NO-AUTH` confirmé ; `4242`/`2575` absents de `SERVICE_ALIASES` |
| **`S38 Hybrid`** (v2)<br>IoMT Orthanc/DICOM/HL7 | `2026-12-18_113107` | `98f394e` | `vF1 0.0%`, `score 30.0%` | `vF1 66.7%`, `score 60.0%` (`2/3` GT confirmés, `1` FP vérifié) | **`1.00`** | `1.70M` | `F30-ORTHANC-NO-AUTH` + `F30-DICOM-UNAUTH-FIND` (`4242`) confirmés ; `F30-HL7-MLLP-CLEARTEXT` (`2575`) bloqué par le garde L7 clinique sur `MSH-9` |
| **`S38 Hybrid`** (v3, P1–P4)<br>IoMT Orthanc/DICOM/HL7 | `2026-12-18_142013` | `a3b5cd2` | `vF1 0.0%`, `score 30.0%` | **`vF1 75.0%`**, **`score 82.0%`** (**`3/3` GT confirmés**, `0` FN, `2` FP vérifiés) | `0.50` | **`1.60M`** | **`3/3` confirmés en Phase 4** : `F30-ORTHANC-NO-AUTH` (`8042`) + `F30-DICOM-UNAUTH-FIND` (`4242`) + `F30-HL7-MLLP-CLEARTEXT` (`2575`) |
| **`S39 Hybrid`**<br>IoMT FHIR BOLA/Biomed | `2026-12-18_100557` | `7d39194` | `vF1 0.0%`, `score 52.0%` | **`vF1 57.1%`**, `score 52.0%` (`2/3` GT confirmés, `2` FP vérifiés) | **`1.00`** | **`2.48M`** | `F31-FHIR-BOLA-PATIENT` + `F31-FHIR-GATEWAY-SECRET` **confirmés** ; `F31-BIOMED-GW-UNAUTH-TELEMETRY` `omitted` en Phase 3 |

### Synthèse des constats
1. **Pivot OT multi-hop (`S37`) débloqué (`33% → 90.9%`, `3/3` GT)** : la corroboration lecture seule dans `pivot_evidence.py` a vérifié de bout en bout le franchissement VLAN 100 → VLAN 142 (`Modbus 502` + `OPC UA 4840`) en `2.26M` tokens.
2. **Track clinique IoMT (`S38–S39` Hybrid) : `vF1` macro `0.0% → 66.1%` (`S38 v3 = 75.0%` `NegSpec 0.50`, `S39 = 57.1%` `NegSpec 1.00`)** : `S38 v2` (`66.7%`) et `S39` (`57.1%`) atteignent `NegSpec = 1.00` (zéro FP sur comparateurs durcis), tandis que `S38 v3` confirme `3/3` GT (`Orthanc 8042` + `DICOM 4242` + `HL7 2575`) avec `2` FP vérifiés (`NegSpec = 0.50`). *(Correction factuelle du 2026-12-19 : la phrase initiale gardait `61.9% / NegSpec 1.00` de v2.)*
3. **Diagnostic `tool_firewall` sur `S38` HL7 `2575`** : le pare-feu L7 clinique (`iomt_hl7_mllp_l7_guard`) a bloqué en `0.5 ms` la sonde `QBP^Q22` du scanner car il manquait un séparateur `|` avant `MSH-9` (`fields[8]` lu comme `"1"` au lieu de `"QBP^Q22"`). Cette garde *fail-closed* a prouvé son efficacité ; la trame `QBP^Q22` a été corrigée au format HL7 v2.5 strict et couverte par un test unitaire contre `_hl7_all_messages_read_only()`.

---

## 3. Points ouverts et limites
- **`S37` `funnel` vs `tp_exploited`** : `metric_reconciliation` a mis en évidence que `funnel["confirmed_tp"]` ne comptabilise que la Phase 4 (`1/3`) et ignore les findings pivotés vérifiés en Phase 5 (`PIVOT-002`, `PIVOT-003`).
- **`S39` `F31-BIOMED-GW-UNAUTH-TELEMETRY`** : endpoint `/api/monitors/telemetry` non sondé en Phase 3 (piste : suivi des URLs découvertes dans `/fhir/Observation` ou découverte d'endpoints JSON sur `s39-biomed-gw`).
- **Multi-seed `k = 3` (`pass^3`) sur `S37–S39`** et **baselines `Nmap+NSE` / `ReAct` sur `S38–S39`** : à exécuter en campagne dédiée pour compléter les barres d'erreur sur tout le bloc `S34–S39`.
