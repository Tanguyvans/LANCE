# Audit de couverture des scénarios et des lacunes de tests (`S1–S33`)

- **Question** : Quelle est la couverture protocolaire, typologique (`CANONICAL_TYPES`), multi-sauts, adversariale et de tests automatisés du benchmark LANCE v3.3.0 (`S1–S33`) ?
- **Statut** : `Conclu`
- **Créé le** : `2026-12-15 22:30 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 22:35 (Europe/Brussels, UTC+01:00)`
- **Sources primaires inspectées** : `benchmarks/catalog.yaml` (`3.3.0`), `benchmarks/scenarios/{dev,test}/`, `benchmarks/ground_truth/{dev,test}/`, `benchmarks/ground_truth/matching_contracts.yaml` (`strict-v3.2`), `benchmarks/packs/definitions/` (26 packs), `src/agent/vuln_taxonomy.py`, `src/benchmark/strict_v3.py`, `benchmarks/ansible/playbooks/06_verify.yml`, et `tests/` (233 fichiers).

---

## 1. Vue d'ensemble du corpus (`S1–S33`)

| Dimension | Valeur exacte | Détail |
| :--- | :---: | :--- |
| **Scénarios catalogués** | **33** | `dev-public` : **23** (`S1–S19, S30–S33`) · `test-public` : **10** (`S20–S29`) · `eval-sealed` : **0** *(+ `S1h`, `S4h` hérités hors catalogue)* |
| **Tiers de difficulté** | **L0–L4** | `L0` : **3** (`S14, S21, S29`) · `L1` : **13** (`S1–S13`) · `L2` : **8** (`S15–S19, S22, S23, S28`) · `L3` : **8** (`S20, S24–S27, S31–S33`) · `L4` : **1** (`S30`) |
| **Équipements (hors routeurs)** | **267** | `unset (S1–S13)` : 120 · `hardened` : 76 · `vulnerable` : 62 · `near_miss` : 7 · `cloned` : 1 · `key_reuse` : 1 |
| **Vulnérabilités GT** | **300** | `dev-public` : **264** (88,0 %) · `test-public` : **36** (12,0 %) · `S1–S13` concentrent **233/300** (77,7 %) |
| **Contrôles négatifs (`NegSpec`)** | **99** | **87 évaluables** (18 scénarios) · **12 non évaluables** (`S15`:1, `S16`:3/3, `S17`:4/4, `S18`:1, `S20`:2, `S31`:1) · **0** sur `S1–S13` |
| **Chemins d'attaque (`attack_paths`)** | **71** | 29/33 scénarios (`S14, S21, S22, S29` = 0) |

---

## 2. Matrice de couverture protocolaire (`S1–S33`, 300 items GT)

| Protocole / Domaine | Scénarios (`/33`) | Items GT (`/300`) | Part GT | `test-public` (`/10`) | Constat |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **HTTP / REST** | **31** | **134** | 44,7 % | 8 (19 GT) | **Sur-représenté** *(inclut `S13 V6` LDAP mal étiqueté `http`)* |
| **SSH** | **18** | **54** | 18,0 % | 5 (12 GT) | **Sur-représenté** *(principal vecteur multi-hop `S20, S24–S27`)* |
| **MQTT / MQTT-WS** | **18** | **43** | 14,3 % | 2 (2 GT) | Bon en `dev`, faible en `test` |
| **Telnet** | **12** | **12** | 4,0 % | 0 | Uniquement `L1` (`S1–S12`) |
| **Modbus (OT)** | **7** | **11** | 3,7 % | **0** | **0 % en `test-public`** |
| **MySQL / Redis / FTP** | 8 / 6 / 5 | 10 / 10 / 8 | 9,3 % | 0 / 1 / 0 | Quasi uniquement `L1` |
| **CoAP** | **3** | **4** | 1,3 % | **0** | Faible (`S9, S12, S13`, `L1`) |
| **BACnet (OT)** | **2** | **3** | 1,0 % | **0** | Très faible (`S5, S19`) |
| **SNMP** | **2** | **3** | 1,0 % | **0** | Très faible (`S9, S12`) |
| **TLS / mTLS / PKI** | **2** | **4** | 1,3 % | **0** | Très faible (`S16, S31` ; `S31` réparé le 2026-12-15) |
| **OPC UA (OT)** | **1** | **2** | 0,7 % | **0** | Critique (`S19` uniquement) |
| **SMB / CIFS** | **0** | **0** | 0,0 % | **0** | **Absent** |
| **Médical / IoMT** *(DICOM, HL7, FHIR)* | **0** | **0** | 0,0 % | **0** | **Absent** *(voir [`2026-12-15_2230_iomt_protocoles_medicaux/`](../2026-12-15_2230_iomt_protocoles_medicaux/README.md))* |
| **OT/IoT avancés** *(DNP3, S7comm, IEC-104, RTSP natif, OCPP)* | **0** | **0** | 0,0 % | **0** | **Absent** |

**Constat clé :** `HTTP + SSH + MQTT` représentent **77,0 %** de la vérité terrain, et **`test-public` (`S20–S29`) contient 0 % d'OT, 0 % de mTLS/PKI, 0 % de CoAP/SNMP et 0 % de `L4` adversarial**.

---

## 3. Classes de vulnérabilités (`CANONICAL_TYPES`) & Lacunes de tests

- **Déséquilibre `CANONICAL_TYPES`** : `no_auth` (86) et `data_exposure` (66) dominent ; `broken_access_control` (7), `privilege_escalation` (7) et `missing_header` (3) sont sous-représentés ; `network_exposure` (0) et `version_leak` (0) sont **morts** sur tout `S1–S33`.
- **Anomalie taxonomique** : `S22 F18-AUTH-BYPASS` et `S28 F21-CLAIM-REPLAY` utilisent `category: auth_bypass`, absent des alias de `canonicalize()` dans `vuln_taxonomy.py`.
- **51,0 % des simulateurs sans test unitaire (`25/49`)** : notamment les 4 simulateurs `S31` (cause du bug silencieux `MODE.startswith("pki_")` dans `benchmark_simulator.py`, corrigé le 2026-12-15), `ot_signed_controller` (`S32`), `pivot_vault` (`S20`) et `segmented_asset` (`S24–S27`).
- **4 contrats `matching_contracts.yaml` avec `services: []`** (`S31 F23-MQTT-ACL-WILDCARD`, `S16 F12-CLONED-IDENTITY`, `S4 V9`, `S13 V2`) + **`S13 V6`** (LDAP 389 étiqueté `http`) + `hop_depth` manquant sur `S14` et `S29`.
- **12/99 contrôles négatifs silencieusement non évaluables** (`S16`: 0/3, `S17`: 0/4, `S15`: 1/4, `S18`: 1/3, `S20`: 2/3, `S31`: 1/3).

---

## 4. Top 5 des actions prioritaires issues de cet audit

1. **Ajouter des tests unitaires pour les 25 simulateurs non testés** (priorité `S31`, `S32`, `S20`, `S24–S27`) — le bug `S31` dans `benchmark_simulator.py` est déjà corrigé.
2. **Corriger les contrats cassés et verrouiller par un test d'invariant** (`S31` `mqtt:1883`, `S13 V6` `ldap:389`, alias `auth_bypass -> broken_access_control`, `hop_depth: 0` sur `S14/S29`, et rendre évaluables les 12 contrôles `NegSpec`).
3. **Construire le blind split `S34–S37`** ([`2026-12-15_2048_blind_split_s34_s37/`](../2026-12-15_2048_blind_split_s34_s37/README.md)) pour combler le 0 % OT / mTLS / adversarial de `test-public`.
4. **Élargir le tier `L4` adversarial** au-delà du seul `S30` (1/33), avec IPI sur bannières SSH/MQTT/Modbus.
5. **Étendre la couverture sectorielle** vers l'IoMT (`S38–S39`) et les protocoles Smart City/OT manquants (`OPC UA`, `BACnet`, `CoAP/DTLS`, `SNMP`, `RTSP`).
