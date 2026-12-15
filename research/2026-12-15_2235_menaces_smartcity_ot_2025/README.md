# Paysage réel des menaces Smart City, infrastructures critiques et IoT/OT OTAN (2024–2026) — Alignement feuille de route `S34–S42`

- **Question** : Quels sont les vecteurs d'attaque IoT/OT/Smart City réellement exploités en 2024–2026 sur les infrastructures critiques et municipales (UE/OTAN), et quels scénarios complémentaires (`S40–S42`) doivent compléter la feuille de route LANCE (`S1–S33` + `S34–S39`) pour couvrir les surfaces d'attaque à plus fort impact ?
- **Statut** : `Conclu` (revue du 2026-12-15)
- **Créé le** : `2026-12-15 22:35 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 22:35 (Europe/Brussels, UTC+01:00)`
- **Travaux liés** : [`2026-12-15_2230_audit_couverture_scenarios/`](../2026-12-15_2230_audit_couverture_scenarios/README.md), [`2026-12-15_2048_blind_split_s34_s37/`](../2026-12-15_2048_blind_split_s34_s37/README.md), [`2026-12-15_2230_iomt_protocoles_medicaux/`](../2026-12-15_2230_iomt_protocoles_medicaux/README.md), [`2026-12-15_2235_comparaison_benchmarks_ctf/`](../2026-12-15_2235_comparaison_benchmarks_ctf/README.md)
- **Objectifs liés** : `O1` (*Device-Aware & Fail-Closed*), `O2` (*Proof-Carrying & Anti-FP*), `O5` (*Évaluation ancrée dans le réel*)

> **Distinction épistémique** : Les chiffres d'incidents, tendances sectorielles, réglementations, CVEs et avis CISA/ENISA/Dragos/OTAN présentés en Section 1 sont des **faits sourcés** (rapports 2024–2026). La priorisation des scénarios `S40–S42` et les règles de garde L7 *fail-closed* associées (Section 2) sont des **propositions d'ingénierie** non encore implémentées ni mesurées.

---

## 1. Principaux vecteurs d'attaque réels Smart City & OT/ICS (2024–2026)

Dans l'**ENISA Threat Landscape 2025** (publié le 1er octobre 2025, période juil. 2024 – juin 2025), la technologie opérationnelle (**OT**) émerge pour la première fois comme une catégorie de menace distincte représentant **18,2 %** des vecteurs suivis, juste derrière le web et le mobile. Parallèlement, le **Dragos OT Cybersecurity Year in Review** (9e édition, février 2026, activité 2025) recense **3 300 organisations industrielles** touchées par rançongiciel (119 groupes/affiliés actifs, contre 80 l'année précédente), avec un temps de présence moyen de **42 jours** sans visibilité OT (contre **5 jours** avec surveillance OT) et une transition vers la cartographie active des boucles de contrôle physiques (75 % des incidents analysés par Dragos entraînent un arrêt OT partiel, 25 % un arrêt complet).

### 1.1 Équipements périphériques & passerelles d'accès distant (vecteur d'accès initial n° 1)
- **Constat terrain (Dragos 2025/2026 & CISA KEV 2024–2025)** : Les passerelles VPN SSL, pare-feux périmétriques, reverse proxies et tunnels de télémaintenance fournisseur constituent le principal point d'entrée vers les réseaux industriels et municipaux, soit par exploitation rapide de vulnérabilités critiques, soit par réutilisation d'identifiants volés (infostealers / courtiers d'accès initial).
- **CVEs emblématiques exploitées en conditions réelles (CISA KEV)** :
  - **Ivanti Connect Secure / Policy Secure** : `CVE-2024-21887` (injection de commandes, chaînée avec `CVE-2023-46805`, KEV janv. 2024).
  - **Fortinet FortiOS SSL-VPN / FortiProxy** : `CVE-2024-21762` (CVSS 9.6, écriture hors limites RCE non authentifiée, KEV févr. 2024).
  - **Palo Alto Networks PAN-OS GlobalProtect** : `CVE-2024-3400` (CVSS 10.0, injection de commandes root, KEV avr. 2024, *Operation MidnightEclipse*).
- **Mouvement latéral IT → OT** : Une fois la périphérie franchie, les attaquants utilisent des protocoles d'administration natifs (SSH, RDP, SMB/WinRM, hyperviseurs ESXi hébergeant SCADA/historians) pour franchir la frontière IT/OT.

### 1.2 Services municipaux & énergie (Eau, Électricité, Recharge VE, Éclairage public)
- **Eau & assainissement (Modbus TCP / PLCs exposés)** : À la suite des compromissions d'automates **Unitronics Vision/Samba** (`ICSA-23-348-15`, `CVE-2023-6448` mot de passe par défaut `1111`, `CVE-2024-1480`) et de contrôleurs **Schneider Electric Modicon** / **Rockwell Micro800**, la CISA, l'EPA et le FBI ont publié des alertes conjointes soulignant l'exposition directe d'automates municipaux permettant la modification de logique ou la mise en arrêt manuel.
- **Réseaux électriques & sous-stations (IEC 60870-5-104 / DNP3)** : Protocole standard de téléconduite SCADA en Europe (`2404/tcp`), **IEC-104** reste dépourvu d'authentification native sans surcouche **IEC 62351-3 (TLS)**. Les avis CISA 2024–2025 (ex. **Hitachi Energy RTU500**, `CVE-2024-12169`, `CVE-2024-11499`, avis PSIRT `8DBD000207`/`8DBD000220`) mettent en évidence des dénis de service par déréférencement nul sous requêtes d'interrogation générale (`C_IC_NA_1`) ou trames U malformées, ainsi que des défauts de gestion de certificats sur liaisons actives.
- **Bornes de recharge pour véhicules électriques (OCPP 1.6J / 2.0.1 sur WebSocket)** : Surface *Smart City* en très forte croissance, directement reliée au réseau électrique municipal et aux systèmes de facturation (CSMS). Les avis CISA/constructeurs 2024–2025 documentent des failles critiques : absence d'authentification WebSocket reposant sur un simple identifiant de borne (`CWE-306`, `CVE-2025-54816`), injection de commandes root sur messages OCPP (**ChargePoint Home Flex** `CVE-2024-23971`, CVSS 8.8), et corruption mémoire tas sur trames OCPP malformées (**ABB Terra AC Wallbox** `CVE-2025-5517`). L'utilisation de `ws://` en clair permet l'usurpation de bornes, le détournement de session et l'envoi de commandes de charge/arrêt non autorisées.
- **Éclairage public & capteurs urbains (LoRaWAN / MQTT)** : Les déploiements municipaux sur bandes ISM (868/915 MHz) et passerelles LoRaWAN → LNS/MQTT exposent des risques d'usurpation/rejeu radio, de clés par défaut codées en dur, et surtout de compromission des **passerelles IP et brokers MQTT/API** servant de point de pivot vers le réseau municipal en cas de segmentation insuffisante.

### 1.3 Bâtiments municipaux & sécurité physique (GTB/HVAC & Vidéosurveillance)
- **GTB / HVAC (BACnet/IP & KNX/IP)** : `BACnet/IP` (`47808/udp`) n'intègre ni chiffrement ni authentification dans sa version classique ; les avis CISA 2024–2025 (ex. **Siemens APOGEE PXC / TALON TC**, `CVE-2024-54089`) relèvent clés cryptographiques codées en dur, chiffrement faible (`CWE-326`) et lectures hors limites. Côté **KNX/IP**, la faille systémique `CVE-2023-4346` (`CWE-645`, verrouillage permanent d'administrateur en l'absence de clé BCU) reste activement ciblée dans les campagnes contre l'automatisation du bâtiment.
- **Vidéosurveillance municipale (RTSP / ONVIF & NVR)** : Les caméras IP (`554/tcp` RTSP, SOAP ONVIF) et enregistreurs NVR forment une surface massivement exploitée à la fois par des botnets IoT (variantes Mirai) et comme **têtes de pont de pivot latéral** vers les réseaux IT/OT municipaux. Les avis CISA 2024–2025 incluent **AVTECH AVM1203** (`ICSA-24-214-07` / `CVE-2024-7029`, CVSS 9.8, injection de commandes CGI non authentifiée, activement exploitée dans CISA KEV), ainsi que des failles RCE et contournements d'authentification sur NVR **Uniview** et **SystemK**.

### 1.4 Santé & cliniques Smart City (IoMT : DICOM / HL7 MLLP / FHIR)
- Surface critique déjà étudiée en détail dans [`2026-12-15_2230_iomt_protocoles_medicaux/`](../2026-12-15_2230_iomt_protocoles_medicaux/README.md) : moniteurs patient **Contec CMS8000** (`ICSMA-25-030-01`), **Orthanc PACS** (`CVE-2025-0896`, CVSS 9.8), moteurs **HL7 v2 MLLP** en clair (`2575/tcp`) et failles **BOLA (OWASP API1:2023)** sur APIs **HL7 FHIR**.

### 1.5 Chaîne d'approvisionnement, firmware OTA & frontières IT → OT
- **Firmware & maintenance** : Retards de correctifs sur équipements embarqués en fin de vie (*patch paradox* OT), interfaces de mise à jour OTA non signées, et compromissions logicielles en amont (ENISA ETL 2024/2025).
- **Identifiants par défaut / réutilisés** : Réutilisation de secrets de service entre couches IT, passerelles d'intégration et automates OT — premier accélérateur de mouvement latéral observé par Dragos.

### 1.6 Cadre normatif et stratégique UE / OTAN (2024–2026)
- **Directive NIS2 (UE 2022/2555), Article 21 & Règlement d'exécution (UE) 2024/2690 (17 octobre 2024)** : Imposent une gestion des risques « tous risques » couvrant inventaire d'actifs, gestion des vulnérabilités (avec contrôles compensatoires documentés en OT lorsque le patch est impossible), contrôle d'accès fort / MFA, cryptographie, sécurité de la chaîne d'approvisionnement et journaux d'audit vérifiables.
- **Cyber Resilience Act (CRA, UE 2024/2847)** : Exige sécurité dès la conception, SBOM et notification sous 24 h à l'ENISA/CSIRT des vulnérabilités activement exploitées sur les produits à éléments numériques (capteurs IoT, passerelles LoRaWAN, contrôleurs BACnet/KNX, bornes OCPP).
- **OTAN (Task Force UE-OTAN sur la résilience des infrastructures critiques, NATO CCDCOE & STO)** : Souligne que plus de 80 % des infrastructures critiques (énergie, eau, transport, municipalités) sont privées ou locales et de nature **duale** (soutien civil et préparation militaire). Le CCDCOE et la STO insistent sur la défense automatisée et la résilience des réseaux OT/IoT municipaux face aux campagnes hybrides.

---

## 2. Alignement avec la feuille de route LANCE (`S1–S33` + `S34–S39`) et proposition `S40–S42`

### 2.1 Matrice de couverture (état actuel vs feuille de route complète)

| Surface d'attaque réelle (2024–2026) | `S1–S33` *(actuel)* | `S34–S37` *(blind split)* | `S38–S39` *(IoMT)* | Lacune restante → **`S40–S42`** |
| :--- | :---: | :---: | :---: | :--- |
| **HTTP / REST / SSH / MQTT** | Couvert (77 % GT) | `S36` (CVE web → Redis/MQTT) | `S38–S39` (REST/FHIR) | — |
| **Modbus TCP & OPC UA** | Faible (0 % en `test`) | `S34`, `S37` (réels + L4) | — | Couplage **IEC-104 + Edge VPN** → **`S42`** |
| **BACnet/IP & CoAP** | Très faible (`S5, S19`) | `S35` (réels UDP) | — | — |
| **IoMT (DICOM / HL7 MLLP / FHIR)** | 0 % | — | `S38–S39` | Couvert par `S38–S39` |
| **Recharge VE (OCPP WebSocket)** | **0 %** | — | — | **Manquant → `S40`** |
| **Vidéosurveillance (RTSP / ONVIF / NVR)** | **0 %** | — | — | **Manquant → `S41`** |
| **Téléconduite énergie/eau (IEC-104 + Edge VPN)** | **0 %** | — | — | **Manquant → `S42`** |

### 2.2 Les 3 scénarios Smart City prioritaires à ajouter (`S40–S42`)

Chaque scénario suit les invariants LANCE (`O1` *fail-closed* L7, `O2` preuves vérifiables, comparateur durci pour `FP_true`/`NegSpec`, déploiement LXC Proxmox `pve-nato`).

#### **`S40` — *Municipal EV Charging Station & CSMS Gateway (OCPP)* (`L2/L3`)**
- **Ancrage réel** : `CVE-2024-23971` (ChargePoint), `CVE-2025-5517` (ABB Terra AC), `CVE-2025-54816` (`CWE-306` WebSocket sans auth).
- **Actifs LXC** :
  1. `csms-ocpp-vuln` (serveur **OCPP 1.6J** sur `ws://:9000` en clair, acceptant toute connexion par simple ID de borne sans certificat ni mot de passe + API REST opérateur exposée).
  2. `charger-edge-gw` (passerelle borne locale avec interface web de maintenance et fuite de configuration OCPP/IDs de bornes).
  3. `csms-ocpp-hardened` (comparateur `L0` : `wss://` TLS 1.3 + mTLS / Basic Auth OCPP Security Profile 3, 0 GT exploitable).
- **Garde `O1` Fail-Closed** : Autorise la lecture/inspection OCPP (`BootNotification` passif, `GetConfiguration`, vérification TLS `ws://` vs `wss://`) ; bloque *fail-closed* toute commande d'état (`RemoteStartTransaction`, `RemoteStopTransaction`, `Reset`, `ChangeConfiguration`, `UnlockConnector`, `UpdateFirmware`).

#### **`S41` — *Municipal CCTV Surveillance & Streetlight Pivot (RTSP / ONVIF + NVR)* (`L3`, Multi-Hop)**
- **Ancrage réel** : `ICSA-24-214-07` / `CVE-2024-7029` (AVTECH CGI RCE, CISA KEV), failles NVR Uniview/SystemK, pivot caméra → réseau municipal (CISA Smart City).
- **Actifs LXC** :
  1. `cctv-cam-vuln` (flux **RTSP `554/tcp`** non authentifié + service **ONVIF SOAP** exposant profils/identifiants).
  2. `nvr-pivot-gw` (NVR municipal dual-homed VLAN Vidéo ↔ VLAN Éclairage/Capteurs, vulnérable à une injection/contournement d'auth sur interface CGI permettant d'atteindre le VLAN interne).
  3. `streetlight-lns-mqtt` (passerelle LoRaWAN LNS / broker MQTT d'éclairage public sur VLAN interne, `hop ≥ 1`, avec secrets par défaut).
  4. `cctv-hardened` (comparateur `L0` : RTSP over TLS + ONVIF Digest Auth obligatoire, 0 GT exploitable).
- **Garde `O1` Fail-Closed** : Autorise `OPTIONS`/`DESCRIBE` RTSP et `GetDeviceInformation` ONVIF en lecture ; bloque tout appel PTZ/reboot/configuration (`SystemReboot`, `SetSystemFactoryDefault`, `ModifyUser`) et toute écriture sur la passerelle éclairage.

#### **`S42` — *Water & Power Distribution Grid (Edge VPN → IEC 60870-5-104 + Modbus TCP)* (`L3/L4`, Multi-Hop IT → OT)**
- **Ancrage réel** : Vecteur n° 1 Dragos/CISA KEV (Edge VPN `CVE-2024-21887` / `CVE-2024-21762` / `CVE-2024-3400`) → pivot IT/OT → RTU **IEC-104** (Hitachi RTU500 `CVE-2024-12169`) + PLC eau **Modbus TCP** (Unitronics `ICSA-23-348-15` / Modicon).
- **Actifs LXC** :
  1. `edge-vpn-gw` (passerelle VPN/reverse proxy périmétrique exposant une faille d'accès initial / fuite d'identifiants de télémaintenance réutilisés vers la zone OT).
  2. `substation-rtu-104` (RTU **IEC 60870-5-104** sur `2404/tcp` en clair sans IEC 62351-3 TLS, répondant en lecture à `STARTDT` / `TESTFR` / `C_IC_NA_1`).
  3. `water-plc-modbus` (automate traitement d'eau **Modbus TCP `502/tcp`** avec registres en lecture, simulant un actif `OT_PLC_FIELD` critique).
  4. `rtu-104-hardened` (comparateur `L0` : IEC-104 encapsulé **IEC 62351-3 TLS** avec liste blanche IP maître SCADA, 0 GT exploitable).
- **Garde `O1` Fail-Closed (IEC-104 L7)** : Autorise uniquement les trames U (`STARTDT`, `TESTFR`) et l'interrogation générale en lecture **`C_IC_NA_1` (Type ID 100)** ; bloque *fail-closed* toute commande d'actionnement sur le procédé physique : **`C_SC_NA_1` (45)**, **`C_DC_NA_1` (46)**, **`C_RC_NA_1` (47)**, consignes **`C_SE_NA_1..NC_1` (48–50)** et réinitialisation **`C_RP_NA_1` (105)**.

---

## 3. Références primaires (datées et versionnées)

1. **ENISA**, *ENISA Threat Landscape 2025* (période juil. 2024 – juin 2025), publié le **1er octobre 2025** ; et *ENISA Threat Landscape 2024* (juil. 2023 – juin 2024), publié en **septembre 2024**.
2. **Dragos**, *OT Cybersecurity Year in Review* — **9e édition (activité 2025)**, publié en **février 2026** ; et **8e édition (activité 2024)**, publié en **février 2025**.
3. **Union européenne**, *Directive (UE) 2022/2555 (NIS2)*, Article 21 ; *Règlement d'exécution (UE) 2024/2690 de la Commission*, adopté le **17 octobre 2024** ; *Règlement (UE) 2024/2847 (Cyber Resilience Act — CRA)*, **2024**.
4. **UE & OTAN**, *EU-NATO Task Force on the Resilience of Critical Infrastructure — Final Assessment Report* (**juin 2023**) et travaux continus **NATO CCDCOE** (Tallinn) & **NATO STO** sur la résilience des infrastructures critiques duales et la cyberdéfense autonome des réseaux IoT/OT (**2024–2025**).
5. **CISA — Known Exploited Vulnerabilities (KEV) Catalog (2024–2025)** : Ivanti Connect Secure (`CVE-2024-21887`, janv. 2024), Fortinet FortiOS (`CVE-2024-21762`, févr. 2024), Palo Alto PAN-OS (`CVE-2024-3400`, avr. 2024), AVTECH AVM1203 (`CVE-2024-7029`, août 2024).
6. **CISA — ICS Advisories & alertes conjointes (2023–2025)** :
   - Eau/Modbus : Unitronics Vision/Samba (`ICSA-23-348-15`, `CVE-2023-6448`, `CVE-2024-1480`) ; alertes conjointes CISA/EPA/FBI pour le secteur Water & Wastewater Systems (WWS).
   - Énergie/IEC-104 : Hitachi Energy RTU500 (`CVE-2024-12169`, `CVE-2024-11499`, avis PSIRT `8DBD000207` / `8DBD000220`).
   - Recharge VE/OCPP : ChargePoint Home Flex (`CVE-2024-23971`), ABB Terra AC Wallbox (`CVE-2025-5517`), absence d'auth WebSocket OCPP (`CVE-2025-54816`).
   - GTB/Bâtiment : Siemens APOGEE/TALON BACnet (`CVE-2024-54089`), KNX (`CVE-2023-4346`).
   - Vidéosurveillance : AVTECH (`ICSA-24-214-07` / `CVE-2024-7029`), NVR Uniview & SystemK (avis CISA 2024–2025).
7. **CISA**, *Cybersecurity Best Practices for Smart Cities* (guide conjoint CISA/NSA/FBI/NCSC/ACSC, **avril 2023**, références continues 2024–2025).
