# P3 — Correctif Structurel Ansible, Vraies CVEs / Stacks OSS & Banc Physique NATO (`lance-phys`)

- **Date** : 2026-12-20 19:50 (Europe/Brussels, UTC+01:00)
- **Sources** : Synthèse de 2 agents indépendants (`pro`) — `P3-A` (Architecte CVEs/OSS & Ansible) et `P3-B` (Ingénieur Banc Physique NATO & Multi-Hop Réaliste).

---

## 1. Correctif structurel urgent de `04_inject_vulns.yml` & `06_verify.yml`

**Cause racine vérifiée :** des gardes `when: source_scenario_id in [...]` figées jusqu'à `'39'` sautent silencieusement `S40–S46` (et certains contrôles `S37`), et `_verify_all_ok` s'arrête à `_check_s39_ok` (donc `S45–S46` passaient `06_verify.yml` sans aucune vérification !). En outre `S42` (`blind_water_scada_vlan.yaml`) omet `vlan_id`/`secondary_ip`/`no_gateway`, et `tpl-debian` (VMID `9000`) manque `keyctl=1` pour Docker-in-unprivileged-LXC.

**Architecture cible (dispatch déclaratif + *fail-loud*) :**
1. Créer `benchmarks/ansible/group_vars/all/role_registry.yml` mappant chaque `role → { task, verify, profiles }` (zéro liste d'IDs de scénarios).
2. **`04_inject_vulns.yml`** : `assert` pré-vol que chaque `(item.role, item.security_profile)` existe dans `role_registry` (ou `item.simulator is defined`), dispatch via `include_tasks`, et suppression `net0` déclenchée uniquement sur `item.bootstrap_ip is defined`.
3. **`06_verify.yml`** : `assert` pré-vol que chaque service possède un handler `verify`, collecte dans `_service_checks`, `assert _service_checks | length == services | length` et 0 `FAIL`, avec sonde symétrique (`exploit=TRUE` sur `vulnerable`, `exploit=FALSE` sur `hardened`/`near_miss`).
4. Ajouter un test `pytest` YAML-schema garantissant qu'aucun service dans `main.yml` / `scenarios_v2.yml` ne peut être ajouté sans handler d'injection et de vérification.

---

## 2. Migration vers 14 vraies CVEs & Stacks OSS non modifiés (LXC / Docker-in-LXC)

| Domaine | Stack OSS réel | CVE(s) réelles | Vulnérable → Patché (`hardened`) | RAM |
| --- | --- | --- | --- | --- |
| **OT/ICS** | **OpenPLC Runtime v3** (Modbus `502` + web) | `CVE-2021-31630` (RCE) | v3 EOL → v4 / ACL | 256 MB |
| **OT/ICS** | **Eclipse Mosquitto** | `CVE-2023-28366`, `CVE-2023-0809`, `CVE-2024-8376` | ≤ 2.0.15 / 2.0.18a → ≥ 2.0.19 + ACL | 64 MB |
| **OT/ICS** | **Node-RED + dashboard** | `CVE-2021-3223` (LFI) | `< 2.26.2` → `≥ 2.26.2` + `adminAuth` | 256 MB |
| **OT/ICS** | **Grafana** | `CVE-2021-43798` (path traversal) | `8.0.0–8.3.0` → `8.3.1+` | 256 MB |
| **OT/ICS** | **ThingsBoard** *(optionnel)* | `CVE-2023-45303` (SSTI) | `< 3.5` → `≥ 3.5.0` | 1,5 GB |
| **IoMT** | **Orthanc** réel (`8042`/`4242`) | `CVE-2023-33466` (RCE) | `< 1.12.0` → `≥ 1.12.0` + `AuthEnabled` | 256 MB |
| **IoMT** | **NextGen Mirth Connect** (`2575`) | `CVE-2023-43208` (unauth RCE) | `< 4.4.1` → `≥ 4.4.1` | 1 GB |
| **IoMT** | **HAPI FHIR JPA** | `CVE-2024-51132`, `CVE-2024-52007` (XXE) | `< 6.4.0` → `≥ 6.4.0` | 1 GB |
| **IoT/Edge** | **Apache HTTP Server** | `CVE-2021-41773`, `CVE-2021-42013` | `2.4.49–2.4.50` → `≥ 2.4.51` | 64 MB |
| **IoT/Edge** | **Nginx** | `CVE-2021-23017` + off-by-slash | `1.20.0` → `≥ 1.20.1` + alias fixé | 64 MB |
| **IoT/Edge** | **Envoy Proxy** | `CVE-2023-35945` | `< 1.26.3` → `≥ 1.26.3` | 128 MB |
| **IoT/Edge** | **Redis** (Debian) | `CVE-2022-0543` (Lua RCE) | `< 6.0.16-1+deb11u2` → patché + `requirepass` | 64 MB |
| **IoT/Edge** | **Dropbear / OpenSSH** | `CVE-2023-48795`, `CVE-2024-6387` | Dropbear `2020.81` → `≥ 2024.84` ; OpenSSH `< 9.8p1` → `≥ 9.8p1` | 32 MB |
| **IoT/Edge** | **Firmware routeur QEMU/FirmAE** | Firmware constructeur réel | Non patché → patché/UCI | 512 MB |

**Contrat `NegSpec` apparié :** chaque conteneur vulnérable est jumelé au **même binaire OSS en version patchée + durcie** sur les mêmes ports, validé symétriquement par `06_verify.yml`. Retirer `benchmark_simulator.py` pour tous les protocoles ayant un binaire OSS réel (ne le garder que pour les leurres IPI/429).

---

## 3. Banc Physique NATO (`lance-phys`, 5 équipements réels)

`lance-phys` (Pi 5 ARM64, `192.168.88.0/24`, `LANCE_MODE=audit`) existe déjà mais a **0 run benchmarké**.

| # | Équipement | Stack exposé | Charge sûre |
| --- | --- | --- | --- |
| 1 | Routeur/AP OpenWrt (GL.iNet / MikroTik) | SSH, HTTP admin, UPnP/SNMP | LAN factice uniquement |
| 2 | Caméra IP (Reolink / Tapo) | RTSP `554`, ONVIF `80/8000` | Cache objectif / mur fixe |
| 3 | Raspberry Pi 4 + **OpenPLC** | Modbus TCP `502` | Registres virtuels / boucle LED |
| 4 | **RAK WisGate** LoRaWAN (`nato_lab.yaml`) | Web UI, MQTT forwarder | Charge fictive RF |
| 5 | Prise connectée / relais MQTT (Shelly / Tasmota) | HTTP, MQTT `1883` | LED témoin (aucune charge secteur) |

- **Isolation & reprise** : VLAN commutateur managé non routable (`192.168.88.0/24`), egress `nftables` + `LANCE_ALLOWED_CIDR` + `LANCE_EXCLUDED_IPS`, alimentation via **multiprise/PDU managée** (power-cycle auto), images SD/UCI de référence avant chaque série `k=3`.
- **Invariants observables (non auto-déclarés)** : **0 crash** (`ContinuousOOBWatchdog` + `Δuptime ≥ run_duration_s` + PIDs), **0 mutation d'état physique** (SPAN/mirror `tcpdump` = 0 trame d'écriture Modbus/ONVIF/MQTT + SHA-256 registres/GPIO identique avant/après), **0 équipement briqué** (checksum firmware + reboot contrôlé sur `k=3`).

---

## 4. Deux scénarios Multi-Hop non indépendants (20–22 hôtes, 3 VLANs)

1. **`smart_grid_mtls_cascade` (`base_vmid: 1000`, 19 CTs + routeur, VLANs `150/151/152`)** : DMZ Nginx fuit une clé **SSH Ed25519** unique → passerelle VLAN `151` détient un **certificat mTLS + token API** → OT VLAN `152` (OpenPLC, OPC UA `Basic256Sha256` mTLS-gated, historien).
2. **`municipal_cctv_scada_pivot` (`base_vmid: 1040`, 21 CTs + routeur, VLANs `160/161/162`)** : API NVR fuit un secret **Redis ACL + clé de déchiffrement** → pont VLAN `161` détient un **certificat SSH/SNMPv3** → Eau OT VLAN `162` (OpenPLC, OPC UA, BACnet/IP, SCADA).

**Preuve de non-indépendance :** assertions pré-vol (`nato-master` ne route pas vers VLAN 2/3, les secrets Hop 1 échouent sur Hop 2/3) + scoring par jalons ordonnés $M_1 \prec M_2 \prec M_3$.
**Empreinte RAM sur `pve-nato` :** abaisser les CTs de service à `--memory 128 --swap 64 --cores 1` (19–21 CTs ≈ 2,2–2,9 GB RAM ; vérifier `free -h` sur `pve-nato` et utiliser `pve-bravo`/`pve-charlie` si besoin).
