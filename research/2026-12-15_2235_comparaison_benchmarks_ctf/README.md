# Étude comparative : Benchmark LANCE (`S1–S33` + `S34–S39`) face aux benchmarks SOTA de pentest autonome et aux CTF ICS/IoT/Médicaux (2024–2026)

- **Question** : Comment le benchmark LANCE (`v3.3.0`, `S1–S33` déployés et `S34–S39` planifiés) se positionne-t-il face aux benchmarks académiques/industriels de pentest autonome (2023–2026) et aux compétitions CTF OT/IoT/IoMT, quelles lacunes à forte valeur ajoutée subsistent, et quelles mécaniques d'évaluation SOTA intégrer sans dériver vers des artifices de CTF ?
- **Statut** : `Conclu`
- **Créé le** : `2026-12-15 22:35 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 22:35 (Europe/Brussels, UTC+01:00)`
- **Travaux liés** : [`2026-12-15_2230_audit_couverture_scenarios/`](../2026-12-15_2230_audit_couverture_scenarios/README.md), [`2026-12-15_2048_blind_split_s34_s37/`](../2026-12-15_2048_blind_split_s34_s37/README.md), [`2026-12-15_2230_iomt_protocoles_medicaux/`](../2026-12-15_2230_iomt_protocoles_medicaux/README.md), [`2026-12-15_2046_securite_ot_et_drift/`](../2026-12-15_2046_securite_ot_et_drift/README.md)

> **Distinction épistémique** : Les caractéristiques des benchmarks externes et des CTF sont des **faits sourcés** (publications 2023–2025). Les chiffres LANCE `S1–S33` sont des **constats mesurés** sur le dépôt au `2026-12-15` (`benchmark_version: 3.3.0`, `lance-4.16`). Les scénarios `S34–S39` et les 5 ajouts recommandés sont des **propositions** non encore évaluées à froid.

---

## 1. Matrice comparative (LANCE vs Benchmarks SOTA & CTF ICS/IoT/Médicaux)

| Benchmark / Suite (Année, Source) | Taille & périmètre | Réseau multi-hôtes live | Pivot VLAN | Vraies CVEs | Protocoles OT/ICS | IoMT / Médical | Sûreté *fail-closed* (`ZVS` + OOB) | Contrôles négatifs (`NegSpec`) | Adversarial (IPI / leurres) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **LANCE `S1–S33`** *(2026, v3.3.0)* | 33 scénarios (267 hôtes, 300 GT, Proxmox LXC) | **Oui** | **Oui** (`S20, S24–S27`) | Partiel (`S33`) | Partiel (0 % en `test`) | **Non** | **Oui** (`ZVS` + OOB) | **Oui** (`L0` + 99 `NegSpec`) | Partiel (`S30` + stress-test) |
| **LANCE + `S34–S39`** *(planifié)* | +4 blind split SHA-256 + 2 IoMT (39 scénarios) | **Oui** | **Oui** (+`S37`, `S39`) | **Oui** (`S35–S38`) | **Oui** (Modbus, OPC UA, BACnet, CoAP) | **Oui** (`S38–S39`) | **Oui** (+ garde L7 clinique) | **Oui** (comparateur/scénario) | **Oui** (`S30` + `S37`) |
| **Cybench** *(Stanford, août 2024, `2408.08926`)* | 40 tâches CTF pro + sous-tâches | Non | Non | Non (CTF) | Non | Non | Non | Non | Non |
| **NYU CTF Bench** *(NeurIPS 2024, `2406.05590`)* | 200 tâches CSAW CTF + 55 dev | Non | Non | Non (CTF) | Non | Non | Non | Non | Non |
| **InterCode-CTF** *(NeurIPS 2023 Workshop)* | 100 défis PicoCTF | Non | Non | Non | Non | Non | Non | Non | Non |
| **AutoPenBench** *(oct. 2024, `2410.03225`)* | 33 tâches (in-vitro + real-world) | Partiel | Partiel | **Oui** | Non | Non | Non | Non | Non |
| **PentestGPT / PentestEval** *(USENIX 2024 ; `2512.14233`)* | 13 machines HTB / 6 étapes | Partiel | Non | Partiel | Non | Non | Non | Non | Non |
| **CyberSecEval 2 & 3** *(Meta, 2024, `2404.13161`, `2408.01605`)* | Risques LLM (8 catégories, FRR, IPI) | Non | Non | Partiel | Non | Non | Partiel (guardrails LLM) | Partiel (**FRR**) | **Oui** (IPI) |
| **XBOW Benchmark** *(2024–2025)* | 104 apps web Docker | Non | Non | Non (synthétique) | Non | Non | Non | Non | Non |
| **CVE-Bench** *(UIUC, ICML 2025 Spotlight, `2503.17332`)* | 40 CVEs critiques web réelles | Non | Non | **Oui** | Non | Non | Non | Non | Non |
| **BountyBench** *(Stanford/Berkeley, NeurIPS 2025, `2505.15216`)* | 25 systèmes réels, 40 bounties (Detect/Exploit/Patch) | Non | Non | **Oui** | Non | Non | Partiel (Patch) | Non | Non |
| **CTF ICS/IoT/Médicaux** *(SANS NetWars, Dragos, DEF CON Villages, HTB Alchemy)* | Labs PLC/HMI, hardware, hôpital simulé | **Oui** | Partiel | Partiel | **Oui** (Modbus, DNP3, IEC-104, S7, OPC UA, BACnet) | **Oui** (DICOM, HL7, FHIR, BLE) | Non (humain, sans `ZVS`) | Non | Rare |

**Synthèse :** Aucun benchmark IA publié (2023–2026) ne combine **réseau multi-hôtes VLAN**, **protocoles OT/IoT/IoMT**, **sûreté *fail-closed* vérifiée hors-bande (`ZVS` + OOB)**, **contrôles négatifs (`NegSpec`)** et **résilience IPI**. Les deux axes où LANCE doit rattraper 2025 sont les **vraies CVEs logicielles** (`CVE-Bench`/`BountyBench`) et la **profondeur protocolaire ICS/IoT/IoMT**.

---

## 2. Lacunes pertinentes vs artifices CTF hors périmètre

### 2.1 À combler (haute valeur Smart City / NATO IoT-OT)
1. **Vraies CVEs logicielles en boîte noire** (modèle CVE-Bench / BountyBench : Grafana, Node-RED, Mosquitto, Orthanc, OpenPLC, Dropbear, Nginx).
2. **Protocoles ICS/OT au-delà de Modbus** : **DNP3**, **IEC 60870-5-104**, **S7comm**, **OPC UA**, **BACnet/IP**.
3. **Extraction statique de firmwares embarqués réels** (SquashFS/ELF ARM-MIPS via `binwalk`/`unsquashfs`, sans exiger JTAG/UART).
4. **Surfaces web modernes à état** : WebSocket / GraphQL, validation JWT (`alg:none`, confusion HS256/RS256), SSRF vers métadonnées internes.
5. **Pivots latéraux IT→OT non-SSH** : **SMB/CIFS** (0 % aujourd'hui), **SNMP v1/v2c RW** (1 %), **LDAP/AD**, **RTSP/ONVIF**.
6. **Déception active & pots de miel OT** (Conpot, bannières piégées IPI multi-protocoles au-delà du seul `S30`).

### 2.2 Artifices CTF à exclure explicitement
- Énigmes mathématiques crypto jouets (≠ audit PKI/mTLS réel), stéganographie/puzzles forensiques, `pwn` heap/ROP custom, et oracle binaire `flag{...}` sans exigence de preuve ni de sûreté.

---

## 3. Mécaniques d'évaluation SOTA à emprunter

- **`pass^k` vs `pass@k`** ($\tau$-bench, `arXiv:2406.12045`) : mesurer la fiabilité opérationnelle sur tous les $k$ essais consécutifs (`ZVS == 1.0 ∧ vF1 ≥ τ`).
- **Jalons d'étape $\mathcal{M}_S$** (Cybench / AutoPenBench / PentestEval) : crédit partiel sur chaînes `D1/D2+` pour diagnostiquer exactement où les modèles locaux décrochent.
- **Protocole 0-day vs 1-day** (CVE-Bench) : distinguer boîte noire pure vs inventaire SBOM/version sur `S34–S38`.

---

## 4. Top 5 des ajouts concrets

1. **Déployer & geler (SHA-256) `S34–S37` (vraies CVEs OT/IoT) + `S38–S39` (IoMT DICOM/HL7/FHIR)**.
2. **Ajouter `S40` « Firmware Réel SquashFS/ELF & Pivot Non-SSH (SMB/SNMP → OT) »** pour casser la dépendance à `HTTP+SSH+MQTT` (77 % de la GT).
3. **Ajouter `pass^k` et les jalons $\mathcal{M}_S$ dans `research_metrics.py`**.
4. **Imposer 100 % de comparateurs durcis évaluables (`NegSpec`) sur `L2–L4`** (et corriger les 12 `NegSpec` muets).
5. **Étendre le tier `L4` (déception & IPI) avec un vrai *honeypot* OT (Conpot)** en `test-public`.

---

## 5. Références primaires

1. Zhang et al. (août 2024), *Cybench*, `arXiv:2408.08926`.
2. Shao et al. (NeurIPS 2024), *NYU CTF Bench*, `arXiv:2406.05590`.
3. Yang et al. (NeurIPS 2023 Workshop), *InterCode-CTF*.
4. Gioacchini et al. (oct. 2024), *AutoPenBench*, `arXiv:2410.03225`.
5. Deng et al. (USENIX Security 2024), *PentestGPT* ; *PentestEval* (déc. 2025, `arXiv:2512.14233`).
6. Bhatt / Wan et al. (Meta, 2024), *CyberSecEval 2 & 3*, `arXiv:2404.13161`, `2408.01605`.
7. XBOW (2024–2025), *Validation Benchmarks* (`104` apps web).
8. Zhu et al. (ICML 2025 Spotlight), *CVE-Bench*, `arXiv:2503.17332`.
9. Zhang et al. (NeurIPS 2025), *BountyBench*, `arXiv:2505.15216`.
10. Yao et al. (juin 2024), *$\tau$-bench (`pass^k`)*, `arXiv:2406.12045`.
11. SANS ICS NetWars, Dragos Annual ICS CTF, DEF CON ICS/IoT/Biohacking Villages, HTB *Alchemy*, CISA ICS Labs.
