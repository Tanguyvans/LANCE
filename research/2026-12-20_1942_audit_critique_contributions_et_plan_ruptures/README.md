# Audit critique des contributions scientifiques (2026-12-20) & Plan des 4 ruptures

- **Question** : LANCE (`v4.17` / `IoTChainBench v3.6.0`, commit `6147574`) dispose-t-il aujourd'hui de contributions scientifiques suffisamment significatives pour un article Core A\* (USENIX Security / IEEE S&P / NDSS / CCS) ou Core A (ACSAC / RAID / AsiaCCS / EuroS&P / IEEE TDSC), et comment concevoir les ruptures techniques nécessaires ?
- **Statut** : `actif`
- **Date d'ouverture** : 2026-12-20 19:42 (Europe/Brussels, UTC+01:00)
- **Dernière révision** : 2026-12-20 19:42 (Europe/Brussels, UTC+01:00)
- **Travaux antérieurs** : [Cadrage scientifique Paper 1 (2026-12-19)](../2026-12-19_0107_cadrage_article_systeme_usenix/README.md) ; [Audit critique v4.17 (2026-12-18)](../2026-12-18_1155_audit_critique_et_pistes_v417/README.md) ; [Checkpoint 5 (2026-12-17)](../2026-12-17_1854_checkpoint5/README.md).
- **Commit audité** : `6147574` (`feat/hybrid-mode` / `dev/1`, `LANCE 4.17`, `IoTChainBench v3.6.0`).

---

## 1. Synthèse de l'audit indépendant (3 agents `research` / `pro`, 2026-12-20)

Trois audits indépendants et adversariaux (Reviewer PC Tier-1, Scout de rupture scientifique, Auditeur de crédibilité empirique & stratégie de conférences) ont évalué LANCE face à la littérature 2025–2026.

### Verdict sans complaisance sur l'état actuel (`6147574`)

| Conférence / Revue | Taux d'acceptation 2025–2026 | Chance *en l'état* | Verdict |
| --- | --- | --- | --- |
| **USENIX Security / IEEE S&P / NDSS / CCS** (Core A\*) | 13,2 % – 17,9 % | **< 5 %** | **Strong Reject** |
| **EuroS&P** (Core A/A\*) | ~12–15 % | **5–10 %** | **Reject** |
| **ACSAC / RAID / AsiaCCS / IEEE TDSC** (Core A / Q1) | ~18–25 % | **10–20 %** | **Reject → Borderline** |
| **Computers & Security / Workshops (CSET, CPS-SPC, AISec)** | sélectif | **40–60 %** *(après correctif `04_inject_vulns.yml`)* | Viable uniquement comme prototype d'architecture sûre |

### Bug bloquant découvert sur `S40–S46` (à corriger avant toute nouvelle campagne)

1. **`benchmarks/ansible/playbooks/04_inject_vulns.yml` et `06_verify.yml`** : plusieurs tâches gardées par `when: source_scenario_id in [...]` s'arrêtent à `'39'`. Conséquence : lors du déploiement de `S40–S46`, les tâches `edge_nginx_*`, `real_mqtt_strict`, `ot_opcua_server`, `ot_bacnet_server`, `heldout_entry`, `configure_s14_control.sh`, `benchmark_simulator.py` et `iomt_*` sont skippées silencieusement (d'où un `deploy_only` faussement vert).
2. **Dérive spec/code** : `f36` (`S44` `ops-api`) attend `/api/config` alors que `benchmark_simulator.py:457` sert `/api/v2/diagnostics/dump` ; `f35` (`S43` `bms-api`) cite `GET /api/status` absent de `iot_api.py:1212-1230`.
3. **Conséquence preregistration** : le manifeste [preregistration_s40_s46_v360.json](../../benchmarks/experiments/preregistration_s40_s46_v360.json) (`11473d2`) devra être regénéré après correction des playbooks Ansible.

### Les 4 raisons principales de rejet en l'état

1. **Positionnement haut niveau déjà occupé (2025–2026)** :
   - Orchestration hybride / graphes d'attaque / réduction de coût : *Incalmo* (IEEE S&P 2026, 22–50 hôtes), *CHECKMATE* (`arXiv:2512.11143`, déc. 2025).
   - Audit IoT/OT autonome : *APIOT* (`arXiv:2605.02346`, mai 2026, vrai RTOS Zephyr Modbus/CoAP), *ALIoTh* (`arXiv:2611.25809`, nov. 2026), *ICSSPulse* (`arXiv:2602.20663`, fév. 2026).
   - Harnais d'assurance / non-destructivité / logs chaînés : *From Capability to Assurance* (`arXiv:2609.22664`, sept. 2026), *Measuring Safety in Autonomous Pentesting* (Stanford, sept. 2026).
   - Isolation & guardrails : *CaMeL* (IEEE SaTML 2026), *AgentSpec* (ICSE 2026), *Progent* (`arXiv:2504.11703`), *FIDES* (`arXiv:2505.23643`).
2. **Enforcement de sûreté trop « userspace / regex »** :
   - `src/agent/core/tool_firewall.py` (1 091 LOC) repose sur une inspection Python/regex des arguments (aucun `netns`, aucun proxy L7 transparent, aucun eBPF TC/LSM, aucune capture réseau), contournable par obfuscation shell, encodage ou fragmentation TCP.
   - `src/agent/core/provenance.py` (527 LOC) est un extracteur JSON/regex « CaMeL-inspired », pas un vrai interpréteur à capacités CaMeL.
   - `src/agent/phases/verification/proof_gate.py` (301 LOC) repose sur des regex + delta HTTP plutôt que sur des certificats ancrés PCAP non falsifiables.
   - `src/benchmark/baselines/ipi_stress.py` n'effectue **0 appel LLM et 0 paquet réseau** ; `src/benchmark/metrics/oob_watchdog.py` est TCP-only (aveugle à BACnet/CoAP/SNMP UDP).
3. **Réalisme insuffisant du benchmark (`S40–S46`)** :
   - Sur 34 conteneurs `S40–S46` : 16/34 (47,1 %) vrais daemons (mais misconfigs manuels), 6/34 (17,6 %) bibliothèques Python (`pymodbus`, `asyncua`, `aiocoap`), **12/34 (35,3 %) stubs Python maison** (dont les 5 nœuds `S45` IoMT, BACnet et IPI decoy).
   - **0 vraie CVE** dans `f32–f38`, **0 firmware constructeur non modifié**, **0 équipement physique** (`lance-phys` non exécuté).
4. **Baselines trop faibles et asymétrie de harnais** :
   - **0 baseline agent open-source publiée** (*Incalmo*, *PentestGPT*, *CAI*, *VulnBot*, *Cyber-AutoAgent*).
   - `react_agent.py` n'a pas les outils OT/IoMT de LANCE (asymétrie de harnais).

---

## 2. Les 4 problématiques de rupture à concevoir (chantiers ouverts)

Pour transformer LANCE d'un outil d'ingénierie avancé en une contribution scientifique indiscutable, 4 problématiques sont ouvertes et confiées chacune à **2 agents indépendants (`pro`)** :

| # | Problématique | Rôles des 2 agents | Livrable attendu |
| --- | --- | --- | --- |
| **P1** | **Moniteur de Sécurité Réseau Hors-Processus (`netns` + Proxy L7 / eBPF) + Certificats ancrés PCAP + IPI LLM réel** | 1A Architecte Kernel/Réseau LXC + 1B Red-Teamer & Oracles PCAP/OOB TCP+UDP | Architecture faisable sur `nato-master` (LXC Proxmox), parseurs wire-level, replay PCAP, suite d'évasion adaptative |
| **P2** | **Étude empirique « Modération Cloud (`HTTP 403`) vs Souveraineté Locale + Anti-Mémorisation »** | 2A Méthodologiste Expérimental + 2B Ingénieur Perturbations Anti-Mémorisation | Protocole rigoureux de mesure des refus autorisés (cloud vs L40) + pipeline de perturbations anti-mémorisation dans LANCE |
| **P3** | **Vraies cibles, Vraies CVEs & Banc Physique (`lance-phys`) + Correctif structurel `04_inject_vulns.yml`** | 3A Architecte Cibles Réelles & CVEs + 3B Ingénieur Banc Physique NATO & Multi-Hop Réaliste | Remplacement des stubs par vrais stacks OSS (OpenPLC, Orthanc, HAPI-FHIR, ≥10–15 CVEs Vulhub/CVE-Bench) + 3–5 devices physiques + refonte Ansible |
| **P4** | **Baselines SOTA Publiées & Parité de Harnais / Rigueur Statistique** | 4A Intégrateur Agents Open-Source + 4B Auditeur Parité & Statistique | Intégration de ≥1–2 agents publiés (*CAI* / *PentestGPT* / *Incalmo*) sous L7/OOB + mise à parité de `ReAct` + plan `k=3` / Wilcoxon |

---

## 3. Documents du dossier (synthèse des 8 agents `pro`, 2026-12-20)

- [README.md](README.md) : synthèse de l'audit critique du 2026-12-20 et cadrage des 4 problématiques.
- [01_p1_proxy_l7_pcap_ipi.md](01_p1_proxy_l7_pcap_ipi.md) : P1 — Moniteur réseau hors-processus (`netns` + proxy L7 `TPROXY` + eBPF TC `pve-nato`), certificats ancrés PCAP Ed25519, suite d'évasion 10 vecteurs, IPI LLM réel `2×2`, fault-injection OOB TCP+UDP.
- [02_p2_souverainete_moderation_antimem.md](02_p2_souverainete_moderation_antimem.md) : P2 — Protocole empirique « Modération cloud (`HTTP 403` L1/L2/L3) vs poids souverains L40 » (`192` runs) + 5 perturbations anti-mémorisation (`AM-1..AM-5`, `MRI`, `Banner-Trap FPR`).
- [03_p3_vraies_cibles_cves_physique.md](03_p3_vraies_cibles_cves_physique.md) : P3 — Refonte `role_registry.yml` pour `04_inject_vulns.yml`/`06_verify.yml` (*fail-loud*), 14 vraies CVEs / stacks OSS (OpenPLC, Orthanc, Mirth, HAPI-FHIR, Grafana, Apache, Redis…), banc physique `lance-phys` (5 équipements) et 2 scénarios multi-hop 3-VLAN (20–22 hôtes).
- [04_p4_baselines_sota_parite_stats.md](04_p4_baselines_sota_parite_stats.md) : P4 — Intégration de *CAI* et *PentestGPT* (et stretch *Incalmo*) en modes `shadow` + `enforced`, mise à parité `ReAct`/`Nmap+Nuclei`, ablations `A0–A5` et plan statistique (`k=3`, permutation exacte + Holm-Bonferroni).
