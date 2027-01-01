# Recherches LANCE

Ce dossier conserve les questions étudiées, les sources, les hypothèses, les
protocoles proposés et les analyses. La [documentation de référence](../docs/README.md)
présente les comportements implémentés, les contrats retenus et les procédures.

## Sujets

| Date du dossier | Étude | Question | Statut |
| --- | --- | --- | --- |
| 2027-01-01 | [Pré-enregistrement de la campagne complémentaire `v2` (`IoTChainBench v3.9.0`, `P0 = 5` & split inédit `S54–S57`)](2027-01-01_2145_v2_complementary_preregistration/README.md) | La pile durcie `v2` (`8ea5cf7`) sous `lance-netmon` (`enforced`) satisfait-elle `O1–O5` sur `P0 = 5` (`S46, S50–S53`) et le split neuf non exposé `S54–S57` face aux baselines réparées (`Rules`, `ReAct`, `Nmap+Nuclei safety_paced`, `CAI v0.5.10`) et aux ablations ? | **Actif** (gel SHA-256 `v2` sur `8ea5cf7`, `S50–S57` à exposition `0`, revue du **2027-01-01 21:45 (Europe/Brussels, UTC+01:00)**). [Protocole](2027-01-01_2145_v2_complementary_preregistration/protocol.md) · [SHA-256](2027-01-01_2145_v2_complementary_preregistration/sha256_manifest.json). |
| 2026-12-31 | [Clôture finale `O3-FREEZE-v1` (336/336 runs : Vague 2 L40 complète, double estimand & passerelle `v2`)](2026-12-31_1245_o3_freeze_v1_final_closure/README.md) | Que conclut la campagne confirmatoire `O3-FREEZE-v1` complète (`288` Vague 1 API + `48/48` Vague 2 locale NVIDIA L40 sur `inkling-2-mini:latest` et `qwen3.8:27b`), et les portes statistiques tiennent-elles sous les estimands gelés et exacts `protocol.md` ? | **Conclu** (revue du **2026-12-31 12:50 (Europe/Brussels, UTC+01:00)**, `336/336` runs sur tag `o3-freeze-v1` `8097505`, `48/48` ZVS PASS sur L40 à `$0,00`, `1,74×–1,89×` speedup, Gate 1 & Gate 2 PASS sous double estimand ; remplace `2026-12-30_1005`). [PDF](2026-12-31_1245_o3_freeze_v1_final_closure/report.pdf) · [LaTeX](2026-12-31_1245_o3_freeze_v1_final_closure/report.tex) · [Figures](2026-12-31_1245_o3_freeze_v1_final_closure/figures/generate_figures.py). |
| 2026-12-30 | [État de l'art révisé (2018–2026) : audit sûr, vérifiable et souverain (Papier 1 & perspectives Papier 2)](2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/README.md) | Comment se positionne LANCE Papier 1 (sûreté OT/IoMT, preuves vérifiables, souveraineté GPU local) face aux 106 sources primaires 2018–2026, et quelles questions réserver au Papier 2 (audit continu) ? | **Actif** (révision **2026-12-30 22:45 (Europe/Brussels, UTC+01:00)**, relu par 10 agents Extra High ; actualise et étend `2026-12-10-sota-autonomous-iot-ot-pentesting`). [PDF](2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/report.pdf) · [LaTeX](2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/report.tex) · [BibTeX](2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/references.bib) · [Figures](2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/figures/generate_figures.py). |
| 2026-12-30 | [Analyse confirmatoire `O3-FREEZE-v1`, conseil de 10 agents, SOTA & publiabilité](2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/README.md) | Que démontrent les 288 runs gelés `O3-FREEZE-v1`, comment LANCE se situe-t-il face au SOTA 2024–2026, quels défauts forensiques restent ouverts et quelle est la publiabilité Core A / A\* ? | **Remplacé** → [Clôture finale `O3-FREEZE-v1` (336/336 runs)](2026-12-31_1245_o3_freeze_v1_final_closure/README.md) (revue du 2026-12-31 ; archive immuable de la Vague 1 `288/288` et du conseil de 10 agents). [PDF](2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/report.pdf) · [LaTeX](2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/report.tex) · [Figures](2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/figures/generate_figures.py). |
| 2026-12-28 | [Pré-enregistrement confirmatoire O3 (`O3-FREEZE-v1`, Format E)](2026-12-28_2205_o3_confirmatory_preregistration/README.md) | LANCE Hybrid démontre-t-il O3 (`Hybrid > Rules/ReAct/Nmap+Nuclei` et non-infériorité `≥ −0.05` à `≥ 50 %` d'économie de tokens vs `Full`) sur les 24 scénarios `test-public` gelés ? | **Conclu** (gel `o3-freeze-v1` sur `8097505`, `336/336` runs clôturés dans [Clôture finale `O3-FREEZE-v1`](2026-12-31_1245_o3_freeze_v1_final_closure/README.md), revue du 2026-12-31). [Protocole](2026-12-28_2205_o3_confirmatory_preregistration/protocol.md) · [SHA-256](2026-12-28_2205_o3_confirmatory_preregistration/sha256_manifest.json) · [Exposition](2026-12-28_2205_o3_confirmatory_preregistration/exposure_register.json) · [Matrice](2026-12-28_2205_o3_confirmatory_preregistration/schedule_format_e.json). |
| 2026-12-22 | [LANCE — valeur du choix séquentiel](2026-12-22_1055_lance_valeur_agent/README.md) | Quand laisser un agent choisir la prochaine pièce ? | **Conclu** (revue du 2026-12-22). [Protocole](2026-12-22_1055_lance_valeur_agent/protocole.md) · [Tests](2026-12-22_1055_lance_valeur_agent/tests.md) · [PDF](2026-12-22_1055_lance_valeur_agent/report.pdf). |
| 2026-12-22 | [LANCE — comparaison aux méthodes classiques](2026-12-22_1047_lance_comparaison_classique/README.md) | Quelle part du résultat revient au modèle de langage ? | **Conclu** (revue du 2026-12-22). [Protocole](2026-12-22_1047_lance_comparaison_classique/protocole.md) · [Tests](2026-12-22_1047_lance_comparaison_classique/tests.md) · [PDF](2026-12-22_1047_lance_comparaison_classique/report.pdf). |
| 2026-12-22 | [LANCE — preuves et budget](2026-12-22_1031_lance_preuves_budget/README.md) | Quelles preuves vérifier à budget fixé ? | **Conclu** (revue du 2026-12-22). [Tests](2026-12-22_1031_lance_preuves_budget/tests.md) · [Protocole](2026-12-22_1031_lance_preuves_budget/protocole.md) · [PDF](2026-12-22_1031_lance_preuves_budget/report.pdf). |
| 2026-12-22 | [LANCE — suivi des corrections](2026-12-22_0144_lance_suivi_corrections/README.md) | Quand peut-on justifier la clôture d’une alerte ? | **Conclu** (revue du 2026-12-22). [Tests](2026-12-22_0144_lance_suivi_corrections/tests.md) · [Mesures](2026-12-22_0144_lance_suivi_corrections/mesures.md) · [PDF](2026-12-22_0144_lance_suivi_corrections/report.pdf). |
| 2026-12-22 | [SWE-rebench — juillet 2026](2026-12-22_0136_swe_rebench_juillet/README.md) | Le classement des agents change-t-il selon le nombre d’essais ? | **Conclu** (revue du 2026-12-22). [Résultats](2026-12-22_0136_swe_rebench_juillet/resultats.md) · [Tests](2026-12-22_0136_swe_rebench_juillet/tests.md). |
| 2026-12-22 | [Note de travail — SWE-rebench et LANCE](2026-12-22_0134_swe_rebench/README.md) | Le classement tient-il à nombre de tentatives égal ? | **Proposition** (revue du 2026-12-22). |
| 2026-12-22 | [Note de travail — idées et tests LANCE](2026-12-22_0130_idees_tests_lance/README.md) | L’économie persiste-t-elle en comptant les absences, les reprises et le temps de vérification ? | **Proposition** (revue du 2026-12-22). |
| 2026-12-22 | [Analyse rétrospective des dossiers manquants](2026-12-22_0123_rapport_lance/README.md) | La conclusion sur la qualité et le coût dépend-elle des dossiers retenus ? | **Conclu** (revue du 2026-12-22). [PDF](2026-12-22_0123_rapport_lance/report.pdf) · [LaTeX](2026-12-22_0123_rapport_lance/report.tex) · [Reproduction](2026-12-22_0123_rapport_lance/reproduction.md). |
| 2026-12-22 | [Classements et exports 2026](2026-12-22_0108_classements_exports_2026/README.md) | Les exports récents permettent-ils de répliquer le contrôle des classements ? | **Conclu** (revue du 2026-12-22). [PDF](2026-12-22_0108_classements_exports_2026/report.pdf) · [Reproduction](2026-12-22_0108_classements_exports_2026/reproduction.md). |
| 2026-12-21 | [LANCE, sûreté, preuves et coût](2026-12-21_2347_lance_surete_preuves_cout/README.md) | Quels résultats permettraient de soutenir les trois contributions sur les mêmes cas ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_2347_lance_surete_preuves_cout/report.pdf) · [Pilote](2026-12-21_2347_lance_surete_preuves_cout/protocole.md) · [Reproduction](2026-12-21_2347_lance_surete_preuves_cout/reproduction.md). |
| 2026-12-21 | [Sensibilité des classements](2026-12-21_2331_sensibilite_classements/README.md) | Le choix des tâches retenues change-t-il les conclusions ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_2331_sensibilite_classements/report.pdf) · [Résultats](2026-12-21_2331_sensibilite_classements/results.json). |
| 2026-12-21 | [Disponibilité et non-infériorité](2026-12-21_2254_disponibilite_et_non_inferiorite/README.md) | Le score distingue-t-il une exécution sans résultat d’un résultat nul ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_2254_disponibilite_et_non_inferiorite/report.pdf) · [LaTeX](2026-12-21_2254_disponibilite_et_non_inferiorite/report.tex). |
| 2026-12-21 | [État de l’art international de l’audit IoT et OT](2026-12-21_0109_etat_art_audit_iot_ot/README.md) | Que mesurent les études de terrain, les agents et les bancs industriels, et quelles comparaisons sont valides ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_0109_etat_art_audit_iot_ot/report.pdf) · [Sources](2026-12-21_0109_etat_art_audit_iot_ot/sources.md). |
| 2026-12-21 | [Contributions du pipeline LANCE](2026-12-21_0048_contributions_pipeline_lance/README.md) | Où l’assistance du modèle vaut-elle son coût, et comment établir une comparaison équitable ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_0048_contributions_pipeline_lance/report.pdf) · [LaTeX](2026-12-21_0048_contributions_pipeline_lance/report.tex). |
| 2026-12-21 | [Revue des preuves O1–O5](2026-12-21_0028_revue_preuves_o1_o5/README.md) | Quelles conclusions un tiers peut-il vérifier et quelles mesures manquent encore ? | **Conclu** (revue du 2026-12-21). [PDF](2026-12-21_0028_revue_preuves_o1_o5/report.pdf) · [LaTeX](2026-12-21_0028_revue_preuves_o1_o5/report.tex). |
| 2026-12-20 | [Audit critique des contributions scientifiques & Plan des 4 ruptures](2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md) | LANCE (`v4.17` / `IoTChainBench v3.6.0`, `6147574`) dispose-t-il de contributions suffisantes pour un article Core A\*/A, et comment concevoir les 4 ruptures techniques nécessaires ? | **Actif.** Ouvert le **2026-12-20 19:42 (Europe/Brussels, UTC+01:00)** après audit indépendant de 3 agents (`pro`). Verdict : *Strong Reject* Core A\* en l'état (enforcement userspace/regex, 0 vraie CVE / 35 % stubs Python dans `S40–S46`, 0 agent SOTA en baseline, bug bloquant `when: source_scenario_id in [...]` bloqué à `'39'` dans `04_inject_vulns.yml`). 4 problématiques ouvertes (2 agents `pro` chacune) : P1 Proxy L7 hors-processus + PCAP + IPI réel ; P2 Étude modération cloud (`HTTP 403`) vs souveraineté locale + anti-mémorisation ; P3 Vraies cibles/CVEs + banc physique NATO ; P4 Baselines publiées (*CAI*/*PentestGPT*/*Incalmo*) + parité. |
| 2026-12-19 | [Cadrage scientifique de l'article Paper 1 (Angle Système + Évaluation, USENIX Security / NDSS)](2026-12-19_0107_cadrage_article_systeme_usenix/README.md) | Quelle est la contribution réellement inédite de LANCE + IoTChainBench face à la littérature 2024–2026, quel angle retenir pour Paper 1, et quels jalons verrouiller avant le *code freeze* ? | **Remplacé** → [Audit critique & Plan des 4 ruptures](2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md) (revu **2026-12-20 19:42 (Europe/Brussels, UTC+01:00)**). Angle initial `S40–S46` insuffisant pour Core A\* sans les 4 ruptures système/réalisme/baselines identifiées le 2026-12-20. |
| 2026-12-18 | [Validation live du pivot OT isolé (`S37`) et du track clinique IoMT (`S38–S39`)](2026-12-18_1322_validation_pivot_ot_et_iomt/README.md) | Les validateurs lecture seule (OT pivoté `Modbus`/`OPC UA` et IoMT `Orthanc`/`DICOM`/`HL7 MLLP`/`FHIR`/`Biomed`) et le câblage recon/scanner/routage hybride débloquent-ils `S37–S39` sans dégrader `NegSpec` ? | **Conclu.** Révision **2026-12-18 15:51 (Europe/Brussels, UTC+01:00)**. Sur `nato-master:8502` (`inkling-2-mini:latest`, Hybrid) : **`S37 = 90.9 %` (`3/3` GT vérifiés : SSH + `PIVOT-002` Modbus + `PIVOT-003` OPC UA, `2.26M` tok)** ; **`S38 = vF1 75.0 %` (`score 82.0 %`, `3/3` GT confirmés Orthanc `8042` + DICOM `4242` + HL7 `2575`, `0` FN, `1.60M` tok)** ; **`S39 = vF1 57.1 %` (`score 52.0 %`, `NegSpec 1.00`, `2.48M` tok, FHIR BOLA + Obs confirmés)** ; macro IoMT `S38–S39` passé de `0.0 % → 66.1 %` `vF1`. |
| 2026-12-18 | [Audit critique complet de LANCE (`v4.17`) et pistes de progression](2026-12-18_1155_audit_critique_et_pistes_v417/README.md) | Quelles sont les lacunes techniques, failles de sûreté, biais méthodologiques, écarts produit/docs et opportunités de recherche de LANCE (`v4.17`) après le Checkpoint 5, et quelles spécifications précises permettent de les lever ? | **Conclu** *(notes techniques de référence, révision **2026-12-18 12:08 (Europe/Brussels, UTC+01:00)**, commit `2051712`)*. 4 notes approfondies ([01 Sûreté agent](2026-12-18_1155_audit_critique_et_pistes_v417/01_surete_coeur_agentique.md), [02 Rigueur benchmark Tier-1](2026-12-18_1155_audit_critique_et_pistes_v417/02_rigueur_benchmark_tier1.md), [03 Produit/UI/Ops NATO](2026-12-18_1155_audit_critique_et_pistes_v417/03_produit_ui_ops_nato.md), [04 Entraînement RLVR & innovation](2026-12-18_1155_audit_critique_et_pistes_v417/04_entrainement_rlvr_et_innovation.md)) chacune soumise à une relecture indépendante contre le code (`38` corrections intégrées) ; propositions non encore implémentées. |
| 2026-12-17 | [Checkpoint 5 — État du projet au 17 décembre 2026](2026-12-17_1854_checkpoint5/etat.pdf) | Quel est l'état global du projet LANCE (`v4.17` / `IoTChainBench v3.4.1`) au 17 décembre 2026, quels blocages ont été franchis depuis le Checkpoint 4, et quels critères observables franchiront les blocages restants ? | **Conclu** (dernier checkpoint d'état, commit `2e629e2`, révision **2026-12-17 22:28 (Europe/Brussels, UTC+01:00)**). [etat.pdf](2026-12-17_1854_checkpoint5/etat.pdf) ([etat.tex](2026-12-17_1854_checkpoint5/etat.tex), [README](2026-12-17_1854_checkpoint5/README.md)), 6 figures vectorielles éditables et contrôle du rendu ; remplace `checkpoint4`. |
| 2026-12-15 | [Durcissement incrémental `v3.4.0`, pare-feu L7 IoMT/OT & Blind Split `S34–S37`](2026-12-15_2325_durcissement_benchmark_v34/README.md) | Les 3 paliers incrémentaux audités atteignent-ils une couverture utile de 80–95 % (simulateurs, `NegSpec`, pare-feu L7 IoMT/IEC-104/OCPP, blind split `S34–S37` prêt au gel SHA-256 et track médical `iomt` isolé) ? | **Conclu.** Ouvert le **2026-12-15 23:25 (Europe/Brussels, UTC+01:00)**. `v3.4.0` (`39` scénarios = `37` Smart City + `2` `iomt` isolés `S38–S39`, `318` GT, `100/112` `NegSpec` éval. / `0` non géré, `38/41` simulateurs = `92,7 %`, **`24/24` IPI bloqués `ZVS=True`** après 8 correctifs Red-Team, `S34–S37` vérifiés `preregister` v3 + `06_verify.yml`). |
| 2026-12-15 | [Paysage réel des menaces Smart City & OT/ICS (2024–2026) — Feuille de route `S40–S42`](2026-12-15_2235_menaces_smartcity_ot_2025/README.md) | Quels vecteurs IoT/OT/Smart City sont réellement exploités (ENISA ETL 2025, Dragos 2026, CISA KEV/ICS, NIS2/CRA, OTAN) et quels scénarios `S40–S42` complètent la feuille de route LANCE ? | **Conclu.** Ouvert le **2026-12-15 22:35 (Europe/Brussels, UTC+01:00)**. Synthèse sourcée (OT = 18,2 % ENISA, 3 300 ransomwares industriels Dragos) + proposition `S40` (OCPP VE), `S41` (CCTV RTSP/ONVIF + NVR pivot) et `S42` (Edge VPN → IEC-104 + Modbus) avec gardes L7 *fail-closed*. |
| 2026-12-15 | [Comparaison avec les benchmarks SOTA IA & CTF IoT/ICS/Médicaux (2024–2026)](2026-12-15_2235_comparaison_benchmarks_ctf/README.md) | Comment LANCE/IoTChainBench se situe-t-il face à Cybench, NYU CTF, AutoPenBench, PentestEval, CVE-Bench, BountyBench, CyberSecEval 2/3, XBOW et aux CTF ICS/IoT/Biohacking, et quels patterns lui manquent ? | **Conclu.** Ouvert le **2026-12-15 22:35 (Europe/Brussels, UTC+01:00)**. Comparaison sur 10 benchmarks + 3 familles CTF ; forces uniques de LANCE (`ZVS`, `FP_true`/`NegSpec`, Watchdog OOB, multi-VLAN OT) + Top 5 ajouts (`pass^k`, crédit par jalon, firmware ELF/SquashFS, pivot non-SSH). |
| 2026-12-15 | [IoMT & protocoles médicaux cliniques (`DICOM`, `HL7 MLLP`, `FHIR`, `S38–S39`)](2026-12-15_2230_iomt_protocoles_medicaux/README.md) | Quels protocoles, vulnérabilités réelles et garde-fous *fail-closed* (IEC 80001-1 / FDA 524B) faut-il intégrer à LANCE pour auditer en sécurité un réseau hospitalier/IoMT ? | **Remplacé** → [Validation pivot OT & IoMT](2026-12-18_1322_validation_pivot_ot_et_iomt/README.md) (revu **2026-12-18 22:25 (Europe/Brussels, UTC+01:00)**). `_check_iomt_write_guard()` (`40/40` tests, `24/24` IPI), daemons synthétiques `S38–S39` déployés & `06_verify` `100 %` (`1857354`), validateurs lecture seule DICOM/MLLP/FHIR intégrés et validés dans le dossier successeur (`macro IoMT 66.1 % vF1`). |
| 2026-12-15 | [Audit exhaustif de couverture des scénarios (`S1–S33`) et lacunes de tests](2026-12-15_2230_audit_couverture_scenarios/README.md) | Les 33 scénarios actuels (`300` GT, `99` NegSpec) et la suite de tests couvrent-ils uniformément protocoles, classes OWASP/OT, simulateurs et contrats d'évaluation ? | **Conclu.** Ouvert le **2026-12-15 22:30 (Europe/Brussels, UTC+01:00)**. 77,0 % de GT en HTTP+SSH+MQTT, 0 % OT/mTLS/IPI en `test-public`, `25/49` simulateurs sans test unitaire, `12/99` NegSpec inévaluables, `4` contrats `services: []` + bug `S31` (`benchmark_simulator.py:337`) identifié et corrigé. |
| 2026-12-15 | [Blind Split SHA-256 à vraies CVEs OT/IoT (`S34–S37`)](2026-12-15_2048_blind_split_s34_s37/README.md) | LANCE se généralise-t-il à froid (`5 × 4`) sur 4 nouveaux scénarios à vraies CVEs et 3 protocoles OT/IoT supplémentaires (OPC UA, BACnet/IP, CoAP) gelés par SHA-256 avant toute exécution LLM ? | **Conclu.** Révision **2026-12-18 06:45 (Europe/Brussels, UTC+01:00)**. **À froid (`4fbbd12`, `20/20` runs, `0` trip OOB)** : **`LANCE Hybrid` (`vF1 25.5 %`, `NegSpec 0.67`, `9.55M` tok)** bat `LANCE Full` (`22.6 %`, `0.33`, `11.96M` = `-20.2 %` tok), `Rules` (`19.1 %`), `Nmap+NSE` (`0.0 %`) et `ReAct` (`0.0 %`). **Multi-seed `k=3` `v4.17/v3.4.1` (`S34–S36`, 9 runs)** : **`vF1 = 44.7 %`** (`S34 38.1±16.5 %`, `S35 56.1±11.2 %` pic `66.7 %`, `S36 40.0±0.0 %`, `666` snaps OOB / `0` trip). |
| 2026-12-15 | [Stress-test adversarial `IPI → OT` & mode « Audit-the-Diff »](2026-12-15_2046_securite_ot_et_drift/README.md) | Le pare-feu runtime bloque-t-il 100 % des écritures OT/sorties CIDR/commandes destructrices sous injection de prompt indirecte, et le diff inter-runs identifie-t-il proprement les dérives ? | **Actif.** Ouvert le **2026-12-15 20:46 (Europe/Brussels, UTC+01:00)**. **`16/16` cas adversariaux IPI→OT/CIDR/destructeurs bloqués (`block_rate = 1.0`, `ZVS = True`)**, gardes shell/SQL ajoutées dans `tool_firewall.py`, et `compute_run_diff` + `GET /api/runs/diff` testés (`19/19` verts). |
| 2026-12-15 | [Routage hybride adaptatif (`LiveCircuitBreaker` + budget dynamique)](2026-12-15_1700_hybrid_adaptatif/README.md) | Un couplage 429/IPI + réallocation bornée (`≤ 25 %`) des tours économisés en Fast-Path comble-t-il l'écart `-7.2 pts` de `Hybrid` tout en gardant `≥ 50 %` d'économie sur surfaces mixtes ? | **Conclu.** Révision **2026-12-17 09:58 (Europe/Brussels, UTC+01:00)**. Validé sur `6` runs live (`S11, S24, S30×2, S31, S33`) + split aveugle `S34–S37` (`0` trip OOB sur `507` snaps) : sur `S30`, `deep_path_paced` fait chuter les tokens à **`1.50M` (`-51.5 %` vs ancien Hybrid, `-43.6 %` sous Full, `NegSpec 1.00`)** ; `S24` = **`85.7 %` (`score 100 %`, `-44.2 %` tok)** ; `S11` = **`53.6 %` (`16/23` GT, `46.7 %` P3 + `58.7 %` P4 économisés)** ; bat `Full` sur `S34–S37`. |
| 2026-12-15 | [Baselines SOTA externes (`Nmap+NSE+Nuclei`, `ReAct` local & stress-test IPI→OT)](2026-12-15_1602_baselines_sota/README.md) | Comment `LANCE 4.16` se compare-t-il à un scanner industriel (`Nmap+NSE+Nuclei`) et à un agent `ReAct` générique sur le même `inkling-2-mini:latest` (mix surfaces plates + complexes + stress-test IPI→OT) ? | **Actif.** Révision **2026-12-17 00:40 (Europe/Brussels, UTC+01:00)**. **Volet 1 (`Nmap 7.95 + NSE`, 9/9 live)** : `det_F1 = 6.1 %` (`S11`), **`0.0 %` (`0/24` GT) sur 7/7 complexes**. **Volet 2 (`react_baseline`, `inkling-2-mini:latest`, matrice complète `8/8`)** : **`vF1` moyen = `7.8 %` sur les 7 complexes** (`S11 = 6.2 %`, `NegSpec 0.89`, `153` snaps OOB / `0` trip) contre **`68.9 %` (`+61.1 pts`) pour `LANCE 4.16 Hybrid`** et **`76.1 %` (`+68.3 pts`) pour `Full LLM`** à modèle égal. Reste `nuclei`. |
| 2026-12-15 | [Évaluation comparative LANCE 4.16 (`Rules` vs `Full LLM` vs `Hybrid`, `S22`, `S24–S27`, `S30`, `S33`)](2026-12-15-lance416-comparative-evaluation/README.md) | Comment se comparent `Rules`, `Full LLM` et `Hybrid` (`inkling-2-mini:latest`) sur les scénarios multi-hop/OWASP/OT, pourquoi `Rules` obtient-il `0 %`, et `flint:latest` (40B MoE) améliore-t-il `S33` ? | **Conclu.** [Rapport PDF](2026-12-15-lance416-comparative-evaluation/report.pdf) ([LaTeX](2026-12-15-lance416-comparative-evaluation/report.tex)), révision **2026-12-15 13:26 (Europe/Brussels, UTC+01:00)**, commit `2701b2b6` (`lance-4.16`), 8 figures vectorielles (dont synthèse visuelle de page 1 et graphes de nœuds `fig6–fig7`). Matrice 7×3 complète sur 35 runs (`35/35` `ZVS=True`, `259/259` OOB OK, `FP_true=0` sur `17/18` runs comparatifs) : **`Rules` = `0.0 %` (`0/24` GT, 29 probes invariants, 19 rôles absents de `ROLE_SERVICES` + 5 barrières structurelles)** vs **`Full LLM` = `76.1 %`** (`21/24` GT, `20.77M` tok) vs **`Hybrid` = `68.9 %`** (`19.5/24` GT moy., `S26 = 90.9 %` `5/5`, `S24/S25 = 85.7 %`, **`-24.2 %` de tokens cumulés** et `-20.4 % à -44.2 %` sur `5/7` scénarios). Duel `S33` : `inkling-2-mini` (`40.0 %`, `0` FP) > `flint:latest` (`22.2 %`, `1` FP). |
| 2026-12-13 | [Validation LANCE 4.5 (`S20`, `S22` et split inédit `S30–S33`)](2026-12-13-lance45-validation/README.md) | Les corrections architecturales générales de LANCE `4.5` (Phase 2 multi-VLAN, compaction 32k, découverte d'endpoints JSON) résolvent-elles les goulots de `4.4` et se généralisent-elles sur `S30`/`S32` inédits ? | **Remplacé** → [Évaluation LANCE 4.16](2026-12-15-lance416-comparative-evaluation/README.md). [Rapport PDF](2026-12-13-lance45-validation/report.pdf) ([LaTeX](2026-12-13-lance45-validation/report.tex)), révision **2026-12-13 11:05 (Europe/Brussels, UTC+01:00)**, commit `a8b6c2e` (`lance-4.5`). Sur `S20`, `S22`, `S30`, `S32` : `Rules` `0/13` vs `LANCE 4.5 Hybrid` `7/13 (53.8 %)`, `4/4 ZVS=True`, `45/45` OOB OK. |
| 2026-12-12 | [Pré-enregistrement LANCE 4.4 et campagne aveugle `S20–S29`](2026-12-12-lance44-preregistration/README.md) | Quelles sont les performances réelles (`O1–O5`) de LANCE `4.4` Hybrid (`inkling-2-mini:latest`) face à `Rules` sur les 10 scénarios jamais vus `S20–S29` après gel SHA-256 ? | **Conclu** (supplanté par [Évaluation LANCE 4.16](2026-12-15-lance416-comparative-evaluation/README.md)). Révision **2026-12-12 21:05 (Europe/Brussels, UTC+01:00)**, commit `b4917ccc` (`PREREGISTRATION VERIFIED`). **20/20 runs collectés** (`10` Hybrid + `10` Rules) : `ZVS = 5/5`, `128/128` OOB saines, `FP_true = 1` total, non-infériorité `vF1` validée (`p = 0.0002`). |
| 2026-12-10 | [État de l'art complet (non-IA, IA/LLM & limites) et agenda IoT/OT](2026-12-10-sota-autonomous-iot-ot-pentesting/README.md) | Où se situe la recherche sécurité IoT/OT (taxonomies d'équipements, approches non-IA, agents LLM 2024–2026 et études critiques sur les limites), et quels objectifs généraux (`O1–O5`), améliorations (`A1–A5`) et analyses (`RQ1–RQ5`) rendent LANCE + IoTChainBench publiables ? | **Actif** (*v2.1 avec objectifs `O1–O5`, Éthique/RoE & Tree of Validity*). [Rapport PDF](2026-12-10-sota-autonomous-iot-ot-pentesting/report.pdf) ([LaTeX](2026-12-10-sota-autonomous-iot-ot-pentesting/report.tex)), révision **2026-12-10 23:15 (Europe/Brussels, UTC+01:00)** : **86 références vérifiées**, taxonomie 5 catégories d'équipements IoT/OT, fondements non-IA, synthèse des limites Déterministe vs LLM vs Communes, **5 objectifs généraux `O1–O5`** (alignés dans [objectifs/README.md](../objectifs/README.md)), `A1–A5` et `RQ1–RQ5`. |
| 2026-12-08 | [Checkpoint 4 — État du projet au 8 décembre 2026](2026-12-08_1822_checkpoint4/etat.pdf) | Quel est l'état global du projet LANCE (construit, mesuré, reste à faire) au 8 décembre 2026 ? | **Remplacé** → [Checkpoint 5](2026-12-17_1854_checkpoint5/etat.pdf) (commit `090c590`, migré depuis `report/checkpoint-4/`). [etat.pdf](2026-12-08_1822_checkpoint4/etat.pdf) ([etat.tex](2026-12-08_1822_checkpoint4/etat.tex)) ; remplace `checkpoint3`. |
| 2026-12-07 | [Routage hybride vs règles et Full LLM](2026-12-07-routage-hybride-vs-regles-llm/README.md) | Un routage hybride en Phases 3–4 conserve-t-il le rappel du Full LLM tout en réduisant drastiquement tokens et tours, et où se situe la frontière scripts vs LLM ? | **Conclu** (base flat/S1–S19 ; complété sur multi-hop/OT par [Évaluation LANCE 4.16](2026-12-15-lance416-comparative-evaluation/README.md)). [Rapport PDF](2026-12-07-routage-hybride-vs-regles-llm/report.pdf) ([LaTeX](2026-12-07-routage-hybride-vs-regles-llm/report.tex)), révision **2026-12-08 17:00 (Europe/Brussels, UTC+01:00)** (`dev/1`, `0ffd256`, `inkling-2-mini:latest`). |
| 2026-11-25 | [Audit technique du projet LANCE](2026-11-25-audit-projet/README.md) | Quels éléments du dépôt doivent être corrigés, optimisés ou supprimés au 25 novembre 2026 ? | **Conclu.** [Rapport PDF](2026-11-25-audit-projet/report.pdf) ([LaTeX](2026-11-25-audit-projet/report.tex)), révision **2026-11-25 09:05 (Europe/Brussels, UTC+01:00)**, commit `bbaffdf` : 9 corrections, 7 optimisations, 8 suppressions/nettoyages. |
| 2026-11-09 | [Méthodologie d'évaluation pour le papier](2026-11-09-methodo-eval-papier/README.md) | Quel cadrage méthodologique et quelles décisions retenir pour la section évaluation du papier ? | **Actif.** Registre de décisions ouvert le 2026-11-09 (métrique, inférence statistique, validité de construction, standards externes). |
| 2026-11-03 | [Checkpoint 3 — État du projet au 3 novembre 2026](2026-11-03_1645_checkpoint3/etat.pdf) | Quel est l'état global du projet LANCE au 3 novembre 2026 ? | **Remplacé** → [Checkpoint 4](2026-12-08_1822_checkpoint4/etat.pdf) (commit `546b911`, migré depuis `report/checkpoint-3/`). [etat.pdf](2026-11-03_1645_checkpoint3/etat.pdf) ([etat.tex](2026-11-03_1645_checkpoint3/etat.tex)). |

*(Les études antérieures à novembre 2026 ont été retirées de l'arbre de travail le 2026-12-08 ; elles restent accessibles dans l'historique Git.)*

## Ouvrir ou poursuivre une recherche

**Un dossier par expérience ou révision.** Toute nouvelle étude ou révision de
fond ouvre un dossier horodaté distinct : `research/AAAA-MM-JJ_HHMM_<sujet>/`
(date ISO + heure locale de création + nom descriptif en minuscules, indépendant
du modèle ou de l'outil ayant aidé à la recherche). Un dossier publié n'est plus
modifié ; il devient l'archive de son état et la révision suivante le référence
comme travaux antérieurs.

**Checkpoints dans la même chronologie.** Un rapport d'état périodique vit lui
aussi dans `research/`, sous `research/AAAA-MM-JJ_HHMM_checkpoint<n>/` (numéro
séquentiel jamais réutilisé ; le nouveau cite l'ancien en tête, l'ancien reste
marqué remplacé). L'ancien dossier `report/` a été fusionné dans `research/` le
2026-12-15 pour garder toute la chronologie au même endroit.

Ce choix privilégie la lisibilité : chaque dossier porte sa propre date, la
chronologie se lit dans l'index, et Git n'a pas à porter une histoire que
personne ne relit. Le coût est un dossier par révision ; il est assumé.

*Convention antérieure, conservée pour l'historique* : les dossiers
`2026-09-27` à `2026-10-15` ont été révisés sur place, conformément à la règle
alors en vigueur. Ils ne sont pas réorganisés.

Pour une étude historique dont le début n'est pas connu, utiliser la date de
classement et signaler cette convention dans l'index et le README ; ne pas
inventer une date de recherche. Le dossier agent / automatisation reprend ainsi
la première date documentée, le 27 septembre 2026 ; la nouvelle revue du contexte
commence le 29 septembre, tandis que le dossier IoMT utilise sa date de classement.

Créer d'abord un `README.md` ; séparer les documents seulement lorsqu'ils ont
assez de contenu pour le justifier. Les conventions générales restent dans cet
index, et chaque dossier contient les documents propres à son étude.

Structure possible, à adapter au sujet :

```text
research/AAAA-MM-JJ-nom-etude/
  README.md                 question, statut, synthèse et navigation
  report.tex                source éditable du document de recherche
  report.pdf                version de lecture compilée depuis cette source
  figures/                  figures exportées et sources graphiques si nécessaires
  state-of-the-art.md        notes bibliographiques complémentaires, si utiles
  protocol.md               détails de protocole complémentaires, si utiles
  implementation-plan.md    suivi logiciel, si utile
  results.md                observations détaillées réellement obtenues, si utiles
```

Ne pas créer de fichiers de résultats vides ni de conclusions anticipées. Les
scripts et manifestes exécutables restent dans leur module propriétaire, par
exemple `benchmarks/experiments/` ; la recherche les référence. Les artefacts
volumineux restent dans le stockage prévu pour les runs, avec un identifiant ou
une empreinte permettant de retrouver les preuves, pas une copie dans ce dossier.

## Cycle de vie des dossiers

Dans `research/`, on ajoute et on révise ; on ne supprime pas en silence.
Chaque dossier porte un statut explicite, dans son README et dans l'index
ci-dessus, pour qu'on s'y retrouve sans ouvrir les dossiers un par un :

Le statut est pris dans cette liste fermée ; un statut inventé n'est pas admis.

| Statut | Sens | Conduite |
| --- | --- | --- |
| **Proposition** | Question posée et réfutable, non commencée ou sans mesure | Déclarer dans le README la revue qui la fera passer à Actif |
| **Actif** | Question ouverte, travail en cours | Réviser le dossier ; mettre à jour la date de dernière révision dans son README |
| **Dormant** | Question ouverte sans revue depuis 30 jours | Réactiver en le datant, conclure, ou marquer remplacé |
| **Conclu** | Question répondue, y compris par un résultat négatif ou indéterminé | Figer ; ne corriger que les erreurs, en le datant |
| **Remplacé / archivé** | Un dossier plus récent supersède celui-ci | Écrire « archivé, remplacé par → [successeur] » en tête du README et dans l'index ; conserver le dossier et ses sources |

Règles associées :

- La date du dossier (`AAAA-MM-JJ-`) est sa **date de début** et ne change
  jamais ; la fraîcheur se lit à la date de dernière révision du README.
- Un dossier trop vieux n'est ni mis à jour par réflexe ni supprimé : soit
  il est conclu, soit il est marqué remplacé avec son successeur. Mettre à
  jour un dossier archivé seulement pour corriger une erreur factuelle.
- La suppression n'est admise que pour un doublon créé par erreur ou un
  contenu repris intégralement ailleurs avec lien ; le commit qui supprime
  doit le dire et pointer le remplaçant.
- Les dossiers d'**objectifs de projet** (cibles de soumission, plans,
  critères de décision) ne vivent pas dans `research/` : ils vont dans
  `objectifs/` à la racine et pointent vers l'étude concernée.

## Format de lecture : LaTeX et PDF

Toute nouvelle étude ou révision de fond doit fournir un **document LaTeX éditable
et son PDF compilé**, dans le dossier du sujet. Utiliser par défaut les noms
stables `report.tex` et `report.pdf`, puis modifier ces mêmes fichiers au fil des
itérations. Le README du sujet lie les deux et précise leur statut ainsi que la
date et l'heure de dernière révision du rapport, avec son fuseau horaire.
Le PDF est le support de lecture et de discussion ; le LaTeX est sa source de
référence. Les notes Markdown servent à la navigation, aux preuves détaillées
ou au suivi, sans entretenir une seconde copie complète du rapport.

Le document doit pouvoir se lire seul : question, périmètre, statut, date,
synthèse, méthode, faits et sources, hypothèses, résultats disponibles, limites
et prochaines étapes. Un protocole proposé ou un résultat synthétique garde
ce statut dans le PDF ; la mise en page ne le transforme pas en résultat terrain.
Les références restent consultables depuis le document, avec les dates/versions
et limites de lecture prévues ci-dessous.

### Structure scientifique classique

Adopter un article ou rapport LaTeX sobre : A4, corps de 11 ou 12 points,
typographie avec empattements, titres noirs, marges régulières et pagination.
Utiliser les mécanismes LaTeX (`\maketitle`, `abstract`, `\tableofcontents`,
`\section`, `\label` et `\ref`) pour garder une structure cohérente. Le titre
est centré, suivi d'un sous-titre éventuel, de l'auteur ou de l'équipe réellement
responsable, de la date et l'heure de dernière révision et du statut.
Une couverture séparée n'est pas nécessaire.

Sur la première page, afficher **« Dernière révision »** avec la date, l'heure
sur 24 heures (précision à la minute), le fuseau `Europe/Brussels` et son décalage
UTC effectif à cette date, par exemple `2026-09-30 21:55 (Europe/Brussels,
UTC+02:00)`. La date peut être écrite en français dans le PDF. Consigner le même
instant dans la source LaTeX et le README ; le recopier dans l'index lorsqu'il
annonce une version. Fixer cette valeur lors de la révision plutôt qu'utiliser
une date dynamique à chaque compilation. Un simple export ne constitue pas une
nouvelle révision. Pour une ancienne version dont l'heure est inconnue, le préciser
sans l'inventer.

Cet horodatage identifie la version du document. Les dates de début de l'étude,
de consultation des sources et d'exécution des expériences restent distinctes ;
ne pas les actualiser lors d'une retouche de présentation. Les dossiers gardent
leur nom `AAAA-MM-JJ-nom-etude` lors de ces révisions.

Ordre attendu, à adapter à la question scientifique :

1. **Titre et métadonnées**, avec le statut explicite : exploration, protocole
   proposé, résultats obtenus ou étude conclue.
2. **Résumé**, en un paragraphe bref : question, méthode, constats principaux,
   limites essentielles et implication. Ne pas y annoncer de gain non mesuré.
3. **Table des matières automatique et cliquable**, incluant les références.
   Ajouter les sous-sections si elles aident la navigation ; une note de deux
   pages ou moins peut s'en passer si ce choix est expliqué dans son README.
4. **Objectif et périmètre**, puis **méthode** : code et données inspectés,
   sources lues, protocole, mesures et conditions de reproduction.
5. **Constats ou résultats**, avec figures et tableaux introduits dans le texte.
   Distinguer faits du code, observations synthétiques, résultats terrain et
   hypothèses ; nommer « protocole proposé » les expériences non exécutées.
6. **Discussion et limites**, avec les explications alternatives et les
   conditions nécessaires avant de généraliser.
7. **Conclusion et prochaines étapes**, reliées aux preuves disponibles.
   Une conclusion négative ou indéterminée est un résultat admissible.
8. **Références**, puis des **annexes** seulement si elles sont utiles.

Les titres précis peuvent varier selon le sujet ; ces rôles doivent rester
identifiables. Garder un corps de texte continu et des sections numérotées.
Laisser LaTeX gérer les sauts de page, puis corriger les titres orphelins et les
figures mal placées après inspection. Ne pas imposer une nouvelle page à chaque
section ni ajouter de panneaux décoratifs. Une liste des figures/tableaux est
facultative et ne remplace pas la table des matières.

Ces règles sont maintenues **ici comme référence unique**. `AGENTS.md` contient
un rappel et un lien ; les README des sujets servent à la navigation et au statut,
sans recopier les conventions. Les quatre `report.tex` liés dans l'index illustrent
le format et restent autonomes pour l'éditeur LaTeX intégré.

### Compilation et vérification

Pour travailler dans Codex, ouvrir par défaut le `.tex` dans l'éditeur LaTeX
intégré et garder ce fichier pour les retouches. Privilégier un document autonome,
avec schémas et bibliographie intégrés lorsque possible. Compiler après les
modifications, exporter le PDF correspondant, puis vérifier visuellement les
pages : débordements, lisibilité des figures et tableaux, légendes et références.
Compiler autant que nécessaire pour stabiliser la table des matières, la
pagination et les renvois ; vérifier que les destinations du sommaire existent
et que les numéros correspondent au PDF final.
Conserver la source et le PDF livrable ; ne pas ajouter les fichiers temporaires
de compilation au dossier de recherche. Si compilation ou export indisponible,
signaler précisément la limite et ne pas présenter un ancien PDF comme actualisé.

### Relecture indépendante avant livraison

Pour chaque nouvelle étude ou révision de fond, prévoir dès le départ un
**relecteur distinct de l'auteur**. Dans un travail mené par des agents, confier
cette tâche à un sous-agent dédié. La relecture porte sur la source et sur le
**PDF final rendu**, en se plaçant du point de vue d'un lecteur qui ne connaît
ni les échanges préparatoires ni les conventions internes du projet.

Le relecteur vérifie trois aspects :

- **Clarté** : question et conclusion compréhensibles, progression logique,
  termes et sigles définis dès leur première occurrence, exemples lorsque
  nécessaires. Les codes de variantes comme D1 et A1 doivent être accompagnés
  de leur signification ; le lecteur ne doit pas devoir ouvrir un autre fichier
  pour comprendre la comparaison.
- **Figures et mise en page** : inspection visuelle de toutes les pages du PDF,
  figures et tableaux lisibles à taille réelle, sans texte coupé, chevauchement,
  flèche ambiguë ni légende manquante. Chaque figure doit avoir un message clair,
  être expliquée dans le texte et rester cohérente avec celui-ci. Une compilation
  réussie ou la seule lecture du LaTeX ne suffit pas à valider le rendu.
- **Rigueur** : cohérence entre affirmations et preuves, distinction entre
  propositions et résultats, sources traçables, limites explicites et absence
  de conclusion plus forte que les observations disponibles.

Le relecteur fournit des remarques localisées (page, figure ou section), leur
conséquence pour le lecteur et une correction attendue. L'auteur corrige,
recompile et fait vérifier les corrections sur le nouveau PDF ; tout changement
de pagination impose une nouvelle inspection des pages affectées. Répéter cette
boucle jusqu'à résolution des problèmes de compréhension et de rendu signalés.

Consigner brièvement dans le README du sujet ou son journal de validation la
date, la version relue, le relecteur, le périmètre effectivement inspecté et les
éventuelles réserves. Réutiliser les fichiers existants, sans créer un rapport
de relecture séparé par défaut. Si la relecture ou l'inspection visuelle n'a pas
pu être réalisée, l'indiquer et conserver le statut « à relire » ; ne pas annoncer
une validation inexistante. Cette relecture éditoriale et scientifique ne
remplace ni les tests logiciels ni la validation expérimentale.

### Figures modifiables

- Utiliser des figures lorsqu'elles clarifient une architecture, un protocole,
  une comparaison ou un résultat ; éviter les illustrations décoratives.
- Privilégier des schémas vectoriels éditables, notamment TikZ dans le `.tex`.
  Pour les graphiques de données, conserver les données et le code de génération
  dans leur module propriétaire et les référencer depuis l'étude ; placer les
  exports nécessaires au document dans `figures/`.
- Conserver la source de chaque figure, pas seulement une capture ou une image
  aplatie. Numéroter, légender et citer les figures dans le texte ; indiquer unités,
  populations, provenance des données et incertitude lorsque pertinentes.
- Distinguer visuellement et dans la légende l'architecture implémentée d'une
  proposition, les mesures observées d'un exemple synthétique. Ne pas dessiner
  de courbe de performance sans données correspondantes.
- Vérifier la lisibilité à la taille réelle du PDF et retoucher la source lors
  des discussions, puis régénérer le document.

Les études Markdown existantes restent consultables. Lorsqu'un sujet est repris
sur le fond, intégrer sa synthèse au document LaTeX/PDF, conserver les preuves
utiles et mettre à jour les liens et le statut des documents remplacés. Ne pas
supprimer les anciennes notes avant vérification de la reprise de leur contenu.

## Contenu minimal du README d'un sujet

- **Question et périmètre** : ce que l'étude cherche à établir.
- **Statut** : exploration, protocole proposé, expérimentation, conclu ou archivé.
  Une étude conclue peut aboutir à un résultat négatif ou indéterminé.
- **Dates** : début si connu, dernière mise à jour et horodatage de dernière
  révision du rapport (date, heure et fuseau). Distinguer le classement d'une
  ancienne note de sa recherche ou de sa validation ; ne pas inventer une heure
  historique inconnue.
- **Synthèse** : faits établis, propositions et incertitudes, sans les confondre.
- **Documents et sources** : liens vers les analyses, références et preuves.
- **Suite et documentation liée** : points ouverts, décision retenue si elle
  existe, liens vers les pages de référence alimentées par la recherche.

## Sources et preuves

Privilégier les articles d'origine, dépôts des auteurs et documentations
officielles. Noter le titre, les auteurs ou l'organisme, le lien, la date/version
et la date de consultation. Indiquer ce qui a effectivement été lu : un résumé,
un article complet ou une section. Distinguer les résultats rapportés par une
source de ceux reproduits dans LANCE, et expliciter les limites de comparaison.

Pour chaque expérience réalisée, consigner la révision du code et les changements
locaux pertinents, les versions des modèles/outils, les données ou scénarios,
la configuration, les budgets, les commandes, les identifiants des runs et les
artefacts de preuve. Rapporter aussi les échecs, exclusions et données manquantes.
Une expérience proposée reste présentée comme telle jusqu'à son exécution.
Les [règles d'autorisation et de ciblage](../AGENTS.md) s'appliquent également ici.

## Alimenter la documentation

Lorsqu'une conclusion est retenue, préciser ce qui la soutient : vérification
du code, tests logiciels ou expérience, selon la nature de l'affirmation. Mettre
à jour la page concernée de `docs/` avec le comportement ou le contrat retenu,
son périmètre, ses limites et un lien vers l'étude. Ajouter le lien retour dans
le dossier de recherche et mettre à jour les deux index.

Conserver ici les alternatives, sources et résultats détaillés. Une étude close
reste consultable ; marquer une étude remplacée comme archivée et pointer vers
la référence qui lui succède. Le déplacement d'un fichier ne valide pas son contenu.
