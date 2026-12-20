# Cadrage scientifique de l'article Paper 1 (Angle Système + Évaluation, USENIX Security / NDSS)

- **Question :** Quelle est la contribution scientifique réellement inédite de LANCE + IoTChainBench face à la littérature 2024–2026, quel angle éditorial retenir pour le premier article, et quels jalons techniques/expérimentaux doivent être verrouillés avant le gel de code (*code freeze*) ?
- **Statut :** `remplacé` → [Audit critique des contributions scientifiques & Plan des 4 ruptures (2026-12-20)](../2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md) (revu le 2026-12-20 19:42 UTC+01:00)
- **Date d'ouverture :** 2026-12-19 01:07 (Europe/Brussels, UTC+01:00)
- **Dernière révision :** 2026-12-19 18:50 (Europe/Brussels, UTC+01:00)
- **Travaux antérieurs :**
  - [Audit critique complet de LANCE (`v4.17`) et pistes de progression](../2026-12-18_1155_audit_critique_et_pistes_v417/README.md)
  - [Validation live du pivot OT isolé (`S37`) et du track clinique IoMT (`S38–S39`)](../2026-12-18_1322_validation_pivot_ot_et_iomt/README.md)
  - [Checkpoint 5 — État du projet au 17 décembre 2026](../2026-12-17_1854_checkpoint5/README.md)
- **Méthode :** Panel indépendant de **6 agents** (3 × `gpt-6.3-astra` + 3 × `Neon Pro` avec veille web 2024–2026 et inspection directe de `HEAD` `e82f88d`).

---

## 1. Veille concurrentielle 2024–2026 (risques de *scoop* identifiés)

Les 6 agents convergent : les briques isolées sont déjà publiées en 2025–2026 :
- **Hybride déterministe + LLM / graphe d'attaque / économie de coût** : *Incalmo* (CMU, IEEE S&P 2026), *CHECKMATE* (`arXiv:2512.11143`, > 50 % économie), *PentestGPT* (USENIX '24).
- **Agents autonomes IoT / OT** : *APIOT* (`arXiv:2605.02346`, mai 2026, agent OT supervisé), *ALIoTh* (`arXiv:2611.25809`, nov. 2026, MQTT/CoAP multi-agent), *ICSSPulse* (`arXiv:2602.20663`, fév. 2026, Modbus/OPC UA).
- **Anti-hallucination, FP & garde-fous génériques** : *Hackers or Hallucinators?* (`arXiv:2604.05719`), *I2R-Bench* (`arXiv:2612.21683`), *PentestEval* (`arXiv:2512.14233`), *Measuring Safety in Autonomous Pentesting* (Stanford 2026), *CaMeL* (SaTML 2026), *Progent* / *FIDES* / *AgentSpec* (ICSE 2026).

---

## 2. Positionnement retenu : Paper 1 = Angle **Système + Évaluation** (USENIX Security / NDSS, stretch IEEE S&P)

### Thèse centrale
> Sur des réseaux IoT/OT multi-VLAN autorisés, les scanners classiques manquent les chaînes multi-étapes tandis que les agents LLM bruts hallucinent ou risquent de perturber des équipements critiques. **LANCE** combine un routage hybride adaptatif (`Fast-Path` / `Deep-Path` + `LiveCircuitBreaker`), un chaînage symbolique par handles (`artifact://`), une vérification différentielle déterministe des preuves (`ProofGate` / `strict_vF1`) et une couche de sûreté indépendante du LLM (pare-feu protocolaire L7 *fail-closed* en lecture seule + watchdog hors-bande OOB), permettant de prouver des vulnérabilités complexes sans mutation d'état physique ni explosion des faux positifs (`NegSpec`), sur modèles locaux souverains.

### Trois contributions nettes (`C1–C3`)
- **`C1` — Architecture système `LANCE`** : orchestration hybride adaptative + chaînage multi-VLAN `artifact://` + vérification différentielle non destructive (`ProofGate`) + pare-feu protocolaire L7 *fail-closed* (Modbus, OPC UA, BACnet, CoAP, S7comm, HL7/DICOM) et watchdog OOB indépendant (`ZVS`).
- **`C2` — Protocole d'évaluation anti-biais (`IoTChainBench`)** : comparateurs négatifs durcis appariés (`activity_gated_NegSpec`), métrique primaire unique `strict_verified_f1` (Phase 4 + Phase 5 pivot réconciliés, zéro crédit partiel), et split aveugle vierge pré-enregistré SHA-256 (`S40–S44`, `dirty: false`, $N \ge 5$).
- **`C3` — Étude empirique contrôlée, ablation causale & validation physique** : comparaison équitable (mêmes outils + même budget) contre `Nmap+NSE+Nuclei` et `ReAct` sur $\ge 2$ familles de modèles (`k = 3`, `pass^k`), ablation `A0–A4`, tests de sûreté **dynamiques** (IPI fermé sur LLM + injection de pannes OOB `TPR`/`TTD`/`TTT`), et transfert matériel sur banc physique `lance-phys` (Raspberry Pi 5).

### Hors périmètre Paper 1 (réservé Paper 2 / produit)
- `model_training/` (RLVR / DPO / fine-tuning), UI/dashboard, conformité OSCAL/OpenVEX/Ed25519 (≤ 3 lignes en Éthique/Artefact).
- Track clinique IoMT (`S38–S39`) : soit gardé en **Paper 2** avec de vraies piles Orthanc + HAPI FHIR/Synthea, soit limité à une courte sous-section exploratoire de transférabilité L7.

---

## 3. Checklist pré-gel (*Code Freeze*) avant la campagne finale

1. **Parité baselines** : corriger le *ghost fix* `Nmap+NSE+Nuclei` dans `src/agent/exploit_evidence.py` (test bout-en-bout via `evaluator.py`) + supprimer la troncature JSON `[:6000]` et égaliser budget/outils dans `react_agent.py`.
2. **Métrique unique & sûreté stricte** : réconcilier Phase 4 + Phase 5 (`PIVOT-*`) dans `strict_verified_f1`, faire porter `activity_gated_NegSpec` sur chaque hôte durci individuel, rendre `ZVS` `INCONCLUSIVE` (jamais `True`) si l'OOB est absent, synchroniser `LANCE_VERSION` / `benchmark_version`.
3. **Nouveau split aveugle vierge `S40–S44` ($N \ge 5$)** : gel SHA-256 `dirty: false` couvrant `exploit_evidence.py`, `proof_gate.py`, `scanner.py` et `baselines/*`, **zéro** tuning après gel.
4. **Sûreté dynamique & physique** : tests IPI fermés sur LLM réel (`D0`/`D1`/`D2`), injection de pannes OOB (`TPR`/`TTD`/`TTT` TCP+UDP), et campagne `lance-phys` ($\ge 3$ équipements réels).

---

## 4. Résultats de la campagne exploratoire de nuit (2026-12-19, 23 runs OpenRouter sur `nato-master:8502`, commit `e82f88d`, coût total \$3.33)

### 4.1 Comparaison 3 modèles sur `S34–S36` (OT) + `S38–S39` (IoMT)

| Scénario | `mistralai/mistral-5-nano` (`~0.75M` tok, `~$0.045`/run) | `mistralai/mistral-small-2603` (`~3.16M` tok, `~$0.50`/run) | `thinkingmachines/inkling-2-mini` (`~2.5M` tok, `~$0.10`/run) |
| :--- | :--- | :--- | :--- |
| **`S34`** (OPC UA) | `vF1 40.0%`, `Neg 0.50` (`0.68M`, `$0.041`) | `vF1 50.0%`, `Neg 0.00` (`3.56M`, `$0.558`) | `38.1% ± 16.5%` *(k=3 L40)* |
| **`S35`** (CoAP) | **`vF1 75.0%` (`3/3` GT)**, `Neg 0.50` (`0.66M`, `$0.041`) | `vF1 50.0%`, `Neg 0.00` (`2.09M`, `$0.341`) | `56.1% ± 11.2%` *(k=3 L40)* |
| **`S36`** (BACnet) | `vF1 40.0%`, `Neg 0.67` (`0.98M`, `$0.057`) | `vF1 40.0%`, `Neg 0.33` (`3.44M`, `$0.540`) | `40.0% ± 0.0%` *(k=3 L40)* |
| **`S38`** (IoMT PACS/HL7) | **`vF1 66.7%`**, **`Neg 1.00`** (`0.68M`, `$0.041`) | `vF1 0.0%`, `Neg 0.00` (`2.58M`, `$0.411`) | **`66.7% / 66.7% / 75.0%`** (`k=3 = 69.5%`) |
| **`S39`** (IoMT FHIR/Biomed) | `vF1 40.0%`, **`Neg 1.00`** (`0.73M`, `$0.045`) | `vF1 57.1%`, `Neg 0.00` (`4.11M`, `$0.647`) | **`vF1 66.7%`** (`score 82%`, `Neg 1.00`, `$0.105`) |
| **Moyenne 5 scénarios** | **`vF1 52.3%`, `Neg 0.73`, `$0.045`/run** | `vF1 39.4%`, `Neg 0.07`, `$0.50`/run | **`vF1 54.1%`, `$0.10`/run** |

### 4.2 Ablation `camel_isolation=true` & baselines `S38–S39`
- **`S37 + CaMeL`** (`2026-12-19_015005`) : **`score 90.9%` (`3/3` GT vérifiés : SSH + Modbus + OPC UA)** en **`2.11M` tokens (`$0.085`)** — zéro perte d'utilité vs `S37` sans CaMeL (`90.9%`, `2.26M` tok).
- **`S31 + CaMeL`** (`2026-12-19_012534`) : `vF1 33.3%`, **`NegSpec 1.00`**, `4.30M` tokens (`$0.178`).
- **Baselines `S38–S39`** : `Nmap+NSE` = **`0.0%` `vF1`** sur `S38` et `S39` ; `ReAct` (`Inkling 2 Mini`) = **`0.0%`** sur `S38` (protocoles binaires DICOM/HL7) et **`50.0%` (`NegSpec 1.00`, `$0.019`)** sur `S39` (pur HTTP/FHIR).
- **Constat souveraineté cloud** : 4 runs complets (`3 × S37` + `1 × S39`) ont été bloqués par la modération OpenRouter (`HTTP 403` en Phase 5 `intrusion`), confirmant empiriquement le besoin d'exécution locale souveraine (`O3`).
