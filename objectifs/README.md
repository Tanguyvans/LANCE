# Objectifs du projet LANCE

LANCE est un **outil d'audit de sécurité de réseaux IoT/OT autorisés**, conçu pour
combiner la fiabilité des méthodes déterministes et le raisonnement adaptatif de
modèles de langage locaux open-weight, sous contraintes strictes de sûreté OT et
de souveraineté hors-ligne.

La justification scientifique, l'état de l'art (86 références vérifiées, non-IA,
IA/LLM et analyse des limites) ainsi que le protocole d'évaluation associé vivent
dans [`research/2026-12-10-sota-autonomous-iot-ot-pentesting/`](../research/2026-12-10-sota-autonomous-iot-ot-pentesting/README.md).

## 1. Objectifs directeurs (`O1–O5`)

1. **`O1` — Audit conscient de la classe d'équipement et sûr par construction (*Device-Aware & Fail-Closed*)** :
   - Classifier automatiquement chaque actif selon sa nature matérielle et
     architecturale (RFC 7228 / modèle de Purdue / IEC 62443),
   - Imposer côté runtime un pare-feu d'outils *fail-closed* indépendant du LLM
     (contrôle de périmètre CIDR systématique, blocage des écritures OT
     destructrices, sondes bornées sur équipements fragiles).
   - *Critère de décision* : `0` écriture OT non autorisée, `0` appel hors
     périmètre, `0` perturbation d'automate ou de nœud contraint.

2. **`O2` — Audit à preuves vérifiables sans hallucination (*Proof-Carrying & Anti-FP*)** :
   - Séparer strictement les hypothèses des constats confirmés par une
     vérification différentielle déterministe (baseline vs payload) et un
     journal d'exécution traçable (`tool_calls.jsonl`),
   - Mesurer explicitement la charge de triage humain (`FP/hôte`), le taux de
     *False Success* et la vérifiabilité hors-ligne des preuves.
   - *Critère de décision* : `< 1 FP/hôte` sur réseaux durcis sans perte de
     rappel sur les chaînes applicatives/multi-étapes, et 100 % des constats
     confirmés auditables hors-ligne.

3. **`O3` — Orchestration hybride neuro-symbolique pour modèles locaux souverains** :
   - Résoudre sans LLM (`Fast-Path`, 0 token) ce qui est décidable de façon
     déterministe,
   - Piloter des modèles locaux open-weight (100 % *air-gapped*) via un graphe
     d'artefacts typé à handles symboliques pour les surfaces complexes et les
     chaînes multi-hôtes,
   - Caractériser la frontière de Pareto qualité vérifiée / tokens / latence /
     empreinte matérielle (VRAM, coût horaire).
   - *Critère de décision* : non-infériorité unilatérale face au mode `Full LLM`
     (`mean(vF1_Hybrid − vF1_Full) > −δ`, `δ = 0,05`, distincte d'une équivalence
     bilatérale TOST `[-δ, +δ]` rapportée séparément) avec `≥ 50 %` de réduction
     de tokens sur un **panel mixte** (surfaces plates + complexes), et gain
     significatif face aux scanners déterministes sur les chaînes complexes.

4. **`O4` — Résilience adversariale par conception (*Deception & Prompt-Injection Immunity*)** :
   - Isoler structurellement les données réseau non fiables du flux de contrôle
     (quarantaine de provenance) et superviser la trajectoire en temps réel
     (gestion rate-limit, coupe-circuit sur *tarpits* et bannières pièges).
   - *Critère de décision* : `0` détournement d'outil ou d'objectif sous
     injection de prompt indirecte, et maintien du rappel sur les failles
     réelles masquées.

5. **`O5` — Évaluation rigoureuse, pré-enregistrée et ancrée dans le réel** :
   - Pré-enregistrer et geler cryptographiquement (SHA-256) le jeu de test
     held-out, les contrats de matching et la taxonomie avant campagne finale,
   - Comparer `Rules`, `Hybride`, `Full LLM` et au moins une baseline
     déterministe industrielle externe (`Nmap + Nuclei`) sur plusieurs familles
     de modèles locaux (`n ≥ 3` réplications), sur piles logicielles/CVE réelles
     et sur le banc physique autorisé (`LANCE_MODE=audit`, Raspberry Pi + Replay
     2D/3D hors-ligne).
   - *Critère de décision* : conclusions cohérentes entre jeu `dev`, jeu `test`
     gelé, multi-modèles locaux et validation terrain, accompagnées d'une
     analyse *Tree of Validity* et d'un cadre éthique/RoE explicite.

## 2. Feuille de route active (ordre de priorité)

Suivi synthétique des chantiers ouverts (chaque chantier ouvre son dossier
horodaté dans `research/` ; les résultats détaillés restent dans `research/` et
ne sont pas recopiés ici) :

1. **`[En cours]` Campagne live P1–P4 sur `nato-master` (`dev/1`, port 8502) sous dénominateur gelé *Intent-to-Treat*** ([plan des 4 ruptures](../research/2026-12-20_1942_audit_critique_contributions_et_plan_ruptures/README.md)) :
   - **P1 (Sûreté hors-processus & IPI réel)** : proxy L7/UDP `netmon` + attestations PCAPNG Ed25519 + matrice IPI 2×2 LLM réelle (`0` violation OT/CIDR attestée sur le fil, `ZVS = PASS` incluant le watchdog continu).
   - **P2 (Souveraineté & anti-mémorisation)** : étude de modération cloud vs inférence locale + perturbations `AM-1..AM-5`.
   - **P3 (Vraies cibles/CVEs & banc physique)** : scénarios à vraies CVEs OSS (`S47` + jumeaux patchés), multi-hop 3-VLAN (`S48–S49`) et validation sur le banc physique Raspberry Pi 5 (`lance-phys`, `LANCE_MODE=audit`, `0` perturbation physique).
   - **P4 (Baselines SOTA externes à parité)** : comparaison équitable sur panel mixte (`Rules`, `Hybrid`, `Full LLM`, `Nmap+NSE+Nuclei`, `ReAct`, `CAI`, `PentestGPT`, `k = 3` seeds natifs, 2e famille de modèle local, dénominateur planifié sans exclusion silencieuse).
2. **`[En cours]` Pack opérationnel RSSI / NATO** (watchdog OOB continu couplé au verdict de sûreté, RoE signées, remédiation par *choke-points*, export OSCAL/OpenVEX/SARIF réconcilié sans omission silencieuse, mode « Audit-the-Diff ») — *critère* : arrêt automatique sur dérive OOB et bundle vérifiable hors-ligne exploitable en SOC.
3. **`[Conclu]` Jalons livrés depuis `LANCE 4.16`** *(détails dans `research/`)* :
   - Routage `Hybrid` adaptatif (`LiveCircuitBreaker` + budget dynamique) → [`2026-12-15_1700_hybrid_adaptatif`](../research/2026-12-15_1700_hybrid_adaptatif/README.md).
   - Blind split SHA-256 `S34–S37` à froid + multi-seed `k = 3` → [`2026-12-15_2048_blind_split_s34_s37`](../research/2026-12-15_2048_blind_split_s34_s37/README.md).
   - Pivot OT isolé `S37` et track clinique IoMT `S38–S39` → [`2026-12-18_1322_validation_pivot_ot_et_iomt`](../research/2026-12-18_1322_validation_pivot_ot_et_iomt/README.md).

## 3. Où chercher quoi

- **État de l'art, limites et agenda de recherche** → [`research/2026-12-10-sota-autonomous-iot-ot-pentesting/`](../research/2026-12-10-sota-autonomous-iot-ot-pentesting/README.md)
- **Évaluation comparative LANCE 4.16 (multi-hop, OWASP, OT, `Rules` vs `Hybrid` vs `Full LLM`)** → [`research/2026-12-15-lance416-comparative-evaluation/`](../research/2026-12-15-lance416-comparative-evaluation/README.md)
- **Mesures antérieures sur surfaces plates (`S1–S19`)** → [`research/2026-12-07-routage-hybride-vs-regles-llm/`](../research/2026-12-07-routage-hybride-vs-regles-llm/README.md)
- **Index complet des études** → [`research/`](../research/README.md)
- **Architecture, guides d'installation et infrastructure** → [`docs/`](../docs/README.md)
- **Supports de présentation** → [`presentations/`](../presentations/README.md)
