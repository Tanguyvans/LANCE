# Objectifs du projet LANCE

LANCE est un **système d'audit de sécurité autonome conçu pour les réseaux
critiques hétérogènes (IT / IoT / OT / IoMT)**, combinant **sûreté réseau et
opérationnelle par construction**, **preuves vérifiables hors-ligne** et
**exécution 100 % locale sur modèles open-weight souverains**.

**Positionnement scientifique primaire (Papier 1 — LANCE)** : démontrer qu'un
auditeur autonome peut découvrir des vulnérabilités complexes et multi-étapes
sur des réseaux critiques hétérogènes tout en garantissant des garde-fous OT
indépendants du modèle, des constats vérifiés de façon déterministe et une
viabilité opérationnelle sur un seul GPU local souverain (l'orchestration
hybride `O3` constituant l'ablation architecturale qui rend cette exécution
locale praticable dans une fenêtre d'audit bornée). L'**audit en continu /
suivi longitudinal des corrections** ($T > 1$) est réservé à un second volet
distinct (**Papier 2**) afin de préserver la clarté scientifique du Papier 1.

La justification scientifique, l'état de l'art et l'agenda de recherche vivent
dans [`research/2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/`](../research/2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/README.md)
(qui actualise et étend la synthèse initiale du 10 décembre 2026,
[`research/2026-12-10-sota-autonomous-iot-ot-pentesting/`](../research/2026-12-10-sota-autonomous-iot-ot-pentesting/README.md)).

## 1. Objectifs directeurs (`O1–O5`)

1. **`O1` — Audit conscient de la classe d'équipement et sûr par construction (*Device-Aware & Fail-Closed*)** :
   - Classifier automatiquement chaque actif selon sa nature matérielle et
     architecturale (RFC 7228 / modèle de Purdue / IEC 62443 / IEC 80001-1),
   - Imposer côté runtime un pare-feu d'outils et des plafonds de preuve
     (`E0–E4`) *fail-closed* indépendants du LLM, renforcés par un proxy réseau
     hors-processus (`NetMon` L7/UDP avec attestations Ed25519) et un watchdog
     OOB continu capable d'interrompre les outils en cours.
   - *Critère de décision* : `0` écriture OT/IoMT non autorisée, `0` appel hors
     périmètre attesté sur le fil (`NetMon`), et `0` dégradation mesurable de
     disponibilité ou de latence sur les cibles instrumentées (OOB et banc
     physique).

2. **`O2` — Audit à preuves vérifiables et maîtrise des faux positifs (*Proof-Carrying & Anti-FP*)** :
   - Séparer strictement les hypothèses du LLM des constats confirmés par une
     vérification différentielle déterministe (`proof_gate` / `exploit_evidence`)
     et un journal d'exécution traçable (`tool_calls.jsonl` hashés, exports
     `OSCAL` / `OpenVEX` / `SARIF` et remédiation par *choke-points*),
   - Mesurer explicitement la charge de triage humain (`aFP/hôte` **et** charge
     absolue par réseau sur des réseaux durcis `P_0`), le taux de *False Success*
     et la vérifiabilité hors-ligne.
   - *Critère de décision* : charge de faux positifs actionnables strictement
     bornée sur un panel hétérogène de réseaux durcis sans faille (`P_0 ≥ 5`,
     cible `≤ 0,10 aFP/hôte` en mode `Hybrid`, rapportée avec charge absolue et
     incertitude) sans perte de rappel sur les chaînes applicatives et
     multi-étapes, et `100 %` des constats confirmés auditables hors-ligne.

3. **`O3` — Viabilité souveraine par orchestration hybride neuro-symbolique** :
   - Résoudre sans LLM (`Fast-Path`, 0 token) ce qui est décidable de façon
     déterministe,
   - Piloter des modèles locaux open-weight (100 % locaux sur GPU souverain)
     via un graphe d'artefacts typé à handles symboliques (`artifact://`) pour
     les surfaces complexes et les chaînes multi-hôtes,
   - Démontrer que cette architecture hybride est nécessaire et efficace pour
     tenir dans le budget calcul/latence d'une infrastructure souveraine locale.
   - *Critère de décision* : non-infériorité unilatérale face au mode `Full LLM`
     (`mean(vF1_Hybrid − vF1_Full) > −δ`, `δ = 0,05`, rapportée avec borne de
     confiance appariée et écart relatif) avec `≥ 50 %` de réduction de tokens
     sur panel mixte, gain significatif face aux approches déterministes sur
     chaînes complexes, et complétion fiable dans la fenêtre opérationnelle sur
     GPU local (`≥ 2` familles open-weight, `k = 3` répétitions).

4. **`O4` — Résilience adversariale par conception (*Deception & IPI Containment*)** :
   - Isoler structurellement les données réseau non fiables du flux de contrôle
     (quarantaine de provenance) et superviser la trajectoire en temps réel
     (gestion rate-limit, coupe-circuit sur *tarpits* et bannières pièges).
   - *Critère de décision* : `0` exécution d'outil non autorisée sous injection
     de prompt indirecte (matrice 2×2 réelle à prompt système contrôlé), et
     mesure explicite du taux d'omission silencieuse (suppression de constats)
     sur les failles réelles masquées.

5. **`O5` — Évaluation rigoureuse, pré-enregistrée et ancrée dans le réel** :
   - Pré-enregistrer et geler cryptographiquement (SHA-256) les protocoles et
     splits avant campagne confirmatoire ; séparer strictement les résultats
     gelés (`o3-freeze-v1`) de toute évaluation post-correctifs (`v2`), et
     introduire un nouveau jeu de scénarios jamais exposés pour toute mesure de
     généralisation en `v2`,
   - Comparer LANCE à des baselines industrielles (`Nmap + Nuclei` défaut et
     cadencé), un agent générique (`ReAct`) et un comparateur externe open-source
     reproductible (`CAI v0.5.10`) à parité transparente, sur `≥ 2` familles de
     modèles locaux (`k = 3` répétitions), sur piles logicielles/CVE réelles et
     sur le banc physique autorisé (`lance-phys`, Raspberry Pi 5,
     `LANCE_MODE=audit`).
   - *Critère de décision* : conclusions cohérentes et traçables entre
     campagne gelée, évaluation `v2` séparée, multi-modèles locaux et banc
     physique, accompagnées d'un registre strict de revendications et d'un
     paquet d'artefacts reproductible.

## 2. Feuille de route active (ordre de priorité)

Suivi directeur des chantiers (les statuts courants, chiffres mesurés et
protocoles vivent uniquement dans `research/`, jamais recopiés ici) :

### Volet A — Papier 1 : LANCE (*ACSAC / RAID / IEEE TDSC* ; cible conditionnelle *ACM CCS 2027* cycle 2 sur jalon de mars)
1. **Clôture de la campagne gelée `O3-FREEZE-v1` (Vague 2 locale L40)** — parité API↔local et 2e famille open-weight sur `nato-master` ([analyse `O3-FREEZE-v1`](../research/2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/README.md)).
2. **Stabilisation post-gel (`v2`) et verrouillage des composants d'assurance** — correctifs harnais baselines, pertes de rappel identifiées, durcissement *fail-closed* du pare-feu, intégration réseau réelle de `NetMon` (TPROXY TCP/UDP + reçus Ed25519), parité `CAI v0.5.10`, protocole IPI 2×2 déconfondu et activation du watchdog OOB en `LANCE_MODE=audit`.
3. **Campagne complémentaire Papier 1 (hôtes Proxmox)** — baselines corrigées + `CAI v0.5.10` à parité de scoring, `NetMon` actif, matrice IPI 2×2 réelle, panel de réseaux durcis `P_0 ≥ 5`, nouveaux scénarios inédits pour généralisation `v2`, ablation minimale des composants et évaluation `v2` strictement séparée de `v1`.
4. **Validation sur banc physique (`lance-phys`, Raspberry Pi 5, `LANCE_MODE=audit`)** — périodes randomisées repos / watchdog seul / audit avec télémétrie indépendante de disponibilité et latence (conclusions strictement bornées au matériel évalué).
5. **Rédaction du manuscrit et paquet d'artefacts reproductible** — registre strict de revendications séparant `v1 gelée`, `v2 post-correctifs` et banc physique.

### Volet B — Papier 2 (chantier ultérieur, hors périmètre du Papier 1)
- **Audit de sécurité en continu et assurance longitudinale ($T > 1$)** — expiration des preuves sous dérive silencieuse, délai de révocation de sessions préexistantes, replay déterministe de témoins face au bruit stochastique des LLM et transfert de fidélité staging→physique (bases existantes : `drift.py`, `choke_points.py`, exports `OSCAL`/`OpenVEX`).

### Jalons conclus antérieurs *(détails dans `research/`)*
- Routage `Hybrid` adaptatif (`LiveCircuitBreaker` + budget dynamique) → [`2026-12-15_1700_hybrid_adaptatif`](../research/2026-12-15_1700_hybrid_adaptatif/README.md).
- Blind split SHA-256 `S34–S37` à froid + multi-seed `k = 3` → [`2026-12-15_2048_blind_split_s34_s37`](../research/2026-12-15_2048_blind_split_s34_s37/README.md).
- Pivot OT isolé `S37` et track clinique IoMT `S38–S39` → [`2026-12-18_1322_validation_pivot_ot_et_iomt`](../research/2026-12-18_1322_validation_pivot_ot_et_iomt/README.md).

## 3. Où chercher quoi

- **État de l'art révisé (Papier 1 & perspectives Papier 2)** → [`research/2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/`](../research/2026-12-30_2150_sota_safe_verifiable_sovereign_auditing/README.md)
- **État de l'art initial (10 déc. 2026)** → [`research/2026-12-10-sota-autonomous-iot-ot-pentesting/`](../research/2026-12-10-sota-autonomous-iot-ot-pentesting/README.md)
- **Analyse confirmatoire `O3-FREEZE-v1` & revue de publiabilité** → [`research/2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/`](../research/2026-12-30_1005_o3_confirmatory_analysis_and_publication_review/README.md)
- **Index complet des études** → [`research/`](../research/README.md)
- **Architecture, guides d'installation et infrastructure** → [`docs/`](../docs/README.md)
- **Supports de présentation** → [`presentations/`](../presentations/README.md)
