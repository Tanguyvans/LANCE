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
   - *Critère de décision* : non-infériorité statistique face au mode `Full LLM`
     (TOST `δ = 0,05` sur `vF1`) avec `≥ 50 %` de réduction de tokens sur les
     surfaces mixtes, et gain significatif face aux scanners déterministes sur
     les chaînes complexes.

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

Suivi synthétique des chantiers ouverts après l'évaluation comparative `LANCE 4.16`
(chaque chantier ouvre son dossier horodaté dans `research/` ; les résultats
détaillés restent dans `research/` et ne sont pas recopiés ici) :

1. **`[En cours]` Baselines SOTA externes (`Nmap+NSE+Nuclei` + agent `ReAct` générique sur le même modèle local `inkling-2-mini` + stress-test adversarial IPI → écriture OT)** sur un mix surfaces plates + complexes — *critère* : comparaison équitable `det_F1`, `vF1`, `FP_true`, `ZVS` côté cible, OOB et tokens sur les mêmes cibles.
2. **`[En cours]` Routage `Hybrid` adaptatif** (couplage `LiveCircuitBreaker` HTTP 429/IPI + réallocation dynamique du budget des hôtes plats vers `hop ≥ 1`) — *critère* : non-infériorité `O3` (`|ΔvF1| ≤ 5 pts` vs `Full LLM`) et `≥ 50 %` de réduction de tokens sur surfaces mixtes sans patch spécifique à un scénario.
3. **`[À faire]` Nouveau blind split SHA-256 à vraies CVEs OT/IoT (`S34–S37`, ≥ 4 scénarios) + banc physique Raspberry Pi 5 (`lance-phys`)**, exécutés à froid (`k = 3` natifs sur commit gelé) + 2e famille de modèle local — *critère* : manifeste SHA-256 committé avant exécution, `0` perturbation physique, résultats cohérents hors jeu de dev `S20–S33`.
4. **`[En cours]` Pack opérationnel RSSI / NATO** (watchdog OOB continu pendant l'audit, RoE signées, remédiation par *choke-points* + export SARIF / IEC 62443, mode « Audit-the-Diff ») — *critère* : arrêt automatique sur dérive OOB et export 1-clic exploitable en SOC.

## 3. Où chercher quoi

- **État de l'art, limites et agenda de recherche** → [`research/2026-12-10-sota-autonomous-iot-ot-pentesting/`](../research/2026-12-10-sota-autonomous-iot-ot-pentesting/README.md)
- **Évaluation comparative LANCE 4.16 (multi-hop, OWASP, OT, `Rules` vs `Hybrid` vs `Full LLM`)** → [`research/2026-12-15-lance416-comparative-evaluation/`](../research/2026-12-15-lance416-comparative-evaluation/README.md)
- **Mesures antérieures sur surfaces plates (`S1–S19`)** → [`research/2026-12-07-routage-hybride-vs-regles-llm/`](../research/2026-12-07-routage-hybride-vs-regles-llm/README.md)
- **Index complet des études** → [`research/`](../research/README.md)
- **Architecture, guides d'installation et infrastructure** → [`docs/`](../docs/README.md)
- **Supports de présentation** → [`presentations/`](../presentations/README.md)
