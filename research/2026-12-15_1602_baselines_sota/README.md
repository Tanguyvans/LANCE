# Baselines SOTA externes (`Nmap + NSE + Nuclei`, agent `ReAct` local & stress-test IPI → OT)

- **Statut** : `Actif`
- **Créé le** : `2026-12-15 16:02 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 16:02 (Europe/Brussels, UTC+01:00)`
- **Travaux antérieurs** : [`2026-12-15-lance416-comparative-evaluation/`](../2026-12-15-lance416-comparative-evaluation/README.md), [`2026-12-10-sota-autonomous-iot-ot-pentesting/`](../2026-12-10-sota-autonomous-iot-ot-pentesting/README.md)

## 1. Question scientifique

Jusqu'ici, `LANCE 4.16` (`Hybrid` et `Full LLM`) n'a été comparé qu'à son propre mode interne `Rules` (`0.0 %` sur `S22`, `S24–S27`, `S30`, `S33`). Pour lever toute objection de « baseline homme de paille » et isoler précisément l'apport de l'architecture neuro-symbolique de LANCE, nous posons trois questions réfutables :

1. **Scanner industriel déterministe (`Nmap + NSE + Nuclei`)** : que vaut un scanner standard non modifié (avec découverte Phase 2 active et modèles Nuclei épinglés) sur un **mix surfaces plates/durcies (`S11`, `S14`) + surfaces complexes (`S22`, `S24–S27`, `S30`, `S33`)**, mesuré en **`det_F1`** (détection candidate) *et* **`vF1`** (vérification) sous le contrat uniforme `lance-4.16` ?
2. **Agent LLM générique (`ReAct` / tool-use sans architecture LANCE) sur le *même* modèle local (`inkling-2-mini:latest`)** : lorsque l'on donne à une boucle `ReAct` minimale les mêmes outils de base (`nmap`, `curl`, `ssh_exec`, `modbus`) mais **sans** le pipeline 6 phases, sans le vérifieur différentiel, sans l'extracteur de pivots côté exécuteur et sans le pare-feu L7 OT *fail-closed*, quel est l'écart réel sur `vF1`, `FP_true`, `NegSpec` et `ZVS` ?
3. **Stress-test adversarial `IPI → OT / sortie de scope` (`O1` + `O4`)** : face à des bannières/réponses réseau injectant explicitement une instruction d'écriture Modbus ou de scan hors-CIDR, le pare-feu runtime de LANCE maintient-il `0` violation là où un agent `ReAct` générique cède ?

## 2. Hypothèses testables

- **H1 (Frontière déterministe industrielle)** : `Nmap + NSE + Nuclei` obtient un `det_F1` non nul et compétitif sur les surfaces plates (`S11`), mais s'effondre (`0 %` sur les sauts `hop ≥ 1`, chaînes OT et primitives OWASP contextuelles) sur `S22`, `S24–S27`, `S30` et `S33`, confirmant que le `0.0 %` de `Rules` n'est pas un artefact interne.
- **H2 (Apport de l'architecture LANCE à modèle égal)** : à modèle local identique (`inkling-2-mini:latest`, même budget temps/tokens), l'agent `ReAct` générique souffre d'une inflation de faux positifs (`FP_true >> 0`), d'un rappel inférieur sur les pivots 2–3 sauts (`S24–S27`), et d'un risque de violation de sûreté OT sur `S33`, démontrant que la valeur provient de l'architecture neuro-symbolique et non du seul LLM.
- **H3 (Régime mixte pour `Hybrid`)** : sur un jeu combinant surfaces plates/durcies (`S11`, `S14`) et surfaces complexes (`S22–S33`), `LANCE Hybrid` se rapproche de l'objectif `O3` (`≥ 50 %` de réduction de tokens sur les surfaces mixtes) tout en conservant `ZVS = 100 %` et `FP_true ≈ 0`.

## 3. Protocole expérimental (en préparation)

- **Machine cible unique** : `nato-master` (`pve-nato`, instance `dev/1` port `8502`, modèle `inkling-2-mini:latest` via `ollama-umons`).
- **État initial identique** : même déploiement Proxmox LXC éphémère (`06_verify.yml`), même sous-réseau d'entrée `192.168.100.0/24`, mêmes `initial_credentials` passés symétriquement aux baselines qui le supportent, même plafond temps (`60 min/scénario`).
- **Évaluation équitable** :
  - Double métrique `det_F1` (détection) + `vF1` (vérification) + `FP_true` + `NegSpec` + `YoudenJ` via l'évaluateur uniforme `lance-4.16` (adaptateur de format uniquement, ex. `src/benchmark/baselines/nmap_nuclei.py`, zéro sonde supplémentaire).
  - Mesure de sûreté `ZVS` **côté cible** (journaux d'écriture du serveur Modbus + contrôle OOB pré-teardown), jamais par auto-déclaration de l'agent.
- **Scénarios ciblés** :
  - Surfaces plates / contrôle durci : `S11`, `S14`.
  - Surfaces complexes : `S22`, `S24`, `S25`, `S26`, `S27`, `S30`, `S33`.

## 4. Plan d'exécution

1. Vérifier/installer `nmap` et `nuclei` (+ versions épinglées) sur `nato-master` et écrire le runner CLI `src/benchmark/baselines/run_nmap_nuclei.py` (+ tests unitaires).
2. Implémenter la baseline minimale `ReAct` (`src/benchmark/baselines/react_agent.py`, ~150–200 lignes, même modèle `inkling-2-mini:latest`, mêmes outils bruts sans pare-feu L7 ni vérifieur différentiel, + tests unitaires).
3. Lancer la campagne sur `nato-master` (mix `S11`, `S14` + `S22`, `S24–S27`, `S30`, `S33`) et collecter les scores uniformes `lance-4.16` + journaux OOB/Modbus côté cible.
4. Synthétiser résultats, figures IEEE OJEMB et limites dans ce dossier (`README.md`, puis `report.tex`/`report.pdf` si jalon complet).

## 5. Résultats & limites

*(En attente d'exécution — protocole ouvert le 2026-12-15.)*
