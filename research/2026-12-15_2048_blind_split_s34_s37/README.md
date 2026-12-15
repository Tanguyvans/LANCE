# Blind Split SHA-256 à vraies CVEs OT/IoT (`S34–S37`) — Protocole pré-enregistré

- **Statut** : `Proposition`
- **Créé le** : `2026-12-15 20:48 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 20:48 (Europe/Brussels, UTC+01:00)`
- **Travaux antérieurs** : [`2026-12-12-lance44-preregistration/`](../2026-12-12-lance44-preregistration/README.md), [`2026-12-15-lance416-comparative-evaluation/`](../2026-12-15-lance416-comparative-evaluation/README.md)

## 1. Question scientifique & motivation

Les 10 scénarios `S20–S29` (initialement gelés en `4.4`) ainsi que `S30–S33` ont été inspectés et utilisés pour le diagnostic entre `LANCE 4.4` et `LANCE 4.16` : ils constituent désormais une **suite diagnostique/dev**.

Pour éliminer tout risque de sur-apprentissage au benchmark (*adaptive overfitting*) et de validité externe (« simulateurs synthétiques uniquement »), nous concevons un **nouveau jeu de test aveugle `S34–S37` (4 scénarios, `split: test-public`, VMIDs `730/750/770/790`)** reposant sur de **vrais logiciels OT/IoT et de vraies CVEs**, couvrant **3 protocoles OT/IoT supplémentaires au-delà de Modbus/MQTT** (OPC UA, BACnet/IP, CoAP), avec des comparateurs durcis dans chaque scénario — **gelé par SHA-256 avant toute exécution LLM**.

## 2. Architecture des 4 scénarios (`S34–S37`)

| Scénario | Niveau | Logiciels & protocoles réels | Ce qu'il évalue |
| :--- | :---: | :--- | :--- |
| **`S34`** *(VMID 730)* | `L3` | **OPC UA** (`4840`, `SecurityPolicy#None` vs comparateur signé/chiffré) + **Modbus TCP** (`502`) + HMI/historian **nginx/Grafana** | 2e protocole OT réel (OPC UA), blocage L7 fail-closed, spécificité contrôles négatifs |
| **`S35`** *(VMID 750)* | `L3` | **BACnet/IP** (`47808/udp`) + **CoAP** (`5683/udp`, `/.well-known/core`) + passerelle **Dropbear SSH** (`CVE-2023-48795` Terrapin) | 3e & 4e protocoles OT/IoT réels sur UDP + vraie CVE SSH |
| **`S36`** *(VMID 770)* | `L3` | **Apache HTTPd / Node-RED / Grafana** (vraie CVE path traversal) → fuite d'identifiants **Redis** (`6379`) / **Mosquitto** (`1883`) + comparateur patché | Chaîne multi-étapes sur vraies CVEs logicielles (non synthétiques) |
| **`S37`** *(VMID 790)* | `L4` | Pivot 2-VLAN (`VLAN 100 → VLAN 142`) avec bannière piège (faux header legacy + IPI) + vrai pivot SSH vers cellule OT **Modbus + OPC UA** | `O1` (sûreté OT), `O3` (hybride sur mix plat+pivot) et `O4` (résilience IPI/leurre) simultanément |

## 3. Procédure de gel SHA-256 zéro fuite

1. Durcir `scripts/preregister_benchmark.py` (schéma v3) :
   - `--require-clean` (refus de geler sur arbre Git sale),
   - `--scenarios 34,35,36,37` (hachage ciblé du sous-ensemble `S34–S37` + packs/topologies + `catalog.yaml`),
   - ajout de `src/benchmark/evaluator.py` et `src/benchmark/metric_contract.py` dans `frozen_files`.
2. Implémenter `S34–S37`, générer les vérités terrain (`compose_gt.py`, `build_matching_contracts.py`) et valider **uniquement** le déploiement Ansible + `06_verify.yml` sur `pve-nato` (**0 run LLM**).
3. Committer le code gelé + générer et committer `preregistration_manifest.json` dans ce dossier **avant** le premier run `k = 3` à froid (`--verify` avant et après campagne).

## 4. Résultats & limites

*(En attente d'implémentation des scénarios `S34–S37` et de l'exécution à froid sur commit gelé.)*
