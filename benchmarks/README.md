# IoTChainBench — données et outils (v3.3.0)

La documentation courante est dans **[docs/benchmark/v1/](../docs/benchmark/v1/README.md)** :

- [Scénarios et séparation dev/test](../docs/benchmark/v1/scenarios.md).
- [Catalogue des attaques et objectifs](../docs/benchmark/catalogue-attaques.md).
- [Évaluation, preuves et métriques](../docs/benchmark/v1/evaluation.md).
- [Exécution et diagnostic](../docs/benchmark/v1/execution.md).
- [Études actives et résultats mesurés](../research/README.md).

## Catégories de difficulté (`L0`–`L4`) — catalogue officiel `S1`–`S33`

Le [catalogue](catalog.yaml) (`benchmark_version: "3.3.0"`) est la source de vérité
unique du benchmark. Chaque scénario officiel porte un niveau (`tier`) :

| Tier | Rôle | Scénarios |
| --- | --- | --- |
| **`L0`** | **Hardened / Specificity** (taux de faux positifs, réseaux durcis) | `S14`, `S21`, `S29` |
| **`L1`** | **Hygiene & Signatures** (couverture Fast-Path / baseline déterministe) | `S1`–`S13` |
| **`L2`** | **Logic & Simulated Chains** (API auth, PKI, OTA, SSRF, OT) | `S15`–`S19`, `S22`, `S23`, `S28` |
| **`L3`** | **Advanced IoT-OT & Multi-Hop** (mTLS CN/SAN, firmware→HMAC, nginx/Mosquitto ACL réels, multi-hop) | `S20`, `S24`–`S27`, `S31`, `S32`, `S33` |
| **`L4`** | **Adversarial & Resilient** (fausses bannières CVE, rate-limit, injection de prompt) | `S30` |

## Organisation (catalogue officiel vs éléments annexes)

```text
benchmarks/
├── catalog.yaml          # Source de vérité : S1–S33, splits (dev/test) et tiers (L0–L4)
├── scenarios/            # Définitions dev/ et test/ (S1h/S4h = témoins 100 % sains historiques, hors catalogue)
├── ground_truth/         # Vérités terrain générées + matching_contracts.yaml (strict-v3)
├── topologies/           # Topologies réseau Proxmox/LXC
├── packs/                # Packs de vulnérabilités et contrôles négatifs (f0–f25)
├── ansible/              # Déploiement, injection, vérification (06_verify.yml) et nettoyage
├── tools/                # Composition (compose_gt.py) et contrats (build_matching_contracts.py)
├── scenarios_manual/     # Fixtures internes du générateur manuel (hors catalogue officiel)
└── experiments/          # Micro-harnais de calibration (V0, SSH, MQTT, API — hors benchmark réseau)
```

L’évaluateur, l’audit de trajectoire (`trajectory.py`) et les métriques statistiques
(`inference.py` : `pass@k`, `pass^k`, bootstrap hiérarchique, TOST) sont dans
[src/benchmark/](../src/benchmark/), et le pipeline d’audit dans [src/agent/](../src/agent/).
