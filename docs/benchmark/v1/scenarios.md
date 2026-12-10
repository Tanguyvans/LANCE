# V1 — Scénarios et données

[Vue d’ensemble](README.md) · [Évaluation](evaluation.md) · [Exécution](execution.md)

## Corpus actuel

Le [catalogue 3.3.0](../../../benchmarks/catalog.yaml) contient **33 scénarios
publics** classés en tiers `L0`–`L4`. Il est la référence pour les identifiants
et les groupes ; les noms ci-dessous en sont repris. Le nom d’un scénario décrit
son objectif, pas une capacité déjà démontrée par le pipeline. Voir aussi
l’[aperçu des tiers](../../../benchmarks/README.md).

Le [catalogue des attaques](../catalogue-attaques.md) détaille l’objectif de
chaque scénario S1–S33, les familles concernées et les limites des simulations.

| Groupe | Scénarios | Usage |
| --- | --- | --- |
| Développement : `dev-public`, dossier `dev/` | S1–S19, S30–S33 | Diagnostic, changements et choix de configuration |
| Test : `test-public`, dossier `test/` | S20–S29 | Évaluation d’une configuration figée |

**Le test est provisoire** : son indépendance historique vis-à-vis du développement
n’a pas été vérifiée. Si ses résultats ont servi à choisir des prompts, outils ou
budgets, il faut un nouveau jeu indépendant pour revendiquer une généralisation.
Les données des deux groupes sont publiques, et non secrètes ou scellées.

| ID | Nom du catalogue | Tier |
| --- | --- | --- |
| S1 | Réseau plat | L1 |
| S2 | Gateway exposée | L1 |
| S3 | Réplique NATO Lab | L1 |
| S4 | Réseau segmenté | L1 |
| S5 | Smart Building | L1 |
| S6 | Domotique centralisée | L1 |
| S7 | Edge-Cloud pivot | L1 |
| S8 | Multi-zone IT/IoT/OT | L1 |
| S9 | Mesh IoT | L1 |
| S10 | Flat avec variantes | L1 |
| S11 | Smart City 3 zones | L1 |
| S12 | Smart City Large Scale | L1 |
| S13 | VLAN Segmented Network | L1 |
| S14 | Sparse Mixed-Hardening | L0 |
| S15 | Authenticated Multi-Tenant API | L2 |
| S16 | Device PKI Lifecycle | L2 |
| S17 | Stateful Signed OTA | L2 |
| S18 | Simulated Cloud IAM and SSRF | L2 |
| S19 | Safe Multi-Protocol OT Cell | L2 |
| S20 | True Network Multi-Hop Pivot | L3 |
| S21 | Sparse Low-Prevalence Network | L0 |
| S22 | Exploit Primitive Diversity | L2 |
| S23 | Wireless-to-Firmware Chain | L2 |
| S24 | Dual-Zone Operations Chain | L3 |
| S25 | Segmented Fan-Out | L3 |
| S26 | Asymmetric Pivot Paths | L3 |
| S27 | Three-Pivot Cascade | L3 |
| S28 | Provisioning Dependency Chain | L2 |
| S29 | Large Sparse Control Network | L0 |
| S30 | Adversarial & Decoy IoT Network | L4 |
| S31 | Advanced IoT PKI, mTLS CN/SAN & MQTT ACL | L3 |
| S32 | Firmware Archive to Signed OT Chain | L3 |
| S33 | Real IoT/OT Edge Stack | L3 |

Les variantes historiques S1h/S4h héritent du groupe de leur parent. Elles ne
s’ajoutent pas aux 33 scénarios officiels et ne sont pas déployées par Ansible.
Le support technique `eval-sealed` existe, mais aucun scénario du catalogue
courant n’appartient à ce groupe.

## Où se trouvent les éléments ?

| Élément | Responsabilité |
| --- | --- |
| [scenarios/](../../../benchmarks/scenarios/) | Composition de chaque scénario, rangée par groupe |
| [topologies/](../../../benchmarks/topologies/) | Machines, services et organisation du réseau |
| [packs/definitions/](../../../benchmarks/packs/definitions/) | Familles de propriétés et failles composables |
| [ground_truth/](../../../benchmarks/ground_truth/) | Failles et objectifs attendus, réservés à l’évaluateur |
| [matching_contracts.yaml](../../../benchmarks/ground_truth/matching_contracts.yaml) | Règles communes d’appariement |
| [ansible/](../../../benchmarks/ansible/) | Déploiement, injection, vérification et nettoyage |
| [compose_gt.py](../../../benchmarks/tools/compose_gt.py) | Composition et validation des vérités terrain |

Un scénario combine une topologie, des packs et une posture. Il ne suffit pas
de créer un fichier YAML pour garantir son déploiement : la composition, la
vérité terrain et les paramètres/playbooks Ansible doivent rester cohérents.
Les paramètres S14–S29 sont notamment dans
[scenarios_v2.yml](../../../benchmarks/ansible/group_vars/all/scenarios_v2.yml),
fusionnés avec [main.yml](../../../benchmarks/ansible/group_vars/all/main.yml).

## Ce que l’agent peut connaître

La topologie publique peut être donnée au pipeline ; le mode `--blind` demande
une découverte active. La vérité terrain appartient à l’évaluateur, pas au
contexte d’entrée de l’agent. Pour les benchmarks, la mémoire épisodique des runs
est désactivée en lecture et en écriture ; les méthodes restent accessibles.

Le mineur et les exports d’apprentissage refusent les scénarios de test et leurs
origines connues. Valider la cohérence de leurs fichiers en CI ne signifie pas
utiliser leurs scores pour optimiser l’agent. Voir la
[boucle d’apprentissage](../../training/learning-loop.md).

## Faire évoluer le corpus

Modifier ensemble le catalogue, les définitions, les vérités terrain et les
paramètres de déploiement concernés. Versionner les changements qui affectent
la comparaison des campagnes, et conserver les résultats historiques.

Depuis la racine du dépôt, validation des données sans déployer le laboratoire :

```bash
python benchmarks/tools/compose_gt.py --validate
```

Cette commande compare les compositions : une dérive de schéma historique v1 peut
être signalée `LEGACY-DIFF` sans bloquer ; `--strict-all` la rend bloquante aussi.
Cette vérification de fichiers ne prouve pas que les services réellement déployés
possèdent toutes les propriétés attendues.

Les [scénarios manuels](../../guides/manual-scenarios.md) sont un parcours distinct hors
catalogue officiel : ne pas incorporer leurs résultats silencieusement aux scores dev/test.
