# Documentation LANCE

Ce dossier regroupe les descriptions du système, les contrats retenus et les
guides d'utilisation. Les hypothèses, revues bibliographiques et protocoles
proposés sont regroupés dans les [dossiers de recherche](../research/README.md).
Le [rapport d'état du projet (Checkpoint 5)](../research/2026-12-17_1854_checkpoint5/etat.pdf)
résume où en est le projet : ce qui est construit, ce qui est mesuré, et ce qui
reste. C'est un **état au 17 décembre 2026, non contractuel** : il ne remplace pas
les contrats de référence ci-dessous et ne fait pas autorité sur le comportement
courant.
L'[évaluation comparative LANCE 4.16](../research/2026-12-15-lance416-comparative-evaluation/README.md)
mesure la frontière empirique entre `Rules`, `Hybride` et `Full LLM` sur les
scénarios multi-sauts, OWASP et OT ; ses propositions restent distinctes de la
référence implémentée.

## Organisation

Pour lancer une découverte ou un audit sans modèle depuis l’interface, voir le
[catalogue des procédures et le lancement guidé](architecture/run-modes.md#catalogue-et-lancement-guidé).

| Dossier | Contenu |
| --- | --- |
| `architecture/` | Fonctionnement du pipeline, livrables et mécanismes de reprise |
| `guides/` | Accès à l'application, fournisseurs et scénarios manuels |
| `benchmark/` | Scénarios, contrats d'évaluation et procédures de comparaison |
| `training/` | Boucle d'apprentissage, espaces de travail et service des modèles |
| `images/` | Illustrations utilisées par la documentation |

## Benchmark et évaluation

La [documentation du benchmark V1](benchmark/v1/README.md) est le point d'entrée :

- [Scénarios](benchmark/v1/scenarios.md) : corpus `3.4.0` (`S1–S39`, tiers `L0`–`L4`, dont le blind split `S34–S37` et la piste clinique `iomt` `S38–S39`), topologies, vérités terrain et séparation dev/test.
- [Catalogue des attaques](benchmark/catalogue-attaques.md) : familles, objectifs `S1–S39`, simulations et propositions hors couverture actuelle.
- [Évaluation](benchmark/v1/evaluation.md) : détection, preuves, intrusion et interprétation des métriques.
- [Exécution](benchmark/v1/execution.md) : lancer un run, lire son statut, ses coûts et ses diagnostics.
- [Guide CLI D1/A1](benchmark/agent-vs-automation-cli.md) : analyse et vérification sur inventaire public commun, évaluation et comparaison d'une paire.
- [Qualification SSH V2](benchmark/agent-vs-automation-cli.md#qualification-native-vérifiée-le-15-octobre-2026) : quatre bras réels script/Qwen validés le 15 octobre ; portée de calibration bornée, hors campagne confirmatoire M-T.
- [Qualification MQTT V2](benchmark/agent-vs-automation-cli.md#qualification-mqtt-réelle-vérifiée-le-19-octobre-2026) : quatre bras réels script/Qwen sur Mosquitto, cas F0/F1, validés le 19 octobre ; même portée bornée.
- [Guide de campagne](benchmark/agent-vs-automation-campaign.md) : parcours d’une paire règles/LLM dans l’interface, politique D1 bornée, manifeste du pilote de 24 essais, bilan et revue indépendante des preuves.
- [Index dérivé des étiquettes](benchmark/derived-index.md) : axes expérimentaux calculés depuis les vérités terrain (type, chaînage, surface, bruit), sans modifier catalogue ni vérités terrain.

Le corpus ci-dessus est le matériel du benchmark ; les questions ouvertes et les
résultats mesurés vivent dans [`research/`](../research/README.md) (voir
notamment l'[évaluation comparative LANCE 4.16](../research/2026-12-15-lance416-comparative-evaluation/README.md)
et l'[audit critique du 18 décembre 2026](../research/2026-12-18_1155_audit_critique_et_pistes_v417/README.md)).

« V1 » nomme cette référence documentaire, pas le numéro de chaque correction du
catalogue. Sa date, sa base Git et ses limites sont précisées dans son
introduction. Les guides D1/A1 décrivent les outils disponibles ; la présence
d'un manifeste de pilote ne signifie pas que la campagne a été exécutée.
Le [catalogue IoTChainBench](../benchmarks/README.md) (`3.4.0`) est la source de
vérité des scénarios `S1–S39` et des tiers `L0`–`L4`.

## Architecture et développement

- [Pipeline organisé par phase](../src/agent/phases/README.md).
- [Modes d'exécution et frontière avec l'application](architecture/run-modes.md).
- [Isolation des livrables par run](architecture/run-artifacts.md).
- [Rédaction du rapport par sections](architecture/report-writing.md).
- [Reprise de la phase 1 après troncature](architecture/phase1-graph-recovery.md).
- [Reprise de la phase 3 par blocs](architecture/phase3-block-recovery.md).
- [Gate anti-no-op de la phase 5 en profil full](architecture/phase5-noop-gate.md).
- [Tests automatisés](../tests/README.md).

## Utilisation et infrastructure

- **[Current infrastructure (hosts, roles, ports, and Tailscale)](guides/current-infrastructure.md)** *(entry point with diagram)*.
- [Branches et instances de développement sur nato](guides/development-instances.md).
- [LLM UMONS : connexion, choix des modèles et dépannage](guides/umons-llm.md).
- [Reprise hôte `nato-master`](guides/host-recovery-nato-master.md).
- [Déploiement partenaire (Docker, Ollama local, offline et ports)](guides/partner-deployment.md).
- [Smoke test d'installation conteneur — Niveau 1](guides/install-smoke-test.md).
- [Répétition réseau réel et appareil physique — Niveau 2](guides/level2-network-test.md).
- [Authentification et fournisseurs d'exécution](guides/provider-auth.md).
- [Session administrateur de 8 heures](guides/admin-session.md).
- [Scénarios manuels hors catalogue](guides/manual-scenarios.md).
- [Infrastructure Ansible](../benchmarks/ansible/README.md).

Pour les commandes de laboratoire et de déploiement, respecter la
[cible et les autorisations du dépôt](../AGENTS.md#cible-dexécution-et-de-déploiement).

## Entraînement et modèles

- [Entraînement des modèles et experts MoE](../model_training/README.md).
- [Boucle d'apprentissage](training/learning-loop.md).
- [Espaces de travail d'entraînement](training/workspaces.md).
- [HMoE et OpenWebUI](training/hmoe-openwebui.md).
