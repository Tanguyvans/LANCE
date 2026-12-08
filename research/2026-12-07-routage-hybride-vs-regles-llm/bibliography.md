# Bibliographie & Positionnement (2025–2026)

Revue ciblée de la littérature récente (2024–2026) sur les agents LLM de pentest,
les benchmarks modulaires et la frontière entre scanners déterministes (`Nmap`,
`Nuclei`, règles) et agents LLM — réalisée le `2026-12-08`.

## 1. Benchmarks modulaires et évaluation d'agents

- **PentestEval** (*Benchmarking LLM-based Penetration Testing with Modular and Stage-Level Design*, `arXiv:2512.14233`, déc. 2025) — Décompose le pentest en 6 étapes (collecte, détection, filtrage, décision, exploitation, révision) sur 12 scénarios / 346 tâches. Montre que la modularité par étapes surpasse nettement les agents autonomes monolithiques.
- **CVE-Bench** (`arXiv:2503.17332`, UIUC Kang Lab, mars 2025 / ICML) — Benchmark de vulnérabilités web critiques réelles en sandbox Docker. Montre que sans *scaffolding* déterministe solide, les modèles frontière plafonnent sous 15–20 %.
- **Cybench** (Stanford / MIT, 2024–2025) — Benchmark CTF de bout en bout adopté pour l'évaluation des capacités cyber des modèles frontière (US/UK AISI).

## 2. Architectures hybrides et agents IoT

- **PentestGPT v2** (*What Makes a Good LLM Agent for Real-world Penetration Testing?*, arXiv, fév. 2026) — Distingue les échecs **Type A** (outils / exécution) et **Type B** (planification, contexte saturé, tunnel vision). Démontre que le *scaffolding* déterministe et la gestion d'état hybride pèsent souvent plus que la taille brute du modèle.
- **ALIoTh** (*Orchestrating Multi-Agent LLMs for Autonomous IoT Penetration Testing*, arXiv, nov. 2026) — Framework multi-agents IoT combinant Self-RAG et Graph-RAG pour l'exploitation multi-appareils (100 % LLM, sans routage Fast-Path déterministe).
- **VEXA_IoT** (*Autonomous IoT Vulnerability EXploitation using AI Agents*, arXiv, juil. 2026) — Évaluation d'agents autonomes LLM dédiés à l'exploitation IoT en environnement contrôlé.
- **Surveys 2026** : *A Survey of LLM-Driven Penetration Testing: Taxonomy, Co-Evolution, and Open Challenges* (juil. 2026) ; *LLM-Based Agents for Software and Systems Security: Approaches, Applications, and Assessment* (août 2026).

## 3. Frontière empirique Scanners déterministes vs Agents LLM

La littérature DAST / MCP (2025–2026) et nos propres mesures sur S1–S19 convergent :

| Classe de vulnérabilité | Scanners déterministes (`Nmap` / `Nuclei` / `Strong Rules`) | Agents LLM / Hybride |
|---|---|---|
| Découverte réseau, bannières, CVE connues, misconfigs standard (FTP anon, DB sans pass, headers, dir listing, Node-RED `:1880`) | **Supérieur** : vitesse machine, 0 token, haute précision | Doit déléguer au **Fast-Path** déterministe |
| Logique métier / API authentifiée (BOLA/IDOR, JWT scope, Mass Assignment — ex. **S15**) | **Bloqué** sans script sur-mesure par API | **Gain net** : lecture sémantique + chaînage dynamique |
| Chaînes multi-étapes inter-hôtes & multi-hop (**S17** OTA, **S18** SSRF→IAM, **S20** multi-hop, Phase 5) | **Structurellement limité** (pas d'adaptation ni de pivot autonome) | **Conditionné au partage d'état inter-étapes** (levier identifié sur S17/S18) |

## 4. Positionnement original de LANCE

1. **Routage Hybride (Strong Fast-Path + Deep-Path LLM local 27B open-weight)** : réduit de **62–63 %** les tokens sur S3/S11 tout en maintenant ou améliorant le rappel — 100 % hors ligne (labo isolé / Raspberry Pi).
2. **Baseline honnête (`Strong Rules`)** : renforcer `Rules` sur les vérifications déterministes standard (CVE bannières, FTP anonyme, MariaDB/MySQL sans mot de passe, Node-RED `:1880`, directory listing) évite tout biais de « baseline faible » **tout en renforçant simultanément le Fast-Path de Hybride**.
3. **Propagation d'état inter-hôtes en Phase 4** : prochain levier architectural pour débloquer les chaînes multi-étapes (S17/S18) là où aucun scanner à signatures ne peut opérer.
