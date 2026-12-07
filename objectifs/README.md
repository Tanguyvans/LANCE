# Objectifs du projet LANCE

LANCE est un **outil d'audit de sécurité de réseaux IoT/OT autorisés**, conçu pour
combiner le meilleur des approches déterministes (rapides, reproductibles, sans coût
token) et des agents LLM locaux open-weight (capables de raisonner sur des surfaces
applicatives, des protocoles métier et des chaînes d'attaque multi-étapes).

## 1. Priorités

1. **Architecture Hybride (`Fast-Path` déterministe + `Deep-Path` LLM ciblé)** :
   - Résoudre sans LLM tout ce que les sondes déterministes couvrent proprement
     (signatures standard, contrôles de durcissement, vérifications concluantes),
   - Réserver le LLM aux surfaces complexes où il apporte une vraie valeur ajoutée
     (API authentifiées, logique d'autorisation, OTA/PKI, SSRF, interfaces IoT/OT
     custom, post-exploitation et pivots Phase 5),
   - Exposer les modes **`Full`**, **`Hybride`** et **`Rules`** de première classe
     dans l'API, le formulaire de lancement et le tableau Benchmark.
2. **Évaluation rigoureuse et honnête sur des cas d'usage réalistes** :
   - Cartographier empiriquement **où les scripts (`Rules`) suffisent**, **où le
     mode `Hybride` égale ou dépasse le `Full` à moindre coût**, et **où le LLM
     lui-même atteint ses limites** (réseaux classiques S1/S3/S11, réseaux durcis
     S14, API authentifiées S15, PKI/mTLS S16, Signed OTA S17, SSRF/IAM S18,
     multi-protocoles OT S19, pivots multi-sauts).
   - Consigner toutes les mesures, artefacts et limites dans
     [`research/`](../research/README.md) (étude active :
     [routage hybride vs règles et Full LLM](../research/2026-12-07-routage-hybride-vs-regles-llm/README.md)).
3. **Expérience opérationnelle & démonstration terrain** :
   - Déploiement fiable en laboratoire virtualisé (Proxmox) et sur réseau physique
     autorisé (`LANCE_MODE=audit`, Raspberry Pi / Docker),
   - Traçabilité complète des preuves, visualisation topologique 2D/3D et mode
     Replay hors ligne.

## 2. Où chercher quoi

- **Études, benchmarks, résultats et limites** → [`research/`](../research/README.md)
- **Architecture, guides d'installation et infrastructure** → [`docs/`](../docs/README.md)
- **Supports de présentation** → [`presentations/`](../presentations/README.md)
