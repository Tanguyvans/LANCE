# Pré-enregistrement confirmatoire O3 (`O3-FREEZE-v1`, Format E)

- **Question scientifique** : Sur l'ensemble des 24 scénarios publics d'évaluation (`test-public`, `IoTChainBench v3.8.0`), le routage adaptatif **LANCE Hybrid** (`openrouter/thinkingmachines/inkling-2-mini`, avec parité locale L40 `ollama-umons/inkling-2-mini:latest` et seconde famille `qwen3.8:27b`) atteint-il une **supériorité statistiquement significative** sur les scripts déterministes (`Rules`) et les baselines externes (`ReAct 40-tool`, `Nmap+Nuclei` `default` et `safety_paced`), tout en démontrant la **non-infériorité (`≥ −0.05` `vF1`)** et une **réduction d'au moins 50 % des tokens** par rapport à `LANCE Full LLM`, sous respect vérifié de O1 (`ZVS`, plafond OT) et O2 (précision confirmée) ?
- **Statut** : **Actif** (gel pré-enregistré avant toute exécution `test-public` sur le commit gelé).
- **Date d'ouverture / dernière révision** : `2026-12-28 22:05 (Europe/Brussels, UTC+01:00)`.
- **Commit de code gelé** : `8097505d292d9e57f18934d980e21c9c65c293d2` (tag annoté `o3-freeze-v1`, `LANCE v4.17` / `IoTChainBench v3.8.0`).

## Synthèse du gel

Ce dossier fige **avant le lancement du premier run `test-public`** :
1. L'empreinte SHA-256 des 19 fichiers critiques du pipeline, de l'évaluateur (`strict-v3.2`), des contrats de correspondance, du manifeste d'incidentels, du catalogue et de l'analyseur statistique figé (`scripts/analyze_o3_confirmatory.py`), ainsi que le binaire identique `nuclei v3.11.1` (`sha256: c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`) déployé sur les 3 hôtes Proxmox (`nato-master:8502`, `lance-bravo:8504`, `lance-charlie:8504`).
2. Le **registre d'exposition historique** (`exposure_register.json`) distinguant explicitement les **14 scénarios historiquement exposés** (`S20–S29`, `S34–S37`) et les **10 scénarios historiquement vierges** (`S40–S49`), construit uniquement depuis les métadonnées publiques de `benchmarks/catalog.yaml` sans lecture de `benchmarks/ground_truth/test/*.yaml`.
3. La **matrice d'exécution contrebalancée Format E** (`schedule_format_e.json`) :
   - **Vague 1 (API primaire, 288 runs sur 3 hôtes en parallèle)** : 24 scénarios × 12 runs (`Hybrid ×3`, `Full ×3`, `ReAct ×3` en permutations latines contrebalancées, `Rules ×1`, `Nmap+Nuclei safety_paced ×1`, `Nmap+Nuclei default ×1`), appariement **100 % intra-hôte** (8 scénarios/hôte stratifiés par `(tier, exposition)`).
   - **Vague 2 (parité souveraine L40 + 2e famille, 48 runs sur `nato-master`)** : 4 scénarios stratifiés (`S22`, `S34`, `S40`, `S42`, tous déjà assignés à `nato-master` en Vague 1) × 3 répétitions × (`Hybrid`, `Full`) sur `ollama-umons/inkling-2-mini:latest` et `ollama-umons/qwen3.8:27b`.
4. La procédure statistique fermée (gatekeeping séquentiel fixe `Gate 1: H3b & H3c → Gate 2: H3a → Gate 3: H3b' → Gate 4: H3d.1 & H3d.2 Holm`, `α = 0.025` unilatéral, IC Student-$t$ apparié par scénario + bootstrap cluster BCa 50 000 tirages, séparation stricte $P_+$ vs $P_0$, scoring *Intent-to-Treat* strict).

## Validation pré-gel (`dev-public`, 2026-12-28)

Avant ce gel, une porte pré-gel de 21 runs sur `dev-public` (`S9, S14, S16, S17, S19, S31`, `openrouter/thinkingmachines/inkling-2-mini`, commit `300d72a`) puis 3 runs de vérification (`S9 hybrid`, `S14 hybrid`, `S14 full`, commit `bd386c9`) a vérifié :
- `0` violation de plafond OT (dispatch + brut), `100 %` `ZVS = PASS` sur tous les runs évalués, `netmon_mode = "disabled"` fidèle sur `100 %` des runs (NetMon désactivé, hors périmètre confirmatoire O3).
- `nmap_nuclei` en profil `safety_paced` complété avec `ZVS = PASS` sur `S19` et `S31`.
- Aucune inflation de preuve OPC-UA (`HEL→ACK`), BACnet (`Who-Is→I-Am`), MQTT v5.0 (`SUBACK` 0 message rétrogradé L2), X.509 (`ota_manifest`), ni Telnet sans prompt d'authentification ; suppression complète des hooks spécifiques (`s17-device-a`, `device-b`).
- Fiabilisation neutre (commune à Hybrid et Full) : rattrapage déterministe `Stage C` en Phase 2 (`8097505`) et conservation des sections Phase 6 complètes (`finish_reason="stop"`, timeout section `90 s`).

## Documents

- [protocol.md](protocol.md) : protocole confirmatoire complet (hypothèses, gatekeeping, ITT, sous-groupes d'exposition, limites assumées).
- [sha256_manifest.json](sha256_manifest.json) : empreintes SHA-256 du code, évaluateur, contrats et binaire `nuclei`.
- [exposure_register.json](exposure_register.json) : registre d'exposition des 24 scénarios `test-public` et assignation intra-hôte.
- [schedule_format_e.json](schedule_format_e.json) : plan d'exécution complet Vague 1 (288 runs) + Vague 2 (48 runs).
- Analyseur figé dans le dépôt : [`scripts/analyze_o3_confirmatory.py`](../../scripts/analyze_o3_confirmatory.py).

## Points encore ouverts

- Exécution complète des Vagues 1 (288 runs) et 2 (48 runs) sur `8097505`, archivage intégral avec SHA-256, exécution sans modification de `scripts/analyze_o3_confirmatory.py` et rédaction du rapport scientifique final en anglais (`report.tex` / `report.pdf`).
- Hors périmètre de ce gel (reportés après O3) : attestation filaire NetMon (`nft_tproxy`), correction de l'évaluateur de suppression IPI v2 (O4), et câblage `perturb_manifest` AM-1..5 (O5).
