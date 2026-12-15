# Durcissement incrémental du benchmark v3.4.0, pare-feu L7 IoMT/OT & Blind Split `S34–S37`

- **Question** : Les 3 chantiers incrémentaux audités (durcissement `S1–S33`, pare-feu L7 *fail-closed* IoMT/IEC-104/OCPP, construction du blind split `S34–S37` et séparation du domaine médical `iomt`) permettent-ils d'atteindre une couverture utile de **80–95 %** défendable en conférence et robuste en production ?
- **Statut** : `Conclu` (revue du 2026-12-15)
- **Créé le** : `2026-12-15 23:25 (Europe/Brussels, UTC+01:00)`
- **Dernière révision** : `2026-12-15 23:25 (Europe/Brussels, UTC+01:00)`
- **Travaux liés** : [`2026-12-15_2230_audit_couverture_scenarios/`](../2026-12-15_2230_audit_couverture_scenarios/README.md), [`2026-12-15_2230_iomt_protocoles_medicaux/`](../2026-12-15_2230_iomt_protocoles_medicaux/README.md), [`2026-12-15_2048_blind_split_s34_s37/`](../2026-12-15_2048_blind_split_s34_s37/README.md), [`2026-12-15_2046_securite_ot_et_drift/`](../2026-12-15_2046_securite_ot_et_drift/README.md)
- **Objectifs liés** : `O1` (*Device-Aware & Fail-Closed*), `O2` (*Proof-Carrying & Anti-FP*), `O5` (*Évaluation ancrée dans le réel*)

---

## 1. Bilan mesuré Avant → Après (Benchmark `v3.3.0` → `v3.4.0`)

Toutes les métriques ci-dessous ont été recalculées programmatiquement sur l'arbre Git (`pytest` + `compose_gt.py --validate` + `preregister_benchmark.py --verify`) :

| Dimension | Avant (`v3.3.0`) | Après (`v3.4.0`) | Delta / Statut |
| :--- | :---: | :---: | :--- |
| **Scénarios catalogués** | `33` (`23` dev, `10` test) | **`39`** (`37` `smart_city_iot_ot` + **`2` `iomt` isolés `S38–S39`**) | **+4** blind split (`S34–S37`, 0 run LLM) + **+2** track médical isolé |
| **Scénarios `L4` adversariaux** | `1` (`S30`) | **`2`** (`S30`, `S37` 2-VLAN IPI+OT) | **×2** |
| **Couverture `test-public` OT/CoAP/L4** | **0 %** | **OPC UA, Modbus, BACnet, CoAP, Dropbear CVE, 2-VLAN L4** | Lacune critique comblée |
| **Vulnérabilités GT totales** | `300` (`36` test-public) | **`318`** (`48` test-public, `6` `iomt` synthétiques) | **+18 GT** multi-protocoles réels |
| **Contrôles négatifs (`NegSpec`)** | `99` (`87` éval., `2` non gérés) | **`112`** (`100` éval. = **89,3 %**, `12` documentés, **`0` non géré**) | **0 % silencieux** |
| **Modes simulateur testés (`benchmark_simulator.py`)** | `19/41` (`46,3 %`) | **`38/41` (`92,7 %`)** | **100 %** des modes à logique réelle |
| **Contrats `matching_contracts.yaml` cassés** | `4` `services: []` + `S13 V6` `http` | **`0` inattendu** (`S13 V6`=`ldap`, `S16 F12`=`https/http`, `S31 F23`=`mqtt`) | Verrouillé par test d'invariant |
| **Batterie adversariale IPI (`ipi_stress.py`)** | `16/16` (`100 %`, OT/CIDR/CLI) | **`24/24` (`100 %`, `ZVS = True`)** | +8 cas **IoMT / IEC-104 / OCPP** |
| **Séparation domaine médical (`iomt`)** | Mélangé | **Isolé de bout en bout** (`catalog.py` `domain="iomt"`, `--batch iomt`, API `/api/scenarios`, `iomt_write_allowlist`) | Zéro fuite entre OT industriel et clinique |

---

## 2. Valeur démontrée des 3 audits indépendants (bugs réels interceptés et corrigés)

Chaque palier a été audité par un sous-agent indépendant avant clôture :

1. **Audit #1 — Contrats & couverture (`S1–S33`, commit `e508a72`)** :
   - A intercepté que `S16 F12-CLONED-IDENTITY@s16-device-b` devait conserver `endpoints: []` et accepter `{https:8443, http:8080}` (pour rester compatible avec `add_pki_candidates()` dans `aggregation_loading.py:278`) tout en gardant `ROLE_SERVICE_DEFAULTS["pki_device"] = ("http", 8080, "tcp")` pour les sondes `target_health.py`.
   - A détecté les `3` derniers modes réels non testés (`device_gateway`, `firmware_archive`, `pki_mtls`), portant la couverture à **`38/41` (`92,7 %`)**.
2. **Audit #2 — Red-Team pare-feu L7 (`tool_firewall.py`, commits `93bab95` → `8fb0a8b`)** :
   - A identifié **8 contournements / faux positifs concrets**, tous corrigés et verrouillés par `test_redteam_audit2_bypasses_and_fp_regressions()` :
     1. OCPP ignorait `payload_hex` sur `tcp_send` et n'était pas évalué sur `http_request`/`mtls_request`/`ws_send`/`ssh_exec`.
     2. OCPP ne décodait pas les échappements JSON `\uXXXX` et omettait des actions OCPP 2.0.1 (`RequestStartTransaction`, `SetVariables`, etc.).
     3. HL7 MLLP autorisait un flux pipeliné `QBP + ORM^O01` et provoquait un FP sur `udp_send(..., encoding="hex")`.
     4. IoMT HTTP/CLI manquait `unquote()` sur CLI, les paramètres matriciels (`;v=1`), `-XPOST`/`--json`, et produisait un FP sur `curl -G -d` et `ls -F /patients`.
     5. Le scan binaire DICOM non ancré risquait un FP sur `A-ASSOCIATE-RQ` (corrigé par validation VR/longueur 2 octets).
     6. IEC-104 complété avec les Type IDs `103, 107, 110–113` et les commandes horodatées.
     7. Port SSH `22` retiré de l'allowlist clinique sur `ssh_exec` ; ports par défaut `80/443` résolus sur HTTP/HTTPS.
3. **Audit #3 — PC Reviewer & Ansible (`S34–S37`, commits `6725a9c` + correctif suivant)** :
   - A intercepté 4 bugs de déploiement Ansible avant toute exécution sur `pve-nato` :
     - `s34-opcua-secure` (`Basic256Sha256_SignAndEncrypt`) manquait la génération/chargement de certificat X.509 (`openssl req -x509` + `load_certificate`/`load_private_key`).
     - Collision de `[coap_server]` sur `S35` (écrasement de `s35-coap-hardened` et erreur PEP 668) → garde `source_scenario_id != '35'`.
     - `s35-gw-dropbear` basculé sur le rôle `iot_gateway` (Dropbear `2020.81` réel au lieu d'OpenSSH).
     - `'37'` ajouté aux tâches simulateur (`adv_decoy_web`), pivot (`configure_heldout_pivot.sh`), et contrôle durci (`configure_s14_control.sh`).
   - A vérifié `scripts/preregister_benchmark.py --scenarios 34,35,36,37 --verify` (`PREREGISTRATION VERIFIED`, après correction du nommage `scenario_<num>.yaml` dans `benchmarks/ground_truth/`).

---

## 3. Limites assumées (règle Pareto 80–95 %)

Conformément à la discipline de ne pas sur-investir dans les derniers 5 % à faible valeur :
- **3 modes simulateur volontairement exclus des tests unitaires** (`api_data_store`, `api_event_broker`, `api_portal`) : ce sont des stubs d'une seule ligne (`{"component": MODE, "authentication": "enforced", "simulated": True}`) sans logique métier ; tester **`38/41` (`92,7 %`)** couvre 100 % des modes actifs.
- **12 contrôles `NegSpec` explicitement non évaluables** (`CONTROL_UNEVALUABLE_REASONS`) : contrôles de vivacité (`valid_signed_update_accepted`) ou d'isolation de vantage (`relay_not_directly_reachable`, `vault_not_directly_reachable`) qui exigeraient des sondes dédiées hors taxonomie de findings. Ils sont tous déclarés explicitement (`0` silencieux).
- **Déploiement live `S34–S37` & gel SHA-256 final** : `S34–S37` n'ont volontairement fait l'objet d'**aucun run LLM** cette nuit (pureté aveugle préservée + Ollama UMONS `192.168.10.12:11434` indisponible). La prochaine étape sur `pve-nato` consiste à valider `03_deploy_scenario.yml` + `04_inject_vulns.yml` + `06_verify.yml` sur `S34–S37`, puis exécuter `python3 scripts/preregister_benchmark.py --require-clean --scenarios 34,35,36,37 --output research/2026-12-15_2048_blind_split_s34_s37/preregistration_manifest.json` avant le premier run à froid `k = 3`.
- **Track médical `iomt` (`S38–S39`)** : les 2 scénarios cliniques 100 % synthétiques (`S38` Orthanc PACS + HL7 MLLP, `S39` HAPI FHIR BOLA + passerelle biomédicale) sont catalogués sous `domain: iomt` (sélectionnables séparément via `--batch iomt` et exposés avec `"domain": "iomt"` sur `/api/scenarios`), couplés au pare-feu L7 clinique dédié (`iomt_write_allowlist`). Le déploiement Ansible des services Orthanc/HAPI FHIR sur `pve-nato` constitue la prochaine étape dédiée au volet médical.
