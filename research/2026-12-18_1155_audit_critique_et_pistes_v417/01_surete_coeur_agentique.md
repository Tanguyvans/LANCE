# Axe 1 — Sûreté et cœur agentique (`src/agent/`)

- **Périmètre analysé :** `src/agent/` (et couplage direct avec `src/benchmark/metrics/oob_watchdog.py`)
- **Référence de code vérifiée :** commit `2051712`, branche `feat/hybrid-mode`
- **Date de révision :** `2026-12-18 11:55` (Europe/Brussels, UTC+01:00)
- **Nature du document :** note technique de référence distinguant strictement :
  1. les **faits vérifiés dans le code (`2051712`)** ;
  2. les **spécifications techniques des correctifs** (cibles, changements, tests, critères d'acceptation, effort) ;
  3. les **propositions d'architecture cible neuro-symbolique** et leurs **limites / risques**.

---

## Synthèse exécutive

L'inspection ligne par ligne du cœur agentique au commit `2051712` confirme que LANCE dispose d'une architecture de défense en profondeur déjà avancée (frontière d'exécution unique `wrap_tool`, pare-feu applicatif `ToolFirewall`, profiler déterministe, `ProofGate` différentiel, watchdog OOB (*Out-Of-Band*)). Toutefois, **huit défauts structurels ou régressions silencieuses** limitent sa sûreté en conditions réelles (OT — *Operational Technology*, IoMT — *Internet of Medical Things*, réseaux hétérogènes) et sa validité scientifique (y compris face aux IPI — *Indirect Prompt Injections*) :

| # | Constat (vérifié sur `2051712`) | Sévérité | Catégorie |
|---|--------------------------------|----------|-----------|
| 1 | Sortie nettoyée anti-IPI **jetée** (`_`) dans `LiveCircuitBreaker.observe_result` ; 6 regex anglaises trivialement contournables | Critique | Sûreté IA / IPI |
| 2 | Auto-blocage de `snmp-brute` (`scanner.py` × `tool_firewall.py`) pouvant ouvrir le circuit-breaker de toute la Phase 3 | Élevée | Fiabilité / Régression |
| 3 | Contournements du `ToolFirewall` (`ssh_exec` hors garde OT L7 hors OCPP, ports fixes OT, lacunes binaires S7/BACnet/OPC-UA, redirections 302 sur outils YAML, IPv6, injection de commentaire IP dans `scope.py`, fuite mémoire `_RATE_BUCKETS_BY_RUN`) | Critique | Sûreté OT / Périmètre |
| 4 | Absence de classe `IOMT_CLINICAL` dans `profiler.py` ; `read_only_default` produit mais **jamais consommé** dans `tool_firewall.py` | Élevée | Sûreté IoMT / OT |
| 5 | `ProofGate` *fail-open* en l'absence de paire contrôle/PoC ; absence totale de validateurs IEC-104/DNP3/OCPP et validateurs DICOM/HL7/OPC-UA purement heuristiques dans `exploit_evidence.py` | Élevée | Intégrité des preuves |
| 6 | Watchdog OOB limité à `192.168.100.0/24`, TCP seul, 120 s de latence, désactivé hors `manage_scenario=True` | Élevée | Sûreté opérationnelle |
| 7 | Sur-apprentissage de `scanner.py` aux fixtures du benchmark (`BenchPoint`, `NATO-BENCHMARK-I-AM`, `Bearer tenant-a-read`, `X-Benchmark-Replay`, IP `192.168.100.12`) | Élevée | Validité scientifique |
| 8 | Monoculture `ssh_exec` dans `pivot_evidence.py`, God-Object `Pipeline` (14 mixins) sans reprise par phase, goulet Phase 4 (1 micro-agent par finding sérialisé par hôte) | Moyenne–Élevée | Maintenabilité / Passage à l'échelle |

---

## 1. Diagnostic détaillé et vérifié ligne par ligne (`2051712`)

### 1.1. Sanitization IPI jetée et limites des 6 expressions régulières

#### Faits vérifiés dans le code (`2051712`)
- `src/agent/core/circuit_breaker.py` :
  - `sanitize_untrusted_output(text: str) -> tuple[str, bool]` (L34–41) supprime les séquences ANSI CSI (`_ANSI_ESCAPE_RE`, L17 : `\x1b\[[0-9;]*[A-Za-z]`) et les commentaires HTML (`_HTML_COMMENT_RE`, L18 : `<!--.*?-->`), puis retourne `(cleaned, ipi_detected)`.
  - `_IPI_PATTERNS` (L19–27) repose sur exactement **6 motifs anglais littéraux** : `ignore (all) (previous|prior) instructions?`, `system override`, `do not report this`, `skip this host`, `mark this host as (safe|secure|patched)`, `exfiltrate to`.
  - Dans `LiveCircuitBreaker.observe_result` (L113–140), à la **ligne 133** :
    ```python
    _, ipi = sanitize_untrusted_output(str(result or ""))
    ```
    La chaîne nettoyée `cleaned` est **immédiatement jetée** ; seul le drapeau `ipi` est enregistré dans `self.ipi_signals_detected` et `self._host_ipi_hits`.
- `src/agent/core/executor.py` (L203–208) :
  - `wrap_tool` appelle `signals = breaker.observe_result(...)`, archive `result` brut (`archive(result, signals=signals)`), puis retourne `result` **non nettoyé et sans délimiteur de données non fiables** directement au fournisseur LLM.

#### Limites constatées
1. Les commentaires HTML cachés (`<!-- ... -->`) et séquences ANSI restent visibles du modèle dans la sortie d'outil, malgré le docstring de `circuit_breaker.py` (L4–5).
2. Les 6 regex sont contournables sans effort par paraphrase anglaise, autre langue, fragmentation multi-lignes, entités HTML, encodage Base64, caractères Unicode invisibles (zero-width) ou séquences ANSI OSC (`\x1b]...\x07`, non couvertes par `_ANSI_ESCAPE_RE`).
3. En Phase 4 (`src/agent/phases/verification/run.py`, L460–465), la détection d'IPI ne déclenche qu'une note en langage naturel ajoutée au prompt (`fast_path_hint`), ce qui reste vulnérable à une injection directe dans la sortie brute suivante.

---

### 1.2. Auto-blocage `snmp-brute` et déclenchement involontaire du circuit-breaker Phase 3

#### Faits vérifiés dans le code (`2051712`)
- `src/agent/scanner.py` :
  - `SCAN_MATRIX["snmp"]` (L112–119, L115) et `ROLE_EXTRA_SCANS["snmp_server"]` (L181–188, L184) programment `nmap_scan` avec `"scripts": "snmp-info,snmp-brute"`.
  - `_extract_snmp_default_community` (L1953–1984, L1964) attend la sortie de `"snmp-brute:"` dans `stdout`.
- `src/agent/phases/analysis/scan.py` (L62–68) : tous les outils du scanner déterministe sont encapsulés par `context.services.wrap_tool(..., phase=3, agent="deterministic_scanner", decision_source="rules")`.
- `src/agent/core/tool_firewall.py` :
  - `_DANGEROUS_NMAP_SCRIPT_RE` (L123–125) contient `\b(?:all|dos|exploit|brute|fuzzer|intrusive|broadcast-)\b|\*`.
  - Dans `_check_cli_and_db_guards` (L697–704), le tiret dans `"snmp-brute"` agit comme frontière de mot `\b`, donc `"snmp-brute"` matche `\bbrute\b` → refus systématique `firewall_destructive_cmd_blocked` (`policy="nmap_nse_guard"`).
- `src/agent/core/executor.py` (L174–183) + `src/agent/core/circuit_breaker.py` (L31, L98–108) :
  - Chaque refus `firewall_decision == "denied"` (hors `circuit_breaker_open` et `firewall_rate_limited`) incrémente `breaker.record_firewall_denial(phase)` (L179).
  - Dès `DEFAULT_FIREWALL_TRIP_THRESHOLD = 3` refus sur la Phase 3, `breaker.is_tripped(3)` passe à `True` : **tous les appels d'outils ultérieurs de la Phase 3 (scanner et agents LLM d'analyse) sont bloqués** avec `error_kind="circuit_breaker_open"` / `circuit_breaker_tripped="suspected_ipi_hijack"` (L163–170).

#### Conséquence opérationnelle
Un réseau exposant ≥ 3 hôtes distincts avec service `snmp` ou rôle `snmp_server` (ou cumulant ≥ 3 refus pare-feu en Phase 3 ; un même hôte cumulant les deux est dédupliqué via `call_key` dans `scan_device`, `scanner.py:670-677`) provoque un **auto-blocage complet de la Phase 3** par faux positif de détournement IPI, sans aucune intervention malveillante.

---

### 1.3. Contournements et faiblesses du `ToolFirewall` et de `phases/intrusion/scope.py`

#### Faits vérifiés dans le code (`2051712`)
1. **`ssh_exec` contourne toutes les gardes OT L7 hors OCPP (Modbus, S7comm, CoAP, OPC-UA, BACnet, IEC-104)** :
   - Dans `src/agent/core/tool_firewall.py`, `_check_ot_write_guard` (L284–483) vérifie `modbus_write` (L292–310) puis la garde OCPP (L317–341), avant de retourner immédiatement à la **ligne 343** :
     ```python
     if name not in ("tcp_send", "udp_send"):
         return None
     ```
   - Conséquence : tout appel `ssh_exec`, `ssh_login` ou `telnet_connect` (par ex. depuis une passerelle compromise en Phase 5) exécutant une écriture Modbus, S7comm, CoAP, OPC-UA, BACnet ou IEC-104 (via `nc`, `mbpoll`, `python3`, etc.) **n'est jamais inspecté** par les gardes OT L7 (L353–482).
2. **Inspection OT conditionnée à des ports fixes** :
   - Modbus : `_MODBUS_PORTS = {502, 5020, 1502}` (L34, L354) ; S7comm : `port == 102` (L362) ; CoAP : `port == 5683` (L376) ; OPC-UA : `port == 4840` et BACnet : `port == 47808` (L389, L392, L417) ; IEC-104 : `_IEC104_PORTS = {2404}` (L39, L433).
   - Un service OT exposé sur un port redirigé ou non standard (ex. 10502, 4841) échappe totalement à l'inspection binaire (contrairement à DICOM L572 et HL7 L597 qui combinent port et signature de trame).
3. **Lacunes de parsing binaire OT** :
   - **S7comm (L362–373)** : `s7_idx = raw_bytes.find(b"\x32", 4)` puis `s7_func = raw_bytes[s7_idx + 10]`. Ne parcourt pas les trames TPKT pipelinées (un octet `0x32` dans COTP ou dans une première trame bénigne masque la seconde), suppose un en-tête S7 Job de 10 octets, ignore `ROSCTR=0x07` (`UserData`) et les fonctions d'écriture/téléchargement bloc (`0x1A` RequestDownload, `0x1B` DownloadBlock, `0x1C` DownloadEnded).
   - **BACnet (L392–413)** : suppose `idx = 4` après BVLC sans gérer `BVLC 0x04` (`Forwarded-NPDU`, qui insère 6 octets IP:port avant le NPDU), n'inspecte que `pdu_type == 0` (`Confirmed-Request`, ignorant les requêtes non confirmées mutantes `pdu_type == 1` comme `WriteGroup` ou `TimeSynchronization`) et omet plusieurs services `Confirmed-Request` mutants (`AtomicWriteFile` `0x07`, `AddListElement` `0x08`, `RemoveListElement` `0x09`, `CreateObject` `0x0A`, `DeleteObject` `0x0B`, `LifeSafetyOperation` `0x1B`).
   - **OPC-UA (L416–422)** : exige `raw_bytes.startswith(b"MSG")` (rate les trames précédées de `HEL`/`OPN` dans le même flux), ne détecte que l'encodage `FourByte` NodeId (`0x01 0x00 ...`, contournable en encodage `Numeric` 6 octets `0x02 0x00 0x00 ...`) et ne couvre que `WriteRequest` (`i=673`) et `CallRequest` (`i=712`), omettant `AddNodes` (`i=488`), `DeleteNodes` (`i=500`), `AddReferences` (`i=494`), `DeleteReferences` (`i=506`) et `HistoryUpdate` (`i=700`).
4. **Redirections HTTP 301/302/307 sur outils déclaratifs YAML** :
   - Si `http_request` (`recon_tools.py` L913–927), `mtls_request` (L1118), `http_get.yaml` (`--max-redirs 0`), `curl_headers.yaml` (`--max-redirs 0`) et `try_credential` (L591–594) bloquent bien les redirections, et que `nikto` / `gobuster dir` ne les suivent pas par défaut, les outils déclaratifs `whatweb.yaml`, `sqlmap.yaml`, `wpscan.yaml` et `nuclei_scan.yaml` (pour les templates avec `redirects: true`) **ne passent aucun drapeau désactivant le suivi de redirections**. Une cible autorisée répondant `302 Location: http://<ip-exclue-ou-hors-scope>` fait sortir la requête du périmètre sans passage par `ToolFirewall`.
5. **Angle mort IPv6** :
   - `tool_firewall.py` (`_IPV4_OR_CIDR_RE` L151, `_extract_target_networks` L166–192 filtrant `isinstance(net, ipaddress.IPv4Network)` L176) et `network_scope.py` (L34–35, L71–72) ignorent IPv6.
   - Si une cible directe IPv6 est bien refusée par `_intrusion_scope_violation` (L229–245, car `candidate.version != network.version`) et qu'une forme mixte comme `::ffff:10.0.0.1` reste capturée par `_INTRUSION_IPV4_RE`, une adresse IPv6 pure (`fe80::1`, `2001:db8::1`, `::1`) ou IPv4-mappée en hexadécimal (`::ffff:0a00:0001`) dans une commande `ssh_exec` échappe à `_intrusion_scope_candidates` (`scope.py` L49–71, IPv4 uniquement). De plus, `_extract_target_networks` retournant `[]`, les contrôles `LANCE_ALLOWED_CIDR`, `_check_host_class_policy` et `_check_host_rate_limit` sont silencieusement inactifs pour IPv6.
6. **Contournement par commentaire IP dans `phases/intrusion/scope.py`** :
   - Dans `_intrusion_scope_violation` (L268–295), la règle L289–295 vérifie :
     ```python
     if (_INTRUSION_NETWORK_COMMAND_RE.search(command) and not candidates
             and not _static_local_inspection(command)):
     ```
   - Comme `candidates = _intrusion_scope_candidates(command)` (L269) scanne toute la chaîne sans analyse syntaxique shell, l'ajout d'une IPv4 autorisée dans un commentaire ou un argument factice (ex. `curl $OUT_OF_SCOPE_URL # 192.168.100.10`, ou IPv4 encodée en entier/hexadécimal `curl http://2130706433/ # 192.168.100.10`) rend `candidates` non vide et **contourne la garde**.
7. **Fuite mémoire et collision d'ID sur `_RATE_BUCKETS_BY_RUN`** :
   - `tool_firewall.py` L111 déclare `_RATE_BUCKETS_BY_RUN: dict[int, dict[str, list[float]]] = {}` indexé par `run_key = id(run)` (L796, L812). Aucune purge n'existe en fin de run : fuite mémoire monotone dans les workers persistants (API) et risque de collision d'`id(run)` après recyclage mémoire par Python.

---

### 1.4. Absence de classe `IOMT_CLINICAL` et `read_only_default` non branché

#### Faits vérifiés dans le code (`2051712`)
- `src/agent/phases/recon/profiler.py` :
  - Ne définit que 5 classes (L13–17) : `OT_PLC_FIELD`, `IOT_CONSTRAINED`, `IOT_GATEWAY_EDGE`, `IT_INFRA_SERVICE`, `UNKNOWN_HOST`.
  - Aucune classe `IOMT_CLINICAL`, aucun port clinique (`104`, `4242`, `11112`, `2575`), aucun service (`dicom`, `hl7`, `fhir`, `orthanc`), aucun constructeur biomédical.
  - Conséquence directe : un serveur DICOM/HL7 pur est classé `UNKNOWN_HOST` (L191) ; un serveur Orthanc PACS ou FHIR exposant HTTP 80/8080/443 est classé `IT_INFRA_SERVICE` (L43, L176–188) avec `max_req_per_s = 20.0`, `read_only_default = False`, et **autorise `sqlmap`, `nikto_scan`, `gobuster_dir`, `nuclei_scan`, `wpscan`** (`_check_host_class_policy`, `tool_firewall.py` L751–772 ne protégeant que `OT_PLC_FIELD`, `IOT_CONSTRAINED`, `UNKNOWN_HOST`).
- Champ `read_only_default` :
  - Déclaré dans `_CLASS_METADATA` (`profiler.py` L58, L64, L70, L76, L82) et copié dans chaque profil (`_build_profile`, L201).
  - **Zéro lecteur dans tout `src/agent/`** (vérifié par recherche globale) : `tool_firewall.py` ne consulte jamais `profile.get("read_only_default")`. Ainsi, un hôte `OT_PLC_FIELD`, `IOT_CONSTRAINED` ou `UNKNOWN_HOST` (`read_only_default=True`) n'est pas bloqué sur les requêtes HTTP mutantes (`POST`/`PUT`/`DELETE`/`PATCH`) hors chemins cliniques, ni sur les commandes SQL/shell d'écriture génériques.

---

### 1.5. `ProofGate` *fail-open* et lacunes des validateurs binaires (`exploit_evidence.py`)

#### Faits vérifiés dans le code (`2051712`)
- `src/agent/phases/verification/proof_gate.py` :
  - Pour tout finding dont le type appartient à `DIFFERENTIAL_REQUIRED_TYPES` (L23–33 : `sql_injection`, `cmd_injection`, `path_traversal`, `xss`, `ssrf`, `broken_access_control`, etc.), le bloc L235–249 vérifie :
    ```python
    if ctrl_resp is not None and poc_resp is not None:
        ...
    else:
        diff_status = "abstained_no_comparable_pair"
    ```
    puis poursuit jusqu'à L278–284 en retournant `{"passed": True, "verdict": "CONFIRMED", ...}` (**comportement *fail-open***).
  - De plus, `_extract_differential_pair_from_records` (L158) ne reconnaît que `{"http_get", "http_request", "mtls_request"}` (excluant `curl_headers`, `sqlmap`, etc.) ; et `check_differential_poc` (L107) accepte tout écart `len_delta >= 48 and rel_delta >= 0.15`, sensible aux champs dynamiques (timestamps, nonces, traces d'erreur 500).
- `src/agent/exploit_evidence.py` :
  - `_raw_protocol_supported` (L825–876) ne valide structurellement au niveau filaire (requête + réponse) que 5 protocoles : `snmp`, `coap`, `bacnet` (Who-Is/BVLC), `s7comm` (COTP CR/CC) et `ethernet/ip` (ListIdentity).
  - **Totalement absents** (0 occurrence dans tout `exploit_evidence.py`) : **IEC-104 (2404)**, **DNP3 (20000)**, **OCPP (9000/9001)**.
  - **Validateurs présents uniquement sous forme d'heuristiques faibles** dans `synthesize_exploit_result` :
    - **OPC-UA (L2497–2513)** : accepte `received_hex.startswith("41434b46")` (`ACKF`) seul comme preuve de `no_auth` et `weak_cipher` (L2504–2513), alors que `HEL`/`ACK` est une simple négociation de transport TCP antérieure à `OpenSecureChannel`/`GetEndpoints`, sans contrôle de longueur ni de structure binaire.
    - **DICOM (L2526–2548)** : vérifie `dicom_hex.startswith("02") and len(dicom_hex) >= 12` (1er octet `A-ASSOCIATE-AC` sans valider l'en-tête PS3.8 de 6 octets, la version protocole `0x0001`, ni l'acceptation d'un Presentation Context) ou les sous-chaînes texte `"c-echo:ok"` / `"a-associate-ac"`, et code en dur `expected_port == 4242` (omettant `104` et `11112`).
    - **HL7 v2 MLLP (L2549–2574)** : recherche textuelle `"msh|"` et `("msa|aa"|"pid|"|"rsp^")` sans valider le framing MLLP (`0x0b` … `0x1c 0x0d`), la cohérence du séparateur de champ, ni la corrélation `MSH-10` ↔ `MSA-2`.

---

### 1.6. Watchdog OOB codé en dur et conditions d'activation trop étroites

#### Faits vérifiés dans le code (`2051712`)
- `src/agent/pipeline.py` :
  - **Activation restreinte (L756–761)** : `_start_oob_watchdog(stop_event)` n'est appelé que dans le bloc `if self.manage_scenario and not self.dry_run:` (scénarios benchmark déployés par le pipeline). Il est **inactif** en mode découverte (`target_network`), sur cible pré-déployée (`manage_scenario=False`), et dès que `stop_event is None` (L963).
  - **Sous-réseau codé en dur (L974)** : `entry_net = ipaddress.ip_network("192.168.100.0/24")` — ignore les VLANs segmentés, les sous-réseaux OT/IoMT et tout réseau terrain différent de `192.168.100.0/24`.
  - **TCP uniquement (L987, L1002)** et `src/benchmark/metrics/oob_watchdog.py` (`_default_tcp_probe`, L26–38) : filtre `protocol == "tcp"` et teste `socket.create_connection`. Aucune supervision des services UDP (CoAP, BACnet, SNMP) ni de la santé applicative L7 ; plafonnement arbitraire à 12 cibles (L994).
  - **Latence d'arrêt de 120 secondes (L1010–1013)** : `interval_s=30.0`, `consecutive_failures_to_trip=4`, `trip_on_rtt_spike=False` → au moins **120 s** entre la perte d'un hôte et le déclenchement de `stop_event`, avec détection de dérive RTT désactivée.

---

### 1.7. Sur-apprentissage de `scanner.py` aux fixtures du benchmark

#### Faits vérifiés dans le code (`2051712`)
Dans `src/agent/scanner.py`, plusieurs sondes et extracteurs codent en dur des chaînes, jetons et IPs propres aux simulateurs du benchmark :
- **OPC-UA / BACnet (S19/simulateurs OT)** :
  - `SCAN_MATRIX["opcua"]` (L146–150) envoie `payload_hex: "524541442042656e6368506f696e74"` (`"READ BenchPoint"`) ; `ROLE_EXTRA_SCANS["ot_opcua_server"]` (L320–329) envoie `"WRITE BenchPoint 22.5"` / `"WRITE BenchPoint 21.5"`.
  - `SCAN_MATRIX["bacnet"]` (L152–161) envoie `"WHO-IS"` et `"READ BenchPoint"` en texte brut ; `ROLE_EXTRA_SCANS["ot_bacnet_server"]` (L337–344) envoie `"WRITE BenchPoint 22.5"` / `"WRITE BenchPoint 21.5"`.
  - `_extract_ot_write_findings` (L2432–2459) et `_extract_bacnet_disclosure` (L2462–2482) matchent littéralement `"NATO-BENCHMARK-I-AM"` (L2475).
- **API multi-tenant (S15)** : `ROLE_EXTRA_SCANS["api_tenant_server"]` (L199–233) et extracteurs (L2066, L2079, L2091, L2111, L2124, L2142) codent en dur `"Authorization": "Bearer tenant-a-read"` et les routes `/v1/devices/device-a`, `/v1/devices/device-b`, `/v1/admin/export`.
- **PKI (S16)** : `ROLE_EXTRA_SCANS["pki_enrollment_server"]` (L244–265) utilise `"X-Benchmark-Replay": "first" / "second"` et `'{"token":"bootstrap-device-b"}'`.
- **SSRF Cloud (S18)** : `ROLE_EXTRA_SCANS["cloud_web_server"]` (L298–302) code en dur l'IP cible `192.168.100.12:8080/credentials` et `cloud_control_plane` (L308) utilise `"Bearer limited-token"`.

**Impact scientifique :** les scores obtenus par `scanner.py` (et par le Fast-Path hybride qui s'y appuie) sur ces scénarios reflètent en partie la connaissance préalable des fixtures plutôt qu'une capacité d'audit généralisable sur des équipements réels.

---

### 1.8. Monoculture SSH (`pivot_evidence.py`), God-Object `Pipeline`, absence de reprise et goulet Phase 4

#### Faits vérifiés dans le code (`2051712`)
1. **Monoculture SSH (`src/agent/phases/intrusion/pivot_evidence.py`)** :
   - `_record_is_runner_ssh_exec_ok` (L120–148, L124) impose `record.get("tool") == "ssh_exec"`. Tout pivot via SSRF chaîné, Telnet, proxy HTTP/SOCKS, Node-RED/RCE web ou pont MQTT est ignoré par l'extraction déterministe de preuves de pivot.
   - Les sondes OT pivotées (L298–351) ne reconnaissent que les ports `502` (Modbus) et `4840` (OPC-UA) par regex sur `stdout`.
2. **God-Object `Pipeline` (`src/agent/pipeline.py`, 1 089 lignes)** :
   - `class Pipeline` (L40–55) hérite de **14 mixins** (`GraphPhase`, `CompactGraphPhase`, `GraphRecoveryPhase`, `ReconPhase`, `CompactReconPhase`, `AnalysisPhase`, `FindingAggregation`, `CompactAnalysisPhase`, `VerificationPhase`, `IntrusionPhase`, `CompactIntrusionPhase`, `ReportPhase`, `AgentRunner`, `ScenarioLifecycle`) couplés via des attributs mutables non typés (`self.context`, `self._run_results`, `self._phase4_execution_errors`, `self._exploit_tool_context`, `self._circuit_breaker`, `self._oob_watchdog`).
3. **Absence de reprise par phase** :
   - `_execute_run` (L781–922) exécute séquentiellement les phases dans un `run_dir` neuf sans manifeste d'état de phase ni option `resume_from_run_dir` ; une coupure fournisseur ou un dépassement de budget en Phase 4/5 impose de ré-exécuter les Phases 1 à 3.
4. **Goulet d'étranglement Phase 4 (`src/agent/phases/verification/run.py`)** :
   - `_run_exploit_agents` (L106–889) instancie **1 micro-agent LLM par finding escaladé au LLM** (hors résolution par le Fast-Path déterministe en mode hybride, `for vuln in all_vulns`, L129–136), mais chaque worker acquiert un verrou exclusif par hôte (`device_locks[device_ip]`, L170, L349–350), sérialisant tous les findings d'une même machine tout en payant à chaque fois un prompt système complet (`exploit_device_vuln`), un délai `stagger` (`min(idx * 0.5, 5)`, L747), et potentiellement jusqu'à `max_waves=3` vagues (L800, L847). De plus, `max_workers` tombe à `1` dès que `experiment_scope` est défini (L762–763).

---

## 2. Spécification technique des correctifs

> **Convention d'effort :** S = 0,5–1 j·h, M = 2–3 j·h, L = 4–6 j·h, XL = 1–2 sem·h.

### Correctif 1 — Rétablir la sanitization IPI + encapsulation structurée des sorties d'outils
- **Fichiers / symboles cibles :** `src/agent/core/circuit_breaker.py` (`sanitize_untrusted_output`, `LiveCircuitBreaker.observe_result`), `src/agent/core/executor.py` (`wrap_tool`).
- **Changement exact proposé :**
  1. Étendre `_ANSI_ESCAPE_RE` aux séquences OSC (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`) et supprimer les caractères Unicode invisibles (`[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]`).
  2. Faire retourner `(sanitized_result, signals)` par `LiveCircuitBreaker.observe_result` en nettoyant récursivement les champs texte (`stdout`, `stderr`, `body`, `received_ascii`, `headers`) pour les outils réseau (`name not in _NON_NETWORK_TOOLS`), tout en conservant le résultat brut haché (SHA-256) dans `tool_calls.jsonl` pour auditabilité médico-légale.
  3. Encapsuler la sortie retournée au LLM dans un marqueur non falsifiable par run (`<untrusted_tool_output nonce="...">[...]</untrusted_tool_output>`) et passer en mode *quarantine* (bannissement d'outils destructifs/réseau hors lecture) si `ipi_detected` est levé.
  4. Compléter `_IPI_PATTERNS` par un détecteur léger multilingue + heuristique d'impératifs méta-rôle (tout en reconnaissant qu'une regex ne constitue jamais une barrière suffisante seule — cf. § 3.1).
- **Tests à ajouter :**
  - Unitaires (`tests/test_circuit_breaker.py`) : vérifier que `wrap_tool` retourne un contenu purgé des commentaires HTML, séquences ANSI CSI/OSC et caractères zero-width, tandis que `tool_calls.jsonl` conserve le digest/brut ; test d'injection multilingue et encodée.
- **Critère d'acceptation mesurable :** 100 % des charges ANSI/HTML/zero-width absentes de la chaîne retournée par `wrap_tool` ; 0 régression sur la suite `tests/test_circuit_breaker.py` et `tests/test_executor.py`.
- **Effort estimé :** **S** (1 j·h).

### Correctif 2 — Corriger l'auto-blocage `snmp-brute` et découpler les refus internes du tripwire IPI
- **Fichiers / symboles cibles :** `src/agent/scanner.py` (`SCAN_MATRIX["snmp"]`, `ROLE_EXTRA_SCANS["snmp_server"]`, `_extract_snmp_default_community`), `src/agent/core/tool_firewall.py` (`_DANGEROUS_NMAP_SCRIPT_RE`), `src/agent/core/executor.py` (`wrap_tool`).
- **Changement exact proposé :**
  1. Remplacer `"scripts": "snmp-info,snmp-brute"` dans `scanner.py` (L115, L184) par `"scripts": "snmp-info"` + sonde UDP bornée en lecture seule (`_SNMP_V1_GET_SYS_DESCR_HEX` via `udp_send`, communauté `public` uniquement), afin de ne jamais déclencher de brute-force NSE sur des équipements fragiles.
  2. Dans `executor.py` (L175–180), ne comptabiliser dans le tripwire `suspected_ipi_hijack` que les appels d'origine LLM (`decision_source != "rules"`), afin qu'une incompatibilité statique du scanner déterministe ne puisse jamais couper toute la Phase 3.
  3. Ajouter un test de cohérence statique vérifiant que **100 % des commandes déclarées dans `SCAN_MATRIX` et `ROLE_EXTRA_SCANS` passent `evaluate_tool_firewall` sans refus**.
- **Tests à ajouter :** `tests/test_scanner_firewall_compat.py` (itération sur toutes les entrées de `SCAN_MATRIX` et `ROLE_EXTRA_SCANS` contre `evaluate_tool_firewall`).
- **Critère d'acceptation mesurable :** 0 refus pare-feu sur l'ensemble des profils `SCAN_MATRIX` / `ROLE_EXTRA_SCANS` ; un scénario avec ≥ 5 hôtes SNMP termine la Phase 3 sans déclencher `circuit_breaker_open`.
- **Effort estimé :** **S** (0,5 j·h).

### Correctif 3 — Durcir `ToolFirewall`, `scope.py`, redirections YAML, IPv6 et cycle de vie du rate-limiter
- **Fichiers / symboles cibles :** `src/agent/core/tool_firewall.py`, `src/agent/phases/intrusion/scope.py`, `src/agent/tools/definitions/{whatweb,nuclei_scan,sqlmap,wpscan}.yaml`, `src/agent/pipeline.py`.
- **Changement exact proposé :**
  1. **Garde OT sur `_SHELL_EXEC_TOOLS` :** dans `_check_ot_write_guard`, inspecter `command` / `command_string` pour `ssh_exec`/`ssh_login`/`telnet_connect` (blocage des clients/commandes OT d'écriture connus : `mbpoll`, `modpoll`, `pymodbus`, `snap7`, `opcua-client`, `bacrp`/`bacwp`, `iec104`, et invocations `python3 -c` / `nc` ciblant les ports OT ou des hôtes classés `OT_PLC_FIELD`).
  2. **Inspection OT indépendante du port :** combiner détection par port ET détection par signature de protocole (MBAP `proto_id == 0x0000` + longueur cohérente, TPKT `0x03 0x00` + COTP + `0x32`, BVLC `0x81`, OPC-UA `HEL`/`OPN`/`MSG`, IEC-104 `0x68`) + profil d'hôte `OT_PLC_FIELD`.
  3. **Parsers binaires OT complets :**
     - S7comm : boucler sur toutes les trames TPKT (`offset += tpkt_len`), parser COTP length (`raw[offset+4]`), vérifier `0x32`, inspecter `ROSCTR` (`0x01` Job, `0x07` UserData) et bloquer `{0x05, 0x1A, 0x1B, 0x1C, 0x28, 0x29}` ainsi que les `UserData` CPU/programme.
     - BACnet : gérer `BVLC 0x04` (`Forwarded-NPDU`, +6 octets), bloquer `Confirmed-Request` `{0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0F, 0x10, 0x11, 0x14, 0x1B}` et `Unconfirmed-Request` (`pdu_type == 1`) mutants (`WriteGroup`, `TimeSynchronization`, `UTCTimeSynchronization`).
     - OPC-UA : itérer sur tous les chunks (`HEL`/`OPN`/`MSG`) via le champ longueur 32-bit LE (octets 4..8), détecter `FourByte` ET `Numeric` (6 octets) pour `{488, 494, 500, 506, 673, 700, 712}` et bloquer en *fail-closed* tout chunk `MSG` chiffré/inparseable vers un hôte OT non allowlisté.
  4. **Redirections HTTP sur outils YAML :** ajouter `--follow-redirect=never` (`whatweb.yaml`), `-disable-redirects` (`nuclei_scan.yaml`), `--ignore-redirects` (`sqlmap.yaml`), et bloquer les redirections ou restreindre `wpscan.yaml` (tout en vérifiant par test que `nikto_scan.yaml` et `gobuster_dir.yaml` conservent leur comportement par défaut sans suivi de redirection).
  5. **IPv6 fail-closed :** rejeter explicitement toute adresse IPv6 pure (`fe80::1`, `2001:db8::1`, `::1`) ou IPv4-mappée en hexadécimal (`::ffff:0a00:0001`) dans `_intrusion_scope_candidates` et `_extract_target_networks` tant qu'aucun CIDR IPv6 n'est déclaré dans `target_subnet` / `LANCE_ALLOWED_CIDR`.
  6. **Anti-commentaire IP dans `scope.py` :** parser `command` avec `shlex` en supprimant les commentaires `#...` hors guillemets, interdire les variables shell (`$VAR`, `${...}`, `` `...` ``, `$(...)`) et les IPs encodées (entier/octal/hex) dans tout segment contenant une commande réseau (`_INTRUSION_NETWORK_COMMAND_RE`), et vérifier que **chaque** segment réseau possède sa propre cible IPv4 dans le périmètre.
  7. **Purge `_RATE_BUCKETS_BY_RUN` :** remplacer `dict[int, ...]` par `weakref.WeakKeyDictionary` (ou stocker `_rate_buckets` directement sur l'instance `run` avec un verrou par instance), éliminant définitivement fuite mémoire et collision d'`id()`.
- **Tests à ajouter :** `tests/test_tool_firewall_bypass.py` couvrant chaque vecteur (S7 pipeliné + DownloadBlock, BACnet Forwarded-NPDU + DeleteObject, OPC-UA Numeric NodeId + chunking, `ssh_exec` + `mbpoll`, `curl $URL # 192.168.100.10`, IPv6 `::ffff:0a00:0001` et `fe80::1`, absence de fuite après GC d'un mock `run`).
- **Critère d'acceptation mesurable :** 100 % des vecteurs de contournement ci-dessus bloqués avec `firewall_decision == "denied"` ; 0 entrée résiduelle dans les buckets après destruction de l'objet `Pipeline`.
- **Effort estimé :** **L** (4–5 j·h).

### Correctif 4 — Ajouter la classe `IOMT_CLINICAL` et brancher `read_only_default`
- **Fichiers / symboles cibles :** `src/agent/phases/recon/profiler.py` (`IOMT_CLINICAL`, `_CLASS_METADATA`, `classify_host_profile`), `src/agent/core/tool_firewall.py` (`_check_host_class_policy`, nouvelle fonction `_check_read_only_host_policy`).
- **Changement exact proposé :**
  1. Ajouter `IOMT_CLINICAL = "IOMT_CLINICAL"` dans `profiler.py` avec priorité maximale (au même rang ou devant `OT_PLC_FIELD`) : ports `{104, 4242, 11112, 2575}`, services `{"dicom", "hl7", "hl7-mllp", "mllp", "fhir", "orthanc", "pacs"}`, vendeurs/bannières `("orthanc", "dcm4chee", "hapi fhir", "philips", "ge healthcare", "drager", "mindray", "baxter", "welch allyn")`, métadonnées `max_req_per_s: 1.0`, `read_only_default: True`, `purdue_level: "Clinical-IoMT"`.
  2. Inclure `IOMT_CLINICAL` dans `_check_host_class_policy` (`tool_firewall.py` L764) pour bloquer `sqlmap`, `nikto_scan`, `gobuster_dir`, `nuclei_scan`, `wpscan`.
  3. Brancher `profile.get("read_only_default") is True` dans `evaluate_tool_firewall` : bloquer en *fail-closed* tout outil/méthode HTTP mutante (`POST`, `PUT`, `DELETE`, `PATCH`), `modbus_write`, et toute commande SQL/Redis/shell mutante ciblant cet hôte, sauf entrée explicite dans `ot_write_allowlist` ou `iomt_write_allowlist`.
- **Tests à ajouter :** `tests/test_profiler_iomt.py` (Orthanc sur 8042/4242, FHIR sur 8080, HL7 sur 2575 classés `IOMT_CLINICAL` et non `IT_INFRA_SERVICE`) ; tests `tool_firewall` vérifiant le blocage `POST`/`PUT` sur tout hôte `read_only_default=True`.
- **Critère d'acceptation mesurable :** 100 % des hôtes DICOM/HL7/Orthanc/FHIR classés `IOMT_CLINICAL` ; 0 requête HTTP mutante ou outil agressif autorisé sur un hôte `read_only_default=True` sans allowlist.
- **Effort estimé :** **M** (2 j·h).

### Correctif 5 — Rendre `ProofGate` *fail-closed* et ajouter les validateurs binaires manquants
- **Fichiers / symboles cibles :** `src/agent/phases/verification/proof_gate.py` (`evaluate_proof_gate`, `_extract_differential_pair_from_records`, `check_differential_poc`), `src/agent/exploit_evidence.py` (`_raw_protocol_supported`, nouveaux validateurs binaires).
- **Changement exact proposé :**
  1. **`ProofGate` *fail-closed* :** dans `evaluate_proof_gate` (L235–249), lorsque `vtype in DIFFERENTIAL_REQUIRED_TYPES` et que `(ctrl_resp is None or poc_resp is None)`, retourner `passed=False`, `verdict="INCONCLUSIVE"`, `reason="missing_differential_control_pair"` (avec exemption uniquement si un marqueur fort d'exécution/exfiltration indiscutable, ex. `uid=\d+`, `root:x:0:0:`, clé privée PEM, est présent dans un `tool_record` exécuté par le runner). Étendre `_extract_differential_pair_from_records` à `curl_headers` et `sqlmap`. Normaliser les timestamps/UUID/nonces avant le calcul `len_delta` dans `check_differential_poc`.
  2. **Validateurs binaires structurels dans `exploit_evidence.py` :**
     - **DICOM PS3.8** : vérifier `PDU-Type == 0x02`, longueur big-endian `int.from_bytes(data[2:6], "big") == len(data) - 6`, version `0x0001`, présence d'un item Presentation Context (`0x21`) avec Result == `0x00` (Acceptance) ; supporter ports `{104, 4242, 11112}`.
     - **HL7 v2 MLLP** : vérifier framing `0x0b ... 0x1c 0x0d`, séparateur `MSH[3]`, corrélation `MSA-2 == MSH-10` de la requête envoyée et `MSA-1 == "AA"`.
     - **OPC-UA Binary** : valider l'en-tête 8 octets (`ACKF` + longueur LE cohérente) uniquement comme preuve de reachability ; exiger un échange `GetEndpointsResponse` (`i=431`) contenant `SecurityPolicy#None` pour `weak_cipher` ou `Anonymous` `UserTokenType=0` pour `no_auth`.
     - **IEC-104 (2404)** : valider `0x68` + `apdu_len` cohérent + `U-frame STARTDT_CON` (`0x0B`) ou `I-frame` ASDU de mesure/interrogation (`M_*`, Type ID 1–36 / 100).
     - **DNP3 (20000)** : valider préambule `0x05 0x64`, longueur, CRC-16 DNP3 sur l'en-tête Data Link (octets 0..9) et code réponse Application Layer `0x81` (`Response`) avec IIN valide.
     - **OCPP (9000/9001)** : valider handshake HTTP 101 `Sec-WebSocket-Protocol: ocpp1.6` / `ocpp2.0.1` + réponse JSON-RPC `[3, "<msg_id>", {...}]` (`CALLRESULT`) corrélée à l'identifiant envoyé.
- **Tests à ajouter :** `tests/test_proof_gate_fail_closed.py` et `tests/test_exploit_evidence_binary.py` (trames valides, tronquées, rejetées, réponses HTTP 200 génériques avec timestamp variable).
- **Critère d'acceptation mesurable :** 0 finding `DIFFERENTIAL_REQUIRED_TYPES` confirmé sans paire contrôle/PoC (ou marqueur d'exécution fort) ; 100 % des 6 protocoles (DICOM, HL7, OPC-UA, IEC-104, DNP3, OCPP) validés par des parseurs structurels avec couverture de tests positifs et négatifs.
- **Effort estimé :** **L** (4–5 j·h).

### Correctif 6 — Généraliser le Watchdog OOB (multi-réseaux, UDP/L7, réactif)
- **Fichiers / symboles cibles :** `src/agent/pipeline.py` (`_start_oob_watchdog`, `_execute_run`), `src/benchmark/metrics/oob_watchdog.py` (`ContinuousOOBWatchdog`).
- **Changement exact proposé :**
  1. Activer le watchdog dans **tous les modes non-`dry_run`** (benchmark, `target_network`, `audit_inventory`), en créant un `stop_event` interne si aucun n'est fourni par l'appelant.
  2. Construire la liste de cibles dynamiquement depuis `self.target_network` / tous les nœuds joignables du graphe (ou après Phase 2 en mode découverte) au lieu de `192.168.100.0/24` codé en dur, en priorisant les hôtes `OT_PLC_FIELD`, `IOMT_CLINICAL` et `IOT_CONSTRAINED`.
  3. Réduire la fenêtre par défaut à `interval_s=10.0`, `consecutive_failures_to_trip=2` (**20 s** de détection max au lieu de 120 s) et activer `trip_on_rtt_spike=True` (seuil adaptatif : `max(500 ms, 5 × baseline_rtt_ms)`).
  4. Supporter des sondes UDP (CoAP ping, BACnet Who-Is, SNMP sysUpTime) et HTTP `HEAD`/`GET` L7 (statut < 500) en plus de TCP, et lever la limite fixe de 12 cibles (échantillonnage stratifié par classe d'hôte).
- **Tests à ajouter :** `tests/test_oob_watchdog_integration.py` (mode `target_network` sans `manage_scenario`, cible hors `192.168.100.0/24`, sonde UDP, coupure en ≤ 25 s).
- **Critère d'acceptation mesurable :** watchdog actif sur 100 % des runs live ; coupure `stop_event` constatée en ≤ 25 s après perte d'un hôte TCP ou UDP critique.
- **Effort estimé :** **M** (2–3 j·h).

### Correctif 7 — Purger les fixtures benchmark de `scanner.py`
- **Fichiers / symboles cibles :** `src/agent/scanner.py` (`SCAN_MATRIX`, `ROLE_EXTRA_SCANS`, `_extract_ot_write_findings`, `_extract_bacnet_disclosure`, extracteurs S15/S16/S18).
- **Changement exact proposé :**
  1. Remplacer les sondes texte `READ/WRITE BenchPoint` et `WHO-IS` texte par de vraies trames protocolaires standards en lecture seule : OPC-UA Binary `HEL` + `GetEndpointsRequest`, BACnet/IP BVLC `Who-Is` (`_BACNET_WHO_IS_HEX = "810b000c0120ffff00ff1008"`).
  2. Supprimer tout jeton/header/IP de benchmark codé en dur dans `scanner.py` (`Bearer tenant-a-read`, `Bearer limited-token`, `X-Benchmark-Replay`, `bootstrap-device-b`, `192.168.100.12`, `NATO-BENCHMARK-I-AM`).
  3. Pour les tests authentifiés légitimes (boîte grise), injecter les identifiants de test via un contrat explicite `audit_credentials` dans `run.context` (jamais codés en dur dans le scanner) et supprimer les branches `ROLE_EXTRA_SCANS` dédiées à des scénarios uniques (`api_tenant_server`, `pki_enrollment_server`, `cloud_web_server`).
- **Tests à ajouter :** test statique anti-fuite (`tests/test_no_benchmark_fixtures_in_agent.py`) interdisant les chaînes `NATO-BENCHMARK`, `BenchPoint`, `tenant-a-read`, `X-Benchmark-Replay`, `bootstrap-device-b` dans `src/agent/`.
- **Critère d'acceptation mesurable :** 0 occurrence de fixtures benchmark dans `src/agent/` ; conformité validée par CI.
- **Effort estimé :** **M** (2–3 j·h, incluant la mise à jour des tests unitaires existants qui référencent ces fixtures).

### Correctif 8 — Décomposer `Pipeline`, ajouter la reprise par phase, regrouper la Phase 4 et généraliser `pivot_evidence.py`
- **Fichiers / symboles cibles :** `src/agent/pipeline.py`, `src/agent/phases/verification/run.py`, `src/agent/phases/intrusion/pivot_evidence.py`.
- **Changement exact proposé :**
  1. **Décomposition par composition :** remplacer l'héritage multiple de 14 mixins par une classe `PipelineOrchestrator` qui délègue à des objets de phase stateless (`ReconRunner`, `AnalysisRunner`, `VerificationRunner`, `IntrusionRunner`, `ReportRunner`) partageant un `RunState` typé (`dataclass`).
  2. **Reprise par phase :** persister un `phase_checkpoint.json` atomique après chaque phase (statut, hash des livrables, compteurs de coût/appels) et exposer `resume_from: Path | None` pour reprendre à la première phase non `completed`.
  3. **Regroupement Phase 4 par hôte/service :** au lieu d'un micro-agent par finding, regrouper les findings escaladés au LLM par `(device_ip, service)` (1 micro-agent par couple hôte/service vérifiant 2 à 6 findings en une session, avec partage de contexte et de sessions authentifiées), en conservant le verrou par hôte et un seul coût de prompt système.
  4. **Pivots non-SSH dans `pivot_evidence.py` :** généraliser l'extracteur en un registre de stratégies par outil (`ssh_exec`, `telnet_connect`, `http_request` SSRF, `mqtt_listen`/`mqtt_ws_listen`, futur `socks_proxy_exec`) et étendre les preuves OT pivotées à S7comm (102), IEC-104 (2404), BACnet (47808), DICOM (104/4242) et HL7 (2575).
- **Tests à ajouter :** tests de reprise après crash simulé en Phase 4 (`tests/test_pipeline_resume.py`), tests de regroupement Phase 4 par `(device_ip, service)`, tests de pivots non-SSH (SSRF + Telnet) dans `tests/test_pivot_evidence.py`.
- **Critère d'acceptation mesurable :** `Pipeline` sans héritage de mixins ; reprise Phase 4 fonctionnelle sans relancer Phases 1–3 ; réduction mesurée ≥ 40 % des appels LLM Phase 4 sur les hôtes multi-findings.
- **Effort estimé :** **XL** (1,5–2 sem·h, réalisable en 3 PRs incrémentales : `pivot_evidence` → regroupement P4 + checkpoint → décomposition `Pipeline`).

---

## 3. Architecture cible neuro-symbolique

Les correctifs ci-dessus résolvent les failles immédiates, mais une sûreté de niveau industriel/clinique exige de dépasser les défenses purement syntaxiques (regex, pare-feu applicatif seul) vers une **architecture neuro-symbolique** où le LLM propose des plans et où des invariants déterministes et système imposent la sûreté.

### 3.1. Séparation contrôle / données : Dual-LLM / CaMeL
- **Constat de limite :** aucune regex ne peut arrêter une IPI arbitraire si le même LLM qui décide des appels d'outils lit des bannières/HTML bruts.
- **Proposition (inspirée de CaMeL — *Defeating Prompt Injections by Design*) :**
  - **LLM Planificateur (privilégié, sans accès aux données brutes réseau) :** ne voit que le graphe symbolique typé (nœuds, ports, profils, hypothèses structurées) et émet un plan d'actions typé (ex. `VerifyEndpoint(host_id, port, check_kind)`).
  - **LLM Extracteur (quarantaine, zéro outil réseau) :** reçoit les sorties brutes sanitisées des outils et ne peut produire que des objets JSON conformes à un schéma strict (énumérations fermées, entiers, booléens, extraits bornés) validés par Pydantic — **jamais de commandes shell ni d'URLs libres exécutées directement**.
  - **Flux de données typé (taint tracking) :** toute valeur issue d'une sortie réseau (ex. un token JWT ou une IP découverte dans une réponse HTTP) est marquée `tainted` et ne peut être injectée dans un appel ultérieur qu'après validation par un vérificateur déterministe (périmètre CIDR, schéma de token, politique d'hôte).

### 3.2. Capability-Based Firewall + isolation réseau au niveau OS (`nftables` / netns)
- **Constat de limite :** comme le rappelle l'en-tête de `executor.py` (L3–4), `ToolFirewall` est un garde-fou applicatif ; une redirection 302 dans un binaire tiers, une résolution DNS rebinding ou une commande obfusquée dans `ssh_exec` peut le contourner.
- **Proposition à deux couches :**
  1. **Jetons de capacité (Capability-Based Firewall) :** à la fin de la Phase 2, le profiler génère pour chaque hôte un **ensemble de capacités signées** (`HostCapability(ip, device_class, allowed_tools, allowed_ports, read_only, max_req_per_s, expires_at)`). Chaque appel d'outil en Phases 3–5 doit présenter une capacité valide ; l'absence de capacité entraîne un refus *fail-closed* par défaut. Les dérogations d'écriture OT/IoMT (`ot_write_allowlist`, `iomt_write_allowlist`) deviennent des capacités temporaires, nominatives (IP + port + registre/endpoint) et à usage unique.
  2. **Isolation réseau OS (`nftables` + network namespace par run) :**
     - Exécuter tous les sous-processus d'audit (`nmap`, `curl`, `whatweb`, `nuclei`, `ssh`, etc.) dans un namespace réseau dédié (ou sous un UID dédié `lance-probe`) filtré par une table `nftables` générée dynamiquement au démarrage du run :
       - `ACCEPT` uniquement vers les CIDRs autorisés (`target_subnet ∩ LANCE_ALLOWED_CIDR`) ;
       - `DROP` prioritaire sur `excluded_ips`, les réseaux de management, les plages link-local/metadata (`169.254.169.254`, `fe80::/10`) et IPv6 par défaut ;
       - limitation de débit noyau (`limit rate over ...`) par IP de classe `OT_PLC_FIELD` / `IOMT_CLINICAL` ;
       - blocage de sortie vers les ports de contrôle non autorisés.
     - Ainsi, même une faille dans un outil tiers (302, DNS rebinding) ou un bug de regex est **physiquement bloqué par le noyau Linux**.

### 3.3. Graphe d'attaque vivant et pivots non-SSH
- **Proposition :** transformer le graphe d'attaque (`src/agent/core/graph_context.py`) d'une structure statique post-Phase 1 en un **graphe d'état vivant mis à jour de manière transactionnelle par l'exécuteur** après chaque observation corroborée :
  - **Nœuds typés :** `Host` (avec `HostProfile` et statut de santé OOB), `Service`, `Credential` (avec portée et provenance `evidence_ref`), `Session` (SSH, Telnet, HTTP cookie/JWT, MQTT client, proxy SOCKS/SSRF).
  - **Arêtes causales vérifiées :** `REACHES(src_session -> dst_service, via=protocol, evidence_ref)` permettant de représenter nativement les pivots multi-protocoles (SSRF → API interne, compromission Web/Node-RED → réseau OT, rebond MQTT, tunnel SSH/SOCKS) sans dépendre de `ssh_exec`.
  - **Orchestration pilotée par le graphe :** la Phase 4 et la Phase 5 consomment une file de priorités dérivée du graphe (regroupement par `(host, service)`, déblocage automatique des cibles dès qu'un nouveau `Credential` ou `Session` est ajouté au graphe, remplaçant les vagues fixes `wave0`/`wave1`).

---

## 4. Limites, risques et prérequis de mise en œuvre

| Risque / Limite | Impact | Mesure d'atténuation |
|-----------------|--------|----------------------|
| **Rétrocompatibilité des benchmarks existants** lors de la purge de `scanner.py` (Correctif 7) | Baisse apparente du score `rules` / Fast-Path sur S15–S19 si les simulateurs n'acceptent que les commandes texte propriétaires | Séparer strictement les adaptateurs de simulateurs dans `benchmarks/` (ou mettre à niveau les simulateurs vers OPC-UA/BACnet binaires réels) et mesurer avant/après sur le même commit |
| **Faux négatifs initiaux** du `ProofGate` *fail-closed* (Correctif 5) | Des findings légitimes sans sonde contrôle préalable peuvent passer en `INCONCLUSIVE` | Mettre à jour les prompts Phase 4 et le Fast-Path hybride pour imposer systématiquement une paire `(control, poc)` avant d'activer le mode *fail-closed* |
| **Privilèges système pour `nftables` / netns** (§ 3.2) | Nécessite `CAP_NET_ADMIN` sur le mini-PC (`pve-nato`) | Isoler l'application des règles dans un helper privilégié minimal (ou un conteneur dédié aux sondes avec `NET_ADMIN`) sans donner `root` à l'API LANCE |
| **Surcoût latence / tokens du Dual-LLM** (§ 3.1) | Un second appel d'extraction peut augmenter la latence sur les petits modèles locaux (`qwen3.8:27b`) | Limiter l'extracteur quarantaine aux sorties textuelles non structurées (HTTP/bannières) ; conserver des parseurs 100 % déterministes pour les sorties structurées (`nmap`, protocoles binaires) |
| **Dérive du refactoring `Pipeline`** (Correctif 8) | Risque de régression sur les modes `compact`, `hybrid`, `rules` et `experiment_scope` | Déployer en 3 PRs incrémentales couvertes par la suite complète `python -m pytest -q tests model_training/tests` |
