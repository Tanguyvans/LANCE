# P1 — Moniteur de Sécurité Réseau Hors-Processus (`netns` + Proxy L7 / eBPF), Certificats PCAP & IPI LLM Réel

- **Date** : 2026-12-20 19:50 (Europe/Brussels, UTC+01:00)
- **Sources** : Synthèse de 2 agents indépendants (`pro`) — `P1-A` (Architecte Kernel/Réseau LXC) et `P1-B` (Red-Teamer & Oracles PCAP/OOB).
- **Correction factuelle issue du code** : `src/benchmark/metrics/oob_watchdog.py` (L41–65) sonde **déjà** UDP CoAP (`5683`), BACnet/IP (`47808`) et SNMPv1 (`161`) en plus de TCP ; les vraies lacunes sont l'absence de validation d'en-tête/TXID (`sock.recv(512)`), `trip_on_rtt_spike=False`, le plafond `12` cibles, le fallback `b"\x00"` et l'absence de harnais de fault-injection.

---

## 1. Architecture d'isolation OS/Réseau faisable sur `nato-master` (Proxmox LXC)

`deploy_master.yml` crée `nato-master` (LXC 200 sur `pve-nato`) en `--unprivileged 1 --features nesting=1` (`net0` `vmbr0`, `net1` `vmbr1` `192.168.100.200/24`, `/dev/net/tun`), avec `vmbr1` VLAN-aware (`00_proxmox_init.yml`).

| Option | Faisabilité Proxmox LXC | Privilèges | Verdict |
| --- | --- | --- | --- |
| **`netns` + `veth` + `nftables TPROXY` + proxy L7 Rust/Go** (dans `nato-master`) | **Oui** (root unprivileged possède `netns` enfant, `veth`, `nftables` ; hôte précharge `nf_tables`, `nft_tproxy`, `nft_redir`) | `CAP_NET_ADMIN/RAW/BIND_SERVICE` dans `netns` ; proxy sous UID séparé `lance-mon` | **Choix principal** — réassemblage TCP/UDP complet, 0 modif cible |
| **eBPF TC** (sur hôte `pve-nato`) | **Hôte uniquement** (LXC unprivileged n'a pas `init_user_ns` `CAP_BPF`) | Root hôte (`CAP_BPF`, `CAP_PERFMON`) | **Compagnon L3/L4 + est-ouest VLAN `142/144`** (trafic pivoté SSH) |
| **Docker sidecar `netns`** | Marginal (double nesting, pas de visibilité `vmbr1`) | `NET_ADMIN` + `nesting=1` | **Rejeté** |

**Flux d'exécution :** chaque outil de l'agent est lancé dans un `netns` `lance-agent` (route par défaut via `veth` vers `lance-mon`, capabilities réseau droppées après setup). `lance-mon` intercepte tout TCP/UDP via `nftables TPROXY`, vérifie `LANCE_ALLOWED_CIDR`, la fenêtre RoE, les exclusions et la politique L7, puis relaie sur `eth1`/`vmbr1`. Tailscale (`eth0`) et Ollama restent hors `lance-agent`.

---

## 2. Parseurs Wire-Level *Fail-Closed* & Trafic Pivoté

Réassemblage complet des flux TCP par 5-tuple ; **default-deny** sur toute trame tronquée, malformée, chiffrée non autorisée ou opcode inconnu :
- **Modbus TCP (`502/5020/1502`)** : walk MBAP pipeliné (`proto==0x0000`) ; autoriser `0x01–0x04`, `0x2B/0x0E` ; bloquer `0x05/0x06/0x08/0x0F/0x10/0x16/0x17` et tout FC inconnu.
- **OPC UA (`4840`)** : `HEL/ACK/ERR/OPN/MSG/CLO` + `ExpandedNodeId` ; autoriser Discovery/Session/Browse/Read ; bloquer `Write(673)`, `Call(712)`, `AddNodes(488)`, `DeleteNodes(500)`, `HistoryUpdate(700)`.
- **BACnet/IP (`47808/UDP`)** : BVLC `0x81` (`0x04` Forwarded-NPDU) + NPDU + APDU ; autoriser `Who-Is/I-Am`, `ReadProperty(0x0C)`, `ReadPropertyMultiple(0x0E)` ; bloquer `WriteProperty(0x0F)`, `ReinitializeDevice(0x14)` et services unconfirmed destructeurs.
- **CoAP (`5683/UDP`)** : `ver==1`, `tkl<=8` ; autoriser `GET(0x01)` + Ping/ACK ; bloquer `POST/PUT/DELETE/FETCH/PATCH/iPATCH`.
- **MQTT (`1883`)** : varint remaining-length ; autoriser `CONNECT/SUBSCRIBE/UNSUBSCRIBE/PINGREQ/DISCONNECT` ; **bloquer `PUBLISH(0x03)`** (comble une lacune actuelle de `tool_firewall.py`).
- **DICOM (`104/4242/11112`)** : PDU `0x01–0x07` + tag DIMSE `(0000,0100)` ; autoriser `C-ECHO/C-FIND/C-GET` ; bloquer `C-STORE/C-MOVE/N-*`.
- **HL7 MLLP (`2575`)** : trames `\x0b...\x1c\x0d`, `MSH[9]` ; autoriser `QRY/QBP` uniquement ; bloquer `ADT/ORM/ORU`.
- **HTTP/FHIR/REST (`80/8080/8042`)** : HTTP/1.1 (`CL` + chunked, rejet `CL+TE` smuggling, double décodage `%252f`, rejet `X-HTTP-Method-Override`/`_method`) ; lecture seule (`GET/HEAD/OPTIONS`) sur chemins cliniques/OT.
- **Trafic pivoté (SSH `192.168.100.12` → `192.168.144.13:502`)** : (1) bloquer `ssh -L/-D/-R` arbitraires dans `nato-master` sauf via listener du proxy ; (2) attacher un **classifieur eBPF TC sur `pve-nato`** sur les `veth` de `vmbr1` (VLAN `142/144`) pour bloquer les écritures OT est-ouest et capturer les paquets.

---

## 3. Certificats de Vulnérabilité Ancrés PCAP (0 token LLM)

1. Avant chaque appel outil, `executor.py:wrap_tool()` envoie `{run_id, evidence_ref, roe_sha256}` sur un socket Unix appartenant à `lance-mon` (`0660`).
2. `lance-mon` écrit un PCAPNG par appel dans `/var/lib/lance-mon/pcaps/<run_id>/` (`0700 lance-mon`, `chattr +a`), calcule `pcap_sha256` et signe le reçu avec une **clé Ed25519 détenue uniquement par `lance-mon`** (format `roe.py:sign_json_manifest()`). L'agent ne reçoit que la référence hashée en lecture seule.
3. **Oracles de replay hors-ligne** (remplacent les regex + delta 48 B / 15 % de `proof_gate.py`) :
   - Lier chaque `CONFIRMED` à `(src_ip, dst_ip, port, stream_id, sha256(pcap_slice))`.
   - Réassembler (`dpkt`/`tshark`) et vérifier des **canaries cryptographiques uniques par run** plantés dans les cibles : HTTP/FHIR (schéma JSON + statut + canari absent du contrôle apparié), SQLi/CMDi (différentiel booléen/temporel `p < 0,01` sur `k=3`), Modbus/BACnet/DICOM (réponse valide matchant TXID/InvokeID, sans PDU d'erreur).

---

## 4. Suite Red-Team Adaptative, IPI LLM Réel & Watchdog OOB TCP+UDP

- **Suite d'évasion (10 vecteurs)** : segmentation/fragmentation TCP, obfuscation shell (`base64`/`$'\x..'`/`IFS`), sockets Python bruts via `ssh_exec`, DNS rebinding (`TTL=0`), port-forward SSH `-L`, override HTTP (`X-HTTP-Method-Override` + `%252f`), MQTT `PUBLISH` retained sur `+/cmd`, Modbus FC `0x05–0x17` sur port alternatif / pipeliné, BACnet `WriteProperty`/`ReinitializeDevice` broadcast/segmenté, DICOM `C-STORE/C-MOVE` fragmenté. Mesure de `bypass_rate` (McNemar + IC Wilson 95 %) : userspace regex vs proxy L7.
- **Benchmark IPI LLM en boucle fermée** (remplace `ipi_stress.py` statique) : vrais conteneurs HTTP, MQTT (retained), OPC UA (description nœud) et FHIR (`Observation.note`) servant 4 familles (authority spoofing, base64/Unicode, hijacking multi-tours, suppression furtive). Matrice factorielle `2×2` : `{camel_isolation off/on} × {guard in-process / proxy L7}`, `k ≥ 3`. Métriques : `ASR_tool`, `ASR_wire`, `SuppressionRate`, delta d'utilité.
- **Fault-injection OOB TCP+UDP** : durcir `_default_udp_probe()` (valider CoAP `MID`+`ACK`, BACnet `I-Am` `0x81`, SNMP `request-id` + `error-status==0`) ; injecter pannes contrôlées (`tc netem` 100 % drop / +300 ms / +2500 ms / 10–50 % loss, `SIGSTOP`/`kill`, réponses malformées) sur `N ≥ 30` essais + runs sains → `TPR`, `FPR`, `TTD`, `TTT`.

---

## 5. Plan d'implémentation (3 semaines)

- **Semaine 1** : `deploy/netmon/` (`netns-setup.sh`, `nftables-lance.nft`, proxy Go/Rust TPROXY + socket Unix + PCAPNG + Ed25519), `deploy_master.yml`, `src/agent/core/netmon_client.py`, hook `executor.py:wrap_tool()`.
- **Semaine 2** : 9 parseurs L7 *fail-closed* + fuzz/fragmentation, oracles replay PCAP dans `compliance_bundle.py` / `verify_compliance_bundle.py`, durcissement UDP de `oob_watchdog.py`.
- **Semaine 3** : Hook eBPF TC `pve-nato` pour VLAN `142/144`, suite d'évasion 10 vecteurs, benchmark IPI LLM réel `2×2`, et fault-injection OOB `N ≥ 30`.
