# Axe 3 — Produit, API, UI, Sécurité applicative et Cohérence documentaire

- **Base vérifiée** : commit `2051712` (branche `feat/hybrid-mode`), `LANCE_VERSION = "4.16"` (`src/benchmark/metric_contract.py:10`)
- **Date de révision** : 2026-12-18 11:55 (Europe/Brussels, UTC+01:00)
- **Périmètre inspecté** : `src/api/`, `src/static/`, `src/agent/reporting/`, `src/agent/network_scope.py`, `src/agent/pipeline.py`, `src/benchmark/metrics/oob_watchdog.py`, `src/db/database.py`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/docker.yml`, `docs/`, `AGENTS.md`, `benchmarks/catalog.yaml`, `benchmarks/README.md`
- **Convention de lecture** : les blocs **[Faits vérifiés (`2051712`)]** rapportent exclusivement l'état observable dans le code ; les blocs **[Spécifications proposées]** définissent les contrats cibles pour `v4.17+`.

---

## 1. Inventaire vérifié des écarts Backend ↔ UI et bugs fonctionnels

> **Statut : Faits vérifiés (`2051712`)**

### 1.1 Mismatch de schéma Choke-Points (`choke_points.py` ↔ `app.js`)

Le moteur déterministe `compute_choke_points()` (`src/agent/reporting/choke_points.py:513-757`) produit `06_choke_points.json`, exposé tel quel sous la clé `"choke_points"` par `GET /api/runs/{run_id}/safety-summary` (`src/api/routes/runs.py:1135-1168`).

**Schéma réel émis par le backend** (`src/agent/reporting/choke_points.py:713-733`) :

```json
{
  "rank": 1,
  "choke_point_id": "host:192.168.100.20:22/ssh",
  "kind": "host_service",
  "device_id": "gw-01",
  "device_ip": "192.168.100.20",
  "service": "ssh",
  "port": 22,
  "vuln_ids": ["VULN-001"],
  "vuln_type": "default_credentials",
  "severity": "HIGH",
  "paths_eliminated": ["path-1", "path-2"],
  "paths_eliminated_count": 2,
  "marginal_paths_eliminated_count": 2,
  "downstream_hops_eliminated": 4,
  "unique_downstream_hosts": ["10.10.0.5"],
  "evidence_refs": ["tc-014"],
  "iec_62443": [
    "IEC 62443-3-3 SR 1.1 (Human User Identification and Authentication)",
    "IEC 62443-3-3 SR 1.5 (Authenticator Management)"
  ],
  "nis2": [
    "NIS2 Art. 21(2)(i) (Access Control Policies and Asset Management)"
  ],
  "recommended_action": "Rotate compromised/default credentials..."
}
```

**Lecture effective côté UI** (`src/static/app.js:3427-3431`) :

```js
const topCps = (cp && Array.isArray(cp.choke_points)) ? cp.choke_points.slice(0, 3) : [];
const cpHtml = topCps.map((item, idx) => {
  const std = [item.iec_62443, item.nis2].filter(Boolean).join(' · ');
  return `<div class="detail-row"><span class="detail-key">#${idx + 1} ${escapeHtml(item.target || item.node || item.host || 'cible')}</span><span class="detail-val">${escapeHtml(String(item.paths_broken ?? item.findings_count ?? 1))} chemin(s)${std ? ` · <span style="color:var(--muted)">${escapeHtml(std)}</span>` : ''}</span></div>`;
}).join('');
```

**Trois écarts mesurés** :
1. **Identifiant cible toujours masqué** : `item.target`, `item.node`, `item.host` n'existent pas dans le schéma backend → l'UI affiche systématiquement `#1 cible`, `#2 cible`, `#3 cible` au lieu de `choke_point_id` ou `${device_ip}:${port} (${service})`.
2. **Compteur de chemins toujours égal à `1`** : `item.paths_broken` et `item.findings_count` n'existent pas → l'opérateur voit systématiquement `1 chemin(s)` au lieu de `paths_eliminated_count` (et `marginal_paths_eliminated_count` / `downstream_hops_eliminated`).
3. **Sérialisation brute de tableaux de conformité** : `iec_62443` et `nis2` sont des `list[str]` (`choke_points.py:55-63`) contenant des libellés complets entre parenthèses ; `[item.iec_62443, item.nis2].filter(Boolean).join(' · ')` les aplatit par `.toString()` avec virgules, faisant déborder la ligne `.detail-row` au lieu d'extraire les codes courts (`SR 1.1`, `Art. 21(2)(i)`). De plus, `recommended_action` n'est jamais affiché.

---

### 1.2 Endpoint `GET /api/runs/diff` totalement absent de l'interface

- **Backend implémenté** :
  - `src/api/routes/runs.py:879-894` expose `GET /api/runs/diff?baseline=<run_id>&current=<run_id>` (refuse les runs scellés avec HTTP 403).
  - `src/agent/reporting/drift.py:308-408` (`compute_run_diff()`) renvoie un diff déterministe (`schema_version: 1`) structuré autour de : `new_hosts`, `removed_hosts`, `new_open_ports`, `closed_ports`, `new_confirmed_findings`, `resolved_findings`, `new_attack_paths`, `removed_attack_paths`, `escalation_targets` et `summary` (`hosts_added/removed`, `ports_added/removed`, `findings_added/resolved`, `attack_paths_added/removed`, `risk_delta`).
- **Frontend (`src/static/app.js`, `src/static/index.html`)** : **0 occurrence** de `/api/runs/diff` ni de `risk_delta` ni d'aucun sélecteur de comparaison de dérive (*drift*) entre deux audits. La fonctionnalité de suivi temporel RSSI (détection de régression entre deux campagnes) est donc invisible pour l'utilisateur final.

---

### 1.3 `LANCE_REQUIRE_LAUNCH_AUTH=1` cassé côté UI par `adminFetch()` + absence de modale de connexion

- **Backend** :
  - `src/api/auth.py:121-142` (`require_mutation_auth`) rend `POST /api/pipeline/start` et `POST /api/pipeline/batch` publics par défaut, mais exige `require_admin_auth` (Bearer token ou cookie `lance_admin_session` + en-tête `X-Lance-Admin-Session: 1`) dès que `LANCE_REQUIRE_LAUNCH_AUTH=1`.
  - `src/api/routes/admin_session.py:8-38` implémente `POST /api/admin/session` (login via Bearer → pose le cookie `HttpOnly; SameSite=Strict`), `GET /api/admin/session` (statut) et `DELETE /api/admin/session` (logout).
- **Frontend — double blocage** :
  1. **Exclusion explicite des credentials sur les lancements** (`src/static/app.js:4829-4832`) :
     ```js
     // Launches are public, independently of the administrator form or session.
     if (method === 'POST' && ['/api/pipeline/start', '/api/pipeline/batch'].includes(target.pathname)) {
       return fetch(url, {...options, headers, credentials: 'omit', redirect: 'error'});
     }
     ```
     Avec `credentials: 'omit'`, même un administrateur déjà connecté avec un cookie `lance_admin_session` valide ne transmet ni le cookie ni `X-Lance-Admin-Session: 1` ni `Authorization` (filtré en ligne 4824). Tout lancement depuis le navigateur échoue systématiquement en **HTTP 401** lorsque `LANCE_REQUIRE_LAUNCH_AUTH=1` est actif.
  2. **Aucune UI pour `/api/admin/session`** : `src/static/app.js` et `src/static/index.html` contiennent **0 appel** à `/api/admin/session`. Le seul champ token existant (`#mgr-admin-token`, `app.js:4852-4853`, `5101-5107`) est restreint aux mutations `POST/PATCH /api/providers` dans la modale *Modèles & Providers* (confirmé par `docs/guides/umons-llm.md:89` : *« Le dashboard n’a plus de formulaire de connexion à cette session »*).

---

### 1.4 `_benchmark_candidate()` et `bm-filter-mode` cachent `nmap_nuclei` / `react_baseline`, et défaut UI sur `Full (LLM)`

- **Baselines externes invisibles dans le tableau Benchmark** :
  - `src/api/routes/runs.py:386` (`_extract_runner_kind`) et `runs.py:392` (`_extract_audit_mode`) reconnaissent explicitement `"nmap_nuclei"` et `"react_baseline"`.
  - `src/api/routes/runs.py:922` (`score_run`) autorise le scoring pour `{"lance", "rules", "nmap_nuclei", "react_baseline"}`, et `src/static/app.js:3265` marque `lance`, `nmap_nuclei` et `react_baseline` comme `scoreableKind = true` (`rules` n'y est pas inclus).
  - **Mais** `src/api/routes/runs.py:689-694` (`_benchmark_candidate`) filtre strictement :
    ```python
    kind = _extract_runner_kind(run_dir)
    if kind not in {"lance", "rules"}:
        return None
    ```
    Tous les runs `nmap_nuclei` et `react_baseline` sont donc silencieux/exclus de `GET /api/runs/benchmark`.
  - **Côté UI** :
    - `src/static/index.html:459-465` (`#bm-filter-mode`) n'offre que `full`, `hybrid`, `rules`, `compact` (ni `nmap_nuclei`, ni `react_baseline`, ni `scripted`).
    - `src/static/app.js:4030-4048` (`bmAuditMode()` et `renderBenchmarkModeBadge()`) n'ont pas de branches pour `nmap_nuclei` ni `react_baseline`, et les replient silencieusement sur `'full'` (ligne 4036).
- **Mode de routage par défaut obsolète** :
  - `src/static/index.html:168-169` garde `<input type="radio" name="hybrid-routing" value="full" checked> Full (LLM)` coché par défaut, alors que l'évaluation comparative LANCE 4.16 établit le mode **`hybrid`** comme politique de référence (économie de tokens/latence sans perte de rappel sur L1–L4). `src/static/app.js:2281` et `2442` replient également le défaut sur `"full"`.

---

### 1.5 Replay 2D Cytoscape non peuplé en mode `audit`

- **Code incriminé** (`src/static/app.js:5590-5604`, dans `startRunReplay()`) :
  ```js
  // In physical/audit mode (LANCE_MODE=audit), /api/topology starts empty;
  // populate 2D and 3D views directly from the run's recorded 02_topology_graph.json.
  if (
    data.topology &&
    Array.isArray(data.topology.nodes) &&
    data.topology.nodes.length &&
    (typeof cy === 'undefined' || !cy || cy.nodes().length === 0)
  ) {
    if (typeof lastTopologyData !== 'undefined') {
      lastTopologyData = data.topology;
    }
    if (typeof syncTopology3d === 'function' && typeof topologyView3d !== 'undefined' && topologyView3d) {
      syncTopology3d().catch(() => {});
    }
  }
  ```
- **Défaut observé** : contrairement au commentaire, seul `lastTopologyData` est affecté et `syncTopology3d()` est déclenché (uniquement si la vue 3D est active). `loadTopology(null, data.topology, false)` (`src/static/app.js:1451`) n'est **jamais appelée** pour peupler le graphe 2D Cytoscape (`cy`). En mode `LANCE_MODE=audit` (défaut Docker dans `docker-compose.yml:17`), `_replayPulseNode()` et `_replayHighlightNode()` (`app.js:5336-5393`) itèrent sur `cy.nodes()` vide : le canevas 2D reste vierge pendant tout le replay.

---

### 1.6 Absence de flux SSE `oob_heartbeat` / `oob_trip` temps réel (+ ciblage IP codé en dur)

- **Watchdog silencieux en exécution** :
  - `ContinuousOOBWatchdog.__init__()` (`src/benchmark/metrics/oob_watchdog.py:76-86`) n'accepte aucun callback (`on_heartbeat`, `on_trip`, `stream_callback`).
  - `probe_once()` (`oob_watchdog.py:143-204`) accumule les snapshots en mémoire et déclenche `self.stop_event.set()` sans émettre d'événement vers `EventJournal` (`src/api/events.py`).
  - `Pipeline._start_oob_watchdog()` (`src/agent/pipeline.py:960-1020`) ne câble aucun flux SSE ; le fichier `oob_watchdog.json` n'est écrit qu'en fin d'exécution (`src/agent/pipeline.py:395-409`).
  - L'opérateur n'a donc aucune télémétrie temps réel de la santé des cibles OT/IoT ni alerte immédiate lors d'un arrêt d'urgence OOB.
- **Constat connexe (bug latent en mode audit physique)** : `src/agent/pipeline.py:974` code en dur `entry_net = ipaddress.ip_network("192.168.100.0/24")`. Sur tout réseau partenaire hors `192.168.100.0/24` (ex. `10.x.x.x` ou `172.16.x.x`), `_start_oob_watchdog()` filtre 100 % des nœuds et journalise `0/0 baseline TCP endpoints reachable; skipping` — désactivant silencieusement la protection OOB sur les audits réels.

### Synthèse des écarts vérifiés

| # | Composant | Fichier(s) & lignes | Sévérité | Impact opérationnel |
|---|---|---|---|---|
| 1 | Choke-Points UI | `choke_points.py:713-733` vs `app.js:3427-3431` | **Haute** | Affiche toujours `#N cible · 1 chemin(s)` + débordement tableaux IEC/NIS2 |
| 2 | Drift Diff UI | `runs.py:879-894`, `drift.py:308-408` vs `app.js` | **Moyenne** | Endpoint `GET /api/runs/diff` inexploitable depuis le dashboard |
| 3 | Auth lancement | `auth.py:121-142` vs `app.js:4829-4832` | **Critique** | `LANCE_REQUIRE_LAUNCH_AUTH=1` bloque 100 % des lancements UI (HTTP 401) |
| 4 | Benchmark baselines | `runs.py:692-694`, `index.html:168,459-465`, `app.js:4030-4048` | **Haute** | `nmap_nuclei` / `react_baseline` invisibles ; `Full (LLM)` par défaut |
| 5 | Replay 2D audit | `app.js:5592-5604` | **Moyenne** | Graphe Cytoscape 2D vide en replay sous `LANCE_MODE=audit` |
| 6 | Watchdog OOB SSE | `oob_watchdog.py:76-204`, `pipeline.py:960-1020` | **Haute** | Zéro visibilité temps réel OOB + filtre `192.168.100.0/24` en dur |

---

## 2. Spécification du Pack Opérationnel RSSI / NATO

> **Statut : Spécifications proposées (cible `v4.17+`)**

### 2.1 Règles d'Engagement (RoE) signées exécutoires (Ed25519)

Aujourd'hui, le confinement réseau repose sur des variables d'environnement facultatives (`LANCE_ALLOWED_CIDR`, `LANCE_EXCLUDED_IPS` dans `src/agent/network_scope.py:88-120`) et un champ libre `target_network` / `excluded_ips` dans `StartRequest` (`src/api/routes/pipeline.py:178-179`). Aucune preuve cryptographique d'autorisation n'est exigée, ni bornée dans le temps, ni archivée dans les rapports.

#### A. Schéma JSON canonique (`roe.v1.json`)

Sérialisation canonique **RFC 8785 (JCS)** via une bibliothèque dédiée (ex. `rfc8785` / `jcs` + `cryptography`, car `json.dumps(..., sort_keys=True)` de la stdlib Python ne garantit pas la canonisation IEEE-754 exacte des flottants comme `5.0` vs `5`) — ou alternative sans canonisation par enveloppe JWS compacte / paire détachée `roe.json` + `roe.sig` sur les octets UTF-8 bruts — avant signature Ed25519 (détachée dans le champ `signature`, exclu du payload signé) :

```json
{
  "schema_version": "lance-roe/1.0",
  "roe_id": "NATO-UMONS-2026-042",
  "issuer": {
    "organization": "NATO SmartCity CISO Office",
    "approver": "rssi@partner.example",
    "key_id": "ed25519:sha256:9f86d081884c..."
  },
  "validity": {
    "not_before": "2026-12-18T08:00:00Z",
    "not_after": "2026-12-19T18:00:00Z",
    "allowed_windows_utc": [
      { "days": ["Mon", "Tue", "Wed", "Thu", "Fri"], "start": "08:00", "end": "18:00" }
    ]
  },
  "scope": {
    "allowed_cidrs": ["10.42.10.0/24"],
    "excluded_ips": ["10.42.10.1", "10.42.10.250/31"],
    "max_phase": 5,
    "allow_exploitation": true,
    "allow_intrusion_pivot": false,
    "forbidden_tools": ["sqlmap", "ysoserial", "netexec"],
    "max_cost_usd": 5.0,
    "oob_watchdog": {
      "required": true,
      "interval_s": 15,
      "consecutive_failures_to_trip": 2
    }
  },
  "signature": {
    "algorithm": "Ed25519",
    "key_id": "ed25519:sha256:9f86d081884c...",
    "value_b64": "<base64-64-bytes-ed25519-signature>"
  }
}
```

#### B. Cycle de vie : vérification, enforcement runtime, archivage et reporting

1. **Vérification au lancement (`POST /api/pipeline/start` et `batch`)** :
   - Variable d'environnement `LANCE_REQUIRE_SIGNED_ROE=1` + répertoire/bundle de clés publiques de confiance `LANCE_ROE_TRUST_STORE=/etc/lance/roe_pubkeys.json` (monté en lecture seule `:ro` dans Docker).
   - `StartRequest` accepte `roe_document: dict | None`. En mode `LANCE_REQUIRE_SIGNED_ROE=1`, son absence ou toute erreur de signature / expiration / horloge / `key_id` inconnu renvoie **HTTP 403** (`roe_invalid`).
   - Validation d'inclusion stricte via `network_scope.py` : `target_network` inclus dans l'union de `roe.scope.allowed_cidrs`, fusion additive des exclusions (`env_excluded ∪ roe.excluded_ips ∪ req.excluded_ips`).
2. **Enforcement runtime (fail-closed)** :
   - Extension du `ContextVar` dans `src/agent/network_scope.py` (`_ACTIVE_ROE`) portant : les CIDRs autorisés, les exclusions, `not_after`, `allowed_windows_utc`, `forbidden_tools` et `max_phase`.
   - Chaque wrapper dans `tool_loader.py` vérifie avant exécution : (a) outil non présent dans `forbidden_tools`, (b) IP cible dans `allowed_cidrs` et hors `excluded_ips`, (c) horodatage UTC dans `validity`.
   - Un check périodique (couplé au watchdog OOB) déclenche `stop_event.set()` avec motif `roe_window_expired` dès franchissement de `not_after` ou sortie de fenêtre horaire.
   - `Pipeline._start_oob_watchdog()` dérive son sous-réseau cible depuis `target_network` / `roe.scope.allowed_cidrs` (suppression du `192.168.100.0/24` codé en dur).
3. **Archivage immuable & intégration SARIF / UI** :
   - Copie intégrale de `roe_signed.json` dans le dossier du run (`output/agent/<run_id>/roe_signed.json`) et inscription dans `run_meta.json` : `{"roe_id", "roe_sha256", "roe_key_id", "roe_valid_until"}`.
   - Injection dans `06_remediation.sarif` (`runs[0].properties.lanceRoe`) pour traçabilité SIEM/DefectDojo/GitHub Security.
   - Bandeau dédié dans le panneau *Info* UI (statut vérifié, émetteur, périmètre, compte à rebours de validité).

---

### 2.2 Durcissement API, Authentification & Chaîne Docker / CI

#### A. Durcissement API et Authentification (`src/api/auth.py`, `src/api/routes/admin_session.py`, `src/db/database.py`)

| Point faible vérifié (`2051712`) | Spécification proposée (`v4.17+`) |
|---|---|
| `GET` tous publics (`auth.py:141`) : fuites de rapports, topologie, coûts, SARIF, flux SSE | Ajouter `LANCE_REQUIRE_AUTH_ALL=1` : protège toutes les routes `/api/*` (y compris `GET` et SSE `/api/pipeline/stream`), sauf `/api/environment` (champs minimaux) et `POST/GET /api/admin/session` |
| Sessions en RAM (`_sessions = {}`, `auth.py:20`) perdues au redémarrage / multi-worker | Persister dans `data/lance.db` (table `admin_sessions(session_hash PRIMARY KEY, token_fingerprint, created_at, expires_at, revoked_at, ip_addr, user_agent)`) — ne stocker que `SHA-256(session_id)` |
| Aucun rate-limiting sur `POST /api/admin/session` (`admin_session.py:8-21`) | Verrouillage progressif par IP (sliding window SQLite ou mémoire : 5 échecs / 5 min → HTTP 429 + `Retry-After`) |
| Aucune traçabilité des actions sensibles | Table SQLite `audit_log(id, ts_utc, actor, auth_method, method, path, status_code, client_ip, detail_json)` + export JSONL pour SIEM |
| `adminFetch()` envoie `credentials: 'omit'` sur `/start` & `/batch` (`app.js:4831`) + 0 modale login | Supprimer l'exception `credentials: 'omit'` lorsque `/api/environment` annonce `launch_auth_required: true` ou `auth_all_required: true` ; ajouter une modale dédiée *Session Administrateur* appelant `POST/GET/DELETE /api/admin/session` avec indicateur d'état dans la barre supérieure |
| En-têtes HTTP de sécurité absents dans `src/api/main.py` | Ajouter middleware ajoutant `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy` (mode transitoire tant que les `onclick=` inline subsistent dans `app.js`, puis `script-src 'self'` strict sans `'unsafe-inline'` après migration vers `addEventListener` dans le découpage ES §2.3.A) |

#### B. Durcissement Docker & Supply Chain (`.github/workflows/docker.yml`, `Dockerfile`, `docker-compose.yml`)

1. **Pinning cryptographique dans `Dockerfile`** :
   - Épingler les images de base par digest : `FROM python:3.12-slim@sha256:<digest>` (`Dockerfile:2,15`).
   - Épingler les commits Git pour `nikto` (`Dockerfile:49`) et `exploitdb` (`Dockerfile:53`) au lieu de `git clone --depth 1` sur `HEAD`.
   - Vérifier les empreintes `sha256sum -c` des binaires téléchargés (`nuclei` `v3.3.5` lignes 63-64 et `ysoserial-all.jar` `v0.0.6` lignes 70-71) avant extraction/installation.
   - Remplacer `pip install ... enum4linux-ng netexec || true` (`Dockerfile:44-46`) par un `requirements-tools.txt` verrouillé avec hashes (`--require-hashes`), sans masquer les échecs.
2. **Exécution non-root & principe du moindre privilège** :
   - Créer un utilisateur applicatif dédié (`RUN useradd -r -u 10001 -g nogroup -m lance`), relocaliser les templates `nuclei` (`Dockerfile:66`, actuellement installés dans `/root/nuclei-templates`) dans un chemin lisible par UID `10001` (ex. `/opt/nuclei-templates` + `NUCLEI_TEMPLATES_DIR`), et basculer sur `USER 10001:65534`.
   - Lever explicitement l'incompatibilité Linux entre `PR_SET_NO_NEW_PRIVS` (`no-new-privileges:true`, qui bloque l'acquisition de *file capabilities* `setcap` à l'`execve()` d'un processus non-root) et les scans SYN `nmap` en choisissant l'une des deux options :
     - **Option A (SYN scan actif)** : installer `libcap2-bin`, poser `setcap cap_net_raw,cap_net_admin=eip /usr/bin/nmap`, garder `cap_drop: ["ALL"]` + `cap_add: ["NET_RAW", "NET_ADMIN"]` **sans** `no-new-privileges:true` (ou via un wrapper d'entrée conservant les *ambient capabilities*).
     - **Option B (durcissement maximal)** : activer `security_opt: ["no-new-privileges:true"]` + `USER 10001` en mode TCP connect (`nmap -sT`, sans raw sockets) et réserver `NET_RAW`/`NET_ADMIN` à un profil Compose séparé.
   - Dans `docker-compose.yml` : remplacer `ghcr.io/tanguyvans/lance:latest` par un tag versionné/digest ; si `read_only: true` est activé, monter en `tmpfs` non seulement `/tmp` mais aussi les répertoires de cache/home des outils (`HOME`, `XDG_CACHE_HOME`).
3. **Chaîne CI sécurisée (`.github/workflows/docker.yml`)** :
   - Activer `sbom: true` et `provenance: mode=max` dans `docker/build-push-action@v7` (`docker.yml:70-78`).
   - Ajouter une étape **Trivy** (`aquasecurity/trivy-action`) bloquante sur les CVE `CRITICAL`/`HIGH` avec correctif disponible, exportant un rapport SARIF vers GitHub Code Scanning.
   - Signer les digests publiés sur GHCR via **Cosign** (OIDC keyless) et corriger la liste des branches déclencheuses (`docker.yml:5` : remplacer `feat/audit-mode` obsolète).

---

### 2.3 Modernisation Frontend & Scalabilité API

#### A. Découpage modulaire ES d'`src/static/app.js` (5 668 lignes)

`src/static/app.js` concentre aujourd'hui 5 668 lignes (257 Ko) dans un script global unique sans bundler ni typage. Découpage cible en modules ES natifs (`<script type="module" src="/static/js/main.js">`, **zéro build step requis**, compatible déploiement air-gapped) :

| Module cible (`src/static/js/`) | Responsabilité | Plage actuelle dans `app.js` |
|---|---|---|
| `state.js` | État réactif centralisé (run actif, topologie, session admin, mode) | Lignes 1–120 |
| `api.js` | `fetchJSON`, `adminFetch`, `apiSend`, gestion 401/session/CSRF | Lignes 4817–4866 |
| `i18n.js` | Dictionnaire FR/EN + helper `t(key, params)` | Remplace les 33 ternaires (`auditMode ?` / `isAuditMode() ?`) |
| `topology2d.js` | Graphe Cytoscape (`loadTopology`, overlays vulnérabilités/intrusion) | Lignes 1440–2050 |
| `pipeline.js` | Lancement, file FIFO, SSE (`EventSource`), handlers `oob_heartbeat`/`oob_trip` | Lignes 2060–2600, 4640–4810 |
| `runs.js` | Historique, détail run, sécurité OT/choke-points, vue Drift Diff (`/api/runs/diff`) | Lignes 3140–3550 |
| `benchmark.js` | Tableau benchmark, filtres, pagination, détails entonnoir | Lignes 3700–4200 |
| `models_manager.js` | Modale Modèles & Providers + modale Session Administrateur | Lignes 4868–5230 |
| `replay.js` | Lecteur Replay 2D/3D (avec appel `loadTopology` corrigé en mode `audit`) | Lignes 5235–5668 |

#### B. Internationalisation (i18n) propre FR/EN

- **Fait vérifié** : `src/static/app.js` contient **29 expressions ternaires `auditMode ?`** (réparties sur 25 lignes) auxquelles s'ajoutent **4 expressions `isAuditMode() ?`** (soit 33 ternaires au total) couplant indûment la langue de l'interface au mode d'exécution (`LANCE_MODE=audit` → anglais partiel, `LANCE_MODE=lab` → français, tandis que `index.html` et la section *Sécurité OT & Remédiation* restent figés en français).
- **Spécification** : découpler totalement `locale` (`fr` / `en`, persistée en `localStorage` avec sélecteur dans le header) de `LANCE_MODE` (`lab` / `audit`). Externaliser les chaînes dans `src/static/i18n/{fr,en}.json` avec attributs `data-i18n` pour le HTML statique et fonction `t(key, vars)` côté JS.

#### C. Smoke tests E2E Playwright en CI

- Ajouter un job léger `ui-smoke` (exécutable sur `ubuntu-latest` sans LLM ni Ansible, contre `uvicorn` + fixtures de runs synthétiques) couvrant 6 parcours critiques :
  1. Chargement dashboard en `LANCE_MODE=lab` et `LANCE_MODE=audit` (zéro erreur console).
  2. Ouverture d'un run avec `06_choke_points.json` → vérification que `#1` affiche le `choke_point_id` réel et `paths_eliminated_count` (non-régression bug §1.1).
  3. Lancement replay en `LANCE_MODE=audit` → vérification que `cy.nodes().length > 0` (non-régression bug §1.5).
  4. Flux auth avec `LANCE_REQUIRE_LAUNCH_AUTH=1` : login via modale → `POST /api/pipeline/start` accepté ; sans session → HTTP 401 + ouverture modale (non-régression bug §1.3).
  5. Onglet Benchmark : présence de `nmap_nuclei` et `react_baseline` dans les filtres et le tableau (non-régression bug §1.4).
  6. Comparaison Drift Diff entre deux runs fixtures via `GET /api/runs/diff` (non-régression §1.2).

#### D. Indexation SQLite de `GET /api/runs` et `GET /api/runs/benchmark`

- **Fait vérifié (`src/api/routes/runs.py:661-686`)** : chaque appel à `GET /api/runs` parcourt l'intégralité de `OUTPUT_DIR.iterdir()` et effectue **~10 lectures disque/JSON synchrones par run** (`_is_sealed_run`, `_visible_files`, `_extract_cost`, `_detect_scenario`, `_run_status`, `_extract_commit`, `_extract_execution_profile`, `_extract_runner_kind`, `_extract_audit_mode`, `_extract_hybrid_summary`, `_extract_runner_details`), sans pagination ni cache. Au-delà de quelques centaines de runs, la latence dépasse plusieurs secondes et bloque le threadpool Uvicorn.
- **Spécification** :
  - Étendre la table `runs` déjà présente dans `src/db/database.py:65-77` (qui n'est aujourd'hui pas exploitée par `list_runs()`) avec les colonnes indexées : `runner_kind`, `audit_mode`, `execution_profile`, `sealed`, `target_network`, `script_id`, `hybrid_summary_json`, `files_json`, `mtime_ns`, `roe_id`.
  - Synchronisation incrémentale au démarrage + mise à jour événementielle à chaque fin de phase/run (`upsert_run_index(run_dir)`), avec fallback automatique si `mtime_ns` du dossier a changé.
  - Paginer `GET /api/runs?limit=50&offset=0&status=...&mode=...` (cohérent avec `GET /api/runs/benchmark`) afin de ramener le temps de réponse de `O(N × 10 I/O)` à `O(log N)` (< 5 ms).

---

## 3. Inventaire exhaustif des dérives documentaires à synchroniser

> **Statut : Faits vérifiés (`2051712`)**

| Fichier | Lignes exactes | Contenu obsolète / contradictoire constaté | Réalité vérifiée dans le dépôt (`2051712`) | Action requise |
|---|---|---|---|---|
| `docs/README.md` | L. 6–10, 33–34, 52–53 | Pointe encore vers Checkpoint 4 et cite le corpus `3.3.0` (`S1–S33`) | Checkpoint 5 conclu le 17/12/2026 ; `benchmarks/catalog.yaml:2` indique `benchmark_version: "3.4.0"` avec **39 scénarios** (`S1–S39`, incluant `S34–S37` blind test-public et `S38–S39` piste clinique `domain: iomt`) | Mettre à jour vers Checkpoint 5, `3.4.0` et `S1–S39` (avec mention piste IoMT `S38–S39`) |
| `docs/README.md` | L. 45–46 | Désigne `2026-12-07-routage-hybride-vs-regles-llm/README.md` comme *« L'étude courante »* | Ligne 11 cite déjà `2026-12-15-lance416-comparative-evaluation/README.md` | Pointer sur l'étude active la plus récente sans dupliquer l'index |
| `docs/guides/umons-llm.md` | L. 13, 19–21, 36, 46 vs L. 64, 71, 100, 106–114, 138, 157 | **Contradiction interne** : la section 1 affirme que le relais tourne sur `pve-nato` (*« sans dépendre de la tour `corsair` »*), tandis que la section 3 et le dépannage avancé pointent toujours sur `corsair` (`tailscale ping corsair`, `http://corsair:11435/v1`) | Une seule topologie de relais est active en production ; la coexistence des deux dans le même guide induit les opérateurs en erreur | Unifier tout le guide sur l'hôte relais réellement actif (`pve-nato` ou `corsair` vérifié sur site) et archiver l'ancienne procédure |
| `docs/guides/umons-llm.md` | L. 14 | Liste `flint:latest`, `inkling-2-mini:latest`, `qwen3.8:27b` | Contredit `AGENTS.md:171-173` (`qwen3.8:27b`, `qwen3.5-27b-32k`, `gemma4:26b-a4b-it-q4_K_M`, `lance-moe`) | Ne plus figer la liste des modèles dans les guides ; renvoyer à `GET /api/models` et `/v1/models` |
| `docs/benchmark/v1/README.md` | L. 9–10 | Figé au **15 septembre 2026**, base Git `1ea2c34d5f0791b888122de0c43a478bab626368` (3 mois de retard) | Commit courant `2051712` (`lance-4.16`) | Actualiser la date de relecture et le SHA de référence |
| `docs/benchmark/v1/README.md` | L. 59 | Ne mentionne que les profils `full` et `compact` | Modes réellement implémentés (`runs.py:386-405`) : `full`, `hybrid`, `rules`, `compact`, `scripted`, `nmap_nuclei`, `react_baseline` | Documenter le routage `hybrid` et les baselines externes |
| `docs/benchmark/v1/README.md` | L. 70, 85 | Cite `S1–S29` (29 scénarios) | `benchmarks/catalog.yaml` contient `S1–S39` (39 scénarios) | Mettre à jour en `S1–S39` |
| `docs/benchmark/v1/README.md` | L. 83–84 | Chiffre figé *« 2 456 tests réussis, 1 ignoré »* | Chiffre historique de septembre 2026, contraire à la règle *Provenance des chiffres* (`AGENTS.md:184-192`) | Retirer le chiffre figé ou le dater explicitement avec la commande de reproduction |
| `AGENTS.md` | L. 168 | Indique que `/api/environment` renvoie *« l'emplacement, la branche et le commit déployés »* | `src/api/main.py:118-126` renvoie aussi `lab_lock_enabled`, `mode`, `allowed_cidr`, `excluded_ips` | Compléter la description des champs renvoyés |
| `AGENTS.md` | L. 171–173 | Fige une liste de 4 modèles (`qwen3.8:27b`, `qwen3.5-27b-32k`, `gemma4:26b-a4b-it-q4_K_M`, `lance-moe`) | Divergence directe avec `docs/guides/umons-llm.md:14` et avec sa propre règle (L. 174 : *« `GET /api/models` donne la liste à jour »*) | Supprimer l'énumération statique ou la dater ; garder `GET /api/models` comme unique source de vérité |
| `benchmarks/catalog.yaml` | L. 2, 15–54 | **Source de vérité** : `benchmark_version: "3.4.0"`, 39 scénarios (`S1–S39`, dont `S38–S39` en `domain: iomt`) | En avance sur `benchmarks/README.md`, `docs/README.md` et `docs/benchmark/v1/README.md` | Conserver comme source unique et aligner les 3 documents consommateurs |
| `benchmarks/README.md` | L. 1, 11, 13, 28 | Affiche encore `v3.3.0` et `S1–S33` | `benchmarks/catalog.yaml:2` est en `3.4.0` (`S1–S39`) | Mettre à jour en `3.4.0` et `S1–S39` |
| `src/api/main.py` | L. 39 | `FastAPI(..., version="2.0.0")` codé en dur | `src/benchmark/metric_contract.py:10` définit `LANCE_VERSION = "4.16"` | Importer `LANCE_VERSION` dans `src/api/main.py` (`version=LANCE_VERSION`) |
| `.github/workflows/docker.yml` | L. 5 | `branches: [main, dev/1, feat/audit-mode]` | Branche active `feat/hybrid-mode` absente ; `feat/audit-mode` obsolète | Nettoyer `feat/audit-mode` (ou déclencher sur `feat/*` en PR) |

---

## 4. Ordre de remédiation recommandé (`v4.17`)

1. **Correctifs immédiats (P0 — < 1 jour)** :
   - Corriger le mapping Choke-Points dans `app.js:3427-3431` (alignement sur `choke_point_id`, `paths_eliminated_count`, codes courts IEC/NIS2, `recommended_action`).
   - Ajouter `"nmap_nuclei"` et `"react_baseline"` dans `_benchmark_candidate()` (`runs.py:693`), `#bm-filter-mode` (`index.html:459-465`) et `bmAuditMode()` (`app.js:4030-4048`), et passer le radio par défaut sur `hybrid` (`index.html:168-169`).
   - Corriger `startRunReplay()` (`app.js:5592-5604`) pour appeler `loadTopology(null, data.topology, false)` en mode `audit`.
   - Synchroniser les versions (`src/api/main.py:39`, `docs/README.md`, `benchmarks/README.md`, `docs/benchmark/v1/README.md`, `docs/guides/umons-llm.md`, `AGENTS.md`).
2. **Sécurité & Opérations RSSI (P1 — sprint 1)** :
   - Débloquer `LANCE_REQUIRE_LAUNCH_AUTH=1` (`adminFetch()` + modale Session Administrateur) et introduire `LANCE_REQUIRE_AUTH_ALL=1`, sessions SQLite, rate-limiting login et `audit_log`.
   - Câbler les événements SSE `oob_heartbeat` / `oob_trip` dans `ContinuousOOBWatchdog` + dériver le réseau surveillé depuis `target_network` au lieu de `192.168.100.0/24`.
   - Implémenter les RoE signées Ed25519 (`roe.v1.json`) et exposer `GET /api/runs/diff` dans l'UI.
3. **Industrialisation & Scalabilité (P2 — sprint 2)** :
   - Durcir `Dockerfile` (digests SHA-256, `USER` non-root, `setcap`) et `.github/workflows/docker.yml` (SBOM, Trivy, Cosign).
   - Indexer `GET /api/runs` sur SQLite (`data/lance.db`), découper `app.js` en modules ES + i18n FR/EN propre, et activer le job Playwright `ui-smoke` en CI.
