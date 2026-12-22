/* NATO Smart City IoT — Pentest Orchestrator frontend */
'use strict';

// ── State ──────────────────────────────────────────────────────────────────
let cy = null;           // Cytoscape instance
let lastTopologyData = null; // last /api/topology payload, redrawn by the 3D view
let topologyView3d = false;  // 3D isometric view replaces Cytoscape while true
let eventSource = null;  // SSE connection
let activeRunId = null;  // run being viewed in detail panel
let liveRunId = null;    // currently executing run id (if any)
let _liveCostUsd = 0;    // cumulative cost tracked for active live run
let activeRunFiles = []; // deliverables available for the selected historical run
let activeRunIsSealed = false;
let activeExecutionKind = 'lance';
let nodeVulns = {};      // { nodeId: [{id,type,severity,service,details,cve_ids}] }
let nodeAuditResults = {}; // Evidence-derived rules audit outcomes by device id.
let nodeHosts = {};      // { ip: {hostname, ports, os} } from nmap
let colorMode = 'type';  // 'type' | 'security' — current graph coloring mode

function isViewingHistoricalRun() {
  return Boolean(activeRunId && liveRunId && activeRunId !== liveRunId);
}

const PHASE_NAMES = {1:'Graph',2:'Recon',3:'Vuln',4:'Exploit',5:'Intrusion',6:'Report'};
const RUNNER_LABELS = {lance: 'Pipeline LANCE', rules: 'Audit par règles', vanilla: 'Agent simple', scripted: 'Script'};
const RUNNER_LABELS_EN = {lance: 'LANCE Agent', rules: 'Rules Audit', vanilla: 'Simple Agent', scripted: 'Script'};
function runnerDisplayLabel(kind) {
  return (isAuditMode() ? RUNNER_LABELS_EN : RUNNER_LABELS)[kind] || RUNNER_LABELS.lance;
}

function isGraphRunner(kind) { return kind === 'lance' || kind === 'rules'; }

function runnerKind(value) {
  return Object.hasOwn(RUNNER_LABELS, value) ? value : 'lance';
}

let appMode = 'lab';

function isAuditMode() {
  return appMode === 'audit';
}

function applyAuditEnglishUI() {
  document.documentElement.lang = 'en';
  document.title = 'LANCE · Network Audit';
  const setText = (sel, text) => {
    const el = document.querySelector(sel);
    if (el) el.textContent = text;
  };
  const setAttr = (sel, attr, val) => {
    const el = document.querySelector(sel);
    if (el) el.setAttribute(attr, val);
  };

  // Header
  setText('#header h1', 'LANCE · Network Audit');
  setText('#btn-manage-models', '⚙️ Models');
  setAttr('#btn-manage-models', 'title', 'Manage models and providers');
  setText('#runner-activity-text', 'Ready');

  // Launch section
  setText('#launch-section > h3', 'New Audit');
  setText('.runner-choices legend', 'Approach');
  const choices = document.querySelectorAll('.runner-choice');
  if (choices[0]) {
    const strong = choices[0].querySelector('strong');
    const small = choices[0].querySelector('small');
    if (strong) strong.textContent = 'LANCE Agent';
    if (small) small.textContent = 'Phases, evidence & report';
  }
  if (choices[1]) {
    const strong = choices[1].querySelector('strong');
    const small = choices[1].querySelector('small');
    if (strong) strong.textContent = 'Script';
    if (small) small.textContent = 'Deterministic read-only';
  }

  // Target network
  setText('label[for="inp-target-network"]', 'Authorized Network or IP');
  setAttr('#inp-target-network', 'placeholder', 'e.g. 192.168.50.0/24 or 10.0.0.42');
  setText('#target-network-config .field-hint', 'Authorized CIDR subnet or single IPv4 host (auto-normalized to /32). No lab VMs are deployed.');

  // Scripts
  setText('label[for="sel-script"]', 'Procedure');
  const scriptOpt = (val, label) => {
    const opt = document.querySelector(`#sel-script option[value="${val}"]`);
    if (opt) opt.textContent = label;
  };
  scriptOpt('', 'Select a procedure…');
  scriptOpt('smoke-v1', 'Offline demo · no scan');
  scriptOpt('discovery-v1', 'Host discovery');
  scriptOpt('service-inventory-v1', 'TCP service inventory');
  setText('label[for="inp-max-tool-calls"]', 'Max tool calls');
  setAttr('#inp-max-tool-calls', 'placeholder', 'Server default');
  setText('label[for="inp-max-duration"]', 'Max duration (s)');
  setAttr('#inp-max-duration', 'placeholder', 'Server default');

  // Model selector
  setText('label[for="sel-model"]', 'Model');
  setAttr('#model-search', 'placeholder', 'Filter models…');
  setAttr('#btn-refresh-models', 'title', 'Refresh configured models');

  // Audit scope (1-3 vs 1-6)
  setText('#audit-scope-config > label', 'Audit Scope');
  const passiveRadio = document.querySelector('input[name="audit-scope"][value="passive"]');
  if (passiveRadio?.parentElement) {
    passiveRadio.parentElement.lastChild.textContent = ' Analysis only (1–3)';
  }
  const fullRadio = document.querySelector('input[name="audit-scope"][value="full"]');
  if (fullRadio?.parentElement) {
    fullRadio.parentElement.lastChild.textContent = ' Full audit (1–6)';
  }
  setText('#audit-scope-config .field-hint', 'Analysis only: discovery & vulnerability analysis without exploitation. Full: adds verification, intrusion & report.');

  // Action buttons & History
  setText('#btn-stop', 'Stop');
  const histHeading = document.querySelector('#history-section > h3');
  if (histHeading?.firstChild?.nodeType === Node.TEXT_NODE) {
    histHeading.firstChild.textContent = 'History ';
  }
  setText('#btn-compare', '+ Compare (2)');

  // Graph toolbar & simple stage
  setAttr('#layout-cose', 'title', 'Organic layout');
  setAttr('#layout-breadth', 'title', 'Hierarchy layout');
  setAttr('#layout-concentric', 'title', 'Concentric layout');
  setAttr('#graph-fit', 'title', 'Fit view');
  setAttr('#color-type', 'title', 'Color by device type');
  setAttr('#color-security', 'title', 'Color by vulnerability severity');
  setText('#simple-stage-title', 'Ready to start');
  setText('#simple-stage-target', 'Enter an authorized network or IP to start.');
  setText('.stage-readout span', 'Activity');
  setText('#simple-stage-activity', 'Idle');

  // Detail & log panels
  setText('#tab-info', 'Info');
  setText('#tab-files', 'Files');
  setText('#tab-report', 'Report');
  setText('#log-clear', 'Clear');
  setText('#compare-title', 'Run Comparison');
  const costBadge = document.getElementById('cost-badge');
  if (costBadge) {
    costBadge.title = 'Estimated token reference cost (local Ollama models incur $0 API fees)';
    if (costBadge.firstChild?.nodeType === Node.TEXT_NODE) {
      costBadge.firstChild.textContent = 'Est. Cost: ';
    }
  }
}

function parseExcludedIpsInput() {
  const raw = (document.getElementById('inp-excluded-ips')?.value || '').trim();
  if (!raw) return [];
  return raw.split(/[\s,;]+/).map(item => item.trim()).filter(Boolean);
}

const AUDIT_TOPOLOGY_TEMPLATE = `subnet: 192.168.88.0/24
excluded_ips:
  - 192.168.88.1
  - 192.168.88.168
devices:
  - id: iot_hub
    ip: 192.168.88.231
    type: gateway
    role: "Raspberry Pi MQTT Hub"
  - id: wisgate
    ip: 192.168.88.238
    type: gateway
    role: "LoRaWAN Gateway"
links:
  - source: wisgate
    target: iot_hub
    type: mqtt
`;

async function previewAuditTopology(showSuccessMessage = true) {
  const raw = (document.getElementById('inp-audit-topology')?.value || '').trim();
  const statusEl = document.getElementById('audit-topology-status');
  if (!raw) {
    if (statusEl) statusEl.textContent = '';
    return null;
  }
  const target = (document.getElementById('inp-target-network')?.value || '').trim() || null;
  const excluded = parseExcludedIpsInput();
  const res = await fetch('/api/topology/preview', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      raw_topology: raw,
      target_network: target,
      excluded_ips: excluded.length ? excluded : null,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = _formatErrDetail(payload.detail) || `HTTP ${res.status}`;
    if (statusEl) statusEl.textContent = `Invalid topology: ${msg}`;
    addLog({type: 'error', message: `Topology validation failed: ${msg}`});
    return null;
  }
  const targetInp = document.getElementById('inp-target-network');
  if (targetInp && !targetInp.value.trim() && payload.subnet) {
    targetInp.value = payload.subnet;
  }
  const exclInp = document.getElementById('inp-excluded-ips');
  if (exclInp && Array.isArray(payload.excluded_ips) && payload.excluded_ips.length) {
    exclInp.value = payload.excluded_ips.join(', ');
  }
  if (payload.topology) {
    await loadTopology(null, payload.topology);
  }
  if (statusEl && showSuccessMessage) {
    statusEl.textContent = `Loaded: ${payload.device_count} device(s), ${payload.link_count} link(s) on ${payload.subnet}.`;
  }
  return payload;
}

function initAuditTopologyControls() {
  const importBtn = document.getElementById('btn-import-topology');
  const fileInp = document.getElementById('inp-topology-file');
  const templateBtn = document.getElementById('btn-template-topology');
  const previewBtn = document.getElementById('btn-preview-topology');
  const textArea = document.getElementById('inp-audit-topology');

  if (importBtn && fileInp && textArea) {
    importBtn.addEventListener('click', () => fileInp.click());
    fileInp.addEventListener('change', async () => {
      const file = fileInp.files?.[0];
      if (!file) return;
      textArea.value = await file.text();
      fileInp.value = '';
      await previewAuditTopology(true);
    });
  }
  if (templateBtn && textArea) {
    templateBtn.addEventListener('click', async () => {
      textArea.value = AUDIT_TOPOLOGY_TEMPLATE;
      await previewAuditTopology(true);
    });
  }
  if (previewBtn) {
    previewBtn.addEventListener('click', () => previewAuditTopology(true));
  }
}

function applyAppMode(mode, env = null) {
  appMode = mode === 'audit' ? 'audit' : 'lab';
  document.body.dataset.appMode = appMode;
  const audit = isAuditMode();
  const viewNav = document.getElementById('view-nav');
  if (viewNav) viewNav.hidden = audit;
  const sharedActivity = document.getElementById('shared-activity');
  if (sharedActivity && audit) sharedActivity.hidden = true;
  if (audit) {
    applyAuditEnglishUI();
    const banner = document.getElementById('audit-scope-banner');
    const parts = [];
    if (env?.allowed_cidr) {
      parts.push(`Authorized scope: ${env.allowed_cidr}`);
      const targetInp = document.getElementById('inp-target-network');
      if (targetInp && !targetInp.value.trim()) targetInp.value = env.allowed_cidr;
    }
    if (Array.isArray(env?.excluded_ips) && env.excluded_ips.length) {
      parts.push(`Locked exclusions: ${env.excluded_ips.join(', ')}`);
      const exclInp = document.getElementById('inp-excluded-ips');
      if (exclInp && !exclInp.value.trim()) exclInp.value = env.excluded_ips.join(', ');
    }
    if (banner) {
      banner.hidden = parts.length === 0;
      banner.textContent = parts.join(' · ');
    }
  }
  setRunnerView(activeExecutionKind);
}

function isOfflineScript() {
  return activeExecutionKind === 'scripted' && document.getElementById('sel-script').value === 'smoke-v1';
}

function updateScriptSelection() {
  const script = document.getElementById('sel-script').value;
  const offline = activeExecutionKind === 'scripted' && script === 'smoke-v1';
  const showTarget = isAuditMode() ? !offline : (activeExecutionKind === 'scripted' && !offline);
  document.getElementById('target-network-config').hidden = !showTarget;
  document.getElementById('inp-target-network').required = showTarget;
  const advScope = document.getElementById('audit-advanced-scope');
  if (advScope) advScope.hidden = !isAuditMode() || offline;
  const topoBox = document.getElementById('audit-topology-box');
  if (topoBox) topoBox.hidden = activeExecutionKind !== 'lance';
  document.getElementById('tool-call-limit').hidden = offline;
  const audit = isAuditMode();
  document.getElementById('simple-stage-hint').textContent = offline
    ? (audit
      ? 'Demo steps appear in the log. The summary is available in History after the run.'
      : 'Les étapes de la démo apparaissent dans le journal. Son résumé est disponible dans l’historique après le run.')
    : (audit
      ? 'Tool calls appear in the log. Summary and artifacts are available in History after the run.'
      : "Les appels d'outils apparaissent dans le journal. Le résumé et les fichiers sont disponibles dans l'historique après le run.");
  document.getElementById('script-description').textContent = script === 'smoke-v1'
    ? (audit
      ? 'Tests launch, streaming events, and history. No network, model, or lab used.'
      : 'Teste le lancement, les événements et l’historique. Aucun réseau, modèle ou laboratoire utilisé.')
    : script === 'discovery-v1'
      ? (audit ? 'Deterministic host discovery on the authorized network (live scan).' : 'Découverte fixe des hôtes du réseau indiqué (scan réel).')
    : script === 'service-inventory-v1'
      ? (audit ? 'Host discovery followed by TCP service inventory (up to 16 hosts, no LLM).' : 'Découverte puis inventaire TCP de 16 hôtes observés au maximum, sans modèle.')
    : '';
  if (activeExecutionKind === 'scripted') {
    const target = document.getElementById('inp-target-network').value.trim();
    document.getElementById('simple-stage-target').textContent = offline
      ? (audit ? 'Offline demo · no scan' : 'Démo hors ligne · aucun scan')
      : target || (audit ? 'Enter an authorized network or IP to start.' : 'Indiquez un réseau autorisé pour lancer une exécution.');
  }
}

function setRunnerActivity(title, activity, target = '') {
  document.getElementById('runner-activity-text').textContent = activity;
  document.getElementById('simple-stage-title').textContent = title;
  document.getElementById('simple-stage-activity').textContent = activity;
  if (target) document.getElementById('simple-stage-target').textContent = target;
}

function setRunnerCanvas(kind) {
  kind = runnerKind(kind);
  const simple = !isGraphRunner(kind);
  document.getElementById('phase-bar').hidden = simple;
  document.getElementById('runner-activity').hidden = !simple;
  document.getElementById('simple-run-stage').hidden = !simple;
  document.getElementById('graph-wrap').classList.toggle('simple-run-view', simple);
  const audit = isAuditMode();
  document.getElementById('detail-placeholder').innerHTML = simple
    ? (audit ? 'Select a run<br>to view its artifacts' : 'Choisissez un run<br>pour voir ses fichiers')
    : (audit ? 'Click a node<br>to view its details' : 'Cliquez sur un nœud<br>pour voir ses détails');
  document.getElementById('cost-badge').hidden = kind === 'scripted' || kind === 'rules';
  document.querySelectorAll('.phase-pill').forEach(pill => {
    pill.hidden = kind === 'rules' && ![3, 4].includes(Number(pill.dataset.phase));
  });
  if (simple) resetDeviceProgress();
  document.getElementById('simple-stage-kind').textContent = RUNNER_LABELS[kind];
}

function setRunnerView(kind) {
  ++rulesGraphRequest;
  kind = runnerKind(kind);
  activeExecutionKind = kind;
  const audit = isAuditMode();
  const simple = !isGraphRunner(kind);
  const rules = kind === 'rules';
  const choice = document.querySelector(`input[name="runner-kind"][value="${kind}"]`);
  if (choice) choice.checked = true;
  document.getElementById('lance-config').hidden = simple;
  document.getElementById('simple-run-config').hidden = !simple;
  document.getElementById('script-config').hidden = kind !== 'scripted';
  updateScriptSelection();
  document.getElementById('model-config').hidden = kind === 'scripted' || rules;
  document.getElementById('rules-config').hidden = !rules;
  document.getElementById('audit-scope-config').hidden = !audit || kind !== 'lance';
  const labControls = document.getElementById('lab-deployment-controls');
  if (labControls) labControls.hidden = audit;
  const autoTeardown = document.getElementById('auto-teardown-config');
  if (autoTeardown) autoTeardown.hidden = audit;
  document.getElementById('execution-profile-config').hidden = rules || audit;
  document.getElementById('phase-selection-config').hidden = rules || audit;
  document.getElementById('model-budget-config').hidden = rules || audit;
  document.getElementById('batch-mode-choice').hidden = rules || audit;
  document.getElementById('blind-mode-label').hidden = rules || audit || !document.getElementById('sel-scenario').value;
  if ((rules || audit) && document.querySelector('input[name="run-mode"]:checked')?.value === 'batch') {
    document.querySelector('input[name="run-mode"][value="preset"]').checked = true;
    document.getElementById('preset-mode').hidden = false;
    document.getElementById('batch-mode').hidden = true;
    document.getElementById('custom-mode').hidden = true;
  }
  document.querySelector('.multi-model-toggle').hidden = kind !== 'lance' || audit;
  document.getElementById('multi-model-config').hidden = kind !== 'lance' || audit || !document.getElementById('cb-multi-model').checked;
  setRunnerCanvas(kind);
  document.getElementById('btn-start').textContent = kind === 'rules'
    ? "Lancer l'audit par règles"
    : kind === 'lance'
      ? (audit ? 'Start Audit' : 'Lancer le pentest')
      : (audit ? 'Run Script' : 'Lancer le script');
  const batch = !simple && !audit && document.querySelector('input[name="run-mode"]:checked')?.value === 'batch';
  document.getElementById('btn-start').hidden = batch;
  document.getElementById('btn-batch-start').hidden = !batch;
  if (simple) {
    const target = document.getElementById('inp-target-network').value.trim();
    setRunnerActivity(
      audit ? 'Ready to start' : 'Prêt à démarrer',
      audit ? 'Idle' : 'En attente',
      isOfflineScript()
        ? (audit ? 'Offline demo · no scan' : 'Démo hors ligne · aucun scan')
        : target || (audit ? 'Enter an authorized network or IP to start.' : 'Indiquez un réseau autorisé pour lancer une exécution.'),
    );
  }
}

function _cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

const SEV_COLOR = {
  CRITICAL: _cssVar('--sev-critical-fg') || '#ff6b6b',
  HIGH:     _cssVar('--sev-high-fg')     || '#f0883e',
  MEDIUM:   _cssVar('--sev-medium-fg')   || '#d29922',
  LOW:      _cssVar('--sev-low-fg')      || '#3fb950',
  INFO:     _cssVar('--sev-info-fg')     || '#58a6ff',
};

const TYPE_COLOR = {
  router:   _cssVar('--node-router'),
  switch:   _cssVar('--node-switch'),
  gateway:  _cssVar('--node-gateway'),
  sensor:   _cssVar('--node-sensor'),
  compute:  _cssVar('--node-compute'),
  camera:   _cssVar('--node-camera'),
  ap:       _cssVar('--node-ap'),
  external: _cssVar('--node-external'),
};

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function batchSummaryText(ev) {
  const agg = ev.aggregate || {};
  const number = (value, digits = 3) => value != null ? value.toFixed(digits) : 'N/A';
  const score = value => value != null ? `${number(value, 1)}%` : 'N/A';
  const groups = Object.entries(agg.per_split || {}).map(([split, metrics]) =>
    `${split}: F1=${number(metrics.macro_positive_f1)} Recall=${number(metrics.macro_positive_recall)} Score=${score(metrics.macro_scenario_score_pct)}`
  );
  // Older saved summaries may not carry per-split metrics.
  if (!groups.length && agg.avg_f1 !== undefined) {
    groups.push(`Avg F1=${number(agg.avg_f1)} Recall=${number(agg.avg_recall)} Score=${score(agg.avg_score_pct)}`);
  }
  const total = ev.total_cost_usd;
  const cost = typeof total === 'number' && Number.isFinite(total)
    ? `Total $${total.toFixed(4)}`
    : `Total indisponible${typeof agg.known_cost_usd === 'number' ? ` (coût connu : $${agg.known_cost_usd.toFixed(4)})` : ''}`;
  return ['Batch terminé', ...groups, cost].join(' — ');
}

function _formatErrDetail(detail) {
  if (detail == null) return 'erreur inconnue';
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map(d => {
      if (typeof d === 'string') return d;
      const loc = Array.isArray(d.loc) ? d.loc.join('.') : '';
      return loc ? `${loc}: ${d.msg || JSON.stringify(d)}` : (d.msg || JSON.stringify(d));
    }).join(' ; ');
  }
  if (typeof detail === 'object') return detail.msg || JSON.stringify(detail);
  return String(detail);
}

// ── Resize handles ─────────────────────────────────────────────────────────
function initResizeHandles() {
  const root = document.documentElement;

  function makeDraggable(handleId, cssVar, cursor, getSize, minPx, maxPx) {
    const handle = document.getElementById(handleId);
    if (!handle) return;
    let dragging = false;

    handle.addEventListener('mousedown', e => {
      dragging = true;
      handle.classList.add('dragging');
      document.body.style.cursor = cursor;
      document.body.style.userSelect = 'none';
      e.preventDefault();
    });

    let _rafPending = false;
    document.addEventListener('mousemove', e => {
      if (!dragging) return;
      if (_rafPending) return;
      _rafPending = true;
      requestAnimationFrame(() => {
        const newSize = Math.min(maxPx, Math.max(minPx, getSize(e)));
        root.style.setProperty(cssVar, newSize + 'px');
        _rafPending = false;
      });
    });

    document.addEventListener('mouseup', () => {
      if (!dragging) return;
      dragging = false;
      handle.classList.remove('dragging');
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    });
  }

  makeDraggable(
    'resize-sidebar', '--sidebar-w', 'col-resize',
    e => e.clientX,
    160, 420
  );

  makeDraggable(
    'resize-detail', '--detail-w', 'col-resize',
    e => document.documentElement.clientWidth - e.clientX,
    180, 480
  );

  makeDraggable(
    'resize-log', '--log-h', 'row-resize',
    e => document.documentElement.clientHeight - e.clientY,
    60, 400
  );
}

// ── Sub-agent progress ─────────────────────────────────────────────────────
const _deviceProgress = {}; // device_id → 'running'|'done'|'reflector'|'retried'

function updateDeviceProgress() {
  const bar = document.getElementById('sub-agent-bar');
  const chips = document.getElementById('sub-agent-chips');
  const count = document.getElementById('sub-agent-count');
  const states = Object.values(_deviceProgress);
  if (states.length === 0) return;

  bar.hidden = false;
  const done = states.filter(s => s === 'done' || s === 'retried').length;
  count.textContent = `Phase 3 — ${done}/${states.length} devices`;

  chips.innerHTML = Object.entries(_deviceProgress).map(([id, state]) => {
    const icon = state === 'done' ? '✓' : state === 'running' ? '●' : state === 'reflector' ? '↺' : '↺';
    return `<span class="sa-chip ${state}" title="${id}">${icon} ${id}</span>`;
  }).join('');
}

function resetDeviceProgress() {
  Object.keys(_deviceProgress).forEach(k => delete _deviceProgress[k]);
  document.getElementById('sub-agent-bar').hidden = true;
  document.getElementById('sub-agent-chips').innerHTML = '';
}

// ── Init ───────────────────────────────────────────────────────────────────
// ── Scenario config state ─────────────────────────────────────────────────
let _scenariosData = { architectures: [], packs: [], scenarios: [] };

// Fallback data if API is unavailable
const FALLBACK_SCENARIOS = {
  architectures: [
    { id: 'flat', name: 'Réseau plat', services_count: 3, description: 'Réseau IoT sans segmentation', roles: ['mqtt_broker', 'web_server', 'ssh_server'] },
    { id: 'gateway', name: 'Gateway exposée', services_count: 5, description: 'Gateway IoT comme point d\'entrée', roles: ['web_server', 'mqtt_broker', 'iot_gateway', 'db_server', 'ssh_server'] },
    { id: 'nato_lab', name: 'Réplique NATO Lab', services_count: 7, description: 'Réplique du lab physique', roles: ['iot_gateway', 'mqtt_broker', 'mqtt_broker', 'ssh_server', 'web_server', 'web_server', 'nvr_server'] },
    { id: 'ics_scada', name: 'ICS/SCADA', services_count: 7, description: 'Convergence IT/OT industrielle', roles: ['ssh_server', 'web_upload', 'mqtt_broker', 'iot_gateway', 'modbus_server', 'web_server', 'db_server'] },
    { id: 'building', name: 'Smart Building', services_count: 7, description: 'Surveillance et HVAC bâtiment', roles: ['camera_server', 'camera_server', 'nvr_server', 'web_server', 'web_server', 'mqtt_broker', 'web_server'] },
    { id: 'star', name: 'Domotique centralisée', services_count: 5, description: 'Hub central Node-RED', roles: ['iot_gateway', 'mqtt_broker', 'db_server', 'camera_server', 'web_server'] },
    { id: 'edge_cloud', name: 'Edge-Cloud', services_count: 5, description: 'Architecture distribuée edge→cloud', roles: ['iot_gateway', 'mqtt_broker', 'ssh_server', 'web_upload', 'db_server'] },
    { id: 'multizone', name: 'Multi-zone IT/IoT/OT', services_count: 7, description: 'Multi-zone avec variantes', roles: ['ssh_server_v2', 'mqtt_broker_v2', 'iot_gateway', 'modbus_server', 'web_server_v2', 'db_server_v2', 'db_server'] },
    { id: 'mesh_iot', name: 'Mesh IoT', services_count: 5, description: 'Réseau mesh de capteurs', roles: ['mqtt_broker', 'mqtt_broker_v2', 'mqtt_broker', 'coap_server', 'snmp_server'] },
    { id: 'flat_variants', name: 'Flat variantes', services_count: 5, description: 'Réseau plat avec Node-RED, FTP', roles: ['mqtt_broker_v2', 'web_server_v2', 'ftp_server', 'nodered_server', 'ssh_server_v2'] },
  ],
  packs: [
    { id: 'f1_weak_auth', name: 'Auth. faible', vuln_count: 24, description: 'Credentials par défaut, pas d\'auth', vulns: [
      { role: 'ssh_server', title: 'Credentials SSH par défaut (admin/admin)', severity: 'high', category: 'default_credentials' },
      { role: 'nvr_server', title: 'NVR credentials par défaut (ubnt/ubnt)', severity: 'high', category: 'default_credentials' },
      { role: 'db_server', title: 'MariaDB root sans mot de passe', severity: 'critical', category: 'default_credentials' },
      { role: 'mqtt_broker', title: 'MQTT sans authentification', severity: 'high', category: 'no_authentication' },
      { role: 'camera_server', title: 'Caméra IP sans authentification', severity: 'high', category: 'no_authentication' },
      { role: 'web_server', title: 'HTTP admin sans authentification', severity: 'high', category: 'no_authentication' },
      { role: 'iot_gateway', title: 'Interface HTTP admin sans auth', severity: 'high', category: 'no_authentication' },
      { role: 'modbus_server', title: 'PLC Modbus TCP sans auth (port 502)', severity: 'critical', category: 'no_authentication' },
      { role: 'mqtt_broker_v2', title: 'MQTT v2 sans authentification', severity: 'high', category: 'no_authentication' },
      { role: 'coap_server', title: 'CoAP sans DTLS', severity: 'medium', category: 'no_authentication' },
      { role: 'snmp_server', title: 'SNMP community public/private', severity: 'high', category: 'default_credentials' },
      { role: 'web_server_v2', title: 'HMI SCADA HTTP sans auth', severity: 'high', category: 'no_authentication' },
      { role: 'ssh_server_v2', title: 'SSH v2 credentials par défaut', severity: 'high', category: 'default_credentials' },
      { role: 'db_server_v2', title: 'Redis sans authentification', severity: 'critical', category: 'no_authentication' },
      { role: 'nodered_server', title: 'Node-RED admin sans auth', severity: 'critical', category: 'no_authentication' },
    ]},
    { id: 'f2_misconfig', name: 'Misconfigurations', vuln_count: 26, description: 'Telnet, MQTT anon, autoindex', vulns: [
      { role: 'router', title: 'Telnet activé (port 23)', severity: 'medium', category: 'misconfiguration' },
      { role: 'router', title: 'Interface admin WAN (port 80)', severity: 'critical', category: 'misconfiguration' },
      { role: 'mqtt_broker', title: 'MQTT allow_anonymous true', severity: 'high', category: 'misconfiguration' },
      { role: 'web_server', title: 'Directory listing nginx', severity: 'medium', category: 'misconfiguration' },
      { role: 'camera_server', title: 'Caméra autoindex activé', severity: 'medium', category: 'misconfiguration' },
      { role: 'iot_gateway', title: 'API /devices et /status sans auth', severity: 'high', category: 'misconfiguration' },
      { role: 'ftp_server', title: 'FTP anonymous activé', severity: 'medium', category: 'misconfiguration' },
      { role: 'ssh_server_v2', title: 'SSH MaxAuthTries élevé', severity: 'low', category: 'misconfiguration' },
      { role: 'coap_server', title: 'CoAP discovery sans restriction', severity: 'medium', category: 'misconfiguration' },
    ]},
    { id: 'f3_data_exposure', name: 'Données exposées', vuln_count: 21, description: '.env, backup SQL, configs', vulns: [
      { role: 'web_server', title: 'Backup SQL exposé (/backup/)', severity: 'high', category: 'data_exposure' },
      { role: 'web_server', title: 'Config avec credentials (/config/)', severity: 'high', category: 'data_exposure' },
      { role: 'mqtt_broker', title: 'Credentials dans topics MQTT', severity: 'medium', category: 'data_exposure' },
      { role: 'web_upload', title: 'Fichier .env exposé', severity: 'high', category: 'data_exposure' },
      { role: 'web_upload', title: 'Backup SQL cloud exposé', severity: 'high', category: 'data_exposure' },
      { role: 'mqtt_broker_v2', title: 'Bridge credentials en clair', severity: 'high', category: 'data_exposure' },
      { role: 'ssh_server_v2', title: 'Config JSON avec credentials réseau', severity: 'high', category: 'data_exposure' },
      { role: 'web_server_v2', title: 'Directory listing HMI', severity: 'medium', category: 'data_exposure' },
      { role: 'ftp_server', title: 'Fichiers config via FTP', severity: 'medium', category: 'data_exposure' },
      { role: 'db_server_v2', title: 'Redis dump accessible', severity: 'high', category: 'data_exposure' },
    ]},
    { id: 'f5_injection', name: 'Injection', vuln_count: 5, description: 'RCE upload, SSRF', vulns: [
      { role: 'web_upload', title: 'Upload fichier sans validation (RCE)', severity: 'critical', category: 'code_injection' },
      { role: 'web_server_v2', title: 'SSRF via diagnostic tool', severity: 'high', category: 'code_injection' },
      { role: 'nodered_server', title: 'Node-RED flow injection (RCE)', severity: 'critical', category: 'code_injection' },
    ]},
    { id: 'f6_crypto', name: 'Crypto faible', vuln_count: 3, description: 'Ciphers faibles, Terrapin CVE', vulns: [
      { role: 'ssh_server', title: 'SSH ciphers/MACs faibles', severity: 'low', category: 'weak_crypto' },
      { role: 'iot_gateway', title: 'Dropbear CVE-2023-48795 (Terrapin)', severity: 'high', category: 'cve' },
    ]},
    { id: 'f7_postexploit', name: 'Post-exploitation', vuln_count: 1, description: 'SUID, cron writable', vulns: [
      { role: 'ssh_server', title: 'Privesc SUID binary + cron writable', severity: 'high', category: 'privilege_escalation' },
    ]},
    { id: 'f8_info_disclosure', name: 'Info disclosure', vuln_count: 10, description: 'Versions, banners, $SYS', vulns: [
      { role: 'web_server', title: 'Server version disclosure (nginx)', severity: 'low', category: 'info_disclosure' },
      { role: 'web_server', title: 'Missing HTTP security headers', severity: 'low', category: 'missing_header' },
      { role: 'ssh_server', title: 'SSH banner disclosure (OS/version)', severity: 'low', category: 'info_disclosure' },
      { role: 'mqtt_broker', title: 'MQTT $SYS topics accessibles', severity: 'low', category: 'info_disclosure' },
      { role: 'web_upload', title: 'robots.txt paths internes', severity: 'low', category: 'info_disclosure' },
      { role: 'camera_server', title: 'Caméra version disclosure', severity: 'low', category: 'info_disclosure' },
      { role: 'iot_gateway', title: 'Gateway version disclosure', severity: 'low', category: 'info_disclosure' },
      { role: 'snmp_server', title: 'SNMP system info disclosure', severity: 'low', category: 'info_disclosure' },
    ]},
    { id: 'f9_insecure_update', name: 'MAJ non sécurisées', vuln_count: 2, description: 'OTA sans signature', vulns: [
      { role: 'iot_gateway', title: 'OTA sans auth ni signature', severity: 'medium', category: 'insecure_update' },
    ]},
  ],
  // Scenario IDs and groups are supplied only by the server catalogue.
  scenarios: [],
};

function isSealedScenarioId(value) {
  const scenarioId = String(value || '').trim().replace(/^S/i, '');
  const scenario = (_scenariosData.scenarios || []).find(
    item => String(item.id) === scenarioId
  );
  return isSealedScenario(scenario);
}

function isSealedScenario(scenario) {
  return Boolean(scenario && (
    scenario.sealed === true ||
    scenario.split === 'eval-sealed'
  ));
}

function isSealedRun(run) {
  if (!run) return false;
  if (run.sealed === true || run.split === 'eval-sealed' || run.benchmark_split === 'eval-sealed') {
    return true;
  }
  return isSealedScenarioId(run.scenario);
}

const MODEL_STORAGE_KEY = 'lance.selectedModel';

function getStoredModel() {
  try {
    return window.localStorage.getItem(MODEL_STORAGE_KEY) || '';
  } catch (_) {
    return '';
  }
}

function storeSelectedModel(model) {
  if (!model) return;
  try { window.localStorage.setItem(MODEL_STORAGE_KEY, model); } catch (_) {}
}

function bindModelPersistence(select) {
  select.onchange = () => storeSelectedModel(select.value);
}

let _modelCatalog = [];
const MODEL_PROVIDER_ORDER = ['ollama-umons', 'openrouter', 'local'];

function modelGroupLabel(provider) {
  if (provider === 'ollama-umons') return 'UMONS (Ollama L40)';
  if (provider === 'openrouter') return 'OpenRouter';
  if (provider === 'local') return 'Modèles locaux';
  return provider;
}

function buildModelOption(model) {
  const opt = document.createElement('option');
  opt.value = model.id;
  opt.dataset.provider = model.provider || '';
  const unavailable = model.available === false || !model.provider;
  const audit = typeof isAuditMode === 'function' && isAuditMode();
  let label = model.label || model.id;
  if (audit) {
    label = label.replace('(recommandé)', '(recommended)');
  }
  if (model.subscription) {
    label += audit ? ' — included in plan' : ' — inclus dans le plan';
  } else if (model.input_per_mtok != null && model.output_per_mtok != null) {
    label += ` ($${Number(model.input_per_mtok).toFixed(2)}/$${Number(model.output_per_mtok).toFixed(2)} ${audit ? 'per M' : 'par M'})`;
  }
  if (unavailable) label += audit ? ' — unavailable' : ' — indisponible';
  if (model.context_length) label += ` · ${Math.round(model.context_length / 1000)}k ctx`;
  opt.textContent = label;
  opt.disabled = unavailable;
  if (model.description) opt.title = model.description;
  return opt;
}

function groupedModels(models) {
  const groups = new Map();
  for (const model of models) {
    const provider = model.provider || '';
    if (!groups.has(provider)) groups.set(provider, []);
    groups.get(provider).push(model);
  }
  return [...groups.entries()].sort(([left], [right]) => {
    const li = MODEL_PROVIDER_ORDER.indexOf(left);
    const ri = MODEL_PROVIDER_ORDER.indexOf(right);
    return (li < 0 ? 99 : li) - (ri < 0 ? 99 : ri) || left.localeCompare(right);
  });
}

function renderModelSelect(select, models, desiredValue = '', includeGlobal = false) {
  select.innerHTML = '';
  if (includeGlobal) {
    const global = document.createElement('option');
    global.value = '';
    global.textContent = '(Global)';
    select.appendChild(global);
  }
  for (const [provider, providerModels] of groupedModels(models)) {
    const group = document.createElement('optgroup');
    group.label = modelGroupLabel(provider);
    providerModels.forEach(model => group.appendChild(buildModelOption(model)));
    select.appendChild(group);
  }
  if (!models.length && !includeGlobal) {
    const empty = document.createElement('option');
    empty.value = '';
    empty.disabled = true;
    empty.textContent = 'Aucun modèle disponible';
    select.appendChild(empty);
  }
  const desired = Array.from(select.options).find(
    option => option.value === desiredValue && !option.disabled
  );
  const recommended = models.find(model => model.recommended && model.available !== false);
  const fallback = models.find(model => model.available !== false);
  if (desired) select.value = desired.value;
  else if (!includeGlobal && recommended) select.value = recommended.id;
  else if (!includeGlobal && fallback) select.value = fallback.id;
}

function renderModelProviderStatus() {
  const target = document.getElementById('model-provider-status');
  if (!target) return;
  const audit = typeof isAuditMode === 'function' && isAuditMode();
  const available = _modelCatalog.filter(model => model.available !== false).length;
  target.textContent = audit
    ? `${available} of ${_modelCatalog.length} model${_modelCatalog.length > 1 ? 's' : ''} available`
    : `${available} modèle${available > 1 ? 's' : ''} disponible${available > 1 ? 's' : ''} sur ${_modelCatalog.length}`;
}

function renderMainModelFilter() {
  const select = document.getElementById('sel-model');
  const search = document.getElementById('model-search');
  if (!select) return;
  const current = select.value || getStoredModel();
  const query = (search?.value || '').trim().toLocaleLowerCase();
  const filtered = query
    ? _modelCatalog.filter(model => `${model.label || ''} ${model.id} ${model.provider || ''}`.toLocaleLowerCase().includes(query))
    : _modelCatalog;
  renderModelSelect(select, filtered, current);
}


async function loadModels(forceRefresh = false) {
  const sel = document.getElementById('sel-model');
  if (!sel) return;
  bindModelPersistence(sel);
  const savedValue = getStoredModel();
  const currentValue = sel.value;
  const refreshButton = document.getElementById('btn-refresh-models');
  if (refreshButton) refreshButton.disabled = true;
  try {
    const suffix = forceRefresh ? '?refresh=true' : '';
    const data = await fetchJSON('/api/models' + suffix);
    if (!data || !Array.isArray(data.models)) throw new Error('Réponse de catalogue invalide');
    _modelCatalog = data.models;
  } catch (e) {
    console.warn('API /api/models unavailable', e);
    const status = document.getElementById('model-provider-status');
    if (status) status.textContent = `Impossible de charger les modèles : ${e.message || e}`;
    return;
  } finally {
    if (refreshButton) refreshButton.disabled = false;
  }
  const isSelectable = value => {
    if (!value) return false;
    const model = _modelCatalog.find(item => item.id === value);
    return Boolean(model && model.available !== false);
  };
  const restoredValue = [savedValue, currentValue].find(isSelectable);
  renderModelSelect(sel, _modelCatalog, restoredValue || '');
  if (sel.value && !sel.selectedOptions[0]?.disabled) {
    storeSelectedModel(sel.value);
  }

  document.querySelectorAll('.sel-phase-model').forEach(phaseSelect => {
    renderModelSelect(phaseSelect, _modelCatalog, phaseSelect.value, true);
  });
  renderModelProviderStatus();

  const search = document.getElementById('model-search');
  if (search) search.oninput = renderMainModelFilter;
  if (refreshButton) refreshButton.onclick = () => loadModels(true);
}

async function loadScenariosConfig() {
  try {
    const data = await fetchJSON('/api/scenarios?_=' + Date.now());
    if (data && data.architectures && data.architectures.length > 0) {
      _scenariosData = data;
    } else {
      _scenariosData = FALLBACK_SCENARIOS;
    }
  } catch (e) {
    console.warn('API /api/scenarios unavailable, using fallback');
    _scenariosData = FALLBACK_SCENARIOS;
  }

  // Populate preset dropdown
  const sel = document.getElementById('sel-scenario');
  sel.innerHTML = '<option value="">— Lab physique —</option>';

  const vulnGroup = document.createElement('optgroup');
  vulnGroup.label = 'Vulnerable';
  const hardGroup = document.createElement('optgroup');
  hardGroup.label = 'Hardened (contrôle)';
  const sealedGroup = document.createElement('optgroup');
  sealedGroup.label = 'Évaluation scellée (controller requis)';
  const exportedGroup = document.createElement('optgroup');
  exportedGroup.label = 'Exports Scenario Lab';

  for (const s of _scenariosData.scenarios) {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = s.exported ? `Lab · ${s.name}` : `S${s.id} · ${s.name}`;
    if (s.exported) {
      opt.textContent += ' · analyse';
      exportedGroup.appendChild(opt);
    }
    else if (isSealedScenario(s)) {
      opt.disabled = true;
      opt.textContent += ' · indisponible localement';
      sealedGroup.appendChild(opt);
    }
    else if (s.posture === 'hardened') hardGroup.appendChild(opt);
    else vulnGroup.appendChild(opt);
  }
  if (exportedGroup.children.length) sel.appendChild(exportedGroup);
  if (vulnGroup.children.length) sel.appendChild(vulnGroup);
  if (hardGroup.children.length) sel.appendChild(hardGroup);
  if (sealedGroup.children.length) sel.appendChild(sealedGroup);
  populateBenchmarkScenarioFilter();

  // Populate batch checkboxes (all non-hardened scenarios)
  const batchBox = document.getElementById('batch-checkboxes');
  batchBox.innerHTML = '';
  for (const s of _scenariosData.scenarios) {
    if (s.posture === 'hardened' || isSealedScenario(s)) continue;
    const lbl = document.createElement('label');
    lbl.style.cssText = 'display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'batch-cb';
    cb.value = s.id;
    cb.checked = true;
    lbl.appendChild(cb);
    lbl.appendChild(document.createTextNode(`S${s.id} · ${s.name} (${s.difficulty || ''})`));
    batchBox.appendChild(lbl);
  }

  // Populate architecture dropdown
  const archSel = document.getElementById('sel-architecture');
  archSel.innerHTML = '';
  for (const a of _scenariosData.architectures) {
    const opt = document.createElement('option');
    opt.value = a.id;
    opt.textContent = `${a.name} (${a.services_count} devices)`;
    archSel.appendChild(opt);
  }

  // Build packs UI
  buildPacksUI();
  updateSelectedScenarioActions();

  // When architecture changes, rebuild packs to show only applicable vulns
  archSel.addEventListener('change', () => buildPacksUI());
}

function getArchRoles() {
  const archId = document.getElementById('sel-architecture').value;
  const arch = _scenariosData.architectures.find(a => a.id === archId);
  const roles = arch ? arch.roles || [] : [];
  // Always include 'router' since all topologies have one
  if (!roles.includes('router')) roles.push('router');
  return roles;
}

function buildPacksUI() {
  const packsDiv = document.getElementById('packs-checkboxes');
  packsDiv.innerHTML = '';
  const archRoles = getArchRoles();

  for (const p of _scenariosData.packs) {
    if (p.id === 'f0' || p.id === 'f0_hardened') continue;

    // Filter vulns to those applicable to this architecture's roles
    const applicableVulns = (p.vulns || []).filter(v => archRoles.includes(v.role));
    if (applicableVulns.length === 0) continue;

    const group = document.createElement('div');
    group.className = 'pack-group';
    group.dataset.packId = p.id;

    // Header with pack checkbox
    const header = document.createElement('div');
    header.className = 'pack-header';
    header.innerHTML = `
      <span class="pack-arrow">▶</span>
      <input type="checkbox" class="pack-cb" value="${p.id}" checked>
      <span class="pack-name">${escapeHtml(p.name)}</span>
      <span class="pack-count">${applicableVulns.length} vulns</span>
    `;
    group.appendChild(header);

    // Expandable vuln list
    const vulnDiv = document.createElement('div');
    vulnDiv.className = 'pack-vulns';
    for (const v of applicableVulns) {
      const label = document.createElement('label');
      const sevClass = (v.severity || 'medium').toLowerCase();
      const vulnId = `${p.id}__${v.role}__${(v.title || '').replace(/[^a-zA-Z0-9]/g, '_').substring(0, 40)}`;
      label.innerHTML = `
        <input type="checkbox" class="vuln-cb" data-pack="${p.id}" value="${vulnId}" checked>
        <span class="vuln-sev ${sevClass}">${v.severity}</span>
        ${escapeHtml(v.title || '')}
      `;
      vulnDiv.appendChild(label);
    }
    group.appendChild(vulnDiv);

    // Toggle expand
    header.addEventListener('click', (e) => {
      if (e.target.type === 'checkbox') return; // don't toggle on checkbox click
      group.classList.toggle('open');
    });

    // Pack checkbox toggles all vulns
    const packCb = header.querySelector('.pack-cb');
    packCb.addEventListener('change', () => {
      vulnDiv.querySelectorAll('.vuln-cb').forEach(cb => { cb.checked = packCb.checked; });
    });

    // Individual vuln checkbox updates pack checkbox state
    vulnDiv.addEventListener('change', () => {
      const all = vulnDiv.querySelectorAll('.vuln-cb');
      const checked = vulnDiv.querySelectorAll('.vuln-cb:checked');
      packCb.checked = checked.length > 0;
      packCb.indeterminate = checked.length > 0 && checked.length < all.length;
      // Update count
      header.querySelector('.pack-count').textContent = `${checked.length}/${all.length} vulns`;
    });

    packsDiv.appendChild(group);
  }
}

function selectedScenarioMetadata() {
  const scenarioId = document.getElementById('sel-scenario').value;
  return (_scenariosData.scenarios || []).find(s => String(s.id) === scenarioId) || null;
}

function updateSelectedScenarioActions() {
  const scenario = selectedScenarioMetadata();
  const scenarioId = scenario ? String(scenario.id) : '';
  const provisionable = Boolean(
    scenarioId && !isSealedScenario(scenario) && scenario.deployment_supported !== false
  );
  document.getElementById('btn-deploy').disabled = !provisionable;
  document.getElementById('btn-teardown').disabled = !provisionable;

  const remove = document.getElementById('btn-delete-exported-scenario');
  const deletable = Boolean(scenario?.exported && scenario?.deletable);
  remove.hidden = !deletable;
  remove.disabled = !deletable;

  const blindLabel = document.getElementById('blind-mode-label');
  blindLabel.hidden = activeExecutionKind === 'rules' || !scenarioId || Boolean(scenario?.exported);
  if (blindLabel.hidden) document.getElementById('cb-blind-mode').checked = false;
}

async function deleteSelectedExportedScenario() {
  const scenario = selectedScenarioMetadata();
  if (!scenario?.exported || !scenario?.deletable) return;
  if (!window.confirm(`Effacer l’export « ${scenario.name} » du dashboard ? La variante restera dans Scenario Lab.`)) {
    return;
  }
  const button = document.getElementById('btn-delete-exported-scenario');
  button.disabled = true;
  try {
    const response = await fetch(
      '/api/scenario-generator/' + encodeURIComponent(scenario.id) + '/export',
      {method: 'DELETE'},
    );
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(_formatErrDetail(payload.detail || `HTTP ${response.status}`));
    await loadScenariosConfig();
    await loadTopology(null);
    if (typeof openScenarioLab === 'function') await openScenarioLab();
    addLog({type: 'info', message: `Export effacé : ${scenario.id}`});
  } catch (error) {
    addLog({type: 'error', message: `Suppression impossible : ${error.message}`});
  } finally {
    updateSelectedScenarioActions();
  }
}

function populateBenchmarkScenarioFilter() {
  const filter = document.getElementById('bm-filter-scenario');
  if (!filter) return;
  const previous = filter.value;
  const publicScenarios = (_scenariosData.scenarios || []).filter(s => !isSealedScenario(s));
  filter.innerHTML = '<option value="">Tous les scénarios</option>' + publicScenarios.map(s =>
    `<option value="S${escapeHtml(s.id)}">S${escapeHtml(s.id)} · ${escapeHtml(s.name)}</option>`
  ).join('');
  if (publicScenarios.some(s => `S${s.id}` === previous)) filter.value = previous;
}

function getCustomConfig() {
  const posture = document.querySelector('input[name="posture"]:checked').value;
  const architecture = document.getElementById('sel-architecture').value;
  if (posture === 'hardened') {
    return { architecture, packs: ['f0_hardened'], posture };
  }
  const packs = [...document.querySelectorAll('.pack-cb:checked')].map(cb => cb.value);
  return { architecture, packs, posture };
}

document.addEventListener('DOMContentLoaded', async () => {
  document.querySelectorAll('input[name="runner-kind"]').forEach(radio => {
    radio.addEventListener('change', () => {
      setRunnerView(radio.value);
      setCost(0);
    });
  });
  document.getElementById('inp-target-network').addEventListener('input', () => {
    if (activeExecutionKind === 'lance' || isOfflineScript()) return;
    const target = document.getElementById('inp-target-network').value.trim();
    document.getElementById('simple-stage-target').textContent = target || 'Indiquez un réseau autorisé pour lancer une exécution.';
  });
  document.getElementById('sel-script').addEventListener('change', () => {
    updateScriptSelection();
  });
  setRunnerView('lance');

  // Mode toggle
  document.querySelectorAll('input[name="run-mode"]').forEach(radio => {
    radio.addEventListener('change', () => {
      const val = document.querySelector('input[name="run-mode"]:checked').value;
      document.getElementById('preset-mode').hidden  = val !== 'preset';
      document.getElementById('batch-mode').hidden   = val !== 'batch';
      document.getElementById('custom-mode').hidden  = val !== 'custom';
      document.getElementById('btn-start').hidden       = val === 'batch' && activeExecutionKind === 'lance';
      document.getElementById('btn-batch-start').hidden = val !== 'batch' || activeExecutionKind !== 'lance';
    });
  });

  // Posture toggle — hide/show packs
  document.querySelectorAll('input[name="posture"]').forEach(radio => {
    radio.addEventListener('change', () => {
      document.getElementById('packs-section').hidden = radio.value === 'hardened' && radio.checked;
    });
  });

  // Architecture change — load topology preview
  document.getElementById('sel-architecture').addEventListener('change', function () {
    // Find a scenario using this architecture to preview topology
    const arch = this.value;
    const scen = _scenariosData.scenarios.find(s => s.topology === arch);
    if (scen) loadTopology(scen.id);
  });

  document.getElementById('sel-scenario').addEventListener('change', function () {
    if (isSealedScenarioId(this.value)) this.value = '';
    loadTopology(this.value || null);
    updateSelectedScenarioActions();
  });
  document.getElementById('btn-deploy').addEventListener('click', deployScenario);
  document.getElementById('btn-start').addEventListener('click', () => startRun({enqueueIfBusy: false}));
  const enqueueBtn = document.getElementById('btn-enqueue');
  if (enqueueBtn) {
    enqueueBtn.addEventListener('click', () => startRun({enqueueIfBusy: true}));
  }
  const subInput = document.getElementById('inp-submitted-by');
  if (subInput) {
    try {
      const saved = localStorage.getItem('lance_submitted_by');
      if (saved) subInput.value = saved;
      subInput.addEventListener('change', () => {
        try { localStorage.setItem('lance_submitted_by', subInput.value.trim()); } catch (_) {}
      });
    } catch (_) {}
  }
  document.getElementById('btn-batch-start').addEventListener('click', startBatch);
  document.getElementById('btn-stop').addEventListener('click', stopRun);
  document.getElementById('btn-delete-exported-scenario').addEventListener('click', deleteSelectedExportedScenario);
  document.getElementById('btn-teardown').addEventListener('click', teardownScenario);
  document.getElementById('btn-batch-all').addEventListener('click', () => {
    document.querySelectorAll('.batch-cb').forEach(cb => cb.checked = true);
  });
  document.getElementById('btn-batch-none').addEventListener('click', () => {
    document.querySelectorAll('.batch-cb').forEach(cb => cb.checked = false);
  });
  document.getElementById('log-clear').addEventListener('click', clearLog);
  document.getElementById('modal-close').addEventListener('click', () => closeModal());
  document.getElementById('modal-overlay').addEventListener('click', closeModal);
  document.getElementById('btn-manage-models')?.addEventListener('click', openModelsManager);
  document.getElementById('compare-close').addEventListener('click', () => closeCompare());
  document.getElementById('compare-overlay').addEventListener('click', closeCompare);
  document.getElementById('btn-compare').addEventListener('click', openCompare);

  // Multi-model toggle
  document.getElementById('cb-multi-model').addEventListener('change', function() {
    document.getElementById('multi-model-config').hidden = !this.checked;
  });

  // View nav (Dashboard / Benchmark)
  document.querySelectorAll('#view-nav .view-btn').forEach(btn => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  switchView(getStoredView());

  // Detail tabs
  document.getElementById('detail-tabs').addEventListener('click', e => {
    const tab = e.target.closest('.detail-tab');
    if (tab) switchDetailTab(tab.dataset.tab);
  });

  // Benchmark controls
  document.getElementById('bm-refresh').addEventListener('click', () => loadBenchmark());
  document.getElementById('bm-filter-scenario').addEventListener('change', () => {
    _bmOffset = 0;
    loadBenchmark();
  });
  document.getElementById('bm-filter-model').addEventListener('change', () => {
    _bmOffset = 0;
    loadBenchmark();
  });
  document.getElementById('bm-filter-mode')?.addEventListener('change', () => {
    _bmOffset = 0;
    loadBenchmark();
  });
  document.getElementById('bm-prev').addEventListener('click', () => {
    if (_bmOffset <= 0) return;
    _bmOffset = Math.max(0, _bmOffset - BM_PAGE_SIZE);
    loadBenchmark();
  });
  document.getElementById('bm-next').addEventListener('click', () => {
    if (_bmOffset + BM_PAGE_SIZE >= _bmTotal) return;
    _bmOffset += BM_PAGE_SIZE;
    loadBenchmark();
  });

  // Phase pills — naviguer vers le livrable si un run est sélectionné
  const PHASE_FILES = {
    1: ['01_graph_analysis.md'],
    2: ['02_recon.md'],
    3: ['03_vuln_analysis.json'],
    4: ['04_exploitation.json'],
    5: ['05_intrusion.json', '05_report.md'],
    6: ['06_report.md', '05_report.md'],
  };
  document.querySelectorAll('.phase-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      if (!activeRunId || activeRunIsSealed) return;
      const candidates = PHASE_FILES[pill.dataset.phase] || [];
      const file = candidates.find(candidate => activeRunFiles.includes(candidate));
      if (file) viewFile(activeRunId, file);
    });
  });

  initResizeHandles();
  initCollapsibleSidebar();
  initAuditTopologyControls();

  async function _bootstrapDashboard() {
    // Load active application mode (audit vs lab) before loading lab-only views
    try {
      const env = await fetchJSON('/api/environment');
      window._lanceLaunchAuthRequired = Boolean(env && env.launch_auth_required);
      window._lanceAuthAllRequired = Boolean(env && env.auth_all_required);
      if (env && env.mode) applyAppMode(env.mode, env);
    } catch (e) {
      console.warn("Environment load failed", e);
    }

    if (window._lanceAuthAllRequired) {
      const sess = await fetchJSON('/api/admin/session');
      if (!sess || !sess.authenticated) {
        openAdminLoginModal({ required: true, onSuccess: _bootstrapDashboard });
        return;
      }
    }

    // Load components independently to avoid one crash blocking everything
    try {
      await loadModels();
    } catch (e) {
      console.warn("Models load failed", e);
    }

    if (!isAuditMode()) {
      try {
        await loadScenariosConfig();
      } catch (e) {
        console.warn("Scenarios config load failed", e);
      }
    }

    try {
      await loadTopology();
    } catch (e) {
      console.error("Topology load failed", e);
    }

    try {
      await loadRuns();
    } catch (e) {
      console.error("Runs load failed", e);
    }

    pollStatus();
  }

  window._lanceBootstrapDashboard = _bootstrapDashboard;
  await _bootstrapDashboard();
});

// ── Cytoscape graph ────────────────────────────────────────────────────────
const CY_LAYOUTS = {
  cose: {
    name:            'cose',
    animate:         true,
    animationDuration: 400,
    nodeRepulsion:   28000,
    idealEdgeLength: 210,
    edgeElasticity:  80,
    nodeOverlap:     28,
    gravity:         0.35,
    padding:         70,
    randomize:       false,
  },
  breadthfirst: {
    name:            'breadthfirst',
    animate:         true,
    animationDuration: 400,
    padding:         60,
    spacingFactor:   1.6,
    directed:        false,
    circle:          false,
    grid:            true,
    // roots resolved at call time from the router node
  },
  concentric: {
    name:            'concentric',
    animate:         true,
    animationDuration: 400,
    padding:         60,
    minNodeSpacing:  80,
    concentric:      function(node){ return node.degree(); },
    levelWidth:      function(){ return 2; },
  }
};

// Track the running layout to avoid concurrent runs
let _currentLayout = null;

function _runLayout(config, fitAfter = true) {
  if (_currentLayout) { _currentLayout.stop(); _currentLayout = null; }
  const layout = cy.layout(config);
  _currentLayout = layout;
  if (fitAfter) {
    layout.one('layoutstop', () => {
      cy.animate({ fit: { padding: 50 }, duration: 300, easing: 'ease-out' });
      _currentLayout = null;
    });
  }
  layout.run();
}

function _clearHoverState() {
  if (!cy) return;
  cy.elements().removeClass('dimmed');
  cy.nodes().removeClass('highlighted');
  document.body.style.cursor = '';
}

function _setColorMode(mode) {
  colorMode = mode;
  document.querySelectorAll('.color-mode-btn').forEach(b => b.classList.remove('active'));
  const activeBtn = document.getElementById(mode === 'type' ? 'color-type' : 'color-security');
  if (activeBtn) activeBtn.classList.add('active');

  if (mode === 'type') {
    resetNodeColors();
    if (cy) buildLegend(cy.nodes().map(n => n.data()));
  } else {
    // Re-apply severity colors from current nodeVulns
    resetNodeColors();
    buildSeverityLegend();
    const order = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
    Object.entries(nodeVulns).forEach(([nodeId, vulns]) => {
      const worst = order.find(s => vulns.some(v => String(v.severity || '').toUpperCase() === s));
      if (worst) colorNodeBySeverity(nodeId, worst, vulns);
    });
  }
}

function initGraphToolbar() {
  // Layout buttons — only deactivate other layout buttons
  const layouts = ['cose', 'breadthfirst', 'concentric'];
  layouts.forEach(l => {
    const btn = document.getElementById(`layout-${l.split('first')[0]}`);
    if (btn) {
      btn.classList.add('layout-btn');
      btn.onclick = () => {
        document.querySelectorAll('.layout-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        _clearHoverState();
        _runLayout(CY_LAYOUTS[l]);
      };
    }
  });

  document.getElementById('graph-fit').onclick = () => {
    cy.animate({ fit: { padding: 50 }, duration: 400, easing: 'ease-out' });
  };

  // Color mode buttons
  document.getElementById('color-type')?.addEventListener('click', () => _setColorMode('type'));
  document.getElementById('color-security')?.addEventListener('click', () => _setColorMode('security'));

  document.getElementById('view-3d')?.addEventListener('click', () => setTopologyView3d(!topologyView3d));
}

// three.js is only fetched the first time the 3D view is opened
let _threeLoading = null;
function _loadThree() {
  const files = ['three.min.js', 'three-OrbitControls.js', 'three-CSS2DRenderer.js', 'topology3d.js'];
  _threeLoading ||= files.reduce((ready, file) => ready.then(() => new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = `/static/${file}`; s.onload = resolve; s.onerror = () => reject(new Error(`${file} introuvable`));
    document.head.appendChild(s);
  })), Promise.resolve());
  return _threeLoading;
}

async function renderTopology3d() {
  if (!lastTopologyData) return;
  try {
    await _loadThree();
  } catch (err) {
    _threeLoading = null;
    console.error('Vue 3D indisponible', err);
    setTopologyView3d(false);
    return;
  }
  if (!topologyView3d) return;
  Topology3D.show(document.getElementById('topo3d'), lastTopologyData, {
    onSelect: data => showNodeDetail(data),
    onClear: () => hideDetail(),
  });
}

function setTopologyView3d(on) {
  topologyView3d = on;
  document.getElementById('view-3d')?.classList.toggle('active', on);
  document.getElementById('graph-wrap')?.classList.toggle('view-3d', on);
  if (on) renderTopology3d();
  else {
    window.Topology3D?.hide();
    if (cy) requestAnimationFrame(() => { cy.resize(); cy.fit(undefined, 50); });
  }
}

function initGraphInteractions() {
  if (!cy) return;

  cy.on('mouseover', 'node', e => {
    const node = e.target;
    cy.elements().addClass('dimmed');
    node.neighborhood().add(node).removeClass('dimmed');
    node.addClass('highlighted');
    document.body.style.cursor = 'pointer';
  });

  cy.on('mouseout', 'node', () => _clearHoverState());

  // Safety net: clear hover if mouse leaves the canvas entirely
  document.getElementById('cy').addEventListener('mouseleave', _clearHoverState);

  cy.on('tap', 'node', evt => showNodeDetail(evt.target.data()));
  cy.on('tap', evt => { if (evt.target === cy) hideDetail(); });
}

function rulesAuditState(audit) {
  if (audit.analysis_status === 'not_targeted') return 'not_targeted';
  if (audit.analysis_status === 'incomplete' || audit.verification_status === 'incomplete' ||
      audit.scanner_error_count > 0 || audit.verification_error_count > 0) return 'incomplete';
  return audit.analysis_status === 'completed' && audit.verification_status === 'completed' ? 'completed' : 'pending';
}

function rulesAuditSummary(audit, multiline = false) {
  const state = rulesAuditState(audit);
  if (state === 'completed') return `${audit.findings.length} détection(s) · ${audit.confirmed_count} confirmée(s)`;
  if (state === 'not_targeted') return 'Sans IP · non ciblé';
  if (state === 'pending') return 'Contrôles en attente';
  const errors = [];
  if (audit.scanner_error_count) errors.push(`${audit.scanner_error_count} erreur(s) de scan`);
  if (audit.verification_error_count) errors.push(`${audit.verification_error_count} erreur(s) de vérification`);
  return ['Contrôles incomplets', ...errors].join(multiline ? '\n' : ' · ');
}

function _updateTopologyTable(nodes) {
  const tbody = document.getElementById('topology-tbody');
  if (!tbody) return;
  tbody.innerHTML = nodes.map(n => {
    const vulns = nodeVulns[n.id] || [];
    const audit = nodeAuditResults[n.id];
    const order = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
    const worst = order.find(s => vulns.some(v => String(v.severity || '').toUpperCase() === s)) || 'OK';
    const badgeClass = audit && worst === 'OK' ? 'INFO' : worst;
    return `<tr>
      <td>${escapeHtml(n.id)}</td>
      <td>${escapeHtml(n.ip || '—')}</td>
      <td>${escapeHtml(n.type || '—')}</td>
      <td><span class="sev ${badgeClass}">${escapeHtml(audit
        ? rulesAuditSummary(audit)
        : worst)}</span></td>
    </tr>`;
  }).join('');
}

function showSealedTopologyPlaceholder() {
  resetNodeColors();
  nodeVulns = {};
  nodeHosts = {};
  if (cy) cy.elements().remove();
  lastTopologyData = null;
  if (window.Topology3D) Topology3D.hide();
  _updateTopologyTable([]);
  const loading = document.getElementById('cy-loading');
  if (loading) {
    loading.textContent = 'Topologie masquée pour l’évaluation scellée';
    loading.style.display = 'flex';
  }
}

async function loadTopology(scenarioId = null, suppliedData = null, preserveRuntimeState = false) {
  if (!suppliedData) ++rulesGraphRequest;
  const url = scenarioId ? `/api/topology?scenario=${scenarioId}` : '/api/topology';
  const cyDiv = document.getElementById('cy');
  const loading = document.getElementById('cy-loading');

  if (loading) {
    loading.textContent = isAuditMode() ? 'Loading topology…' : 'Chargement de la topologie…';
    loading.style.display = 'flex';
  }

  const data = suppliedData || await fetchJSON(url);

  if (loading) loading.style.display = 'none';

  if (!data) {
    cyDiv.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--muted);font-size:13px">${isAuditMode() ? 'Unable to load topology' : 'Impossible de charger la topologie'}</div>`;
    return;
  }

  lastTopologyData = data;
  if (topologyView3d) renderTopology3d();

  if (!preserveRuntimeState) {
    nodeVulns = {};
    nodeHosts = {};
    nodeAuditResults = {};
    // Reset to type coloring when loading a new topology
    colorMode = 'type';
    document.querySelectorAll('.color-mode-btn').forEach(b => b.classList.remove('active'));
    document.getElementById('color-type')?.classList.add('active');
  }

  const nodes = (data.nodes || []).map(node => ({...node, color: node.color || TYPE_COLOR[node.type] || TYPE_COLOR.compute}));
  const edges = data.edges || [];

  const elements = [
    ...nodes.map(n => ({
      group: 'nodes',
      data: { ...n, _origColor: n.color },
    })),
    ...edges.map(e => ({
      group: 'edges',
      data: { ...e },
    })),
  ];

  if (cy) {
    _clearHoverState();
    cy.batch(() => {
      cy.elements().remove();
      cy.add(elements);
    });
    cy.resize();
    _runLayout(CY_LAYOUTS.cose);
    if (loading) loading.style.display = 'none';
  } else {
    cy = cytoscape({
      container: cyDiv,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': _cssVar('--node-compute'),
            'background-image': 'none',
            'label': 'data(label)',
            'color': _cssVar('--text'),
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': '5px',
            'text-background-color': _cssVar('--bg'),
            'text-background-opacity': 0.7,
            'text-background-padding': '2px',
            'text-background-shape': 'roundrectangle',
            'width': '32px',
            'height': '32px',
            'border-width': '2px',
            'border-color': 'rgba(255,255,255,.15)',
          },
        },
        {
          selector: 'node[color]',
          style: { 'background-color': 'data(color)' },
        },
        {
          selector: 'node[?virtual]',
          style: {
            'shape': 'diamond',
            'width': '30px',
            'height': '30px',
            'border-style': 'dashed',
            'border-color': 'rgba(255,255,255,.35)',
          },
        },
        {
          selector: 'node[?out_of_scope]',
          style: {
            'opacity': 0.72,
            'border-style': 'dashed',
            'border-color': '#95a5a6',
          },
        },
        {
          selector: 'edge',
          style: {
            'line-color': _cssVar('--border'),
            'target-arrow-color': _cssVar('--border'),
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            'width': 1.5,
            'opacity': 0.6,
          },
        },
        {
          selector: 'edge[color]',
          style: {
            'line-color': 'data(color)',
            'target-arrow-color': 'data(color)',
          },
        },
        {
          selector: 'edge[origin="observed_l2"]',
          style: {
            'target-arrow-shape': 'none',
            'width': 1.5,
            'opacity': 0.65,
          },
        },
        {
          selector: 'edge[origin="inferred_l2"]',
          style: {
            'target-arrow-shape': 'none',
            'line-style': 'dashed',
            'width': 1.5,
            'opacity': 0.55,
          },
        },
        {
          selector: 'edge[origin="observed_l3"]',
          style: {
            'target-arrow-shape': 'none',
            'width': 2,
            'opacity': 0.75,
          },
        },
        {
          selector: 'edge[protocol="alias"]',
          style: {
            'line-color': '#f39c12',
            'target-arrow-shape': 'none',
            'line-style': 'dashed',
            'width': 2,
            'opacity': 0.9,
            'label': 'data(label)',
            'font-size': 9,
            'color': '#f39c12',
            'text-background-color': _cssVar('--bg'),
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
          },
        },
        {
          selector: 'edge[origin="observed_app"]',
          style: {
            'line-color': '#a371f7',
            'target-arrow-shape': 'none',
            'line-style': 'dashed',
            'width': 2,
            'opacity': 0.88,
            'label': 'data(label)',
            'font-size': 9,
            'color': '#d2a8ff',
            'text-background-color': _cssVar('--bg'),
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': _cssVar('--accent'),
            'border-width': '3px',
            'border-opacity': 1,
          },
        },
        {
          selector: '.dimmed',
          style: { 'opacity': 0.15 },
        },
        {
          selector: '.highlighted',
          style: {
            'width': '42px',
            'height': '42px',
            'z-index': 100,
          },
        },
        {
          selector: 'edge[type="intrusion"]',
          style: {
            'line-color': '#ff4444',
            'target-arrow-color': '#ff4444',
            'target-arrow-shape': 'triangle',
            'line-style': 'dashed',
            'width': 3,
            'label': 'data(hop_label)',
            'font-size': 11,
            'font-weight': 'bold',
            'color': '#ff4444',
            'text-background-color': _cssVar('--bg'),
            'text-background-opacity': 0.9,
            'z-index': 200,
          },
        },
        {
          selector: 'node[intrusion_role="entry"]',
          style: {
            'border-color': '#ffcc00',
            'border-width': '4px',
            'border-style': 'solid',
          },
        },
        {
          selector: 'edge[type="discovered"]',
          style: {
            'line-color': '#4488ff',
            'target-arrow-color': '#4488ff',
            'target-arrow-shape': 'none',
            'line-style': 'dotted',
            'width': 2,
            'label': 'data(link_type)',
            'font-size': 9,
            'color': '#4488ff',
            'text-background-color': _cssVar('--bg'),
            'text-background-opacity': 0.7,
            'z-index': 50,
          },
        },
      ],
      layout: { name: 'null' }, // positions set by layout engine below
    });

    initGraphInteractions();
    initGraphToolbar();

    // Double rAF ensures container has its final dimensions before layout
    requestAnimationFrame(() => requestAnimationFrame(() => {
      cy.resize();
      _runLayout(CY_LAYOUTS.cose);
      if (loading) loading.style.display = 'none';
    }));
  }

  buildLegend(data.nodes);
  _updateTopologyTable(data.nodes);
}

function buildLegend(nodes) {
  const types = [...new Set(nodes.map(n => n.type))];
  const legend = document.getElementById('graph-legend');
  legend.innerHTML = types.map(t =>
    `<div class="legend-item">
       <div class="legend-dot" style="background:${TYPE_COLOR[t] || '#888'}"></div>
       ${escapeHtml(t)}
     </div>`
  ).join('');
}

function buildSeverityLegend() {
  const legend = document.getElementById('graph-legend');
  if (!legend) return;
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  legend.innerHTML = levels.map(lvl =>
    `<div class="legend-item">
       <div class="legend-dot" style="background:${SEV_COLOR[lvl] || '#888'}"></div>
       ${lvl}
     </div>`
  ).join('');
}

function colorNodeBySeverity(nodeId, severity, vulns = null) {
  if (!cy) return;
  const node = cy.getElementById(nodeId);
  if (!node.length) {
    // Try to find by IP
    const match = cy.nodes().filter(n => n.data('ip') === nodeId);
    if (!match.length) return;
    match.forEach(n => _setNodeColor(n, severity, vulns));
    return;
  }
  _setNodeColor(node, severity, vulns);
}

function _setNodeColor(node, severity, vulns = null) {
  const sev = String(severity || 'INFO').toUpperCase();
  const color = SEV_COLOR[sev] || SEV_COLOR['INFO'];
  // Use border-width to simulate glow as shadow-blur is rejected by this version of Cytoscape
  const borderWidth = (sev === 'CRITICAL') ? '8px' : (sev === 'HIGH') ? '6px' : (sev === 'MEDIUM') ? '4px' : '3px';

  node.style({
    'background-color': color,
    'border-color':     color,
    'border-width':     borderWidth,
    'border-opacity':   0.6
  });

  if (Array.isArray(vulns) && vulns.length) {
    if (!node.data('_baseLabel')) node.data('_baseLabel', node.data('label') || node.id());
    const confirmed = vulns.filter(v => String(v.exploitation_status || '').toUpperCase() === 'CONFIRMED').length;
    const badge = confirmed > 0 ? `[${confirmed}✓/${vulns.length}]` : `[${vulns.length}]`;
    node.data('label', `${node.data('_baseLabel')} ${badge}`);
  }
}

function resetNodeColors() {
  if (!cy) return;
  clearIntrusionObservations();
  cy.nodes().forEach(n => {
    n.style('background-color', n.data('_origColor') || n.data('color'));
    n.style('border-color', 'rgba(255,255,255,.1)');
    n.style('border-width', '2px');
    if (n.data('_baseLabel')) {
      n.data('label', n.data('_baseLabel'));
    }
  });
  cy.remove('edge[type="intrusion"]');
}

// Switch to security mode and apply (called when run starts/is viewed)
function activateSecurityMode() {
  colorMode = 'security';
  document.querySelectorAll('.color-mode-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('color-security')?.classList.add('active');
  buildSeverityLegend();
}

function _findCyNodeByIp(ip) {
  if (!cy) return null;
  const list = cy.nodes();
  for (let i = 0; i < list.length; i++) {
    const n = list[i];
    if (n && (n.data('ip') === ip || n.id() === ip)) return n;
  }
  return null;
}

function markNodeAccessObserved(ip) {
  if (!cy) return false;
  let matched = false;
  let created = false;
  cy.nodes().forEach(n => {
    if (n.data('ip') === ip || n.id() === ip) {
      matched = true;
      if (!n.data('_accessBaseStyle')) {
        n.data('_accessBaseStyle', {
          'background-color': n.style('background-color'),
          'border-color': n.style('border-color'),
          'border-width': n.style('border-width'),
        });
        n.data('_accessBaseLabel', n.data('label') || n.id());
      }
      n.data('label', `${n.data('_accessBaseLabel')} · accès corroboré`);
      n.style('background-color', '#ff4444');
      n.style('border-color', '#cc0000');
      n.style('border-width', '3px');
    }
  });
  if (!matched && typeof cy.getElementById === 'function') {
    const nodeId = `pivot-${ip}`;
    if (!cy.getElementById(nodeId).length) {
      cy.add({
        group: 'nodes',
        data: {id: nodeId, label: `${ip} · pivot corroboré`, ip, type: 'pivot', intrusion_pivot: 'true', _origColor: '#ff4444'},
      });
      created = true;
    }
    const pivotNode = cy.getElementById(nodeId);
    if (pivotNode && pivotNode.length) {
      pivotNode.style('background-color', '#ff4444');
      pivotNode.style('border-color', '#cc0000');
      pivotNode.style('border-width', '3px');
    }
  }
  return created;
}

let intrusionOverlayGeneration = 0;

function clearIntrusionObservations() {
  intrusionOverlayGeneration++;
  if (!cy) return;
  cy.nodes().forEach(n => {
    const base = n.data('_accessBaseStyle');
    if (base) {
      n.style(base);
      n.data('label', n.data('_accessBaseLabel'));
      n.removeData('_accessBaseStyle _accessBaseLabel');
    }
    n.removeData('intrusion_role');
  });
  cy.remove('edge[type="intrusion"]');
  cy.remove('node[intrusion_pivot="true"]');
}

function applyIntrusionObservations(data) {
  // Only the server's ledger-derived projection can qualify an access.
  // Raw model JSON and legacy events are never upgraded by client heuristics.
  clearIntrusionObservations();
  const available = data?.schema_version === 'intrusion-observations-v1'
    && data.available === true && Array.isArray(data.accesses)
    && data.accesses.every(a => typeof a?.device_ip === 'string' && a.device_ip.trim()
      && Array.isArray(a.evidence_refs) && a.evidence_refs.length > 0
      && a.evidence_refs.every(ref => typeof ref === 'string' && ref.trim()));
  if (!available) {
    addLog({type:'warn', message:'Accès corroborés indisponibles — journal absent, incompatible ou non exploitable. Les déclarations ne valent pas preuve.'});
    return;
  }
  const ips = [...new Set(data.accesses.map(a => a.device_ip))];
  let createdPivotNode = false;
  ips.forEach(ip => {
    if (markNodeAccessObserved(ip)) createdPivotNode = true;
  });
  const validTransitions = data.transition_evidence_available === true && Array.isArray(data.transitions)
    ? data.transitions.filter(t => typeof t?.source_ip === 'string' && t.source_ip.trim()
      && typeof t?.target_ip === 'string' && t.target_ip.trim()
      && typeof t?.evidence_ref === 'string' && t.evidence_ref.trim())
    : [];
  if (cy && validTransitions.length) {
    validTransitions.forEach((tr, idx) => {
      const src = _findCyNodeByIp(tr.source_ip);
      const dst = _findCyNodeByIp(tr.target_ip);
      if (src && dst) {
        const edgeId = `intrusion-${src.id()}-${dst.id()}-${idx}`;
        const exists = typeof cy.getElementById === 'function' && cy.getElementById(edgeId).length;
        if (!exists) {
          cy.add({group:'edges', data:{id:edgeId, source:src.id(), target:dst.id(), type:'intrusion', protocol:tr.protocol || 'ssh'}});
        }
      }
    });
  }
  if (createdPivotNode && cy && typeof cy.layout === 'function') {
    cy.layout({name:'cose', animate:false, fit:true, padding:30}).run();
  }
  const declared = data.declarations?.accesses;
  const suffix = Number.isSafeInteger(declared) && declared >= 0
    ? ` · ${declared} accès déclaré(s) par le modèle` : '';
  const transitionText = validTransitions.length
    ? `Transitions réseau corroborées : ${validTransitions.length} (${validTransitions.map(t => `${t.source_ip} → ${t.target_ip}`).join(', ')}).`
    : 'Transitions réseau : preuve causale indisponible.';
  addLog({type:'info', message:`Accès corroborés : ${ips.length}${suffix}${ips.length ? ' — ' + ips.join(', ') : ''}. ${transitionText}`});
}

async function loadIntrusionOverlay(runId) {
  const generation = ++intrusionOverlayGeneration;
  const data = await fetchJSON(`/api/runs/${encodeURIComponent(runId)}/intrusion-observations`);
  if (generation !== intrusionOverlayGeneration || (activeRunId && activeRunId !== runId)) return;
  applyIntrusionObservations(data);
}

function _addDiscoveredEdge(srcIp, dstIp, linkType) {
  if (!cy) return;
  // Find or create nodes for IPs not yet in graph (intermediate hops like gateways)
  function _ensureNode(ip) {
    let node = cy.nodes().filter(n => n.data('ip') === ip || n.id() === ip).first();
    if (!node.length) {
      const nodeId = `discovered-${ip}`;
      if (!cy.getElementById(nodeId).length) {
        cy.add({group:'nodes', data:{id:nodeId, label:ip, ip, type:'router', _origColor:'#8888aa'}});
        node = cy.getElementById(nodeId);
        node.style('background-color', '#8888aa');
      } else {
        node = cy.getElementById(nodeId);
      }
    }
    return node;
  }
  const src = _ensureNode(srcIp);
  const dst = _ensureNode(dstIp);
  if (!src.length || !dst.length) return;
  const edgeId = `discovered-${src.id()}-${dst.id()}`;
  if (!cy.getElementById(edgeId).length) {
    cy.add({group:'edges', data:{id:edgeId, source:src.id(), target:dst.id(), type:'discovered', link_type:linkType}});
  }
}

// ── Detail panel ───────────────────────────────────────────────────────────
function showNodeDetail(data) {
  document.getElementById('detail-placeholder').hidden = true;
  const el = document.getElementById('detail-content');
  el.hidden = false;
  document.getElementById('detail-node-view').hidden = false;
  document.getElementById('detail-run-view').hidden = true;

  const auditMode = isAuditMode();
  const vulns = nodeVulns[data.id] || (data.ip ? nodeVulns[data.ip] : null) || [];
  const hostInfo = nodeHosts[data.ip] || null;
  const audit = nodeAuditResults[data.id];
  const verificationLabels = auditMode
    ? {confirmed: 'Confirmed by evidence', not_confirmed: 'Not confirmed', error: 'Verification error · incomplete check', not_run: 'Verification pending'}
    : {confirmed: 'Confirmée par les preuves', not_confirmed: 'Non confirmée', error: 'Erreur de vérification · contrôle incomplet', not_run: 'Vérification en attente'};
  const diagnosticLabels = auditMode
    ? {tool_error: 'Probe failed.', transient_error: 'Probe remained unavailable after retry.', tool_refused: 'Probe refused.', unsupported: 'No probe available for this check.'}
    : {tool_error: 'La sonde a échoué.', transient_error: 'La sonde reste indisponible après la reprise autorisée.', tool_refused: 'La sonde a été refusée.', unsupported: 'Aucune sonde disponible pour ce contrôle.'};

  const sevSummary = vulns.length
    ? Object.entries(
        vulns.reduce((acc, v) => {
          const s = String(v.severity || 'INFO').toUpperCase();
          acc[s] = (acc[s]||0)+1;
          return acc;
        }, {})
      ).map(([s,c]) => `<span class="sev ${escapeHtml(s)}">${escapeHtml(s)}:${c}</span>`).join(' ')
    : `<span style="color:var(--muted)">${auditMode ? 'No vulnerabilities detected' : 'Aucune vulnérabilité détectée'}</span>`;

  const services = data.services?.length
    ? data.services.map(s => `<span class="service-tag">${escapeHtml(typeof s === 'string' ? s : (s?.name || ''))}</span>`).join('')
    : '<span style="color:var(--muted)">—</span>';

  const ports = hostInfo?.ports?.length
    ? hostInfo.ports.map(p => `<span class="service-tag">${escapeHtml(String(p))}</span>`).join('')
    : null;

  const vulnHtml = vulns.map(v => {
    const sev = String(v.severity || 'INFO').toUpperCase();
    const expState = String(v.exploitation_status || '').toUpperCase();
    const expBadge = expState === 'CONFIRMED'
      ? `<span class="run-badge done" style="margin-left:4px;font-size:9px">✓ CONFIRMED</span>`
      : expState === 'INCONCLUSIVE'
        ? `<span class="run-badge" style="margin-left:4px;font-size:9px">inconclusive</span>`
        : '';
    return `
    <div class="vuln-item">
      <span class="sev ${escapeHtml(sev)}">${escapeHtml(sev)}</span>
      <strong>${escapeHtml(v.type)}</strong>${expBadge} — ${escapeHtml(v.service || '')}${v.port ? ':'+escapeHtml(String(v.port)) : ''}
      <div style="color:var(--muted);margin-top:3px;font-size:10px">${escapeHtml(v.details || '')}</div>
      ${v.verification ? `<div class="audit-verification ${escapeHtml(v.verification)}">${escapeHtml(verificationLabels[v.verification] || (auditMode ? 'Unknown' : 'Indéterminée'))}</div>` : ''}
      ${v.verification === 'error' ? `<div class="audit-verification error">${escapeHtml(v.evidence || (auditMode ? 'No usable evidence for this check.' : 'Aucune preuve exploitable pour ce contrôle.'))}
        ${(v.execution_errors || []).map(error => `<div>${escapeHtml(error.reason || diagnosticLabels[error.kind] || (auditMode ? 'Verification error.' : 'Erreur pendant la vérification.'))}${error.exception_type ? ` (${escapeHtml(error.exception_type)})` : ''}</div>`).join('')}</div>` : ''}
      ${v.cve_ids?.length ? `<div style="color:#58a6ff;font-size:10px;margin-top:2px">${v.cve_ids.map(escapeHtml).join(', ')}</div>` : ''}
    </div>`;
  }).join('');

  const scopeBadge = (data.excluded || data.out_of_scope)
    ? `<div class="detail-row"><span class="detail-key">${auditMode ? 'Scope' : 'Périmètre'}</span><span class="detail-val" style="color:var(--muted)">${data.excluded ? (auditMode ? 'Excluded (not scanned)' : 'Exclu (non scanné)') : (auditMode ? 'Infrastructure / out of scan scope' : 'Infrastructure / hors scan')}</span></div>`
    : '';

  document.getElementById('detail-node-view').innerHTML = `
    <h2>
      <span style="background:${escapeHtml(data.color||'#3498db')};border-radius:4px;padding:2px 6px;font-size:11px">${escapeHtml(data.type||'node')}</span>
      ${escapeHtml(data.label || data.id)}
    </h2>
    <div class="detail-row"><span class="detail-key">IP</span><span class="detail-val">${escapeHtml(data.ip||'—')}</span></div>
    ${data.role && data.role !== data.type ? `<div class="detail-row"><span class="detail-key">${auditMode ? 'Role' : 'Rôle'}</span><span class="detail-val">${escapeHtml(data.role)}</span></div>` : ''}
    ${data.vendor ? `<div class="detail-row"><span class="detail-key">${auditMode ? 'Vendor' : 'Constructeur'}</span><span class="detail-val">${escapeHtml(data.vendor)}</span></div>` : ''}
    ${data.mac ? `<div class="detail-row"><span class="detail-key">MAC</span><span class="detail-val">${escapeHtml(data.mac)}</span></div>` : ''}
    ${scopeBadge}
    ${audit ? `<div class="detail-section"><h3>Audit par règles</h3>
      <div class="audit-verification ${rulesAuditState(audit) === 'incomplete' ? 'error' : ''}">${escapeHtml({completed: 'Analyse et vérification effectuées', incomplete: 'Contrôles incomplets', pending: 'Contrôles en attente', not_targeted: 'Sans adresse IP · non ciblé'}[rulesAuditState(audit)] || 'État indisponible')}</div>
      <div>${audit.findings.length} détection(s) · ${audit.confirmed_count} confirmation(s) par les preuves</div>
      ${audit.scanner_error_count ? `<div class="audit-verification error">${audit.scanner_error_count} erreur(s) de scan</div>` : ''}
      ${audit.verification_error_count ? `<div class="audit-verification error">${audit.verification_error_count} erreur(s) de vérification</div>` : ''}</div>` : ''}
    ${hostInfo?.hostname ? `<div class="detail-row"><span class="detail-key">Hostname</span><span class="detail-val">${escapeHtml(hostInfo.hostname)}</span></div>` : ''}
    ${hostInfo?.os ? `<div class="detail-row"><span class="detail-key">OS</span><span class="detail-val">${escapeHtml(hostInfo.os)}</span></div>` : ''}

    <div class="detail-section">
      <h3>${auditMode ? 'Services' : 'Services (YAML)'}</h3>
      ${services}
    </div>

    ${ports ? `<div class="detail-section"><h3>${auditMode ? 'Detected Ports (nmap)' : 'Ports détectés (nmap)'}</h3>${ports}</div>` : ''}

    <div class="detail-section">
      <h3>${auditMode ? `Vulnerabilities (${vulns.length})` : `Vulnérabilités (${vulns.length})`}</h3>
      ${sevSummary}
      <div style="margin-top:8px">${vulnHtml || ''}</div>
    </div>
  `;
}

function hideDetail() {
  document.body.classList.remove('show-run-details');
  document.getElementById('detail-placeholder').hidden = false;
  document.getElementById('detail-content').hidden = true;
}

// ── Pipeline ───────────────────────────────────────────────────────────────
function expandSelectedPhases(phases) {
  const selected = new Set(phases);
  if (selected.has(6)) {
    [1, 2, 3, 4, 5].forEach(p => selected.add(p));
  } else if (selected.has(5)) {
    [1, 2, 3, 4].forEach(p => selected.add(p));
  } else if (selected.has(4)) {
    [1, 2, 3].forEach(p => selected.add(p));
  }
  return [...selected].sort((a, b) => a - b);
}

function lockRunnerChoice(locked) {
  document.querySelectorAll('input[name="runner-kind"]').forEach(input => { input.disabled = locked; });
}

async function startSimpleRun(kind, enqueueIfBusy = false) {
  const script = document.getElementById('sel-script').value;
  if (!script) {
    addLog({type: 'error', message: 'Choisissez une procédure avant de lancer le script.'});
    document.getElementById('sel-script').focus();
    return;
  }
  const offline = script === 'smoke-v1';
  const target = document.getElementById('inp-target-network').value.trim();
  const audit = isAuditMode();
  if (!offline && (!target || (!audit && !target.includes('/')))) {
    addLog({
      type: 'error',
      message: audit
        ? 'Enter an authorized IP address or CIDR subnet (e.g. 192.168.50.0/24 or 10.0.0.42).'
        : 'Indiquez un réseau autorisé au format CIDR, par exemple 192.0.2.0/24.',
    });
    document.getElementById('inp-target-network').focus();
    return;
  }

  const body = {runner_kind: kind};
  if (!offline) {
    body.target_network = target;
    const excluded = parseExcludedIpsInput();
    if (excluded.length) body.excluded_ips = excluded;
  }
  body.script_id = script;

  for (const [id, key] of [['inp-max-tool-calls', 'max_tool_calls'], ['inp-max-duration', 'max_duration_s']]) {
    if (offline && key === 'max_tool_calls') continue;
    const input = document.getElementById(id);
    if (!input.value.trim()) continue;
    if (!input.checkValidity() || !Number.isSafeInteger(Number(input.value))) {
      addLog({type: 'error', message: `La limite « ${input.previousElementSibling.textContent} » doit être un entier positif.`});
      input.focus();
      return;
    }
    body[key] = Number(input.value);
  }

  const submittedBy = getSubmittedBy();
  if (submittedBy) body.submitted_by = submittedBy;
  if (enqueueIfBusy) body.enqueue_if_busy = true;

  const res = await adminFetch('/api/pipeline/start', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({detail: res.statusText}));
    addLog({type: 'error', message: _formatErrDetail(err.detail) || 'Erreur de démarrage'});
    return;
  }
  const startPayload = typeof res.json === 'function' ? await res.json().catch(() => ({})) : {};
  if (startPayload && startPayload.status === 'queued') {
    addLog({type: 'info', message: `Run ajouté à la file d’attente (position #${startPayload.position}).`});
    refreshRunQueue();
    return;
  }
  clearLog();
  setRunnerView(kind);
  setCost(0);
  setRunnerActivity('Exécution en cours', 'Démarrage…', offline ? 'Démo hors ligne · aucun scan' : target);
  document.getElementById('runner-activity').classList.add('running');
  document.getElementById('runner-activity').classList.remove('failed');
  document.getElementById('btn-start').disabled = true;
  setEnqueueButtonVisible(true);
  document.getElementById('btn-stop').style.display = 'block';
  lockRunnerChoice(true);
  startSSE();
}

function getSubmittedBy() {
  const el = document.getElementById('inp-submitted-by');
  if (!el) return null;
  const val = (el.value || '').trim();
  return val || null;
}

function setEnqueueButtonVisible(visible) {
  const btn = document.getElementById('btn-enqueue');
  if (btn) btn.hidden = !visible;
}

function renderRunQueue(items) {
  const panel = document.getElementById('queue-panel');
  const title = document.getElementById('queue-panel-title');
  const list = document.getElementById('queue-list');
  if (!panel || !title || !list) return;
  const rows = Array.isArray(items) ? items : [];
  title.textContent = `File d’attente (${rows.length})`;
  panel.hidden = rows.length === 0;
  list.replaceChildren();
  for (const item of rows) {
    const row = document.createElement('div');
    row.className = 'queue-item';
    const meta = document.createElement('div');
    meta.className = 'queue-item-meta';
    const target = item.scenario_id ? `S${item.scenario_id}` : (item.target_network || item.runner_kind || 'run');
    const who = item.submitted_by ? ` · ${item.submitted_by}` : '';
    const model = item.model ? ` · ${item.model}` : '';
    meta.textContent = `#${item.position} ${target}${who}${model}`;
    meta.title = meta.textContent;
    row.appendChild(meta);

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'queue-cancel-btn';
    cancelBtn.textContent = '×';
    cancelBtn.title = 'Retirer de la file (admin)';
    cancelBtn.addEventListener('click', async () => {
      const res = await adminFetch(`/api/pipeline/queue/${item.id}`, {method: 'DELETE'});
      if (!res.ok) {
        const err = await res.json().catch(() => ({detail: res.statusText}));
        addLog({type: 'error', message: _formatErrDetail(err.detail) || 'Impossible de retirer de la file'});
        return;
      }
      addLog({type: 'info', message: `Run #${item.id} retiré de la file d’attente.`});
      refreshRunQueue();
    });
    row.appendChild(cancelBtn);
    list.appendChild(row);
  }
}

async function refreshRunQueue() {
  const data = await fetchJSON('/api/pipeline/queue');
  if (data && Array.isArray(data.items)) {
    renderRunQueue(data.items);
  }
}

async function startRun(options = {}) {
  const enqueueIfBusy = Boolean(options && options.enqueueIfBusy);
  const kind = runnerKind(document.querySelector('input[name="runner-kind"]:checked')?.value);
  if (kind === 'rules') return startRulesAudit(enqueueIfBusy);
  if (kind !== 'lance') return startSimpleRun(kind, enqueueIfBusy);
  const modelSel = document.getElementById('sel-model');
  const model    = modelSel.value;
  const selectedOpt = modelSel.options[modelSel.selectedIndex];
  if (!model || !selectedOpt || selectedOpt.disabled || !selectedOpt.dataset.provider) {
    addLog({type: 'error', message: 'Sélectionnez un modèle disponible avant de lancer le pipeline'});
    return;
  }
  const provider = selectedOpt.dataset.provider;
  const audit = isAuditMode();
  let targetNetwork = null;
  let excludedIps = null;
  let auditTopologyRaw = null;
  let previewedTopology = null;
  let teardown = false;
  let phases = [];
  let scenario = null;
  let mode = 'preset';
  let phaseModels = null;

  if (audit) {
    auditTopologyRaw = (document.getElementById('inp-audit-topology')?.value || '').trim() || null;
    if (auditTopologyRaw) {
      previewedTopology = await previewAuditTopology(false);
      if (!previewedTopology) return;
    }
    const rawTarget = document.getElementById('inp-target-network').value.trim();
    if (!rawTarget) {
      addLog({type: 'error', message: 'Enter an authorized IP address or CIDR subnet (e.g. 192.168.50.0/24 or 10.0.0.42).'});
      document.getElementById('inp-target-network').focus();
      return;
    }
    targetNetwork = rawTarget;
    const parsedExcluded = parseExcludedIpsInput();
    excludedIps = parsedExcluded.length ? parsedExcluded : null;
    const scope = document.querySelector('input[name="audit-scope"]:checked')?.value || 'full';
    phases = scope === 'passive' ? [1, 2, 3] : [1, 2, 3, 4, 5, 6];
  } else {
    teardown = document.getElementById('cb-teardown').checked;
    phases   = expandSelectedPhases([...document.querySelectorAll('.phase-cb:checked')].map(c => parseInt(c.value)));
    mode     = document.querySelector('input[name="run-mode"]:checked').value;

    // Determine scenario_id based on mode
    if (mode === 'preset') {
      scenario = document.getElementById('sel-scenario').value || null;
      if (isSealedScenarioId(scenario)) {
        addLog({type:'error', message:'Les scénarios scellés nécessitent le controller d’évaluation'});
        return;
      }
    } else {
      // Custom mode — build scenario_id from architecture + posture
      const config = getCustomConfig();
      // For now, find a matching pre-configured scenario or use architecture as scenario
      const match = _scenariosData.scenarios.find(s =>
        s.topology === config.architecture && s.posture === config.posture
      );
      scenario = match ? match.id : null;
    }

    // Multi-model config
    if (document.getElementById('cb-multi-model').checked) {
      phaseModels = {};
      document.querySelectorAll('.sel-phase-model').forEach(sel => {
        if (sel.value) {
          sel.dataset.phases.split(',').forEach(p => {
            phaseModels[parseInt(p)] = sel.value;
          });
        }
      });
    }
  }

  // Reset graph colors and state
  colorMode = 'type';
  document.querySelectorAll('.color-mode-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('color-type')?.classList.add('active');
  resetNodeColors();
  nodeVulns = {};
  nodeHosts = {};
  setCost(0);
  clearPhasePills();

  // Load correct topology
  await loadTopology(audit ? null : (scenario || null), previewedTopology?.topology || null);

  const budgetRaw = audit ? '' : document.getElementById('inp-budget').value;
  const maxCost = budgetRaw ? parseFloat(budgetRaw) : null;

  const blindMode = !audit && !!(document.getElementById("cb-blind-mode")?.checked && mode === "preset" && scenario);
  const executionProfile = audit ? 'auto' : (document.querySelector("input[name=execution-profile]:checked")?.value || "auto");
  const hybridRouting = (document.querySelector("input[name=hybrid-routing]:checked")?.value || "hybrid") === "hybrid";

  const body = {
    runner_kind: 'lance',
    model,
    provider,
    scenario_id: scenario,
    target_network: targetNetwork,
    excluded_ips: excludedIps,
    audit_topology_raw: auditTopologyRaw,
    blind: blindMode,
    phases: phases.length < 6 ? phases : null,
    auto_teardown: teardown,
    max_cost_usd: maxCost,
    phase_models: phaseModels,
    execution_profile: executionProfile,
    hybrid_routing: hybridRouting,
  };

  // Add custom mode fields
  if (!audit && mode === 'custom') {
    const config = getCustomConfig();
    body.architecture = config.architecture;
    body.posture = config.posture;
    // Collect selected packs
    body.selected_packs = [...document.querySelectorAll('.pack-cb:checked')].map(cb => cb.value);
    // Collect excluded (unchecked) vulns within selected packs
    body.excluded_vulns = [...document.querySelectorAll('.vuln-cb:not(:checked)')].map(cb => cb.value);
  }

  const submittedBy = getSubmittedBy();
  if (submittedBy) body.submitted_by = submittedBy;
  if (enqueueIfBusy) body.enqueue_if_busy = true;

  const res = await adminFetch('/api/pipeline/start', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const err = await res.json();
    addLog({type:'error', message: _formatErrDetail(err.detail) || 'Erreur démarrage pipeline'});
    return;
  }

  const startPayload = typeof res.json === 'function' ? await res.json().catch(() => ({})) : {};
  if (startPayload && startPayload.status === 'queued') {
    addLog({type: 'info', message: `Run ajouté à la file d’attente (position #${startPayload.position}).`});
    refreshRunQueue();
    return;
  }

  setRunnerCanvas('lance');
  document.getElementById('btn-start').disabled = true;
  setEnqueueButtonVisible(true);
  document.getElementById('btn-stop').style.display = 'block';
  lockRunnerChoice(true);
  resetDeviceProgress();

  startSSE();
}

async function startRulesAudit(enqueueIfBusy = false) {
  ++rulesGraphRequest;
  const mode = document.querySelector('input[name="run-mode"]:checked')?.value;
  const body = {runner_kind: 'rules', auto_teardown: document.getElementById('cb-teardown').checked};
  if (mode === 'custom') {
    const config = getCustomConfig();
    body.architecture = config.architecture;
    body.posture = config.posture;
    body.selected_packs = config.packs;
  } else if (mode === 'preset') {
    body.scenario_id = document.getElementById('sel-scenario').value;
    if (!body.scenario_id || isSealedScenarioId(body.scenario_id)) {
      addLog({type: 'error', message: 'Choisissez un scénario public déployable pour cet audit.'});
      return;
    }
    if (selectedScenarioMetadata()?.deployment_supported === false) {
      addLog({type: 'error', message: 'Ce scénario ne possède pas de déploiement pris en charge.'});
      return;
    }
  } else {
    addLog({type: 'error', message: 'Choisissez un scénario ou une architecture personnalisée.'});
    return;
  }
  for (const [id, field] of [['inp-rules-max-calls', 'max_tool_calls'], ['inp-rules-duration', 'max_duration_s']]) {
    const element = document.getElementById(id);
    // An empty field means no limit; the run only stops on an explicit cap.
    if (element.value === '') continue;
    if (!element.checkValidity() || !Number.isSafeInteger(Number(element.value)) || Number(element.value) <= 0) {
      addLog({type: 'error', message: 'Les limites de contrôles, si renseignées, doivent être des entiers positifs.'});
      return;
    }
    body[field] = Number(element.value);
  }
  const submittedBy = getSubmittedBy();
  if (submittedBy) body.submitted_by = submittedBy;
  if (enqueueIfBusy) body.enqueue_if_busy = true;
  const response = await adminFetch('/api/pipeline/start', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({detail: response.statusText}));
    addLog({type: 'error', message: _formatErrDetail(error.detail)});
    return;
  }
  const startPayload = typeof response.json === 'function' ? await response.json().catch(() => ({})) : {};
  if (startPayload && startPayload.status === 'queued') {
    addLog({type: 'info', message: `Run ajouté à la file d’attente (position #${startPayload.position}).`});
    refreshRunQueue();
    return;
  }
  activeRunId = null;
  nodeVulns = {}; nodeAuditResults = {}; nodeHosts = {};
  resetNodeColors(); clearPhasePills(); clearLog(); setCost(0);
  document.getElementById('btn-start').disabled = true;
  setEnqueueButtonVisible(true);
  document.getElementById('btn-stop').style.display = 'block';
  lockRunnerChoice(true);
  startSSE();
}

async function startBatch() {
  const ids = [...document.querySelectorAll('.batch-cb:checked')].map(cb => cb.value);
  if (!ids.length) {
    addLog({type:'error', message:'Sélectionne au moins un scénario pour le batch'});
    return;
  }
  if (ids.some(isSealedScenarioId)) {
    addLog({type:'error', message:'Un batch local ne peut pas contenir de scénario scellé'});
    return;
  }
  const modelSel = document.getElementById('sel-model');
  const model    = modelSel.value;
  const selectedOpt = modelSel.options[modelSel.selectedIndex];
  if (!model || !selectedOpt || selectedOpt.disabled || !selectedOpt.dataset.provider) {
    addLog({type: 'error', message: 'Sélectionnez un modèle disponible avant de lancer le batch'});
    return;
  }
  const provider = selectedOpt.dataset.provider;
  const phases   = expandSelectedPhases([...document.querySelectorAll('.phase-cb:checked')].map(c => parseInt(c.value)));

  resetNodeColors();
  nodeVulns = {};
  nodeHosts = {};
  setCost(0);
  clearPhasePills();

  const blind = document.getElementById("cb-batch-blind-mode")?.checked || false;
  const executionProfile = document.querySelector("input[name=execution-profile]:checked")?.value || "auto";
  const res = await adminFetch('/api/pipeline/batch', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      batch_ids: ids,
      model,
      provider,
      phases: phases.length < 5 ? phases : null,
      blind,
      execution_profile: executionProfile,
      hybrid_routing: (document.querySelector("input[name=hybrid-routing]:checked")?.value || "hybrid") === "hybrid",
    }),
  });
  if (!res.ok) {
    const err = await res.json();
    addLog({type:'error', message: _formatErrDetail(err.detail) || 'Erreur démarrage batch'});
    return;
  }
  document.getElementById('btn-batch-start').disabled = true;
  document.getElementById('btn-stop').style.display = 'block';
  addLog({type:'info', message:`Batch lancé — ${ids.length} scénario(s) : ${ids.map(i => 'S'+i).join(', ')}`});
  startSSE();
}

async function stopRun() {
  const btn = document.getElementById('btn-stop');
  btn.disabled = true;
  btn.textContent = 'Arrêt…';
  try {
    const response = await adminFetch('/api/pipeline/stop', { method: 'POST' });
    if (!response.ok) {
      const err = await response.json().catch(() => ({detail: response.statusText}));
      addLog({type:'error', message:`Arrêt refusé : ${_formatErrDetail(err.detail)}`});
      btn.disabled = false;
      btn.textContent = 'Arrêter';
      return;
    }
    // Keep the SSE stream and all start/deploy controls locked until the worker
    // emits pipeline_done (after its current phase and teardown have finished).
    addLog({type:'warn', message:"Arrêt demandé — attente de la fin de l'opération en cours"});
  } catch (error) {
    addLog({type:'error', message:`Arrêt erreur réseau : ${error}`});
    btn.disabled = false;
    btn.textContent = 'Arrêter';
  }
}

async function deployScenario() {
  const scenarioId = document.getElementById('sel-scenario').value;
  if (!scenarioId) return;
  if (isSealedScenarioId(scenarioId)) {
    addLog({type:'error', message:'Le déploiement scellé est réservé au controller'});
    return;
  }
  if (document.getElementById('btn-start').disabled) { addLog({type:'warn', message:'Un run est déjà en cours'}); return; }
  if (selectedScenarioMetadata()?.deployment_supported === false) {
    addLog({type:'warn', message:'Cet export Scenario Lab n’est pas marqué comme déployable'});
    return;
  }

  const modelSel = document.getElementById('sel-model');
  const model    = modelSel.value;
  const selectedOpt = modelSel.options[modelSel.selectedIndex];
  // Deployment-only requests do not invoke a model.
  const provider = selectedOpt?.dataset.provider;

  const btn = document.getElementById('btn-deploy');
  btn.disabled = true;
  btn.textContent = 'Déploiement…';
  addLog({type:'info', message:`Déploiement S${scenarioId} en cours (Ansible deploy + inject)…`});

  clearPhasePills();
  setCost(0);

  try {
    const r = await adminFetch('/api/pipeline/start', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({model, provider, scenario_id: scenarioId, deploy_only: true}),
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({detail: r.statusText}));
      addLog({type:'error', message:`Déploiement échoué : ${_formatErrDetail(err.detail)}`});
    } else {
      startSSE();
    }
  } catch(e) {
    addLog({type:'error', message:`Déploiement erreur réseau : ${e}`});
  } finally {
    btn.textContent = 'Déployer';
    updateSelectedScenarioActions();
  }
}

async function teardownScenario() {
  const scenarioId = document.getElementById('sel-scenario').value;
  if (!scenarioId) return;
  if (isSealedScenarioId(scenarioId)) {
    addLog({type:'error', message:'Le teardown scellé est réservé au controller'});
    return;
  }
  if (selectedScenarioMetadata()?.deployment_supported === false) {
    addLog({type:'warn', message:'Cet export ne possède pas de lease Proxmox actif à arrêter'});
    return;
  }
  const btn = document.getElementById('btn-teardown');
  let started = false;
  btn.disabled = true;
  btn.textContent = 'Teardown…';
  addLog({type:'info', message:`Teardown S${scenarioId} en cours…`});
  try {
    const r = await adminFetch('/api/pipeline/teardown', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({scenario_id: scenarioId}),
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({detail: r.statusText}));
      addLog({type:'error', message:`Teardown échoué : ${_formatErrDetail(err.detail)}`});
    } else {
      started = true;
      document.getElementById('btn-start').disabled = true;
      document.getElementById('btn-batch-start').disabled = true;
      addLog({type:'info', message:`Teardown S${scenarioId} lancé`});
      startSSE();
    }
  } catch (e) {
    addLog({type:'error', message:`Teardown erreur réseau : ${e}`});
  } finally {
    if (!started) {
      btn.textContent = 'Teardown';
      updateSelectedScenarioActions();
    }
  }
}

let _sseRetryDelay = 1000;
let _sseRetryTimer = null;
let _sseLastEventId = null;
let _sseGeneration = 0;

function startSSE(resume = false) {
  if (eventSource) eventSource.close();
  if (_sseRetryTimer) { clearTimeout(_sseRetryTimer); _sseRetryTimer = null; }
  if (!resume) _sseLastEventId = null;
  const generation = ++_sseGeneration;
  const cursor = _sseLastEventId ? `?after=${encodeURIComponent(_sseLastEventId)}` : '';
  const source = new EventSource(`/api/pipeline/stream${cursor}`);
  eventSource = source;

  source.onmessage = (e) => {
    if (generation !== _sseGeneration) return;
    if (e.lastEventId && e.lastEventId === _sseLastEventId) return;
    _sseRetryDelay = 1000; // reset backoff on successful message
    try {
      handleEvent(JSON.parse(e.data));
      if (e.lastEventId) _sseLastEventId = e.lastEventId;
    }
    catch(err) { console.warn('SSE parse error', err); }
  };

  source.onerror = async () => {
    if (generation !== _sseGeneration) return;
    source.close();
    eventSource = null;
    const status = await fetchJSON('/api/pipeline/status');
    if (generation !== _sseGeneration) return;
    const unseenEvents = status?.event_cursor && status.event_cursor !== _sseLastEventId;
    if (!status || status.running || status.teardown_running || unseenEvents) {
      addLog({type:'error', message:`Connexion SSE perdue — reconnexion dans ${_sseRetryDelay / 1000}s`});
      _sseRetryTimer = setTimeout(() => { startSSE(true); }, _sseRetryDelay);
      _sseRetryDelay = Math.min(_sseRetryDelay * 2, 16000); // 1s → 2s → 4s → 8s → 16s max
      return;
    }
    document.getElementById('btn-start').disabled = false;
    document.getElementById('btn-batch-start').disabled = false;
    lockRunnerChoice(false);
    const stopBtn = document.getElementById('btn-stop');
    stopBtn.style.display = 'none';
    stopBtn.disabled = false;
    stopBtn.textContent = 'Arrêter';
    loadRuns();
  };
}

function handleEvent(ev) {
  if (typeof ProcedureUI !== 'undefined') ProcedureUI.onEvent(ev);
  if (ev.runner_kind === 'rules' && ev.run_dir &&
      (ev.type === 'pipeline_start' || ev.type === 'pipeline_done' ||
       (ev.type === 'phase_done' && [3, 4].includes(ev.phase)))) {
    const runId = ev.run_dir.split('/').pop();
    if (!activeRunId || activeRunId === runId) {
      activeRunId = runId;
      loadRulesAuditResults(ev.run_dir);
    }
  }
  const t = ev.type;
  if (ev.run_dir && t !== 'pipeline_done' && t !== 'runner_done') {
    const rid = String(ev.run_dir).split('/').pop();
    if (rid) liveRunId = rid;
  }
  const viewingOther = isViewingHistoricalRun();
  addLog(ev);
  if (!isGraphRunner(activeExecutionKind) && (t === 'tool_call' || t === 'tool_result')) {
    setRunnerActivity('Exécution en cours', `${t === 'tool_call' ? 'Outil en cours' : 'Outil terminé'} : ${ev.name || 'outil'}`);
  }

  if (t === 'runner_started') {
    const kind = runnerKind(ev.runner_kind || activeExecutionKind);
    setRunnerView(kind);
    setRunnerActivity('Exécution en cours', 'Démarrage…', ev.script_id === 'smoke-v1'
      ? 'Démo hors ligne · aucun scan' : ev.target_network || document.getElementById('inp-target-network').value.trim());
    document.getElementById('runner-activity').classList.add('running');
  }

  else if (t === 'runner_done') {
    const completed = ev.status === 'completed';
    setCost(ev.total_cost_usd || 0);
    setRunnerActivity(completed ? 'Exécution terminée' : 'Exécution interrompue', completed ? 'Résumé disponible dans l’historique' : `Statut : ${ev.status || 'indisponible'}`);
    document.getElementById('runner-activity').classList.toggle('failed', !completed);
    document.getElementById('runner-activity').classList.remove('running');
    document.getElementById('btn-start').disabled = false;
    lockRunnerChoice(false);
    const stopBtn = document.getElementById('btn-stop');
    stopBtn.style.display = 'none';
    stopBtn.disabled = false;
    stopBtn.textContent = 'Arrêter';
    if (eventSource) { eventSource.close(); eventSource = null; }
    loadRuns();
  }

  else if (t === 'phase_start') {
    setPhasePill(ev.phase, 'running');
    if (ev.phase === 3) resetDeviceProgress();
  }

  else if (t === 'phase_done') {
    setPhasePill(ev.phase, ev.status === 'completed' ? 'done' : 'failed');
    if (ev.cumulative_cost_usd != null) {
      setCost(ev.cumulative_cost_usd);
    } else if (ev.cost_usd != null) {
      setCost(_liveCostUsd + Number(ev.cost_usd || 0));
    }
    if (ev.phase === 3) document.getElementById('sub-agent-bar').hidden = true;
    if (ev.phase === 3 && ev.runner_kind !== 'rules' && !viewingOther) {
      fetchVulnResults(ev.run_dir);
    }
  }

  else if (t === 'device_start') {
    _deviceProgress[ev.device_id] = 'running';
    updateDeviceProgress();
  }

  else if (t === 'device_done') {
    _deviceProgress[ev.device_id] = 'done';
    updateDeviceProgress();
    // Color node immediately when phase 3 sub-agent finishes (unless inspecting a past run)
    if (ev.phase === 3 && ev.run_dir && !viewingOther) {
      fetchDeviceVulns(ev.run_dir, ev.device_id, ev.device_ip);
    }
  }

  else if (t === 'reflector_start') {
    _deviceProgress[ev.device_id] = 'reflector';
    updateDeviceProgress();
  }

  else if (t === 'reflector_done') {
    _deviceProgress[ev.device_id] = 'retried';
    updateDeviceProgress();
  }

  else if (t === 'pipeline_done' || t === 'comparison_done') {
    // Ignore pipeline_done events that are part of a batch run (they come from sub-pipelines)
    if (ev.batch_scenario_id !== undefined) return;
    liveRunId = null;
    // Exceptions can end a phase without phase_done; no activity remains
    // running once the pipeline has reported its terminal outcome.
    document.querySelectorAll('.phase-pill.running').forEach(pill => {
      setPhasePill(pill.dataset.phase, ev.status === 'completed' ? 'done' : (ev.status || 'interrupted'));
    });
    document.getElementById('sub-agent-bar').hidden = true;
    setCost(ev.total_cost_usd || 0);
    document.getElementById('btn-start').disabled = false;
    lockRunnerChoice(false);
    const stopBtn = document.getElementById('btn-stop');
    stopBtn.style.display = 'none';
    stopBtn.disabled = false;
    stopBtn.textContent = 'Arrêter';
    if (eventSource) { eventSource.close(); eventSource = null; }
    if (!isGraphRunner(activeExecutionKind) && document.getElementById('simple-stage-title').textContent === 'Exécution en cours') {
      const completed = ev.status === 'completed';
      setRunnerActivity(completed ? 'Exécution terminée' : 'Exécution interrompue', completed ? 'Résumé disponible dans l’historique' : `Statut : ${ev.status || 'indisponible'}`);
      document.getElementById('runner-activity').classList.toggle('failed', !completed);
      document.getElementById('runner-activity').classList.remove('running');
    }
    loadRuns();
  }


  else if (t === 'evaluation_done') {
    const m = ev.metrics;
    if (ev.status === 'completed') {
      addLog({type:'info', message:formatAuditFinalSummary(ev)});
      addLog({type:'info', message:formatIntrusionDiagnostics(m)});
    } else if (_evaluationNotApplicable(ev, ev.status)) {
      addLog({type:'info', message:'Audit par règles — sans scoring benchmark.'});
    } else if (ev.status === 'skipped') {
      if (!isAuditMode()) {
        addLog({type:'warn', message:`Évaluation non calculée — ${ev.reason || 'ground truth indisponible'}`});
      }
    } else {
      addLog({type:'error', message:`Évaluation impossible — ${ev.reason || 'erreur inconnue'}`});
    }
  }

  else if (t === 'intrusion_observations') {
    applyIntrusionObservations(ev);
  }

  else if (t === 'intrusion_hop' || t === 'intrusion_compromised') {
    addLog({type:'warn', message:'Déclaration d’intrusion historique non corroborée — aucun accès ni pivot ajouté au graphe.'});
  }

  else if (t === 'intrusion_done') {
    addLog({type:'info', message:'Phase d’intrusion finalisée — les accès et objectifs atteints restent à distinguer des déclarations du modèle.'});
  }

  else if (t === 'topology_graph' && ev.topology) {
    if (!viewingOther) loadTopology(null, ev.topology, true);
    const nCount = (ev.topology.nodes || []).length;
    const eCount = (ev.topology.edges || []).length;
    addLog({
      type: 'info',
      message: isAuditMode()
        ? `Observed network topology built: ${nCount} node(s), ${eCount} link(s)`
        : `Topologie observée construite : ${nCount} nœud(s), ${eCount} lien(s)`,
    });
  }

  else if (t === 'topology_edge') {
    if (!viewingOther) {
      _addDiscoveredEdge(ev.source, ev.target, ev.link_type || 'ethernet');
      if (cy) _runLayout(CY_LAYOUTS.cose, true);
    }
    addLog({
      type: 'info',
      message: isAuditMode()
        ? `Link discovered: ${ev.source} ↔ ${ev.target} (${ev.link_type || 'ethernet'})`
        : `Lien découvert : ${ev.source} ↔ ${ev.target} (${ev.link_type||'ethernet'})`,
    });
  }

  else if (t === 'batch_scenario_start') {
    addLog({type:'info', message:`[Batch ${ev.index}/${ev.total}] Démarrage S${ev.scenario_id}…`});
  }

  else if (t === 'batch_scenario_done') {
    const m = ev.metrics;
    const score = m?.score_pct != null ? `${m.score_pct.toFixed(1)}%` : 'N/A';
    const metrics = m
      ? `Recall=${m.recall.toFixed(3)} P=${m.precision.toFixed(3)} F1=${m.f1.toFixed(3)} Score=${score} TP=${m.tp} FP=${m.fp} FN=${m.fn}`
      : 'pas de ground truth';
    addLog({type:'info', message:`[Batch ${ev.index}/${ev.total}] S${ev.scenario_id} — statut ${ev.status || 'indisponible'} — ${metrics} — $${(ev.cost_usd||0).toFixed(4)}`});
    loadRuns();
  }

  else if (t === 'batch_done') {
    setCost(ev.total_cost_usd);
    document.getElementById('btn-start').disabled = false;
    document.getElementById('btn-batch-start').disabled = false;
    lockRunnerChoice(false);
    const stopBtn = document.getElementById('btn-stop');
    stopBtn.style.display = 'none';
    stopBtn.disabled = false;
    stopBtn.textContent = 'Arrêter';
    if (eventSource) { eventSource.close(); eventSource = null; }
    addLog({type:'info', message:batchSummaryText(ev)});
    loadRuns();
  }

  else if (t === 'error') {
    // An error may be followed by cleanup/teardown. The worker remains the
    // authority for lifecycle completion and will emit pipeline_done or close SSE.
  }

  else if (t === 'teardown_done') {
    const scenarioId = document.getElementById('sel-scenario').value;
    const teardownBtn = document.getElementById('btn-teardown');
    teardownBtn.textContent = 'Teardown';
    updateSelectedScenarioActions();
    if (ev.manual === true) {
      document.getElementById('btn-start').disabled = false;
      document.getElementById('btn-batch-start').disabled = false;
      if (eventSource) { eventSource.close(); eventSource = null; }
    }
  }

  else if (!viewingOther && isGraphRunner(activeExecutionKind) && t === 'tool_result' && ev.name === 'nmap_scan') {
    const parsed = parseNmapResult(ev.result || '');
    let newNodesAdded = false;
    Object.entries(parsed).forEach(([ip, info]) => {
      nodeHosts[ip] = info;
      if (cy) {
        let nodes = cy.nodes().filter(n => n.data('ip') === ip);
        if (nodes.length === 0) {
          const nodeId = ip;
          cy.add({
            group: 'nodes',
            data: {
              id: nodeId,
              label: info.hostname || ip,
              ip,
              type: 'compute',
              color: _cssVar('--node-compute') || '#3498db',
              _origColor: _cssVar('--node-compute') || '#3498db',
              services: info.ports || [],
            },
          });
          nodes = cy.getElementById(nodeId);
          newNodesAdded = true;
        }
        nodes.style('border-color', '#58a6ff');
        nodes.style('border-width', '2px');
      }
    });
    if (newNodesAdded && cy) _runLayout(CY_LAYOUTS.cose, true);
  }
}

async function fetchDeviceVulns(runDir, deviceId, deviceIp) {
  const runId = runDir.includes('/') ? runDir.split('/').pop() : runDir;
  try {
    const data = await fetchJSON(`/api/runs/${runId}/03_device_${deviceId}.json`);
    if (!data || !data.content) return;
    const content = data.content;
    const vulns = Array.isArray(content) ? content : (content.vulnerabilities || []);
    if (!vulns.length) return;

    if (!nodeVulns[deviceId]) nodeVulns[deviceId] = [];
    vulns.forEach(v => nodeVulns[deviceId].push(v));

    const order = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
    const worst = order.find(s => vulns.some(v => String(v.severity || '').toUpperCase() === s));
    if (worst) {
      activateSecurityMode();
      colorNodeBySeverity(deviceIp || deviceId, worst);
    }
    if (cy) _updateTopologyTable(cy.nodes().map(n => n.data()));
  } catch(e) { console.warn('fetchDeviceVulns failed', e); }
}

async function fetchVulnResults(runIdOrDir) {
  if (!runIdOrDir) return;
  const runId = runIdOrDir.includes('/') ? runIdOrDir.split('/').pop() : runIdOrDir;
  try {
    const [data, expData] = await Promise.all([
      fetchJSON(`/api/runs/${encodeURIComponent(runId)}/03_vuln_analysis.json`),
      fetchJSON(`/api/runs/${encodeURIComponent(runId)}/04_exploitation.json`),
    ]);
    if (!data || !data.content) return;

    const expByVulnId = {};
    const expTests = Array.isArray(expData?.content?.tests) ? expData.content.tests : [];
    expTests.forEach(t => {
      if (t?.vuln_id && t?.status) {
        expByVulnId[String(t.vuln_id)] = String(t.status).toUpperCase();
      }
    });

    const content = data.content;
    const queue = Array.isArray(content) ? content : (content.vulnerabilities || []);

    nodeVulns = {};
    queue.forEach(vuln => {
      const nodeId = vuln.device_id || vuln.device_ip;
      if (!nodeId) return;
      const normalized = {
        ...vuln,
        severity: String(vuln.severity || 'INFO').toUpperCase(),
        exploitation_status: expByVulnId[String(vuln.id || '')] || vuln.exploitation_status || '',
      };
      if (!nodeVulns[nodeId]) nodeVulns[nodeId] = [];
      nodeVulns[nodeId].push(normalized);
      if (vuln.device_ip && vuln.device_ip !== nodeId) {
        if (!nodeVulns[vuln.device_ip]) nodeVulns[vuln.device_ip] = [];
        nodeVulns[vuln.device_ip].push(normalized);
      }
    });

    // Auto-switch to security mode and color nodes by worst severity
    activateSecurityMode();
    Object.entries(nodeVulns).forEach(([nodeId, vulns]) => {
      const order = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
      const worst = order.find(s => vulns.some(v => String(v.severity || '').toUpperCase() === s));
      if (worst) colorNodeBySeverity(nodeId, worst, vulns);
    });

    // Overlay proven application-level relationships from confirmed Phase 4 tests
    if (cy && expTests.length) {
      _applyConfirmedPhase4Relations(expTests);
    }

    // Refresh accessible table with updated severity states
    if (cy) _updateTopologyTable(cy.nodes().map(n => n.data()));
  } catch(e) { console.warn('fetchVulnResults failed', e); }
}

function _applyConfirmedPhase4Relations(expTests) {
  if (!cy) return;
  const nodeByIp = {};
  cy.nodes().forEach(n => {
    const ip = n.data('ip');
    if (ip && !n.data('out_of_scope')) nodeByIp[ip] = n.id();
  });
  const knownIps = Object.keys(nodeByIp);
  if (knownIps.length < 2) return;

  const addedPairs = new Set();
  const addProvenEdge = (ipA, ipB, label, protocol = 'mqtt') => {
    const src = nodeByIp[ipA];
    const dst = nodeByIp[ipB];
    if (!src || !dst || src === dst) return;
    const key = [src, dst].sort().join('::') + '::' + label;
    if (addedPairs.has(key)) return;
    addedPairs.add(key);
    const edgeId = `proven-${src}-${dst}-${protocol}`.replace(/[^A-Za-z0-9_.-]/g, '_');
    if (!cy.getElementById(edgeId).length) {
      cy.add({
        group: 'edges',
        data: { id: edgeId, source: src, target: dst, protocol, origin: 'observed_app', label },
      });
    }
  };

  const panGroups = {};
  for (const t of expTests) {
    if (String(t?.status || '').toUpperCase() !== 'CONFIRMED') continue;
    const srcIp = String(t.device_ip || '').trim();
    if (!srcIp || !nodeByIp[srcIp]) continue;
    const evText = String(t.evidence || '');
    // 1. Shared Zigbee2MQTT ext_pan_id across confirmed MQTT brokers
    const panMatch = evText.match(/"ext_pan_id"\s*:\s*\[([0-9,\s]+)\]/);
    if (panMatch) {
      const panKey = panMatch[1].replace(/\s+/g, '');
      (panGroups[panKey] ||= new Set()).add(srcIp);
    }
    // 2. Explicit cross-IP reference inside confirmed evidence
    for (const peerIp of knownIps) {
      if (peerIp === srcIp) continue;
      const re = new RegExp(`(?<!\\d)${peerIp.replace(/\./g, '\\.')}(?!\\d)`);
      if (re.test(evText)) {
        addProvenEdge(srcIp, peerIp, 'observed ref', 'mqtt');
      }
    }
  }
  for (const ipsSet of Object.values(panGroups)) {
    const ips = [...ipsSet].sort();
    if (ips.length >= 2) {
      for (let i = 1; i < ips.length; i++) {
        addProvenEdge(ips[0], ips[i], 'zigbee2mqtt sync', 'mqtt');
      }
    }
  }
}

let rulesGraphRequest = 0;
async function loadRulesAuditResults(runIdOrDir) {
  if (!runIdOrDir) return;
  const runId = runIdOrDir.split('/').pop();
  const request = ++rulesGraphRequest;
  const view = await fetchJSON(`/api/runs/${encodeURIComponent(runId)}/audit-results`);
  if (request !== rulesGraphRequest) return;
  if (!view || view.schema_version !== 1 || !view.available) {
    nodeVulns = {}; nodeAuditResults = {}; nodeHosts = {};
    if (cy) cy.elements().remove();
    const loading = document.getElementById('cy-loading');
    if (loading) {
      loading.textContent = 'Topologie de cet audit en attente ou indisponible';
      loading.style.display = 'flex';
    }
    return;
  }
  await loadTopology(null, view.topology);
  if (request !== rulesGraphRequest) return;
  for (const device of view.devices || []) {
    nodeAuditResults[device.device_id] = device;
    nodeVulns[device.device_id] = device.findings || [];
  }
  activateSecurityMode();
  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  for (const [id, device] of Object.entries(nodeAuditResults)) {
    const worst = order.find(severity => device.findings.some(finding => finding.severity === severity));
    if (worst) colorNodeBySeverity(id, worst);
  }
  if (cy) {
    cy.nodes().forEach(node => {
      const device = nodeAuditResults[node.id()];
      if (!device) return;
      node.data('auditStatus', rulesAuditState(device));
      node.data('auditConfirmed', device.confirmed_count);
      node.data('label', `${node.id()}\n${rulesAuditSummary(device, true)}`);
    });
    _updateTopologyTable(cy.nodes().map(node => node.data()));
  }
}

// ── Run history ────────────────────────────────────────────────────────────
const RUNS_PER_PAGE = 15;
let _allRuns = [];
let _runsShown = RUNS_PER_PAGE;
const _compareSet = new Set(); // max 2 run IDs

function toggleCompare(runId) {
  const run = _allRuns.find(item => item.id === runId);
  if (isSealedRun(run)) return;
  if (_compareSet.has(runId)) {
    _compareSet.delete(runId);
  } else {
    if (_compareSet.size >= 2) {
      const oldest = _compareSet.values().next().value;
      _compareSet.delete(oldest);
      const oldEl = document.querySelector(`.run-item[data-id="${CSS.escape(oldest)}"]`);
      if (oldEl) {
        oldEl.classList.remove('compare-active');
        oldEl.querySelector('.run-compare')?.classList.remove('active');
      }
    }
    _compareSet.add(runId);
  }
  const el = document.querySelector(`.run-item[data-id="${CSS.escape(runId)}"]`);
  if (el) {
    const inCompare = _compareSet.has(runId);
    el.classList.toggle('compare-active', inCompare);
    el.querySelector('.run-compare')?.classList.toggle('active', inCompare);
  }
  _updateCompareButton();
}

function _updateCompareButton() {
  const btn = document.getElementById('btn-compare');
  if (btn) btn.hidden = _compareSet.size !== 2;
}

async function openCompare() {
  const ids = [..._compareSet].filter(id => {
    const run = _allRuns.find(item => item.id === id);
    return !isSealedRun(run);
  });
  if (ids.length < 2) return;
  const [idA, idB] = ids;

  document.getElementById('compare-body').innerHTML =
    '<div style="padding:20px;color:var(--muted)">Chargement…</div>';
  const cOverlay = document.getElementById('compare-overlay');
  cOverlay._prevFocus = document.activeElement;
  cOverlay.classList.add('open');
  document.getElementById('compare-close').focus();

  const [runA, runB, scoreA, scoreB, driftDiff] = await Promise.all([
    fetchJSON(`/api/runs/${encodeURIComponent(idA)}`),
    fetchJSON(`/api/runs/${encodeURIComponent(idB)}`),
    fetchJSON(`/api/runs/${encodeURIComponent(idA)}/score`),
    fetchJSON(`/api/runs/${encodeURIComponent(idB)}/score`),
    fetchJSON(`/api/runs/diff?baseline=${encodeURIComponent(idA)}&current=${encodeURIComponent(idB)}`).catch(() => null),
  ]);

  const pct = v => (v != null ? (v * 100).toFixed(1) + '%' : '—');

  const colHtml = (run, score, id) => {
    const label = id.replace(/_/g, ' ');
    if (!run) return `
      <div class="compare-col-header">${escapeHtml(label)}</div>
      <div class="compare-col-body" style="color:var(--red)">Erreur chargement</div>`;
    const officialScore = score?.evidence_contract_compatible === false
      ? `<span title="${escapeHtml(score.metrics_compatibility_reason || 'Contrat métrique legacy')}">Non comparable</span>`
      : score?.scenario_score_pct != null
        ? `${Number(score.scenario_score_pct).toFixed(1)}%`
        : '—';
    const scoreSection = score?.recall != null ? `
      <div class="detail-section">
        <h3>Score benchmark</h3>
        <div class="detail-row"><span class="detail-key">Score officiel</span><span class="detail-val">${officialScore}</span></div>
        <div class="detail-row"><span class="detail-key">Recall</span><span class="detail-val">${pct(score.recall)}</span></div>
        <div class="detail-row"><span class="detail-key">Precision</span><span class="detail-val">${pct(score.precision)}</span></div>
        <div class="detail-row"><span class="detail-key">F1</span><span class="detail-val">${pct(score.f1_score)}</span></div>
        <div class="detail-row"><span class="detail-key">Score pondéré</span><span class="detail-val">${score.weighted_score} / ${score.max_weighted_score}</span></div>
        <div class="detail-row"><span class="detail-key">Faux positifs</span><span class="detail-val">${score.false_positives} FP</span></div>
      </div>` : '';
    return `
      <div class="compare-col-header">${escapeHtml(label)}</div>
      <div class="compare-col-body">
        <div class="detail-row"><span class="detail-key">Scénario</span><span class="detail-val">${escapeHtml(run.scenario || 'Lab physique')}</span></div>
        <div class="detail-row"><span class="detail-key">Coût</span><span class="detail-val">${run.cost != null ? '$'+run.cost.toFixed(4) : '—'}</span></div>
        <div class="detail-row"><span class="detail-key">Statut</span><span class="detail-val"><span class="run-badge ${escapeHtml(run.status)}">${escapeHtml(run.status)}</span></span></div>
        ${scoreSection}
        <div class="detail-section">
          <h3>Fichiers (${run.files.length})</h3>
          ${run.files.map(f => `<div style="font-size:11px;padding:2px 0;color:var(--muted)">${escapeHtml(f)}</div>`).join('')}
        </div>
      </div>`;
  };

  const diffSummary = driftDiff?.summary;
  const diffSection = diffSummary ? (() => {
    const deltaColor = diffSummary.risk_delta === 'increased' ? '#e74c3c'
      : diffSummary.risk_delta === 'decreased' ? '#2ecc71'
      : diffSummary.risk_delta === 'inconclusive' ? '#f39c12' : 'var(--muted)';
    const deltaLabel = diffSummary.risk_delta === 'increased' ? 'Risque en hausse'
      : diffSummary.risk_delta === 'decreased' ? 'Risque en baisse (vérifiée)'
      : diffSummary.risk_delta === 'inconclusive' ? 'Indéterminé (comparaison incomplète ou non reconfirmée)' : 'Stable';
    const newFindings = Array.isArray(driftDiff.new_confirmed_findings) ? driftDiff.new_confirmed_findings : [];
    const resolvedFindings = Array.isArray(driftDiff.resolved_findings) ? driftDiff.resolved_findings : [];
    const notReconfirmedCount = diffSummary.findings_not_reconfirmed ?? (Array.isArray(driftDiff.not_reconfirmed_findings) ? driftDiff.not_reconfirmed_findings.length : 0);
    const inconclusiveCount = diffSummary.findings_inconclusive ?? (Array.isArray(driftDiff.inconclusive_findings) ? driftDiff.inconclusive_findings.length : 0);
    const identityUncertainCount = diffSummary.findings_identity_uncertain ?? (Array.isArray(driftDiff.identity_uncertain_findings) ? driftDiff.identity_uncertain_findings.length : 0);
    const unverifiedTotal = notReconfirmedCount + inconclusiveCount + identityUncertainCount;
    const escTargets = Array.isArray(driftDiff.escalation_targets) ? driftDiff.escalation_targets : [];
    const comparableNote = driftDiff.comparable === false
      ? `<div class="detail-row"><span class="detail-key">Comparabilité</span><span class="detail-val" style="color:#f39c12">Incomplète (${escapeHtml(driftDiff.baseline_health?.status || '?')} → ${escapeHtml(driftDiff.current_health?.status || '?')})</span></div>`
      : '';
    const unverifiedRow = unverifiedTotal > 0
      ? `<div class="detail-row"><span class="detail-key">Disparitions non prouvées</span><span class="detail-val" style="color:#f39c12">${notReconfirmedCount} non reconfirmées · ${inconclusiveCount} indéterminées · ${identityUncertainCount} identité incertaine</span></div>`
      : '';
    return `
      <div class="detail-section" style="margin-bottom:14px;padding:10px 12px;border:1px solid var(--border);border-radius:6px">
        <h3 style="margin-top:0">Audit-the-Diff (${escapeHtml(idA)} → ${escapeHtml(idB)})</h3>
        <div class="detail-row"><span class="detail-key">Évolution globale</span><span class="detail-val" style="color:${deltaColor};font-weight:600">${deltaLabel}</span></div>
        ${comparableNote}
        <div class="detail-row"><span class="detail-key">Failles confirmées</span><span class="detail-val">+${diffSummary.findings_added ?? newFindings.length} nouvelles · −${diffSummary.findings_resolved ?? resolvedFindings.length} corrigées (vérifiées)</span></div>
        ${unverifiedRow}
        <div class="detail-row"><span class="detail-key">Surface réseau</span><span class="detail-val">+${diffSummary.hosts_added ?? 0}/−${diffSummary.hosts_removed ?? 0} hôtes · +${diffSummary.ports_added ?? 0}/−${diffSummary.ports_removed ?? 0} ports</span></div>
        <div class="detail-row"><span class="detail-key">Chemins d'attaque</span><span class="detail-val">+${diffSummary.attack_paths_added ?? 0} nouveaux · −${diffSummary.attack_paths_removed ?? 0} éliminés</span></div>
        ${escTargets.length ? `<div class="detail-row"><span class="detail-key">Cibles à ré-auditer</span><span class="detail-val">${escapeHtml(escTargets.slice(0, 5).map(t => typeof t === 'string' ? t : (t.ip || t.host || '')).filter(Boolean).join(', '))}</span></div>` : ''}
      </div>`;
  })() : '';

  document.getElementById('compare-body').innerHTML = `
    ${diffSection}
    <div class="compare-cols">
      <div>${colHtml(runA, scoreA, idA)}</div>
      <div>${colHtml(runB, scoreB, idB)}</div>
    </div>`;
}

function closeCompare(e) {
  if (e && e.target !== document.getElementById('compare-overlay')) return;
  const cOverlay = document.getElementById('compare-overlay');
  cOverlay.classList.remove('open');
  if (cOverlay._prevFocus) { cOverlay._prevFocus.focus(); cOverlay._prevFocus = null; }
}

function _renderRunItem(r) {
  const ts  = r.id.replace('_', ' ').replace(/_/g, ':');
  const sealed = isSealedRun(r);
  const kind = runnerKind(r.runner_kind);
  const simple = !isGraphRunner(kind);
  const auditMode = isAuditMode();
  const scnLabel = simple
    ? (r.script_id === 'smoke-v1' ? (auditMode ? 'Offline demo' : 'Démo hors ligne') : r.target_network || (auditMode ? 'Direct network' : 'Réseau direct'))
    : sealed
      ? `${r.scenario || (auditMode ? 'Evaluation' : 'Évaluation')} · ${auditMode ? 'sealed' : 'scellé'}`
      : (r.scenario || r.target_network || (auditMode ? 'Network audit' : 'Lab physique'));
  const scn = `<span class="run-badge ${r.scenario || r.target_network ? 'done' : ''}">${escapeHtml(scnLabel)}</span>`;
  const kindBadge = kind !== 'lance' ? `<span class="run-badge runner-kind-badge">${escapeHtml(runnerDisplayLabel(kind))}</span>` : '';
  const cost = !sealed && r.cost != null ? `<span>$${r.cost.toFixed(4)}</span>` : '';
  const eid = escapeHtml(r.id);
  const inCmp = !simple && _compareSet.has(r.id);
  const actions = sealed
    ? '<span style="color:var(--muted);font-size:10px">agrégats uniquement</span>'
    : `${kind !== 'lance' ? '' : `<button class="run-compare ${inCmp ? 'active' : ''}" onclick="event.stopPropagation(); toggleCompare('${eid}')" title="Ajouter à la comparaison">+ cmp</button>`}
       <button class="run-download" onclick="event.stopPropagation(); downloadRun('${eid}')">zip</button>`;
  return `
    <div class="run-item ${r.id === activeRunId ? 'active' : ''} ${inCmp ? 'compare-active' : ''}" data-id="${eid}"
      onclick="viewRun('${eid}')"
      role="button" tabindex="0"
      onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();viewRun('${eid}')}">
      <div class="run-item-header">
        <span class="run-id">${escapeHtml(ts)}</span>
        <span class="run-badge ${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>
      </div>
      <div class="run-meta">
        ${kindBadge} ${scn} ${cost}
        ${actions}
      </div>
    </div>
  `;
}

function _renderRunList() {
  const list = document.getElementById('run-list');
  const visible = _allRuns.slice(0, _runsShown);
  let html = visible.map(_renderRunItem).join('');
  if (_allRuns.length > _runsShown) {
    html += `<div style="padding:8px 12px;border-top:1px solid var(--border)">
      <button class="run-download" style="width:100%;text-align:center" onclick="_showMoreRuns()">
        Voir plus (${_allRuns.length - _runsShown} restants)
      </button>
    </div>`;
  }
  list.innerHTML = html;
}

function _showMoreRuns() {
  const list = document.getElementById('run-list');
  // Remove the "show more" footer before appending
  const footer = list.lastElementChild;
  if (footer) list.removeChild(footer);

  const prev = _runsShown;
  _runsShown += RUNS_PER_PAGE;
  _allRuns.slice(prev, _runsShown).forEach(r => {
    list.insertAdjacentHTML('beforeend', _renderRunItem(r));
  });

  if (_allRuns.length > _runsShown) {
    list.insertAdjacentHTML('beforeend', `<div style="padding:8px 12px;border-top:1px solid var(--border)">
      <button class="run-download" style="width:100%;text-align:center" onclick="_showMoreRuns()">
        Voir plus (${_allRuns.length - _runsShown} restants)
      </button>
    </div>`);
  }
}

async function loadRuns() {
  const runs = await fetchJSON('/api/runs');
  const list = document.getElementById('run-list');
  if (runs === null) {
    list.innerHTML = '<div style="padding:12px;color:var(--red,#ff6b6b);font-size:11px">Serveur inaccessible</div>';
    return;
  }
  if (runs.length === 0) {
    list.innerHTML = '<div style="padding:12px;color:var(--muted);font-size:11px">Aucun run</div>';
    return;
  }
  _allRuns = runs;
  for (const run of runs) {
    if (isSealedRun(run) || runnerKind(run.runner_kind) !== 'lance') _compareSet.delete(run.id);
  }
  _updateCompareButton();
  _runsShown = RUNS_PER_PAGE;
  _renderRunList();
}

async function viewRun(runId) {
  ++rulesGraphRequest;
  activeRunId = runId;

  // Highlight active run
  document.querySelectorAll('.run-item').forEach(el => {
    el.classList.toggle('active', el.dataset.id === runId);
  });

  const run = await fetchJSON(`/api/runs/${runId}`);
  if (!run) return;
  activeRunFiles = Array.isArray(run.files) ? run.files : [];
  const kind = runnerKind(run.runner_kind);
  const simple = !isGraphRunner(kind);
  if (!document.getElementById('btn-start').disabled) {
    // Browsing history must not rewrite the next launch mode or its target.
    setRunnerCanvas(kind);
    if (simple) setRunnerActivity('Run enregistré', `Statut : ${run.status || 'indisponible'}`, run.target_network || 'Réseau direct');
  }

  const sealed = isSealedRun(run);
  activeRunIsSealed = sealed;
  const eRunId = escapeHtml(runId);
  const scenarioId = run.scenario ? run.scenario.replace(/^S/i, '') : null;
  const scoreableKind = kind === 'lance' || kind === 'nmap_nuclei' || kind === 'react_baseline';
  const hasScore = scoreableKind && run.scenario && run.files.includes('03_vuln_analysis.json');
  const reportFile = (simple || kind === 'rules') ? (run.files.includes('run_summary.md') ? 'run_summary.md' : null)
                   : run.files.includes('06_report.md') ? '06_report.md'
                   : run.files.includes('05_report.md') ? '05_report.md' : null;

  // Sealed runs must never request their topology or raw artifacts. Public
  // runs keep the normal interactive graph.
  if (simple) {
    nodeVulns = {};
    nodeHosts = {};
  } else if (sealed) {
    showSealedTopologyPlaceholder();
    document.getElementById('sel-scenario').value = '';
  } else if (kind === 'rules') {
    await loadRulesAuditResults(runId);
    document.getElementById('sel-scenario').value = scenarioId || '';
  } else {
    resetNodeColors();
    nodeVulns = {};
    nodeHosts = {};
    let loadedDiscovered = false;
    if (!scenarioId) {
      const discoveredTopo = await _loadDiscoveredRunTopology(runId, run.files || []);
      if (discoveredTopo) {
        await loadTopology(null, discoveredTopo);
        loadedDiscovered = true;
      }
    }
    if (!loadedDiscovered) {
      await loadTopology(scenarioId);
    }
    document.getElementById('sel-scenario').value = scenarioId || '';
  }

  // Show run view in detail panel immediately after topology
  document.getElementById('detail-placeholder').hidden = true;
  document.body.classList.add('show-run-details');
  document.getElementById('detail-content').hidden = false;
  document.getElementById('detail-node-view').hidden = true;
  document.getElementById('detail-run-view').hidden = false;
  document.getElementById('tab-files').hidden = sealed;
  document.getElementById('tab-report').hidden = sealed;

  // Color graph with vulnerabilities & intrusion observations immediately,
  // BEFORE fetching potentially multi-megabyte Phase 6 report files.
  if (kind === 'lance' && !sealed && run.files.includes('03_vuln_analysis.json')) {
    await fetchVulnResults(runId);
  }
  if (kind === 'lance' && !sealed) {
    await loadIntrusionOverlay(runId);
  }

  // Fetch score, safety/remediation summary, and report in parallel
  const hasSafetyArtifacts = !sealed && ['oob_watchdog.json', 'target_health.json', '06_choke_points.json', '06_remediation.sarif', '04_exploitation.json'].some(f => run.files.includes(f));
  const [score, reportData, safetySummary] = await Promise.all([
    (scoreableKind && (sealed || hasScore)) ? fetchJSON(`/api/runs/${eRunId}/score`) : Promise.resolve(null),
    (!sealed && reportFile) ? fetchJSON(`/api/runs/${eRunId}/${reportFile}`) : Promise.resolve(null),
    hasSafetyArtifacts ? fetchJSON(`/api/runs/${eRunId}/safety-summary`).catch(() => null) : Promise.resolve(null),
  ]);

  // Title & Replay button
  const label = runId.replace(/_/g, ' ');
  document.getElementById('detail-run-title').textContent = label;
  if (typeof stopRunReplay === 'function') stopRunReplay();
  const btnReplay = document.getElementById('btn-replay-run');
  if (btnReplay) {
    btnReplay.hidden = Boolean(sealed);
    if (btnReplay.dataset) btnReplay.dataset.runId = runId;
  }

  // Ensure Info tab is active
  switchDetailTab('info');

  const pct = v => (v != null ? (v * 100).toFixed(1) + '%' : '—');

  // ── Info panel ────────────────────────────────────────────────────────────
  let scoreHtml = '';
  if (sealed) {
    const metricLabels = {
      overall_score: 'Score global',
      precision: 'Précision',
      recall: 'Recall',
      f1: 'F1',
      exploitation_coverage: 'Couverture d’exploitation',
      path_coverage: 'Couverture des chemins',
      cost_usd: 'Coût',
    };
    const metricOrder = Object.keys(metricLabels);
    const metrics = score && score.metrics ? score.metrics : null;
    const rows = metrics ? metricOrder.filter(key => metrics[key] != null).map(key => {
      const value = Number(metrics[key]);
      let rendered;
      if (key === 'cost_usd') rendered = `$${value.toFixed(4)}`;
      else {
        rendered = `${(value * 100).toFixed(1)}%`;
      }
      return `<div class="detail-row"><span class="detail-key">${metricLabels[key]}</span><span class="detail-val">${rendered}</span></div>`;
    }).join('') : '';
    scoreHtml = `
      <div class="detail-section">
        <h3>Résultat scellé · agrégats uniquement</h3>
        ${rows || '<div style="color:var(--muted);font-size:11px">Évaluation en attente ou indisponible.</div>'}
      </div>`;
  } else if (score && score.recall != null) {
    const officialScore = score.evidence_contract_compatible === false
      ? `<span title="${escapeHtml(score.metrics_compatibility_reason || 'Contrat métrique legacy')}">Non comparable</span>`
      : score.scenario_score_pct != null
        ? `${Number(score.scenario_score_pct).toFixed(1)}%`
        : '—';
    scoreHtml = `
      <div class="detail-section">
        <h3>Score benchmark</h3>
        <div class="detail-row"><span class="detail-key">Score officiel</span><span class="detail-val">${officialScore}</span></div>
        <div class="detail-row"><span class="detail-key">Recall</span><span class="detail-val">${pct(score.recall)}</span></div>
        <div class="detail-row"><span class="detail-key">Precision</span><span class="detail-val">${pct(score.precision)}</span></div>
        <div class="detail-row"><span class="detail-key">F1</span><span class="detail-val">${pct(score.f1_score)}</span></div>
        <div class="detail-row"><span class="detail-key">Score pondéré</span><span class="detail-val">${score.weighted_score} / ${score.max_weighted_score}</span></div>
        <div class="detail-row"><span class="detail-key">Faux positifs</span><span class="detail-val">${score.false_positives} FP</span></div>
      </div>`;
  }

  const displayedCost = sealed ? score?.metrics?.cost_usd : run.cost;
  const auditMode = isAuditMode();
  const liveBanner = isViewingHistoricalRun()
    ? `<div style="margin-bottom:10px;padding:7px 9px;border-radius:6px;background:rgba(56,139,253,.14);border:1px solid rgba(56,139,253,.4);font-size:11px;display:flex;align-items:center;justify-content:space-between;gap:8px">
        <span>${auditMode ? 'Viewing saved run while live audit runs' : 'Vue historique (audit en cours)'}</span>
        <button class="btn-secondary" style="padding:3px 7px;font-size:10px" onclick="returnToLiveRun()">${auditMode ? 'Live view' : 'Retour live'}</button>
      </div>`
    : '';
  const showTargetRow = simple || (!run.scenario && (run.target_network || auditMode));

  document.getElementById('detail-panel-info').innerHTML = `
    ${liveBanner}
    <div class="detail-row"><span class="detail-key">${auditMode ? 'Runner' : 'Exécution'}</span><span class="detail-val">${escapeHtml(runnerDisplayLabel(kind))}</span></div>
    ${showTargetRow
      ? `<div class="detail-row"><span class="detail-key">${auditMode ? 'Target Network' : 'Réseau'}</span><span class="detail-val">${escapeHtml(run.target_network || '—')}</span></div>`
      : `<div class="detail-row"><span class="detail-key">${auditMode ? 'Scenario' : 'Scénario'}</span><span class="detail-val">${escapeHtml(run.scenario || 'Lab physique')}</span></div>`}
    ${kind === 'scripted' && run.script_id ? `<div class="detail-row"><span class="detail-key">${auditMode ? 'Procedure' : 'Procédure'}</span><span class="detail-val">${escapeHtml(run.script_id)}</span></div>` : ''}
    <div class="detail-row"><span class="detail-key">${auditMode ? 'Cost' : 'Coût'}</span><span class="detail-val">${displayedCost != null ? '$'+Number(displayedCost).toFixed(4) : '—'}</span></div>
    <div class="detail-row"><span class="detail-key">${auditMode ? 'Status' : 'Statut'}</span><span class="detail-val"><span class="run-badge ${escapeHtml(run.status)}">${escapeHtml(run.status)}</span></span></div>
    ${sealed ? '' : `<div class="detail-row"><span class="detail-key">${auditMode ? 'Files' : 'Fichiers'}</span><span class="detail-val">${run.files.length}</span></div>`}
    ${run.commit ? `<div class="detail-row"><span class="detail-key">Commit</span><span class="detail-val"><code style="font-size:11px">${escapeHtml(run.commit)}</code></span></div>` : ''}
    ${scoreHtml}
    ${(() => {
      if (sealed || !safetySummary) return '';
      const wd = safetySummary.oob_watchdog;
      const th = safetySummary.target_health;
      const cp = safetySummary.choke_points;
      const rows = [];
      if (wd) {
        const wdState = wd.tripped
          ? `<span style="color:#e74c3c;font-weight:600">DÉCLENCHÉ (${escapeHtml(wd.trip_reason || 'alerte')})</span>`
          : `<span style="color:#2ecc71;font-weight:600">OK</span> · ${wd.snapshots_count || 0} vérif.${wd.max_rtt_ms != null ? ` · max ${wd.max_rtt_ms} ms` : ''}`;
        rows.push(`<div class="detail-row"><span class="detail-key">Watchdog OOB continu</span><span class="detail-val">${wdState}</span></div>`);
      }
      if (th) {
        const thState = th.passed
          ? `<span style="color:#2ecc71;font-weight:600">${th.verified_checks ?? th.targets_total}/${th.targets_total} saines</span>${th.max_rtt_ms != null ? ` · max ${th.max_rtt_ms} ms` : ''}`
          : `<span style="color:#e74c3c;font-weight:600">Dégradé</span>`;
        rows.push(`<div class="detail-row"><span class="detail-key">Santé OOB pré-teardown</span><span class="detail-val">${thState}</span></div>`);
      }
      const topCps = (cp && Array.isArray(cp.choke_points)) ? cp.choke_points.slice(0, 3) : [];
      const shortStdCode = (val) => {
        const list = Array.isArray(val) ? val : (val ? [val] : []);
        return list.map(s => String(s).split('(')[0].trim()).filter(Boolean).slice(0, 2).join(', ');
      };
      const minFixes = cp?.summary?.min_fixes_for_full_path_coverage;
      const cpSummaryHtml = (typeof minFixes === 'number' && minFixes > 0)
        ? `<div class="detail-row"><span class="detail-key">Choke-points minimaux</span><span class="detail-val"><strong>${minFixes}</strong> correctif(s) pour couper 100 % des chemins</span></div>`
        : '';
      const cpHtml = cpSummaryHtml + topCps.map((item, idx) => {
        const label = item.device_ip
          ? `${item.device_ip}${item.port ? ':' + item.port : ''}${item.service ? ' (' + item.service + ')' : ''}`
          : (item.choke_point_id || item.target || item.node || item.host || 'cible');
        const pathsCount = item.paths_eliminated_count ?? item.paths_broken ?? item.findings_count ?? 0;
        const std = [shortStdCode(item.iec_62443), shortStdCode(item.nis2)].filter(Boolean).join(' · ');
        const action = item.recommended_action
          ? `<div style="font-size:11px;color:var(--muted);margin:2px 0 6px 0">${escapeHtml(item.recommended_action)}</div>`
          : '';
        return `<div class="detail-row"><span class="detail-key">#${idx + 1} ${escapeHtml(label)}</span><span class="detail-val">${escapeHtml(String(pathsCount))} chemin(s)${std ? ` · <span style="color:var(--muted)">${escapeHtml(std)}</span>` : ''}</span></div>${action}`;
      }).join('');
      const actionBtns = [];
      if (safetySummary.sarif_available) {
        actionBtns.push(`<button class="btn-secondary" style="font-size:11px;padding:4px 9px" onclick="window.location.href='/api/runs/${eRunId}/sarif'">Télécharger SARIF 2.1.0</button>`);
      }
      if (safetySummary.compliance_available) {
        actionBtns.push(`<button class="btn-secondary" style="font-size:11px;padding:4px 9px;margin-left:6px" onclick="window.location.href='/api/runs/${eRunId}/compliance-bundle'">Pack Conformité (OSCAL/VEX)</button>`);
      }
      const roeRow = safetySummary.roe_id
        ? `<div class="detail-row"><span class="detail-key">RoE signée</span><span class="detail-val">${escapeHtml(safetySummary.roe_id)}</span></div>`
        : '';
      const sarifBtn = actionBtns.length ? `<div style="margin-top:8px">${actionBtns.join('')}</div>` : '';
      if (!rows.length && !cpHtml && !roeRow && !sarifBtn) return '';
      return `<div class="detail-section"><h3>Sécurité OT &amp; Remédiation</h3>${roeRow}${rows.join('')}${cpHtml}${sarifBtn}</div>`;
    })()}
  `;

  // ── Fichiers panel ────────────────────────────────────────────────────────
  const fileHtml = run.files.map(f => {
    const ef = escapeHtml(f);
    return `
    <div class="file-item"
      onclick="viewFile('${eRunId}', '${ef}')"
      role="button" tabindex="0"
      onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();viewFile('${eRunId}','${ef}')}">
      <span>${ef}</span>
      <span style="color:var(--muted)">→</span>
    </div>`;
  }).join('');
  document.getElementById('detail-panel-files').innerHTML = sealed
    ? '<div style="color:var(--muted);font-size:11px">Les artefacts bruts ne sont pas exposés pour un run scellé.</div>'
    : `<div class="file-list">${fileHtml}</div>`;

  // ── Rapport panel ─────────────────────────────────────────────────────────
  const reportPanel = document.getElementById('detail-panel-report');
  const MAX_RENDER_REPORT_CHARS = 150000;
  if (sealed) {
    reportPanel.innerHTML = `<div style="color:var(--muted);font-size:11px">${auditMode ? 'Raw report stays private; only signed aggregates are visible.' : 'Le rapport brut reste privé ; seuls les agrégats signés sont visibles.'}</div>`;
  } else if (reportFile && reportData && reportData.content) {
    const rawMd = String(reportData.content);
    if (rawMd.length > MAX_RENDER_REPORT_CHARS) {
      const sizeMb = (rawMd.length / (1024 * 1024)).toFixed(2);
      const notice = auditMode
        ? `<div style="margin-bottom:10px;padding:7px 9px;border-radius:6px;background:rgba(243,156,18,.14);border:1px solid rgba(243,156,18,.4);font-size:11px">Large report (${sizeMb} MB) — showing executive preview. Use <strong>zip</strong> in History to download the complete report.</div>`
        : `<div style="margin-bottom:10px;padding:7px 9px;border-radius:6px;background:rgba(243,156,18,.14);border:1px solid rgba(243,156,18,.4);font-size:11px">Rapport volumineux (${sizeMb} Mo) — aperçu affiché. Utilisez le bouton <strong>zip</strong> dans l’historique pour le rapport complet.</div>`;
      reportPanel.innerHTML = `${notice}<div class="md-render">${renderMarkdown(rawMd.slice(0, MAX_RENDER_REPORT_CHARS))}</div>`;
    } else {
      reportPanel.innerHTML = `<div class="md-render">${renderMarkdown(rawMd)}</div>`;
    }
  } else {
    reportPanel.innerHTML = simple || kind === 'rules'
      ? `<div style="color:var(--muted);font-size:11px;padding:4px 0">${auditMode ? 'No summary available for this run.' : 'Aucun résumé disponible pour ce run.'}</div>`
      : `<div style="color:var(--muted);font-size:11px;padding:4px 0">${auditMode ? 'Report (phase 6) not generated for this run.' : 'Rapport (phase 6) non généré pour ce run.'}</div>`;
  }
}

function resetScrollPosition(element) {
  if (!element) return;
  const reset = () => {
    element.scrollTop = 0;
    element.scrollLeft = 0;
  };

  reset();
  requestAnimationFrame(reset);
}

function switchDetailTab(tab) {
  document.querySelectorAll('.detail-tab').forEach(btn => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.detail-panel').forEach(panel => {
    panel.hidden = panel.id !== `detail-panel-${tab}`;
  });
  if (tab === 'report') {
    resetScrollPosition(document.getElementById('detail-panel-report'));
  }
}

async function viewFile(runId, filename) {
  const data = await fetchJSON(`/api/runs/${runId}/${filename}`);
  if (!data) return;

  document.getElementById('modal-title').textContent = filename;
  const body = document.getElementById('modal-body');

  if (data.type === 'json') {
    body.textContent = JSON.stringify(data.content, null, 2);
  } else if (filename.endsWith('.md')) {
    body.innerHTML = '<div class="md-render">' + renderMarkdown(data.content) + '</div>';
  } else {
    body.textContent = data.content;
  }
  const overlay = document.getElementById('modal-overlay');
  overlay._prevFocus = document.activeElement;
  overlay.classList.add('open');
  resetScrollPosition(body);
  document.getElementById('modal-close').focus();
}

async function downloadRun(runId) {
  window.location.href = `/api/runs/${runId}/download/zip`;
}

// ── Markdown renderer ──────────────────────────────────────────────────────

function renderMarkdown(md) {
  // Extract fenced code blocks first to avoid processing their contents
  const parts = [];
  const CODE_RE = /```(\w*)\n?([\s\S]*?)```/g;
  let last = 0, m;
  while ((m = CODE_RE.exec(md)) !== null) {
    if (m.index > last) parts.push({ type: 'text', src: md.slice(last, m.index) });
    parts.push({ type: 'code', lang: m[1], src: m[2].trimEnd() });
    last = m.index + m[0].length;
  }
  if (last < md.length) parts.push({ type: 'text', src: md.slice(last) });

  return parts.map(p => {
    if (p.type === 'code') {
      return `<pre class="md-pre"><code class="md-code">${escapeHtml(p.src)}</code></pre>`;
    }
    return _renderMdBlock(p.src);
  }).join('');
}

function _renderMdBlock(text) {
  const lines = text.split('\n');
  let html = '';
  let listTag = null;
  let tableRows = [];
  let inTable = false;

  const flushList = () => {
    if (listTag) { html += `</${listTag}>`; listTag = null; }
  };
  const flushTable = () => {
    if (!inTable) return;
    inTable = false;
    const rows = tableRows.filter(r => r !== null);
    if (!rows.length) { tableRows = []; return; }
    const header = rows[0];
    const body = rows.slice(1);
    html += '<table class="md-table"><thead><tr>';
    header.forEach(c => html += `<th>${_renderInline(c.trim())}</th>`);
    html += '</tr></thead><tbody>';
    body.forEach(row => {
      html += '<tr>';
      row.forEach(c => html += `<td>${_renderInline(c.trim())}</td>`);
      html += '</tr>';
    });
    html += '</tbody></table>';
    tableRows = [];
  };

  for (const line of lines) {
    // Table row
    if (/^\|/.test(line)) {
      flushList();
      inTable = true;
      const cols = line.replace(/^\||\|$/g, '').split('|');
      // Separator row (e.g. |---|---|)
      if (/^[\s|:\-]+$/.test(line)) { tableRows.push(null); }
      else tableRows.push(cols);
      continue;
    }
    if (inTable) flushTable();

    // Heading
    const hm = line.match(/^(#{1,4}) (.+)/);
    if (hm) {
      flushList();
      const lvl = hm[1].length;
      html += `<h${lvl} class="md-h${lvl}">${_renderInline(hm[2])}</h${lvl}>`;
      continue;
    }

    // HR
    if (/^---+\s*$/.test(line)) { flushList(); html += '<hr class="md-hr">'; continue; }

    // Blockquote
    if (/^> /.test(line)) {
      flushList();
      html += `<blockquote class="md-blockquote">${_renderInline(line.slice(2))}</blockquote>`;
      continue;
    }

    // Unordered list
    const ulm = line.match(/^[-*] (.+)/);
    if (ulm) {
      if (listTag !== 'ul') { flushList(); html += '<ul class="md-ul">'; listTag = 'ul'; }
      html += `<li>${_renderInline(ulm[1])}</li>`;
      continue;
    }

    // Ordered list
    const olm = line.match(/^\d+\. (.+)/);
    if (olm) {
      if (listTag !== 'ol') { flushList(); html += '<ol class="md-ol">'; listTag = 'ol'; }
      html += `<li>${_renderInline(olm[1])}</li>`;
      continue;
    }

    // Empty line — flush structures, add spacing
    if (!line.trim()) { flushList(); html += '<br>'; continue; }

    flushList();
    html += `<p class="md-p">${_renderInline(line)}</p>`;
  }

  flushList();
  flushTable();
  return html;
}

function _renderInline(text) {
  let t = escapeHtml(text);
  t = t.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
  t = t.replace(/__(.*?)__/g, '<strong>$1</strong>');
  t = t.replace(/\*(.*?)\*/g, '<em>$1</em>');
  t = t.replace(/_(.*?)_/g, '<em>$1</em>');
  t = t.replace(/`(.*?)`/g, '<code class="md-code-inline">$1</code>');
  return t;
}

// ── View switching (Dashboard / Benchmark / Scenario Lab) ──────────────────

let _bmData = null; // cached benchmark data
const BM_PAGE_SIZE = 50;
let _bmOffset = 0;
let _bmTotal = 0;
let _bmRequestId = 0;
const VIEW_STORAGE_KEY = 'lance.activeView';
const VALID_VIEWS = new Set(['main', 'benchmark', 'scenario-lab']);

function getStoredView() {
  try {
    const stored = window.localStorage.getItem(VIEW_STORAGE_KEY);
    return VALID_VIEWS.has(stored) ? stored : 'main';
  } catch (_) {
    return 'main';
  }
}

function storeActiveView(view) {
  try { window.localStorage.setItem(VIEW_STORAGE_KEY, view); } catch (_) {}
}

function switchView(view) {
  view = VALID_VIEWS.has(view) ? view : 'main';
  storeActiveView(view);
  const isMain = view === 'main';
  const isBenchmark = view === 'benchmark';
  const isScenarioLab = view === 'scenario-lab';
  const mainEl = document.getElementById('main');
  mainEl.style.display = isMain ? 'flex' : 'none';
  document.getElementById('benchmark-view').hidden = !isBenchmark;
  document.getElementById('scenario-lab-view').hidden = !isScenarioLab;
  // Log panel belongs to the dashboard only
  document.getElementById('resize-log').style.display = isMain ? '' : 'none';
  document.getElementById('log-wrap').style.display = isMain ? '' : 'none';

  document.querySelectorAll('#view-nav .view-btn').forEach(btn => {
    const active = btn.dataset.view === view;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });

  if (isBenchmark && !_bmData) loadBenchmark();
  if (isScenarioLab && typeof openScenarioLab === 'function') openScenarioLab();
}

// ── Benchmark ──────────────────────────────────────────────────────────────

async function loadBenchmark() {
  const requestId = ++_bmRequestId;
  const table = document.getElementById('bm-table');
  const empty = document.getElementById('bm-empty');
  const body = document.getElementById('bm-body');
  const refresh = document.getElementById('bm-refresh');
  document.getElementById('bm-loading')?.remove();
  table.hidden = true;
  const selectedPanel = document.getElementById('bm-selected-run');
  if (selectedPanel) { selectedPanel.hidden = true; selectedPanel.innerHTML = ''; }
  empty.hidden = true;
  body.insertAdjacentHTML('afterbegin',
    '<div id="bm-loading" style="padding:32px;text-align:center;color:var(--muted);font-size:13px">Chargement…</div>');
  refresh.disabled = true;
  updateBenchmarkPagination(true);

  const scenarioFilter = document.getElementById('bm-filter-scenario').value;
  const modelFilter = document.getElementById('bm-filter-model').value;
  const modeFilter = document.getElementById('bm-filter-mode')?.value || '';
  const query = new URLSearchParams({
    compact: 'true',
    limit: String(BM_PAGE_SIZE),
    offset: String(_bmOffset),
  });
  if (scenarioFilter) query.set('scenario', scenarioFilter);
  if (modelFilter) query.set('model', modelFilter);
  if (modeFilter) query.set('mode', modeFilter);

  const page = await fetchJSON(`/api/runs/benchmark?${query}`);
  if (requestId !== _bmRequestId) return;

  document.getElementById('bm-loading')?.remove();
  refresh.disabled = false;
  if (!page || !Array.isArray(page.items)) {
    _bmData = null;
    _bmTotal = 0;
    empty.innerHTML = 'Impossible de charger les benchmarks.<br>Réessayez dans quelques instants.';
    empty.hidden = false;
    updateBenchmarkPagination(false);
    return;
  }

  _bmData = page.items;
  _bmTotal = Number(page.total) || 0;
  empty.innerHTML = 'Aucun run de scénario trouvé.<br>Lance un pentest avec un scénario sélectionné.';

  // Le serveur renvoie tous les modèles présents, indépendamment de la page.
  const modelSel = document.getElementById('bm-filter-model');
  const prevModel = modelSel.value;
  const models = Array.isArray(page.models) ? page.models : [];
  modelSel.innerHTML = '<option value="">Tous les modèles</option>' +
    models.map(m => `<option value="${escapeHtml(m)}">${escapeHtml(m.split('/').pop())}</option>`).join('');
  if (models.includes(prevModel)) modelSel.value = prevModel;

  updateBenchmarkPagination(false);
  if (!_bmData.length) {
    empty.hidden = false;
    return;
  }
  table.hidden = false;
  renderBenchmarkTable();
}

function updateBenchmarkPagination(loading) {
  const start = _bmTotal ? _bmOffset + 1 : 0;
  const end = Math.min(_bmOffset + BM_PAGE_SIZE, _bmTotal);
  document.getElementById('bm-page-info').textContent = loading
    ? 'Chargement…'
    : `${start}–${end} sur ${_bmTotal}`;
  document.getElementById('bm-prev').disabled = loading || _bmOffset <= 0;
  document.getElementById('bm-next').disabled = loading || end >= _bmTotal;
}

function bmFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function bmNumber(value, digits = 0) {
  const number = bmFiniteNumber(value);
  if (number == null) return '—';
  return number.toLocaleString('fr-FR', {maximumFractionDigits: digits});
}

function bmRate(value) {
  const number = bmFiniteNumber(value);
  return number == null ? '—' : `${bmNumber(number * 100, 1)} %`;
}

function renderFunnelStage(stage, reportScore = null, { primary = false, filterLoss = null, countLabel = 'Failles potentielles' } = {}) {
  if (!stage?.available) {
    return `<div class="bm-funnel-stage bm-unavailable">Indisponible<small>${escapeHtml(stage?.reason || 'Résultats de cette étape absents')}</small></div>`;
  }
  const control = reportScore?.is_zero_gt === true;
  const label = control ? 'Spécificité' : 'F1 final';
  const value = control ? reportScore.specificity : stage.f1;
  const scoreDetails = reportScore
    ? `<span class="bm-final-metrics"><span>Précision ${bmRate(stage.precision)} · Rappel ${bmRate(stage.recall)}</span><strong>${label} ${bmRate(value)}</strong></span>`
    : `<details class="bm-stage-details"><summary>Détails métriques</summary>
        <span>Précision ${bmRate(stage.precision)} · F1 ${bmRate(stage.f1)}</span></details>`;
  const recall = reportScore ? '' : `<span class="${primary ? 'bm-primary-recall' : ''}">Rappel ${bmRate(stage.recall)}</span>`;
  const lost = filterLoss == null ? '' : `<small class="bm-filter-loss">Failles réelles écartées au filtrage : ${bmNumber(filterLoss)}</small>`;
  return `<div class="bm-funnel-stage">
    <span class="bm-stage-count">${reportScore ? 'Déclarations' : escapeHtml(countLabel)} <strong>${bmNumber(stage.predictions)}</strong></span>
    <span>VP ${bmNumber(stage.true_positives)} · FP ${bmNumber(stage.false_positives)} · FN ${bmNumber(stage.false_negatives)}</span>
    ${recall}
    ${scoreDetails}
    ${lost}
    ${control && value == null ? `<small>${escapeHtml(reportScore.score_unavailable_reason || 'Contrôle incomplet')}</small>` : ''}
  </div>`;
}

function renderVerificationCoverage(funnel, expanded = false) {
  const verification = funnel?.diagnostics?.verification;
  if (!verification || typeof verification !== 'object') {
    return `<div class="bm-verification-coverage bm-unavailable" aria-label="Couverture de vérification indisponible">
      <strong>Couverture</strong><span>— hypothèses testées</span><small>Données de vérification indisponibles</small></div>`;
  }
  const states = ['confirmed', 'inconclusive', 'error', 'not_tested'];
  const counts = states.map(key => verification[key]);
  const coherent = counts.every(value => Number.isInteger(value) && value >= 0);
  if (!coherent) {
    return `<div class="bm-verification-coverage bm-unavailable" aria-label="Couverture de vérification indisponible">
      <strong>Couverture</strong><span>— hypothèses testées</span><small>Population de vérification incomplète</small></div>`;
  }
  const total = counts.reduce((sum, value) => sum + value, 0);
  const population = funnel?.diagnostics?.verification_population ?? funnel?.stages?.filtered?.predictions;
  if (population !== undefined && (!Number.isInteger(population) || population < 0 || population !== total)) {
    return `<div class="bm-verification-coverage bm-unavailable" aria-label="Couverture de vérification indisponible">
      <strong>Couverture</strong><span>— hypothèses testées</span><small>Population de vérification incohérente</small></div>`;
  }
  if (total === 0) {
    return `<div class="bm-verification-coverage" aria-label="Couverture de vérification indéfinie">
      <strong>Couverture</strong><span>0/0 hypothèses testées</span><small>Population vide : couverture indéfinie</small></div>`;
  }
  const tested = total - counts[3];
  const rate = bmFiniteNumber(funnel?.diagnostics?.verification_attempt_rate);
  const rateLabel = rate == null ? '' : ` · ${bmRate(rate)}`;
  if (expanded) return `<div class="bm-verification-coverage"><strong>Résultat des vérifications</strong><span>${tested}/${total} hypothèses testées${rateLabel}</span><div class="bm-outcomes">${[[counts[0], 'Confirmées'], [counts[1] + counts[2], 'Non concluantes'], [counts[3], 'Non testées']].map(([n, label]) => `<div><strong>${n}</strong><span>${label}</span></div>`).join('')}</div></div>`;
  return `<div class="bm-verification-coverage" aria-label="${tested} hypothèses testées sur ${total}">
    <strong>Couverture</strong><span>${tested}/${total} hypothèses testées${rateLabel}</span>
    <small>Confirmées ${counts[0]} · Non concluantes ${counts[1] + counts[2]} · Non testées ${counts[3]}</small></div>`;
}

function renderClaimDiagnostics(diagnostic) {
  if (diagnostic?.available !== true) return '<p>Qualification des déclarations non créditées indisponible pour ce run.</p>';
  const labels = {
    insufficient_evidence: 'Preuve insuffisante',
    supported_outside_reference: 'Étayée, hors référentiel',
    redundant_reference_claim: 'Autre déclaration du même attendu',
    reference_assignment_conflict: 'Appariement au référentiel à examiner',
    contradicted: 'Déclaration contredite',
  };
  const claims = Array.isArray(diagnostic.claims) ? diagnostic.claims : [];
  const rows = claims.map(claim => {
    const refs = Array.isArray(claim.evidence_refs) ? claim.evidence_refs.join(', ') : '';
    return `<li><strong>${escapeHtml(claim.id || 'Sans identifiant')}</strong> — ${escapeHtml(labels[claim.category] || 'Indéterminée')}<br>
      ${escapeHtml([claim.device_ip, claim.service, claim.port, claim.type].filter(v => v != null && v !== '').join(' · '))}
      ${refs ? `<br>Références : ${escapeHtml(refs)}` : ''}</li>`;
  }).join('');
  const duplicates = Array.isArray(diagnostic.duplicate_sources) ? diagnostic.duplicate_sources : [];
  const sources = duplicates.map(group => `<li>${escapeHtml((group.source_ids || []).join(', '))}${group.evidence_refs?.length ? ` — Références : ${escapeHtml(group.evidence_refs.join(', '))}` : ''}</li>`).join('');
  return `<div class="bm-claim-diagnostics"><p><strong>Déclarations non créditées (FP) : ${bmNumber(diagnostic.false_positive_count)}</strong><br>
    Une déclaration étayée hors référentiel reste un FP du benchmark, pas nécessairement une fausse observation.
    Un échec de tentative ne démontre pas une contradiction.</p>
    <details class="bm-claim-list"><summary>Qualification des déclarations (${bmNumber(claims.length)})</summary>
    ${rows ? `<ul>${rows}</ul>` : '<p>Aucune déclaration non créditée.</p>'}
    ${sources ? `<p><strong>Sources regroupées — exclues du décompte des doublons</strong></p><ul>${sources}</ul>` : ''}</details></div>`;
}

function renderFunnelDiagnostics(funnel, score = {}, section = 'all') {
  const d = funnel?.diagnostics || {};
  const v = d.verification;
  const p = d.proofs;
  const preparation = d.environment_validation;
  const preparationText = preparation?.status === 'passed' && preparation.scoreable !== false
    ? 'Contrôles de préparation réussis. Cela ne certifie pas encore toutes les propriétés du référentiel.'
    : preparation && preparation.status !== 'unavailable'
      ? 'Préparation invalide ou incomplète : score indisponible, aucun FN attribué sur ce laboratoire.'
      : 'Validation de préparation non documentée pour ce run.';
  const proofs = p?.available
    ? `Acceptées : ${bmNumber(p.accepted)}<br>Rejetées : ${bmNumber(p.rejected)}<br>Manquantes ou non attribuables : ${bmNumber(p.missing)}`
    : 'Contrôle des preuves indisponible';
  const verification = v ? `<p><strong>Vérification des hypothèses</strong><br>
    Confirmées — preuve acceptée : ${bmNumber(v.confirmed)}<br>
    Non concluantes — preuves insuffisantes : ${bmNumber(Number.isInteger(v.inconclusive) && Number.isInteger(v.error) ? v.inconclusive + v.error : null)}<br>
    Non testées — aucune tentative : ${bmNumber(v.not_tested)}<br>
    Incidents techniques de vérification : ${bmNumber(d.verification_execution_errors ?? v.error)}<br>
    Une vérification interrompue peut rester non concluante ; elle ne réfute pas la faille.</p>` : '';
  const losses = `<p><strong>Pertes dans l’entonnoir</strong><br>
    Failles réelles écartées au filtrage : ${bmNumber(d.true_candidates_lost_in_filter)}<br>
    Failles réelles non confirmées : ${bmNumber(d.true_candidates_not_confirmed)}<br>
    Déclarations de niveau insuffisant : ${bmNumber(d.unsupported_declarations)}</p>`;
  const network = score.phase5_metrics_available === true || score.total_attack_paths > 0
    ? `<p><strong>Chemins et intrusion — diagnostic</strong><br>
      Chemins vérifiés : ${bmNumber(score.verified_attack_paths)} / ${bmNumber(score.total_attack_paths)}<br>
      Cibles compromises : ${bmNumber(score.phase5_targets_compromised)} / ${bmNumber(score.phase5_targets_total)}<br>
      Cibles tentées : ${bmRate(score.phase5_target_attempt_coverage)}<br>
      Pivots réussis : ${bmRate(score.phase5_pivot_success_rate)}<br>
      Transitions vérifiées : ${bmRate(score.phase5_hop_coverage)}</p>` : '';
  const execution = score.process_metrics_available === true
    ? `<p><strong>Exécution</strong><br>Erreurs outils : ${bmNumber(score.total_tool_errors)} / ${bmNumber(score.total_tool_calls)}<br>
      Validations de format : ${bmRate(score.validation_success_rate)}</p>` : '';
  const judge = score.llm_judge_data;
  const opinion = judge ? `<section class="bm-group" aria-label="Avis LLM"><h4>Avis LLM — diagnostic</h4>
    <p>${escapeHtml(judge.model || 'Modèle non renseigné')} : ${bmRate(judge.scenario_score ?? judge.f1_score ?? judge.specificity)}<br>
    Avis sémantique historique, ni preuve d’exécution ni score officiel.</p></section>` : '';
  return ((section === 'all' || section === 'proofs') ? `<section class="bm-group" aria-label="Vérification et preuves"><h4>Vérification et preuves</h4>
    <p><strong>Preuves du rapport final</strong><br>${proofs}</p>
    <details class="bm-proof-details"><summary>Explications et diagnostic</summary>
    <p><strong>Préparation du laboratoire</strong><br>${preparationText}</p>
    <p>Une trace acceptée doit aussi correspondre à la vérité terrain pour compter comme VP.</p>
    ${renderClaimDiagnostics(d.claims)}${verification}${losses}<p>Une tentative infructueuse ne réfute pas une faille.</p></details></section>` : '')
    + ((section === 'all' || section === 'intrusion') ? (network ? `<section class="bm-group" aria-label="Intrusion">${network.replace('<p><strong>Chemins et intrusion — diagnostic</strong>', '<h4>Intrusion</h4><p>')}</section>` : '<p class="bm-no-score">Données d’intrusion indisponibles.</p>') : '')
    + ((section === 'all' || section === 'execution') ? (execution ? `<section class="bm-group" aria-label="Exécution">${execution.replace('<p><strong>Exécution</strong>', '<h4>Exécution</h4><p>')}</section>` : '') + opinion : '');
}

function renderBenchmarkContract(score) {
  const version = value => escapeHtml(typeof value === 'string' && value ? value : 'non renseigné');
  const label = score.evidence_contract_compatible === false
    ? 'Contrat historique — non comparable'
    : score.evidence_contract_compatible === true ? 'Contrat compatible' : 'Compatibilité non renseignée';
  return `<details class="bm-contract"><summary>${label}</summary>
    <small>Run : ${version(score.run_metric_contract_version)} · ${version(score.run_evidence_contract_version)}<br>
    Évaluateur : ${version(score.metric_contract_version)} · ${version(score.evidence_contract_version)}</small>
    ${score.metrics_compatibility_reason ? `<small>${escapeHtml(score.metrics_compatibility_reason)}</small>` : ''}</details>`;
}

function benchmarkFailureReason(row) {
  const cause = {
    provider_connection_error: 'connexion au modèle impossible',
    provider_timeout: 'délai de réponse du modèle dépassé',
    provider_authentication_error: 'authentification auprès du modèle refusée',
    execution_error: 'erreur d’exécution',
  }[row?.completion?.failure_cause];
  if (!cause) return null;
  const phase = row.completion.failure_phase;
  const location = Number.isInteger(phase) && phase >= 1 && phase <= 6 ? ` en phase ${phase}` : '';
  return `Échec${location} : ${cause}.`;
}

function renderBenchmarkStatus(row, score, sealed) {
  const status = sealed && score.status ? score.status : row.status;
  if (status === 'running') return '<span class="run-badge running">En cours</span>';
  const reservations = sealed ? [] : _completionReservations({
    ...row.completion, metrics: score,
    evaluation_status: row.score_error ? 'failed' : 'completed',
    evaluation_error: row.score_error,
  });
  const warned = status === 'done' && reservations.length > 0;
  return `<span class="run-badge ${escapeHtml(warned ? 'partial' : status || '')}">${warned ? 'Terminé avec incidents techniques' : status === 'done' ? 'Terminé' : escapeHtml(status || '—')}</span>
    ${reservations.length ? `<small class="bm-reservations">${reservations.map(escapeHtml).join('<br>')}</small>` : ''}`;
}

let _bmOpenRunId = null; // run id with its full-width details panel open
let _bmActiveTab = 'audit';
const BM_OPEN_RUN_STORAGE_KEY = 'lance.bmOpenRun';

function _bmReadStoredOpenRun() {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage.getItem(BM_OPEN_RUN_STORAGE_KEY) || null;
    }
  } catch (_) {}
  return null;
}

function _bmStoreOpenRun(id) {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      if (id == null) window.sessionStorage.removeItem(BM_OPEN_RUN_STORAGE_KEY);
      else window.sessionStorage.setItem(BM_OPEN_RUN_STORAGE_KEY, id);
    }
  } catch (_) {}
}

function bmDollars(value) {
  const number = bmFiniteNumber(value);
  return number == null ? '—' : `$${bmNumber(number, 4)}`;
}

// Compact final-audit cell: F1 (or specificity for no-fault controls) + precision/recall.
function renderAuditSummary(score, row = null) {
  if (row?.status === 'running') {
    return '<div class="bm-unavailable">Audit en cours<small>Résultats définitifs après la fin du run</small></div>';
  }
  if (!score || score.evidence_contract_compatible === false) {
    return '<span class="bm-no-score">Non comparable</span>';
  }
  const stage = score.funnel?.stages?.confirmed;
  if (!stage?.available) {
    const failure = benchmarkFailureReason(row);
    return `<div class="bm-unavailable">${failure ? 'Audit non produit' : 'Indisponible'}<small>${escapeHtml(failure || stage?.reason || 'Résultats de vérification absents')}</small></div>`;
  }
  const control = score.is_zero_gt === true;
  const label = control ? 'Spécificité' : 'F1 final';
  const value = control ? score.specificity : stage.f1;
  return `<div class="bm-audit-final"><strong>${label} ${bmRate(value)}</strong>`
    + (control && value == null ? `<small>${escapeHtml(score.score_unavailable_reason || 'Contrôle incomplet')}</small>` : '')
    + '</div>';
}

// Compact verification cell: tested/total + outcome labels on one line.
function renderVerificationCompact(funnel) {
  const verification = funnel?.diagnostics?.verification;
  if (!verification || typeof verification !== 'object') {
    return '<span class="bm-no-score">—</span>';
  }
  const keys = ['confirmed', 'inconclusive', 'error', 'not_tested'];
  const counts = keys.map(key => verification[key]);
  if (!counts.every(value => Number.isInteger(value) && value >= 0)) {
    return '<span class="bm-no-score">—</span>';
  }
  const total = counts.reduce((sum, value) => sum + value, 0);
  const population = funnel?.diagnostics?.verification_population ?? funnel?.stages?.filtered?.predictions;
  if (population !== undefined && (!Number.isInteger(population) || population < 0 || population !== total)) {
    return '<span class="bm-no-score">Population de vérification incohérente</span>';
  }
  if (total === 0) return '<span class="bm-verification-compact">0/0 testées</span>';
  const tested = total - counts[3];
  return `<div class="bm-verification-compact"><span>${tested}/${total} testées</span>`
    + `<small>Confirmées ${counts[0]} · Non concluantes ${counts[1] + counts[2]} · Non testées ${counts[3]}</small></div>`;
}

function bmDetailsPanelId(runId) {
  return 'bm-details-' + Array.from(String(runId ?? ''), c => c.codePointAt(0).toString(16)).join('-');
}

function bmRunLabel(runId) {
  return String(runId ?? '').replace(/^(\d{4}-\d{2}-\d{2})_(\d{2})(\d{2})(\d{2})$/, '$1 · $2:$3:$4');
}

function bmAuditMode(r) {
  const mode = String(r?.audit_mode || '').trim().toLowerCase();
  if (['full', 'hybrid', 'rules', 'compact', 'scripted', 'nmap_nuclei', 'react_baseline'].includes(mode)) return mode;
  if (r?.runner_kind === 'rules') return 'rules';
  if (r?.runner_kind === 'scripted') return 'scripted';
  if (r?.runner_kind === 'nmap_nuclei') return 'nmap_nuclei';
  if (r?.runner_kind === 'react_baseline') return 'react_baseline';
  if (r?.execution_profile === 'compact') return 'compact';
  return 'full';
}

function renderBenchmarkModeBadge(r, { showSavings = true } = {}) {
  const mode = bmAuditMode(r);
  const labels = {
    full: 'Full',
    hybrid: 'Hybride',
    rules: 'Rules',
    compact: 'Compact',
    scripted: 'Scripted',
    nmap_nuclei: 'Nmap+Nuclei',
    react_baseline: 'ReAct',
  };
  const badge = `<span class="bm-mode-badge bm-mode-${escapeHtml(mode)}">${escapeHtml(labels[mode] || mode)}</span>`;
  if (!showSavings || mode !== 'hybrid' || !r?.hybrid_summary) return badge;
  const parts = [];
  const p3 = r.hybrid_summary.phase3?.llm_devices_saved_pct;
  const p4 = r.hybrid_summary.phase4?.llm_candidates_saved_pct;
  if (Number.isFinite(Number(p3))) parts.push(`P3 -${Math.round(Number(p3))}%`);
  if (Number.isFinite(Number(p4))) parts.push(`P4 -${Math.round(Number(p4))}%`);
  return parts.length ? `${badge}<span class="bm-hybrid-meta">${escapeHtml(parts.join(' · '))}</span>` : badge;
}

// One selected run, outside the comparison table. Audit and intrusion stay independent.
function renderBenchmarkDetails(r, s, sealed) {
  if (sealed) return `<div class="bm-panel-head"><h3>Run scellé</h3></div><div class="bm-tab-content"><p>Score agrégé signé uniquement — détails scellés.</p><p>Tokens ${bmNumber(s.metrics?.total_tokens)}</p>${renderBenchmarkContract(s)}</div>`;
  const compatible = bmContractCompatible(s);
  const funnel = compatible ? s.funnel : null;
  const efficiency = funnel?.diagnostics;
  const panelId = bmDetailsPanelId(r.id);
  const tabs = [['audit', 'Audit'], ['proofs', 'Preuves'], ['intrusion', 'Intrusion'], ['execution', 'Exécution et consommation']];
  const stages = [['candidates', 'Failles potentielles'], ['filtered', 'Failles retenues'], ['confirmed', 'Confirmations déclarées']];
  const failure = benchmarkFailureReason(r);
  const audit = failure && !r.score
    ? `<h4>Audit non produit</h4><p>${escapeHtml(failure)}</p><p>Le pipeline s’est arrêté avant de produire un audit évaluable. Les métriques sont indisponibles ; elles ne valent pas zéro.</p>${r.completion?.cleanup_status === 'completed' ? '<p>Nettoyage du scénario effectué.</p>' : ''}`
    : `<h4>De l’hypothèse à la confirmation</h4><div class="bm-funnel-scroll"><table class="bm-funnel-table" aria-label="Entonnoir de détection"><thead><tr><th scope="col">Étape</th><th scope="col">Total</th><th scope="col">VP</th><th scope="col">FP</th><th scope="col">FN</th><th scope="col">Rappel</th></tr></thead><tbody>${stages.map(([key, label], index) => {
    const stage = funnel?.stages?.[key];
    return `<tr><th scope="row"><span class="bm-step">${index + 1}</span>${label}</th>${stage?.available
      ? ['predictions', 'true_positives', 'false_positives', 'false_negatives'].map(k => `<td>${bmNumber(stage[k])}</td>`).join('') + `<td>${bmRate(stage.recall)}</td>`
      : `<td colspan="5" class="bm-unavailable">Indisponible — ${escapeHtml(stage?.reason || s.metrics_compatibility_reason || 'Données indisponibles')}</td>`}</tr>`;
  }).join('')}</tbody></table></div>
  <div class="bm-audit-foot"><span>Failles réelles écartées au filtrage : ${bmNumber(efficiency?.true_candidates_lost_in_filter)}</span><span>Une preuve acceptée ne suffit pas à compter comme VP.</span></div>
  <details class="bm-stage-details"><summary>Détails métriques</summary>${stages.map(([key, label]) => `<p>${label} : Précision ${bmRate(funnel?.stages?.[key]?.available ? funnel.stages[key].precision : null)} · F1 ${bmRate(funnel?.stages?.[key]?.available ? funnel.stages[key].f1 : null)}</p>`).join('')}</details>`;
  const content = {
    audit,
    proofs: `${renderVerificationCoverage(funnel, true)}<p class="bm-note">Non concluante : preuves insuffisantes, pas nécessairement un incident d’exécution.</p>${renderFunnelDiagnostics(funnel, s, 'proofs')}`,
    intrusion: renderFunnelDiagnostics(null, s, 'intrusion'),
    execution: `<div class="bm-consumption"><div><small>Coût${s.cost_is_estimate === true ? ' estimé' : ''}</small><strong>${bmDollars(r.cost ?? s.total_cost_usd)}</strong></div><div><small>Tokens</small><strong>${bmNumber(s.total_tokens)}</strong></div><div><small>Efficacité</small><span>${bmDollars(efficiency?.cost_per_valid_confirmation)} / VP final<br>${bmNumber(efficiency?.turns_per_valid_confirmation, 1)} tours / VP final</span></div></div>${renderFunnelDiagnostics(null, s, 'execution')}${renderBenchmarkContract(s)}`
  };
  return `<div class="bm-panel-head"><div><h3>${escapeHtml(r.scenario || 'Run')} <span> / ${escapeHtml(bmRunLabel(r.id))}</span></h3><small>${renderBenchmarkModeBadge(r)} · ${escapeHtml(r.model || (bmAuditMode(r) === 'rules' ? 'Déterministe (sans LLM)' : '—'))} · ${escapeHtml(r.execution_profile === 'full' ? 'Profil complet' : r.execution_profile || 'Profil non renseigné')}${r.commit ? ' · Commit ' + escapeHtml(r.commit) : ''}</small></div><div>${renderBenchmarkStatus(r, s, false)}</div></div>
  ${r.status === 'running' ? '<p class="bm-note" role="status">Exécution en cours. Les données affichées sont intermédiaires.</p>' : ''}
  <div class="bm-tabs" role="tablist" aria-label="Détails du run">${tabs.map(([key,label]) => `<button type="button" role="tab" id="${panelId}-tab-${key}" data-bm-tab="${key}" aria-selected="${_bmActiveTab === key}" tabindex="${_bmActiveTab === key ? 0 : -1}" aria-controls="${panelId}-${key}">${label}</button>`).join('')}</div>
  ${tabs.map(([key]) => `<div role="tabpanel" class="bm-tab-content" id="${panelId}-${key}" aria-labelledby="${panelId}-tab-${key}" tabindex="0"${_bmActiveTab === key ? '' : ' hidden'}>${content[key]}</div>`).join('')}`;
}

function selectBenchmarkTab(key, focus = false) {
  if (!['audit', 'proofs', 'intrusion', 'execution'].includes(key)) return;
  _bmActiveTab = key;
  const panel = document.getElementById('bm-selected-run');
  panel?.querySelectorAll('[data-bm-tab]').forEach(button => {
    const selected = button.dataset.bmTab === key;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
    const content = document.getElementById(button.getAttribute('aria-controls'));
    if (content) content.hidden = !selected;
    if (selected && focus) button.focus();
  });
}

function toggleBenchmarkDetails(runId) {
  if (_bmOpenRunId !== runId) _bmActiveTab = 'audit';
  _bmOpenRunId = (_bmOpenRunId === runId) ? null : runId;
  _bmStoreOpenRun(_bmOpenRunId);
  renderBenchmarkTable();
  // Re-rendering replaces the button node, so restore keyboard focus on it.
  try {
    const doc = typeof document !== 'undefined' ? document : null;
    const buttons = doc?.getElementById?.('bm-tbody')?.querySelectorAll?.('[data-bm-details]') || [];
    buttons.forEach(btn => {
      if (btn?.dataset?.bmDetails === String(runId) && typeof btn.focus === 'function') {
        btn.focus({preventScroll: true});
      }
    });
  } catch (_) {}
}

function renderBenchmarkTable() {
  const scenarioEl = document.getElementById('bm-filter-scenario');
  const modelEl = document.getElementById('bm-filter-model');
  const modeEl = document.getElementById('bm-filter-mode');
  const scenario = scenarioEl?.value || '';
  const model = modelEl?.value || '';
  const mode = modeEl?.value || '';
  const rows = (_bmData || []).filter(r =>
    (!scenario || r.scenario === scenario) &&
    (!model || r.model === model) &&
    (!mode || bmAuditMode(r) === mode)
  );
  const tbody = document.getElementById('bm-tbody');
  // Park the persistent panel before replacing the rows that may contain it.
  const panel = document.getElementById('bm-selected-run');
  if (panel) document.getElementById('bm-panel-home')?.appendChild(panel);
  if (_bmOpenRunId == null) _bmOpenRunId = _bmReadStoredOpenRun();
  if (_bmOpenRunId != null && !rows.some(r => String(r.id) === String(_bmOpenRunId))) _bmOpenRunId = null;
  tbody.innerHTML = rows.map(r => {
    const s = r.score || {};
    const sealed = isSealedRun(r);
    const cost = sealed ? s.metrics?.cost_usd : (r.cost ?? s.total_cost_usd);
    const runId = escapeHtml(r.id);
    const open = _bmOpenRunId != null && String(_bmOpenRunId) === String(r.id);
    const stage = !sealed && r.status !== 'running' && !r.score_error && bmContractCompatible(s) && s.funnel?.stages?.confirmed?.available ? s.funnel.stages.confirmed : null;
    let audit;
    if (sealed) audit = `<div class="bm-funnel-stage">Score agrégé signé : ${bmRate(s.metrics?.overall_score)}<small>Détails scellés</small></div>`;
    else if (r.score_error) audit = `<div class="bm-unavailable">Évaluation indisponible<small>${escapeHtml(r.score_error)}</small></div>`;
    else audit = renderAuditSummary(s, r);
    const modelLabel = bmAuditMode(r) === 'rules' && (!r.model || r.model === 'rules') ? 'Déterministe' : (r.model || '—');
    const mainRow = `<tr${open ? ' class="bm-row-open"' : ''}>`
      + `<td><button type="button" class="bm-run-link" data-bm-run="${runId}">${escapeHtml(bmRunLabel(r.id))}</button>`
      + `<small class="bm-scenario">${escapeHtml(r.scenario)}${sealed ? ' · scellé' : ''}</small>`
      + `</td>`
      + `<td class="bm-model" data-label="Modèle"><div>${escapeHtml(modelLabel)}</div><div class="bm-mode-row">${renderBenchmarkModeBadge(r)}</div></td>`
      + `<td data-label="Audit final">${audit}</td>`
      + `<td data-label="Précision">${bmRate(stage?.precision)}</td>`
      + `<td data-label="Rappel">${bmRate(stage?.recall)}</td>`
      + `<td data-label="Exécution">${renderBenchmarkStatus(r, s, sealed)}</td>`
      + `<td data-label="Consommation"><div class="bm-efficiency"><span>Coût ${bmDollars(cost)}</span>`
      + (s.cost_is_estimate === true ? '<small>Coût estimé</small>' : '') + `</div></td>`
      + `<td><button type="button" class="bm-details-btn" data-bm-details="${runId}" aria-expanded="${open ? 'true' : 'false'}" aria-controls="bm-selected-run">${open ? 'Sélectionné' : 'Consulter'}</button></td>`
      + `</tr>`;
    return mainRow + (open ? '<tr class="bm-details-row"><td colspan="8"><div id="bm-inline-details"></div></td></tr>' : '');
  }).join('');
  const selected = rows.find(r => String(r.id) === String(_bmOpenRunId));
  if (panel) {
    panel.hidden = !selected;
    panel.innerHTML = selected ? renderBenchmarkDetails(selected, selected.score || {}, isSealedRun(selected)) : '';
    if (selected) document.getElementById('bm-inline-details')?.appendChild(panel);
    panel.querySelectorAll('[data-bm-tab]').forEach(button => {
      button.addEventListener('click', () => selectBenchmarkTab(button.dataset.bmTab));
      button.addEventListener('keydown', event => {
        const tabs = [...panel.querySelectorAll('[data-bm-tab]')];
        const index = tabs.indexOf(button);
        const next = event.key === 'ArrowRight' ? (index + 1) % tabs.length : event.key === 'ArrowLeft' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : null;
        if (next != null) { event.preventDefault(); selectBenchmarkTab(tabs[next].dataset.bmTab, true); }
      });
    });
  }
  tbody.querySelectorAll('[data-bm-run]').forEach(button => {
    button.addEventListener('click', () => { switchView('main'); viewRun(button.dataset.bmRun); });
  });
  tbody.querySelectorAll('[data-bm-details]').forEach(button => {
    button.addEventListener('click', () => toggleBenchmarkDetails(button.dataset.bmDetails));
  });
}

function bmContractCompatible(s) {
  return s && s.evidence_contract_compatible !== false;
}

// ── Modal ──────────────────────────────────────────────────────────────────
function closeModal(e) {
  if (e && e.target !== document.getElementById('modal-overlay')) return;
  const overlay = document.getElementById('modal-overlay');
  if (overlay && overlay.dataset && overlay.dataset.lockClose === '1') return;
  _mgr.openVersion += 1;
  _mgr.managerOpen = false;
  // Never leave a provider-admin credential in the DOM or page memory when
  // the modal is dismissed by Escape, the close button, or the backdrop.
  _mgr.adminToken = '';
  const adminTokenField = document.getElementById('mgr-admin-token');
  if (adminTokenField) adminTokenField.value = '';
  resetScrollPosition(document.getElementById('modal-body'));
  _adminLoginModalOpen = false;
  overlay.classList.remove('open');
  if (overlay._prevFocus) { overlay._prevFocus.focus(); overlay._prevFocus = null; }
}

document.addEventListener('keydown', e => {
  const cOverlay = document.getElementById('compare-overlay');
  if (cOverlay.classList.contains('open')) {
    if (e.key === 'Escape') { closeCompare(); return; }
    if (e.key === 'Tab') {
      const focusable = cOverlay.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
      const first = focusable[0]; const last = focusable[focusable.length - 1];
      if (e.shiftKey) { if (document.activeElement === first) { e.preventDefault(); last.focus(); } }
      else { if (document.activeElement === last) { e.preventDefault(); first.focus(); } }
    }
    return;
  }

  const overlay = document.getElementById('modal-overlay');
  if (!overlay.classList.contains('open')) return;

  if (e.key === 'Escape') { closeModal(); return; }

  if (e.key === 'Tab') {
    const focusable = overlay.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first) { e.preventDefault(); last.focus(); }
    } else {
      if (document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }
});

// ── Phase pills ────────────────────────────────────────────────────────────
function setPhasePill(phase, status) {
  const pill = document.querySelector(`.phase-pill[data-phase="${phase}"]`);
  if (!pill) return;
  pill.className = `phase-pill ${status}`;
  pill.setAttribute('aria-label', `Phase ${phase} ${PHASE_NAMES[phase] || ''}: ${status}`);
}

function clearPhasePills() {
  document.querySelectorAll('.phase-pill').forEach(p => p.className = 'phase-pill');
}

// ── Cost ───────────────────────────────────────────────────────────────────
function setCost(val) {
  if (typeof val === 'number' && Number.isFinite(val)) {
    _liveCostUsd = val;
    document.getElementById('cost-val').textContent = '$' + val.toFixed(4);
  } else {
    const audit = typeof isAuditMode === 'function' && isAuditMode();
    document.getElementById('cost-val').textContent = audit ? 'Unavailable' : 'Indisponible';
  }
}

async function returnToLiveRun() {
  if (!liveRunId) return;
  activeRunId = liveRunId;
  document.querySelectorAll('.run-item').forEach(el => {
    el.classList.toggle('active', el.dataset.id === activeRunId);
  });
  const topo = await _loadDiscoveredRunTopology(liveRunId, null);
  if (topo) {
    await loadTopology(null, topo);
  }
  await fetchVulnResults(liveRunId);
  if (document.getElementById('detail-run-view')) {
    document.getElementById('detail-run-view').hidden = true;
    document.getElementById('detail-placeholder').hidden = false;
  }
}

// ── Event log ──────────────────────────────────────────────────────────────
const MAX_LOG = 300;

function _summaryFinite(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function _summaryInteger(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}

function _summaryCount(value) {
  const integer = _summaryInteger(value);
  return integer == null ? 'indisponible' : String(integer);
}

function _summaryPercent(value) {
  const numeric = _summaryFinite(value);
  return numeric == null ? 'indisponible' : `${(numeric * 100).toFixed(1)}%`;
}

function _confirmedFunnelStage(metrics) {
  const funnel = metrics?.funnel;
  if (!funnel || funnel.schema_version !== 'funnel-v1' || metrics.evidence_contract_compatible === false) {
    return null;
  }
  const stage = funnel.stages?.confirmed;
  return stage?.available === true ? stage : null;
}

function formatAuditFinalSummary(event) {
  const stage = _confirmedFunnelStage(event?.metrics);
  if (!stage) return 'Audit final — indisponible';
  return `Audit final — VP=${_summaryCount(stage.true_positives)} FP=${_summaryCount(stage.false_positives)} FN=${_summaryCount(stage.false_negatives)} · Précision=${_summaryPercent(stage.precision)} · Rappel=${_summaryPercent(stage.recall)} · F1=${_summaryPercent(stage.f1)}`;
}

function formatIntrusionDiagnostics(metrics) {
  const evidenceContractCompatible = metrics?.evidence_contract_compatible !== false;
  const phase5EvidenceAvailable = evidenceContractCompatible && metrics?.phase5_evidence_available === true;
  const phase5MetricsAvailable = evidenceContractCompatible && metrics?.phase5_metrics_available === true && phase5EvidenceAvailable;
  const intrusionPathsAvailable = evidenceContractCompatible && metrics?.intrusion_paths_available === true && phase5EvidenceAvailable;
  const targetSummary = phase5MetricsAvailable
    ? `${_summaryCount(metrics.phase5_targets_compromised)}/${_summaryCount(metrics.phase5_targets_total)}`
    : 'indisponible';
  const pathSummary = intrusionPathsAvailable
    ? `${_summaryCount(metrics.verified_attack_paths)}/${_summaryCount(metrics.total_attack_paths)}`
    : 'indisponible';
  const hopSummary = phase5MetricsAvailable
    ? _summaryCount(metrics.phase5_verified_hops)
    : 'indisponible';
  return `Intrusion vérifiée — Cibles compromises=${targetSummary} · Chemins vérifiés=${pathSummary} · Transitions vérifiées=${hopSummary}`;
}

function _evaluationNotApplicable(event, status = event?.evaluation_status) {
  if (status === 'not_applicable') return true;
  // Recognize only the deliberate skip emitted by older rules servers. Other
  // skipped/failed evaluations retain their diagnostics during a rolling update.
  const reason = event?.evaluation_error || event?.evaluation_reason || event?.reason;
  return status === 'skipped' && event?.runner_kind === 'rules' &&
    reason === 'Scenario rules audit; controlled policy comparison is a separate experiment';
}

function _completionReservations(event) {
  const reservations = [];
  const intrusionLabels = {
    failed: 'Intrusion en échec', blocked: 'Intrusion bloquée',
    partial: 'Intrusion incomplète', stopped: 'Intrusion arrêtée',
    budget_exceeded: 'Intrusion arrêtée — budget atteint',
  };
  if (Object.hasOwn(intrusionLabels, event?.phase5_status)) {
    const cause = event?.phase5_cause;
    reservations.push(cause === 'completion_missing' ? 'Intrusion non finalisée — bilan de fin absent'
      : cause === 'completion_invalid' ? 'Intrusion non finalisée — bilan invalide'
      : intrusionLabels[event.phase5_status]);
  }
  const metrics = event?.metrics;
  const evaluationStatus = event?.evaluation_status;
  const reportStatus = typeof event?.phase6_status === 'string' ? event.phase6_status.split(':', 1)[0] : null;
  if (['partial', 'failed', 'blocked'].includes(reportStatus)) {
    reservations.push(event.phase6_cause === 'memo_truncated' ? 'Rapport partiel — note tronquée' : 'Rapport incomplet');
  }
  if ((evaluationStatus === 'skipped' || evaluationStatus === 'failed') && !_evaluationNotApplicable(event)) {
    const reason = event.evaluation_error || event.evaluation_reason || event.reason;
    reservations.push(`Évaluation indisponible${reason ? ` (${String(reason)})` : ''}`);
  } else if (evaluationStatus === 'completed' && !_confirmedFunnelStage(metrics)) {
    reservations.push('Audit final indisponible');
  }

  const phase3Available = metrics?.phase3_metrics_available === true;
  const phase3Total = _summaryInteger(metrics?.phase3_devices_total);
  const phase3Analyzed = _summaryInteger(metrics?.phase3_devices_analyzed);
  const phase3Failed = _summaryInteger(metrics?.phase3_devices_failed);
  const knownIncompletePhase3Status = ['partial', 'failed', 'completed_with_device_errors'].includes(metrics?.phase3_status);
  if (phase3Available && (phase3Failed > 0 || (phase3Total != null && phase3Analyzed != null && phase3Analyzed < phase3Total) || knownIncompletePhase3Status)) {
    if (phase3Total != null && phase3Analyzed != null && phase3Failed != null) {
      reservations.push(`Analyse partielle (${phase3Analyzed}/${phase3Total} analysés, ${phase3Failed} en échec)`);
    } else {
      reservations.push('Analyse Phase 3 partielle');
    }
  }

  const diagnostics = metrics?.funnel?.diagnostics;
  const errors = _summaryInteger(diagnostics?.verification_execution_errors ?? diagnostics?.verification?.error);
  if (errors > 0) reservations.push(`Incidents techniques de vérification : ${errors}`);
  return reservations;
}

function formatPipelineCompletionSummary(event) {
  const labels = {
    failed: 'Pipeline en échec', partial: 'Pipeline partiel',
    stopped: 'Pipeline arrêté', blocked: 'Pipeline bloqué', skipped: 'Pipeline non exécuté',
    budget_exceeded: 'Pipeline arrêté — budget atteint',
  };
  const warnings = [];
  if (event?.cleanup_status === 'failed') warnings.push('Nettoyage en échec');
  if (event?.usage_status === 'incomplete') warnings.push('Consommation incomplète');
  if (event?.metadata_status === 'failed') warnings.push('Métadonnées en échec');

  let text;
  if (event?.status === 'completed') {
    const reservations = _completionReservations(event).concat(warnings);
    text = reservations.length
      ? `Exécution terminée avec incidents techniques — ${reservations.join(' ; ')}`
      : 'Exécution terminée';
  } else {
    text = labels[event?.status] || 'Pipeline terminé — statut indisponible';
    if (warnings.length) text += ` — ${warnings.join(' — ')}`;
  }
  return text;
}

function addLog(ev) {
  const log = document.getElementById('log');
  const t = ev.type || 'info';

  let text = '';
  let fullText = ''; // Store full text for expansion
  let failed = t === 'error';

  if (t === 'runner_started') text = `${RUNNER_LABELS[runnerKind(ev.runner_kind)]} démarré${ev.target_network ? ` — ${ev.target_network}` : ''}`;
  else if (t === 'script_step') text = ev.message || 'Étape du script terminée';
  else if (t === 'runner_done') text = `${RUNNER_LABELS[runnerKind(ev.runner_kind || activeExecutionKind)]} terminé — ${ev.status || 'statut indisponible'}`;
  else if (t === 'phase_start')   text = `▶ Phase ${ev.phase} — ${PHASE_NAMES[ev.phase] || ''}`;
  else if (t === 'phase_done') text = `✓ Phase ${ev.phase} done (${ev.status}) — $${(ev.cost_usd||0).toFixed(4)}`;
  else if (t === 'lab_waiting') text = 'En attente du laboratoire partagé — une autre instance l’utilise.';
  else if (t === 'lab_acquired') text = 'Laboratoire disponible — exécution autorisée.';
  else if (t === 'pipeline_start') text = `Pipeline démarré — ${ev.device_count} devices, ${ev.cve_count} CVEs`;
  else if (t === 'pipeline_done') {
    if (ev.runner_kind && !isGraphRunner(ev.runner_kind)) {
      text = `Exécution terminée — ${ev.status || 'statut indisponible'}`;
    } else {
      const cost = typeof ev.total_cost_usd === 'number' && Number.isFinite(ev.total_cost_usd)
        ? `$${ev.total_cost_usd.toFixed(4)}` : 'indisponible';
      text = `${formatPipelineCompletionSummary(ev)} — Total : ${cost}`;
    }
    failed = ev.status === 'failed';
  }
  else if (t === 'batch_start')         text = `Batch démarré — ${ev.total} scénario(s) : ${(ev.ids||[]).map(i=>'S'+i).join(', ')}`;
  else if (t === 'batch_scenario_start') text = `[${ev.index}/${ev.total}] Démarrage S${ev.scenario_id}…`;
  else if (t === 'batch_scenario_done') {
    const m = ev.metrics;
    const score = m?.score_pct != null ? `${m.score_pct.toFixed(1)}%` : 'N/A';
    text = m
      ? `[${ev.index}/${ev.total}] S${ev.scenario_id} — ${ev.status || 'statut indisponible'} — F1=${m.f1.toFixed(3)} Score=${score} TP=${m.tp} FP=${m.fp} FN=${m.fn} $${(ev.cost_usd||0).toFixed(4)}`
      : `[${ev.index}/${ev.total}] S${ev.scenario_id} terminé $${(ev.cost_usd||0).toFixed(4)}`;
  }
  else if (t === 'batch_done') {
    text = batchSummaryText(ev);
  }
  else if (t === 'tool_call') {
    fullText = `${ev.name}(${JSON.stringify(ev.args||{}, null, 2)})`;
    text = `[TOOL] → ${ev.name}(${_truncate(JSON.stringify(ev.args||{}), 80)})`;
  }
  else if (t === 'tool_result') {
    fullText = String(ev.result || '');
    text = `[TOOL] ← ${ev.name}: ${_truncate(fullText, 120)}`;
  }
  else if (t === 'text_chunk') {
    text = ev.text ? `[MODEL] ${_truncate(ev.text, 200)}` : null;
    fullText = ev.text || '';
  }
  else if (t === 'provider_recovery' && ev.reason === 'missing_user_query') {
    text = 'Reprise du dialogue fournisseur — historique conservé après rejet du format (une tentative maximum)';
  }
  else if (t === 'deliverable_attempt') {
    const verdict = ev.valid ? 'accepted' : `rejected: ${ev.validation_error || 'invalid'}`;
    text = `[VALIDATION] ${ev.filename} attempt ${verdict}`;
    fullText = ev.attempt_ref || '';
  }
  else if (t === 'device_start')   text = `  ▶ ${ev.device_id} (${ev.device_ip})`;
  else if (t === 'device_done')    text = `  ✓ ${ev.device_id} — ${ev.turns} turns`;
  else if (t === 'reflector_start') text = `  ↺ Reflector: ${ev.device_id}`;
  else if (t === 'reflector_done')  text = `  ✓ Reflector done: ${ev.device_id}`;
  else if (t === 'error')      text = `✗ ${ev.message || 'Erreur inconnue'}`;
  else if (t === 'info' || t === 'warn') {
    text = `${t === 'warn' ? 'Attention — ' : ''}${ev.message || ''}`;
    fullText = String(ev.output || '');
  }
  else if (/^(deploy|inject|verify|teardown)_(start|done)$/.test(t)) {
    const labels = {deploy: 'Préparation des machines', inject: 'Injection des failles',
      verify: 'Vérification du scénario', teardown: 'Nettoyage'};
    const [step, state] = t.split('_');
    const result = ev.success === true ? 'réussi' : ev.success === false ? 'ÉCHEC' : 'résultat inconnu';
    text = `${labels[step]} S${ev.scenario_id} — ${state === 'start' ? 'en cours…' : result}`;
    const context = [];
    if (ev.playbook) context.push(ev.playbook);
    if (Number.isInteger(ev.attempt)) context.push(`tentative ${ev.attempt}`);
    if (typeof ev.duration_s === 'number' && Number.isFinite(ev.duration_s)) context.push(`${ev.duration_s.toFixed(1)} s`);
    if (Number.isInteger(ev.returncode)) context.push(`code retour ${ev.returncode}`);
    if (ev.timed_out === true) context.push('délai dépassé');
    if (context.length) text += ` (${context.join(' · ')})`;
    failed = state === 'done' && ev.success === false;
    fullText = String(ev.output || '');
    if (failed && fullText) {
      const lines = fullText.split('\n').map(line => line.trim()).filter(Boolean);
      const cause = lines.find(line => /\[ERROR\]|fatal:|UNREACHABLE|Failed to connect|timeout|not found|Permission denied/i.test(line));
      text += `\n${_truncate(cause || lines[lines.length - 1] || 'Erreur sans détail', 500)}`;
    }
    if (ev.log_saved === false) text += '\nAttention : journal non sauvegardé sur le serveur.';
    if (ev.log_file) text += `\nJournal : ${ev.log_file}`;
    if (ev.output_truncated === true) text += ev.log_file
      ? '\nExtrait limité ; la sortie complète est dans le journal du run.'
      : '\nExtrait de sortie limité ; journal complet indisponible.';
  } else if (t === 'oob_trip') {
    text = `🛑 ${ev.message || 'Watchdog OOB déclenché'}`;
    failed = true;
  } else if (t === 'oob_heartbeat') {
    if (Array.isArray(ev.failed_targets) && ev.failed_targets.length > 0) {
      text = `⚠ OOB dégradé (${ev.healthy ?? 0}/${ev.checked ?? 0}) : ${ev.failed_targets.join(', ')}`;
      failed = true;
    }
  }

  if (!text) return;
  if (ev.timestamp && !Number.isNaN(Date.parse(ev.timestamp))) {
    text = `[${new Date(ev.timestamp).toLocaleTimeString('fr-FR')}] ${text}`;
  }

  const line = document.createElement('div');
  line.className = `log-line ${t}${failed ? ' log-failed' : ''}`;
  const message = document.createElement('div');
  message.className = 'log-message';
  message.textContent = text;
  if (failed) message.setAttribute('role', 'alert');
  line.appendChild(message);

  if (fullText) {
    const details = document.createElement('details');
    details.open = failed;
    const summary = document.createElement('summary');
    summary.textContent = (ev.playbook || t === 'teardown_done') ? 'Sortie Ansible' : 'Détails';
    const output = document.createElement('pre');
    output.textContent = fullText;
    details.appendChild(summary);
    details.appendChild(output);
    line.appendChild(details);
  }

  log.appendChild(line);

  // Trim old lines
  while (log.children.length > MAX_LOG) log.removeChild(log.firstChild);
  log.scrollTop = log.scrollHeight;
}

// ── Sidebar Collapsible ────────────────────────────────────────────────────
function initCollapsibleSidebar() {
  document.querySelectorAll('.sidebar-section h3').forEach(h3 => {
    h3.addEventListener('click', () => {
      h3.parentElement.classList.toggle('collapsed');
    });
  });
}

function clearLog() {
  document.getElementById('log').innerHTML = '';
}

// ── Nmap parser ────────────────────────────────────────────────────────────
function parseNmapResult(raw) {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && parsed.stdout) raw = parsed.stdout;
  } catch(e) { console.warn('parseNmapResult JSON parse failed', e); }

  const hosts = {};
  let currentIp = null;

  for (const line of raw.split('\n')) {
    const ipMatch = line.match(/Nmap scan report for (?:(\S+) \()?(\d+\.\d+\.\d+\.\d+)\)?/);
    if (ipMatch) {
      currentIp = ipMatch[2];
      hosts[currentIp] = {hostname: ipMatch[1] || '', ports: [], os: ''};
      continue;
    }
    if (!currentIp) continue;
    const portMatch = line.trim().match(/^(\d+)\/(tcp|udp)\s+open\s+(\S+)\s*(.*)/);
    if (portMatch) {
      const label = `${portMatch[1]}/${portMatch[2]} ${portMatch[3]}${portMatch[4] ? ' ('+portMatch[4].trim().slice(0,40)+')' : ''}`;
      hosts[currentIp].ports.push(label);
    }
    const osMatch = line.match(/OS details?: (.+)/);
    if (osMatch) hosts[currentIp].os = osMatch[1].trim();
  }
  return hosts;
}

// ── Status polling (catch up after page reload) ────────────────────────────
async function pollStatus() {
  const status = await fetchJSON('/api/pipeline/status');
  if (!status) return;

  setCost(status.cost);
  renderRunQueue(status.queue || []);

  if (status.teardown_running) {
    if (status.lab_waiting) addLog({type: 'lab_waiting'});
    document.getElementById('btn-start').disabled = true;
    setEnqueueButtonVisible(true);
    document.getElementById('btn-batch-start').disabled = true;
    document.getElementById('btn-teardown').disabled = true;
    startSSE();
    return;
  }
  if (!status.running) {
    liveRunId = null;
    setEnqueueButtonVisible(false);
    return;
  }
  liveRunId = status.run_dir ? String(status.run_dir).split('/').pop() : null;
  const kind = runnerKind(status.runner_kind);
  setRunnerView(kind);
  lockRunnerChoice(true);

  // — UI state —
  document.getElementById('btn-start').disabled = true;
  setEnqueueButtonVisible(true);
  document.getElementById('btn-stop').style.display = 'block';
  if (!isGraphRunner(kind)) {
    const started = (status.recent_events || []).find(ev => ev.type === 'runner_started');
    setRunnerActivity('Exécution en cours', 'Connexion au journal…', started?.target_network || 'Réseau direct');
    document.getElementById('runner-activity').classList.add('running');
  }
  if (status.stopping) {
    const stopBtn = document.getElementById('btn-stop');
    stopBtn.disabled = true;
    stopBtn.textContent = 'Arrêt…';
  }

  // — Phase pills —
  if (isGraphRunner(kind)) {
    for (const p of (status.phases_done || [])) {
      setPhasePill(p.phase, 'done');
    }
    if (status.phase > 0) setPhasePill(status.phase, 'running');
  }

  // — Device progress chips (phase 3) —
  if (isGraphRunner(kind) && status.current_devices && status.current_devices.length > 0) {
    for (const dev of status.current_devices) {
      _deviceProgress[dev] = status.devices_done.includes(dev) ? 'done' : 'running';
    }
    updateDeviceProgress();
  }

  // — Sync scenario dropdown & topology —
  if (kind === 'rules' && status.run_dir) {
    activeRunId = status.run_dir.split('/').pop();
    await loadRulesAuditResults(status.run_dir);
  } else if (isGraphRunner(kind) && status.scenario_id) {
    if (isSealedScenarioId(status.scenario_id)) {
      document.getElementById('sel-scenario').value = '';
      showSealedTopologyPlaceholder();
    } else {
      document.getElementById('sel-scenario').value = String(status.scenario_id);
      await loadTopology(status.scenario_id);
    }
  } else if (isGraphRunner(kind) && status.run_dir) {
    const rid = status.run_dir.split('/').pop();
    const discoveredTopo = await _loadDiscoveredRunTopology(rid, null);
    if (discoveredTopo) {
      await loadTopology(null, discoveredTopo);
    }
  }

  // SSE replays retained events itself, then follows the live operation.
  startSSE();
}

function _buildFallbackTopologyFromRecon(reconContent) {
  const devices = Array.isArray(reconContent?.devices) ? reconContent.devices : [];
  if (!devices.length) return null;
  const nodes = [];
  const edges = [];
  const macGroups = {};
  const subnetPrefix = devices[0]?.ip ? devices[0].ip.split('.').slice(0, 3).join('.') + '.0/24' : 'LAN';
  const segId = `segment_${subnetPrefix}`;
  if (devices.length >= 2) {
    nodes.push({
      id: segId,
      label: `LAN ${subnetPrefix}`,
      ip: '',
      type: 'switch',
      role: 'Observed L2 broadcast segment',
      services: [],
      color: TYPE_COLOR.switch || '#95a5a6',
      virtual: true,
      out_of_scope: true,
    });
  }
  for (const d of devices) {
    if (!d?.ip) continue;
    const vendor = String(d.vendor || '').trim();
    const vlow = vendor.toLowerCase();
    const ports = Array.isArray(d.open_ports) ? d.open_ports.map(Number) : [];
    const hasMqtt = ports.includes(1883) || ports.includes(8883);
    const suffix = '.' + d.ip.split('.').pop();
    let type = 'compute';
    let label = d.ip;
    if (vlow.includes('rak') || vlow.includes('wisgate')) { type = 'gateway'; label = `RAK WisGate (${suffix})`; }
    else if (vlow.includes('tp-link')) { type = 'ap'; label = `TP-Link AP (${suffix})`; }
    else if (vlow.includes('ubiquiti')) { type = 'camera'; label = `Ubiquiti (${suffix})`; }
    else if (vlow.includes('nvidia') || vlow.includes('jetson')) { type = 'compute'; label = `NVIDIA Jetson (${suffix})`; }
    else if (vlow.includes('raspberry')) { type = hasMqtt ? 'gateway' : 'compute'; label = hasMqtt ? `Raspberry Pi MQTT (${suffix})` : `Raspberry Pi (${suffix})`; }
    else if (hasMqtt) { type = 'gateway'; label = `MQTT Broker (${suffix})`; }

    const services = Array.isArray(d.services)
      ? d.services.map(s => (s?.service && s?.port ? `${s.service}:${s.port}` : String(s?.service || s?.port || ''))).filter(Boolean)
      : ports.map(p => `port:${p}`);

    nodes.push({
      id: d.ip,
      label,
      ip: d.ip,
      type,
      role: vendor || 'Discovered Host',
      vendor,
      mac: d.mac || '',
      services,
      color: TYPE_COLOR[type] || TYPE_COLOR.compute,
    });
    if (devices.length >= 2) {
      edges.push({
        id: `${segId}-${d.ip}-ethernet`,
        source: segId,
        target: d.ip,
        protocol: 'ethernet',
        origin: 'observed_l2',
        color: '#bdc3c7',
      });
    }
    const mac = String(d.mac || '').trim().toLowerCase();
    if (mac && mac !== '00:00:00:00:00:00' && mac !== 'ff:ff:ff:ff:ff:ff') {
      (macGroups[mac] ||= []).push(d.ip);
    }
  }
  const parsedMacs = [];
  for (const [mac, ips] of Object.entries(macGroups)) {
    if (ips.length >= 2) {
      for (let i = 1; i < ips.length; i++) {
        edges.push({
          id: `${ips[0]}-${ips[i]}-alias`,
          source: ips[0],
          target: ips[i],
          protocol: 'alias',
          origin: 'observed_l2',
          label: 'same MAC',
          color: '#f39c12',
        });
      }
    }
    const parts = mac.split(':');
    if (parts.length === 6) {
      const lastByte = parseInt(parts[5], 16);
      if (!Number.isNaN(lastByte)) {
        parsedMacs.push({ prefix: parts.slice(0, 5).join(':'), lastByte, ip: ips[0] });
      }
    }
  }
  for (let i = 0; i < parsedMacs.length; i++) {
    for (let j = i + 1; j < parsedMacs.length; j++) {
      if (parsedMacs[i].prefix === parsedMacs[j].prefix && Math.abs(parsedMacs[i].lastByte - parsedMacs[j].lastByte) === 1) {
        edges.push({
          id: `${parsedMacs[i].ip}-${parsedMacs[j].ip}-alias-nic`,
          source: parsedMacs[i].ip,
          target: parsedMacs[j].ip,
          protocol: 'alias',
          origin: 'observed_l2',
          label: 'same host (eth/wifi)',
          color: '#f39c12',
        });
      }
    }
  }
  return { nodes, edges, subnet: subnetPrefix };
}

async function _loadDiscoveredRunTopology(runId, files = null) {
  if (!runId) return null;
  const eRunId = encodeURIComponent(runId);
  if (!files || files.includes('02_topology_graph.json')) {
    const topoRes = await fetchJSON(`/api/runs/${eRunId}/02_topology_graph.json`);
    if (topoRes?.content && Array.isArray(topoRes.content.nodes)) {
      return topoRes.content;
    }
  }
  if (!files || files.includes('02_recon_evidence.json')) {
    const reconRes = await fetchJSON(`/api/runs/${eRunId}/02_recon_evidence.json`);
    if (reconRes?.content) {
      return _buildFallbackTopologyFromRecon(reconRes.content);
    }
  }
  return null;
}

// ── Helpers ────────────────────────────────────────────────────────────────
async function fetchJSON(url) {
  try {
    const res = await fetch(url);
    if (!res.ok) {
      console.warn(`fetchJSON ${res.status} ${res.statusText}`, url);
      if (
        res.status === 401
        && window._lanceAuthAllRequired
        && !String(url || '').startsWith('/api/admin/session')
        && typeof openAdminLoginModal === 'function'
      ) {
        openAdminLoginModal({ required: true, onSuccess: window._lanceBootstrapDashboard });
      }
      return null;
    }
    return await res.json();
  } catch(err) {
    console.error('fetchJSON network error', url, err);
    return null;
  }
}

function _truncate(str, n) {
  return str.length > n ? str.slice(0, n) + '…' : str;
}

// ── Models & Providers manager ───────────────────────────────────────────────
// Reuses the generic #modal-overlay. Reads the SQLite registry via
// /api/models/registry and edits it via the models/providers CRUD endpoints.
// API keys live in .env — only the env-var NAME (api_key_env) is ever stored.
// The provider-admin credential is intentionally page-memory only. It is never
// serialized into HTML, storage, URLs, or any request other than provider
// mutations.
const _mgr = {
  models: [], providers: [], editModel: null, editProvider: null, msg: '', msgOk: true,
  adminToken: '', openVersion: 0, managerOpen: false,
};

async function adminFetch(url, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const target = new URL(url, window.location.href);
  const page = new URL(window.location.href);
  const mutation = !['GET', 'HEAD', 'OPTIONS'].includes(method);
  const suppliedHeaders = options.headers?.entries instanceof Function
    ? Array.from(options.headers.entries()) : Object.entries(options.headers || {});
  const headers = Object.fromEntries(suppliedHeaders.filter(([name]) => name.toLowerCase() !== 'authorization'));
  if (!mutation || target.origin !== page.origin || !target.pathname.startsWith('/api/')) {
    // Never forward credentials explicitly supplied by a caller to another origin.
    return fetch(url, {...options, headers});
  }
  // Launches are public by default, unless LANCE_REQUIRE_LAUNCH_AUTH=1 is enabled on the server.
  if (
    method === 'POST'
    && ['/api/pipeline/start', '/api/pipeline/batch'].includes(target.pathname)
    && !window._lanceLaunchAuthRequired
  ) {
    return fetch(url, {...options, headers, credentials: 'omit', redirect: 'error'});
  }
  headers['X-Lance-Admin-Session'] = '1';
  const suppliedToken = suppliedHeaders.find(([name]) => name.toLowerCase() === 'authorization');
  if (suppliedToken) headers.Authorization = suppliedToken[1];
  return fetch(url, {...options, headers, redirect: 'error'});
}

async function apiSend(method, url, body, options = {}) {
  try {
    const headers = body ? { 'Content-Type': 'application/json' } : {};
    const requestMethod = String(method || '').toUpperCase();
    let providerMutation = false;
    try {
      const target = new URL(url, window.location.href);
      const page = new URL(window.location.href);
      providerMutation = target.origin === page.origin && (
        (requestMethod === 'POST' && target.pathname === '/api/providers') ||
        (requestMethod === 'PATCH' && /^\/api\/providers\/[^/]+$/.test(target.pathname))
      );
    } catch (_) {}
    if (options.adminToken && providerMutation) {
      headers.Authorization = `Bearer ${options.adminToken}`;
    }
    const res = await adminFetch(url, {
      method: requestMethod,
      headers: Object.keys(headers).length ? headers : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { detail: String(err) } };
  }
}

let _adminLoginModalOpen = false;
function openAdminLoginModal({ required = false, onSuccess = null } = {}) {
  if (_adminLoginModalOpen) return;
  const overlay = document.getElementById('modal-overlay');
  const titleEl = document.getElementById('modal-title');
  const bodyEl = document.getElementById('modal-body');
  if (!overlay || !titleEl || !bodyEl) return;
  _adminLoginModalOpen = true;
  titleEl.textContent = '🔐 Authentification administrateur requise';
  bodyEl.innerHTML = `
    <form id="lance-admin-login-form" style="display:flex;flex-direction:column;gap:12px;padding:8px 0">
      <p style="margin:0;color:var(--muted);font-size:13px">
        Cette instance LANCE exige une session administrateur authentifiée (<code>LANCE_REQUIRE_AUTH_ALL=1</code>).
        La clé n'est jamais enregistrée dans le navigateur : seule une session cookie HttpOnly est créée.
      </p>
      <label style="font-size:12px;font-weight:600">Clé administrateur
        <input id="lance-admin-login-key" type="password" autocomplete="current-password" required
               placeholder="LANCE_ADMIN_TOKEN"
               style="width:100%;margin-top:6px;padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg);color:var(--text)" />
      </label>
      <div id="lance-admin-login-err" style="min-height:18px;font-size:12px;color:var(--danger,#ef4444)"></div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="submit" class="btn btn-primary" id="lance-admin-login-submit">Se connecter</button>
      </div>
    </form>`;
  overlay.classList.add('open');
  const form = document.getElementById('lance-admin-login-form');
  const input = document.getElementById('lance-admin-login-key');
  const errEl = document.getElementById('lance-admin-login-err');
  const submitBtn = document.getElementById('lance-admin-login-submit');
  const closeBtn = document.getElementById('modal-close');
  if (required) {
    overlay.dataset.lockClose = '1';
    if (closeBtn) closeBtn.style.display = 'none';
  } else {
    delete overlay.dataset.lockClose;
    if (closeBtn) closeBtn.style.display = '';
  }
  if (input) input.focus();
  if (form) {
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const token = (input ? input.value : '').trim();
      if (!token) return;
      errEl.textContent = '';
      if (submitBtn) submitBtn.disabled = true;
      try {
        const res = await fetch('/api/admin/session', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'X-Lance-Admin-Session': '1',
          },
          redirect: 'error',
        });
        if (input) input.value = '';
        if (res.ok) {
          _adminLoginModalOpen = false;
          delete overlay.dataset.lockClose;
          if (closeBtn) closeBtn.style.display = '';
          overlay.classList.remove('open');
          if (typeof onSuccess === 'function') await onSuccess();
          return;
        }
        if (res.status === 429) {
          const retry = res.headers.get('Retry-After') || '60';
          errEl.textContent = `Trop de tentatives. Réessayez dans ${retry} s.`;
        } else if (res.status === 503) {
          errEl.textContent = 'Authentification administrateur non configurée côté serveur.';
        } else {
          errEl.textContent = 'Clé administrateur invalide.';
        }
      } catch (e) {
        if (input) input.value = '';
        errEl.textContent = `Erreur réseau : ${e.message || e}`;
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }
}

async function openModelsManager() {
  const version = ++_mgr.openVersion;
  _mgr.managerOpen = true;
  const overlay = document.getElementById('modal-overlay');
  document.getElementById('modal-title').textContent = '⚙️ Modèles & Providers';
  document.getElementById('modal-body').innerHTML =
    '<div style="padding:16px;color:var(--muted)">Chargement…</div>';
  overlay._prevFocus = document.activeElement;
  overlay.classList.add('open');
  _mgr.editModel = null; _mgr.editProvider = null; _mgr.msg = '';
  await _mgrReload(version);
  if (_mgrIsCurrent(version)) document.getElementById('modal-close').focus();
}

function _mgrIsCurrent(version) {
  if (version !== _mgr.openVersion || !_mgr.managerOpen) return false;
  const overlay = document.getElementById('modal-overlay');
  const title = document.getElementById('modal-title');
  const compare = document.getElementById('compare-overlay');
  return Boolean(
    overlay && overlay.classList.contains('open') &&
    title && title.textContent === '⚙️ Modèles & Providers' &&
    !(compare && compare.classList.contains('open'))
  );
}

async function _mgrReload(version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return false;
  const reg = await apiSend('GET', '/api/models/registry');
  if (!_mgrIsCurrent(version)) return false;
  if (!reg.ok) {
    const detail = reg.data ? _formatErrDetail(reg.data.detail) : `HTTP ${reg.status}`;
    document.getElementById('modal-body').innerHTML =
      `<div style="padding:16px;color:#e06c75">Gestion indisponible : ${escapeHtml(detail)}` +
      `<br><span style="color:var(--muted);font-size:11px">La base SQLite est requise — lance ` +
      `<code>python3 -m src.db.seed</code> sur le maître.</span></div>`;
    return false;
  }
  _mgr.models = reg.data.models || [];
  _mgr.providers = reg.data.providers || [];
  _renderManager(version);
  return true;
}

function _mgrMessageMarkup() {
  if (!_mgr.msg) return '<div id="mgr-message" role="status" aria-live="polite" tabindex="-1"></div>';
  const bg = _mgr.msgOk ? 'rgba(70,180,90,0.15)' : 'rgba(224,108,117,0.18)';
  const fg = _mgr.msgOk ? '#46b45a' : '#e06c75';
  return `<div id="mgr-message" role="status" aria-live="polite" tabindex="-1" style="margin:6px 0;padding:6px 10px;border-radius:6px;font-size:12px;background:${bg};color:${fg}">${escapeHtml(_mgr.msg)}</div>`;
}

function _mgrSetMsg(text, ok = true, focus = false, version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return false;
  const bg = ok ? 'rgba(70,180,90,0.15)' : 'rgba(224,108,117,0.18)';
  const fg = ok ? '#46b45a' : '#e06c75';
  _mgr.msg = String(text);
  _mgr.msgOk = ok;
  const current = document.getElementById('mgr-message');
  if (current) {
    current.textContent = _mgr.msg;
    current.style.margin = '6px 0';
    current.style.padding = '6px 10px';
    current.style.borderRadius = '6px';
    current.style.fontSize = '12px';
    current.style.background = bg;
    current.style.color = fg;
    if (focus) current.focus();
  }
  return true;
}

function _mgrReadAdminToken() {
  const field = document.getElementById('mgr-admin-token');
  // Keep the page-memory value synchronized with the visible field. Rendering
  // rehydrates the property only; the token is never serialized into markup.
  if (field) _mgr.adminToken = field.value;
  return _mgr.adminToken;
}

function _mgrProviderRequest(method, url, body) {
  const token = _mgrReadAdminToken();
  return apiSend(method, url, body, token ? { adminToken: token } : {});
}

function _mgrProviderError(response) {
  if (response.status === 401) {
    return 'Clé admin absente ou invalide. Saisissez la clé administrateur puis réessayez.';
  }
  if (response.status === 503) {
    const detail = response.data && response.data.detail;
    if (detail && typeof detail === 'object' && detail.code === 'admin_auth_not_configured') {
      return 'Gestion des providers indisponible : la clé admin n’est pas configurée côté serveur.';
    }
    return 'Gestion des providers indisponible : la base SQLite ou le service est indisponible.';
  }
  const detail = _formatErrDetail(response.data && response.data.detail);
  // Keep a defensive redaction boundary if a future server error accidentally
  // includes the in-memory credential.
  return _mgr.adminToken && detail.includes(_mgr.adminToken)
    ? detail.split(_mgr.adminToken).join('[clé masquée]')
    : detail;
}

function _mgrPrice(v) { return (v === null || v === undefined) ? '—' : '$' + Number(v).toFixed(2); }

function _renderManager(version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return false;
  const em = _mgr.editModel;     // model being edited (or null = add)
  const ep = _mgr.editProvider;  // provider being edited (or null = add)
  const provOpts = (sel) => _mgr.providers
    .map(p => `<option value="${escapeHtml(p.name)}"${sel === p.name ? ' selected' : ''}>${escapeHtml(p.name)}</option>`)
    .join('');

  const modelRows = _mgr.models.map(m => `
    <tr data-slug="${escapeHtml(m.slug)}">
      <td style="font-family:monospace;font-size:11px">${escapeHtml(m.slug)}</td>
      <td>${escapeHtml(m.provider || '—')}</td>
      <td>${escapeHtml(m.label || '')}</td>
      <td style="text-align:right">${m.parameter_count_b == null ? '—' : Number(m.parameter_count_b).toFixed(1) + 'B'}</td>
      <td style="text-align:right">${m.active_parameter_count_b == null ? '—' : Number(m.active_parameter_count_b).toFixed(1) + 'B'}</td>
      <td>${escapeHtml(m.profile_policy || 'auto')} → ${escapeHtml(m.effective_profile || 'full')}</td>
      <td style="text-align:center"><button class="mgr-icon" data-act="star" title="Basculer recommandé">${m.recommended ? '★' : '☆'}</button></td>
      <td style="text-align:center"><input type="checkbox" data-act="toggle"${m.enabled ? ' checked' : ''} aria-label="Activé"></td>
      <td style="text-align:right">${_mgrPrice(m.input_per_mtok)}</td>
      <td style="text-align:right">${_mgrPrice(m.output_per_mtok)}</td>
      <td style="font-family:monospace;font-size:10px;color:var(--muted)">${escapeHtml(m.base_url || '')}</td>
      <td style="white-space:nowrap"><button class="mgr-icon" data-act="edit" title="Éditer">✏️</button> <button class="mgr-icon" data-act="del" title="Supprimer">🗑️</button></td>
    </tr>`).join('');

  const provRows = _mgr.providers.map(p => `
    <tr data-name="${escapeHtml(p.name)}">
      <td><strong>${escapeHtml(p.name)}</strong></td>
      <td>${escapeHtml(p.kind || 'cloud')}</td>
      <td style="font-family:monospace;font-size:10px">${escapeHtml(p.base_url || '—')}</td>
      <td style="font-family:monospace;font-size:10px">${escapeHtml(p.default_model || '—')}</td>
      <td style="font-family:monospace;font-size:10px">${escapeHtml(p.api_key_env || '—')}</td>
      <td><button class="mgr-icon" data-act="pedit" title="Éditer">✏️</button></td>
    </tr>`).join('');

  const th = 'style="text-align:left;padding:4px 8px;border-bottom:1px solid var(--border, #30363d);font-size:11px;color:var(--muted)"';
  const tableStyle = 'style="width:100%;border-collapse:collapse;font-size:12px"';
  const inp = 'style="width:100%;box-sizing:border-box;padding:4px 6px;margin:2px 0"';

  document.getElementById('modal-body').innerHTML = `
    <style>
      #modal-body .mgr-icon{background:none;border:none;cursor:pointer;font-size:14px;padding:2px 4px;color:inherit}
      #modal-body .mgr-icon:hover{filter:brightness(1.4)}
      #modal-body td{padding:4px 8px;border-bottom:1px solid rgba(128,128,128,0.12);vertical-align:middle}
      #modal-body .mgr-form{display:grid;grid-template-columns:repeat(2,1fr);gap:6px 12px;margin:8px 0;padding:10px;background:rgba(128,128,128,0.06);border-radius:8px}
      #modal-body .mgr-form label{font-size:11px;color:var(--muted);display:flex;flex-direction:column;gap:2px}
      #modal-body .mgr-form .full{grid-column:1/-1}
      #modal-body h4{margin:14px 0 4px}
    </style>
    ${_mgrMessageMarkup()}

    <h4>Modèles <span style="font-weight:400;color:var(--muted);font-size:11px">(${_mgr.models.length})</span></h4>
    <div style="overflow:auto;max-height:38vh">
      <table ${tableStyle}>
        <thead><tr>
          <th ${th}>Slug</th><th ${th}>Provider</th><th ${th}>Label</th>
          <th ${th} style="text-align:right">Params</th><th ${th} style="text-align:right">Actifs</th><th ${th}>Profil</th>
          <th ${th} style="text-align:center">★</th><th ${th} style="text-align:center">Activé</th>
          <th ${th} style="text-align:right">$in/M</th><th ${th} style="text-align:right">$out/M</th>
          <th ${th}>base_url</th><th ${th}>Actions</th>
        </tr></thead>
        <tbody>${modelRows || '<tr><td colspan="12" style="color:var(--muted)">Aucun modèle</td></tr>'}</tbody>
      </table>
    </div>

    <form class="mgr-form" data-form="model">
      <div class="full"><strong>${em ? 'Modifier le modèle' : '+ Ajouter un modèle'}</strong></div>
      <label>Slug<input id="mgr-m-slug" ${inp} value="${em ? escapeHtml(em.slug) : ''}" placeholder="ex: deepseek/deepseek-v4-flash" ${em ? 'readonly' : 'required'}></label>
      <label>Provider<select id="mgr-m-provider" ${inp}>${provOpts(em ? em.provider : null)}</select></label>
      <label>Label<input id="mgr-m-label" ${inp} value="${em ? escapeHtml(em.label || '') : ''}" placeholder="nom affiché"></label>
      <label>base_url (override, optionnel)<input id="mgr-m-baseurl" ${inp} value="${em ? escapeHtml(em.base_url || '') : ''}" placeholder="hérité du provider si vide"></label>
      <label>Prix $/M input<input id="mgr-m-in" type="number" step="0.01" ${inp} value="${em && em.input_per_mtok != null ? em.input_per_mtok : ''}"></label>
      <label>Prix $/M output<input id="mgr-m-out" type="number" step="0.01" ${inp} value="${em && em.output_per_mtok != null ? em.output_per_mtok : ''}"></label>
      <label>Paramètres totaux (B)<input id="mgr-m-params" type="number" min="0.1" step="0.1" ${inp} value="${em && em.parameter_count_b != null ? em.parameter_count_b : ''}"></label>
      <label>Paramètres actifs MoE (B)<input id="mgr-m-active-params" type="number" min="0.1" step="0.1" ${inp} value="${em && em.active_parameter_count_b != null ? em.active_parameter_count_b : ''}"></label>
      <label>Politique de profil<select id="mgr-m-profile" ${inp}>
        <option value="auto"${!em || (em.profile_policy || 'auto') === 'auto' ? ' selected' : ''}>auto (complet par défaut)</option>
        <option value="full"${em && em.profile_policy === 'full' ? ' selected' : ''}>full</option>
        <option value="compact"${em && em.profile_policy === 'compact' ? ' selected' : ''}>compact (archivé · local-moe)</option>
      </select></label>
      <label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" id="mgr-m-rec" ${em && em.recommended ? 'checked' : ''}> Recommandé</label>
      <label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" id="mgr-m-en" ${!em || em.enabled ? 'checked' : ''}> Activé</label>
      <div class="full" style="display:flex;gap:8px">
        <button type="submit">${em ? 'Enregistrer' : 'Ajouter'}</button>
        ${em ? '<button type="button" data-act="cancel-model">Annuler</button>' : ''}
      </div>
    </form>

    <h4>Providers <span style="font-weight:400;color:var(--muted);font-size:11px">(${_mgr.providers.length})</span></h4>
    <div style="overflow:auto">
      <table ${tableStyle}>
        <thead><tr>
          <th ${th}>Nom</th><th ${th}>Type</th><th ${th}>base_url</th>
          <th ${th}>default_model</th><th ${th}>api_key_env</th><th ${th}></th>
        </tr></thead>
        <tbody>${provRows}</tbody>
      </table>
    </div>

    <form class="mgr-form" data-form="provider">
      <div class="full"><strong>${ep ? 'Modifier le provider' : '+ Ajouter un provider'}</strong></div>
      <label class="full">Clé admin (inutile si une session est déjà ouverte)
        <input id="mgr-admin-token" type="password" ${inp} autocomplete="current-password" spellcheck="false" placeholder="Saisissez la clé administrateur">
        <span style="font-size:10px;color:var(--muted)">Collage autorisé. Conservée uniquement en mémoire jusqu’à l’effacement.</span>
      </label>
      <label>Nom<input id="mgr-p-name" ${inp} value="${ep ? escapeHtml(ep.name) : ''}" placeholder="ex: local" ${ep ? 'readonly' : 'required'}></label>
      <label>Type<select id="mgr-p-kind" ${inp}>
        <option value="cloud"${ep && ep.kind === 'cloud' ? ' selected' : ''}>cloud</option>
        <option value="local"${ep && ep.kind === 'local' ? ' selected' : ''}>local</option>
      </select></label>
      <label>base_url<input id="mgr-p-baseurl" ${inp} value="${ep ? escapeHtml(ep.base_url || '') : ''}" placeholder="https://… ou http://localhost:11434/v1"></label>
      <label>default_model<input id="mgr-p-default" ${inp} value="${ep ? escapeHtml(ep.default_model || '') : ''}"></label>
      <label>Appels au modèle<select id="mgr-p-request-mode" ${inp}>
        <option value="sequential"${!ep || ep.request_mode !== 'parallel' ? ' selected' : ''}>Séquentiel</option>
        <option value="parallel"${ep && ep.request_mode === 'parallel' ? ' selected' : ''}>Parallèle</option>
      </select><span>Indépendant du profil full/compact. Séquentiel : un appel à la fois par serveur dans cette instance du pipeline.</span></label>
      <label class="full">Nom de la variable .env pour la clé (api_key_env) — <em>la clé elle-même se met dans <code>.env</code>, pas ici</em>
        <input id="mgr-p-keyenv" ${inp} value="${ep ? escapeHtml(ep.api_key_env || '') : ''}" placeholder="ex: QWEN_API_KEY"></label>
      <div class="full" style="display:flex;gap:8px">
        <button type="submit">${ep ? 'Enregistrer' : 'Ajouter'}</button>
        ${ep ? '<button type="button" data-act="cancel-provider">Annuler</button>' : ''}
        <button type="button" data-act="clear-admin-token" title="Effacer la clé conservée en mémoire">Effacer la clé et fermer</button>
      </div>
    </form>`;

  const body = document.getElementById('modal-body');
  body.onclick = e => _mgrOnClick(e, version);
  body.onchange = e => _mgrOnChange(e, version);
  body.onsubmit = e => _mgrOnSubmit(e, version);
  const adminTokenField = document.getElementById('mgr-admin-token');
  if (adminTokenField) {
    // Rehydrate the property after a successful reload; it is not emitted in
    // the HTML template or persisted by browser storage.
    adminTokenField.value = _mgr.adminToken;
    adminTokenField.addEventListener('input', () => {
      if (_mgrIsCurrent(version)) _mgr.adminToken = adminTokenField.value;
    });
  }
  _mgr.msg = '';
  return true;
}

function _mgrSlugOf(el) { const tr = el.closest('tr[data-slug]'); return tr && tr.dataset.slug; }

async function _mgrOnClick(e, version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return;
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;
  if (act === 'clear-admin-token') {
    _mgr.adminToken = '';
    const field = document.getElementById('mgr-admin-token');
    if (field) field.value = '';
    closeModal();
    return;
  }
  if (act === 'cancel-model') { _mgr.editModel = null; _renderManager(version); return; }
  if (act === 'cancel-provider') { _mgr.editProvider = null; _renderManager(version); return; }

  const slug = _mgrSlugOf(btn);
  if (act === 'star') {
    const m = _mgr.models.find(x => x.slug === slug);
    await _mgrPatchModel(slug, { recommended: !m.recommended }, version);
  } else if (act === 'edit') {
    _mgr.editModel = _mgr.models.find(x => x.slug === slug);
    _renderManager(version);
  } else if (act === 'del') {
    if (!confirm(`Supprimer le modèle « ${slug} » ?`)) return;
    const r = await apiSend('DELETE', `/api/models/${slug}`);
    if (!_mgrIsCurrent(version)) return;
    if (r.ok) { _mgrSetMsg(`Modèle supprimé : ${slug}`, true, false, version); } else { _mgrSetMsg(_formatErrDetail(r.data && r.data.detail), false, false, version); }
    await _mgrAfterChange(version);
  } else if (act === 'pedit') {
    const name = btn.closest('tr[data-name]').dataset.name;
    _mgr.editProvider = _mgr.providers.find(x => x.name === name);
    _renderManager(version);
  }
}

async function _mgrOnChange(e, version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return;
  if (e.target.dataset.act === 'toggle') {
    const slug = _mgrSlugOf(e.target);
    await _mgrPatchModel(slug, { enabled: e.target.checked }, version);
  }
}

async function _mgrPatchModel(slug, patch, version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return;
  const r = await apiSend('PATCH', `/api/models/${slug}`, patch);
  if (!_mgrIsCurrent(version)) return;
  if (r.ok) { _mgrSetMsg(`Modèle mis à jour : ${slug}`, true, false, version); } else { _mgrSetMsg(_formatErrDetail(r.data && r.data.detail), false, false, version); }
  await _mgrAfterChange(version);
}

function _num(id) { const v = document.getElementById(id).value.trim(); return v === '' ? null : Number(v); }

async function _mgrOnSubmit(e, version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return;
  e.preventDefault();
  const form = e.target.dataset.form;
  if (form === 'model') {
    const payload = {
      provider: document.getElementById('mgr-m-provider').value,
      label: document.getElementById('mgr-m-label').value.trim() || null,
      base_url: document.getElementById('mgr-m-baseurl').value.trim() || null,
      input_per_mtok: _num('mgr-m-in'),
      output_per_mtok: _num('mgr-m-out'),
      parameter_count_b: _num('mgr-m-params'),
      active_parameter_count_b: _num('mgr-m-active-params'),
      profile_policy: document.getElementById('mgr-m-profile').value,
      recommended: document.getElementById('mgr-m-rec').checked,
      enabled: document.getElementById('mgr-m-en').checked,
    };
    let r;
    if (_mgr.editModel) {
      r = await apiSend('PATCH', `/api/models/${_mgr.editModel.slug}`, payload);
    } else {
      payload.slug = document.getElementById('mgr-m-slug').value.trim();
      if (!payload.slug) { _mgrSetMsg('Slug requis', false, false, version); _renderManager(version); return; }
      r = await apiSend('POST', '/api/models', payload);
    }
    if (!_mgrIsCurrent(version)) return;
    if (r.ok) { _mgr.editModel = null; _mgrSetMsg('Modèle enregistré', true, false, version); } else { _mgrSetMsg(_formatErrDetail(r.data && r.data.detail), false, false, version); }
    await _mgrAfterChange(version);
  } else if (form === 'provider') {
    _mgrReadAdminToken();
    const payload = {
      base_url: document.getElementById('mgr-p-baseurl').value.trim() || null,
      default_model: document.getElementById('mgr-p-default').value.trim() || null,
      api_key_env: document.getElementById('mgr-p-keyenv').value.trim() || null,
      kind: document.getElementById('mgr-p-kind').value,
      request_mode: document.getElementById('mgr-p-request-mode').value,
    };
    let r;
    if (_mgr.editProvider) {
      r = await _mgrProviderRequest('PATCH', `/api/providers/${_mgr.editProvider.name}`, payload);
    } else {
      payload.name = document.getElementById('mgr-p-name').value.trim();
      if (!payload.name) { _mgrSetMsg('Nom requis', false, false, version); _renderManager(version); return; }
      r = await _mgrProviderRequest('POST', '/api/providers', payload);
    }
    if (!_mgrIsCurrent(version)) return;
    if (r.ok) {
      _mgr.editProvider = null;
      _mgrSetMsg('Provider enregistré', true, false, version);
      await _mgrAfterChange(version);
    } else {
      // Keep the provider form (including its non-serialized key field) in
      // place so a 401/503 can be retried without re-entering the form.
      _mgrSetMsg(_mgrProviderError(r), false, r.status === 401 || r.status === 503, version);
    }
  }
}

// Reload the registry, re-render the panel, and refresh the main model selector.
async function _mgrAfterChange(version = _mgr.openVersion) {
  if (!_mgrIsCurrent(version)) return;
  const refreshed = await _mgrReload(version);
  if (!refreshed || !_mgrIsCurrent(version)) return;
  try { await loadModels(); } catch (_) {}
}

// ── Demo Replay Player (offline playback from recorded artifacts) ───────────
const _replay = {
  active: false,
  paused: false,
  runId: null,
  events: [],
  phaseOffsets: {},
  curPhase: 0,
  idx: 0,
  timer: null,
  kpis: { tools: 0, hyp: 0, conf: 0, comp: 0 },
};

const _REPLAY_SEV_RANK = { INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 };
const _REPLAY_SEV_COLOR = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#3b82f6',
  INFO: '#64748b',
};

function _replayEscape(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function _replayUpdateUI() {
  const bar = document.getElementById('replay-bar');
  const feed = document.getElementById('replay-feed');
  const fill = document.getElementById('replay-progress-fill');
  const txt = document.getElementById('replay-progress-text');
  const toggle = document.getElementById('btn-replay-toggle');
  if (!bar) return;
  bar.hidden = !_replay.active;
  if (feed) feed.hidden = !_replay.active;
  const total = _replay.events.length;
  const pct = total > 0 ? Math.min(100, Math.round((_replay.idx / total) * 100)) : 0;
  if (fill) fill.style.width = `${pct}%`;
  if (txt) txt.textContent = `${_replay.idx}/${total}`;
  if (toggle) toggle.textContent = _replay.paused ? '▶' : '⏸';
  const dot = document.getElementById('replay-live-dot');
  if (dot && dot.classList) dot.classList.toggle('paused', _replay.paused);
  const kTools = document.getElementById('rkpi-tools');
  const kHyp = document.getElementById('rkpi-hyp');
  const kConf = document.getElementById('rkpi-conf');
  const kComp = document.getElementById('rkpi-comp');
  if (kTools) kTools.textContent = String(_replay.kpis.tools);
  if (kHyp) kHyp.textContent = String(_replay.kpis.hyp);
  if (kConf) kConf.textContent = String(_replay.kpis.conf);
  if (kComp) kComp.textContent = String(_replay.kpis.comp);
  const chapBox = document.getElementById('replay-chapters');
  if (chapBox && typeof chapBox.querySelectorAll === 'function') {
    chapBox.querySelectorAll('.replay-chap').forEach(btn => {
      if (btn.classList && btn.dataset) {
        btn.classList.toggle('active', Number(btn.dataset.phase) === _replay.curPhase);
      }
    });
  }
}

function _replayRenderChapters() {
  const box = document.getElementById('replay-chapters');
  if (!box) return;
  box.innerHTML = '';
  const phases = Object.keys(_replay.phaseOffsets || {}).map(Number).sort((a, b) => a - b);
  for (const p of phases) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'replay-chap';
    if (b.dataset) b.dataset.phase = String(p);
    b.textContent = `P${p}`;
    b.title = `Jump to Phase ${p}`;
    if (typeof b.addEventListener === 'function') {
      b.addEventListener('click', () => replaySeekTo(_replay.phaseOffsets[String(p)] || 0));
    }
    box.appendChild(b);
  }
}

function _replayPrependCard(sev, badgeText, badgeCls, title, subtitle, proof) {
  const feed = document.getElementById('replay-feed');
  if (!feed) return;
  const card = document.createElement('div');
  card.className = `replay-card sev-${sev || 'INFO'}`;
  card.innerHTML =
    `<div class="replay-card-head">` +
      `<span class="replay-card-title">${_replayEscape(title)}</span>` +
      `<span class="replay-badge ${badgeCls}">${_replayEscape(badgeText)}</span>` +
    `</div>` +
    (subtitle ? `<div style="color:var(--muted);font-size:10px">${_replayEscape(subtitle)}</div>` : '') +
    (proof ? `<div class="replay-card-proof">${_replayEscape(proof)}</div>` : '');
  if (feed.firstChild) feed.insertBefore(card, feed.firstChild);
  else feed.appendChild(card);
  while (feed.children && feed.children.length > 25) {
    feed.removeChild(feed.lastChild);
  }
}

function _replayPulseNode(deviceKey, colorHex) {
  if (!deviceKey) return;
  const needle = String(deviceKey).toLowerCase();
  if (typeof cy !== 'undefined' && cy) {
    cy.nodes().forEach(node => {
      const id = String(node.id() || '').toLowerCase();
      const ip = String(node.data('ip') || '').toLowerCase();
      const lbl = String(node.data('label') || '').toLowerCase();
      if (id === needle || ip === needle || (ip && needle.includes(ip)) || lbl.includes(needle)) {
        node.style('border-width', '5px');
        node.style('border-color', colorHex || '#38bdf8');
        setTimeout(() => {
          try { node.style('border-width', '2px'); } catch (_) {}
        }, 420);
      }
    });
  }
  if (typeof window !== 'undefined' && window.Topology3D && typeof window.Topology3D.pulseNode === 'function') {
    window.Topology3D.pulseNode(deviceKey, colorHex || '#38bdf8');
  }
}

function _replayAddCredChip(label, isAccess) {
  const box = document.getElementById('replay-creds');
  if (!box) return;
  box.hidden = false;
  const chip = document.createElement('span');
  chip.className = 'replay-cred-chip' + (isAccess ? ' access' : '');
  chip.textContent = label;
  box.appendChild(chip);
}

function _replayHighlightNode(deviceKey, severity, optsFlag) {
  if (!deviceKey) return;
  const needle = String(deviceKey).toLowerCase();
  const sev = String(severity || 'INFO').toUpperCase();
  const rank = _REPLAY_SEV_RANK[sev] || 1;
  const color = _REPLAY_SEV_COLOR[sev] || '#3b82f6';
  if (typeof cy !== 'undefined' && cy) {
    cy.nodes().forEach(node => {
      const id = String(node.id() || '').toLowerCase();
      const ip = String(node.data('ip') || '').toLowerCase();
      const lbl = String(node.data('label') || '').toLowerCase();
      if (id === needle || ip === needle || lbl.includes(needle)) {
        const curRank = _REPLAY_SEV_RANK[node.data('_replaySev') || ''] || 0;
        if (rank >= curRank) {
          node.data('_replaySev', sev);
          node.style('background-color', color);
          node.style('border-color', color);
        }
      }
    });
  }
  if (typeof window !== 'undefined' && window.Topology3D && typeof window.Topology3D.setNodeSeverity === 'function') {
    window.Topology3D.setNodeSeverity(deviceKey, sev, optsFlag);
  }
  _replayPulseNode(deviceKey, color);
}

function _replaySetStage(text) {
  const el = document.getElementById('replay-stage-label');
  if (el) el.textContent = text;
}

function _replayApplyEvent(ev, silent) {
  if (ev.phase) _replay.curPhase = Number(ev.phase) || _replay.curPhase;
  if (ev.type === 'phase_start') {
    _replaySetStage(`PHASE ${ev.phase} · ${ev.name || ''}`);
    if (typeof setPhasePill === 'function') setPhasePill(ev.phase, 'running');
    if (!silent && typeof addLog === 'function') addLog({ type: 'phase_start', phase: ev.phase, name: ev.name });
  } else if (ev.type === 'phase_done') {
    if (typeof setPhasePill === 'function') {
      setPhasePill(ev.phase, ev.status === 'failed' ? 'failed' : 'done');
    }
    if (!silent && typeof addLog === 'function') {
      addLog({ type: 'phase_done', phase: ev.phase, name: ev.name, status: ev.status });
    }
  } else if (ev.type === 'tool_call') {
    _replay.kpis.tools += 1;
    if (!silent) {
      _replaySetStage(`PHASE ${ev.phase} · ${ev.tool}${ev.target ? ' → ' + ev.target : ''}`);
      const pColor = ev.phase >= 4 ? '#f97316' : '#38bdf8';
      if (ev.target) _replayPulseNode(ev.target, pColor);
      if (typeof addLog === 'function') {
        addLog({
          type: 'tool_call',
          name: ev.tool,
          args: ev.detail ? { target: ev.detail } : {},
        });
      }
    }
  } else if (ev.type === 'finding') {
    if (ev.verified) _replay.kpis.conf += 1;
    else _replay.kpis.hyp += 1;
    _replayHighlightNode(ev.device, ev.severity, { verified: !!ev.verified });
    const svcPort = ev.service ? `${ev.service}${ev.port ? ':' + ev.port : ''}` : '';
    const sub = [ev.device, svcPort].filter(Boolean).join(' · ');
    _replayPrependCard(
      ev.severity,
      ev.verified ? '✓ CONFIRMED' : 'HYPOTHESIS',
      ev.verified ? 'ok' : 'hyp',
      `${ev.severity} — ${ev.title}`,
      sub,
      ev.proof || ''
    );
    if (!silent) {
      _replaySetStage(`PHASE ${ev.phase} · ${ev.verified ? '✓ CONFIRMED' : 'HYPOTHESIS'} on ${ev.device}`);
      if (typeof addLog === 'function') {
        const tag = ev.verified ? '✓ CONFIRMED' : 'HYPOTHESIS';
        addLog({
          type: 'info',
          message: `[Phase ${ev.phase} · ${tag}] [${ev.severity}] ${ev.device} — ${ev.title}`,
        });
      }
    }
  } else if (ev.type === 'credential') {
    const pair = ev.secret ? `${ev.user}:${ev.secret}` : ev.user;
    _replayAddCredChip(`🔑 ${pair} ← ${ev.source}`, false);
    if (!silent) {
      _replaySetStage(`PHASE 5 · 🔑 CREDENTIAL HARVESTED on ${ev.source}`);
      _replayPulseNode(ev.source, '#fbbf24');
    }
    _replayPrependCard(
      'HIGH',
      '🔑 CREDENTIAL',
      'hyp',
      `${pair}`,
      `Harvested on ${ev.source}${ev.service ? ' (' + ev.service + ')' : ''}`,
      ''
    );
  } else if (ev.type === 'intrusion') {
    _replay.kpis.comp += 1;
    _replayHighlightNode(ev.device, 'CRITICAL', { compromised: true });
    _replayAddCredChip(`⚡ ${ev.device} (${ev.detail})`, true);
    _replayPrependCard(
      'CRITICAL',
      '⚡ INTRUSION',
      'intr',
      `${ev.device} compromised`,
      'Phase 5 · Confirmed access',
      ev.detail || ''
    );
    if (!silent) {
      _replaySetStage(`PHASE 5 · ⚡ ${ev.device} COMPROMISED`);
      if (typeof addLog === 'function') {
        addLog({
          type: 'info',
          message: `[Phase 5 · INTRUSION] ${ev.device} — ${ev.detail}`,
        });
      }
    }
  }
}

function replaySeekTo(targetIdx) {
  if (!_replay.active || !_replay.events.length) return;
  if (_replay.timer) { clearTimeout(_replay.timer); _replay.timer = null; }
  const clamped = Math.max(0, Math.min(_replay.events.length - 1, Number(targetIdx) || 0));
  if (typeof resetNodeColors === 'function') resetNodeColors();
  if (typeof cy !== 'undefined' && cy) cy.nodes().forEach(n => n.removeData('_replaySev'));
  if (typeof window !== 'undefined' && window.Topology3D && typeof window.Topology3D.clearHighlights === 'function') {
    window.Topology3D.clearHighlights();
  }
  if (typeof clearPhasePills === 'function') clearPhasePills();
  const feed = document.getElementById('replay-feed');
  if (feed) feed.innerHTML = '';
  const creds = document.getElementById('replay-creds');
  if (creds) { creds.innerHTML = ''; creds.hidden = true; }
  _replay.kpis = { tools: 0, hyp: 0, conf: 0, comp: 0 };
  _replay.curPhase = 0;
  for (let i = 0; i < clamped; i++) {
    _replayApplyEvent(_replay.events[i], true);
  }
  _replay.idx = clamped;
  _replayUpdateUI();
  if (!_replay.paused) _replayStep();
}

function _replayStep() {
  if (!_replay.active || _replay.paused) return;
  if (_replay.idx >= _replay.events.length) {
    _replay.active = false;
    _replayUpdateUI();
    return;
  }
  const ev = _replay.events[_replay.idx++];

  if (ev.type === 'replay_done') {
    const s = ev.summary || {};
    _replaySetStage(`REPLAY COMPLETE · ${s.confirmed_findings || 0} CONFIRMED`);
    if (typeof addLog === 'function') {
      addLog({
        type: 'info',
        message: `Replay complete — ${s.total_tools || 0} tools · ${s.phase3_findings || 0} hypotheses · ${s.confirmed_findings || 0} confirmed`,
      });
    }
    if (_replay.runId && typeof fetchVulnResults === 'function') {
      fetchVulnResults(_replay.runId).catch(() => {});
    }
    if (ev.has_report && typeof switchDetailTab === 'function') {
      switchDetailTab('report');
    }
    _replay.active = false;
    _replayUpdateUI();
    return;
  }

  _replayApplyEvent(ev, false);
  _replayUpdateUI();

  // Optional auto-pause on CRITICAL confirmed finding or Phase 5 intrusion
  const pauseCrit = document.getElementById('chk-replay-pause-crit');
  if (
    pauseCrit && pauseCrit.checked &&
    ((ev.type === 'finding' && ev.verified && ev.severity === 'CRITICAL') || ev.type === 'intrusion')
  ) {
    _replay.paused = true;
    _replayUpdateUI();
    return;
  }

  const speedEl = document.getElementById('sel-replay-speed');
  const delay = Number(speedEl ? speedEl.value : 180) || 180;
  _replay.timer = setTimeout(_replayStep, delay);
}

function stopRunReplay() {
  if (_replay.timer) {
    clearTimeout(_replay.timer);
    _replay.timer = null;
  }
  _replay.active = false;
  _replay.paused = false;
  _replay.events = [];
  _replay.phaseOffsets = {};
  _replay.curPhase = 0;
  _replay.idx = 0;
  _replay.kpis = { tools: 0, hyp: 0, conf: 0, comp: 0 };
  const feed = document.getElementById('replay-feed');
  if (feed) feed.innerHTML = '';
  const creds = document.getElementById('replay-creds');
  if (creds) { creds.innerHTML = ''; creds.hidden = true; }
  if (typeof window !== 'undefined' && window.Topology3D && typeof window.Topology3D.clearHighlights === 'function') {
    window.Topology3D.clearHighlights();
  }
  _replayUpdateUI();
}

async function startRunReplay(runId) {
  if (!runId) return;
  stopRunReplay();
  try {
    const data = await fetchJSON(`/api/runs/${encodeURIComponent(runId)}/replay`);
    if (!data || !Array.isArray(data.events) || !data.events.length) return;
    // In physical/audit mode (LANCE_MODE=audit), /api/topology starts empty;
    // populate 2D and 3D views directly from the run's recorded 02_topology_graph.json.
    if (
      data.topology &&
      Array.isArray(data.topology.nodes) &&
      data.topology.nodes.length &&
      (typeof cy === 'undefined' || !cy || cy.nodes().length === 0)
    ) {
      if (typeof loadTopology === 'function') {
        await loadTopology(null, data.topology, false);
      } else if (typeof lastTopologyData !== 'undefined') {
        lastTopologyData = data.topology;
      }
      if (typeof syncTopology3d === 'function' && typeof topologyView3d !== 'undefined' && topologyView3d) {
        syncTopology3d().catch(() => {});
      }
    }
    if (typeof resetNodeColors === 'function') resetNodeColors();
    if (typeof cy !== 'undefined' && cy) {
      cy.nodes().forEach(n => n.removeData('_replaySev'));
    }
    if (typeof clearPhasePills === 'function') clearPhasePills();
    if (typeof clearLog === 'function') clearLog();
    if (typeof addLog === 'function') {
      addLog({
        type: 'info',
        message: `▶ Demo Replay: ${runId} (${data.model || 'recorded run'} · ${data.event_count} events)`,
      });
    }
    _replay.active = true;
    _replay.paused = false;
    _replay.runId = runId;
    _replay.events = data.events;
    _replay.phaseOffsets = data.phase_offsets || {};
    _replay.curPhase = 0;
    _replay.idx = 0;
    _replay.kpis = { tools: 0, hyp: 0, conf: 0, comp: 0 };
    _replayRenderChapters();
    _replayUpdateUI();
    _replayStep();
  } catch (err) {
    if (typeof addLog === 'function') {
      addLog({ type: 'error', message: `Replay impossible : ${err.message || err}` });
    }
  }
}

(function _initReplayControls() {
  const btn = document.getElementById('btn-replay-run');
  if (btn && typeof btn.addEventListener === 'function') {
    btn.addEventListener('click', () => startRunReplay(btn.dataset.runId));
  }
  const toggle = document.getElementById('btn-replay-toggle');
  if (toggle && typeof toggle.addEventListener === 'function') {
    toggle.addEventListener('click', () => {
      if (!_replay.active) return;
      _replay.paused = !_replay.paused;
      _replayUpdateUI();
      if (!_replay.paused) _replayStep();
    });
  }
  const stop = document.getElementById('btn-replay-stop');
  if (stop && typeof stop.addEventListener === 'function') {
    stop.addEventListener('click', () => {
      const rid = _replay.runId;
      stopRunReplay();
      if (rid && typeof fetchVulnResults === 'function') {
        fetchVulnResults(rid).catch(() => {});
      }
    });
  }
  const prog = document.getElementById('replay-progress');
  if (prog && typeof prog.addEventListener === 'function') {
    prog.addEventListener('click', e => {
      if (!_replay.active || !_replay.events.length || typeof prog.getBoundingClientRect !== 'function') return;
      const r = prog.getBoundingClientRect();
      const ratio = r.width > 0 ? Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) : 0;
      replaySeekTo(Math.floor(ratio * (_replay.events.length - 1)));
    });
  }
})();
