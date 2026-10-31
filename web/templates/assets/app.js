'use strict';

const API = '/api/v1';

const ICONS = {
  grid: '<rect x="4" y="4" width="6" height="6" rx="1.5"/><rect x="14" y="4" width="6" height="6" rx="1.5"/><rect x="4" y="14" width="6" height="6" rx="1.5"/><rect x="14" y="14" width="6" height="6" rx="1.5"/>',
  target: '<circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="2.4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  neural: '<circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="1.8"/><circle cx="19" cy="6" r="1.8"/><circle cx="5" cy="18" r="1.8"/><circle cx="19" cy="18" r="1.8"/><path d="M6.4 7.2 10 10M17.6 7.2 14 10M6.4 16.8 10 14M17.6 16.8 14 14"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  key: '<circle cx="8" cy="14" r="3.5"/><path d="m11 12 8-8M15 7l2 2M17 5l2 2"/>',
  pulse: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
  report: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
  logout: '<path d="M10 4H5v16h5M14 8l4 4-4 4M18 12H9"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4 4"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6.1 8a7 7 0 0 1 11.4-1L20 12M4 12l2.5 5a7 7 0 0 0 11.4-1"/>',
  command: '<path d="M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  external: '<path d="M14 4h6v6M20 4 11 13M9 5H5v14h14v-4"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.6"/>',
  eyeOff: '<path d="M4 4l16 16M9.9 5.8A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-3.2 4M6.6 7.4A17 17 0 0 0 2.5 12S6 18.5 12 18.5c1.2 0 2.3-.3 3.3-.7"/>',
  play: '<path d="M7 4l13 8-13 8z"/>',
  settings: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.2 5.2l2.1 2.1M16.7 16.7l2.1 2.1M18.8 5.2l-2.1 2.1M7.3 16.7l-2.1 2.1"/>',
  pause: '<path d="M8 5v14M16 5v14"/>',
  rotate: '<path d="M21 12a9 9 0 1 1-3.2-6.9"/><path d="M21 3v6h-6"/>',
  fit: '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  tag: '<path d="M20 13l-7 7-9-9V4h7z"/><circle cx="8.5" cy="8.5" r="1.2"/>',
  download: '<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>',
  check: '<path d="m4 12 5 5L20 6"/>',
  alert: '<path d="M12 3 2.5 20h19z"/><path d="M12 9v5M12 17h.01"/>',
  server: '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M7.5 7h.01M7.5 17h.01"/>',
  shield: '<path d="M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6z"/><path d="m9 12 2 2 4-4"/>',
  activity: '<path d="M4 19V9M10 19V5M16 19v-7M22 19V3"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3 2"/>',
  user: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c.8-4 3.3-6 7-6s6.2 2 7 6"/>',
  port: '<rect x="4" y="9" width="16" height="8" rx="2"/><path d="M8 9V5M16 9V5M8 17v3M16 17v3"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
  crosshair: '<circle cx="12" cy="12" r="7"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  fingerprint: '<path d="M12 4a8 8 0 0 0-8 8v3M20 12a8 8 0 0 0-8-8M7 12a5 5 0 0 1 10 0v5M10 12a2 2 0 0 1 4 0v6M12 18v3"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  compass: '<circle cx="12" cy="12" r="9"/><path d="m15.5 8.5-2 5-5 2 2-5z"/>',
};

const VIEW_META = {
  overview: { title: 'Overview', eyebrow: 'OPERATIONS' },
  console: { title: 'Command Center', eyebrow: 'LIVE OPERATIONS' },
  targets: { title: 'Targets', eyebrow: 'ATTACK SURFACE' },
  neural: { title: 'Neural Map', eyebrow: 'TARGET INTELLIGENCE' },
  tasks: { title: 'Task Queue', eyebrow: 'COMMAND & CONTROL' },
  credentials: { title: 'Credentials', eyebrow: 'ACCESS INTELLIGENCE' },
  events: { title: 'Event Stream', eyebrow: 'TELEMETRY' },
  plugins: { title: 'Plugin Library', eyebrow: 'TRADE CRAFT' },
  evidence: { title: 'Loot & Evidence', eyebrow: 'CHAIN OF CUSTODY' },
  posture: { title: 'Security Posture', eyebrow: 'HARDENING' },
  settings: { title: 'Settings', eyebrow: 'CONFIGURATION' },
  reports: { title: 'Reports', eyebrow: 'ENGAGEMENT OUTPUT' },
};

const state = {
  token: sessionStorage.getItem('nexshell.token') || '',
  me: null,
  view: 'overview',
  summary: null,
  targets: [],
  decisions: null,
  credentials: null,
  events: null,
  eventSeverity: 'all',
  selectedTarget: '',
  consoleTarget: '',
  consoleTasks: [],
  consoleFilter: '',
  consoleHistory: [],
  consoleHistoryIndex: 0,
  consoleFollow: true,
  consoleTimer: null,
  consoleLoading: false,
  neuralScope: 'overview',
  graphCache: new Map(),
  graphData: null,
  graphInstance: null,
  graphExpanded: new Set(),
  /* The target whose full dossier the inspector is showing, and a short-lived
     set of agent ids that just produced new facts (used to pulse their nodes). */
  inspectorTargetId: '',
  inspectorDossier: null,
  graphPulse: new Map(),   // agent_id → timestamp of its last completion
  graphScope: 'overview',
  graphLoading: false,
  search: '',
  targetStatus: 'all',
  revealedCreds: new Set(),
  ws: null,
  wsRetry: null,
  refreshTimer: null,
  pollTimer: null,
  renderToken: 0,
  loading: false,
  lastEventId: 0,
  commandItems: [],
  commandIndex: 0,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function icon(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.grid}</svg>`;
}

function hydrateIcons(root = document) {
  $$('[data-icon]', root).forEach((el) => {
    if (!el.dataset.hydrated) {
      el.innerHTML = icon(el.dataset.icon);
      el.dataset.hydrated = '1';
    }
  });
}

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function attr(value) {
  return esc(value).replace(/`/g, '&#96;');
}

function fmt(value) {
  const number = Number(value || 0);
  if (number >= 1000000) return (number / 1000000).toFixed(1) + 'M';
  if (number >= 1000) return (number / 1000).toFixed(1) + 'k';
  return String(number);
}

function pct(part, total) {
  return total ? Math.round((part / total) * 100) : 0;
}

/* Severity → palette colour, shared by findings lists and graph halos. */
function severityColor(severity) {
  switch (String(severity || '').toLowerCase()) {
    case 'critical': return 'var(--red)';
    case 'high': return '#ff8a5c';
    case 'medium': return 'var(--amber)';
    case 'low': return 'var(--cyan)';
    case 'info': return 'var(--blue)';
    default: return 'var(--muted-2)';
  }
}

function parseTs(value) {
  if (!value) return null;
  let text = String(value);
  if (!/[zZ]|[+-]\d\d:?\d\d$/.test(text)) {
    text = text.replace(' ', 'T') + 'Z';
  }
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? null : date;
}

function timeAgo(value) {
  const date = parseTs(value);
  if (!date) return 'unknown';
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 8) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function clock(value) {
  const date = parseTs(value);
  return date ? date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '--:--';
}

function dateTime(value) {
  const date = parseTs(value);
  return date ? date.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : 'unknown';
}

function osClass(os) {
  const text = String(os || '').toLowerCase();
  if (text.includes('win')) return 'windows';
  if (text.includes('linux')) return 'linux';
  if (text.includes('mac') || text.includes('darwin')) return 'macos';
  return '';
}

function osLabel(os) {
  const text = String(os || 'unknown').toLowerCase();
  if (text.includes('win')) return 'WIN';
  if (text.includes('linux')) return 'LNX';
  if (text.includes('mac') || text.includes('darwin')) return 'MAC';
  return 'SYS';
}

function statusBadge(status) {
  const value = String(status || 'unknown').toLowerCase();
  const cls = ['active', 'sleeping', 'dead'].includes(value) ? value : '';
  return `<span class="badge ${cls ? 'badge-' + cls : ''}">${esc(value)}</span>`;
}

function riskBadge(risk) {
  const value = String(risk || 'info').toLowerCase();
  return `<span class="badge badge-${['critical', 'high', 'medium', 'low', 'info'].includes(value) ? value : 'info'}">${esc(value)}</span>`;
}

function targetById(id) {
  return state.targets.find((target) => target.id === id) || null;
}

function currentTarget() {
  return targetById(state.selectedTarget) || state.targets[0] || null;
}

function targetName(target) {
  return target.hostname || target.ip || target.id;
}

function toast(title, message = '', kind = '') {
  const stack = $('#toast-stack');
  if (!stack) return;
  const node = document.createElement('div');
  node.className = 'toast ' + kind;
  node.innerHTML = `<span class="toast-mark"></span><div><strong>${esc(title)}</strong>${message ? `<span>${esc(message)}</span>` : ''}</div>`;
  stack.appendChild(node);
  setTimeout(() => {
    node.style.opacity = '0';
    node.style.transform = 'translateY(8px)';
    setTimeout(() => node.remove(), 180);
  }, 4200);
}

function setLiveState(mode, text) {
  const el = $('#live-state');
  if (!el) return;
  el.classList.remove('online', 'offline');
  if (mode) el.classList.add(mode);
  el.innerHTML = `<span class="dot ${mode === 'online' ? 'dot-live' : mode === 'offline' ? 'dot-dead' : ''}"></span><span>${esc(text)}</span>`;
}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const response = await fetch(API + path, Object.assign({}, options, { headers }));
  if (response.status === 401) {
    logout();
    throw new Error('Session expired');
  }
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const payload = await response.json();
      detail = payload.detail || payload.message || detail;
    } catch (_) {}
    throw new Error(detail || 'Request failed');
  }
  return response.json();
}

function showLogin(message = '') {
  $('#app').hidden = true;
  $('#login-screen').hidden = false;
  $('#login-error').textContent = message;
  setTimeout(() => $('#login-username')?.focus(), 30);
}

function showApp() {
  $('#login-screen').hidden = true;
  $('#app').hidden = false;
}

async function login(event) {
  event.preventDefault();
  const submit = $('#login-submit');
  const error = $('#login-error');
  error.textContent = '';
  submit.disabled = true;
  submit.querySelector('span').textContent = 'Authenticating...';
  try {
    const response = await fetch(`${API}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: $('#login-username').value.trim(),
        password: $('#login-password').value,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Invalid credentials');
    state.token = data.access_token;
    state.me = { username: data.username, role: data.role };
    sessionStorage.setItem('nexshell.token', state.token);
    showApp();
    await bootApp();
  } catch (exc) {
    error.textContent = exc.message || 'Authentication failed';
  } finally {
    submit.disabled = false;
    submit.querySelector('span').textContent = 'Enter control plane';
  }
}

function logout() {
  state.token = '';
  state.me = null;
  sessionStorage.removeItem('nexshell.token');
  if (state.ws) {
    try { state.ws.close(); } catch (_) {}
    state.ws = null;
  }
  clearTimeout(state.wsRetry);
  clearInterval(state.pollTimer);
  stopConsolePolling();
  if (state.graphInstance) {
    state.graphInstance.destroy();
    state.graphInstance = null;
  }
  showLogin();
}

async function bootApp() {
  hydrateIcons(document);
  if (!state.me) {
    try {
      state.me = await api('/auth/me');
    } catch (_) {
      logout();
      return;
    }
  }
  const name = state.me?.username || 'operator';
  $('#operator-name').textContent = name;
  $('#operator-role').textContent = state.me?.role || 'operator';
  $('#operator-avatar').textContent = name.slice(0, 1).toUpperCase();
  const hashView = (location.hash || '').replace('#', '');
  if (VIEW_META[hashView]) state.view = hashView;
  await refreshData({ initial: true });
  connectWebSocket();
  /* No global poll: each view refreshes on entry, and the neural map keeps its
     own live loop (see scheduleRefresh). */
  clearInterval(state.pollTimer);
  state.pollTimer = null;
  renderView();
}

/* Automatic refresh policy.

   Live data is pulled only where it actually matters: the neural map, whose
   whole point is to show a scan landing, and the console's own log stream.
   Every other view reads on demand (the Refresh button, entering the view), so
   an idle dashboard no longer issues a request every 20 seconds and no longer
   re-renders under the operator's cursor while they are reading or typing. */
const AUTO_REFRESH_VIEWS = new Set(['neural']);

function autoRefreshAllowed(view = state.view) {
  return AUTO_REFRESH_VIEWS.has(view);
}

async function refreshData({ initial = false, quiet = false } = {}) {
  if (state.loading) return;
  state.loading = true;
  const requests = [
    api('/dashboard/summary'),
    api('/dashboard/targets?limit=250'),
    api('/decisions/?limit=8'),
  ];
  if (initial || state.view === 'events') requests.push(api('/dashboard/events?limit=150'));
  const results = await Promise.allSettled(requests);
  if (results[0].status === 'fulfilled') state.summary = results[0].value;
  if (results[1].status === 'fulfilled') {
    state.targets = results[1].value.targets || [];
    if (!state.selectedTarget || !targetById(state.selectedTarget)) {
      state.selectedTarget = state.targets[0]?.id || '';
    }
    if (state.neuralScope !== 'overview' && !targetById(state.neuralScope)) {
      state.neuralScope = 'overview';
    }
  }
  if (results[2].status === 'fulfilled') state.decisions = results[2].value;
  if (results[3] && results[3].status === 'fulfilled') {
    state.events = results[3].value.events || [];
    state.lastEventId = state.events.reduce((max, event) => Math.max(max, Number(event.id) || 0), state.lastEventId);
  }
  updateChrome();
  state.loading = false;
  if (state.view === 'console') {
    updateConsoleRoster();
    updateConsoleSurfaces();
    await loadConsoleTasks({ silent: quiet });
    return;
  }
  if (state.view === 'neural' && state.graphInstance) {
    await loadNeuralGraph(state.neuralScope, true, null, {
      quiet,
      preserve: true,
    });
    return;
  }
  if (!quiet) {
    if (state.view === 'credentials' && !state.credentials) await loadCredentials();
    if (state.view !== 'tasks') renderView();
  } else if (!['neural', 'tasks'].includes(state.view)) {
    renderView();
  }
  if (initial) {
    const failed = results.find((result) => result.status === 'rejected');
    if (failed) toast('Some data is unavailable', failed.reason?.message || 'Check the C2 connection.', 'error');
  }
}

function updateChrome() {
  const summary = state.summary || {};
  $('#nav-target-count').textContent = summary.targets?.total ?? state.targets.length;
  const operation = summary.operation || {};
  const sidebar = $('#sidebar-operation');
  if (sidebar) {
    sidebar.innerHTML = `
      <span class="dot ${operation.name ? 'dot-live' : ''}"></span>
      <div>
        <strong>${esc(operation.name || 'No active operation')}</strong>
        <span>${esc(operation.client || (operation.name ? 'Active engagement' : 'Unscoped workspace'))}</span>
      </div>`;
  }
  if (state.me) {
    $('#operator-name').textContent = state.me.username || 'operator';
    $('#operator-role').textContent = state.me.role || 'operator';
  }
}

function setView(view) {
  if (!VIEW_META[view]) view = 'overview';
  state.view = view;
  location.hash = view;
  $$('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.view === view));
  $('#page-title').textContent = VIEW_META[view].title;
  $('#page-eyebrow').textContent = VIEW_META[view].eyebrow;
  renderView();
}

function renderView() {
  if (state.view !== 'console') stopConsolePolling();
  if (state.graphInstance) {
    state.graphInstance.destroy();
    state.graphInstance = null;
  }
  state.graphLoading = false;
  state.graphScope = 'overview';
  const root = $('#view-root');
  root.classList.toggle('view-neural', state.view === 'neural');
  const token = ++state.renderToken;
  const renderers = {
    overview: renderOverview,
    console: renderConsole,
    targets: renderTargets,
    neural: renderNeural,
    tasks: renderTasks,
    credentials: renderCredentials,
    events: renderEvents,
    plugins: renderPlugins,
    evidence: renderEvidence,
    posture: renderPosture,
    settings: renderSettings,
    reports: renderReports,
  };
  const renderer = renderers[state.view] || renderOverview;
  root.innerHTML = '<div class="empty-state"><div><span class="spinner"></span><span>Loading operator surface...</span></div></div>';
  Promise.resolve(renderer(token)).catch((exc) => {
    if (token !== state.renderToken) return;
    root.innerHTML = `<div class="empty-state"><div><strong>View failed to load</strong><span>${esc(exc.message || exc)}</span></div></div>`;
  });
  hydrateIcons(root);
}

function viewHeader(title, description, actions = '') {
  return `
    <div class="page-head">
      <div><p class="eyebrow">${esc(VIEW_META[state.view].eyebrow)}</p><h2>${esc(title)}</h2><p>${esc(description)}</p></div>
      <div class="page-actions">${actions}</div>
    </div>`;
}

/* ── Overview ───────────────────────────────────────────────────────────── */

async function renderOverview(token) {
  const summary = state.summary || {};
  const targets = state.targets || [];
  const decisions = state.decisions?.decisions || [];
  const events = summary.events?.recent || [];
  const targetTotal = summary.targets?.total || 0;
  const byStatus = summary.targets?.by_status || {};
  const pending = (summary.tasks?.by_status?.pending || 0)
    + (summary.tasks?.by_status?.sent || 0)
    + (summary.tasks?.by_status?.running || 0);
  const severity = summary.findings?.by_severity || {};
  const osCounts = summary.targets?.by_os || {};
  const osEntries = Object.entries(osCounts).sort((a, b) => b[1] - a[1]);
  const totalFindings = summary.findings?.total || 0;
  const maxSeverity = Math.max(1, ...Object.values(severity));
  const colors = { windows: '#5b9dff', linux: '#ffc557', macos: '#8d6bff', unknown: '#52617a' };
  let cursor = 0;
  const donutParts = osEntries.map(([os, count]) => {
    const start = cursor;
    cursor += targetTotal ? (count / targetTotal) * 100 : 0;
    return `${colors[os] || colors.unknown} ${start}% ${cursor}%`;
  });
  const donutStyle = donutParts.length ? donutParts.join(', ') : 'rgba(126,160,215,.08) 0 100%';
  const topTargets = targets.slice(0, 8);

  $('#view-root').innerHTML = `
    ${viewHeader('Operational picture', 'One surface for live targets, exposure, access, and the next best action.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>`)}
    <div class="overview-grid">
      <div class="stat-grid">
        ${statCard('Targets', targetTotal, `${byStatus.active || 0} active · ${byStatus.sleeping || 0} sleeping`, 'target')}
        ${statCard('Open services', summary.services?.total || 0, `${summary.hosts?.total || 0} hosts mapped`, 'port')}
        ${statCard('Credentials', summary.credentials?.total || 0, `${summary.credentials?.by_type?.hash || 0} hashes · ${summary.credentials?.by_type?.password || 0} passwords`, 'key')}
        ${statCard('Findings', totalFindings, `${severity.critical || 0} critical · ${severity.high || 0} high`, 'shield')}
        ${statCard('Pending tasks', pending, `${summary.tasks?.total || 0} total queued`, 'terminal')}
        ${statCard('Events', summary.events?.total_recent || 0, 'last 24 hours', 'pulse')}
      </div>

      <section class="panel overview-activity">
        <div class="panel-head"><div><p class="eyebrow">SIGNAL VOLUME</p><h3>Activity over 24 hours</h3></div><span class="badge badge-cyan">LIVE</span></div>
        <div class="panel-body">
          <div class="chart-wrap"><canvas id="activity-chart"></canvas></div>
          <div class="chart-legend"><span><i></i> event bus signals</span><span class="muted">${summary.activity?.reduce((sum, row) => sum + row.events, 0) || 0} events observed</span></div>
        </div>
      </section>

      <section class="panel overview-posture">
        <div class="panel-head"><div><p class="eyebrow">ATTACK SURFACE</p><h3>Target posture</h3></div><a class="panel-link" href="#targets" data-nav="targets">View targets</a></div>
        <div class="panel-body">
          <div class="posture-row">
            <div class="donut" style="background:conic-gradient(${donutStyle})"><div class="donut-center"><strong>${fmt(targetTotal)}</strong><span>TARGETS</span></div></div>
            <div class="legend-list">${osEntries.length ? osEntries.map(([os, count]) => `
              <div class="legend-item"><i style="background:${colors[os] || colors.unknown}"></i>${esc(os.toUpperCase())}<span>${count}</span></div>`).join('') : '<div class="legend-item muted">No targets observed</div>'}
            </div>
          </div>
          <div class="severity-bars">
            ${['critical', 'high', 'medium', 'low'].map((level) => `
              <div class="severity-row"><span>${level.toUpperCase()}</span><div class="severity-track"><div class="severity-fill" style="width:${pct(severity[level] || 0, maxSeverity)}%;background:${level === 'critical' ? 'var(--red)' : level === 'high' ? '#ff9e73' : level === 'medium' ? 'var(--amber)' : 'var(--green)'}"></div></div><b>${severity[level] || 0}</b></div>`).join('')}
          </div>
        </div>
      </section>

      <section class="panel overview-priority">
        <div class="panel-head"><div><p class="eyebrow">EXPLAINABLE DECISION ENGINE</p><h3>Recommended next actions</h3></div><span class="badge badge-violet">RANKED</span></div>
        <div class="panel-body">
          ${decisions.length ? `<div class="priority-list">${decisions.slice(0, 5).map((decision, index) => `
            <div class="priority-item">
              <span class="priority-rank">${index + 1}</span>
              <div style="min-width:0"><div class="priority-title">${esc(decision.title)} ${riskBadge(decision.risk)}</div>
                <div class="priority-reason">${esc((decision.reasons || [])[0] || decision.rationale?.[0] || 'Context-ranked operator action')}</div>
                <div class="priority-cmd">${esc(decision.command || '')}</div>
              </div>
              <div class="priority-score"><strong>${Math.round(decision.score || 0)}</strong><span>score</span></div>
            </div>`).join('')}</div>` : `<div class="empty-state"><div><strong>No ranked actions yet</strong><span>Enroll a target or add services to produce recommendations.</span></div></div>`}
        </div>
      </section>

      <section class="panel overview-events">
        <div class="panel-head"><div><p class="eyebrow">TELEMETRY</p><h3>Recent events</h3></div><a class="panel-link" href="#events" data-nav="events">Open stream</a></div>
        <div class="panel-body"><div class="event-list recent-scroll">${events.length ? events.slice(0, 12).map(eventRow).join('') : '<div class="empty-state" style="min-height:130px"><div><strong>No events yet</strong><span>Signals appear as agents operate.</span></div></div>'}</div></div>
      </section>

      <section class="panel overview-targets">
        <div class="panel-head"><div><p class="eyebrow">PRIORITY TARGETS</p><h3>Live target fabric</h3></div><a class="panel-link" href="#targets" data-nav="targets">All ${targetTotal} targets</a></div>
        <div class="panel-body panel-flush">
          ${topTargets.length ? `<table class="data-table"><thead><tr><th>Target</th><th>Type</th><th>Access</th><th>Connection</th><th>Services</th><th>Creds</th><th>Last seen</th><th></th></tr></thead><tbody>${topTargets.map(targetRow).join('')}</tbody></table>` : `<div class="empty-state"><div><strong>No targets enrolled</strong><span>Deploy an agent or wait for a session to register.</span></div></div>`}
        </div>
      </section>
    </div>`;

  const chart = $('#activity-chart');
  if (chart) drawActivity(chart, summary.activity || []);
  rootEvents();
}

function statCard(label, value, sub, iconName) {
  return `<div class="stat-card"><div class="stat-top"><span class="stat-label">${esc(label)}</span><span class="stat-icon">${icon(iconName)}</span></div><div class="stat-value">${fmt(value)}</div><div class="stat-sub">${esc(sub)}</div></div>`;
}

function targetRow(target) {
  const last = target.last_seen ? timeAgo(target.last_seen) : 'unknown';
  return `<tr class="clickable" data-target="${attr(target.id)}">
    <td><div class="cell-main"><div class="os-mark ${osClass(target.os_type)}">${osLabel(target.os_type)}</div><div style="min-width:0"><div class="cell-title">${esc(targetName(target))}</div><div class="cell-sub">${esc(target.ip || 'no address')}</div></div></div></td>
    <td><span class="tag">${esc(target.target_type || target.os_type || 'unknown')}</span></td>
    <td>${riskBadge(target.integrity === 'system' || target.integrity === 'high' ? 'high' : 'info')}</td>
    <td><span class="mono tiny">${target.connection_port ? ':' + esc(target.connection_port) : 'unknown'}</span></td>
    <td><span class="mono tiny">${esc(target.services?.length || 0)}</span></td>
    <td><span class="mono tiny">${esc(target.credential_count || 0)}</span></td>
    <td><span class="muted tiny">${esc(last)}</span></td>
    <td>${statusBadge(target.status)}</td>
  </tr>`;
}

function eventRow(event) {
  const severity = String(event.severity || 'info').toLowerCase();
  return `<div class="event-row">
    <span class="event-time">${esc(clock(event.ts))}</span>
    <span class="event-dot ${esc(severity)}"></span>
    <div><div class="event-msg">${esc(event.message || event.type || 'signal')}</div><div class="event-meta">${esc(event.type || 'event')}${event.agent_id ? ' · ' + esc(event.agent_id) : ''}</div></div>
  </div>`;
}

function drawActivity(canvas, activity) {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(320, rect.width || 600);
  const height = Math.max(120, rect.height || 190);
  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, width, height);
  const values = activity.length ? activity : Array.from({ length: 24 }, (_, i) => ({ hour: String(i), events: 0 }));
  const max = Math.max(1, ...values.map((row) => row.events));
  const pad = { left: 8, right: 8, top: 16, bottom: 21 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;
  ctx.strokeStyle = 'rgba(126,160,215,.1)';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i += 1) {
    const y = pad.top + (innerH / 3) * i;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
  }
  const barW = Math.max(3, innerW / values.length - 4);
  const gradient = ctx.createLinearGradient(0, pad.top, 0, height - pad.bottom);
  gradient.addColorStop(0, 'rgba(69,227,255,.95)');
  gradient.addColorStop(1, 'rgba(91,157,255,.13)');
  values.forEach((row, index) => {
    const x = pad.left + (innerW / values.length) * index + 2;
    const barH = Math.max(2, (row.events / max) * innerH);
    const y = pad.top + innerH - barH;
    ctx.fillStyle = gradient;
    ctx.beginPath();
    const radius = Math.min(3, barW / 2);
    ctx.roundRect(x, y, barW, barH, [radius, radius, 0, 0]);
    ctx.fill();
  });
  ctx.fillStyle = 'rgba(131,146,173,.7)';
  ctx.font = '9px "Cascadia Code", monospace';
  ctx.fillText('24H AGO', pad.left, height - 5);
  ctx.fillText('NOW', width - pad.right - 22, height - 5);
}

/* ── Command Center ─────────────────────────────────────────────────────── */

function consoleTarget() {
  return targetById(state.consoleTarget) || targetById(state.selectedTarget) || null;
}

function consoleQuickCommands(target) {
  const os = String(target?.os_type || '').toLowerCase();
  if (os.includes('win')) {
    return ['whoami /all', 'hostname', 'ipconfig /all', 'systeminfo', 'tasklist', 'net user', 'netstat -ano'];
  }
  if (os.includes('mac') || os.includes('darwin')) {
    return ['id', 'hostname', 'ifconfig', 'uname -a', 'ps aux', 'ls -la'];
  }
  if (os.includes('linux')) {
    return ['id', 'hostname', 'ip addr', 'uname -a', 'ps aux', 'ss -lntup', 'ls -la'];
  }
  return ['whoami', 'hostname', 'pwd'];
}

function consoleIdentityMarkup(target) {
  return `<div class="console-identity-main">
    <div class="os-mark ${osClass(target.os_type)}">${osLabel(target.os_type)}</div>
    <div><p class="eyebrow">ACTIVE TARGET SESSION</p><h3>${esc(targetName(target))}</h3><p>${esc(target.ip || 'no address')} · agent ${esc(target.id)}</p></div>
  </div>${statusBadge(target.status)}`;
}

function consoleContextMarkup(target) {
  return [
    ['User', target.username || 'unknown'],
    ['Integrity', target.integrity || 'unknown'],
    ['Connection', target.connection_port ? ':' + target.connection_port : 'unknown'],
    ['Services', `${target.services?.length || 0} observed`],
    ['Last seen', target.last_seen ? timeAgo(target.last_seen) : 'unknown'],
  ].map(([label, value]) => `<div class="console-context-item"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`).join('');
}

function isAgentTarget(target) {
  /* A target discovered by a scan is visible but has no implant, so shell
     commands cannot run on it. Offering it in the console produced a bare
     "Command failed to queue" that looked like a dead agent. */
  if (!target) return false;
  if (target.metadata?.external) return false;
  return String(target.status || '').toLowerCase() !== 'discovered';
}

function consoleTargetRow(target) {
  const active = target.id === state.consoleTarget;
  const status = String(target.status || 'unknown').toLowerCase();
  const agent = isAgentTarget(target);
  const dotClass = !agent ? 'dot-warn' : status === 'active' ? 'dot-live' : status === 'sleeping' ? 'dot-warn' : status === 'dead' ? 'dot-dead' : '';
  return `<button type="button" class="console-target ${active ? 'active' : ''}" data-console-target="${attr(target.id)}">
    <div class="console-target-top"><span class="dot ${dotClass}"></span><strong>${esc(targetName(target))}</strong><span>${agent ? esc(status) : 'no agent'}</span></div>
    <div class="console-target-meta"><span>${esc(target.ip || target.id)}</span><span>${agent ? esc(target.username || 'no user') : 'scan only'}</span></div>
    <div class="console-target-foot"><span>${esc(target.integrity || 'unknown')}</span><span>${target.connection_port ? ':' + esc(target.connection_port) : 'no port'}</span><span>${esc(target.services?.length || 0)} svc</span></div>
  </button>`;
}

function consoleTargetListMarkup() {
  const text = state.consoleFilter.trim().toLowerCase();
  const targets = (state.targets || []).filter((target) => !text || [
    targetName(target), target.ip, target.username, target.os_type, target.target_type, target.id, ...(target.tags || []),
  ].filter(Boolean).some((value) => String(value).toLowerCase().includes(text)));
  return targets.length ? targets.map(consoleTargetRow).join('') : '<div class="console-roster-empty">No targets match this filter.</div>';
}

function consoleTaskBadge(status) {
  const value = String(status || 'pending').toLowerCase();
  const cls = ['pending', 'sent', 'running'].includes(value) ? 'medium' : value === 'done' ? 'low' : value === 'failed' ? 'critical' : 'info';
  return `<span class="badge badge-${cls}">${esc(value)}</span>`;
}

function consoleTaskMarkup(task, target) {
  const status = String(task.status || 'pending').toLowerCase();
  const waiting = ['pending', 'sent', 'running'].includes(status);
  const output = task.output ? String(task.output).slice(0, 12000) : '';
  return `<article class="console-entry" data-console-task="${attr(task.id || '')}">
    <div class="console-entry-head">
      <span class="console-op">${esc(task.operator || 'operator')}@${esc(targetName(target))}</span>
      <span class="console-entry-time">${esc(task.created_at ? dateTime(task.created_at) : 'unknown')}</span>
      ${consoleTaskBadge(status)}
      <span class="console-task-id">${esc(task.id || '')}</span>
      ${output ? `<button class="console-copy" data-copy-output="${attr(task.id || '')}" title="Copy output" aria-label="Copy output">${icon('copy')}</button>` : ''}
    </div>
    <div class="console-cmd"><span>$</span><code>${esc(task.command || '')}</code></div>
    ${output
      ? `<pre class="console-output">${esc(output)}</pre>`
      : waiting
        ? '<div class="console-wait"><span class="console-wait-dot"></span>Waiting for agent check-in...</div>'
        : '<div class="console-wait muted">No output returned.</div>'}
  </article>`;
}

function updateConsoleLines() {
  const lines = $('#console-lines');
  if (!lines) return;
  const target = consoleTarget();
  if (!target) return;
  const tasks = [...(state.consoleTasks || [])].sort((a, b) => {
    const left = parseTs(a.created_at)?.getTime() || 0;
    const right = parseTs(b.created_at)?.getTime() || 0;
    return left - right;
  });
  lines.innerHTML = tasks.length
    ? tasks.map((task) => consoleTaskMarkup(task, target)).join('')
    : `<div class="console-idle"><div class="console-idle-mark">${icon('terminal')}</div><strong>No commands in this transcript</strong><span>Queue a command below or select a quick action to begin.</span></div>`;
  const count = $('#console-task-count');
  if (count) count.textContent = `${tasks.length} task${tasks.length === 1 ? '' : 's'}`;
  hydrateIcons(lines);
  if (state.consoleFollow) {
    const terminal = $('#console-terminal');
    if (terminal) requestAnimationFrame(() => { terminal.scrollTop = terminal.scrollHeight; });
  }
}

function consoleSignalsMarkup(target) {
  const events = (state.events || state.summary?.events?.recent || [])
    .filter((event) => event.agent_id === target.id || event.data?.agent_id === target.id)
    .slice(0, 6);
  return events.length
    ? events.map((event) => `<div class="console-signal"><span class="event-dot ${esc(String(event.severity || 'info').toLowerCase())}"></span><div><strong>${esc(event.message || event.type || 'signal')}</strong><span>${esc(clock(event.ts))} · ${esc(event.type || 'event')}</span></div></div>`).join('')
    : '<div class="console-side-empty">No target-specific signals yet.</div>';
}

function consoleServicesMarkup(target) {
  const services = (target.services || []).slice(0, 8);
  return services.length
    ? services.map((service) => `<div class="console-service"><span>${esc(service.port)}/${esc(service.protocol || 'tcp')}</span><strong>${esc(service.service || 'unknown')}</strong><span>${esc(service.state || 'open')}</span></div>`).join('')
    : '<div class="console-side-empty">No services mapped to this target.</div>';
}

function consoleSideMarkup(target) {
  const commands = consoleQuickCommands(target);
  return `
    <section class="console-side-section">
      <h4>Target state</h4>
      <div class="console-kv">
        <div><span>Host</span><b>${esc(target.hostname || target.ip || target.id)}</b></div>
        <div><span>Type</span><b>${esc(target.target_type || target.os_type || 'unknown')}</b></div>
        <div><span>Architecture</span><b>${esc(target.arch || 'unknown')}</b></div>
        <div><span>Agent</span><b>${esc(target.id)}</b></div>
        <div><span>Beacons</span><b>${esc(target.beacon_count || 0)}</b></div>
      </div>
    </section>
    <section class="console-side-section">
      <h4>Quick commands</h4>
      <div class="console-quick-grid">${commands.map((command) => `<button type="button" class="console-quick" data-quick-command="${attr(command)}">${icon('bolt')}<span>${esc(command)}</span></button>`).join('')}</div>
    </section>
    <section class="console-side-section">
      <h4>Exposure · ${esc(target.services?.length || 0)} services</h4>
      <div class="console-service-list">${consoleServicesMarkup(target)}</div>
    </section>
    <section class="console-side-section">
      <h4>Recent signals</h4>
      <div class="console-signal-list">${consoleSignalsMarkup(target)}</div>
    </section>`;
}

function updateConsoleRoster() {
  const list = $('#console-target-list');
  if (!list) return;
  list.innerHTML = consoleTargetListMarkup();
  hydrateIcons(list);
  const targets = state.targets || [];
  const active = targets.filter((target) => target.status === 'active').length;
  const live = $('#console-roster-live');
  const total = $('#console-roster-total');
  if (live) live.textContent = `${active} live`;
  if (total) total.textContent = `${targets.length} enrolled`;
}

function updateConsoleSurfaces() {
  const target = consoleTarget();
  if (!target) return;
  const identity = $('#console-identity');
  const context = $('#console-context');
  const side = $('#console-side-body');
  if (identity) identity.innerHTML = consoleIdentityMarkup(target);
  if (context) context.innerHTML = consoleContextMarkup(target);
  if (side) side.innerHTML = consoleSideMarkup(target);
  const prompt = $('#console-prompt');
  if (prompt) prompt.textContent = `${target.username || 'operator'}@${targetName(target)}`;
  const input = $('#console-input');
  if (input && input.placeholder !== `Queue command for ${targetName(target)}`) {
    input.placeholder = `Queue command for ${targetName(target)}`;
  }
  hydrateIcons($('#view-root'));
}

async function loadConsoleTasks({ silent = false } = {}) {
  const target = consoleTarget();
  if (!target || state.consoleLoading) return;
  state.consoleLoading = true;
  try {
    const data = await api(`/agents/${encodeURIComponent(target.id)}/tasks?limit=100`);
    if (consoleTarget()?.id !== target.id) return;
    state.consoleTasks = data.tasks || [];
    updateConsoleLines();
  } catch (exc) {
    if (!silent) toast('Task ledger unavailable', exc.message || 'Check the C2 connection.', 'error');
  } finally {
    state.consoleLoading = false;
  }
}

/* The console used to poll the task ledger every three seconds. That is the
   same "refresh for no reason" the rest of the dashboard just lost: it re-read
   a list the operator is not necessarily looking at, and re-rendered while they
   typed. The ledger now refreshes when a command is submitted and when a task
   completes (both already drive a render), plus the explicit Refresh control. */
function startConsolePolling() {
  stopConsolePolling();
}

function stopConsolePolling() {
  clearInterval(state.consoleTimer);
  state.consoleTimer = null;
}

async function submitConsoleTask(event) {
  event.preventDefault();
  const target = consoleTarget();
  const input = $('#console-input');
  const command = input?.value.trim();
  if (!target || !command) return;
  if (!isAgentTarget(target)) {
    toast('Scan-only target',
      `${targetName(target)} was discovered by a scan and has no implant. Deploy an agent on it, or run a plugin from an agent that can reach it.`,
      'error');
    return;
  }
  if (state.consoleHistory[state.consoleHistory.length - 1] !== command) {
    state.consoleHistory.push(command);
    if (state.consoleHistory.length > 60) state.consoleHistory.shift();
  }
  state.consoleHistoryIndex = state.consoleHistory.length;
  const button = $('#console-form button[type="submit"]');
  if (button) button.disabled = true;
  try {
    const data = await api(`/agents/${encodeURIComponent(target.id)}/task`, {
      method: 'POST',
      body: JSON.stringify({ command, task_type: 'shell', priority: 5 }),
    });
    input.value = '';
    state.consoleFollow = true;
    await loadConsoleTasks({ silent: true });
    toast('Command queued', `${targetName(target)} · ${data.task_id || 'pending'}`, 'success');
  } catch (exc) {
    toast('Command failed to queue', exc.message || 'Check the agent connection.', 'error');
  } finally {
    if (button) button.disabled = false;
    input?.focus();
  }
}

function wireConsole() {
  const list = $('#console-target-list');
  list?.addEventListener('click', (event) => {
    const button = event.target.closest('[data-console-target]');
    if (!button) return;
    const id = button.dataset.consoleTarget;
    if (id === state.consoleTarget) return;
    state.consoleTarget = id;
    state.selectedTarget = id;
    state.consoleTasks = [];
    renderView();
  });

  $('#console-target-filter')?.addEventListener('input', (event) => {
    state.consoleFilter = event.target.value;
    updateConsoleRoster();
  });

  $('#console-form')?.addEventListener('submit', submitConsoleTask);

  $('#console-side-body')?.addEventListener('click', (event) => {
    const quick = event.target.closest('[data-quick-command]');
    if (quick) {
      const input = $('#console-input');
      if (!input) return;
      input.value = quick.dataset.quickCommand || '';
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
  });

  const terminal = $('#console-terminal');
  terminal?.addEventListener('scroll', () => {
    state.consoleFollow = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 90;
    const follow = $('#console-follow-state');
    if (follow) follow.textContent = state.consoleFollow ? 'Following output' : 'Scroll paused';
  });

  $$('[data-console-refresh]').forEach((button) => button.addEventListener('click', async () => {
    await loadConsoleTasks({ silent: false });
    updateConsoleSurfaces();
  }));
  $$('[data-console-dossier]').forEach((button) => button.addEventListener('click', () => {
    const target = consoleTarget();
    if (target) openTarget(target.id);
  }));
  $$('[data-console-graph]').forEach((button) => button.addEventListener('click', () => {
    const target = consoleTarget();
    if (!target) return;
    state.neuralScope = target.id;
    setView('neural');
  }));
  $('#console-lines')?.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy-output]');
    if (!button) return;
    const task = (state.consoleTasks || []).find((item) => String(item.id) === String(button.dataset.copyOutput));
    if (!task?.output) return;
    try {
      await navigator.clipboard.writeText(String(task.output));
      toast('Output copied', String(task.id || ''), 'success');
    } catch (_) {
      toast('Copy failed', 'Clipboard access is unavailable.', 'error');
    }
  });

  const input = $('#console-input');
  input?.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowUp') {
      if (!state.consoleHistory.length) return;
      event.preventDefault();
      state.consoleHistoryIndex = Math.max(0, state.consoleHistoryIndex - 1);
      input.value = state.consoleHistory[state.consoleHistoryIndex] || '';
      input.setSelectionRange(input.value.length, input.value.length);
    } else if (event.key === 'ArrowDown') {
      if (!state.consoleHistory.length) return;
      event.preventDefault();
      state.consoleHistoryIndex = Math.min(state.consoleHistory.length, state.consoleHistoryIndex + 1);
      input.value = state.consoleHistory[state.consoleHistoryIndex] || '';
      input.setSelectionRange(input.value.length, input.value.length);
    }
  });
}

async function renderConsole() {
  const targets = state.targets || [];
  if (!targets.length) {
    $('#view-root').innerHTML = `${viewHeader('Live command center', 'Operate the fleet from one live tasking surface.')}
      <div class="empty-state" style="min-height:420px"><div><strong>No targets enrolled</strong><span>Deploy an agent, then return here to command the target.</span></div></div>`;
    return;
  }
  let target = targetById(state.consoleTarget) || targetById(state.selectedTarget) || targets[0];
  if (state.consoleTarget !== target.id) state.consoleTasks = [];
  state.consoleTarget = target.id;
  state.selectedTarget = target.id;

  $('#view-root').innerHTML = `
    ${viewHeader('Live command center', 'Select a target, queue commands, and watch results arrive without leaving the operational picture.',
      `<button class="btn btn-ghost btn-sm" data-console-dossier>${icon('external')}<span>Dossier</span></button>
       <button class="btn btn-ghost btn-sm" data-console-refresh>${icon('refresh')}<span>Refresh</span></button>`)}
    <div class="console-shell">
      <aside class="panel console-roster">
        <div class="console-roster-head"><div><p class="eyebrow">ACTIVE FLEET</p><h3>Targets</h3></div><span class="badge badge-cyan">${targets.length}</span></div>
        <label class="console-search">${icon('search')}<input id="console-target-filter" type="search" value="${attr(state.consoleFilter)}" placeholder="Filter host, IP, user, tag" autocomplete="off"></label>
        <div id="console-target-list" class="console-target-list"></div>
        <div class="console-roster-foot"><span><span class="dot dot-live"></span><span id="console-roster-live">0 live</span></span><span id="console-roster-total">0 enrolled</span></div>
      </aside>

      <section class="panel console-stage">
        <header class="console-stage-head">
          <div id="console-identity">${consoleIdentityMarkup(target)}</div>
          <div class="console-stage-actions">
            <button class="icon-btn" data-console-graph title="Open neural map" aria-label="Open neural map">${icon('neural')}</button>
            <button class="icon-btn" data-console-dossier title="Open target dossier" aria-label="Open target dossier">${icon('external')}</button>
          </div>
        </header>
        <div id="console-context" class="console-context">${consoleContextMarkup(target)}</div>
        <div id="console-terminal" class="console-terminal">
          <div class="console-transcript-head"><span>TASK TRANSCRIPT</span><span id="console-task-count">0 tasks</span></div>
          <div id="console-lines" class="console-lines"></div>
        </div>
        <form id="console-form" class="console-form">
          <span class="console-prompt" id="console-prompt">${esc(target.username || 'operator')}@${esc(targetName(target))}</span>
          <span class="console-dollar">$</span>
          <input id="console-input" type="text" placeholder="Queue command for ${attr(targetName(target))}" autocomplete="off" spellcheck="false" aria-label="Command">
          <button class="btn btn-primary btn-sm" type="submit">${icon('bolt')}<span>Queue</span></button>
        </form>
        <div class="console-foot"><span>Enter to queue</span><span>↑ / ↓ command history</span><span>Ctrl+K quick actions</span><span id="console-follow-state">Following output</span></div>
      </section>

      <aside class="panel console-side"><div id="console-side-body" class="console-side-body">${consoleSideMarkup(target)}</div></aside>
    </div>`;

  wireConsole();
  updateConsoleRoster();
  updateConsoleLines();
  startConsolePolling();
  await loadConsoleTasks({ silent: true });
  setTimeout(() => $('#console-input')?.focus(), 30);
}

function openConsoleTarget(id) {
  state.selectedTarget = id;
  state.consoleTarget = id;
  state.consoleTasks = [];
  closeTarget();
  setView('console');
}

/* ── Targets ────────────────────────────────────────────────────────────── */

function filteredTargets() {
  const search = state.search.trim().toLowerCase();
  return (state.targets || []).filter((target) => {
    if (state.targetStatus !== 'all' && target.status !== state.targetStatus) return false;
    if (!search) return true;
    return [targetName(target), target.ip, target.username, target.os_type,
      target.target_type, target.id, ...(target.tags || [])]
      .filter(Boolean).some((value) => String(value).toLowerCase().includes(search));
  });
}

async function renderTargets() {
  const total = state.targets.length;
  const active = state.targets.filter((target) => target.status === 'active').length;
  $('#view-root').innerHTML = `
    ${viewHeader('Target fabric', 'Every known host, its access state, exposure, and operator entry points.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>`)}
    <section class="panel">
      <div class="panel-body">
        <div class="targets-toolbar">
          <div class="filters">
            ${['all', 'active', 'sleeping', 'dead'].map((status) => `<button class="chip ${state.targetStatus === status ? 'active' : ''}" data-status="${status}">${status.toUpperCase()}</button>`).join('')}
          </div>
          <div class="search-box filter-input" style="min-width:260px">${icon('search')}<input id="target-filter" type="search" value="${attr(state.search)}" placeholder="Filter hostname, IP, user, tag"><kbd>${total} total</kbd></div>
        </div>
        <div style="display:flex;gap:14px;align-items:center;margin-bottom:12px;color:var(--muted);font-size:10.5px">
          <span><span class="dot dot-live"></span> ${active} active</span>
          <span>${total - active} dormant</span>
          <span>${state.targets.reduce((sum, target) => sum + (target.services?.length || 0), 0)} observed services</span>
        </div>
        <div id="target-grid" class="target-grid">${targetCards()}</div>
      </div>
    </section>`;
  // page head refresh action and target interactions are handled by rootEvents()
  const filter = $('#target-filter');
  filter?.addEventListener('input', (event) => {
    state.search = event.target.value;
    $('#target-grid').innerHTML = targetCards();
  });
  $$('[data-status]').forEach((button) => button.addEventListener('click', () => {
    state.targetStatus = button.dataset.status;
    renderView();
  }));
  rootEvents();
}

function targetCards() {
  const targets = filteredTargets();
  if (!targets.length) {
    return `<div class="empty-state" style="grid-column:1/-1"><div><strong>No matching targets</strong><span>Adjust the filter or enroll a new agent.</span></div></div>`;
  }
  return targets.map((target) => `
    <article class="target-card" data-target="${attr(target.id)}">
      <div class="target-card-top">
        <div class="target-ident">
          <div class="os-mark ${osClass(target.os_type)}">${osLabel(target.os_type)}</div>
          <div style="min-width:0"><div class="target-name">${esc(targetName(target))}</div><div class="target-ip">${esc(target.ip || 'no address')} · ${esc(target.id)}</div></div>
        </div>
        ${statusBadge(target.status)}
      </div>
      <div class="target-meta">
        <div><span>Type</span><strong>${esc(target.target_type || target.os_type || 'unknown')}</strong></div>
        <div><span>User</span><strong>${esc(target.username || 'unknown')}</strong></div>
        <div><span>Connection</span><strong>${target.connection_port ? ':' + esc(target.connection_port) : 'unknown'}</strong></div>
        <div><span>Integrity</span><strong>${esc(target.integrity || 'unknown')}</strong></div>
      </div>
      <div class="tag-row" style="margin-top:11px">${(target.tags || []).slice(0, 4).map((tag) => `<span class="tag">${esc(tag)}</span>`).join('') || '<span class="tag">untagged</span>'}</div>
      <div class="target-card-foot">
        <span class="target-stat">${icon('port')}<b>${target.services?.length || 0}</b> services</span>
        <span class="target-stat">${icon('key')}<b>${target.credential_count || 0}</b> creds</span>
        <span class="target-stat">${icon('clock')}<b>${timeAgo(target.last_seen)}</b></span>
        <span class="target-arrow">${icon('arrow')}</span>
      </div>
    </article>`).join('');
}

/* ── Neural map ─────────────────────────────────────────────────────────── */

async function renderNeural(token) {
  const targets = state.targets || [];
  if (!targets.length) {
    $('#view-root').innerHTML = `${viewHeader('Neural target map', 'A living web of every target attribute, service, and access signal.')}
      <div class="empty-state" style="min-height:420px"><div><strong>No target graph available</strong><span>Enroll a target to generate its neural map.</span></div></div>`;
    return;
  }
  if (state.neuralScope !== 'overview' && !targetById(state.neuralScope)) state.neuralScope = 'overview';
  $('#view-root').innerHTML = `
    ${viewHeader('Neural target map', 'Independent target islands, reported relationships, and unfoldable service surfaces. Click a target to reveal its services.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh graph</span></button>`)}
    <div class="neural-shell">
      <section class="panel neural-stage">
        <div class="neural-toolbar">
          <select id="graph-target-select" aria-label="Select target graph">
            <option value="overview">All targets / overview</option>
            ${targets.map((target) => `<option value="${attr(target.id)}" ${state.neuralScope === target.id ? 'selected' : ''}>${esc(targetName(target))} · ${esc(target.ip || target.id)}</option>`).join('')}
          </select>
          <div class="toolbar-group">
            <button class="icon-btn" id="graph-fit" title="Fit graph">${icon('fit')}</button>
            <button class="icon-btn" id="graph-zoom-in" title="Zoom in">${icon('plus')}</button>
            <button class="icon-btn" id="graph-zoom-out" title="Zoom out">${icon('minus')}</button>
          </div>
          <div class="divider-v"></div>
          <button class="icon-btn" id="graph-orbit" title="Auto-orbit the 3D camera">${icon('rotate')}</button>
          <button class="icon-btn" id="graph-pause" title="Pause signal flow">${icon('pause')}</button>
          <button class="btn btn-ghost btn-sm" id="graph-labels">${icon('tag')}<span>Labels</span></button>
          <button class="btn btn-ghost btn-sm" id="graph-panel">${icon('grid')}<span>Display</span></button>
          <button class="btn btn-ghost btn-sm" id="graph-reset-view" title="Reset the 3D camera">${icon('target')}<span>Reset view</span></button>
          <button class="icon-btn" id="graph-refresh" title="Refresh graph">${icon('refresh')}</button>
          <span class="graph-tip">drag to orbit · shift-drag to pan</span>
          <div class="graph-legend" id="graph-legend"></div>
        </div>
        <div class="graph-display-panel" id="graph-display-panel" hidden>
          <div class="display-row">
            <label for="graph-palette">Palette</label>
            <select id="graph-palette">
              ${GRAPH_PALETTE_NAMES.map((name) => `<option value="${attr(name)}">${esc(name)}</option>`).join('')}
            </select>
          </div>
          <div class="display-row">
            <label for="graph-lens">Folder lens</label>
            <select id="graph-lens"><option value="">all groups</option></select>
          </div>
          <div class="display-row display-toggle">
            <label for="graph-groups">Directory groups</label>
            <input type="checkbox" id="graph-groups" checked>
          </div>
          <div class="display-grid">
            <label>Tilt <input type="range" id="disp-tilt" min="-1.1" max="1.1" step="0.02" value="0.42"><output id="disp-tilt-out">0.42</output></label>
            <label>Depth <input type="range" id="disp-depth" min="0" max="2.5" step="0.05" value="1"><output id="disp-depth-out">1</output></label>
            <label>Orbit <input type="range" id="disp-orbit" min="0" max="2" step="0.05" value="0.16"><output id="disp-orbit-out">0.16</output></label>
          </div>
          <div class="display-grid">
            <label>Dust <input type="range" id="amb-count" min="0" max="400" step="10" value="120"><output id="amb-count-out">120</output></label>
            <label>Speed <input type="range" id="amb-speed" min="0" max="2" step="0.05" value="0.35"><output id="amb-speed-out">0.35</output></label>
            <label>Size <input type="range" id="amb-size" min="0.25" max="5" step="0.05" value="1"><output id="amb-size-out">1</output></label>
            <label>Drift <input type="range" id="amb-irregularity" min="0" max="3" step="0.05" value="0.6"><output id="amb-irregularity-out">0.6</output></label>
            <label>Fade <input type="range" id="amb-fade" min="0" max="1" step="0.05" value="0.35"><output id="amb-fade-out">0.35</output></label>
            <label>Glow <input type="range" id="amb-boost" min="0" max="1" step="0.05" value="0.65"><output id="amb-boost-out">0.65</output></label>
            <label>Vignette <input type="range" id="amb-vignette" min="0" max="1" step="0.05" value="0.43"><output id="amb-vignette-out">0.43</output></label>
            <label>Brightness <input type="range" id="amb-brightness" min="0" max="2" step="0.05" value="1"><output id="amb-brightness-out">1</output></label>
            <label>Hue <input type="range" id="amb-hue" min="-180" max="180" step="1" value="0"><output id="amb-hue-out">0</output></label>
            <label>Saturation <input type="range" id="amb-saturation" min="0" max="5" step="0.05" value="1"><output id="amb-saturation-out">1</output></label>
          </div>
          <button class="btn btn-ghost btn-sm" id="graph-display-reset">Reset to curated defaults</button>
        </div>
        <div class="canvas-wrap" id="canvas-wrap">
          <canvas id="neural-canvas"></canvas>
          <div id="graph-tooltip" class="graph-tooltip"></div>
          <div class="neural-loading" id="neural-loading"><div><div class="spinner"></div><span>Building neural fabric...</span></div></div>
        </div>
        <div class="graph-hud" id="graph-hud"><span><b>0</b> nodes</span><span><b>0</b> edges</span><span id="hud-scope">overview</span></div>
      </section>
      <aside class="panel graph-inspector" id="graph-inspector">
        <div class="inspector-empty">${icon('neural')}<div><strong>Select a node</strong><p class="muted" style="font-size:11px;margin:5px 0 0">Targets, services, identities, and risks become inspectable signals.</p></div></div>
      </aside>
    </div>`;

  const canvas = $('#neural-canvas');
  const graph = new NeuralGraph(canvas, {
    onSelect: (node) => handleNeuralNodeSelect(node),
    onHover: (node, x, y) => updateGraphTooltip(node, x, y),
  });
  state.graphInstance = graph;
  $('#graph-fit').addEventListener('click', () => graph.fit());
  $('#graph-zoom-in').addEventListener('click', () => graph.zoomBy(1.25));
  $('#graph-zoom-out').addEventListener('click', () => graph.zoomBy(0.8));
  $('#graph-pause').addEventListener('click', (event) => {
    const paused = graph.togglePause();
    event.currentTarget.innerHTML = icon(paused ? 'play' : 'pause');
    event.currentTarget.title = paused ? 'Resume signal flow' : 'Pause signal flow';
    event.currentTarget.classList.toggle('active', paused);
  });
  $('#graph-labels').addEventListener('click', (event) => {
    const enabled = graph.toggleLabels();
    event.currentTarget.classList.toggle('active', enabled);
  });
  $('#graph-refresh').addEventListener('click', () => loadNeuralGraph(
    state.neuralScope, true, null, { preserve: true },
  ));
  $('#graph-target-select').addEventListener('change', (event) => {
    state.neuralScope = event.target.value;
    loadNeuralGraph(state.neuralScope, true);
  });
  $('#graph-inspector').addEventListener('click', (event) => {
    const open = event.target.closest('[data-open-target]');
    if (open) {
      openTarget(open.dataset.openTarget);
      return;
    }
    const task = event.target.closest('[data-task-target]');
    if (task) {
      state.selectedTarget = task.dataset.taskTarget;
      setView('tasks');
      return;
    }
    const toggle = event.target.closest('[data-toggle-graph-target]');
    if (toggle) {
      toggleGraphTarget(toggle.dataset.toggleGraphTarget);
      return;
    }
    const refreshDossier = event.target.closest('[data-refresh-dossier]');
    if (refreshDossier) {
      const id = refreshDossier.dataset.refreshDossier;
      state.inspectorDossier = null;
      updateInspector(state.selectedGraphNode || null);
      refreshInspectorTarget(id)
        .then((dossier) => {
          if (dossier) toast('Dossier reloaded', `${dossier.hostname || dossier.ip || id}`, 'success');
        });
      return;
    }
    const lens = event.target.closest('[data-lens-group]');
    if (lens) {
      const groupId = lens.dataset.lensGroup;
      const next = graph.presentation.lens === groupId ? '' : groupId;
      graph.setPresentation({ lens: next });
      const select = $('#graph-lens');
      if (select) select.value = next;
      renderGraphLegend(graph);
      return;
    }
    const copy = event.target.closest('[data-copy]');
    if (copy) {
      navigator.clipboard.writeText(copy.dataset.copy)
        .then(() => toast('Copied', copy.dataset.copy, 'success'))
        .catch(() => toast('Copy failed', 'Clipboard access is unavailable.', 'error'));
    }
  });
  bindGraphPresentation(graph);
  renderGraphLegend(graph);
  rootEvents();
  await loadNeuralGraph(state.neuralScope, false, token, {preserve: false});
}

/* ── Presentation wiring ───────────────────────────────────────────────── */

function renderGraphLegend(graph) {
  const legend = $('#graph-legend');
  if (!legend) return;
  const groups = orderedGroups(graph.groups || []);
  const lensSelect = $('#graph-lens');

  if (lensSelect) {
    const current = graph.presentation.lens || '';
    lensSelect.innerHTML = `<option value="">all groups</option>${groups.map((group) => (
      `<option value="${attr(group.id)}" ${group.id === current ? 'selected' : ''}>${esc(groupIndexLabel(group))}</option>`
    )).join('')}`;
  }

  if (!groups.length) {
    legend.innerHTML = `
      <span class="legend-dot"><i style="background:#8d6bff"></i>core</span>
      <span class="legend-dot"><i style="background:#45e3ff"></i>target</span>
      <span class="legend-dot"><i style="background:#4de4a4"></i>service</span>`;
    return;
  }

  legend.innerHTML = groups.slice(0, 7).map((group) => {
    const color = graph.groupMap.get(group.id)?.color || OTHER_COLOR;
    const active = graph.presentation.lens === group.id;
    return `<button class="legend-dot legend-group ${active ? 'active' : ''}"
      data-lens-group="${attr(group.id)}"
      title="${attr(`${groupDisplayLabel(group)} · ${group.count} target(s)`)}">
      <i style="background:${attr(color)}"></i>${esc(group.id)}<b>${group.count}</b>
    </button>`;
  }).join('');
}

function bindGraphPresentation(graph) {
  const panel = $('#graph-display-panel');
  const presentation = graph.presentation;

  const palette = $('#graph-palette');
  if (palette) {
    palette.value = presentation.palette;
    palette.addEventListener('change', (event) => {
      graph.setPresentation({ palette: event.target.value });
      renderGraphLegend(graph);
    });
  }

  const lens = $('#graph-lens');
  if (lens) {
    lens.value = presentation.lens || '';
    lens.addEventListener('change', (event) => {
      graph.setPresentation({ lens: event.target.value });
      renderGraphLegend(graph);
    });
  }

  const groups = $('#graph-groups');
  if (groups) {
    groups.checked = presentation.showGroups !== false;
    groups.addEventListener('change', (event) => {
      graph.setPresentation({ showGroups: event.target.checked });
      renderGraphLegend(graph);
    });
  }

  const panelButton = $('#graph-panel');
  if (panelButton && panel) {
    panelButton.addEventListener('click', () => {
      panel.hidden = !panel.hidden;
      panelButton.classList.toggle('active', !panel.hidden);
    });
  }

  /* ── 3D camera controls ──────────────────────────────────────────────── */
  const displaySliders = [
    ['disp-tilt', 'tilt'],
    ['disp-depth', 'depth'],
    ['disp-orbit', 'orbitSpeed'],
  ];
  displaySliders.forEach(([id, key]) => {
    const input = $(`#${id}`);
    const out = $(`#${id}-out`);
    if (!input) return;
    input.value = presentation.display[key];
    if (out) out.textContent = Number(input.value).toFixed(2);
    input.addEventListener('input', (event) => {
      const value = Number(event.target.value);
      if (out) out.textContent = value.toFixed(2);
      graph.setPresentation({ display: { [key]: value } });
    });
  });

  const orbit = $('#graph-orbit');
  if (orbit) {
    orbit.classList.toggle('active', !!presentation.autoOrbit);
    orbit.addEventListener('click', () => {
      graph.setPresentation({ autoOrbit: !graph.presentation.autoOrbit });
      orbit.classList.toggle('active', !!graph.presentation.autoOrbit);
    });
  }

  const resetView = $('#graph-reset-view');
  if (resetView) {
    resetView.addEventListener('click', () => {
      graph.resetView();
      bindGraphPresentationValues(graph);
      toast('Camera reset', 'Orbit and tilt returned to the default view.', 'success');
    });
  }

  /* Ambience sliders map 1:1 onto the reference's ambience contract. */
  const sliders = [
    ['amb-count', 'count', (value) => Math.round(value)],
    ['amb-speed', 'speed'],
    ['amb-size', 'particleSize'],
    ['amb-irregularity', 'irregularity'],
    ['amb-fade', 'dustFade'],
    ['amb-boost', 'dustBoost'],
    ['amb-vignette', 'vignette'],
    ['amb-brightness', 'brightness'],
    ['amb-hue', 'hue'],
    ['amb-saturation', 'saturation'],
  ];
  sliders.forEach(([id, key, transform]) => {
    const input = $(`#${id}`);
    const out = $(`#${id}-out`);
    if (!input) return;
    input.value = presentation.ambience[key];
    if (out) out.textContent = input.value;
    input.addEventListener('input', (event) => {
      const raw = Number(event.target.value);
      const value = transform ? transform(raw) : raw;
      if (out) out.textContent = value;
      graph.setPresentation({ ambience: { [key]: value } });
    });
  });

  const reset = $('#graph-display-reset');
  if (reset) {
    reset.addEventListener('click', () => {
      graph.setPresentation({
        palette: 'Beautiful Default',
        ambience: { ...AMBIENCE_DEFAULTS },
        display: { ...DISPLAY_DEFAULTS },
        showGroups: true,
        lens: '',
      });
      bindGraphPresentationValues(graph);
      renderGraphLegend(graph);
      toast('Display reset', 'Curated palette and ambience restored.', 'success');
    });
  }
}

/* Refresh slider positions without re-binding listeners. */
function bindGraphPresentationValues(graph) {
  const presentation = graph.presentation;
  const palette = $('#graph-palette');
  if (palette) palette.value = presentation.palette;
  const lens = $('#graph-lens');
  if (lens) lens.value = presentation.lens || '';
  const groups = $('#graph-groups');
  if (groups) groups.checked = presentation.showGroups !== false;
  const orbit = $('#graph-orbit');
  if (orbit) orbit.classList.toggle('active', !!presentation.autoOrbit);

  const displayMapping = {
    'disp-tilt': 'tilt', 'disp-depth': 'depth', 'disp-orbit': 'orbitSpeed',
  };
  Object.entries(displayMapping).forEach(([id, key]) => {
    const input = $(`#${id}`);
    const out = $(`#${id}-out`);
    if (!input) return;
    input.value = presentation.display[key];
    if (out) out.textContent = Number(input.value).toFixed(2);
  });

  const mapping = {
    'amb-count': 'count', 'amb-speed': 'speed', 'amb-size': 'particleSize',
    'amb-irregularity': 'irregularity', 'amb-fade': 'dustFade',
    'amb-boost': 'dustBoost', 'amb-vignette': 'vignette',
    'amb-brightness': 'brightness', 'amb-hue': 'hue',
    'amb-saturation': 'saturation',
  };
  Object.entries(mapping).forEach(([id, key]) => {
    const input = $(`#${id}`);
    const out = $(`#${id}-out`);
    if (!input) return;
    input.value = presentation.ambience[key];
    if (out) out.textContent = input.value;
  });
}

function graphTargetId(node) {
  if (!node) return '';
  return node.meta?.agent_id
    || String(node.parent || '').replace(/^target:/, '')
    || String(node.id || '').replace(/^target:/, '');
}

function visibleNeuralData(data, scope = state.neuralScope) {
  if (!data) return { nodes: [], edges: [] };
  if (scope !== 'overview') return data;
  const expanded = state.graphExpanded;
  const nodes = (data.nodes || []).filter((node) => {
    if (node.type === 'target') return true;
    if (node.type === 'service') {
      return expanded.has(graphTargetId(node));
    }
    return false;
  });
  const ids = new Set(nodes.map((node) => node.id));
  const edges = (data.edges || []).filter((edge) => (
    ids.has(edge.source) && ids.has(edge.target)
  ));
  return { ...data, nodes, edges };
}

function applyNeuralData(preserve = true) {
  const graph = state.graphInstance;
  if (!graph || !state.graphData) return null;
  const visible = visibleNeuralData(state.graphData);
  graph.setData(visible, { preserve });
  updateGraphHud(state.graphData, visible);
  return visible;
}

function toggleGraphTarget(targetId) {
  if (!targetId || state.neuralScope !== 'overview' || !state.graphData) return;
  if (state.graphExpanded.has(targetId)) state.graphExpanded.delete(targetId);
  else state.graphExpanded.add(targetId);
  applyNeuralData(true);
  const graph = state.graphInstance;
  const node = graph?.nodeMap.get(`target:${targetId}`);
  if (node) {
    graph.select(node.id);
    updateInspector(node);
  }
}

function handleNeuralNodeSelect(node) {
  updateInspector(node);
  if (!node || node.type !== 'target' || state.neuralScope !== 'overview') return;
  const targetId = graphTargetId(node);
  if (targetId && !state.graphExpanded.has(targetId)) {
    state.graphExpanded.add(targetId);
    applyNeuralData(true);
    const expandedNode = state.graphInstance?.nodeMap.get(node.id);
    if (expandedNode) updateInspector(expandedNode);
  }
}

async function loadNeuralGraph(scope, force = false, token = null, options = {}) {
  const currentToken = token ?? state.renderToken;
  const key = scope || 'overview';
  const loading = options.quiet ? null : $('#neural-loading');
  const graph = state.graphInstance;
  if (!graph || state.graphLoading) return;
  state.graphLoading = true;
  if (loading) loading.hidden = false;
  try {
    let data = !force ? state.graphCache.get(key) : null;
    if (!data) {
      data = key === 'overview'
        ? await api('/dashboard/graph?max_targets=24')
        : await api(`/dashboard/targets/${encodeURIComponent(key)}/graph`);
      state.graphCache.set(key, data);
    }
    if (currentToken !== state.renderToken) return;
    const previousScope = state.graphScope;
    const preserve = options.preserve
      ? (graph.nodes.length > 0 && previousScope === key)
      : false;
    state.neuralScope = key;
    state.graphData = data;
    state.graphScope = key;
    const visible = applyNeuralData(preserve);
    /* The legend is built from the group list, which only exists after the data
       lands — refresh it here so folder chips appear on first paint. */
    if (graph) renderGraphLegend(graph);
    let selected = graph.selectedId
      ? data.nodes.find((node) => node.id === graph.selectedId)
      : null;
    if (!selected) {
      selected = data.nodes.find((node) => node.type === 'target') || null;
      if (selected) graph.select(selected.id);
    }
    if (selected) updateInspector(selected);
    else updateInspector(null);
    if (visible) {
      $('#hud-scope').textContent = key === 'overview'
        ? 'all targets'
        : targetName(targetById(key) || { hostname: key });
    }
  } catch (exc) {
    if (!options.quiet) toast('Neural graph unavailable', exc.message || 'Could not load target graph.', 'error');
  } finally {
    state.graphLoading = false;
    if (loading) loading.hidden = true;
  }
}

function updateGraphHud(data, visible = null) {
  if (!data) return;
  const hud = $('#graph-hud');
  if (!hud) return;
  const nodes = visible?.nodes || data.nodes || [];
  const edges = visible?.edges || data.edges || [];
  const targets = nodes.filter((node) => node.type === 'target').length;
  const services = nodes.filter((node) => node.type === 'service').length;
  const scope = state.neuralScope === 'overview'
    ? 'all targets'
    : targetName(targetById(state.neuralScope) || { hostname: state.neuralScope });
  const count = (value, one, many) => `<span><b>${value}</b> ${value === 1 ? one : many}</span>`;
  hud.innerHTML = `${count(targets, 'target', 'targets')}${count(services, 'service', 'services')}${count(edges.length, 'edge', 'edges')}${count(nodes.length, 'node', 'nodes')}<span id="hud-scope">${esc(scope)}</span>`;
}

function updateGraphTooltip(node, x, y) {
  const tooltip = $('#graph-tooltip');
  if (!tooltip) return;
  if (!node) {
    tooltip.classList.remove('visible');
    return;
  }
  const detail = Object.entries(node.detail || {}).slice(0, 3)
    .map(([key, value]) => `<div><span>${esc(key)}:</span> ${esc(value)}</div>`).join('');
  tooltip.innerHTML = `<strong>${esc(node.label)}</strong><span>${esc(node.type || 'signal')}${node.subtitle ? ' · ' + esc(node.subtitle) : ''}</span>${detail ? `<div class="tip-detail">${detail}</div>` : ''}`;
  const wrap = $('#canvas-wrap');
  const rect = wrap.getBoundingClientRect();
  tooltip.style.left = `${Math.min(Math.max(10, x + 14), rect.width - 270)}px`;
  tooltip.style.top = `${Math.min(Math.max(10, y + 14), rect.height - 90)}px`;
  tooltip.classList.add('visible');
}

/* Load the full dossier for a target so the inspector can show everything the
   platform knows: services, credentials, findings, tasks, loot and evidence.
   Called on selection and again after each scan completes. */
async function refreshInspectorTarget(targetId) {
  if (!targetId) {
    state.inspectorDossier = null;
    return null;
  }
  try {
    const dossier = await api(`/dashboard/targets/${encodeURIComponent(targetId)}`);
    if (state.inspectorTargetId === targetId) {
      state.inspectorDossier = dossier;
      if (state.view === 'neural') updateInspector(state.selectedGraphNode || null);
    }
    return dossier;
  } catch (_) {
    return null;
  }
}

/* Compact list of services for the inspector. */
function inspectorServiceRows(services) {
  const rows = (services || []).slice(0, 14).map((service) => {
    const port = service.port ? `${service.port}/${service.protocol || 'tcp'}` : '—';
    const name = service.service || service.name || 'unknown';
    const version = service.version || service.product || '';
    const state_ = String(service.state || 'open').toLowerCase();
    return `<div class="signal">
      <i style="background:${state_ === 'open' ? 'var(--green)' : 'var(--muted-2)'}"></i>
      <span>${esc(port)} · ${esc(name)}</span>
      <span class="tag" style="margin-left:auto">${esc(version || state_)}</span>
    </div>`;
  }).join('');
  return rows || '<div class="muted tiny">No services reported yet.</div>';
}

function inspectorCredentialRows(credentials) {
  const rows = (credentials || []).slice(0, 10).map((cred) => `
    <div class="signal">
      <i style="background:var(--violet)"></i>
      <span>${esc(cred.username || '—')}${cred.domain ? ' @' + esc(cred.domain) : ''}</span>
      <span class="tag" style="margin-left:auto">${esc(cred.cred_type || 'secret')}</span>
    </div>`).join('');
  return rows || '<div class="muted tiny">No credentials harvested.</div>';
}

function inspectorTaskRows(tasks) {
  const rows = (tasks || []).slice(0, 8).map((task) => `
    <div class="signal">
      <i style="background:${task.status === 'done' ? 'var(--green)'
        : task.status === 'failed' ? 'var(--red)' : 'var(--amber)'}"></i>
      <span class="mono tiny">${esc(String(task.command || '').slice(0, 42))}</span>
      <span class="tag" style="margin-left:auto">${esc(task.status || '')}</span>
    </div>`).join('');
  return rows || '<div class="muted tiny">No tasks run against this target.</div>';
}

/* Full dossier blocks: services, credentials, findings, tasks, loot, evidence.
   Everything a scan produced is visible here the moment it lands. */
function renderTargetDossier(dossier, targetId) {
  if (!dossier) {
    return `<div class="inspector-section">
      <div class="inspector-label">TARGET DOSSIER</div>
      <div class="muted tiny">Loading full detail…</div>
    </div>`;
  }
  const services = dossier.services || [];
  const credentials = dossier.credentials || [];
  const findings = dossier.findings || [];
  const tasks = dossier.recent_tasks || [];
  const loot = dossier.loot || [];
  const evidence = dossier.evidence || [];
  const taskSummary = Object.entries(dossier.task_summary || {})
    .map(([status, count]) => `${status} ${count}`).join(' · ') || 'none';

  const findingRows = findings.slice(0, 10).map((finding) => `
    <div class="signal">
      <i style="background:${severityColor(finding.severity)}"></i>
      <span>${esc(String(finding.title || '').slice(0, 44))}</span>
      <span class="tag" style="margin-left:auto">${esc(finding.severity || 'info')}</span>
    </div>`).join('');

  const lootRows = loot.slice(0, 8).map((item) => `
    <div class="signal">
      <i style="background:var(--amber)"></i>
      <span>${esc(item.category || 'loot')} · ${esc(String(item.preview || '').slice(0, 34))}</span>
    </div>`).join('');

  const evidenceRows = evidence.slice(0, 6).map((item) => `
    <div class="signal">
      <i style="background:var(--cyan)"></i>
      <span>${esc(item.type || 'evidence')} · ${esc(String(item.filename || item.sha256 || '').slice(0, 18))}</span>
    </div>`).join('');

  const counters = [
    ['Services', services.length],
    ['Credentials', credentials.length],
    ['Findings', findings.length],
    ['Loot', loot.length],
    ['Evidence', evidence.length],
    ['Tasks', (tasks || []).length],
  ].map(([label, value]) => `
    <div class="dossier-counter"><strong>${value}</strong><span>${label}</span></div>`).join('');

  return `
    <div class="inspector-section">
      <div class="inspector-label">TARGET DOSSIER
        <button class="btn btn-ghost btn-sm" data-refresh-dossier="${attr(targetId)}"
          title="Re-read this target">${icon('refresh')}<span>Refresh</span></button>
      </div>
      <div class="dossier-counters">${counters}</div>
      <div class="muted tiny" style="margin-top:6px">Tasks by status: ${esc(taskSummary)}</div>
    </div>
    <div class="inspector-section">
      <div class="inspector-label">SERVICES <span class="tag">${services.length}</span></div>
      <div class="signal-list">${inspectorServiceRows(services)}</div>
    </div>
    <div class="inspector-section">
      <div class="inspector-label">CREDENTIALS <span class="tag">${credentials.length}</span></div>
      <div class="signal-list">${inspectorCredentialRows(credentials)}</div>
    </div>
    ${findings.length ? `<div class="inspector-section">
      <div class="inspector-label">FINDINGS <span class="tag">${findings.length}</span></div>
      <div class="signal-list">${findingRows}</div>
    </div>` : ''}
    ${loot.length ? `<div class="inspector-section">
      <div class="inspector-label">LOOT <span class="tag">${loot.length}</span></div>
      <div class="signal-list">${lootRows}</div>
    </div>` : ''}
    ${evidence.length ? `<div class="inspector-section">
      <div class="inspector-label">EVIDENCE <span class="tag">${evidence.length}</span></div>
      <div class="signal-list">${evidenceRows}</div>
    </div>` : ''}
    <div class="inspector-section">
      <div class="inspector-label">RECENT TASKS <span class="tag">${tasks.length}</span></div>
      <div class="signal-list">${inspectorTaskRows(tasks)}</div>
    </div>`;
}

function updateInspector(node) {
  const panel = $('#graph-inspector');
  if (!panel) return;
  if (!node) {
    panel.innerHTML = `<div class="inspector-empty">${icon('neural')}<div><strong>Select a node</strong><p class="muted" style="font-size:11px;margin:5px 0 0">Select a target to unfold its services, or inspect every reported relationship.</p></div></div>`;
    return;
  }
  const graph = state.graphData;
  const nodeMap = new Map((graph?.nodes || []).map((item) => [item.id, item]));
  const neighbors = (graph?.edges || [])
    .filter((edge) => edge.source === node.id || edge.target === node.id)
    .map((edge) => nodeMap.get(edge.source === node.id ? edge.target : edge.source))
    .filter(Boolean)
    .slice(0, 12);
  const rowEntries = Object.entries(node.detail || {});
  const rows = rowEntries.map(([key, value]) => `<div class="kv-row"><span>${esc(key)}</span><b>${esc(value)}</b></div>`).join('');
  const isTarget = node.type === 'target';
  const targetId = isTarget ? graphTargetId(node) : '';
  /* Remember what is on screen so a scan finishing anywhere in the fleet can
     re-read *this* target without the operator re-selecting it. `targetChanged`
     gates the fetch: re-rendering the same node must not re-request. */
  const targetChanged = targetId !== state.inspectorTargetId;
  state.inspectorTargetId = targetId;
  state.selectedGraphNode = node;
  if (targetChanged) {
    state.inspectorDossier = null;
    if (targetId) refreshInspectorTarget(targetId);
  }
  const isService = node.type === 'service';
  const parentId = isService
    ? String(node.parent || '').replace(/^target:/, '')
    : '';
  const expanded = targetId && state.graphExpanded.has(targetId);
  const serviceCount = Number(
    (node.meta?.service_count ?? (isTarget ? node.detail?.Services : 0)) || 0
  );
  const links = (graph?.edges || [])
    .filter((edge) => edge.type === 'connection' && (edge.source === node.id || edge.target === node.id))
    .map((edge) => {
      const peerId = edge.source === node.id ? edge.target : edge.source;
      return { edge, peer: nodeMap.get(peerId) };
    })
    .filter((item) => item.peer);
  const linkList = links.map(({ edge, peer }) => `
    <div class="link-item">
      <i style="background:${graphColor(peer.type)}"></i>
      <div><strong>${esc(peer.label)}</strong><span>${esc(edge.label || edge.relationship || 'reported link')}</span></div>
      <span class="tag">${esc(edge.confidence || 'reported')}</span>
    </div>`).join('');
  panel.innerHTML = `
    <div class="inspector-head">
      <span class="badge badge-cyan">${esc(node.type || 'signal')}</span>
      <h3>${esc(node.label)}</h3>
      <p>${esc(node.subtitle || (isTarget ? 'Independent target island' : 'Observed target signal'))}</p>
      ${isTarget && targetId ? `<div class="inspector-actions" style="margin-top:12px">
        <button class="btn btn-ghost btn-sm" data-open-target="${attr(targetId)}">${icon('external')}<span>Dossier</span></button>
        <button class="btn btn-ghost btn-sm" data-task-target="${attr(targetId)}">${icon('terminal')}<span>Task</span></button>
        ${state.neuralScope === 'overview' ? `<button class="btn btn-ghost btn-sm" data-toggle-graph-target="${attr(targetId)}">${icon(expanded ? 'eyeOff' : 'eye')}<span>${expanded ? 'Hide' : 'Expand'} services</span></button>` : ''}
      </div>` : ''}
      ${!isTarget && parentId ? `<div class="inspector-actions" style="margin-top:12px">
        <button class="btn btn-ghost btn-sm" data-open-target="${attr(parentId)}">${icon('external')}<span>Parent dossier</span></button>
      </div>` : ''}
    </div>
    <div class="inspector-body">
      <div class="inspector-section"><div class="inspector-label">CORE INFORMATION</div><div class="kv">${rows || '<div class="muted tiny">No detail fields reported.</div>'}</div></div>
      ${isTarget ? renderTargetDossier(state.inspectorDossier, targetId) : ''}
      ${isTarget ? `<div class="inspector-section"><div class="inspector-label">SERVICE SURFACE</div>
        <div class="surface-summary">${serviceCount ? `<strong>${serviceCount}</strong><span>reported services</span><button class="btn btn-ghost btn-sm" data-toggle-graph-target="${attr(targetId)}">${icon(expanded ? 'eyeOff' : 'eye')}<span>${expanded ? 'Hide' : 'Unfold'}</span></button>` : '<span class="muted tiny">No services reported for this target.</span>'}</div>
      </div>` : ''}
      <div class="inspector-section"><div class="inspector-label">CONNECTED SIGNALS</div>
        <div class="signal-list">${neighbors.length ? neighbors.map((neighbor) => `<div class="signal"><i style="background:${graphColor(neighbor.type)}"></i><span>${esc(neighbor.label)}</span><span class="tag" style="margin-left:auto">${esc(neighbor.type)}</span></div>`).join('') : '<div class="muted tiny">No direct signals.</div>'}</div>
      </div>
      ${isTarget ? `<div class="inspector-section"><div class="inspector-label">REPORTED LINKS</div>
        ${linkList ? `<div class="link-list">${linkList}</div>` : '<div class="muted tiny">No reported target-to-target relationships. Shared subnets never create links.</div>'}
      </div>` : ''}
      ${node.meta?.port ? `<div class="inspector-section"><div class="inspector-label">SERVICE SIGNAL</div><button class="btn btn-ghost btn-sm" data-copy="${attr(node.meta.port + '/' + (node.meta.protocol || 'tcp'))}">${icon('copy')}<span>Copy endpoint</span></button></div>` : ''}
    </div>`;
}

/* ══════════════════════════════════════════════════════════════════════════
   Graph presentation — folder-aware indexes · directory groups ·
   curated palettes · living ambience.

   Palette values and ambience constants are taken from the reference
   renderer so a NexShell graph reads like a curated vault graph rather than a
   randomly coloured node soup.
   ══════════════════════════════════════════════════════════════════════════ */

const GROUP_PALETTES = {
  'Beautiful Default': ['#20B2CF', '#1FDB2C', '#4E606E', '#D37203', '#F5B82E',
    '#D275D8', '#159F91', '#9B87F6', '#F2799B', '#A8C95A'],
  'Catppuccin Mocha': ['#89B4FA', '#A6E3A1', '#FAB387', '#CBA6F7', '#F38BA8',
    '#94E2D5', '#F9E2AF', '#B4BEFE'],
  'Tokyo Night Moon': ['#FF757F', '#4FD6BE', '#FFC777', '#82AAFF', '#C099FF',
    '#86E1FC', '#C3E88D', '#FCA7EA'],
  'Nord Aurora': ['#5E81AC', '#BF616A', '#A3BE8C', '#D08770', '#B48EAD',
    '#88C0D0', '#EBCB8B', '#81A1C1'],
  'High Discrimination': ['#E31A1C', '#33A02C', '#1F78B4', '#FF7F00', '#6A3D9A',
    '#B15928', '#00BFC4', '#F781BF'],
  'Gruvbox Dark': ['#FB4934', '#B8BB26', '#83A598', '#FE8019', '#D3869B',
    '#8EC07C', '#FABD2F', '#CC241D'],
};

/* "Beautiful Default" reserves stable semantic colours the way the reference
   does for dev/outputs/raw/wiki; ours map onto engagement roles. */
const SEMANTIC_GROUP_COLORS = {
  tier0: GROUP_PALETTES['Beautiful Default'][1],      // #1FDB2C — crown jewels
  infrastructure: GROUP_PALETTES['Beautiful Default'][0], // #20B2CF
  data: GROUP_PALETTES['Beautiful Default'][2],       // #4E606E
  web: GROUP_PALETTES['Beautiful Default'][3],        // #D37203
};

const GRAPH_PALETTE_NAMES = Object.keys(GROUP_PALETTES);
const ROOT_INDEX_COLOR = '#FFBB00';
const OTHER_COLOR = GROUP_PALETTES['Beautiful Default'][4];  // #F5B82E

/* Numeric defaults mirror the reference renderer. */
const AMBIENCE_DEFAULTS = {
  vignette: 0.43, brightness: 1, hue: 0, saturation: 1,
  speed: 0.35, count: 120, irregularity: 0.6,
  particleSize: 1, dustFade: 0.35, dustBoost: 0.65,
};

const DISPLAY_DEFAULTS = {
  nodeSize: 4, linkThickness: 1.3, glow: 0.45, glowSize: 1.5,
  textFade: 24.7, lensOpacity: 0.26, lensRadius: 1.74,
  /* 3D: vertical camera tilt in radians and depth separation of group strata. */
  tilt: 0.42, depth: 1, orbitSpeed: 0.16,
};

/* Depth constants: the background layer drifts 10× slower than the foreground. */
const DUST_PARALLAX_DEPTH = { background: 0.18, foreground: 1.9 };
const DUST_REBASE_COVERAGE = 0.78;
const MAX_PARTICLES = 800;
const DUST_BASE_COLOR = { r: 126, g: 205, b: 199 };

/* How long a "this target just changed" ring pulse stays visible (ms). */
const HOT_PULSE_MS = 2400;

const PRESENTATION_STORAGE_KEY = 'nexshell.graph.presentation';

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, Number.isFinite(value) ? value : min));
}

function loadPresentation() {
  const defaults = {
    palette: 'Beautiful Default',
    ambience: { ...AMBIENCE_DEFAULTS },
    display: { ...DISPLAY_DEFAULTS },
    showGroups: true,
    lens: '',
    /* Slow automatic orbit — the feature that makes the map read as a model
       rather than a flat diagram. Off by default so a screenshot is stable. */
    autoOrbit: false,
  };
  try {
    const saved = JSON.parse(sessionStorage.getItem(PRESENTATION_STORAGE_KEY) || '{}');
    return {
      ...defaults,
      ...saved,
      ambience: { ...defaults.ambience, ...(saved.ambience || {}) },
      display: { ...defaults.display, ...(saved.display || {}) },
    };
  } catch (_) {
    return defaults;
  }
}

function savePresentation(presentation) {
  try {
    sessionStorage.setItem(PRESENTATION_STORAGE_KEY,
      JSON.stringify(presentation));
  } catch (_) { /* private mode — presentation is best effort */ }
}

/* Ordered groups (order, then path) — the reference indexes palettes by this
   ordering, so colour assignment stays stable as groups appear or vanish. */
function orderedGroups(groups) {
  return [...groups].sort((a, b) => (a.order - b.order)
    || String(a.path || '').localeCompare(String(b.path || '')));
}

function semanticGroupColor(group) {
  const root = String(group.id || group.root || '').split('/')[0];
  return SEMANTIC_GROUP_COLORS[root.toLowerCase()];
}

/* Port of the reference `paletteGroupColor`: semantic reservation first, then
   the palette's extension slice for the remaining groups. */
function paletteGroupColor(groups, group, paletteId) {
  const colors = GROUP_PALETTES[paletteId] || GROUP_PALETTES['Beautiful Default'];
  const ordered = orderedGroups(groups);
  if (paletteId !== 'Beautiful Default') {
    const index = Math.max(0, ordered.findIndex((item) => item.id === group.id));
    return colors[index % colors.length];
  }
  const reserved = semanticGroupColor(group);
  if (reserved) return reserved;
  const extension = colors.slice(5);
  const extras = ordered.filter((item) => !semanticGroupColor(item));
  const index = Math.max(0, extras.findIndex((item) => item.id === group.id));
  const pool = extension.length ? extension : colors;
  return pool[index % pool.length];
}

/* Folder-aware index label: a path-like `${platform} / ${folder}` built from
   the group hierarchy, never a repeated "index" string. The human-friendly
   label stays in the node detail and the legend tooltip. */
function groupIndexLabel(group) {
  const path = String(group.path || group.id || '');
  const [platform, ...rest] = path.split('/');
  const leaf = rest.join('/') || path;
  return `${platform} / ${leaf}`;
}

function groupDisplayLabel(group) {
  return String(group.label || group.id || '');
}

function groupIndexId(group) {
  return `group-index:${group.id}`;
}

/* ── Two-layer depth-aware dust field ───────────────────────────────────── */

function randomSequence(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

function createDustParticle(index, layer) {
  const random = randomSequence(((index + 1) * 0x9E3779B1)
    ^ (layer === 'background' ? 0x51F15E : 0xA17F3D));
  return {
    phase: random() * Math.PI * 2,
    radius: 0.12 + random() * 0.48,
    band: 0.04 + random() * 0.92,
    radialPhase: random() * Math.PI * 2,
    verticalPhase: random() * Math.PI * 2,
    noisePhase: random() * Math.PI * 2,
    speedFactor: 0.72 + random() * 0.56,
    size: 0.55 + random() * 0.9,
    alpha: 0.28 + random() * 0.72,
  };
}

function dustLayerCounts(count) {
  const total = clamp(Math.round(count), 0, MAX_PARTICLES);
  const background = Math.round(total * 0.85);
  return { background, foreground: total - background };
}

/* Orbital drift with an organic wobble — this is what makes the field feel
   alive rather than like scrolling dots. */
function dustPosition(particle, layer, time, irregularity, width, height) {
  const direction = layer === 'background' ? 1 : -1;
  const organic = irregularity * 0.32 * Math.sin(time * 0.11 + particle.noisePhase);
  const angle = particle.phase
    + direction * (time * 0.16 * particle.speedFactor + organic);
  const breathing = 1 + irregularity * 0.075
    * Math.sin(time * 0.19 + particle.radialPhase);
  const radius = particle.radius * Math.min(width, height) * breathing;
  return {
    x: width * 0.5 + Math.cos(angle) * radius,
    y: particle.band * height
      + Math.sin(angle) * height * 0.018
      + Math.sin(time * 0.13 + particle.verticalPhase) * height * 0.022 * irregularity,
  };
}

function wrapCoord(value, span) {
  return span > 0 ? ((value % span) + span) % span : value;
}

/* Parallax against the camera, so zooming pulls the dust field apart —
   the depth cue the reference calls "depth-aware". */
function parallaxDustPosition(position, layer, camera, reference, width, height) {
  const depth = DUST_PARALLAX_DEPTH[layer];
  const ratio = Math.max(0.0001, camera.scale) / Math.max(0.0001, reference.scale);
  if (Math.abs(ratio - 1) < 1e-6) {
    return {
      x: wrapCoord(position.x + (camera.x - reference.x) * depth, width),
      y: wrapCoord(position.y + (camera.y - reference.y) * depth, height),
    };
  }
  const layerRatio = ratio ** depth;
  const pivotX = (camera.x - ratio * reference.x) / (1 - ratio);
  const pivotY = (camera.y - ratio * reference.y) / (1 - ratio);
  return {
    x: pivotX + (position.x - pivotX) * layerRatio,
    y: pivotY + (position.y - pivotY) * layerRatio,
  };
}

function transformedDustColor(ambience) {
  const base = { r: DUST_BASE_COLOR.r, g: DUST_BASE_COLOR.g, b: DUST_BASE_COLOR.b };
  let { r, g, b } = base;
  const max = Math.max(r, g, b) / 255;
  const min = Math.min(r, g, b) / 255;
  let hue = 0;
  const lightness = (max + min) / 2;
  const delta = max - min;
  let saturation = delta === 0 ? 0 : delta / (1 - Math.abs(2 * lightness - 1));
  if (delta !== 0) {
    if (max === r / 255) hue = ((g - b) / 255 / delta) % 6;
    else if (max === g / 255) hue = ((b - r) / 255 / delta) + 2;
    else hue = ((r - g) / 255 / delta) + 4;
    hue *= 60;
  }
  hue = ((hue + ambience.hue) + 360) % 360;
  saturation = clamp(saturation * ambience.saturation, 0, 1);
  const light = clamp(lightness * ambience.brightness, 0, 1);

  const chroma = (1 - Math.abs(2 * light - 1)) * saturation;
  const x = chroma * (1 - Math.abs(((hue / 60) % 2) - 1));
  const m = light - chroma / 2;
  let rgb = [0, 0, 0];
  if (hue < 60) rgb = [chroma, x, 0];
  else if (hue < 120) rgb = [x, chroma, 0];
  else if (hue < 180) rgb = [0, chroma, x];
  else if (hue < 240) rgb = [0, x, chroma];
  else if (hue < 300) rgb = [x, 0, chroma];
  else rgb = [chroma, 0, x];

  const boost = ambience.dustBoost;
  const mix = (channel) => Math.round((channel + m) * 255
    + (255 - (channel + m) * 255) * boost);
  return `rgb(${mix(rgb[0])}, ${mix(rgb[1])}, ${mix(rgb[2])})`;
}

class DustField {
  constructor() {
    this.background = Array.from({ length: MAX_PARTICLES },
      (_, index) => createDustParticle(index, 'background'));
    this.foreground = Array.from({ length: MAX_PARTICLES },
      (_, index) => createDustParticle(index, 'foreground'));
    this.elapsed = 0;
    this.lastFrame = 0;
    this.references = { background: null, foreground: null };
    this.rebases = { background: null, foreground: null };
    this.textureKey = '';
    this.texture = null;
  }

  reset() {
    this.elapsed = 0;
    this.lastFrame = 0;
    this.references = { background: null, foreground: null };
    this.rebases = { background: null, foreground: null };
  }

  /* 64×64 radial sprite: the foreground layer is crisp, the background is a
     soft bloom — exactly how the reference separates the two depths. */
  sprite(layer, color) {
    const key = `${layer}|${color}`;
    if (key === this.textureKey && this.texture) return this.texture;
    const size = 64;
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const context = canvas.getContext('2d');
    const gradient = context.createRadialGradient(size / 2, size / 2, 0,
      size / 2, size / 2, size / 2);
    const foreground = layer === 'foreground';
    gradient.addColorStop(0, color);
    gradient.addColorStop(foreground ? 0.16 : 0.08, color);
    gradient.addColorStop(foreground ? 1 : 0.55, 'transparent');
    context.fillStyle = gradient;
    context.fillRect(0, 0, size, size);

    if (this.texture && this.texture.url) URL.revokeObjectURL(this.texture.url);
    this.textureKey = key;
    this.texture = { canvas };
    return this.texture;
  }

  advance(now, ambience) {
    if (!this.lastFrame) this.lastFrame = now;
    const delta = Math.max(0, now - this.lastFrame);
    this.lastFrame = now;
    this.elapsed += (delta / 1000) * ambience.speed;
  }

  /* Golden-ratio stagger: rebasing particles never snap in unison. */
  rebaseMix(index, rebase, now) {
    if (!rebase) return 1;
    const progress = clamp((now - rebase.started) / 320, 0, 1);
    const delay = ((index * 0.61803398875) % 1) * 0.28;
    return clamp((progress - delay) / (1 - 0.28), 0, 1);
  }

  draw(ctx, layer, now, ambience, camera, width, height) {
    if (ambience.count <= 0 || ambience.dustFade <= 0) return;
    const particleSet = layer === 'background' ? this.background : this.foreground;
    const counts = dustLayerCounts(ambience.count);
    const total = particleSet === this.background ? counts.background : counts.foreground;
    if (total <= 0) return;

    const color = transformedDustColor(ambience);
    const sprite = this.sprite(layer, color).canvas;
    const opacity = ambience.dustFade * (layer === 'background' ? 0.34 : 0.0765);
    const base = layer === 'background' ? 1.25 : 4.32;

    let reference = this.references[layer];
    const rebase = this.rebases[layer];
    if (!reference) {
      reference = { ...camera };
      this.references[layer] = reference;
    } else if (!rebase) {
      const ratio = Math.max(0.0001, camera.scale) / Math.max(0.0001, reference.scale);
      if (camera.scale < reference.scale && ratio ** DUST_PARALLAX_DEPTH[layer] < DUST_REBASE_COVERAGE) {
        this.rebases[layer] = { from: reference, to: { ...camera }, started: now };
      }
    } else if (now - rebase.started > 320) {
      this.references[layer] = rebase.to;
      this.rebases[layer] = null;
    }

    const activeRebase = this.rebases[layer];
    const referenceCamera = activeRebase ? activeRebase.from : reference;

    ctx.save();
    ctx.globalCompositeOperation = 'screen';
    for (let index = 0; index < total; index += 1) {
      const particle = particleSet[index];
      const basePosition = dustPosition(particle, layer, this.elapsed,
        ambience.irregularity, width, height);
      const size = base * particle.size * ambience.particleSize;
      const alpha = opacity * particle.alpha;

      const from = parallaxDustPosition(basePosition, layer, camera,
        referenceCamera, width, height);
      const mix = activeRebase ? this.rebaseMix(index, activeRebase, now) : 1;

      const blit = (x, y, a) => {
        if (a <= 0.002) return;
        ctx.globalAlpha = a;
        for (const dx of [0, -width, width]) {
          for (const dy of [0, -height, height]) {
            const px = x + dx;
            const py = y + dy;
            if (px < -size || px > width + size || py < -size || py > height + size) continue;
            ctx.drawImage(sprite, px - size / 2, py - size / 2, size, size);
          }
        }
      };

      if (activeRebase && mix < 1) blit(from.x, from.y, alpha * (1 - mix));
      if (!activeRebase || mix > 0) {
        const to = activeRebase
          ? parallaxDustPosition(basePosition, layer, camera, activeRebase.to, width, height)
          : from;
        blit(to.x, to.y, activeRebase ? alpha * mix : alpha);
      }
    }
    ctx.restore();
  }
}

/* Node-type base colours. With directory grouping on, nodes take their group's
   palette colour instead; this map remains the fallback for ungrouped graphs. */
const NODE_TYPE_COLORS = {
  target: '#45e3ff', core: '#8d6bff', service: '#4de4a4',
  network: '#5b9dff', connection: '#49c7ff', identity: '#ffc557',
  profile: '#c084fc', access: '#ff9e73', agent: '#ffb37b',
  risk: '#ff6683', credential: '#b39dff', task: '#6ed8ff',
  tag: '#6b7c95', meta: '#52617a', 'group-index': ROOT_INDEX_COLOR,
};

function graphColor(type) {
  return NODE_TYPE_COLORS[type] || '#7d8ba3';
}

class NeuralGraph {
  constructor(canvas, callbacks = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.onSelect = callbacks.onSelect || (() => {});
    this.onHover = callbacks.onHover || (() => {});
    this.nodes = [];
    this.edges = [];
    this.nodeMap = new Map();
    this.groups = [];
    this.groupMap = new Map();
    this.presentation = loadPresentation();
    this.dust = new DustField();
    this.family = new Set();
    this.scale = 1;
    this.pan = { x: 0, y: 0 };
    /* ── 3D camera ────────────────────────────────────────────────────────
       `yaw` orbits around the vertical axis, `pitch` (from display.tilt) tilts
       the plane toward the viewer, `dist` is the eye distance and together with
       `scale` drives the perspective divide. The renderer draws sorted by
       camera-space depth, so nearer nodes occlude farther ones. */
    this.camera = { yaw: -0.38, pitch: DISPLAY_DEFAULTS.tilt, dist: 1650 };
    this.orbitClock = performance.now();
    this.selectedId = null;
    this.hoverId = null;
    this.showLabels = false;
    this.paused = false;
    this.dragging = null;
    this.panning = null;
    this.moved = false;
    this.pointer = { x: 0, y: 0 };
    this.width = 0;
    this.height = 0;
    this.destroyed = false;
    this.startedAt = performance.now();
    this.reducedMotion = window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false;
    this.observer = new ResizeObserver(() => this.resize());
    this.observer.observe(canvas.parentElement);
    this.resize();
    this.boundLoop = this.loop.bind(this);
    this.raf = requestAnimationFrame(this.boundLoop);
    this.bind();
  }

  /* Presentation controls ------------------------------------------------- */

  setPresentation(patch) {
    this.presentation = {
      ...this.presentation,
      ...patch,
      ambience: { ...this.presentation.ambience, ...(patch.ambience || {}) },
      display: { ...this.presentation.display, ...(patch.display || {}) },
    };
    savePresentation(this.presentation);
    if (patch.palette || patch.showGroups !== undefined) this.applyPalette();
    if (patch.ambience) this.dust.reset();
    if (patch.display) {
      if ('tilt' in patch.display) this.camera.pitch = this.presentation.display.tilt;
      if ('depth' in patch.display) {
        // Depth changes the strata, so the volume must be re-fitted to stay in
        // frame instead of drifting off-screen.
        this.assignDepth();
        this.fit();
      }
    }
    if (patch.autoOrbit !== undefined) this.orbitClock = performance.now();
    return this.presentation;
  }

  /* Assign a curated palette colour to every group, then to its members. */
  applyPalette() {
    const { palette, showGroups } = this.presentation;
    const ordered = orderedGroups(this.groups);
    this.groupMap = new Map();
    ordered.forEach((group) => {
      const color = group.color || paletteGroupColor(ordered, group, palette);
      this.groupMap.set(group.id, { ...group, color });
    });

    this.nodes.forEach((node) => {
      if (node.type === 'group-index') {
        node.color = ROOT_INDEX_COLOR;
        return;
      }
      if (!showGroups) {
        node.color = graphColor(node.type);
        return;
      }
      const group = this.groupMap.get(node.group);
      if (group) {
        node.color = group.color;
      } else if (node.type === 'core') {
        node.color = '#8d6bff';
      } else {
        node.color = OTHER_COLOR;
      }
    });
  }

  /* Family = the hovered/selected node, its group and its direct neighbours.
     Everything else falls softly out of focus, like the reference. */
  computeFamily() {
    const focusId = this.hoverId || this.selectedId;
    const family = new Set();
    if (!focusId) {
      this.family = family;
      return family;
    }
    family.add(focusId);
    const focus = this.nodeMap.get(focusId);
    if (focus?.group) {
      this.nodes.forEach((node) => {
        if (node.group === focus.group && node.type !== 'target') family.add(node.id);
      });
    }
    this.edges.forEach((edge) => {
      if (edge.source === focusId) family.add(edge.target);
      if (edge.target === focusId) family.add(edge.source);
    });
    this.family = family;
    return family;
  }

  lensGroup() {
    const id = this.presentation.lens;
    return id ? this.groupMap.get(id) : null;
  }

  bind() {
    const canvas = this.canvas;
    canvas.addEventListener('pointerdown', (event) => this.pointerDown(event));
    canvas.addEventListener('pointermove', (event) => this.pointerMove(event));
    canvas.addEventListener('pointerup', (event) => this.pointerUp(event));
    canvas.addEventListener('pointerleave', () => {
      this.hoverId = null;
      this.onHover(null, 0, 0);
    });
    canvas.addEventListener('wheel', (event) => this.wheel(event), { passive: false });
    canvas.addEventListener('dblclick', () => this.fit());
  }

  destroy() {
    this.destroyed = true;
    cancelAnimationFrame(this.raf);
    this.observer.disconnect();
    this.canvas.replaceWith(this.canvas.cloneNode(false));
  }

  resize() {
    const rect = this.canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    this.width = Math.max(240, rect.width || 600);
    this.height = Math.max(240, rect.height || 480);
    this.canvas.width = Math.floor(this.width * dpr);
    this.canvas.height = Math.floor(this.height * dpr);
    this.canvas.style.width = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  radius(node) {
    const base = {
      target: 25, core: 28, service: 9, network: 13, identity: 12,
      profile: 12, access: 10, agent: 10, risk: 11, credential: 11,
      task: 10, tag: 7, meta: 6,
    }[node.type] || 8;
    const scale = this.presentation.display.nodeSize / 4;
    if (node.type === 'group-index') {
      // Index nodes outscale ordinary nodes, like a vault root/group index.
      const targets = (this.nodes || []).filter((item) => item.type === 'target');
      const ordinaryMax = targets.length
        ? Math.max(...targets.map((item) => item.r || 25))
        : 25;
      return Math.max(20, ordinaryMax * 1.06);
    }
    return (base + Math.min(5, Number(node.weight || 1) * 1.6)) * scale;
  }

  applyGroupRadii() {
    const targets = this.nodes.filter((node) => node.type === 'target');
    const ordinaryMax = targets.length
      ? Math.max(...targets.map((node) => this.radius(node)))
      : 25;
    this.nodes.forEach((node) => {
      if (node.type === 'group-index') node.r = Math.max(20, ordinaryMax * 1.06);
    });
  }

  /* Folders scale with the palette: index nodes always outrank ordinary nodes
     so the hierarchy stays readable at any zoom level. */
  setData(data, options = {}) {
    this.resize();
    const layoutToken = (this.layoutToken || 0) + 1;
    this.layoutToken = layoutToken;
    const oldSelection = this.selectedId;
    const previous = new Map(this.nodes.map((node) => [node.id, node]));
    const preserve = options.preserve !== false && this.nodes.length > 0;
    const indexNodes = this.buildGroupIndexes(data);

    this.nodes = [...indexNodes, ...(data.nodes || [])].map((node, index) => {
      const existing = previous.get(node.id);
      return {
        ...node,
        x: existing?.x ?? 0,
        y: existing?.y ?? 0,
        vx: 0,
        vy: 0,
        r: this.radius(node),
        index,
        fresh: !existing,
        bornAt: existing ? (existing.bornAt || 0) : performance.now(),
      };
    });
    this.nodeMap = new Map(this.nodes.map((node) => [node.id, node]));
    /* Re-apply "just changed" marks: a refresh rebuilds the node objects, so the
       timestamp the websocket handler recorded must be stamped onto the new
       ones or the pulse disappears on the very frame the data arrives. */
    const pulseNow = performance.now();
    state.graphPulse.forEach((stamp, agentId) => {
      if (pulseNow - stamp > HOT_PULSE_MS * 3) {
        state.graphPulse.delete(agentId);
        return;
      }
      const changed = this.nodeMap.get(`target:${agentId}`);
      if (changed) changed.hot = stamp;
    });
    this.applyGroupRadii();
    const indexEdges = data.__indexEdges || [];
    this.edges = [...(data.edges || []), ...indexEdges].map((edge, index) => ({
      ...edge,
      a: this.nodeMap.get(edge.source),
      b: this.nodeMap.get(edge.target),
      curve: ((index % 5) - 2) * 0.9,
      phase: (index * 0.37) % 1,
    })).filter((edge) => edge.a && edge.b);
    this.applyPalette();
    if (preserve) {
      this.placeNewNodes();
      this.assignDepth();
    } else {
      this.layout();
      /* Depth strata depend on the group ordering, which is only final once the
         layout has placed every node. */
      this.assignDepth();
      this.fit();
      requestAnimationFrame(() => {
        if (this.destroyed || this.layoutToken !== layoutToken) return;
        this.resize();
        this.layout();
        this.assignDepth();
        this.fit();
      });
    }
    this.selectedId = oldSelection && this.nodeMap.has(oldSelection)
      ? oldSelection
      : null;
  }

  /* Folder-aware indexes ---------------------------------------------------
     Each directory group gets an index node labelled from its hierarchy —
     the equivalent of turning repeated `index.md` files into recognisable
     directory labels. Index nodes are larger, always labelled, and linked to
     every member so the group reads as one family. */
  buildGroupIndexes(data) {
    const groups = Array.isArray(data?.groups) ? data.groups : [];
    this.groups = groups;
    const members = new Map();
    (data?.nodes || []).forEach((node) => {
      if (node.type !== 'target' || !node.group) return;
      const list = members.get(node.group) || [];
      list.push(node.id);
      members.set(node.group, list);
    });

    const indexNodes = groups.map((group) => {
      const id = groupIndexId(group);
      return {
        id,
        label: groupIndexLabel(group),
        type: 'group-index',
        weight: 3.2,
        group: group.id,
        groupPath: group.path,
        memberCount: (members.get(group.id) || []).length,
        detail: {
          Group: groupDisplayLabel(group) || group.id,
          Path: group.path || group.id,
          Platforms: group.platform || 'unknown',
          Members: (members.get(group.id) || []).length,
        },
        meta: { group: group.id, kind: 'index' },
      };
    });

    // Index → member edges give the index a real structural role (sibling
    // links), rather than floating as decoration.
    const indexEdges = [];
    groups.forEach((group) => {
      (members.get(group.id) || []).forEach((memberId) => {
        indexEdges.push({
          id: `${groupIndexId(group)}->${memberId}:index`,
          source: groupIndexId(group),
          target: memberId,
          type: 'index',
          label: '',
          weight: 0.4,
        });
      });
    });
    data.__indexEdges = indexEdges;
    return indexNodes;
  }

  placeNewNodes() {
    const fresh = this.nodes.filter((node) => node.fresh);
    if (!fresh.length) return;
    const targets = this.nodes.filter((node) => node.type === 'target');
    const freshTargets = fresh.filter((node) => node.type === 'target');
    const center = targets.length
      ? {
        x: targets.reduce((sum, node) => sum + node.x, 0) / targets.length,
        y: targets.reduce((sum, node) => sum + node.y, 0) / targets.length,
      }
      : { x: 0, y: 0 };
    const orbitRadius = Math.max(180, Math.min(this.width, this.height) * 0.34);

    freshTargets.forEach((node, index) => {
      const angle = (Math.PI * 2 * index) / Math.max(1, freshTargets.length)
        + Math.PI * 0.25;
      node.x = center.x + Math.cos(angle) * orbitRadius;
      node.y = center.y + Math.sin(angle) * orbitRadius;
    });

    fresh.filter((node) => node.type !== 'target').forEach((node) => {
      let parent = node.parent ? this.nodeMap.get(node.parent) : null;
      if (!parent) {
        const edge = this.edges.find((item) => item.a === node || item.b === node);
        parent = edge ? (edge.a === node ? edge.b : edge.a) : null;
      }
      if (!parent || parent === node) {
        parent = targets[0] || this.nodes.find((item) => item.type === 'target');
      }
      if (!parent) {
        node.x = center.x;
        node.y = center.y;
        return;
      }
      const siblings = this.nodes.filter((other) => {
        if (other.type !== node.type) return false;
        if (node.type !== 'service') return false;
        const edge = this.edges.find((item) => item.a === other || item.b === other);
        const otherParent = other.parent
          || (edge ? (edge.a === other ? edge.b?.id : edge.a?.id) : '');
        return otherParent === parent.id;
      });
      const ordinal = Math.max(0, siblings.indexOf(node));
      const ringSize = node.type === 'service' ? 8 : 6;
      const ring = Math.floor(ordinal / ringSize);
      const slot = ordinal % ringSize;
      const slots = Math.min(ringSize, siblings.length - ring * ringSize);
      const inward = Math.hypot(parent.x, parent.y) > 1
        ? Math.atan2(-parent.y, -parent.x)
        : -Math.PI / 2;
      const angle = inward
        + (slot - (slots - 1) / 2) * (node.type === 'service' ? 0.54 : 0.72);
      const distance = parent.r + (node.type === 'service' ? 48 : 62)
        + ring * (node.type === 'service' ? 34 : 40);
      node.x = parent.x + Math.cos(angle) * distance;
      node.y = parent.y + Math.sin(angle) * distance;
    });
    this.nodes.forEach((node) => { node.fresh = false; });
  }

  layout() {
    const realTargets = this.nodes.filter((node) => node.type === 'target');
    const core = this.nodes.find((node) => node.type === 'core');
    const radius = Math.min(this.width, this.height) * (realTargets.length > 1 ? 0.34 : 0.2);
    if (core) { core.x = 0; core.y = 0; }
    realTargets.forEach((node, index) => {
      const angle = (Math.PI * 2 * index) / Math.max(1, realTargets.length) - Math.PI / 2;
      node.x = Math.cos(angle) * radius;
      node.y = Math.sin(angle) * radius;
    });
    if (!realTargets.length) {
      const center = this.nodes.find((node) => node.type === 'target') || this.nodes[0];
      if (center) { center.x = 0; center.y = 0; }
    }
    this.nodes.filter((node) => !['target', 'core'].includes(node.type)).forEach((node, index) => {
      const parents = this.edges.filter((edge) => edge.b === node || edge.a === node)
        .map((edge) => edge.b === node ? edge.a : edge.b)
        .filter((parent) => parent && parent.type !== 'meta');
      const parent = parents[0] || realTargets[index % Math.max(1, realTargets.length)] || core;
      const angle = (Math.PI * 2 * index) / Math.max(1, this.nodes.length) + (node.index % 7) * 0.13;
      const distance = 70 + (node.index % 8) * 10;
      node.x = (parent?.x || 0) + Math.cos(angle) * distance;
      node.y = (parent?.y || 0) + Math.sin(angle) * distance;
    });
  }

  /* ── 3D projection ─────────────────────────────────────────────────────
     World space: x right, y down (canvas convention), z toward the viewer.
     The camera rotates the world by yaw (around the vertical axis) then pitch
     (tilt toward the viewer), and divides by depth for perspective. Because
     `dist` is folded into the scale, a node at z = 0 renders at exactly
     `this.scale`, so zoom behaviour stays identical to the 2D renderer. */

  project(x, y, z = 0) {
    const cosY = Math.cos(this.camera.yaw);
    const sinY = Math.sin(this.camera.yaw);
    const cosP = Math.cos(this.camera.pitch);
    const sinP = Math.sin(this.camera.pitch);

    const x1 = x * cosY + z * sinY;
    const z1 = -x * sinY + z * cosY;
    const y1 = y * cosP - z1 * sinP;
    const z2 = y * sinP + z1 * cosP;

    const dist = this.camera.dist;
    const depth = dist + z2;
    // Anything at or behind the eye plane is pushed to a tiny scale instead of
    // drawing mirrored geometry.
    const perspective = depth > 40 ? dist / depth : dist / 40;
    const scale = this.scale * perspective;

    return {
      x: this.width / 2 + this.pan.x + x1 * scale,
      y: this.height / 2 + this.pan.y + y1 * scale,
      scale,
      z2,
      depth,
      visible: depth > 40,
    };
  }

  /* Inverse of project() for a fixed world z (used by dragging and by picking
     under the cursor). z2 depends on x and y, so it is solved by two passes —
     the second pass is a refinement, not a loop. */
  unproject(sx, sy, z = 0, z2Guess = 0) {
    let z2 = z2Guess;
    let x = 0;
    let y = 0;
    const dist = this.camera.dist;
    for (let pass = 0; pass < 2; pass += 1) {
      const depth = Math.max(40, dist + z2);
      const scale = this.scale * (dist / depth);
      const ax = (sx - this.width / 2 - this.pan.x) / (scale || 1);
      const ay = (sy - this.height / 2 - this.pan.y) / (scale || 1);

      const cosY = Math.cos(this.camera.yaw);
      const sinY = Math.sin(this.camera.yaw);
      const cosP = Math.cos(this.camera.pitch);
      const sinP = Math.sin(this.camera.pitch);

      // Un-rotate the vertical tilt.
      y = ay * cosP + z2 * sinP;
      const z1 = -ay * sinP + z2 * cosP;
      // Un-rotate the yaw.
      x = ax * cosY - z1 * sinY;
      const zWorld = ax * sinY + z1 * cosY;
      z2 = y * sinP + zWorld * cosP;
      void z;
    }
    return { x, y };
  }

  /* Assign a depth plane to every node.

     Depth is semantic, not decorative: each directory group occupies its own
     stratum, ordered the same way the palette is, so tier-0 sits nearest the
     viewer and the long tail recedes. Attribute nodes hug their parent with a
     small deterministic offset so a cluster reads as a cloud rather than a
     decal. */
  assignDepth() {
    const spread = this.presentation.display.depth;
    const groups = orderedGroups(this.groups);
    const strata = new Map();
    groups.forEach((group, index) => {
      const centred = index - (groups.length - 1) / 2;
      strata.set(group.id, centred * 96 * spread);
    });

    this.nodes.forEach((node) => {
      if (node.type === 'core') {
        node.z = 0;
        return;
      }
      if (node.type === 'group-index') {
        node.z = (strata.get(node.group) || 0) * 0.72;
        return;
      }
      if (node.type === 'target') {
        node.z = strata.get(node.group) || 0;
        return;
      }
      // Attributes: orbit their parent's plane slightly out of it.
      const parent = (node.type === 'service' && node.parent)
        ? this.nodeMap.get(node.parent)
        : null;
      const base = parent ? parent.z : (strata.get(node.group) || 0);
      const jitter = (((node.index * 37) % 11) - 5) * 7 * spread;
      node.z = base + jitter;
    });
  }

  fit() {
    if (!this.nodes.length) return;
    // Fit on the projected extent, so a tilted volume still lands in frame.
    this.scale = 1;
    this.pan = { x: 0, y: 0 };
    const points = this.nodes.map((node) => this.project(node.x, node.y, node.z || 0));
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    points.forEach((point) => {
      minX = Math.min(minX, point.x);
      minY = Math.min(minY, point.y);
      maxX = Math.max(maxX, point.x);
      maxY = Math.max(maxY, point.y);
    });
    const pad = 78;
    const scaleX = (this.width - pad * 2) / Math.max(1, maxX - minX);
    const scaleY = (this.height - pad * 2) / Math.max(1, maxY - minY);
    const fitted = Math.max(0.22, Math.min(2.4, Math.min(scaleX, scaleY)));
    const zoom = fitted / (this.scale || 1);
    this.scale = fitted;
    this.pan.x = -(minX + maxX) / 2 + this.width / 2;
    this.pan.y = -(minY + maxY) / 2 + this.height / 2;
    void zoom;
  }

  zoomBy(factor) {
    this.scale = Math.max(0.18, Math.min(4.5, this.scale * factor));
  }

  /* Rotate the camera. Called by drag and by the automatic orbit. */
  orbit(deltaYaw, deltaPitch) {
    this.camera.yaw += deltaYaw;
    this.camera.pitch = Math.max(-1.15, Math.min(1.15,
      this.camera.pitch + deltaPitch));
    this.presentation.display.tilt = this.camera.pitch;
  }

  resetView() {
    this.camera.yaw = -0.38;
    this.camera.pitch = DISPLAY_DEFAULTS.tilt;
    this.presentation.display.tilt = DISPLAY_DEFAULTS.tilt;
    this.fit();
  }

  togglePause() {
    this.paused = !this.paused;
    return this.paused;
  }

  toggleLabels() {
    this.showLabels = !this.showLabels;
    return this.showLabels;
  }

  select(id) {
    this.selectedId = id;
  }

  pointerDown(event) {
    const rect = this.canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const node = this.pick(x, y);
    this.moved = false;
    if (node) {
      this.dragging = {
        node,
        plane: node.z || 0,
        offsetX: node.x - this.unproject(x, y, node.z || 0).x,
        offsetY: node.y - this.unproject(x, y, node.z || 0).y,
      };
      this.select(node.id);
      this.onSelect(node);
    } else {
      // Empty space drags the camera: orbit in 3D, pan with Shift held.
      this.panning = {
        x, y, panX: this.pan.x, panY: this.pan.y,
        yaw: this.camera.yaw, pitch: this.camera.pitch,
        panMode: !!event.shiftKey,
      };
    }
    this.canvas.setPointerCapture(event.pointerId);
    this.canvas.classList.add('dragging');
  }

  pointerMove(event) {
    const rect = this.canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    this.pointer = { x, y };
    const node = this.pick(x, y);
    if (this.dragging) {
      const world = this.unproject(x, y, this.dragging.plane);
      this.dragging.node.x = world.x + this.dragging.offsetX;
      this.dragging.node.y = world.y + this.dragging.offsetY;
      this.dragging.node.vx = 0;
      this.dragging.node.vy = 0;
      this.moved = true;
      this.onHover(this.dragging.node, x, y);
      return;
    }
    if (this.panning) {
      if (this.panning.panMode) {
        this.pan.x = this.panning.panX + (x - this.panning.x);
        this.pan.y = this.panning.panY + (y - this.panning.y);
      } else {
        this.orbit((x - this.panning.x) * 0.0062,
                   -(y - this.panning.y) * 0.0052);
      }
      this.moved = true;
      return;
    }
    const hover = node ? node.id : null;
    if (hover !== this.hoverId) {
      this.hoverId = hover;
      this.onHover(node, x, y);
    } else if (node) {
      this.onHover(node, x, y);
    }
    this.canvas.style.cursor = node ? 'pointer' : 'grab';
  }

  pointerUp(event) {
    const rect = this.canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    if (this.dragging) {
      if (!this.moved) {
        this.select(this.dragging.node.id);
        this.onSelect(this.dragging.node);
      }
      this.dragging = null;
    } else if (this.panning && !this.moved) {
      this.onSelect(null);
      this.selectedId = null;
    }
    this.panning = null;
    this.canvas.classList.remove('dragging');
    try { this.canvas.releasePointerCapture(event.pointerId); } catch (_) {}
    const node = this.pick(x, y);
    this.canvas.style.cursor = node ? 'pointer' : 'grab';
  }

  wheel(event) {
    event.preventDefault();
    const rect = this.canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    // Zoom toward the cursor: adjust scale, then shift the pan so the world
    // point under the pointer stays under the pointer.
    const anchor = this.unproject(x, y, 0);
    const factor = Math.exp(-event.deltaY * 0.0011);
    this.scale = Math.max(0.18, Math.min(4.5, this.scale * factor));
    const after = this.project(anchor.x, anchor.y, 0);
    this.pan.x += x - after.x;
    this.pan.y += y - after.y;
  }

  pick(x, y) {
    let best = null;
    let bestDistance = Infinity;
    this.nodes.forEach((node) => {
      const point = node._p || this.project(node.x, node.y, node.z || 0);
      if (!point.visible) return;
      const distance = Math.hypot(point.x - x, point.y - y);
      const radius = Math.max(12, node.r * point.scale + 6);
      // Prefer the nearer node when two overlap on screen.
      const bias = distance / Math.max(1, point.scale);
      if (distance <= radius && bias < bestDistance) {
        best = node;
        bestDistance = bias;
      }
    });
    return best;
  }

  loop(now) {
    if (this.destroyed) return;
    this.draw(now || performance.now());
    this.raf = requestAnimationFrame(this.boundLoop);
  }

  draw(now) {
    const ctx = this.ctx;
    const width = this.width;
    const height = this.height;
    const ambience = this.presentation.ambience;
    const display = this.presentation.display;

    ctx.clearRect(0, 0, width, height);

    /* 0. Auto-orbit: advance yaw from elapsed time, never from frame count, so
       a slow machine orbits at the same speed as a fast one. `dt` is clamped to
       a single frame budget because a backgrounded tab resumes with an enormous
       gap, which would otherwise whip the camera around on the first frame. */
    const rawDt = now - (this.orbitClock || now);
    const dt = Math.max(0, Math.min(64, rawDt));
    this.orbitClock = now;
    if (!this.paused && this.presentation.autoOrbit && !this.reducedMotion) {
      this.orbit(dt * 0.0001 * display.orbitSpeed * 6, 0);
    }
    this.camera.pitch = display.tilt;

    /* 1. Ambient backdrop — the "living" layer, drawn behind everything. */
    if (!this.paused) this.dust.advance(now, ambience);
    const camera = { x: this.pan.x, y: this.pan.y, scale: this.scale };
    this.dust.draw(ctx, 'background', now, ambience, camera, width, height);

    /* 2. Vignette + depth wash. */
    this.drawVignette(ctx, width, height, ambience);

    /* 3. Project once per frame, then draw strict back-to-front. A single pass
       over the projected positions keeps occlusion correct without per-node
       matrix work in the hot path. */
    this.nodes.forEach((node) => {
      node._p = this.project(node.x, node.y, node.z || 0);
      node._p.r = node.r * node._p.scale;
    });

    const family = this.computeFamily();
    const dim = (node) => (family.size && !family.has(node.id) ? 0.28 : 1);

    /* 4. Group contours are volume hulls: they sit under their own stratum. */
    if (this.presentation.showGroups) this.drawGroupContours(ctx, dim);

    /* 5. Edges, then nodes, both sorted far to near. */
    this.drawEdges(ctx, now, dim, family);

    const ordered = [...this.nodes].sort((a, b) => {
      // Group indexes first within their stratum, then by camera depth.
      const depthDelta = (b._p ? b._p.depth : 0) - (a._p ? a._p.depth : 0);
      if (Math.abs(depthDelta) > 0.5) return depthDelta;
      const aIdx = a.type === 'group-index' ? 0 : 1;
      const bIdx = b.type === 'group-index' ? 0 : 1;
      return aIdx - bIdx;
    });
    ordered.forEach((node) => this.drawNode(node, ctx, dim(node)));

    this.drawLabels(ctx, family);

    /* 6. Foreground dust — the close layer, over the graph for depth. */
    this.dust.draw(ctx, 'foreground', now, ambience, camera, width, height);

    /* 7. Lens readout. */
    const lens = this.lensGroup();
    if (lens) this.drawLensBadge(ctx, lens, width, height);

    /* 8. Camera readout while orbiting. */
    if (this.panning && !this.panning.panMode) {
      this.drawOrbitHint(ctx, width, height);
    }
  }

  drawOrbitHint(ctx, width, height) {
    ctx.save();
    ctx.font = '10px "Cascadia Code", monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    const text = `orbit  ${(this.camera.yaw * 180 / Math.PI).toFixed(0)}°  ·  `
      + `tilt ${(this.camera.pitch * 180 / Math.PI).toFixed(0)}°`;
    const w = ctx.measureText(text).width + 16;
    ctx.fillStyle = 'rgba(5,10,20,.82)';
    ctx.beginPath();
    ctx.roundRect(width - w - 14, height - 34, w, 22, 6);
    ctx.fill();
    ctx.fillStyle = 'rgba(150,200,235,.9)';
    ctx.fillText(text, width - 22, height - 23);
    ctx.restore();
  }


  drawVignette(ctx, width, height, ambience) {
    const glow = ctx.createRadialGradient(
      width * 0.5, height * 0.42, 0,
      width * 0.5, height * 0.42, Math.max(width, height) * 0.72,
    );
    glow.addColorStop(0, `rgba(26,52,92,${0.20 * ambience.brightness})`);
    glow.addColorStop(0.55, `rgba(10,18,32,${0.08 * ambience.brightness})`);
    glow.addColorStop(1, 'rgba(4,7,13,0)');
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, width, height);

    if (ambience.vignette <= 0) return;
    const outer = ctx.createRadialGradient(
      width * 0.5, height * 0.5, Math.min(width, height) * 0.28,
      width * 0.5, height * 0.5, Math.max(width, height) * 0.78,
    );
    outer.addColorStop(0, 'rgba(0,0,0,0)');
    outer.addColorStop(1, `rgba(0,0,0,${clamp(ambience.vignette, 0, 1) * 0.85})`);
    ctx.fillStyle = outer;
    ctx.fillRect(0, 0, width, height);
  }

  /* Group hulls in 3D: the contour is projected from the members' own depth
     planes, so a tilted cluster reads as a volume rather than a flat bubble.
     Only the near half of the hull is stroked brightly; the far edge fades,
     which is what sells the perspective. */
  drawGroupContours(ctx, dim) {
    const lens = this.lensGroup();
    const lensOpacity = this.presentation.display.lensOpacity;
    orderedGroups(this.groups).forEach((group) => {
      const members = this.nodes.filter((node) => (
        node.group === group.id && (node.type === 'target' || node.type === 'group-index')
      ));
      if (!members.length) return;
      const isLens = lens && lens.id === group.id;
      if (lens && !isLens) return;

      const points = members.map((node) => node._p || this.project(node.x, node.y, node.z || 0));
      let cx = 0;
      let cy = 0;
      points.forEach((point) => { cx += point.x; cy += point.y; });
      cx /= points.length;
      cy /= points.length;

      const avgScale = points.reduce((acc, point) => acc + point.scale, 0) / points.length;
      const spread = members.reduce((acc, node, index) => {
        const point = points[index];
        return Math.max(acc, Math.hypot(point.x - cx, point.y - cy) + node.r * point.scale);
      }, 0);
      const radius = Math.max(46, spread * (isLens
        ? this.presentation.display.lensRadius : 1.18));
      const color = this.groupMap.get(group.id)?.color || OTHER_COLOR;
      const strength = (isLens ? lensOpacity * 2.4 : 0.1) * clamp(avgScale * 1.2, 0.4, 1.6);
      const memberActive = !dim || dim(members[0]) > 0.5;

      // Volume: an ellipse compressed by the camera tilt, with a soft gradient.
      const tiltSquash = Math.max(0.16, Math.abs(Math.cos(this.camera.pitch)));
      const hull = ctx.createRadialGradient(cx, cy, radius * 0.15, cx, cy, radius);
      hull.addColorStop(0, hexToRgba(color, strength * 0.34));
      hull.addColorStop(0.7, hexToRgba(color, strength * 0.15));
      hull.addColorStop(1, hexToRgba(color, 0));

      ctx.save();
      if (!memberActive) ctx.globalAlpha = 0.4;
      ctx.beginPath();
      const steps = 84;
      for (let step = 0; step <= steps; step += 1) {
        const angle = (step / steps) * Math.PI * 2;
        let lobe = 0;
        members.forEach((node, index) => {
          const point = points[index];
          const nodeAngle = Math.atan2(point.y - cy, point.x - cx);
          let delta = Math.abs(angle - nodeAngle);
          if (delta > Math.PI) delta = Math.PI * 2 - delta;
          lobe = Math.max(lobe, Math.cos(Math.min(Math.PI / 2, delta * 2.4)));
        });
        const r = radius * (0.82 + 0.18 * lobe);
        const x = cx + Math.cos(angle) * r;
        // Tilt compresses the vertical axis and lifts the back of the hull.
        const y = cy + Math.sin(angle) * r * (0.55 + 0.45 * tiltSquash);
        if (step === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.closePath();
      ctx.fillStyle = hull;
      ctx.fill();
      ctx.setLineDash(isLens ? [6, 6] : [2, 10]);
      ctx.strokeStyle = hexToRgba(color, isLens ? 0.6 : 0.16);
      ctx.lineWidth = isLens ? 1.3 : 0.7;
      ctx.stroke();
      ctx.restore();
    });
  }

  drawEdges(ctx, now, dim, family) {
    const thickness = this.presentation.display.linkThickness;
    // Depth-sort the links themselves, so a path behind a node is occluded.
    const ordered = this.edges
      .filter((edge) => edge.type !== 'index')
      .sort((a, b) => ((b.a._p?.depth || 0) + (b.b._p?.depth || 0))
        - ((a.a._p?.depth || 0) + (a.b._p?.depth || 0)));

    ordered.forEach((edge) => {
      if (!edge.a._p || !edge.b._p) return;
      if (!edge.a._p.visible || !edge.b._p.visible) return;
      const focus = this.selectedId === edge.source || this.selectedId === edge.target;
      const hover = this.hoverId === edge.source || this.hoverId === edge.target;
      const inFamily = family.size && (family.has(edge.source) && family.has(edge.target));
      const fade = family.size && !inFamily ? 0.35 : 1;

      // Perspective: a link that spans depth fades toward its far end.
      const depthScale = clamp(
        ((edge.a._p.scale + edge.b._p.scale) / 2) / Math.max(0.0001, this.scale),
        0.45, 1.7,
      );
      const alpha = (focus ? 0.62 : hover ? 0.45 : 0.12
        + Math.min(0.14, Number(edge.weight || 1) * 0.04)) * fade * depthScale;
      const color = focus ? '69,227,255' : hover ? '141,107,255' : '92,132,190';
      ctx.strokeStyle = `rgba(${color},${clamp(alpha, 0, 0.9)})`;
      ctx.lineWidth = (focus ? 1.35 : 0.65) * thickness * clamp(depthScale, 0.5, 1.6);

      const ax = edge.a._p.x;
      const ay = edge.a._p.y;
      const bx = edge.b._p.x;
      const by = edge.b._p.y;
      const mx = (ax + bx) / 2;
      const my = (ay + by) / 2;
      const dx = bx - ax;
      const dy = by - ay;
      const length = Math.hypot(dx, dy) || 1;
      const curve = Math.min(32, length * 0.12) * edge.curve;
      const cx = mx - (dy / length) * curve;
      const cy = my + (dx / length) * curve;
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.quadraticCurveTo(cx, cy, bx, by);
      ctx.stroke();

      if (!this.paused && this.edges.length < 360) {
        const t = ((now * 0.00006 + edge.phase) % 1);
        const qx = (1 - t) * (1 - t) * ax + 2 * (1 - t) * t * cx + t * t * bx;
        const qy = (1 - t) * (1 - t) * ay + 2 * (1 - t) * t * cy + t * t * by;
        ctx.fillStyle = `rgba(118,216,255,${(focus ? 0.85 : 0.28) * fade})`;
        ctx.beginPath();
        ctx.arc(qx, qy, focus ? 1.7 : 1.05, 0, Math.PI * 2);
        ctx.fill();
      }
    });
  }

  drawLensBadge(ctx, lens, width, height) {
    const text = `lens · ${groupIndexLabel(lens)}`;
    ctx.save();
    ctx.font = '11px "Cascadia Code", monospace';
    const padding = 10;
    const w = Math.min(width - 32, ctx.measureText(text).width + padding * 2);
    const x = 14;
    const y = height - 34;
    ctx.beginPath();
    ctx.roundRect(x, y, w, 22, 6);
    ctx.fillStyle = 'rgba(5,10,20,.82)';
    ctx.fill();
    ctx.strokeStyle = hexToRgba(lens.color || OTHER_COLOR, 0.5);
    ctx.lineWidth = 0.9;
    ctx.stroke();
    ctx.fillStyle = hexToRgba(lens.color || OTHER_COLOR, 0.95);
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, x + padding, y + 11.5);
    ctx.restore();
  }

  drawLabels(ctx, family = new Set()) {
    const priority = (node) => {
      if (node.id === this.selectedId || node.id === this.hoverId) return 0;
      if (node.type === 'group-index') return 0;       // folder indexes are structural
      if (node.type === 'target' || node.type === 'core') return 1;
      return {
        connection: 2, service: 3, profile: 4, access: 4,
        risk: 4, identity: 5, credential: 6, task: 6,
        agent: 7, tag: 8, meta: 9, network: 5,
      }[node.type] ?? 10;
    };
    const textFade = this.presentation.display.textFade;
    const candidates = this.nodes
      .filter((node) => this.showLabels || priority(node) <= 3)
      .sort((a, b) => priority(a) - priority(b) || a.index - b.index);
    const boxes = [];
    const overlaps = (box) => boxes.some((used) => (
      box.x < used.x + used.w + 5 &&
      box.x + box.w + 5 > used.x &&
      box.y < used.y + used.h + 3 &&
      box.y + box.h + 3 > used.y
    ));
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    candidates.forEach((node) => {
      if (this.showLabels === false && priority(node) > 3) return;
      const p = node._p || this.project(node.x, node.y, node.z || 0);
      if (!p.visible) return;
      const isIndex = node.type === 'group-index';
      const isPriority = priority(node) <= 1;
      const faded = family.size && !family.has(node.id);
      const label = String(node.label || '');
      const limit = isIndex ? 52 : 40;
      const text = label.length > limit ? label.slice(0, limit - 1) + '...' : label;
      // Font and box scale with perspective, so a far node's label recedes too.
      const depthRatio = clamp(p.scale / Math.max(0.0001, this.scale), 0.55, 1.5);
      const baseFont = isIndex
        ? Math.max(9.5, Math.min(13, 11.5 / Math.max(0.7, this.scale)))
        : Math.max(8.5, Math.min(12, 10.5 / Math.max(0.7, this.scale)));
      const fontPx = clamp(baseFont * depthRatio, 7.5, 15);
      ctx.font = `${isIndex ? '600 ' : ''}${fontPx}px "Cascadia Code", monospace`;
      const width = Math.min(isIndex ? 260 : 220, ctx.measureText(text).width + 12);
      const height = fontPx + 7;
      const gap = isIndex ? 9 : 6;
      const nodeScreenRadius = node.r * p.scale;
      const positions = [
        { x: p.x - width / 2, y: p.y + nodeScreenRadius + gap },
        { x: p.x - width / 2, y: p.y - nodeScreenRadius - gap - height },
        { x: p.x + nodeScreenRadius + gap, y: p.y - height / 2 },
        { x: p.x - nodeScreenRadius - gap - width, y: p.y - height / 2 },
      ];
      let box = positions.find((position) => !overlaps({
        x: position.x, y: position.y, w: width, h: height,
      }));
      if (!box) {
        if (!isPriority) return;
        box = positions[0];
      }
      const entry = { x: box.x, y: box.y, w: width, h: height };
      boxes.push(entry);
      const accent = node.color || graphColor(node.type);
      /* textFade thins secondary labels at low zoom rather than hiding them
         outright — the reference's "label threshold" behaviour. */
      const fadeFactor = !isIndex && !isPriority
        ? clamp(textFade / 100 * 1.4, 0.25, 1)
        : 1;
      ctx.beginPath();
      ctx.roundRect(entry.x, entry.y, entry.w, entry.h, isIndex ? 6 : 4);
      ctx.save();
      ctx.globalAlpha = (faded ? 0.45 : 1) * fadeFactor
        * clamp(0.55 + depthRatio * 0.5, 0.4, 1);
      ctx.fillStyle = isIndex
        ? hexToRgba('#0b1220', 0.92)
        : isPriority ? 'rgba(5,10,20,.88)' : 'rgba(5,10,20,.68)';
      ctx.fill();
      ctx.strokeStyle = isIndex
        ? hexToRgba(accent, 0.62)
        : isPriority ? 'rgba(73,199,255,.3)' : 'rgba(125,148,180,.16)';
      ctx.lineWidth = isIndex ? 1 : 0.8;
      ctx.stroke();
      ctx.fillStyle = isIndex
        ? hexToRgba(accent, 0.98)
        : isPriority ? 'rgba(229,243,255,.96)' : 'rgba(180,199,221,.84)';
      ctx.fillText(text, entry.x + entry.w / 2, entry.y + entry.h / 2 + 0.5);
      ctx.restore();
    });
  }

  drawNode(node, ctx, dim = 1) {
    const p = node._p || this.project(node.x, node.y, node.z || 0);
    if (!p.visible) return;
    const color = node.color || graphColor(node.type);
    const selected = node.id === this.selectedId;
    const hover = node.id === this.hoverId;
    const isTarget = node.type === 'target';
    const isCore = node.type === 'core';
    const isIndex = node.type === 'group-index';
    const glow = this.presentation.display.glow;
    const glowSize = this.presentation.display.glowSize;

    /* Perspective shading: a node further from the eye is smaller, dimmer and
       cooler. The ratio is computed against the base scale so the effect is
       independent of the zoom level. */
    const depthRatio = p.scale / Math.max(0.0001, this.scale);
    const depthShade = clamp(0.42 + depthRatio * 0.68, 0.32, 1.15);
    const sx = p.x;
    const sy = p.y;
    const r = node.r * p.scale;

    /* Startup bloom: every node fades in on a golden-ratio stagger, so families
       form the way the reference's startup animation does instead of snapping. */
    const age = this.reducedMotion ? 9999 : (performance.now() - (node.bornAt || 0));
    const stagger = isIndex ? 0 : ((node.index * 37) % 320);
    const bloom = clamp((age - stagger) / (isIndex ? 620 : 480), 0, 1);
    const bloomEase = bloom * bloom * (3 - 2 * bloom);

    ctx.save();
    ctx.globalAlpha = clamp(dim * depthShade, 0, 1);
    if (bloomEase < 1) {
      ctx.translate(sx, sy);
      ctx.scale(0.6 + 0.4 * bloomEase, 0.6 + 0.4 * bloomEase);
      ctx.translate(-sx, -sy);
      ctx.globalAlpha = clamp(ctx.globalAlpha * bloomEase, 0, 1);
    }

    if (isTarget || isCore || isIndex) {
      const pulse = 1 + Math.sin(performance.now() * 0.0018 + node.index) * 0.08;
      ctx.beginPath();
      ctx.arc(sx, sy, r * 2.1 * pulse, 0, Math.PI * 2);
      ctx.strokeStyle = hexToRgba(color, isIndex ? 0.24 : 0.15);
      ctx.lineWidth = 1.1 * glowSize;
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(sx, sy, r * 1.5, 0, Math.PI * 2);
      ctx.strokeStyle = hexToRgba(color, isIndex ? 0.34 : 0.22);
      ctx.lineWidth = 1 * glowSize;
      ctx.stroke();

      const services = this.edges
        .filter((edge) => (
          (edge.a === node && edge.b.type === 'service')
          || (edge.b === node && edge.a.type === 'service')
        ))
        .map((edge) => (edge.a === node ? edge.b : edge.a));
      if (services.length) {
        const orbit = Math.max(...services.map((service) => {
          const sp = service._p || this.project(service.x, service.y, service.z || 0);
          return Math.hypot(sp.x - sx, sp.y - sy);
        }));
        // The orbit ring is an ellipse: a circle in the tilted world plane.
        ctx.save();
        ctx.beginPath();
        ctx.setLineDash([2, 7]);
        ctx.ellipse(sx, sy, orbit, orbit * (0.55 + 0.45 * Math.abs(Math.cos(this.camera.pitch))),
          0, 0, Math.PI * 2);
        ctx.strokeStyle = hexToRgba(color, 0.16);
        ctx.lineWidth = 0.8;
        ctx.stroke();
        ctx.restore();
      }
    }

    const gradient = ctx.createRadialGradient(sx, sy, 0,
      sx, sy, r * (2.5 * glowSize));
    gradient.addColorStop(0, hexToRgba(color, (selected || hover ? 0.46 : 0.22) * (glow + 0.55)));
    gradient.addColorStop(1, hexToRgba(color, 0));
    ctx.fillStyle = gradient;
    ctx.beginPath();
    ctx.arc(sx, sy, r * (2.5 * glowSize), 0, Math.PI * 2);
    ctx.fill();

    ctx.beginPath();
    if (isIndex) {
      // Rounded-square index marker: a folder, not another round node.
      ctx.roundRect(sx - r, sy - r, r * 2, r * 2, r * 0.42);
    } else if (node.type === 'service') {
      ctx.moveTo(sx, sy - r);
      ctx.lineTo(sx + r, sy);
      ctx.lineTo(sx, sy + r);
      ctx.lineTo(sx - r, sy);
      ctx.closePath();
    } else if (['meta', 'tag', 'task'].includes(node.type)) {
      ctx.rect(sx - r, sy - r, r * 2, r * 2);
    } else {
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
    }

    /* Lit sphere: a top-left highlight over the base fill. This single gradient
       is what separates a 3D node from a flat disc. */
    const body = ctx.createRadialGradient(
      sx - r * 0.35, sy - r * 0.4, r * 0.1,
      sx, sy, r,
    );
    const baseAlpha = selected || hover ? 0.9
      : isTarget || isCore || isIndex ? 0.78 : 0.55;
    body.addColorStop(0, hexToRgba('#ffffff', 0.24 * baseAlpha + 0.06));
    body.addColorStop(0.42, hexToRgba(color, baseAlpha));
    body.addColorStop(1, hexToRgba(color, baseAlpha * 0.55));
    ctx.fillStyle = body;
    ctx.fill();
    ctx.strokeStyle = hexToRgba(color, selected || hover ? 1 : isIndex ? 0.9 : 0.7);
    ctx.lineWidth = (selected || hover ? 2 : 1) * (isIndex ? 1.4 : 1);
    ctx.stroke();

    if (isIndex) {
      ctx.strokeStyle = hexToRgba('#0b1220', 0.55);
      ctx.lineWidth = 1.2;
      for (let line = -1; line <= 1; line += 1) {
        const y = sy + line * (r * 0.42);
        ctx.beginPath();
        ctx.moveTo(sx - r * 0.46, y);
        ctx.lineTo(sx + r * 0.46, y);
        ctx.stroke();
      }
      if (node.memberCount) {
        ctx.fillStyle = hexToRgba('#0b1220', 0.85);
        ctx.beginPath();
        ctx.arc(sx + r * 0.78, sy - r * 0.78, Math.max(6, r * 0.3), 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = hexToRgba(color, 1);
        ctx.font = `${Math.max(7, r * 0.34)}px "Cascadia Code", monospace`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(String(node.memberCount), sx + r * 0.78, sy - r * 0.78 + 0.5);
      }
    }

    if (selected || hover) {
      ctx.beginPath();
      ctx.arc(sx, sy, r + 5, 0, Math.PI * 2);
      ctx.strokeStyle = hexToRgba(color, 0.7);
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    /* Hot pulse: a scan just produced facts for this target, so it emits three
       expanding rings that decay over 2.4s. The node itself is unchanged — the
       rings only tell the eye where the new data landed. */
    const hotAge = this.reducedMotion ? Infinity : performance.now() - (node.hot || 0);
    if (hotAge >= 0 && hotAge < HOT_PULSE_MS) {
      const phase = hotAge / HOT_PULSE_MS;
      for (let ring = 0; ring < 3; ring += 1) {
        const local = phase - ring * 0.16;
        if (local < 0 || local > 1) continue;
        ctx.beginPath();
        ctx.arc(sx, sy, r + 4 + local * (r * 2.4 + 26), 0, Math.PI * 2);
        ctx.strokeStyle = hexToRgba(color, 0.5 * (1 - local));
        ctx.lineWidth = 1.8 * (1 - local) + 0.3;
        ctx.stroke();
      }
    }
    ctx.restore();
  }
}

function hexToRgba(hex, alpha) {
  const value = hex.replace('#', '');
  const number = parseInt(value.length === 3 ? value.split('').map((c) => c + c).join('') : value, 16);
  const r = (number >> 16) & 255;
  const g = (number >> 8) & 255;
  const b = number & 255;
  return `rgba(${r},${g},${b},${alpha})`;
}

/* ── Tasks ──────────────────────────────────────────────────────────────── */

async function renderTasks() {
  const target = currentTarget();
  if (!target) {
    $('#view-root').innerHTML = `${viewHeader('Task queue', 'Queue shell commands and plugin tasks against enrolled targets.')}<div class="empty-state" style="min-height:420px"><div><strong>No target selected</strong><span>Enroll a target before queuing tasks.</span></div></div>`;
    return;
  }
  if (!state.selectedTarget) state.selectedTarget = target.id;
  $('#view-root').innerHTML = `
    ${viewHeader('Task queue', 'Queue, inspect, and trace operator actions against the selected target.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>`)}
    <div class="task-target-bar">
      <select id="task-target-select" class="input" style="max-width:340px">
        ${state.targets.map((item) => `<option value="${attr(item.id)}" ${item.id === state.selectedTarget ? 'selected' : ''}>${esc(targetName(item))} · ${esc(item.ip || item.id)}</option>`).join('')}
      </select>
      ${statusBadge(target.status)}<span class="muted tiny mono">${esc(target.target_type || target.os_type)}</span>
    </div>
    <div class="task-layout">
      <section class="panel">
        <div class="panel-head"><div><p class="eyebrow">COMMAND LEDGER</p><h3>Recent tasks</h3></div><span id="task-count" class="badge badge-cyan">0</span></div>
        <div class="panel-body" id="task-list"><div class="empty-state"><div><span class="spinner"></span><span>Loading task ledger...</span></div></div></div>
      </section>
      <section class="panel task-composer">
        <div class="panel-head"><div><p class="eyebrow">QUEUE ACTION</p><h3>Send command</h3></div></div>
        <div class="panel-body">
          <form id="task-form">
            <div class="composer-field"><label for="task-command">Command</label><textarea id="task-command" class="input" placeholder="whoami&#10;ipconfig /all" required></textarea></div>
            <div class="composer-field"><label for="task-type">Task type</label><select id="task-type" class="input"><option value="shell">shell</option><option value="plugin">plugin</option><option value="upload">upload</option><option value="download">download</option></select></div>
            <div class="composer-field"><label for="task-priority">Priority</label><select id="task-priority" class="input"><option value="5">normal (5)</option><option value="1">critical (1)</option><option value="3">high (3)</option><option value="7">low (7)</option><option value="10">background (10)</option></select></div>
            <button class="btn btn-primary btn-block" type="submit">${icon('bolt')}<span>Queue task</span></button>
          </form>
          <p class="muted tiny" style="margin:12px 0 0">Tasks execute through the target's beacon or session. Output appears in the ledger when the agent checks in.</p>
        </div>
      </section>
    </div>`;
  $('#task-target-select').addEventListener('change', (event) => {
    state.selectedTarget = event.target.value;
    renderView();
  });
  $('#task-form').addEventListener('submit', queueTask);
  await loadTasks(target.id);
  rootEvents();
}

async function loadTasks(agentId) {
  const list = $('#task-list');
  if (!list) return;
  try {
    const data = await api(`/agents/${encodeURIComponent(agentId)}/tasks?limit=100`);
    const tasks = data.tasks || [];
    const count = $('#task-count');
    if (count) count.textContent = `${tasks.length} task${tasks.length === 1 ? '' : 's'}`;
    list.innerHTML = tasks.length ? tasks.map(taskItem).join('') : `<div class="empty-state"><div><strong>No tasks queued</strong><span>The command ledger is clear for this target.</span></div></div>`;
  } catch (exc) {
    list.innerHTML = `<div class="empty-state"><div><strong>Task ledger unavailable</strong><span>${esc(exc.message || 'The agent API did not respond.')}</span></div></div>`;
  }
}

function taskItem(task) {
  const status = String(task.status || 'pending').toLowerCase();
  const badgeClass = ['pending', 'sent', 'running'].includes(status) ? 'medium' : status === 'done' ? 'low' : status === 'failed' ? 'critical' : 'info';
  return `<div class="task-row">
    <div style="min-width:0">
      <div class="task-command">${esc(task.command || '')}</div>
      <div class="task-sub"><span class="badge badge-${badgeClass}">${esc(status)}</span><span>${esc(task.task_type || 'shell')}</span><span>priority ${esc(task.priority ?? 5)}</span><span>${esc(dateTime(task.created_at))}</span>${task.operator ? `<span>by ${esc(task.operator)}</span>` : ''}</div>
      ${task.output ? `<pre class="task-output">${esc(String(task.output).slice(0, 1200))}</pre>` : ''}
    </div>
    <span class="muted tiny mono">${esc(task.id || '')}</span>
  </div>`;
}

async function queueTask(event) {
  event.preventDefault();
  const target = currentTarget();
  if (!target) return;
  const command = $('#task-command').value.trim();
  if (!command) return;
  if (!isAgentTarget(target)) {
    toast('Scan-only target',
      `${targetName(target)} was discovered by a scan and has no implant, so no command can be queued for it.`,
      'error');
    return;
  }
  const button = event.currentTarget.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    const data = await api(`/agents/${encodeURIComponent(target.id)}/task`, {
      method: 'POST',
      body: JSON.stringify({
        command,
        task_type: $('#task-type').value,
        priority: Number($('#task-priority').value),
      }),
    });
    toast('Task queued', `${targetName(target)} · ${data.task_id || 'pending'}`, 'success');
    $('#task-command').value = '';
    await loadTasks(target.id);
  } catch (exc) {
    toast('Task failed to queue', exc.message || 'Check the agent connection.', 'error');
  } finally {
    button.disabled = false;
  }
}

/* ── Credentials ────────────────────────────────────────────────────────── */

async function loadCredentials() {
  try {
    state.credentials = (await api('/credentials/?limit=500')).credentials || [];
  } catch (exc) {
    state.credentials = [];
    toast('Credential vault unavailable', exc.message || 'The vault did not respond.', 'error');
  }
}

async function renderCredentials() {
  if (!state.credentials) await loadCredentials();
  const credentials = state.credentials || [];
  const counts = {};
  credentials.forEach((cred) => { counts[cred.cred_type || 'unknown'] = (counts[cred.cred_type || 'unknown'] || 0) + 1; });
  const search = state.search.trim().toLowerCase();
  const filtered = credentials.filter((cred) => !search || [cred.username, cred.domain, cred.cred_type, cred.source]
    .filter(Boolean).some((value) => String(value).toLowerCase().includes(search)));
  $('#view-root').innerHTML = `
    ${viewHeader('Credential vault', 'Encrypted access material, provenance, and verification state. Secrets stay masked until explicitly revealed.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh vault</span></button>`)}
    <div class="cred-stats">
      <div class="cred-stat"><strong>${credentials.length}</strong><span>total</span></div>
      ${Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([type, count]) => `<div class="cred-stat"><strong>${count}</strong><span>${esc(type)}</span></div>`).join('')}
    </div>
    <section class="panel">
      <div class="panel-body panel-flush">
        <div style="padding:14px 17px;display:flex;justify-content:space-between;gap:10px;align-items:center">
          <div class="search-box" style="min-width:260px">${icon('search')}<input id="cred-search" type="search" value="${attr(state.search)}" placeholder="Search username, domain, source"><kbd>${filtered.length} shown</kbd></div>
          <span class="muted tiny">AES/Fernet encrypted at rest</span>
        </div>
        ${filtered.length ? `<table class="data-table"><thead><tr><th>Identity</th><th>Type</th><th>Domain</th><th>Source</th><th>Secret</th><th>Verified</th><th>Created</th></tr></thead><tbody>${filtered.map(credRow).join('')}</tbody></table>` : `<div class="empty-state" style="margin:16px"><div><strong>No credentials stored</strong><span>Import loot or add access material through the vault API.</span></div></div>`}
      </div>
    </section>`;
  $('#cred-search')?.addEventListener('input', (event) => { state.search = event.target.value; renderView(); });
  rootEvents();
}

function credRow(cred) {
  const id = cred.id || '';
  const revealed = state.revealedCreds.has(id);
  const secret = cred.secret || '';
  return `<tr>
    <td><div class="cell-title">${esc(cred.username || 'unknown')}</div><div class="cell-sub">${esc(id)}</div></td>
    <td><span class="badge badge-violet">${esc(cred.cred_type || 'unknown')}</span></td>
    <td><span class="muted tiny">${esc(cred.domain || '—')}</span></td>
    <td><span class="tag">${esc(cred.source || 'manual')}</span></td>
    <td><div class="secret-cell"><span class="secret-val">${revealed ? esc(secret) : '••••••••••••'}</span><button class="copy-btn" data-reveal="${attr(id)}" title="${revealed ? 'Hide secret' : 'Reveal secret'}">${icon(revealed ? 'eyeOff' : 'eye')}</button><button class="copy-btn" data-copy-secret="${attr(id)}" title="Copy secret">${icon('copy')}</button></div></td>
    <td>${cred.verified ? '<span class="badge badge-low">verified</span>' : '<span class="badge">unverified</span>'}</td>
    <td><span class="muted tiny">${esc(timeAgo(cred.created_at))}</span></td>
  </tr>`;
}

/* ── Events ─────────────────────────────────────────────────────────────── */

async function renderEvents() {
  if (!state.events) {
    try { state.events = (await api('/dashboard/events?limit=150')).events || []; } catch (_) { state.events = []; }
  }
  const events = state.events.filter((event) => state.eventSeverity === 'all' || String(event.severity).toLowerCase() === state.eventSeverity);
  $('#view-root').innerHTML = `
    ${viewHeader('Event stream', 'A live, append-only operator signal feed. Events stream over the authenticated WebSocket channel.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>`)}
    <section class="panel">
      <div class="panel-body">
        <div class="event-toolbar">
          <div class="filters">${['all', 'success', 'info', 'warning', 'error', 'critical'].map((severity) => `<button class="chip ${state.eventSeverity === severity ? 'active' : ''}" data-severity="${severity}">${severity.toUpperCase()}</button>`).join('')}</div>
          <span class="muted tiny">${events.length} visible signals · newest first</span>
        </div>
        <div class="event-feed">${events.length ? events.map(feedRow).join('') : '<div class="empty-state"><div><strong>No events in this view</strong><span>Change the filter or wait for the next operator signal.</span></div></div>'}</div>
      </div>
    </section>`;
  $$('[data-severity]').forEach((button) => button.addEventListener('click', () => { state.eventSeverity = button.dataset.severity; renderView(); }));
  rootEvents();
}

function feedRow(event) {
  const severity = String(event.severity || 'info').toLowerCase();
  const data = event.data && Object.keys(event.data).length
    ? `<div class="feed-data">${esc(Object.entries(event.data).slice(0, 3).map(([key, value]) => `${key}=${typeof value === 'object' ? JSON.stringify(value) : value}`).join(' · '))}</div>` : '';
  return `<div class="feed-row">
    <span class="feed-time">${esc(dateTime(event.ts))}</span>
    <span class="event-dot ${esc(severity)}" style="margin-top:4px"></span>
    <div class="feed-body"><div class="feed-title">${esc(event.message || event.type || 'signal')}</div><div class="feed-meta">${esc(event.type || '')}${event.agent_id ? ' · agent ' + esc(event.agent_id) : ''}${event.operator ? ' · ' + esc(event.operator) : ''}</div>${data}</div>
    ${riskBadge(severity)}
  </div>`;
}

/* ── Reports ────────────────────────────────────────────────────────────── */

async function renderReports() {
  const summary = state.summary || {};
  $('#view-root').innerHTML = `
    ${viewHeader('Engagement reports', 'Turn the current operation into technical and executive deliverables without leaving the control plane.')}
    <div class="panel" style="margin-bottom:14px"><div class="panel-body" style="display:flex;gap:26px;flex-wrap:wrap">
      ${reportStat('Targets', summary.targets?.total || 0)}
      ${reportStat('Services', summary.services?.total || 0)}
      ${reportStat('Credentials', summary.credentials?.total || 0)}
      ${reportStat('Findings', summary.findings?.total || 0)}
      ${reportStat('Tasks', summary.tasks?.total || 0)}
    </div></div>
    <div class="report-grid">
      ${reportCard('Technical report', 'JSON', 'Complete technical dataset: findings, hosts, credentials, agents, loot, and MITRE coverage.', 'json', 'technical', 'report')}
      ${reportCard('Technical report', 'HTML', 'Operator-ready HTML report for review, evidence validation, and client delivery.', 'html', 'technical', 'report')}
      ${reportCard('Executive report', 'HTML', 'Concise leadership view generated from the same engagement evidence.', 'html', 'executive', 'shield')}
      ${reportCard('Evidence snapshot', 'JSON', 'Raw dashboard snapshot of the current target fabric and ranked decisions.', 'snapshot', 'technical', 'neural')}
    </div>`;
  rootEvents();
}

function reportStat(label, value) {
  return `<div><div class="stat-label">${esc(label)}</div><div class="stat-value" style="font-size:23px;margin-top:7px">${fmt(value)}</div></div>`;
}

function reportCard(title, format, description, kind, type, iconName) {
  return `<article class="report-card">
    <div class="report-icon">${icon(iconName)}</div>
    <h4>${esc(title)}</h4><p>${esc(description)}</p>
    <div class="report-meta"><span>${esc(format)} · ${esc(type)}</span><button class="btn btn-ghost btn-sm" data-report-kind="${esc(kind)}" data-report-type="${esc(type)}" data-report-format="${esc(format.toLowerCase())}">${icon('download')}<span>Generate</span></button></div>
  </article>`;
}

async function generateReport(kind, type, format) {
  if (kind === 'snapshot') {
    const blob = new Blob([JSON.stringify({ summary: state.summary, targets: state.targets, decisions: state.decisions, generated_at: new Date().toISOString() }, null, 2)], { type: 'application/json' });
    downloadBlob(blob, `nexshell-snapshot-${Date.now()}.json`);
    toast('Snapshot exported', 'Dashboard state saved locally.', 'success');
    return;
  }
  try {
    const response = await fetch(`${API}/reports/generate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${state.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'NexShell Engagement Report', format, report_type: type, include_creds: true, include_loot: true }),
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.detail || 'Report generation failed');
    }
    const blob = await response.blob();
    downloadBlob(blob, `nexshell-${type}-report.${format}`);
    toast('Report generated', `${type} ${format.toUpperCase()} downloaded.`, 'success');
  } catch (exc) {
    toast('Report failed', exc.message || 'The report service did not respond.', 'error');
  }
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/* ── Target dossier ─────────────────────────────────────────────────────── */

async function openTarget(id) {
  const drawer = $('#target-drawer');
  const backdrop = $('#drawer-backdrop');
  drawer.hidden = false;
  backdrop.hidden = false;
  drawer.innerHTML = '<div class="drawer-body"><div class="empty-state" style="min-height:300px"><div><span class="spinner"></span><span>Loading target dossier...</span></div></div></div>';
  try {
    const target = await api(`/dashboard/targets/${encodeURIComponent(id)}`);
    const services = target.services || [];
    const tasks = target.recent_tasks || [];
    const tags = target.tags || [];
    drawer.innerHTML = `
      <div class="drawer-head">
        <div><p class="eyebrow">TARGET DOSSIER</p><h2>${esc(targetName(target))}</h2><p>${esc(target.ip || 'no address')} · agent ${esc(target.id)}</p></div>
        <button class="icon-btn" data-close-drawer title="Close">${icon('close')}</button>
      </div>
      <div class="drawer-body">
        <div class="drawer-actions">
          <button class="btn btn-primary btn-sm" data-console-target="${attr(target.id)}">${icon('command')}<span>Command center</span></button>
          <button class="btn btn-ghost btn-sm" data-open-graph="${attr(target.id)}">${icon('neural')}<span>Neural map</span></button>
          <button class="btn btn-ghost btn-sm" data-task-target="${attr(target.id)}">${icon('terminal')}<span>Queue task</span></button>
          <button class="btn btn-ghost btn-sm" data-copy="${attr(target.id)}">${icon('copy')}<span>Agent ID</span></button>
        </div>
        <div class="drawer-section" style="margin-top:18px"><h4>Core information</h4>
          <div class="kv">
            ${['Hostname', 'IP address', 'Target type', 'Operating system', 'Architecture', 'User', 'Integrity', 'Status', 'Connection port', 'Session', 'Beacons', 'First seen', 'Last seen'].map((label, index) => {
              const values = [target.hostname, target.ip, target.target_type, [target.os_type, target.os_version].filter(Boolean).join(' '), target.arch, target.username, target.integrity, target.status, target.connection_port, target.session_id, target.beacon_count, dateTime(target.first_seen), dateTime(target.last_seen)];
              return `<div class="kv-row"><span>${esc(label)}</span><b>${esc(values[index] || 'unknown')}</b></div>`;
            }).join('')}
          </div>
        </div>
        <div class="drawer-section"><h4>Exposure · ${services.length} services</h4>
          ${services.length ? `<div class="service-list">${services.map((service) => `<div class="service-item"><span class="service-port">${esc(service.port)}/${esc(service.protocol || 'tcp')}</span><span class="service-name">${esc(service.service || 'unknown')}</span><span class="service-version">${esc(service.version || '')}</span><span class="badge">${esc(service.state || 'open')}</span></div>`).join('')}</div>` : '<div class="muted tiny">No services mapped to this target.</div>'}
        </div>
        <div class="drawer-section"><h4>Labels</h4>${tags.length ? `<div class="mini-tag-row">${tags.map((tag) => `<span class="tag">${esc(tag)}</span>`).join('')}</div>` : '<div class="muted tiny">No tags assigned.</div>'}</div>
        <div class="drawer-section"><h4>Recent task ledger</h4>
          ${tasks.length ? tasks.slice(0, 8).map((task) => `<div class="drawer-task"><code>${esc(task.command || '')}</code><span class="badge badge-${['done'].includes(task.status) ? 'low' : ['failed'].includes(task.status) ? 'critical' : 'medium'}">${esc(task.status || 'pending')}</span></div>`).join('') : '<div class="muted tiny">No tasks yet.</div>'}
        </div>
        <div class="drawer-section"><h4>Reported metadata</h4><pre class="task-output" style="max-height:210px">${esc(JSON.stringify(target.metadata || {}, null, 2))}</pre></div>
        <p class="muted tiny">Authenticated operator view. Credential material is never included in the dossier.</p>
      </div>`;
    wireDrawer();
  } catch (exc) {
    drawer.innerHTML = `<div class="drawer-head"><div><p class="eyebrow">TARGET DOSSIER</p><h2>Unavailable</h2><p>${esc(exc.message || 'Target not found')}</p></div><button class="icon-btn" data-close-drawer>${icon('close')}</button></div>`;
    wireDrawer();
  }
}

function wireDrawer() {
  const drawer = $('#target-drawer');
  if (!drawer) return;
  hydrateIcons(drawer);
  $$('[data-close-drawer]', drawer).forEach((element) => element.addEventListener('click', closeTarget));
  $$('[data-console-target]', drawer).forEach((element) => element.addEventListener('click', () => {
    openConsoleTarget(element.dataset.consoleTarget);
  }));
  $$('[data-open-graph]', drawer).forEach((element) => element.addEventListener('click', () => {
    state.neuralScope = element.dataset.openGraph;
    closeTarget();
    setView('neural');
  }));
  $$('[data-task-target]', drawer).forEach((element) => element.addEventListener('click', () => {
    state.selectedTarget = element.dataset.taskTarget;
    closeTarget();
    setView('tasks');
  }));
  $$('[data-copy]', drawer).forEach((element) => element.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(element.dataset.copy); toast('Copied', element.dataset.copy, 'success'); }
    catch (_) { toast('Copy failed', 'Clipboard access is unavailable.', 'error'); }
  }));
}

function closeTarget() {
  $('#target-drawer').hidden = true;
  $('#drawer-backdrop').hidden = true;
}

/* ── Command palette ────────────────────────────────────────────────────── */

function openCommand() {
  const modal = $('#command-modal');
  const backdrop = $('#modal-backdrop');
  modal.hidden = false;
  backdrop.hidden = false;
  const input = $('#command-input');
  input.value = '';
  state.commandIndex = 0;
  updateCommandResults('');
  setTimeout(() => input.focus(), 20);
}

function closeCommand() {
  $('#command-modal').hidden = true;
  $('#modal-backdrop').hidden = true;
}

function commandItems(query) {
  const text = query.toLowerCase();
  const items = Object.entries(VIEW_META).map(([view, meta]) => ({ type: 'view', label: meta.title, hint: 'Open view', view }));
  (state.targets || []).forEach((target) => items.push({ type: 'target', label: targetName(target), hint: `${target.ip || target.id} · ${target.status}`, target: target.id }));
  return items.filter((item) => !text || `${item.label} ${item.hint}`.toLowerCase().includes(text)).slice(0, 12);
}

function updateCommandResults(query) {
  state.commandItems = commandItems(query);
  state.commandIndex = 0;
  const results = $('#command-results');
  results.innerHTML = state.commandItems.length ? state.commandItems.map((item, index) => `
    <button class="command-result ${index === 0 ? 'active' : ''}" data-command-index="${index}">
      <span class="nav-icon">${icon(item.type === 'target' ? 'target' : 'grid')}</span>
      <span>${esc(item.label)}</span>
      <span>${esc(item.hint)}</span>
    </button>`).join('') : '<div class="empty-state" style="min-height:120px"><div><strong>No matches</strong><span>Try a view name, target, or IP.</span></div></div>';
}

function executeCommand(index) {
  const item = state.commandItems[index];
  if (!item) return;
  closeCommand();
  if (item.type === 'view') setView(item.view);
  else if (item.type === 'target') openTarget(item.target);
}

/* ── WebSocket ──────────────────────────────────────────────────────────── */

/* ── Role gate ──────────────────────────────────────────────────────────── */

/* The REST API is the real boundary; this only stops the UI from offering an
   action that will be refused with 403. */
function canOperate() {
  const role = String(state.me?.role || '').toLowerCase();
  return role === 'operator' || role === 'admin';
}

function canAdmin() {
  return String(state.me?.role || '').toLowerCase() === 'admin';
}

function lockedHint(action) {
  return canOperate() ? '' :
    `<span class="badge badge-medium">read-only · ${esc(action)} needs operator</span>`;
}

/* ── Plugins ────────────────────────────────────────────────────────────── */

const PLUGIN_STATE = { list: [], integrity: null, filter: '', runTarget: '' };

async function renderPlugins(token) {
  const [listing, integrity] = await Promise.all([
    api('/plugins/').catch(() => ({ plugins: [] })),
    api('/plugins/integrity').catch(() => null),
  ]);
  if (token !== state.renderToken) return;
  PLUGIN_STATE.list = listing.plugins || [];
  PLUGIN_STATE.integrity = integrity;

  const nav = $('#nav-plugin-count');
  if (nav) nav.textContent = String(PLUGIN_STATE.list.length);

  const categories = [...new Set(PLUGIN_STATE.list.map((p) => p.category))].sort();
  const summary = integrity?.plugins?.summary || null;
  const untrusted = summary
    ? Object.entries(summary).filter(([k]) => k !== 'ok' && k !== 'skipped')
        .reduce((total, [, v]) => total + v, 0)
    : 0;

  const filtered = PLUGIN_STATE.list.filter((plugin) => {
    const haystack = `${plugin.name} ${plugin.description} ${plugin.category} ${plugin.mitre_id}`.toLowerCase();
    return !PLUGIN_STATE.filter || haystack.includes(PLUGIN_STATE.filter.toLowerCase());
  });

  $('#view-root').innerHTML = `
    ${viewHeader(`${PLUGIN_STATE.list.length} plugins`,
      'Auto-discovered tradecraft. Execution is queued as a pollable task on the selected target.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>`)}

    <div class="stat-grid">
      <div class="stat-card"><strong>${PLUGIN_STATE.list.length}</strong><span>loaded</span></div>
      <div class="stat-card"><strong>${categories.length}</strong><span>categories</span></div>
      <div class="stat-card"><strong>${summary ? (summary.ok || 0) : '—'}</strong><span>verified</span></div>
      <div class="stat-card"><strong>${summary ? untrusted : '—'}</strong><span>untrusted</span></div>
    </div>

    ${untrusted > 0 ? `
      <div class="panel" style="margin-bottom:14px;border-color:rgba(255,102,131,.35)"><div class="panel-body">
        <strong style="color:#ff6683">Plugin integrity warnings</strong>
        <p class="muted tiny" style="margin:6px 0 0">
          ${Object.entries(summary).filter(([k]) => k !== 'ok' && k !== 'skipped')
            .map(([k, v]) => `${esc(k)}: ${v}`).join(' · ')}
          — set NEXSHELL_PLUGIN_INTEGRITY=enforce to refuse them.
        </p>
      </div></div>` : ''}

    <div class="panel">
      <div class="panel-head">
        <div><p class="eyebrow">EXECUTION</p><h3>Run against a target</h3></div>
        <span class="panel-link">${lockedHint('running a plugin')}</span>
      </div>
      <div class="panel-body">
        <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
          <select id="plugin-target" class="input" style="min-width:240px" ${canOperate() ? '' : 'disabled'}>
            <option value="">Select target…</option>
            ${(state.targets || []).map((t) => {
              /* A scanned host has no implant; offering it here produced
                 "Plugin refused — Agent not found" with no explanation. */
              const runnable = isAgentTarget(t);
              const label = `${targetName(t)} · ${t.ip || t.id}${runnable ? '' : ' (no agent — scan only)'}`;
              return `<option value="${attr(t.id)}" ${runnable ? '' : 'disabled'}>${esc(label)}</option>`;
            }).join('')}
          </select>
          <input id="plugin-filter" class="input" style="min-width:220px" placeholder="Filter plugins…" value="${attr(PLUGIN_STATE.filter)}">
        </div>
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <div class="panel-head"><div><p class="eyebrow">LIBRARY</p><h3>${filtered.length} shown</h3></div></div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Plugin</th><th>Category</th><th>Platform</th><th>MITRE</th><th></th></tr></thead>
          <tbody>
            ${filtered.map((plugin) => `
              <tr>
                <td><strong>${esc(plugin.name)}</strong><div class="muted tiny">${esc(plugin.description)}</div></td>
                <td><span class="badge badge-violet">${esc(plugin.category)}</span></td>
                <td>${esc(plugin.platform)}</td>
                <td>${plugin.mitre_id ? `<span class="badge badge-cyan">${esc(plugin.mitre_id)}</span>` : '—'}</td>
                <td style="text-align:right">
                  <button class="btn btn-ghost btn-sm" data-run-plugin="${attr(plugin.name)}" ${canOperate() ? '' : 'disabled'}>
                    ${icon('play')}<span>Run</span>
                  </button>
                </td>
              </tr>`).join('') || '<tr><td colspan="5" class="muted tiny">No plugins match the filter.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>`;

  hydrateIcons($('#view-root'));
  $('#plugin-filter')?.addEventListener('input', (event) => {
    PLUGIN_STATE.filter = event.target.value;
    renderView();
  });
  $('#plugin-target')?.addEventListener('change', (event) => { PLUGIN_STATE.runTarget = event.target.value; });
  $$('[data-run-plugin]').forEach((button) => button.addEventListener('click', () => {
    runPlugin(button.dataset.runPlugin);
  }));
}

async function runPlugin(name) {
  const agentId = $('#plugin-target')?.value || PLUGIN_STATE.runTarget;
  if (!agentId) { toast('No target', 'Select a target before running a plugin.', 'error'); return; }
  const chosen = targetById(agentId);
  if (chosen && !isAgentTarget(chosen)) {
    toast('Scan-only target',
      `${targetName(chosen)} was discovered by a scan and has no implant, so a plugin cannot run on it. Pick an agent that can reach it.`,
      'error');
    return;
  }
  try {
    const result = await api('/plugins/execute', {
      method: 'POST',
      body: JSON.stringify({ agent_id: agentId, plugin_name: name, args: [] }),
    });
    toast('Plugin queued', `${name} → task ${result.task_id}`, 'success');
    pluginPoll(agentId, result.task_id, name);
  } catch (exc) {
    toast('Plugin refused', exc.message || 'Execution failed', 'error');
  }
}

async function pluginPoll(agentId, taskId, name) {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 2500));
    try {
      const task = await api(`/agents/${encodeURIComponent(agentId)}/tasks/${encodeURIComponent(taskId)}`);
      if (task && ['done', 'failed', 'timeout'].includes(task.status)) {
        toast(`Plugin ${task.status}`,
          `${name}: ${String(task.output || '').slice(0, 120)}`,
          task.status === 'done' ? 'success' : 'error');
        return;
      }
    } catch (_) { /* keep polling */ }
  }
  toast('Plugin timeout', `${name} produced no result within 120s`, 'error');
}

/* ── Loot & Evidence ────────────────────────────────────────────────────── */

const EVIDENCE_STATE = { busy: false };

async function renderEvidence(token) {
  const [lootSummary, loot, findings, evidence] = await Promise.all([
    api('/loot/summary').catch(() => ({})),
    api('/loot/?limit=100').catch(() => ({ loot: [] })),
    api('/findings/?limit=100').catch(() => ({ findings: [] })),
    api('/evidence/?limit=100').catch(() => ({ evidence: [] })),
  ]);
  if (token !== state.renderToken) return;

  const lootRows = loot.loot || [];
  const findingRows = findings.findings || [];
  const evidenceRows = evidence.evidence || [];
  const byCategory = lootSummary.by_category || {};
  const atrest = loot.encrypted_at_rest || null;
  const severity = {};
  findingRows.forEach((f) => {
    const s = String(f.severity || 'info').toLowerCase();
    severity[s] = (severity[s] || 0) + 1;
  });

  $('#view-root').innerHTML = `
    ${viewHeader('Loot, findings & evidence',
      'Everything collected from targets, with chain-of-custody hashes and a signed export.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>
       <button class="btn btn-ghost btn-sm" data-export-evidence ${canOperate() ? '' : 'disabled'}>${icon('download')}<span>Signed export</span></button>`)}

    <div class="stat-grid">
      <div class="stat-card"><strong>${Object.values(byCategory).reduce((a, b) => a + b, 0)}</strong><span>loot items</span></div>
      <div class="stat-card"><strong>${findingRows.length}</strong><span>findings</span></div>
      <div class="stat-card"><strong>${evidenceRows.length}</strong><span>evidence</span></div>
      <div class="stat-card"><strong>${esc(atrest?.policy || 'unknown')}</strong><span>at-rest policy</span></div>
    </div>

    ${atrest && atrest.available === false ? `
      <div class="panel" style="margin-bottom:14px;border-color:rgba(255,197,87,.35)"><div class="panel-body">
        <strong style="color:#ffc557">Encryption at rest is unavailable</strong>
        <p class="muted tiny" style="margin:6px 0 0">Loot is currently stored in plaintext — install the cryptography package.</p>
      </div></div>` : ''}

    <div class="panel">
      <div class="panel-head"><div><p class="eyebrow">LOOT</p><h3>${esc(Object.keys(byCategory).join(' · ') || 'empty')}</h3></div></div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Category</th><th>Host</th><th>Source</th><th>Data</th></tr></thead>
          <tbody>
            ${lootRows.slice(0, 40).map((item) => `
              <tr>
                <td><span class="badge badge-violet">${esc(item.category)}</span></td>
                <td>${esc(item.host || '—')}</td>
                <td class="muted tiny">${esc(String(item.source || '').slice(0, 40))}</td>
                <td><code class="tiny">${esc(String(item.data || '').slice(0, 160))}</code></td>
              </tr>`).join('') || '<tr><td colspan="4" class="muted tiny">No loot collected yet.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <div class="panel-head"><div><p class="eyebrow">FINDINGS</p><h3>${Object.entries(severity).map(([k, v]) => `${k} ${v}`).join(' · ') || 'none'}</h3></div></div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Severity</th><th>Title</th><th>Host</th><th>MITRE</th></tr></thead>
          <tbody>
            ${findingRows.slice(0, 40).map((f) => `
              <tr>
                <td><span class="badge badge-${esc(String(f.severity || 'info').toLowerCase())}">${esc(f.severity)}</span></td>
                <td>${esc(f.title)}</td>
                <td>${esc(f.host || '—')}</td>
                <td>${esc(f.mitre_id || '—')}</td>
              </tr>`).join('') || '<tr><td colspan="4" class="muted tiny">No findings recorded.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <div class="panel-head"><div><p class="eyebrow">CUSTODY</p><h3>${evidenceRows.length} items</h3></div></div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Type</th><th>Host</th><th>SHA256</th><th>Note</th></tr></thead>
          <tbody>
            ${evidenceRows.slice(0, 40).map((row) => `
              <tr>
                <td><span class="badge badge-cyan">${esc(row.type)}</span></td>
                <td>${esc(row.host || '—')}</td>
                <td><code class="tiny">${esc(String(row.sha256 || '').slice(0, 24))}…</code></td>
                <td class="muted tiny">${esc(String(row.note || row.filename || '').slice(0, 60))}</td>
              </tr>`).join('') || '<tr><td colspan="4" class="muted tiny">No evidence captured.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>`;

  hydrateIcons($('#view-root'));
  $$('[data-export-evidence]').forEach((button) => button.addEventListener('click', exportEvidence));
}

async function exportEvidence() {
  if (EVIDENCE_STATE.busy) return;
  EVIDENCE_STATE.busy = true;
  try {
    const result = await api('/evidence/export', {
      method: 'POST',
      body: JSON.stringify({ note: 'dashboard export' }),
    });
    toast(result.signed ? 'Bundle signed' : 'Bundle unsigned',
      `${result.entries} items · sha256 ${String(result.sha256).slice(0, 16)}…`,
      result.signed ? 'success' : 'error');
    const anchor = document.createElement('a');
    anchor.href = result.download;
    anchor.download = result.filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } catch (exc) {
    toast('Export failed', exc.message || 'Could not build the bundle', 'error');
  } finally {
    EVIDENCE_STATE.busy = false;
  }
}

/* ── Security posture ───────────────────────────────────────────────────── */

async function renderPosture(token) {
  const [posture, agents, claims] = await Promise.all([
    api('/system/posture'),
    api('/agents/').catch(() => ({ agents: [] })),
    api('/agents/claims').catch(() => ({ claims: [], enforced: false })),
  ]);
  if (token !== state.renderToken) return;

  const passed = posture.score?.passed || 0;
  const total = posture.score?.total || 0;
  const nav = $('#nav-posture-score');
  if (nav) nav.textContent = `${passed}/${total}`;

  const fleet = posture.agents || {};
  const audit = posture.audit || {};
  const signing = posture.signing || {};

  $('#view-root').innerHTML = `
    ${viewHeader('Security posture',
      'Every hardening control and whether it is actually in force on this deployment.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Refresh</span></button>
       ${canAdmin() ? `<button class="btn btn-ghost btn-sm" data-killswitch style="border-color:rgba(255,102,131,.5);color:#ff6683">${icon('alert')}<span>Kill switch</span></button>` : ''}`)}

    <div class="stat-grid">
      <div class="stat-card"><strong>${passed}/${total}</strong><span>controls passing</span></div>
      <div class="stat-card"><strong>${fleet.total || 0}</strong><span>targets</span></div>
      <div class="stat-card"><strong>${fleet.legacy_key_agents || 0}</strong><span>shared-key agents</span></div>
      <div class="stat-card"><strong>${audit.entries || 0}</strong><span>audit entries</span></div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div><p class="eyebrow">CONTROLS</p><h3>${audit.intact ? 'Audit chain intact' : 'Audit chain not verified'}</h3></div>
        <span class="panel-link">${esc(audit.head || '')}</span>
      </div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Control</th><th>State</th><th>Detail</th></tr></thead>
          <tbody>
            ${(posture.checks || []).map((check) => `
              <tr>
                <td>${esc(check.label)}</td>
                <td><span class="badge ${check.ok ? 'badge-low' : 'badge-high'}">${check.ok ? 'PASS' : 'FAIL'}</span></td>
                <td class="muted tiny">${esc(check.detail)}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel" style="margin-top:14px">
      <div class="panel-head"><div><p class="eyebrow">FLEET AUTHENTICATION</p><h3>${fleet.per_agent_keys ? 'per-agent keys' : 'shared root key accepted'}</h3></div></div>
      <div class="panel-body">
        <div class="kv">
          <div class="kv-row"><span>Revoked identities</span><b>${fleet.revoked || 0}</b></div>
          <div class="kv-row"><span>Beacons using the shared key</span><b>${fleet.legacy_key_uses || 0}</b></div>
          <div class="kv-row"><span>Agents without a replay counter</span><b>${fleet.unsequenced || 0}</b></div>
          <div class="kv-row"><span>Plugin signing mode</span><b>${esc(signing.plugin_mode || '—')}</b></div>
          <div class="kv-row"><span>Payload signing mode</span><b>${esc(signing.payload_mode || '—')}</b></div>
          <div class="kv-row"><span>Signing key present</span><b>${signing.key_present ? 'yes' : 'no'}</b></div>
          <div class="kv-row"><span>At-rest encryption</span><b>${posture.atrest?.available ? esc(posture.atrest.policy) : 'unavailable'}</b></div>
        </div>
      </div>
    </div>

    ${(fleet.legacy_key_agents || 0) > 0 ? `
      <div class="panel" style="margin-top:14px;border-color:rgba(255,158,115,.35)"><div class="panel-body">
        <strong style="color:#ff9e73">${fleet.legacy_key_agents} agent(s) authenticate with the shared root key</strong>
        <p class="muted tiny" style="margin:6px 0 0">
          Issue per-agent keys with <code>POST /api/v1/agents/enroll</code>, then set
          <code>NEXSHELL_AGENT_KEY_STRICT=1</code> to refuse the fallback.
        </p>
      </div></div>` : ''}

    ${renderClaimsPanel(agents.agents || [], claims)}`;

  hydrateIcons($('#view-root'));
  $$('[data-killswitch]').forEach((button) => button.addEventListener('click', engageKillSwitch));
  $$('[data-claim]').forEach((button) => button.addEventListener('click', () => {
    claimTarget(button.dataset.claim, true);
  }));
  $$('[data-release]').forEach((button) => button.addEventListener('click', () => {
    claimTarget(button.dataset.release, false);
  }));
}

/* ── Settings ───────────────────────────────────────────────────────────── */

/* Every field reports where its value comes from and whether it needs a
   restart; the form only shows what the API actually enforces. */
const SETTINGS_STATE = { document: null, dirty: new Map(), saving: false, tab: 'general' };

/* Sub-tabs keep one long page from turning into a wall of rows. */
const SETTINGS_TABS = [
  { id: 'general', label: 'General', sections: ['server', 'ports', 'security'] },
  { id: 'security', label: 'Security', sections: ['integrity', 'data', 'scope', 'secrets'] },
  { id: 'network', label: 'Network & proxy', sections: ['proxy'] },
  { id: 'beacon', label: 'Beacons', sections: ['beacon'] },
  { id: 'accounts', label: 'Accounts', sections: [] },
];

function settingsTabFor(sectionId) {
  const tab = SETTINGS_TABS.find((entry) => entry.sections.includes(sectionId));
  return tab ? tab.id : 'general';
}

/* Build id injected by the server into index.html (`<meta name="nx-build">`).
   Lets an operator confirm which asset version this browser actually loaded —
   the answer to "why does my settings page look different". */
function buildId() {
  const meta = document.querySelector('meta[name="nx-build"]');
  return meta ? meta.getAttribute('content') : '';
}

function settingsSourceBadge(field) {  if (field.source === 'env') {
    return `<span class="badge badge-cyan" title="Set by ${attr(field.env_var)}">env</span>`;
  }
  if (field.source === 'default') {
    return '<span class="badge badge-medium">default</span>';
  }
  return '<span class="badge badge-low">config</span>';
}

function settingsRestartBadge(field) {
  return field.restart_required
    ? '<span class="badge badge-high" title="Applied after restart">restart</span>'
    : '<span class="badge badge-violet" title="Applied immediately">live</span>';
}

function settingsControl(field) {
  const key = attr(field.key);
  const value = SETTINGS_STATE.dirty.has(field.key)
    ? SETTINGS_STATE.dirty.get(field.key)
    : field.value;
  const disabled = field.read_only ? 'disabled' : '';

  if (field.type === 'bool') {
    return `<label class="switch"><input type="checkbox" data-setting="${key}"
      ${value ? 'checked' : ''} ${disabled}><span class="switch-track"></span></label>`;
  }
  if (field.type === 'enum') {
    return `<select class="input" data-setting="${key}" ${disabled}>
      ${(field.options || []).map((option) => `<option value="${attr(option)}"
        ${String(option) === String(value) ? 'selected' : ''}>${esc(option)}</option>`).join('')}
    </select>`;
  }
  if (field.type === 'int') {
    const min = field.min !== null ? `min="${field.min}"` : '';
    const max = field.max !== null ? `max="${field.max}"` : '';
    const step = field.step ? `step="${field.step}"` : 'step="1"';
    return `<div class="setting-number">
      <input class="input" type="number" data-setting="${key}" value="${attr(value)}"
        ${min} ${max} ${step} ${disabled}>
      ${field.unit ? `<span class="setting-unit">${esc(field.unit)}</span>` : ''}
    </div>`;
  }
  /* Ports get an explicit probe: saving a busy port only fails at the next
     restart, which is far too late to be useful. */
  if (field.type === 'port') {
    return `<div class="setting-port">
      <input class="input" type="number" inputmode="numeric" min="1" max="65535"
        data-setting="${key}" value="${attr(value)}" ${disabled}>
      <button class="btn btn-ghost btn-sm" data-probe-port="${key}" ${disabled}>
        ${icon('pulse')}<span>Check</span>
      </button>
      <span class="port-result" data-port-result="${key}"></span>
    </div>`;
  }
  if (field.type === 'secret') {
    return `<div class="setting-secret">
      <code class="tiny">${esc(field.value || 'not set')}</code>
      ${field.read_only ? '<span class="badge badge-cyan">env</span>'
        : `<button class="btn btn-ghost btn-sm" data-rotate="${key}">Rotate</button>`}
    </div>`;
  }
  if (field.type === 'secret_list') {
    const keys = field.value || [];
    return `<div class="setting-secrets">
      ${keys.length
        ? keys.map((fp) => `<code class="tiny">${esc(fp)}</code>`).join('')
        : '<span class="muted tiny">none issued</span>'}
      ${field.read_only ? '' : `<button class="btn btn-ghost btn-sm" data-issue-key>Issue</button>`}
    </div>`;
  }
  /* Proxy password: the stored value never leaves the server, so the field is
     a write-only input. Blank keeps whatever is stored. */
  if (field.key === 'proxy_password') {
    return `<div class="setting-secret">
      <input class="input" type="password" data-setting="${key}"
        placeholder="${field.value && field.value !== 'not set'
          ? 'stored ' + field.value + ' — type to replace'
          : 'no password set'}"
        autocomplete="new-password">
      <button class="btn btn-ghost btn-sm" data-probe-proxy>
        ${icon('pulse')}<span>Test proxy</span>
      </button>
      <span class="port-result" data-proxy-result></span>
    </div>`;
  }
  return `<input class="input" type="text" data-setting="${key}" value="${attr(value)}" ${disabled}>`;
}

function renderSettingsAccounts(document) {
  return `
    <section class="settings-section">
      <header class="settings-head">
        <div><p class="eyebrow">OPERATORS</p><h3>Operator accounts</h3>
        <p class="muted tiny">Roles decide what a session may do. Disabling the last admin would lock the deployment out.</p></div>
      </header>
      <div class="settings-rows">
        <table class="data-table">
          <thead><tr><th>Operator</th><th>Role</th><th>Last login</th><th>State</th><th></th></tr></thead>
          <tbody>
            ${(document.operators || []).map((op) => `
              <tr data-operator-row="${attr(op.username)}">
                <td><strong>${esc(op.username)}</strong></td>
                <td><span class="badge ${op.role === 'admin' ? 'badge-high' : op.role === 'operator' ? 'badge-low' : 'badge-medium'}">${esc(op.role)}</span></td>
                <td class="muted tiny">${esc(op.last_login || 'never')}</td>
                <td>${op.active ? '<span class="badge badge-live">active</span>' : '<span class="badge badge-medium">disabled</span>'}</td>
                <td style="text-align:right;white-space:nowrap">
                  <button class="btn btn-ghost btn-sm" data-edit-operator="${attr(op.username)}">${icon('command')}<span>Edit</span></button>
                  ${op.active
                    ? `<button class="btn btn-ghost btn-sm" data-disable-operator="${attr(op.username)}">${icon('close')}<span>Disable</span></button>`
                    : `<button class="btn btn-ghost btn-sm" data-enable-operator="${attr(op.username)}">${icon('play')}<span>Enable</span></button>`}
                </td>
              </tr>`).join('')}
          </tbody>
        </table>

        <div class="operator-editor" id="operator-editor" hidden>
          <div class="editor-head">
            <strong id="operator-editor-title">Edit operator</strong>
            <button class="icon-btn" id="operator-editor-close" title="Close">${icon('close')}</button>
          </div>
          <div class="editor-grid">
            <label class="editor-field">
              <span>Username</span>
              <input class="input" id="operator-edit-username" autocomplete="off">
            </label>
            <label class="editor-field">
              <span>Role</span>
              <select class="input" id="operator-edit-role">
                <option value="operator">operator</option>
                <option value="viewer">viewer</option>
                <option value="admin">admin</option>
              </select>
            </label>
            <label class="editor-field">
              <span>New password <em>leave blank to keep</em></span>
              <input class="input" id="operator-edit-password" type="password"
                placeholder="12+ characters" autocomplete="new-password">
            </label>
            <label class="editor-field">
              <span>Repeat password</span>
              <input class="input" id="operator-edit-password2" type="password"
                autocomplete="new-password">
            </label>
          </div>
          <div class="editor-actions">
            <span class="muted tiny" id="operator-edit-note"></span>
            <button class="btn btn-ghost btn-sm" id="operator-editor-cancel">Cancel</button>
            <button class="btn btn-sm" id="operator-editor-save">${icon('target')}<span>Save changes</span></button>
          </div>
        </div>

        <form class="settings-inline-form" id="operator-form">
          <input class="input" id="operator-username" placeholder="username" autocomplete="off">
          <input class="input" id="operator-password" type="password" placeholder="password (12+ chars)" autocomplete="new-password">
          <select class="input" id="operator-role">
            <option value="operator">operator</option>
            <option value="viewer">viewer</option>
            <option value="admin">admin</option>
          </select>
          <button class="btn btn-ghost btn-sm" type="submit">${icon('target')}<span>Create operator</span></button>
        </form>
      </div>
    </section>`;
}

async function renderSettings(token) {
  const document = await api('/settings/');
  if (token !== state.renderToken) return;
  SETTINGS_STATE.document = document;
  SETTINGS_STATE.dirty = new Map();

  const runtime = document.runtime || {};
  const sections = document.sections || [];
  const activeTab = SETTINGS_STATE.tab;
  const visible = sections.filter((section) => settingsTabFor(section.id) === activeTab);

  const counts = {};
  sections.forEach((section) => {
    const tab = settingsTabFor(section.id);
    counts[tab] = (counts[tab] || 0) + section.fields.length;
  });
  counts.accounts = (document.operators || []).length;

  $('#view-root').innerHTML = `
    ${viewHeader('Settings',
      'Every operator-tunable value, with where it comes from and whether it takes effect immediately.',
      `<button class="btn btn-ghost btn-sm" data-action="refresh">${icon('refresh')}<span>Reload</span></button>`)}

    <div class="settings-runtime">
      <div class="runtime-chip"><span>Endpoint</span><b>${esc(runtime.host || '')}:${esc(String(runtime.port || ''))}</b></div>
      <div class="runtime-chip"><span>Bind</span><b>${runtime.loopback ? 'loopback only' : 'external'}</b></div>
      <div class="runtime-chip"><span>Scope</span><b>${esc(runtime.scope?.policy || 'off')}${runtime.scope?.defined ? '' : ' · undefined'}</b></div>
      <div class="runtime-chip"><span>Claims</span><b>${runtime.claims_enforced ? 'enforced' : 'advisory'}</b></div>
      <div class="runtime-chip"><span>Proxy</span><b>${runtime.proxy?.enabled
        ? esc(runtime.proxy.type) + ' · ' + esc(runtime.proxy.host)
        : 'direct'}</b></div>
      <div class="runtime-chip"><span>Build</span><b title="Content hash of the loaded dashboard assets">${esc(buildId() || 'unknown')}</b></div>
    </div>

    <nav class="settings-tabs" role="tablist">
      ${SETTINGS_TABS.map((tab) => `
        <button class="settings-tab ${tab.id === activeTab ? 'active' : ''}"
          data-settings-tab="${attr(tab.id)}" role="tab"
          aria-selected="${tab.id === activeTab}">
          ${esc(tab.label)}<b>${counts[tab.id] || 0}</b>
        </button>`).join('')}
    </nav>

    <div class="settings-panel" role="tabpanel">
      ${activeTab === 'accounts'
        ? renderSettingsAccounts(document)
        : visible.map((section) => `
          <section class="settings-section" aria-labelledby="settings-${attr(section.id)}">
            <header class="settings-head">
              <div>
                <p class="eyebrow">${esc(section.id.toUpperCase())}</p>
                <h3 id="settings-${attr(section.id)}">${esc(section.title)}</h3>
                <p class="muted tiny">${esc(section.description)}</p>
              </div>
            </header>
            <div class="settings-rows">
              ${section.fields.map((field) => `
                <div class="setting-row ${field.read_only ? 'is-locked' : ''}">
                  <div class="setting-label">
                    <label for="setting-${attr(field.key)}">${esc(field.label)}</label>
                    <div class="setting-badges">
                      ${settingsSourceBadge(field)}
                      ${field.type === 'secret' || field.type === 'secret_list'
                        ? '' : settingsRestartBadge(field)}
                    </div>
                  </div>
                  <div class="setting-control">${settingsControl(field)}</div>
                  <p class="setting-help">
                    ${esc(field.help || '')}
                    ${field.read_only && field.env_var
                      ? `<span class="locked-note">Pinned by <code>${esc(field.env_var)}</code> — edit the environment, not this form.</span>` : ''}
                    ${field.min !== null && field.max !== null
                      ? `<span class="locked-note">Allowed ${field.min}–${field.max}${field.unit ? ' ' + esc(field.unit) : ''}.</span>` : ''}
                  </p>
                </div>`).join('')}
            </div>
          </section>`).join('')}
    </div>`;

  hydrateIcons($('#view-root'));

  $$('[data-settings-tab]').forEach((button) => button.addEventListener('click', () => {
    SETTINGS_STATE.tab = button.dataset.settingsTab;
    renderView();
  }));

  $$('[data-setting]').forEach((input) => {
    const key = input.dataset.setting;
    const commit = () => {
      let value;
      if (input.type === 'checkbox') value = input.checked;
      else if (input.type === 'number') value = Number(input.value);
      else value = input.value;
      SETTINGS_STATE.dirty.set(key, value);
      renderSettingsDirtyBar();
    };
    input.addEventListener('change', commit);
    if (input.type === 'text' || input.type === 'number' || input.type === 'password') {
      input.addEventListener('input', commit);
    }
  });

  $$('[data-probe-port]').forEach((button) => button.addEventListener('click',
    () => probePort(button.dataset.probePort)));
  $$('[data-probe-proxy]').forEach((button) => button.addEventListener('click',
    probeProxy));
  $$('[data-rotate]').forEach((button) => button.addEventListener('click',
    () => rotateSecret(button.dataset.rotate)));
  $$('[data-issue-key]').forEach((button) => button.addEventListener('click',
    issueApiKey));

  if (activeTab === 'accounts') {
    $$('[data-edit-operator]').forEach((button) => button.addEventListener('click',
      () => openOperatorEditor(button.dataset.editOperator)));
    $$('[data-disable-operator]').forEach((button) => button.addEventListener('click',
      () => disableOperator(button.dataset.disableOperator, false)));
    $$('[data-enable-operator]').forEach((button) => button.addEventListener('click',
      () => disableOperator(button.dataset.enableOperator, true)));
    $('#operator-editor-close')?.addEventListener('click', closeOperatorEditor);
    $('#operator-editor-cancel')?.addEventListener('click', closeOperatorEditor);
    $('#operator-editor-save')?.addEventListener('click', saveOperatorEditor);
    $('#operator-form')?.addEventListener('submit', (event) => {
      event.preventDefault();
      createOperator();
    });
  }

  renderSettingsDirtyBar();
}

/* ── Port & proxy probes ────────────────────────────────────────────────── */

async function probePort(key) {
  const input = document.querySelector(`[data-setting="${key}"]`);
  const out = document.querySelector(`[data-port-result="${key}"]`);
  if (!input || !out) return;
  const port = Number(input.value);
  out.textContent = 'checking…';
  out.className = 'port-result';
  try {
    const result = await api(`/settings/probe/port?port=${encodeURIComponent(port)}`);
    out.textContent = result.available ? `free on ${result.host}` : `busy — ${result.detail}`;
    out.classList.add(result.available ? 'ok' : 'bad');
  } catch (exc) {
    out.textContent = exc.message || 'probe failed';
    out.classList.add('bad');
  }
}

async function probeProxy() {
  const out = document.querySelector('[data-proxy-result]');
  const host = document.querySelector('[data-setting="proxy_host"]')?.value || '';
  const port = Number(document.querySelector('[data-setting="proxy_port"]')?.value || 0);
  if (!out) return;
  if (!host || !port) {
    out.textContent = 'set host and port first';
    out.className = 'port-result bad';
    return;
  }
  out.textContent = 'connecting…';
  out.className = 'port-result';
  try {
    const result = await api('/settings/probe/proxy', {
      method: 'POST', body: JSON.stringify({ proxy_host: host, proxy_port: port }),
    });
    out.textContent = result.reachable
      ? `reachable (${result.latency_ms} ms)`
      : `unreachable — ${result.detail || 'no response'}`;
    out.classList.add(result.reachable ? 'ok' : 'bad');
  } catch (exc) {
    out.textContent = exc.message || 'probe failed';
    out.classList.add('bad');
  }
}

/* ── Operator editor ────────────────────────────────────────────────────── */

let OPERATOR_EDIT_TARGET = '';

function openOperatorEditor(username) {
  const operators = (SETTINGS_STATE.document?.operators || []);
  const operator = operators.find((item) => item.username === username);
  const editor = $('#operator-editor');
  if (!operator || !editor) return;

  OPERATOR_EDIT_TARGET = username;
  editor.hidden = false;
  $('#operator-editor-title').textContent = `Edit ${username}`;
  $('#operator-edit-username').value = operator.username;
  $('#operator-edit-role').value = operator.role;
  $('#operator-edit-password').value = '';
  $('#operator-edit-password2').value = '';
  $('#operator-edit-note').textContent =
    operator.role === 'admin'
      ? 'Demoting or disabling the last active admin is refused by the server.'
      : '';
  editor.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function closeOperatorEditor() {
  const editor = $('#operator-editor');
  if (editor) editor.hidden = true;
  OPERATOR_EDIT_TARGET = '';
}

async function saveOperatorEditor() {
  const target = OPERATOR_EDIT_TARGET;
  if (!target) return;
  const username = $('#operator-edit-username')?.value?.trim() || '';
  const role = $('#operator-edit-role')?.value || 'operator';
  const password = $('#operator-edit-password')?.value || '';
  const repeat = $('#operator-edit-password2')?.value || '';

  if (password && password !== repeat) {
    toast('Passwords differ', 'The two password fields do not match.', 'error');
    return;
  }
  if (password && password.length < 12) {
    toast('Password too short', 'Use at least 12 characters.', 'error');
    return;
  }

  const body = {};
  if (username !== target) body.username = username;
  if (role) body.role = role;
  if (password) body.password = password;

  if (!Object.keys(body).length) {
    toast('Nothing to change', 'No field was modified.', 'info');
    return;
  }

  try {
    const result = await api(`/settings/operators/${encodeURIComponent(target)}`, {
      method: 'PATCH', body: JSON.stringify(body),
    });
    const renamed = result.renamed_to && result.renamed_to !== target;
    toast('Operator updated',
      `${result.updated.join(', ')}${renamed ? ` → ${result.renamed_to}` : ''}`,
      'success');
    if (body.password && target === (state.me?.username || state.me?.sub)) {
      // Our own password changed: the current session stays valid, but say so.
      toast('Password changed', 'Use it at the next sign-in.', 'info');
    }
    closeOperatorEditor();
    renderView();
  } catch (exc) {
    toast('Update refused', exc.message || 'The server rejected the change.', 'error');
  }
}

async function disableOperator(username, enable) {
  try {
    if (enable) {
      await api(`/settings/operators/${encodeURIComponent(username)}`, {
        method: 'PATCH', body: JSON.stringify({ active: true }),
      });
      toast('Operator enabled', username, 'success');
    } else {
      await api(`/settings/operators/${encodeURIComponent(username)}`,
        { method: 'DELETE' });
      toast('Operator disabled', username, 'success');
    }
    renderView();
  } catch (exc) {
    toast(enable ? 'Not enabled' : 'Not disabled',
      exc.message || 'Refused by policy.', 'error');
  }
}

/* A save bar makes the "nothing is applied until you save" contract explicit. */
function renderSettingsDirtyBar() {
  let bar = $('#settings-savebar');
  const count = SETTINGS_STATE.dirty.size;
  if (!count) {
    if (bar) bar.remove();
    return;
  }
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'settings-savebar';
    bar.className = 'settings-savebar';
    $('#view-root').appendChild(bar);
  }
  bar.innerHTML = `
    <span><b>${count}</b> unsaved change${count === 1 ? '' : 's'}</span>
    <div class="settings-savebar-actions">
      <button class="btn btn-ghost btn-sm" data-settings-discard>Discard</button>
      <button class="btn btn-sm" data-settings-save>${icon('target')}<span>Apply</span></button>
    </div>`;
  hydrateIcons(bar);
  bar.querySelector('[data-settings-discard]').addEventListener('click', () => {
    SETTINGS_STATE.dirty.clear();
    renderView();
  });
  bar.querySelector('[data-settings-save]').addEventListener('click', saveSettings);
}

async function saveSettings() {
  if (SETTINGS_STATE.saving) return;
  SETTINGS_STATE.saving = true;
  const values = Object.fromEntries(SETTINGS_STATE.dirty);
  try {
    const result = await api('/settings/', {
      method: 'PUT',
      body: JSON.stringify({ values }),
    });
    const rejected = result.rejected || [];
    if (rejected.length) {
      toast('Partially applied',
        rejected.map((item) => `${item.key}: ${item.reason}`).join(' · '),
        'error');
    } else {
      toast('Settings applied',
        result.restart_required?.length
          ? `Restart required for: ${result.restart_required.join(', ')}`
          : 'All changes are live.',
        'success');
    }
    SETTINGS_STATE.dirty.clear();
    renderView();
  } catch (exc) {
    toast('Settings rejected', exc.message || 'The server refused the change.', 'error');
  } finally {
    SETTINGS_STATE.saving = false;
  }
}

async function rotateSecret(target) {
  const typed = window.prompt(
    `Rotating ${target} invalidates ${target === 'secret_key'
      ? 'every issued operator token' : 'every derived implant key'}.\nType ROTATE to confirm:`);
  if (typed !== 'ROTATE') return;
  try {
    const result = await api('/settings/rotate', {
      method: 'POST', body: JSON.stringify({ target, confirm: 'ROTATE' }),
    });
    toast('Rotated', `${result.consequence}. New fingerprint ${result.fingerprint}.`, 'success');
    if (target === 'secret_key') {
      // Our own token is now invalid: return to the login screen cleanly.
      logout();
      return;
    }
    renderView();
  } catch (exc) {
    toast('Rotation refused', exc.message || 'The server rejected the change.', 'error');
  }
}

async function issueApiKey() {
  try {
    const result = await api('/settings/api-keys', { method: 'POST' });
    toast('API key issued', `Copy it now: ${result.api_key}`, 'success');
    renderView();
  } catch (exc) {
    toast('Not issued', exc.message || 'API keys are pinned by the environment.', 'error');
  }
}

async function createOperator() {
  const username = $('#operator-username')?.value?.trim() || '';
  const password = $('#operator-password')?.value || '';
  const role = $('#operator-role')?.value || 'operator';
  if (!username || password.length < 12) {
    toast('Invalid operator', 'Username is required and the password needs 12+ characters.', 'error');
    return;
  }
  try {
    await api('/settings/operators', {
      method: 'POST', body: JSON.stringify({ username, password, role }),
    });
    toast('Operator created', `${username} (${role})`, 'success');
    renderView();
  } catch (exc) {
    toast('Not created', exc.message || 'The server rejected the account.', 'error');
  }
}

/* ── Operator deconfliction ─────────────────────────────────────────────── */

/* Claims are advisory unless NEXSHELL_CLAIM_ENFORCE=1, so the panel states which
   mode is live rather than implying a hard lock. */
function renderClaimsPanel(agents, claimData) {
  const claims = claimData.claims || [];
  const enforced = !!claimData.enforced;
  const byAgent = new Map(claims.map((claim) => [claim.agent_id, claim]));
  const operator = String(state.me?.username || state.me?.sub || '');

  const rows = agents.slice(0, 40).map((agent) => {
    const claim = byAgent.get(agent.id);
    const mine = claim && claim.operator === operator;
    const label = `${targetName(agent)} · ${agent.ip_address || agent.ip || agent.id}`;
    let stateCell = '<span class="muted tiny">unclaimed</span>';
    let action = canOperate()
      ? `<button class="btn btn-ghost btn-sm" data-claim="${attr(agent.id)}">${icon('target')}<span>Claim</span></button>`
      : '';
    if (claim) {
      const minutes = Math.max(0, Math.floor(claim.expires_in / 60));
      stateCell = `<span class="badge ${mine ? 'badge-low' : 'badge-medium'}">${esc(claim.operator)}${mine ? ' (you)' : ''}</span>`
        + ` <span class="muted tiny">${minutes}m left</span>`;
      action = mine && canOperate()
        ? `<button class="btn btn-ghost btn-sm" data-release="${attr(agent.id)}">${icon('close')}<span>Release</span></button>`
        : '';
    }
    return `<tr>
      <td>${esc(label)}</td>
      <td>${stateCell}</td>
      <td class="muted tiny">${esc(claim?.note || '—')}</td>
      <td style="text-align:right">${action}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="4" class="muted tiny">No targets enrolled.</td></tr>';

  return `
    <div class="panel" style="margin-top:14px">
      <div class="panel-head">
        <div><p class="eyebrow">DECONFLICTION</p><h3>${claims.length} live claim(s)</h3></div>
        <span class="panel-link">${enforced ? 'enforced' : 'advisory'}</span>
      </div>
      <div class="panel-body panel-flush">
        <table class="data-table">
          <thead><tr><th>Target</th><th>Claim</th><th>Note</th><th></th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
        <p class="muted tiny" style="padding:10px 14px 14px">
          ${enforced
            ? 'A claim owned by another operator blocks tasking and plugin execution.'
            : 'Advisory: a foreign claim is audited as <code>claim.conflict</code> but does not block. Set <code>NEXSHELL_CLAIM_ENFORCE=1</code> to enforce.'}
          Leases expire after 30 minutes and are renewed each time you claim.
        </p>
      </div>
    </div>`;
}

async function claimTarget(agentId, acquire) {
  try {
    if (acquire) {
      await api(`/agents/${encodeURIComponent(agentId)}/claim`, {
        method: 'POST', body: JSON.stringify({ note: 'claimed from dashboard' }),
      });
      toast('Target claimed', 'Other operators will see the lease.', 'success');
    } else {
      await api(`/agents/${encodeURIComponent(agentId)}/claim`, { method: 'DELETE' });
      toast('Claim released', 'The target is free for the team.', 'success');
    }
    renderView();
  } catch (exc) {
    toast(acquire ? 'Claim refused' : 'Release refused',
      exc.message || 'The lease belongs to another operator.', 'error');
  }
}

async function engageKillSwitch() {
  const typed = window.prompt(
    'This invalidates every operator token, disconnects all clients and refuses all API calls.\nType SEAL to confirm:');
  if (typed !== 'SEAL') { toast('Cancelled', 'Kill switch not engaged.', 'info'); return; }
  try {
    const result = await api('/system/killswitch', {
      method: 'POST',
      body: JSON.stringify({ confirm: 'SEAL', reason: 'operator initiated from dashboard' }),
    });
    toast('C2 sealed', (result.actions || []).join(' · '), 'error');
    logout();
  } catch (exc) {
    toast('Kill switch failed', exc.message || 'Could not engage', 'error');
  }
}

function connectWebSocket() {
  if (!state.token) return;
  try { state.ws?.close(); } catch (_) {}
  clearTimeout(state.wsRetry);
  /* Exchange the JWT for a single-use ticket: the long-lived token must never
     appear in a URL (proxy logs, history, Referer). Falls back to the legacy
     handshake if the ticket endpoint is unavailable. */
  (async () => {
    let query = `?token=${encodeURIComponent(state.token)}`;
    try {
      const ticket = await api('/auth/ws-ticket', { method: 'POST' });
      if (ticket?.ticket) query = `?ticket=${encodeURIComponent(ticket.ticket)}`;
    } catch (_) { /* keep the fallback */ }
    openSocket(query);
  })();
}

function openSocket(query) {
  const protocol = location.protocol === 'https:' ? 'wss' : 'ws';
  const socket = new WebSocket(`${protocol}://${location.host}/ws/gui${query}`);
  state.ws = socket;
  setLiveState('', 'connecting');
  socket.addEventListener('open', () => setLiveState('online', 'live'));
  socket.addEventListener('message', (event) => {
    let message = null;
    try { message = JSON.parse(event.data); } catch (_) { return; }
    if (!message || !message.type) return;
    if (message.type === 'init') {
      setLiveState('online', 'live');
      return;
    }
    if (message.type === 'event') {
      const data = message.data || {};
      const evt = {
        id: Date.now(), type: message.event || 'event', severity: message.severity || 'info',
        message: data.message || data.title || message.event || 'signal',
        agent_id: data.agent_id || '', operator: data.operator || '', data, ts: message.ts || new Date().toISOString(),
      };
      state.events = [evt, ...(state.events || [])].slice(0, 250);

      /* Scan and task completion is the signal that the graph just gained new
         facts (services, credentials, loot, findings). Refresh it immediately
         rather than waiting for the debounce, and flag the node so the operator
         sees which target changed. */
      const kind = String(message.event || '');
      if (COMPLETION_EVENTS.has(kind)) {
        /* Console: the operator is watching a command they just sent, so pull
           the ledger once on completion instead of polling it on a timer. */
        if (state.view === 'console' && kind.startsWith('task.')) {
          const view = $('#console-lines');
          if (view && (!data.agent_id || data.agent_id === state.consoleTarget)) {
            loadConsoleTasks({ silent: true });
          }
        }
        refreshAfterScan(kind, data);
        return;
      }

      /* Events and the overview are cheap to re-read from the socket payload;
         only the graph pulls fresh data, and only while it is on screen. */
      if (state.view === 'events') renderView();
      else if (state.view === 'overview') renderView();
    }
    if (autoRefreshAllowed()) scheduleRefresh();
  });
  socket.addEventListener('close', () => {
    setLiveState('offline', 'offline');
    if (state.token) state.wsRetry = setTimeout(connectWebSocket, 3500);
  });
  socket.addEventListener('error', () => setLiveState('offline', 'offline'));
}

/* Debounced re-read, used by the neural map only. A burst of events during a
   scan collapses into one trailing refresh instead of a request storm. */
function scheduleRefresh() {
  if (!autoRefreshAllowed()) return;
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => refreshData({ quiet: true }), 700);
}

/* Events that mean "the target's facts changed". A plugin run or a completed
   task can add services, credentials, loot or findings, so the graph must
   re-read them instead of showing the state from page load. */
const COMPLETION_EVENTS = new Set([
  'task.done', 'task.failed', 'task.timeout',
  'plugin.completed', 'plugin.failed',
  'agent.registered', 'agent.beacon',
  'loot.added', 'credential.added', 'evidence.exported',
]);

/* Re-read the graph (and the open dossier) right after a scan finishes.

   `refreshData` is guarded by a single in-flight flag, so a burst of events
   during a scan collapses into one trailing refresh instead of a request storm.
*/
function refreshAfterScan(kind, data) {
  /* The map is the only live view: outside it a completion changes nothing on
     screen, so the operator keeps a quiet UI and the data is re-read the next
     time they actually open the view. */
  if (!autoRefreshAllowed()) return;
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(async () => {
    /* Flag the target before the data lands: the refresh rebuilds the node
       objects, and setData re-stamps `hot` from this map, so the pulse is
       timed from the moment the new facts arrive. */
    const agentId = data.agent_id || '';
    if (agentId) {
      const stamp = performance.now();
      state.graphPulse.set(agentId, stamp);
      const node = state.graphInstance?.nodeMap.get(`target:${agentId}`);
      if (node) node.hot = stamp;
    }
    await refreshData({ quiet: true });
    // The inspector shows the selected target: re-read it so new loot,
    // credentials and tasks appear without the operator clicking anything.
    if (state.inspectorTargetId) {
      await refreshInspectorTarget(state.inspectorTargetId);
    }
    const label = kind.startsWith('plugin') ? 'scan' : 'target update';
    pulseGraph(label, agentId);
  }, 350);
}

/* Short "what just happened" toast, throttled so a scan of 20 tasks does not
   produce 20 notifications. */
let lastPulse = 0;
function pulseGraph(kind, agentId) {
  const now = Date.now();
  if (now - lastPulse < 2500) return;
  lastPulse = now;
  const target = agentId ? targetById(agentId) : null;
  const name = target ? targetName(target) : (agentId || 'the fleet');
  toast('Graph updated', `${name} · results from the last ${kind} are now in the map.`, 'success');
}

/* ── Global event wiring ────────────────────────────────────────────────── */

function rootEvents() {
  hydrateIcons($('#view-root'));
  $$('[data-action="refresh"]').forEach((button) => button.addEventListener('click', () => refreshData({})));
  $$('[data-nav]').forEach((link) => link.addEventListener('click', (event) => { event.preventDefault(); setView(link.dataset.nav); }));
  $$('[data-target]').forEach((element) => element.addEventListener('click', () => openTarget(element.dataset.target)));
  $$('[data-open-graph]').forEach((element) => element.addEventListener('click', () => {
    state.neuralScope = element.dataset.openGraph;
    closeTarget();
    setView('neural');
  }));
  $$('[data-task-target]').forEach((element) => element.addEventListener('click', () => {
    state.selectedTarget = element.dataset.taskTarget;
    closeTarget();
    setView('tasks');
  }));
  $$('[data-console-target]').forEach((element) => element.addEventListener('click', () => {
    openConsoleTarget(element.dataset.consoleTarget);
  }));
  $$('[data-copy]').forEach((element) => element.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(element.dataset.copy); toast('Copied', element.dataset.copy, 'success'); }
    catch (_) { toast('Copy failed', 'Clipboard access is unavailable.', 'error'); }
  }));
  $$('[data-close-drawer]').forEach((element) => element.addEventListener('click', closeTarget));
  $$('[data-reveal]').forEach((element) => element.addEventListener('click', () => {
    const id = element.dataset.reveal;
    if (state.revealedCreds.has(id)) state.revealedCreds.delete(id);
    else state.revealedCreds.add(id);
    renderView();
  }));
  $$('[data-copy-secret]').forEach((element) => element.addEventListener('click', async () => {
    const cred = (state.credentials || []).find((item) => item.id === element.dataset.copySecret);
    if (!cred) return;
    try { await navigator.clipboard.writeText(cred.secret || ''); toast('Secret copied', cred.username || cred.id, 'success'); }
    catch (_) { toast('Copy failed', 'Clipboard access is unavailable.', 'error'); }
  }));
  $$('[data-report-kind]').forEach((button) => button.addEventListener('click', () => {
    generateReport(button.dataset.reportKind, button.dataset.reportType, button.dataset.reportFormat);
  }));
}

function bindStaticEvents() {
  $('#login-form').addEventListener('submit', login);
  $('#logout-btn').addEventListener('click', logout);
  $('#refresh-btn').addEventListener('click', () => refreshData({}));
  $('#open-command').addEventListener('click', openCommand);
  $('#drawer-backdrop').addEventListener('click', closeTarget);
  $('#modal-backdrop').addEventListener('click', closeCommand);
  $('#command-input').addEventListener('input', (event) => updateCommandResults(event.target.value));
  $('#command-results').addEventListener('click', (event) => {
    const button = event.target.closest('[data-command-index]');
    if (button) executeCommand(Number(button.dataset.commandIndex));
  });
  $('#command-input').addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      state.commandIndex = Math.min(state.commandItems.length - 1, state.commandIndex + 1);
      updateCommandSelection();
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      state.commandIndex = Math.max(0, state.commandIndex - 1);
      updateCommandSelection();
    } else if (event.key === 'Enter') {
      event.preventDefault();
      executeCommand(state.commandIndex);
    }
  });
  $('#global-search').addEventListener('input', (event) => {
    state.search = event.target.value;
    if (state.view === 'targets') renderView();
  });
  $('#global-search').addEventListener('focus', () => {
    if (state.view !== 'targets' && state.targets.length) {
      state.view = 'targets';
      location.hash = 'targets';
      $$('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.view === 'targets'));
      $('#page-title').textContent = VIEW_META.targets.title;
      $('#page-eyebrow').textContent = VIEW_META.targets.eyebrow;
      renderView();
    }
  });
  $$('.nav-item').forEach((item) => item.addEventListener('click', () => setView(item.dataset.view)));
  window.addEventListener('hashchange', () => {
    const view = location.hash.replace('#', '');
    if (VIEW_META[view] && view !== state.view) setView(view);
  });
  window.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openCommand();
    } else if (event.key === 'Escape') {
      closeCommand();
      closeTarget();
    } else if (event.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
      event.preventDefault();
      $('#global-search').focus();
    }
  });
}

function updateCommandSelection() {
  $$('.command-result').forEach((button, index) => button.classList.toggle('active', index === state.commandIndex));
}

async function boot() {
  bindStaticEvents();
  hydrateIcons(document);
  if (state.token) {
    try {
      state.me = await api('/auth/me');
      showApp();
      await bootApp();
      return;
    } catch (_) {
      state.token = '';
      sessionStorage.removeItem('nexshell.token');
    }
  }
  showLogin();
}

boot();

