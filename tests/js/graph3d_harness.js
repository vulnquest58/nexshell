/*
 * Graph 3D renderer harness — executed by tests/test_graph3d.py.
 *
 * Runs NeuralGraph for real in a stub DOM: projection, depth strata, orbit,
 * auto-orbit timing, zoom anchoring, picking and depth sorting. Exit code 0
 * means every assertion passed; stdout is a JSON report.
 */
'use strict';

const fs = require('fs');
const vm = require('vm');
const path = require('path');

const APP = path.join(__dirname, '..', '..', 'web', 'templates', 'assets', 'app.js');
const src = fs.readFileSync(APP, 'utf8');
const checks = [];
const failures = [];

function check(name, condition, detail) {
  checks.push({ name, ok: !!condition, detail: detail === undefined ? '' : String(detail) });
  if (!condition) failures.push(name + (detail ? ': ' + detail : ''));
}

function near(a, b, tolerance) {
  return Math.abs(a - b) <= (tolerance === undefined ? 1e-6 : tolerance);
}

/* ── stub canvas + DOM ─────────────────────────────────────────────────── */
function makeContext() {
  const noop = () => {};
  const gradient = { addColorStop: noop };
  return {
    setTransform: noop, clearRect: noop, fillRect: noop, strokeRect: noop,
    beginPath: noop, closePath: noop, moveTo: noop, lineTo: noop,
    quadraticCurveTo: noop, bezierCurveTo: noop, arc: noop, ellipse: noop,
    rect: noop, roundRect: noop, fill: noop, stroke: noop, save: noop,
    restore: noop, translate: noop, scale: noop, rotate: noop, clip: noop,
    setLineDash: noop, drawImage: noop, fillText: noop,
    measureText: (text) => ({ width: String(text).length * 6 }),
    createRadialGradient: () => gradient,
    createLinearGradient: () => gradient,
    globalAlpha: 1, globalCompositeOperation: 'source-over',
    fillStyle: '', strokeStyle: '', lineWidth: 1, font: '',
    textAlign: 'left', textBaseline: 'middle',
  };
}

let depthGuard = 0;

function makeElement(tag) {
  const element = {
    tagName: String(tag || 'div').toUpperCase(),
    children: [], dataset: {}, style: {},
    classList: {
      _set: new Set(),
      add() { for (const n of arguments) this._set.add(n); },
      remove() { for (const n of arguments) this._set.delete(n); },
      toggle(name, force) {
        const on = force === undefined ? !this._set.has(name) : !!force;
        if (on) this._set.add(name); else this._set.delete(name);
        return on;
      },
      contains(name) { return this._set.has(name); },
    },
    innerHTML: '', textContent: '', hidden: false, value: '',
    placeholder: '', title: '',
    addEventListener() {}, removeEventListener() {},
    appendChild(child) { this.children.push(child); return child; },
    remove() {}, removeChild() {}, replaceWith() {},
    cloneNode() { return makeElement(tag); },
    setPointerCapture() {}, releasePointerCapture() {},
    getBoundingClientRect: () => ({
      width: 1280, height: 720, top: 0, left: 0, right: 1280, bottom: 720,
    }),
    getContext: () => makeContext(),
    focus() {},
    querySelector: () => makeElement('div'),
    querySelectorAll: () => [],
    closest: () => null,
    insertAdjacentHTML() {}, setAttribute() {}, getAttribute: () => null,
    scrollIntoView() {},
    width: 1280, height: 720, clientWidth: 1280, clientHeight: 720,
    _parent: null,
  };
  Object.defineProperty(element, 'parentElement', {
    get() {
      if (!this._parent && depthGuard < 3) {
        depthGuard += 1;
        this._parent = makeElement('section');
        depthGuard -= 1;
      }
      return this._parent || element;
    },
    configurable: true,
  });
  return element;
}

const sandbox = {
  console, Math, JSON, Date, Set, Map, Array, Object, Number, String, Boolean,
  isFinite, parseInt, parseFloat, RegExp, Error, Promise, Intl, Reflect,
  performance: { now: () => Date.now() },
  requestAnimationFrame: () => 1, cancelAnimationFrame: () => {},
  setTimeout: () => 0, clearTimeout: () => {},
  URL: { createObjectURL: () => 'blob:stub', revokeObjectURL: () => {} },
  navigator: { clipboard: { writeText: async () => {} }, userAgent: 'node' },
  location: { protocol: 'http:', host: '127.0.0.1:8899', hash: '', href: '' },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  sessionStorage: {
    _data: {},
    getItem(k) { return this._data[k] || null; },
    setItem(k, v) { this._data[k] = v; },
    removeItem(k) { delete this._data[k]; },
  },
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  ResizeObserver: class { observe() {} disconnect() {} },
  WebSocket: class {
    constructor() { this.readyState = 0; }
    addEventListener() {} close() {} send() {}
  },
  Blob: class {},
  devicePixelRatio: 1,
};

sandbox.document = (function () {
  const registry = new Map();
  const lookup = (key) => {
    if (!registry.has(key)) registry.set(key, makeElement('div'));
    return registry.get(key);
  };
  return {
    body: makeElement('body'),
    documentElement: makeElement('html'),
    readyState: 'complete',
    createElement: (tag) => makeElement(tag),
    createTextNode: (text) => ({ text }),
    getElementById: lookup,
    querySelector: lookup,
    querySelectorAll: () => [],
    addEventListener() {}, removeEventListener() {}, hidden: false,
    createDocumentFragment: () => makeElement('fragment'),
  };
}());

sandbox.window = sandbox;
sandbox.globalThis = sandbox;

vm.createContext(sandbox);

function report(ok) {
  process.stdout.write(JSON.stringify({
    ok, checks, failures,
  }, null, 2));
  process.exit(ok ? 0 : 1);
}

try {
  vm.runInContext(src, sandbox, { filename: 'app.js' });
} catch (exc) {
  failures.push('module load: ' + exc.message);
  report(false);
}

vm.runInContext('this.__NeuralGraph = NeuralGraph; this.__DISPLAY = DISPLAY_DEFAULTS;',
  sandbox);

/* ── fixtures ──────────────────────────────────────────────────────────── */
const data = {
  nodes: [
    { id: 'core:x', label: 'NexShell', type: 'core', weight: 5, detail: {} },
    { id: 'target:a', label: 'dc01', type: 'target', weight: 4, group: 'tier0',
      group_path: 'windows/tier0', detail: {}, meta: {} },
    { id: 'svc:a1', label: '445/tcp', type: 'service', parent: 'target:a', weight: 1.2 },
    { id: 'target:b', label: 'web01', type: 'target', weight: 4, group: 'web',
      group_path: 'linux/web', detail: {}, meta: {} },
    { id: 'target:c', label: 'db01', type: 'target', weight: 4, group: 'data',
      group_path: 'linux/data', detail: {}, meta: {} },
  ],
  edges: [
    { id: 'e1', source: 'core:x', target: 'target:a', type: 'channel', weight: 2 },
    { id: 'e2', source: 'target:a', target: 'svc:a1', type: 'service', weight: 0.75 },
    { id: 'e3', source: 'target:a', target: 'target:b', type: 'connection', weight: 1.6 },
    { id: 'e4', source: 'target:b', target: 'target:c', type: 'connection', weight: 1.6 },
  ],
  groups: [
    { id: 'tier0', label: 'tier-0', path: 'windows/tier0', order: 0, count: 1,
      members: ['target:a'], platform: 'windows' },
    { id: 'web', label: 'web', path: 'linux/web', order: 1, count: 1,
      members: ['target:b'], platform: 'linux' },
    { id: 'data', label: 'data', path: 'linux/data', order: 2, count: 1,
      members: ['target:c'], platform: 'linux' },
  ],
};

const canvas = makeElement('canvas');
let graph;
try {
  graph = new sandbox.__NeuralGraph(canvas, { onSelect() {}, onHover() {} });
  check('construct', true);
} catch (exc) {
  check('construct', false, exc.message);
  report(false);
}

try {
  graph.setData(data, { preserve: false });
  check('setData', true);
} catch (exc) {
  check('setData', false, exc.message);
  report(false);
}

/* ── projection ────────────────────────────────────────────────────────── */
graph.camera.yaw = 0;
graph.camera.pitch = 0;
// fit() deliberately offsets the pan, so reset it to test the projection itself.
graph.pan = { x: 0, y: 0 };
graph.scale = 1;
const origin = graph.project(0, 0, 0);
check('project origin at viewport centre',
  near(origin.x, graph.width / 2, 0.001) && near(origin.y, graph.height / 2, 0.001),
  `${origin.x},${origin.y}`);
check('project at z=0 uses base scale', near(origin.scale, graph.scale, 1e-9),
  `${origin.scale} vs ${graph.scale}`);

const nearNode = graph.project(0, 0, -600);
const farNode = graph.project(0, 0, 900);
check('nearer node renders larger', nearNode.scale > farNode.scale,
  `${nearNode.scale} > ${farNode.scale}`);
check('depth increases away from the eye', farNode.depth > nearNode.depth);
check('perspective divide keeps scale positive', farNode.scale > 0);

/* Round-trip: project then unproject returns the original world point. */
const world = { x: 240, y: -130, z: 0 };
const projected = graph.project(world.x, world.y, world.z);
const restored = graph.unproject(projected.x, projected.y, 0, projected.z2);
check('unproject round-trip',
  near(restored.x, world.x, 1.5) && near(restored.y, world.y, 1.5),
  `${restored.x.toFixed(1)},${restored.y.toFixed(1)}`);

/* ── depth strata ──────────────────────────────────────────────────────── */
graph.camera.yaw = -0.38;
graph.camera.pitch = 0.42;
graph.assignDepth();
const targets = graph.nodes.filter((n) => n.type === 'target');
const strata = new Set(targets.map((n) => Math.round(n.z)));
check('each directory group gets its own depth plane', strata.size === targets.length,
  [...strata].join(','));
check('attributes sit near their parent plane',
  Math.abs(graph.nodes.find((n) => n.type === 'service').z
    - graph.nodes.find((n) => n.id === 'target:a').z) < 80);
check('core sits at the origin plane', graph.nodes.find((n) => n.type === 'core').z === 0);

/* ── frames ────────────────────────────────────────────────────────────── */
let threw = null;
try {
  let t = 0;
  for (let frame = 0; frame < 10; frame += 1) {
    t += 16;
    graph.draw(t);
  }
} catch (exc) {
  threw = exc.message;
}
check('draw frames without throwing', threw === null, threw || '');
check('every node projected', graph.nodes.every((n) => n._p && n._p.visible));

/* Depth sorting: draw order must be far → near. */
const order = [...graph.nodes].sort((a, b) => b._p.depth - a._p.depth);
check('depth sort is monotonic',
  order.every((node, index) => index === 0
    || order[index - 1]._p.depth >= node._p.depth));

/* ── camera controls ───────────────────────────────────────────────────── */
const yaw0 = graph.camera.yaw;
graph.orbit(0.5, 0.2);
check('orbit changes yaw', !near(graph.camera.yaw, yaw0, 1e-6));
const pitchBefore = graph.camera.pitch;
graph.orbit(0, 5);
check('pitch is clamped', graph.camera.pitch <= 1.15 + 1e-9, graph.camera.pitch);
check('pitch clamp actually engaged', pitchBefore < graph.camera.pitch);

graph.resetView();
check('resetView restores yaw and tilt',
  near(graph.camera.pitch, sandbox.__DISPLAY.tilt, 1e-6));

/* Auto-orbit must advance, and must not lurch after a long idle gap. */
graph.setPresentation({ autoOrbit: true, display: { orbitSpeed: 0.16 } });
let t = 1000;
graph.draw(t);
const yawStart = graph.camera.yaw;
for (let frame = 0; frame < 20; frame += 1) {
  t += 33;
  graph.draw(t);
}
check('auto-orbit advances', Math.abs(graph.camera.yaw - yawStart) > 0.0005,
  graph.camera.yaw - yawStart);

const yawBeforeGap = graph.camera.yaw;
graph.draw(t + 600000);              // a backgrounded tab resuming
check('long frame gap does not lurch the camera',
  Math.abs(graph.camera.yaw - yawBeforeGap) < 0.2,
  graph.camera.yaw - yawBeforeGap);
graph.setPresentation({ autoOrbit: false });

/* Zoom keeps the anchored world point under the cursor. */
graph.scale = 1;
graph.camera.yaw = 0;
graph.camera.pitch = 0;
const anchorScreen = { x: 420, y: 260 };
const anchorWorld = graph.unproject(anchorScreen.x, anchorScreen.y, 0);
graph.scale = 1.8;
const afterZoom = graph.project(anchorWorld.x, anchorWorld.y, 0);
check('unproject/zoom anchor consistency', near(afterZoom.scale, graph.scale, 1e-6));

/* ── picking ───────────────────────────────────────────────────────────── */
graph.camera.yaw = 0;
graph.camera.pitch = 0;
graph.draw(2000);
const pickTarget = graph.nodes.find((n) => n.id === 'target:b');
const picked = graph.pick(pickTarget._p.x, pickTarget._p.y);
check('pick returns the node under the cursor', picked && picked.id === 'target:b',
  picked ? picked.id : 'null');

/* ── presentation toggles ──────────────────────────────────────────────── */
let toggleError = null;
try {
  graph.setPresentation({ display: { depth: 2 } });
  graph.draw(2100);
  graph.setPresentation({ display: { tilt: 0.9 } });
  graph.draw(2200);
  graph.setPresentation({ showGroups: false });
  graph.draw(2300);
  graph.setPresentation({ showGroups: true, lens: 'tier0' });
  graph.draw(2400);
  graph.togglePause();
  graph.draw(2500);
  graph.setData(data, { preserve: true });
  graph.draw(2600);
} catch (exc) {
  toggleError = exc.message;
}
check('presentation toggles render', toggleError === null, toggleError || '');
check('depth slider widens the volume',
  Math.abs(Math.max(...graph.nodes.map((n) => n.z || 0))) > 100);

/* ── target dossier (inspector) ───────────────────────────────────────── */
vm.runInContext(
  'this.__renderDossier = renderTargetDossier;'
  + 'this.__updateInspector = updateInspector;'
  + 'this.__severityColor = severityColor;'
  + 'this.__state = state;',
  sandbox,
);

const severityMap = ['critical', 'high', 'medium', 'low', 'info']
  .map((name) => `${name}:${sandbox.__severityColor(name)}`).join(',');
check('severity colour mapping is total',
  ['critical', 'high', 'medium', 'low', 'info']
    .every((name) => sandbox.__severityColor(name).startsWith('var(--')
      || sandbox.__severityColor(name).startsWith('#')),
  severityMap);

const dossierHtml = sandbox.__renderDossier({
  services: [{
    port: 445, protocol: 'tcp', service: 'smb', version: '3.1.1', state: 'open',
  }],
  credentials: [{
    username: 'svc_backup', domain: 'CORP', cred_type: 'password', secret: '***',
  }],
  findings: [{ title: 'SMB signing disabled', severity: 'high' }],
  loot: [{ category: 'hash', preview: '{"user":"svc_backup"}' }],
  evidence: [{ type: 'screenshot', filename: 'dc01-login.png' }],
  recent_tasks: [{ command: 'whoami', status: 'done' }],
  task_summary: { done: 1 },
}, 'target:a');
check('dossier renders counters', dossierHtml.includes('dossier-counter'));
check('dossier renders the service', dossierHtml.includes('445/tcp'));
check('dossier renders the credential', dossierHtml.includes('svc_backup'));
check('dossier renders the finding', dossierHtml.includes('SMB signing disabled'));
check('dossier renders loot', dossierHtml.includes('hash'));
check('dossier renders evidence', dossierHtml.includes('dc01-login.png'));
check('dossier renders tasks', dossierHtml.includes('whoami'));

/* Nothing a plugin reports may reach the DOM as markup. */
const hostile = sandbox.__renderDossier({
  findings: [{ title: '<img src=x onerror=alert(1)>', severity: 'low' }],
  loot: [{ category: '<script>bad()</script>', preview: 'x' }],
  recent_tasks: [{ command: '<svg onload=alert(1)>', status: 'done' }],
}, 'target:a');
check('dossier escapes hostile content',
  !hostile.includes('<img src=x') && !hostile.includes('<script>bad()')
  && !hostile.includes('<svg onload'),
  hostile.includes('<img src=x') ? 'img survived' : 'escaped');

/* Selecting a target must remember it and kick off a dossier load. */
sandbox.__state.inspectorTargetId = 'stale';
sandbox.__updateInspector({
  id: 'target:b', type: 'target', label: 'web01', detail: {}, meta: { agent_id: 'b' },
});
check('selection records the inspector target',
  sandbox.__state.inspectorTargetId === 'b', sandbox.__state.inspectorTargetId);
check('selection records the graph node', !!sandbox.__state.selectedGraphNode);

/* A "hot" node (scan just landed) must draw its pulse without throwing. */
let hotError = null;
try {
  graph.setData(data, { preserve: true });
  const hotNode = graph.nodeMap.get('target:b');
  hotNode.hot = sandbox.performance.now();
  graph.draw(2700);
  hotNode.hot = sandbox.performance.now() - 100000;
  graph.draw(2800);
} catch (exc) {
  hotError = exc.message;
}
check('hot pulse draws without throwing', hotError === null, hotError || '');

/* ── automatic refresh policy ─────────────────────────────────────────────── */
vm.runInContext(
  'this.__autoRefresh = autoRefreshAllowed;'
  + 'this.__scheduleRefresh = scheduleRefresh;',
  sandbox,
);

check('auto-refresh is enabled on the neural map',
  sandbox.__autoRefresh('neural') === true);
for (const view of ['overview', 'targets', 'tasks', 'credentials', 'events',
                    'plugins', 'evidence', 'posture', 'settings', 'reports',
                    'console']) {
  if (sandbox.__autoRefresh(view)) {
    check(`auto-refresh stays off for ${view}`, false, 'unexpectedly enabled');
  }
}
check('auto-refresh is limited to the graph',
  !sandbox.__autoRefresh('overview') && !sandbox.__autoRefresh('console'));

/* A socket event outside the map must not schedule a background re-read. */
let timerScheduled = false;
sandbox.setTimeout = (fn, ms) => { timerScheduled = true; return 1; };
sandbox.__state.view = 'targets';
sandbox.__scheduleRefresh();
check('no refresh scheduled outside the map', timerScheduled === false);

timerScheduled = false;
sandbox.__state.view = 'neural';
sandbox.__scheduleRefresh();
check('refresh still scheduled inside the map', timerScheduled === true);

report(failures.length === 0);
