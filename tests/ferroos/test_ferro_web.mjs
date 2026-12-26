// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Frontend Automated Verification Suite (node --test)
// Verifies zero-dependency build & gzip roundtrip integrity,
// 9-domain x 45-route registry alignment, anti-false-green & replay write guards,
// zero AI/MCP artifacts, and zero external CDN/font URLs.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

import { build } from '../../package/zte/ferro-web/scripts/build.mjs';
import { fmtHwOffloadRatio, renderReceiptBadge } from '../../package/zte/ferro-web/src/lib/ui-kit.js';
import { createStore } from '../../package/zte/ferro-web/src/lib/store.js';
import {
  createApiClient,
  ApiError,
  normalizeTxPayload,
  isTxPending,
  isTxFailed,
  isTxTerminal,
  formatTxDomains,
} from '../../package/zte/ferro-web/src/lib/api.js';
import { openMihomoUpload, uploadMihomo } from '../../package/zte/ferro-web/src/lib/mihomo-upload.js';
import { createSseClient } from '../../package/zte/ferro-web/src/lib/sse.js';
import { NAV_DOMAINS, SIDEBAR_SUBMENUS, getAllCanonicalRoutes, getSearchableRoutes, parseHash } from '../../package/zte/ferro-web/src/lib/router.js';
import { renderView as renderOverviewView } from '../../package/zte/ferro-web/src/views/overview/index.js';
import { renderView as renderClientsView } from '../../package/zte/ferro-web/src/views/clients/index.js';
import { renderView as renderTrafficView } from '../../package/zte/ferro-web/src/views/traffic/index.js';
import { renderIkuaiPoliciesTab } from '../../package/zte/ferro-web/src/views/traffic/ikuai.js';
import { createAppMultiPicker } from '../../package/zte/ferro-web/src/lib/app-picker.js';
import { matchAppIdentity } from '../../package/zte/ferro-web/src/lib/app-icons-map.js';
import {
  devNorm,
  devMeta,
  normalizeDevices,
  candidatePhysicalPorts,
  validateDeviceName,
  renderInterfacesTab,
} from '../../package/zte/ferro-web/src/views/wan/interfaces.js';
import {
  resolveRadios,
  bandOf,
  pickPrimarySsid,
  pickPrimaryMlo,
  resolveMlo,
  evaluateMloPoll,
  renderRadiosTab,
} from '../../package/zte/ferro-web/src/views/wireless/radios.js';
import { mountAppShell, ROUTE_TOPIC_MAP, topicsForRoute } from '../../package/zte/ferro-web/src/shell/app-shell.js';
import { renderMultiwanTab } from '../../package/zte/ferro-web/src/views/wan/multiwan.js';
import { renderSetupWizardView, resolveSetupMlo } from '../../package/zte/ferro-web/src/views/system/setup.js';
import { renderMeshTab, summarizeRadio } from '../../package/zte/ferro-web/src/views/wireless/mesh.js';
import { openSubOntConsole } from '../../package/zte/ferro-web/src/views/wireless/subont-drawer.js';
import { renderView as renderServicesView } from '../../package/zte/ferro-web/src/views/services/index.js';
import { renderView as renderSystemView } from '../../package/zte/ferro-web/src/views/system/index.js';
import { renderGlobalProxyView } from '../../package/zte/ferro-web/src/views/security/gateway.js';
import { renderView as renderSecurityView } from '../../package/zte/ferro-web/src/views/security/index.js';
import { renderAppStoreTab } from '../../package/zte/ferro-web/src/views/system/app-store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const WEB_ROOT = path.join(REPO_ROOT, 'package/zte/ferro-web');

// Minimal DOM shim for headless smoke testing of view renderers
function installMiniDom() {
  const prevDoc = globalThis.document;
  function makeNode(tag) {
    return {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      className: '',
      textContent: '',
      value: '',
      checked: false,
      disabled: false,
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      async dispatch(ev, eventObj = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
        for (const fn of this.listeners[ev] || []) {
          await fn(e);
        }
      },
      click() { return this.dispatch('click'); },
      remove() {},
    };
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
  }
  function walk(node, fn) {
    if (!node || typeof node !== 'object') return;
    fn(node);
    for (const c of node.children || []) walk(c, fn);
  }
  function findAll(root, pred) {
    const out = [];
    walk(root, (n) => { if (pred(n)) out.push(n); });
    return out;
  }
  globalThis.document = {
    documentElement: makeNode('html'),
    body: makeNode('body'),
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
  };
  return {
    collectText,
    walk,
    findAll,
    restore() {
      globalThis.document = prevDoc;
    },
  };
}

test('zero-dependency build emits valid minified and gzip assets with roundtrip integrity', () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'ferro-web-test-'));
  try {
    const manifest = build(tmpOut);
    assert.ok(manifest.totals.first_screen_gzip_bytes > 0);
    assert.ok(manifest.totals.full_site_gzip_bytes > 0);
    assert.ok(manifest.totals.file_count >= 10, 'expected core shell, styles, lib, and view outputs');

    for (const f of manifest.files) {
      const plain = fs.readFileSync(path.join(tmpOut, f.path));
      const gz = fs.readFileSync(path.join(tmpOut, `${f.path}.gz`));
      assert.deepEqual(zlib.gunzipSync(gz), plain, `gzip roundtrip mismatch for ${f.path}`);
    }
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test('router registers all 9 domains in GPT frequency-prioritized order and matches all 45 canonical routes', () => {
  assert.deepEqual(
    NAV_DOMAINS.map((d) => d.menuId),
    ['M1', 'M3', 'M4', 'M2', 'M5', 'M6', 'M7', 'M9', 'M8']
  );

  const yamlText = fs.readFileSync(path.join(REPO_ROOT, 'docs/ferroos/route-registry.yaml'), 'utf8');
  const yamlRoutes = [...yamlText.matchAll(/^\s+-\s+route:\s+([a-z0-9/_-]+)\s*$/gm)].map((m) => m[1]);
  assert.equal(yamlRoutes.length, 45, `expected 45 canonical routes in route-registry.yaml, got ${yamlRoutes.length}`);

  const routerRoutes = getAllCanonicalRoutes().map((r) => r.route);
  assert.equal(routerRoutes.length, 45);
  assert.deepEqual(routerRoutes, yamlRoutes, 'router.js routes must match route-registry.yaml 1:1');

  assert.deepEqual(parseHash('#clients/policy'), { domain: 'clients', subRoute: 'policy', hash: '#clients/policy' });
  assert.deepEqual(parseHash('#overview'), { domain: 'overview', subRoute: 'overview', hash: '#overview' });
  assert.deepEqual(parseHash('#unknown/foo'), { domain: 'overview', subRoute: 'overview', hash: '#overview' });
});

test('anti-false-green hw=0 invariant and 9-level Receipt5D rendering', () => {
  const zeroWithFlows = fmtHwOffloadRatio(0, 120);
  assert.equal(zeroWithFlows.pct, 0);
  assert.notEqual(zeroWithFlows.tone, 'ok');
  assert.ok(!zeroWithFlows.text.includes('100%'));

  const dom = installMiniDom();
  try {
    const b1 = renderReceiptBadge({ top_status: 'Unsupported', support: 'Unsupported' });
    assert.equal(b1.className, 'badge badge-muted');
    const b2 = renderReceiptBadge({ top_status: 'Degraded', health: 'Degraded' });
    assert.equal(b2.className, 'badge badge-warn');
    const b3 = renderReceiptBadge({ top_status: 'Verified', evidence: 'Direct' });
    assert.equal(b3.className, 'badge badge-ok');
  } finally {
    dom.restore();
  }
});

test('api client enforces CSRF, forbids query tokens, and blocks writes in replay mode with 409 REPLAY_READ_ONLY', async () => {
  const store = createStore();
  let seenHeaders = null;
  const api = createApiClient({
    store,
    fetchImpl: async (url, init) => {
      seenHeaders = init.headers;
      if (url === '/api/traffic/limits') {
        return {
          ok: false,
          status: 409,
          headers: new Map([['content-type', 'application/json']]),
          text: async () => JSON.stringify({
            code: 'HARDWARE_SLOTS_EXHAUSTED',
            message: '32/32 hardware MAC rate-limit slots full',
            request_id: 'req-33',
            details: { used: 32, max: 32, online: 20, offline: 12, programmed: 18, default_action: 'reject_no_evict_no_silent_fallback' },
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify({ ok: true }),
      };
    },
  });

  api.setCsrf('csrf-test-token-0123456789abcdef0123456789');

  await assert.rejects(
    () => api.get('/api/stream?token=leaked'),
    (err) => err instanceof ApiError && err.status === 401 && err.code === 'UNAUTHORIZED'
  );

  await assert.rejects(
    () => api.post('/api/traffic/limits', { mac: 'AA:BB:CC:DD:EE:FF', upload_bit_s: 1000000, download_bit_s: 2000000 }),
    (err) => err instanceof ApiError && err.isSlotExhausted() && err.details.max === 32
  );
  assert.equal(seenHeaders['X-Ferro-CSRF'], 'csrf-test-token-0123456789abcdef0123456789');
  assert.equal(seenHeaders['X-Ferro-View-Mode'], 'live');

  store.enterReplay({ seq: 42, ts_sec: 1700000000 });
  assert.equal(api.isReplayMode(), true);
  await assert.rejects(
    () => api.post('/api/tx/confirm', {}),
    (err) => err instanceof ApiError && err.isReplayReadOnly() && err.status === 409
  );
  // Read queries still succeed in replay mode with X-Ferro-View-Mode: replay
  const okRead = await api.get('/api/overview');
  assert.equal(okRead.ok, true);
  assert.equal(seenHeaders['X-Ferro-View-Mode'], 'replay');
});

test('SSE client connects cookie-only and handles auth.revoked, tx.state, blackbox.event, stream.resync', () => {
  const store = createStore();
  let revoked = false;
  let resynced = false;
  let capturedUrl = '';
  const listeners = new Map();

  class FakeES {
    constructor(url) {
      capturedUrl = url;
      this.readyState = 1;
    }
    addEventListener(name, fn) { listeners.set(name, fn); }
    close() { this.readyState = 2; }
  }

  const sse = createSseClient({
    store,
    EventSourceImpl: FakeES,
    onAuthRevoked: () => { revoked = true; },
    onResync: () => { resynced = true; },
  });

  sse.connect('snapshot,tx,blackbox');
  assert.ok(capturedUrl.startsWith('/api/stream'));
  assert.ok(!capturedUrl.includes('token='));

  listeners.get('tx.state')({ lastEventId: '5', data: JSON.stringify({ state: 'Pending', head_gen: 1, pending_gen: 2, deadline_remaining_s: 45 }) });
  assert.equal(store.getState().txStatus.pending_gen, 2);

  listeners.get('blackbox.event')({ lastEventId: '6', data: JSON.stringify({ kind: 'WanFailover', severity: 'warn', summary: 'wan0 -> wan1' }) });
  assert.equal(store.getState().recentEvents.length, 1);

  listeners.get('stream.resync')({ lastEventId: '7', data: '{}' });
  assert.equal(resynced, true);

  listeners.get('auth.revoked')({ lastEventId: '8', data: JSON.stringify({ reason: 'logout' }) });
  assert.equal(revoked, true);
  assert.equal(store.getState().sseStatus, 'closed');
});

test('M1 overview and M3 clients views render cleanly in live and replay modes', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({
      overview: {
        board_id: 'g100s-17n3',
        compatible: 'zte,g100s-17n3',
        config_gen: 7,
        memory: { total_kb: 405504, available_kb: 270336, zram_used_kb: 4096 },
        npu: { zcam_used: 0, zcam_capacity: 5120, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, ct_sw_offload: 40 },
        receipt: { top_status: 'Degraded', health: 'Degraded', evidence: 'Direct', freshness: 'Fresh', support: 'Supported' },
      },
    });
    const api = {
      isReplayMode: () => store.getState().viewMode === 'replay',
      get: async (url) => {
        if (url.startsWith('/api/overview')) return store.getState().overview;
        if (url.startsWith('/api/blackbox/frames')) {
          return { frames: [{ seq: 10, ts_sec: 1700000100, cpu_softirq_pct: 2.4, mem_avail_kb: 266240, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, zcam_used: 0, optical_rx_dbm: null }] };
        }
        if (url.startsWith('/api/clients/list')) {
          return { clients: [{ mac: 'AA:BB:CC:11:22:33', hostname: 'Workstation', ip: '192.168.100.12', access: 'MLO', rx_bit_s: 12000000, tx_bit_s: 3000000, online: true }] };
        }
        if (url.startsWith('/api/traffic/limits')) {
          return { used: 1, max: 32, online: 1, offline: 0, programmed: 1, entries: [{ mac: 'AA:BB:CC:11:22:33', download_bit_s: 100000000, upload_bit_s: 50000000, state: 'hw_programmed' }] };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      del: async () => ({ ok: true }),
    };
    const ctx = { api, store, board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} } };

    const ovNode = await renderOverviewView(ctx, 'overview');
    const ovText = dom.collectText(ovNode);
    assert.ok(ovText.includes('0 (未命中硬解)'), 'overview must render honest hw=0 status');
    assert.ok(!ovText.includes('100%'), 'overview must never render fake 100% when hw=0');

    const clNode = await renderClientsView(ctx, 'list');
    const clText = dom.collectText(clNode);
    assert.ok(clText.includes('Workstation'));
    assert.ok(clText.includes('1/32'));
  } finally {
    dom.restore();
  }
});

test('overview and resources distinguish available, Linux-visible, reserved and installed RAM', async () => {
  const dom = installMiniDom();
  try {
    const render = async (tab, overview) => renderOverviewView({
      store: createStore({ overview }), api: { get: async () => overview },
    }, tab);
    for (const tab of ['overview', 'resources']) {
      const memory = { total_kb: 398332, available_kb: 249856, physical_kb: 524288, hw_reserved_kb: 92736 };
      const view = await render(tab, { memory });
      const text = dom.collectText(view);
      assert.match(text, /244 \/ 389 MB/);
      assert.match(text, /硬件引擎独占 91 MB · 物理总计 512 MB/);
      assert.ok(dom.findAll(view, n => n.attrs?.title?.includes('内核等固定占用约 32 MB')).length);
      assert.doesNotMatch(text, /物理内存|硬件引擎独占 123 MB/);
      const live = await render(tab, {
        memory, home: { memory: { total_kb: 204800, avail_kb: 0, physical_kb: 262144, hw_reserved_kb: 32768 } },
      });
      assert.match(dom.collectText(live), /0 \/ 200 MB/);
      assert.match(dom.collectText(live), /硬件引擎独占 32 MB · 物理总计 256 MB/);
      const legacy = await render(tab, { memory: { total_kb: 405504, available_kb: 270336 } });
      assert.match(dom.collectText(legacy), /264 \/ 396 MB/);
      assert.doesNotMatch(dom.collectText(legacy), /硬件引擎独占|物理总计|NaN/);
    }
  } finally {
    dom.restore();
  }
});

test('clients: offline bridge-only lease is neutral and never matches the wired tab', async () => {
  const dom = installMiniDom();
  try {
    const clients = [{
      mac: '02:00:00:00:00:01', hostname: 'Xiaomi-Pad-7-Ultra', ip: '192.168.5.18',
      online: false, access_type: 'unknown', kind: 'unknown', connection: 'offline',
      interface: 'br-lan', rx_bytes: 2048,
    }];
    const ctx = { store: createStore(), api: { get: async (url) => url === '/api/clients/list' ? { clients } : {} } };
    const view = await renderClientsView(ctx, 'list');
    const text = dom.collectText(view);
    assert.match(text, /Xiaomi-Pad-7-Ultra/);
    assert.ok(dom.findAll(view, (n) => n.className === 'badge badge-muted' && dom.collectText(n) === '已离线').length);
    assert.match(text, /暂无连接/);
    assert.doesNotMatch(text, /有线网口|有线直连|br-lan|含离线共/);
    assert.match(text, /全部 \(1\).*Wi-Fi \(0\).*有线 \(0\)/);
    assert.match(text, /有线接入 0 /);
    assert.equal(dom.findAll(view, (n) => n.tagName === 'CIRCLE' && n.attrs.cx === '29' && n.attrs.cy === '29').length, 0);
    const [manage] = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '管理');
    await manage.click();
    const drawer = dom.collectText(ctx.store.getState().drawer.content);
    assert.match(drawer, /已离线.*暂无连接/);
    assert.doesNotMatch(drawer, /有线网口|有线直连|br-lan|已关联/);
    ctx.store.closeDrawer();
    const [wired] = dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n) === '有线 (0)');
    await wired.click();
    assert.doesNotMatch(dom.collectText(view), /Xiaomi-Pad-7-Ultra/);
    assert.match(dom.collectText(view), /暂无终端/);
  } finally {
    dom.restore();
  }
});

test('clients and overview count known links only, with offline history separate from live telemetry', async () => {
  const dom = installMiniDom();
  try {
    const clients = [
      { mac: '02:00:00:00:00:01', hostname: 'Tablet', online: false, access_type: 'wifi', mld_sta: true, wifi_standard: 'Wi-Fi 7 MLO', signal_dbm: -53, rx_rate_mbps: 1201 },
      { mac: '02:00:00:00:00:02', hostname: 'DeskPC', online: false, access_type: 'wired', port_label: 'LAN2', connection: 'offline' },
      { mac: '02:00:00:00:00:03', hostname: 'BridgeOnly', online: true, interface: 'br-lan' },
      { mac: '02:00:00:00:00:04', hostname: 'NAS', online: true, interface: 'lan3' },
      { mac: '02:00:00:00:00:05', hostname: 'TV', online: true, connection: 'mesh_eth' },
    ];
    const store = createStore({ clients, overview: { home: {} } });
    const ctx = { store, board: {}, api: { get: async (url) => url === '/api/clients/list' ? { clients } : {} } };
    const view = await renderClientsView(ctx, 'list');
    const text = dom.collectText(view);
    assert.match(text, /上次 Wi-Fi 7 MLO/);
    assert.match(text, /上次 LAN2/);
    assert.doesNotMatch(text, /协商|-53 dBm/);
    assert.match(text, /无线接入 0 含离线共 1 台/);
    assert.match(text, /有线接入 2 含离线共 3 台/);
    const tab = (name) => dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n) === name)[0];
    await tab('有线 (3)').click();
    assert.doesNotMatch(dom.collectText(view), /Tablet|BridgeOnly/);
    assert.match(dom.collectText(view), /DeskPC/);
    await tab('Wi-Fi (1)').click();
    assert.match(dom.collectText(view), /Tablet/);
    assert.doesNotMatch(dom.collectText(view), /DeskPC|BridgeOnly/);
    const overview = dom.collectText(await renderOverviewView(ctx, 'overview'));
    assert.match(overview, /在线 3 台/);
    assert.match(overview, /无线待检 0\s+台/);
    assert.match(overview, /有线 LAN 2\s+台/);
    assert.doesNotMatch(overview, /Tablet|DeskPC/);
  } finally {
    dom.restore();
  }
});

test('traffic QoS view aligns strict_mask=0 for balanced mode and omitted strict_q0', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const mkCtx = (payload) => ({
      api: { isReplayMode: () => false, get: async () => payload, post: async () => ({ ok: true }) },
      store,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
    });

    const countSp = (txt) => (txt.match(/SP 优先/g) || []).length;

    const balText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: true, strict_mask: 3,
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balText.includes('Q0 均衡'), `balanced must render Q0 均衡: ${balText}`);
    assert.equal(countSp(balText), 0, `balanced must not render SP 优先: ${balText}`);

    const balLiveTopText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: false, strict_mask: 0,
      sqm_live: { strict_mask: 3, strict_q0: true },
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balLiveTopText.includes('Q0 均衡'), `balanced + sqm_live.strict_mask=3 must render Q0 均衡: ${balLiveTopText}`);
    assert.equal(countSp(balLiveTopText), 0, `balanced + sqm_live.strict_mask=3 must have SP count 0: ${balLiveTopText}`);

    const balLiveCfgText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced', strict_q0: false, strict_mask: 0,
      sqm_live: { config: { strict_mask: 3, strict_q0: true } },
      queues: [{ id: 0, mode: 'strict_priority', weight: 0 }],
    }), 'qos'));
    assert.ok(balLiveCfgText.includes('Q0 均衡'), `balanced + sqm_live.config.strict_mask=3 must render Q0 均衡: ${balLiveCfgText}`);
    assert.equal(countSp(balLiveCfgText), 0, `balanced + sqm_live.config.strict_mask=3 must have SP count 0: ${balLiveCfgText}`);

    const balLiveZeroText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'balanced',
      sqm_live: { strict_mask: 0, strict_q0: false },
    }), 'qos'));
    assert.ok(balLiveZeroText.includes('Q0 均衡'), `balanced + sqm_live.strict_mask=0 must render Q0 均衡: ${balLiveZeroText}`);
    assert.equal(countSp(balLiveZeroText), 0, `balanced + sqm_live.strict_mask=0 must have SP count 0: ${balLiveZeroText}`);

    const defText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart',
    }), 'qos'));
    assert.ok(defText.includes('Q0 均衡'), `omitted strict_q0/strict_mask must default to Q0 均衡: ${defText}`);
    assert.equal(countSp(defText), 0, `omitted strict_q0/strict_mask must not render SP 优先: ${defText}`);

    const smartText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart', strict_mask: 3,
    }), 'qos'));
    assert.ok(smartText.includes('Q0 优先'), `smart strict_mask=3 must render Q0 优先: ${smartText}`);
    assert.ok(countSp(smartText) > 0, `smart strict_mask=3 must render SP 优先: ${smartText}`);

    const smartLiveTopText = dom.collectText(await renderTrafficView(mkCtx({
      enabled: true, profile: 'smart',
      sqm_live: { strict_mask: 3 },
    }), 'qos'));
    assert.ok(smartLiveTopText.includes('Q0 优先'), `smart + sqm_live.strict_mask=3 must render Q0 优先: ${smartLiveTopText}`);
    assert.ok(countSp(smartLiveTopText) > 0, `smart + sqm_live.strict_mask=3 must render SP 优先: ${smartLiveTopText}`);
  } finally {
    dom.restore();
  }
});

test('ferro-web core sources have zero AI/MCP artifacts and zero external CDN/font URLs', () => {
  const ownedFiles = [
    'package.json',
    'index.html',
    'Makefile',
    'scripts/build.mjs',
    'src/main.js',
    'src/styles/app.css',
    'src/shell/app-shell.js',
    'src/lib/api.js',
    'src/lib/sse.js',
    'src/lib/store.js',
    'src/lib/router.js',
    'src/views/overview/index.js',
    'src/views/clients/index.js',
  ];

  const forbiddenAi = [
    /\bAI\b/,
    /\bMCP\b/i,
    /\bLLM\b/i,
    /\bOpenAI\b/i,
    /\bAnthropic\b/i,
    /\bChatGPT\b/i,
    /智能体|大模型/,
    /\/api\/mcp/i,
    /\bMcpHandler\b/,
    /\bMCP_TOOLS\b/,
  ];
  const forbiddenExternal = [
    /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i,
    /fonts\.googleapis/i,
    /cdn\.jsdelivr/i,
    /unpkg\.com/i,
  ];

  for (const rel of ownedFiles) {
    const text = fs.readFileSync(path.join(WEB_ROOT, rel), 'utf8');
    for (const pat of forbiddenAi) {
      assert.equal(pat.test(text), false, `${rel} matched forbidden pattern ${pat}`);
    }
    for (const pat of forbiddenExternal) {
      assert.equal(pat.test(text), false, `${rel} matched forbidden external link ${pat}`);
    }
  }
});

test('device normalization, CRUD (8021ad/8021q/macvlan, txqueuelen=0, DEVICE_IN_USE) and LAN save tx banner', async () => {
  assert.equal(devNorm('8021ad', 'eth1.100'), '8021ad');
  assert.deepEqual(devMeta('8021ad', 'eth1.100'), ['warn', '802.1ad QinQ']);
  assert.equal(devNorm('8021q', 'lan4.100'), '8021q');
  assert.equal(devNorm('macvlan', 'mv0'), 'macvlan');
  assert.equal(devNorm('', 'br-lan.100', true), '8021q');
  assert.equal(devNorm('bridge', 'br-lan', true), 'bridge');
  assert.equal(devNorm('bridge', 'br.iot', false), 'bridge');
  assert.equal(devNorm('bridge', 'br.iot', true), 'bridge');
  assert.equal(devNorm('macvlan', 'mv.0', false), 'macvlan');

  assert.equal(validateDeviceName('lan4.100', []), null);
  assert.ok(validateDeviceName('br-iot', ['br-iot']));
  assert.ok(validateDeviceName('device-name-too-long', []));
  assert.ok(validateDeviceName('@device[0]', []));
  assert.ok(validateDeviceName('eth/0', []));

  const devicesPayload = {
    devices: [
      { name: 'br-lan', type: 'bridge', section: 'cfg_brlan', configured: true, managed: false, protected: true, can_edit: true, can_delete: false, can_be_parent: true, can_be_bridge_port: false, configured_ports: ['lan1'], runtime_ports: ['lan1', 'phy0-ap0'], blocked_reason: '管理网桥不可删除', references: ['network.lan'] },
      { name: 'br-iot', type: 'bridge', section: 'cfg_briot', configured: true, managed: false, protected: false, can_edit: true, can_delete: true, can_be_parent: true, configured_ports: ['lan4'], runtime_ports: ['lan4'], mtu: 1500, txqueuelen: 0, references: [] },
      { name: 'br.iot', type: 'bridge', section: 'cfg_brdot', configured: true, managed: false, protected: false, can_edit: true, can_delete: true, configured_ports: [], references: [] },
      { name: 'br-lan.100', type: '', operstate: 'down' },
      { name: 'eth1.200', type: '8021ad', section: 'cfg_q', configured: true, managed: false, can_edit: true, can_delete: true, ifname: 'eth1', vid: 200, references: [] },
      { name: 'mv0', type: 'macvlan', ifname: 'lan4', mode: 'bridge', can_delete: true, references: [] },
      { name: 'lan4', type: 'netdev', configured: true, managed: false, protected: true, can_edit: true, can_delete: false, can_be_bridge_port: true, operstate: 'up' },
      { name: 'pon', type: 'netdev', managed: true, protected: true, can_edit: false, can_delete: false, can_be_parent: false, can_be_bridge_port: false },
      { name: 'fttr0', type: 'netdev', managed: true },
      { name: 'zx201_conduit', type: 'netdev', protected: true },
    ],
    interfaces: [
      { name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', up: true },
    ],
    zones: ['lan', 'wan'],
  };

  const normalized = normalizeDevices(devicesPayload);
  const byName = new Map(normalized.map((d) => [d.name, d]));
  assert.equal(byName.get('br.iot').type, 'bridge');
  assert.equal(byName.get('br-lan.100').type, '8021q');
  assert.equal(byName.get('eth1.200').type, '8021ad');
  assert.equal(byName.get('mv0').type, 'macvlan');
  assert.deepEqual(byName.get('br-lan').configured_ports, ['lan1']);
  assert.deepEqual(byName.get('br-lan').runtime_ports, ['lan1', 'phy0-ap0']);
  assert.deepEqual(candidatePhysicalPorts(normalized), ['lan4']);

  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    let deleteConflict = false;
    let postResp = { ok: true, confirm_required: true, tx_id: 'tx-dev-99', tx_kind: 'net_tx', deadline_remaining_s: 90 };
    let getIfacesResp = devicesPayload;
    let getIpv6Resp = {};
    const mkJsonRes = (status, body) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    const ctx = {
      store,
      api: createApiClient({
        store,
        fetchImpl: async (url, init) => {
          if ((init?.method || 'GET') === 'POST') {
            const body = init.body ? JSON.parse(init.body) : {};
            posts.push({ url, body });
            if (body?.action === 'delete_device' && deleteConflict) {
              return mkJsonRes(409, {
                code: 'DEVICE_IN_USE',
                message: '设备仍被引用',
                request_id: 'req-in-use',
                details: { references: ['network.iot', 'firewall.zone_iot'] },
              });
            }
            return mkJsonRes(200, postResp);
          }
          if (url === '/api/wan/interfaces') return mkJsonRes(200, getIfacesResp);
          if (url === '/api/wan/ipv6') return mkJsonRes(200, getIpv6Resp);
          return mkJsonRes(200, {});
        },
      }),
    };

    const view = await renderInterfacesTab(ctx, 'devices');
    const txt = dom.collectText(view);
    assert.ok(txt.includes('+ 添加设备配置') && txt.includes('802.1ad QinQ') && txt.includes('MAC VLAN') && txt.includes('已配置，待绑定'));
    const rows = dom.findAll(view, (n) => n.tagName === 'TR' && n.children.length === 7 && n.children[0].tagName === 'TD');
    const rowOps = (name) => dom.findAll(rows.find((r) => dom.collectText(r.children[0]).includes(name)).children[6], (n) => n.tagName === 'BUTTON');
    assert.equal(rowOps('br-iot').length, 2);
    assert.equal(rowOps('br-lan').length, 1);
    assert.equal(rowOps('pon').length, 0);

    // Edit br-iot (txqueuelen=0), change only MTU -> succeeds and sets 90s txStatus
    await rowOps('br-iot')[0].click();
    const mtuIn = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.min === '576')[0];
    mtuIn.value = '1492';
    await mtuIn.dispatch('input');
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'save_device', name: 'br-iot', section: 'cfg_briot', type: 'bridge', mtu: 1492 });
    assert.equal(store.getState().txStatus?.tx_id, 'tx-dev-99');
    assert.equal(store.getState().txStatus?.tx_kind, 'net_tx');
    assert.equal(store.getState().txStatus?.deadline_remaining_s, 90);

    // Create bridge modal includes protected:true lan4 and excludes managed pon
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 添加设备配置'))[0].click();
    const portLabels = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'LABEL').map((l) => dom.collectText(l).trim());
    assert.ok(portLabels.includes('lan4'));
    assert.equal(portLabels.includes('pon'), false);

    // Delete 409 DEVICE_IN_USE surfaces references
    deleteConflict = true;
    await rowOps('br-iot')[1].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认删除'))[0].click();
    const delTxt = dom.collectText(store.getState().modal.content);
    assert.ok(delTxt.includes('network.iot') && delTxt.includes('firewall.zone_iot'));

    // Logical LAN edit save triggers 90s txStatus, managed interfaces hide stop/edit/delete
    const ifacesPayload = {
      ...devicesPayload,
      interfaces: [
        { name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', protected: true, up: true },
        { name: 'wan6', device: 'pon', proto: 'dhcpv6', up: true },
        { name: 'zte_pon_l2_66', device: 'pon.66', proto: 'none', up: true },
        { name: 'zte_pon_1', device: 'pon.41', proto: 'dhcp', up: true },
        { name: 'zx201_conduit', device: 'eth0', proto: 'none', up: true },
        { name: 'wan_bridge', device: 'br-wan-bridge', proto: 'none', up: true },
        { name: 'cust_ro', device: 'eth2', proto: 'dhcp', managed: true, up: true },
      ],
    };
    const ipv6Payload = {
      interfaces: [
        { name: 'lan', proto: 'static' },
        { name: 'wan6', proto: 'dhcpv6' },
        { name: 'zte_pon_l2_66', proto: 'none' },
      ],
    };
    getIfacesResp = ifacesPayload;
    getIpv6Resp = ipv6Payload;
    postResp = { ok: true, confirm_required: true, tx_id: 'net-lan-1', tx_kind: 'net_tx', deadline_remaining_s: 90 };
    const ifView = await renderInterfacesTab(ctx, 'interfaces');
    const cards = dom.findAll(ifView, (n) => String(n.className).includes('iface-card'));
    const lanCard = cards.find((c) => dom.collectText(c).includes('LAN'));
    const lanLabels = dom.findAll(lanCard, (n) => n.tagName === 'BUTTON').map((b) => dom.collectText(b).trim());
    assert.equal(lanLabels.includes('编辑'), true, 'protected lan must keep 编辑');
    assert.equal(lanLabels.includes('停止'), false, 'protected lan must hide 停止');
    assert.equal(lanLabels.includes('删除'), false, 'protected lan must hide 删除');
    assert.equal(dom.collectText(lanCard).includes('受托管'), false, 'protected lan must not show 受托管');
    for (const roName of ['ZTE_PON_1', 'ZX201_CONDUIT', 'WAN_BRIDGE', 'CUST_RO']) {
      const card = cards.find((c) => dom.collectText(c).includes(roName));
      assert.ok(card, `missing card ${roName}`);
      const labels = dom.findAll(card, (n) => n.tagName === 'BUTTON').map((b) => dom.collectText(b).trim());
      assert.equal(labels.includes('停止'), false, `${roName} must hide 停止`);
      assert.equal(labels.includes('编辑'), false, `${roName} must hide 编辑`);
      assert.equal(labels.includes('删除'), false, `${roName} must hide 删除`);
      assert.ok(dom.collectText(card).includes('受托管'));
    }
    const v6View = await renderInterfacesTab(ctx, 'ipv6');
    const v6Rows = dom.findAll(v6View, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD');
    const v6RowBy = (n) => v6Rows.find((r) => dom.collectText(r.children[0]).includes(n));
    assert.equal(dom.findAll(v6RowBy('ZTE_PON_L2_66').children[4], (n) => n.tagName === 'BUTTON').length, 0);
    assert.ok(dom.collectText(v6RowBy('ZTE_PON_L2_66').children[4]).includes('受托管'));
    assert.equal(dom.findAll(v6RowBy('LAN').children[4], (n) => n.tagName === 'BUTTON').length, 1);
    assert.equal(dom.findAll(v6RowBy('WAN6').children[4], (n) => n.tagName === 'BUTTON').length, 1);
    v6View._cleanup?.();
    await dom.findAll(lanCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('编辑'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(store.getState().txStatus?.tx_id, 'net-lan-1');
    assert.equal(store.getState().txStatus?.deadline_remaining_s, 90);
    ifView._cleanup?.();
  } finally {
    dom.restore();
  }
});

// Helper: deterministic fake clock + timer scheduler
function installFakeTimers() {
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevSetInterval = globalThis.setInterval;
  const prevClearInterval = globalThis.clearInterval;
  const prevDateNow = Date.now;
  let now = 1_700_000_000_000;
  let nextId = 1;
  const timers = new Map();
  globalThis.Date.now = () => now;
  globalThis.setTimeout = (fn, ms = 0) => {
    const id = nextId++;
    const delay = Math.max(0, Number(ms) || 0);
    timers.set(id, { fn, due: now + delay, ms: delay, interval: false });
    return id;
  };
  globalThis.clearTimeout = (id) => { timers.delete(id); };
  globalThis.setInterval = (fn, ms = 0) => {
    const id = nextId++;
    const delay = Math.max(1, Number(ms) || 1);
    timers.set(id, { fn, due: now + delay, ms: delay, interval: true });
    return id;
  };
  globalThis.clearInterval = (id) => { timers.delete(id); };
  const flushMicrotasks = async (n = 8) => { for (let i = 0; i < n; i += 1) await Promise.resolve(); };
  async function stepNext() {
    if (!timers.size) return false;
    let bestId = null;
    let best = null;
    for (const [id, entry] of timers.entries()) {
      if (!best || entry.due < best.due) { bestId = id; best = entry; }
    }
    now = Math.max(now, best.due);
    if (best.interval) best.due = now + best.ms;
    else timers.delete(bestId);
    await best.fn();
    await flushMicrotasks();
    return true;
  }
  async function advanceBy(ms) {
    const target = now + ms;
    let ran = 0;
    while (timers.size && ran < 1000) {
      let best = null;
      for (const entry of timers.values()) if (!best || entry.due < best.due) best = entry;
      if (!best || best.due > target) break;
      await stepNext();
      ran += 1;
    }
    now = Math.max(now, target);
    await flushMicrotasks();
  }
  return {
    get pendingCount() { return timers.size; },
    pollPendingCount() { return [...timers.values()].filter((t) => !t.interval && t.ms <= 2000).length; },
    intervalCount() { return [...timers.values()].filter((t) => t.interval).length; },
    get now() { return now; },
    jumpClock(ms) { now += Number(ms) || 0; },
    stepNext,
    advanceBy,
    flushMicrotasks,
    restore() {
      globalThis.setTimeout = prevSetTimeout;
      globalThis.clearTimeout = prevClearTimeout;
      globalThis.setInterval = prevSetInterval;
      globalThis.clearInterval = prevClearInterval;
      globalThis.Date.now = prevDateNow;
    },
  };
}

test('app-shell and multiwan single confirmation banner sends tx_id/tx_kind, disables on expiry, and shows single failure alert', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let revertedEvents = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedEvents += 1; });
  try {
    const mwStore = createStore();
    let mwModeGet = 0;
    const mkMwJson = (body) => ({
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    const mwCtx = {
      store: mwStore,
      api: createApiClient({
        store: mwStore,
        fetchImpl: async (url, init) => {
          if ((init?.method || 'GET') === 'POST') {
            return mkMwJson({ ok: true, confirm_required: true, tx_id: 'net-mw-1', tx_kind: 'net_tx', deadline_remaining_s: 90 });
          }
          if (url === '/api/wan/mode') {
            mwModeGet += 1;
            return mkMwJson({ mode: 'router', wan_proto: 'pppoe', bridge_port: 'lan1', bridge_port_candidates: ['lan2', 'lan3'], br_lan_ports: ['lan1', 'lan2', 'lan3', 'fttr0', 'pon'], available_ports: ['lan1', 'lan2', 'lan3', 'lan4'], lan_ip: '192.168.10.1' });
          }
          return mkMwJson({ lines: [] });
        },
      }),
    };
    const mwView = await renderMultiwanTab(mwCtx, 'dial');
    const mwGetsBefore = mwModeGet;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwModeGet, mwGetsBefore + 1, 'multiwan reloads on ferro:tx-reverted');
    await dom.findAll(mwView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('切换为桥接模式'))[0].click();
    const portVals = dom.findAll(mwStore.getState().modal.content, (n) => n.tagName === 'OPTION').map((o) => o.attrs?.value ?? o.value);
    assert.deepEqual(portVals, ['lan1', 'lan2', 'lan3', 'lan4']);
    await dom.findAll(mwStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认切换为桥接'))[0].click();
    assert.equal(mwStore.getState().txStatus?.tx_id, 'net-mw-1');
    assert.equal(mwStore.getState().txStatus?.tx_kind, 'net_tx');
    const mwGetsAfterSubmit = mwModeGet;
    mwView._cleanup?.();
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwModeGet, mwGetsAfterSubmit, 'multiwan unbinds ferro:tx-reverted on cleanup');

    const posts = [];
    let txRefreshCount = 0;
    let txFailRemaining = 0;
    let clearOnRefresh = false;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'net-A', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 90 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        txRefreshCount += 1;
        if (txFailRemaining > 0) {
          txFailRemaining -= 1;
          throw new Error('network restarting');
        }
        if (clearOnRefresh) store.setState({ txStatus: null });
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const api = {
      isReplayMode: () => false,
      get: async () => ({}),
      post: async (url, body) => {
        posts.push({ url, body });
        if (url === '/api/tx/confirm') throw new Error('模拟重试');
        return { ok: true };
      },
      authStatus: async () => ({ password_empty: false }),
    };
    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    const getBtns = () => {
      const banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
      assert.ok(banner, 'tx-banner must render');
      const btns = dom.findAll(banner, (n) => n.tagName === 'BUTTON');
      return { confirmBtn: btns[0], rollbackBtn: btns[1] };
    };
    let { confirmBtn, rollbackBtn } = getBtns();
    await confirmBtn.click();
    assert.deepEqual(posts[0], { url: '/api/tx/confirm', body: { tx_id: 'net-A', tx_kind: 'net_tx' } });
    assert.equal(confirmBtn.disabled, false);
    const revBefore = revertedEvents;
    await rollbackBtn.click();
    assert.deepEqual(posts[1], { url: '/api/tx/rollback', body: { tx_id: 'net-A', tx_kind: 'net_tx' } });
    assert.equal(revertedEvents, revBefore + 1, 'rollback emits ferro:tx-reverted');

    const prevRef = txRefreshCount;
    clearOnRefresh = true;
    store.setState({ txStatus: { tx_id: 'net-B', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 3 } });
    await ft.flushMicrotasks();
    ({ confirmBtn, rollbackBtn } = getBtns());
    await ft.advanceBy(3500);
    assert.equal(confirmBtn.disabled, true);
    assert.equal(rollbackBtn.disabled, true);
    assert.equal(ft.intervalCount(), 0);
    assert.equal(txRefreshCount, prevRef + 1);
    assert.equal(revertedEvents, revBefore + 2, 'expiry revert emits ferro:tx-reverted');

    // Expiry retries every 3s on transient failure then emits ferro:tx-reverted when cleared
    const prevRefRetry = txRefreshCount;
    txFailRemaining = 2;
    clearOnRefresh = true;
    store.setState({ txStatus: { tx_id: 'net-C', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied', deadline_remaining_s: 1 } });
    await ft.flushMicrotasks();
    await ft.advanceBy(7500);
    assert.equal(txRefreshCount, prevRefRetry + 3);
    assert.equal(revertedEvents, revBefore + 3, 'retry after failure emits ferro:tx-reverted');

    // interfaces.js reloads on ferro:tx-reverted and unbinds on _cleanup
    let ifGets = 0;
    const ifCtx = {
      store: createStore(),
      api: { isReplayMode: () => false, get: async (u) => { if (u === '/api/wan/interfaces') ifGets += 1; return { interfaces: [], devices: [] }; }, post: async () => ({ ok: true }) },
    };
    const ifView = await renderInterfacesTab(ifCtx, 'interfaces');
    assert.equal(ifGets, 1);
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, 2);
    ifView._cleanup?.();
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, 2);

    for (const phase of ['reload_failed', 'rollback_failed']) {
      store.setState({ txStatus: { tx_id: 'net-F', tx_kind: 'net_tx', phase, detail: `err-${phase}` } });
      await ft.flushMicrotasks();
      assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0);
      const alerts = dom.findAll(root, (n) => String(n.className).includes('alert-danger'));
      assert.equal(alerts.length, 1);
      assert.ok(dom.collectText(alerts[0]).includes(`err-${phase}`));
    }
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('MLO state, reversed radios, third-party readonly, sae/sae-compat, EHT-only modes, 1-click enable and snapshot restore', async () => {
  const emptyMlo = resolveMlo({}, []);
  assert.equal(emptyMlo.canEnable, false);
  assert.equal(emptyMlo.managed, false);

  const readyOff = resolveMlo({ managed: false, configured: false, active: false, pending: false, can_enable: true }, []);
  assert.equal(readyOff.canEnable, true);
  assert.equal(readyOff.tone, 'muted');
  assert.equal(readyOff.badgeText, '独立分频模式');

  const readyOffWithPriorErr = resolveMlo({ managed: false, configured: false, active: false, pending: false, can_enable: true, last_error: '上次 DFS 超时' }, []);
  assert.equal(readyOffWithPriorErr.canEnable, true);
  assert.equal(readyOffWithPriorErr.badgeText, '独立分频模式');

  const thirdParty = resolveMlo({ managed: false, configured: true, active: true, can_enable: false, can_disable: false, reason: '非本系统管理' }, [{ device: 'radio0,radio1', mld: 'custom0' }]);
  assert.equal(thirdParty.thirdParty, true);

  const { radio2g, radio5g, radioMap } = resolveRadios([
    { name: 'radio0', band: '5g', channel: '36', htmode: 'EHT160' },
    { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40' },
  ]);
  assert.equal(radio2g.name, 'radio1');
  assert.equal(radio5g.name, 'radio0');
  assert.equal(bandOf({ device: 'radio1' }, radioMap), '2g');
  assert.equal(bandOf({ device: 'radio0' }, radioMap), '5g');

  const ssids = [
    { uci_section: 'zmesh_iot_radio0', name: 'zmesh_iot_radio0', device: 'radio1', ssid: 'MyIoT', disabled: false, ap_enabled: true, role: 'iot', is_primary: false },
    { uci_section: 'default_radio1', name: 'default_radio1', device: 'radio1', ssid: 'Home-2G', encryption: 'psk2', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
    { uci_section: 'default_radio0', name: 'default_radio0', device: 'radio0', ssid: 'Home-5G', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
  ];
  assert.equal(pickPrimarySsid(ssids, radioMap, '2g').uci_section, 'default_radio1');
  assert.equal(pickPrimarySsid(ssids, radioMap, '5g').uci_section, 'default_radio0');

  const foreignMld = { section: 'custom_mld', uci_section: 'custom_mld', name: 'custom_mld', device: 'radio0,radio1', mld: 'custom0', role: 'mlo', readonly: true, ssid: 'ForeignMLD', encryption: 'sae', disabled: false, ap_enabled: true };
  const managedMld = { section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', mld: 'zte-mld0', role: 'mlo', managed: true, readonly: true, ssid: 'RealMLO', encryption: 'sae-compat', has_key: true, disabled: false, hidden: true, ap_enabled: true };
  assert.equal(pickPrimaryMlo([foreignMld, managedMld], [foreignMld, managedMld]).name, 'zte_wifi7_mlo');
  assert.equal(pickPrimaryMlo([foreignMld], [foreignMld]), null);

  const dom = installMiniDom();
  try {
    // 1a. Streamlined 1-click enable: no mandatory WPA3 checkbox block, defaults to sae-compat & 5g source,
    // sends disable_80211r: true + upgrade_wpa3: true automatically, shows calm 1-line 802.11r hint
    const store = createStore();
    const posts = [];
    const ctxOff = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '5g', channel: '52', htmode: 'EHT160', ap_enabled: true },
                { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40', ap_enabled: true },
              ],
              wifi7_live: {
                mlo: {
                  managed: false, configured: false, active: false, pending: false,
                  can_enable: true, can_disable: false,
                  required_confirmations: [],
                  last_error: 'DFS 启动失败已回滚',
                },
              },
            }
          : url === '/api/wireless/ssids'
            ? { ssids }
            : url === '/api/wireless/roaming'
              ? { ieee80211r: true }
              : {}),
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, pending: false }; },
      },
    };
    const offView = await renderRadiosTab(ctxOff);
    const offTxt = dom.collectText(offView);
    assert.ok(offTxt.includes('独立分频模式'));
    assert.ok(offTxt.includes('DFS 启动失败已回滚'));
    const openBtn = dom.findAll(offView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0];
    assert.equal(openBtn.disabled, false);
    await openBtn.click();
    const modal = store.getState().modal;
    const modalTxt = dom.collectText(modal.content);
    assert.ok(modalTxt.includes('开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 入口，关闭时可无损恢复原配置'));
    assert.ok(modalTxt.includes('将自动临时关闭 802.11r 快速漫游，关闭 MLO 后自动恢复'));
    assert.equal(dom.findAll(modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox').length, 0, 'must not have any mandatory checkbox gate');
    const encPick = dom.findAll(modal.content, (n) => n.tagName === 'SELECT')[0];
    assert.equal(encPick.value, 'sae-compat', 'WPA2/mixed setup must default to sae-compat');
    assert.ok(modalTxt.includes('RSN Override 2'));
    assert.ok(modalTxt.includes('纯 WPA3-SAE'));
    const r5g = dom.findAll(modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '5g')[0];
    assert.equal(r5g.checked, true, '5G source radio must be pre-selected');
    const okBtn = dom.findAll(modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0];
    await okBtn.click();
    assert.equal(posts.length, 1, 'must enable MLO in 1 click without checkbox gate');
    assert.deepEqual(posts[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae-compat', source_band: '5g',
    });

    // Switching to 2.4G source and pure sae is respected
    posts.length = 0;
    await openBtn.click();
    const modal2 = store.getState().modal;
    const encPick2 = dom.findAll(modal2.content, (n) => n.tagName === 'SELECT')[0];
    encPick2.value = 'sae';
    await encPick2.dispatch('change');
    const r2g = dom.findAll(modal2.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band' && n.attrs?.value === '2g')[0];
    r2g.checked = true; await r2g.dispatch('change');
    await dom.findAll(modal2.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(posts[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae', source_band: '2g',
    });

    // 1b. Pure WPA3-SAE identical dual-band setup defaults to sae and hides source picker & 802.11r hint
    const storeSae = createStore();
    const postsSae = [];
    const pureSaeSsids = [
      { uci_section: 'default_radio1', name: 'default_radio1', device: 'radio1', ssid: 'Home-WiFi', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
      { uci_section: 'default_radio0', name: 'default_radio0', device: 'radio0', ssid: 'Home-WiFi', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true, role: 'primary', is_primary: true },
    ];
    const saeView = await renderRadiosTab({
      store: storeSae,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '5g', channel: '36', htmode: 'EHT160', ap_enabled: true },
                { name: 'radio1', band: '2g', channel: '6', htmode: 'EHT40', ap_enabled: true },
              ],
              wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } },
            }
          : url === '/api/wireless/ssids' ? { ssids: pureSaeSsids } : { ieee80211r: false }),
        post: async (url, body) => { postsSae.push({ url, body }); return { ok: true, pending: false }; },
      },
    });
    await dom.findAll(saeView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0].click();
    const saeModal = storeSae.getState().modal;
    assert.equal(dom.findAll(saeModal.content, (n) => n.tagName === 'SELECT')[0].value, 'sae');
    assert.equal(dom.findAll(saeModal.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-source-band').length, 0);
    assert.equal(dom.collectText(saeModal.content).includes('802.11r'), false);
    await dom.findAll(saeModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    assert.deepEqual(postsSae[0].body, {
      action: 'set_mlo', mlo: true, enabled: true,
      disable_80211r: true, upgrade_wpa3: true, encryption: 'sae',
    });
    saeView._cleanup();
    offView._cleanup();

    // 2. Managed MLO unified card: EHT-only htmodes, sae-compat preselected, blank-password save, third-party MLD readonly, disable snapshot restore
    posts.length = 0;
    const storeOn = createStore();
    const ctxOn = {
      store: storeOn,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? {
              radios: [
                { name: 'radio0', band: '2g', channel: '6', htmode: 'HE20', country: 'CN', ap_enabled: true },
                { name: 'radio1', band: '5g', channel: '36', htmode: 'VHT80', country: 'CN', ap_enabled: true },
              ],
              wifi7_live: {
                mlo: {
                  managed: true, configured: true, active: true, pending: false, links: 2,
                  can_disable: true, restore_mode: 'split', snapshot_available: true,
                  ifname: 'zte-mld0', ssid: 'RealMLO', encryption: 'sae-compat',
                },
              },
            }
          : url === '/api/wireless/ssids' ? { ssids: [foreignMld, managedMld] } : {}),
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, pending: false }; },
      },
    };
    const onView = await renderRadiosTab(ctxOn);
    const form = dom.findAll(onView, (n) => n.tagName === 'FORM')[0];
    const optVals = dom.findAll(form, (n) => n.tagName === 'OPTION').map((o) => o.attrs?.value ?? o.value);
    assert.equal(optVals.includes('HE20'), false);
    assert.equal(optVals.includes('VHT80'), false);
    assert.ok(optVals.includes('EHT40') && optVals.includes('EHT160'));
    const mloSelect = dom.findAll(form, (n) => n.tagName === 'SELECT').find((s) => dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'sae-compat').length > 0);
    assert.equal(mloSelect.value, 'sae-compat');
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.action, 'save_mlo_unified');
    assert.equal(posts[0].body.encryption, 'sae-compat');
    assert.equal(posts[0].body.hidden, true);
    assert.equal('key' in posts[0].body, false);

    const foreignRow = dom.findAll(onView, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD').find((r) => dom.collectText(r.children[0]).includes('ForeignMLD'));
    assert.ok(foreignRow && dom.collectText(foreignRow).includes('第三方 MLD · 只读'));
    assert.equal(dom.findAll(foreignRow.children[4], (n) => n.tagName === 'BUTTON').length, 0);

    posts.length = 0;
    const mloSw = dom.findAll(onView, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0];
    await mloSw.dispatch('change');
    const disModal = storeOn.getState().modal;
    assert.ok(dom.collectText(disModal.content).includes('恢复开启 MLO 前的旧配置'));
    await dom.findAll(disModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭 MLO'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'set_mlo', mlo: false, enabled: false, keep_current_creds: true });
    posts.length = 0;
    await mloSw.dispatch('change');
    const disModal2 = storeOn.getState().modal;
    const restoreOld = dom.findAll(disModal2.content, (n) => n.tagName === 'INPUT' && n.attrs?.name === 'mlo-restore-creds' && n.attrs?.value === 'false')[0];
    restoreOld.checked = true; await restoreOld.dispatch('change');
    await dom.findAll(disModal2.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭 MLO'))[0].click();
    assert.deepEqual(posts[0].body, { action: 'set_mlo', mlo: false, enabled: false, keep_current_creds: false });
    onView._cleanup();

    // 3. Missing primaryMlo disables unified save
    const ctxMiss = {
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/radios'
          ? { radios: [radio2g, radio5g], wifi7_live: { mlo: { managed: true, configured: true, active: true, pending: false, links: 2, can_disable: true, ifname: 'zte-mld0', ssid: 'RealMLO' } } }
          : { ssids: [] }),
        post: async () => ({ ok: true }),
      },
    };
    const missView = await renderRadiosTab(ctxMiss);
    assert.equal(dom.findAll(dom.findAll(missView, (n) => n.tagName === 'FORM')[0], (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, true);
    missView._cleanup();
  } finally {
    dom.restore();
  }
});

test('MLO finite polling avoids false green, finishes on matching op, and stops cleanly at timeout', async () => {
  const readyRadios = [
    { name: 'radio0', band: '5g', disabled: false, ap_enabled: true },
    { name: 'radio1', band: '2g', disabled: false, ap_enabled: true },
  ];
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: true } } } }).pending, true);
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: false, managed: true, configured: true, active: true, links: 1 } } } }).ok, false);
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { pending: false, managed: true, configured: true, active: true, links: 2 } } } }).ok, true);
  assert.equal(evaluateMloPoll({ expectMlo: false, res: { radios: readyRadios } }).status, 'unknown');
  assert.equal(evaluateMloPoll({
    expectMlo: true,
    expectedOpId: 'op-new',
    res: { wifi7_live: { mlo: { pending: false, operation_id: 'op-old', last_error: '旧失败' } } },
  }).pending, true);

  const dom = installMiniDom();
  const ft = installFakeTimers();
  try {
    // Succeeds when matching operation completes
    const storeA = createStore();
    let getCountA = 0;
    const ctxA = {
      store: storeA,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            getCountA += 1;
            if (getCountA === 1) return { radios: readyRadios, wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true } } };
            if (getCountA === 2) return { radios: readyRadios, wifi7_live: { mlo: { pending: false, operation_id: 'op-old', last_error: '旧失败' } } };
            return { radios: readyRadios, wifi7_live: { mlo: { managed: true, configured: true, active: true, links: 2, pending: false, operation_id: 'op-new', op_phase: 'succeeded', can_disable: true } } };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true }] };
        },
        post: async () => ({ ok: true, pending: true, operation_id: 'op-new' }),
      },
    };
    const vA = await renderRadiosTab(ctxA);
    vA.isConnected = true;
    await dom.findAll(vA, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启 Wi-Fi 7 MLO'))[0].click();
    await dom.findAll(storeA.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认开启 MLO'))[0].click();
    await ft.stepNext();
    assert.equal(storeA.getState().toasts.some((t) => t.message.includes('旧失败')), false);
    await ft.stepNext();
    assert.ok(storeA.getState().toasts.some((t) => t.message.includes('MLO 双链路已就绪')));
    vA._cleanup();

    // Persistent pending stops at default 40s timeout with manual refresh hint
    let callsB = 0;
    const startMs = ft.now;
    const ctxB = {
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsB += 1;
            return { radios: readyRadios, wifi7_live: { mlo: { managed: false, configured: true, active: false, pending: true, operation_id: 'op-stuck', op_target: 'enable', op_phase: 'pending' } } };
          }
          return { ssids: [] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const vB = await renderRadiosTab(ctxB);
    vB.isConnected = true;
    let guard = 0;
    while (ft.pendingCount > 0 && guard < 100) { await ft.stepNext(); guard += 1; }
    assert.equal(ft.pollPendingCount(), 0);
    assert.ok(ft.now - startMs >= 38_000 && ft.now - startMs <= 48_000, `expected ~40s timeout, got ${ft.now - startMs}ms`);
    assert.ok(callsB <= 25, `expected bounded polls (~21), got ${callsB}`);
    assert.ok(dom.collectText(vB).includes('配置较慢，请手动刷新查看'));
    vB._cleanup();

    // save_mlo_unified with stale op_phase='succeeded' + pending=true must NOT hijack old enable operation_id,
    // and auto-refresh retries are strictly bounded at 8
    const storeC = createStore();
    let callsC = 0;
    const ctxC = {
      store: storeC,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsC += 1;
            return { radios: readyRadios, wifi7_live: { mlo: { managed: true, configured: true, active: false, links: 0, pending: true, operation_id: 'op-old-en', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: true, ap_enabled: false }] };
        },
        post: async () => ({ ok: true, pending: true, operation_id: 'op-old-en' }),
      },
    };
    const vC = await renderRadiosTab(ctxC);
    vC.isConnected = true;
    await ft.advanceBy(20_000);
    assert.equal(storeC.getState().toasts.some((t) => t.message.includes('MLO 切换失败')), false);
    assert.equal(dom.collectText(vC).includes('正在开启并核验 MLO…'), false);
    assert.equal(callsC, 9, '1 initial + 8 bounded simple refreshes');
    assert.equal(ft.pollPendingCount(), 0);
    vC._cleanup();

    // Unified save hitting transient wifi lock ({pending:true, op_phase:'succeeded'}) retries and unlocks controls
    const storeD = createStore();
    let callsD = 0;
    const ctxD = {
      store: storeD,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            callsD += 1;
            const locked = callsD === 2;
            return {
              radios: readyRadios,
              wifi7_live: {
                mlo: {
                  managed: true, configured: true, active: !locked, links: locked ? 0 : 2,
                  pending: locked, operation_id: 'op-old-en', op_target: 'enable', op_phase: 'succeeded', can_disable: !locked,
                },
              },
            };
          }
          return { ssids: [{ section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', role: 'mlo', managed: true, ssid: 'MyMLO', encryption: 'sae', has_key: true, disabled: false, ap_enabled: true }] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const vD = await renderRadiosTab(ctxD);
    vD.isConnected = true;
    await dom.findAll(vD, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await ft.advanceBy(1600);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0].disabled, true);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, true);
    await ft.advanceBy(2100);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'MLO 总开关')[0].disabled, false);
    assert.equal(dom.findAll(vD, (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit')[0].disabled, false);
    assert.equal(ft.pollPendingCount(), 0);
    vD._cleanup();
  } finally {
    ft.restore();
    dom.restore();
  }
});

test('mesh preserves dual-band sae-compat and setup wizard handles MLO pending/terminal states', async () => {
  const dom = installMiniDom();
  const flush = async () => { for (let i = 0; i < 24; i += 1) await Promise.resolve(); };
  try {
    // 1. mesh.js preserves sae-compat
    const meshPosts = [];
    const mView = await renderMeshTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh'
          ? { enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller', backhaul_mode: 'auto', smart_connect: false, ssid: 'Mesh2G', ssid_5g: 'Mesh5G', encryption: 'sae-compat', encryption_5g: 'sae-compat', has_passphrase: true, has_passphrase_5g: true, nodes: [], discovered: [] }
          : { clients: [] }),
        post: async (url, body) => { meshPosts.push({ url, body }); return { ok: true }; },
      },
    });
    const encSels = dom.findAll(mView, (n) => n.tagName === 'SELECT').filter((s) => dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'sae-compat').length > 0);
    assert.equal(encSels.length, 2);
    await dom.findAll(mView, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await flush();
    assert.equal(meshPosts[0].body.encryption, 'sae-compat');
    assert.equal(meshPosts[0].body.encryption_5g, 'sae-compat');

    // 1b. mesh.js synthesizes 5G SSID when smart_connect=false and ssid_5g is blank so encryption_5g isn't dropped
    const meshPostsBlank = [];
    const mViewBlank = await renderMeshTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh'
          ? { enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller', backhaul_mode: 'auto', smart_connect: false, ssid: 'HomeMesh', ssid_5g: '', encryption: 'sae-mixed', encryption_5g: 'sae-compat', has_passphrase: true, nodes: [], discovered: [] }
          : { clients: [] }),
        post: async (url, body) => { meshPostsBlank.push({ url, body }); return { ok: true }; },
      },
    });
    await dom.findAll(mViewBlank, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await flush();
    assert.equal(meshPostsBlank[0].body.ssid_5g, 'HomeMesh-5G');
    assert.equal(meshPostsBlank[0].body.encryption_5g, 'sae-compat');

    // 2. setup.js resolveSetupMlo + pending blocks duplicate submit + matching terminal updates receipt
    assert.equal(resolveSetupMlo({ wifi_mlo_managed: false, wifi_mlo_can_enable: false, wifi_mlo_last_error: 'MLO 失败' }).lastError, 'MLO 失败');
    assert.equal(resolveSetupMlo({ wifi_mlo: true, wifi_mlo_active: true, wifi_mlo_supported: true }).canEnable, false);

    const posts = [];
    let auditState = {
      score: 80, issue_count: 1, optimal_count: 2, setup_completed: false,
      checks: [{ id: 'wifi', title: 'Wi-Fi 7', status: 'warn', current: 'auto', recommended: '36', auto_fixable: true }],
      current: { wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } } },
    };
    const store = createStore();
    const view = await renderSetupWizardView({
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url.includes('audit') ? auditState : { targets: [] }),
        post: async (url, body) => {
          posts.push({ url, body });
          return { ok: true, pending: true, operation_id: 'op-setup-1', applied_count: 0, skipped_count: 0, failed_count: 0, steps: [{ id: 'mlo', title: 'MLO', status: 'pending', pending: true, detail: '切换中' }] };
        },
      },
    });
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '3')[0].click();
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用推荐配置'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认应用'))[0].click();
    await flush();
    assert.equal(posts.length, 1);
    const pendingBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('MLO 切换中…'))[0];
    assert.equal(pendingBtn.disabled, true);
    await pendingBtn.click();
    assert.equal(posts.length, 1);

    auditState = {
      ...auditState,
      current: { wifi7_live: { mlo: { managed: true, configured: true, active: false, links: 1, pending: false, operation_id: 'op-setup-1', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } },
    };
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('重新体检'))[0].click();
    await flush();
    const warnTxt = dom.collectText(view);
    assert.equal(warnTxt.includes('已应用'), false, 'active=false/links=1 must not show green 已应用');
    assert.ok(warnTxt.includes('部分失败') && warnTxt.includes('active=false, links=1'));

    // Re-verify normal succeeded dual-link case
    const storeOk = createStore();
    let okAudit = {
      score: 80, issue_count: 1, optimal_count: 2, setup_completed: false,
      checks: [{ id: 'wifi', title: 'Wi-Fi 7', status: 'warn', current: 'auto', recommended: '36', auto_fixable: true }],
      current: { wifi7_live: { mlo: { managed: false, configured: false, active: false, pending: false, can_enable: true, required_confirmations: [] } } },
    };
    const vOk = await renderSetupWizardView({
      store: storeOk,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url.includes('audit') ? okAudit : { targets: [] }),
        post: async () => ({ ok: true, pending: true, operation_id: 'op-setup-2', applied_count: 0, skipped_count: 0, failed_count: 0, steps: [{ id: 'mlo', title: 'MLO', status: 'pending', pending: true, detail: '切换中' }] }),
      },
    });
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && n.dataset?.step === '3')[0].click();
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用推荐配置'))[0].click();
    await dom.findAll(storeOk.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认应用'))[0].click();
    await flush();
    okAudit = {
      ...okAudit,
      current: { wifi7_live: { mlo: { managed: true, configured: true, active: true, links: 2, pending: false, operation_id: 'op-setup-2', op_target: 'enable', op_phase: 'succeeded', can_disable: true } } },
    };
    await dom.findAll(vOk, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('重新体检'))[0].click();
    await flush();
    assert.ok(dom.collectText(vOk).includes('已应用'));
  } finally {
    dom.restore();
  }
});

test('app-shell tx expiry uses single non-overlapping retry chain on pending+1s, recovers after +12s outage, and leaves zero timers on destroy', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  const mkApi = () => ({
    isReplayMode: () => false,
    get: async () => ({}),
    post: async () => ({ ok: true }),
    authStatus: async () => ({ password_empty: false }),
  });
  const mkStore = (txStatus) => createStore({
    auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    txStatus,
  });
  let revertedEvents = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedEvents += 1; });
  try {
    // 1. Codex 2A P1-04 exact repro: 90s expiry returns pending + deadline_remaining_s=1,
    // then network drops until +12s (102s) and recovers to idle.
    const t0 = ft.now;
    const txBase = { tx_id: 'net-P104', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store1 = mkStore({ ...txBase, deadline_remaining_s: 90 });
    const reqTimesSec = [];
    let networkRecovered = false;
    store1.bindHooks({
      refreshTxStatus: async () => {
        const elapsedSec = Math.round((ft.now - t0) / 1000);
        reqTimesSec.push(elapsedSec);
        if (reqTimesSec.length === 1) {
          const pendingOne = { ...txBase, deadline_remaining_s: 1 };
          store1.setState({ txStatus: pendingOne });
          return pendingOne;
        }
        if (!networkRecovered) throw new Error('network down');
        store1.setState({ txStatus: null });
        return null;
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell1 = mountAppShell({ rootEl: document.createElement('div'), store: store1, api: mkApi() });
    await ft.advanceBy(90_000);
    assert.deepEqual(reqTimesSec, [90], 'expiry triggers single initial refresh at 90s');
    assert.equal(ft.pendingCount, 1, 'only the single 1s countdown timer may remain active after pending+1s');
    assert.equal(ft.intervalCount(), 1);
    assert.equal(revertedEvents, 0);

    await ft.advanceBy(12_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100], 'single retry chain must not overlap at 93/96/99s');
    assert.equal(ft.pendingCount, 1, 'only one retry timeout must remain scheduled');
    assert.equal(ft.intervalCount(), 0);
    networkRecovered = true;
    await ft.advanceBy(2_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100, 103]);
    assert.equal(revertedEvents, 1, 'must emit ferro:tx-reverted once network recovers after +12s');
    assert.equal(ft.intervalCount(), 0);
    await ft.advanceBy(2_000);
    assert.deepEqual(reqTimesSec, [90, 91, 94, 97, 100, 103], 'no extra tx retries after recovery');
    assert.equal(ft.pendingCount, 0);
    shell1.destroy();

    // 2. Destroy at 90s + 1s (after retry scheduled) leaves zero dangling timers
    const tx2 = { tx_id: 'net-D1', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store2 = mkStore({ ...tx2, deadline_remaining_s: 90 });
    let calls2 = 0;
    store2.bindHooks({
      refreshTxStatus: async () => {
        calls2 += 1;
        if (calls2 === 1) {
          const pendingOne = { ...tx2, deadline_remaining_s: 1 };
          store2.setState({ txStatus: pendingOne });
          return pendingOne;
        }
        throw new Error('offline');
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell2 = mountAppShell({ rootEl: document.createElement('div'), store: store2, api: mkApi() });
    await ft.advanceBy(91_000);
    assert.equal(calls2, 2);
    shell2.destroy();
    const timersAfterDestroy = ft.pendingCount;
    assert.equal(timersAfterDestroy, 0);
    await ft.advanceBy(30_000);
    assert.equal(calls2, 2);
    assert.equal(revertedEvents, 1);

    // 3. Destroy while refreshTxStatus() is in flight prevents resolving promise from arming new timers
    const tx3 = { tx_id: 'net-D2', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store3 = mkStore({ ...tx3, deadline_remaining_s: 90 });
    let resolveInFlight;
    store3.bindHooks({
      refreshTxStatus: () => new Promise((resolve) => { resolveInFlight = resolve; }),
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell3 = mountAppShell({ rootEl: document.createElement('div'), store: store3, api: mkApi() });
    await ft.advanceBy(91_000);
    shell3.destroy();
    assert.equal(ft.pendingCount, 0);
    resolveInFlight({ ...tx3, deadline_remaining_s: 1 });
    await ft.flushMicrotasks();
    assert.equal(ft.pendingCount, 0);
    assert.equal(revertedEvents, 1);

    // 4. Server repeatedly returning pending + deadline_remaining_s=1 stays bounded (no infinite 1s loop)
    const tx4 = { tx_id: 'net-LOOP', tx_kind: 'net_tx', phase: 'pending_confirm', state: 'applied' };
    const store4 = mkStore({ ...tx4, deadline_remaining_s: 90 });
    let calls4 = 0;
    store4.bindHooks({
      refreshTxStatus: async () => {
        calls4 += 1;
        const stuck = { ...tx4, deadline_remaining_s: 1 };
        store4.setState({ txStatus: stuck });
        return stuck;
      },
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const shell4 = mountAppShell({ rootEl: document.createElement('div'), store: store4, api: mkApi() });
    await ft.advanceBy(150_000);
    assert.equal(calls4, 7, '1 initial + 1 single countdown wait + 5 bounded retries');
    assert.equal(ft.pendingCount, 0);
    assert.equal(revertedEvents, 1);
    shell4.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('topicsForRoute covers all 9 domains / 35 SIDEBAR_SUBMENUS routes and deep-link aliases with valid canonical topics', () => {
  const domainKeys = Object.keys(SIDEBAR_SUBMENUS);
  assert.equal(domainKeys.length, 9);
  assert.deepEqual(domainKeys, NAV_DOMAINS.map((d) => d.key));

  const sidebarRoutes = domainKeys.flatMap((d) => SIDEBAR_SUBMENUS[d].map((item) => item.route));
  assert.equal(sidebarRoutes.length, 35, `expected 35 SIDEBAR_SUBMENUS routes, got ${sidebarRoutes.length}`);
  assert.equal(Object.keys(ROUTE_TOPIC_MAP).length, 35);

  const sseRust = fs.readFileSync(path.join(REPO_ROOT, 'package/zte/zte-rs/crates/ferro-apid/src/sse.rs'), 'utf8');
  const allTopicsBlock = sseRust.match(/pub const ALL_TOPICS:[\s\S]*?=\s*&\[([\s\S]*?)\];/);
  assert.ok(allTopicsBlock, 'ALL_TOPICS table must exist in ferro-apid/src/sse.rs');
  const backendTopics = [...allTopicsBlock[1].matchAll(/\(TOPIC_[A-Z0-9_]+,\s*"([a-z0-9_]+)"\)/g)].map((m) => m[1]);
  assert.equal(backendTopics.length, 38, `expected 38 canonical backend SSE topics, got ${backendTopics.length}`);
  const canonicalTopicSet = new Set(backendTopics);

  const sse = createSseClient({ store: createStore() });
  const sseEventSet = new Set(sse.canonicalEvents);
  assert.ok(sseEventSet.has('stream.hello'), 'sse.js must listen for stream.hello');
  for (const topic of canonicalTopicSet) {
    assert.ok(sseEventSet.has(`${topic}.delta`), `sse.js missing canonical delta listener for ${topic}.delta`);
  }

  for (const route of sidebarRoutes) {
    assert.equal(Object.hasOwn(ROUTE_TOPIC_MAP, route), true, `ROUTE_TOPIC_MAP missing sidebar route: ${route}`);
    const topics = topicsForRoute(parseHash(`#${route}`));
    assert.deepEqual(topics, ROUTE_TOPIC_MAP[route], `topicsForRoute mismatch for ${route}`);
    assert.notEqual(topics, ROUTE_TOPIC_MAP[route], `topicsForRoute must return a copy for ${route}`);
    if (route === 'lab/blackbox') {
      assert.deepEqual(topics, []);
    } else {
      assert.ok(topics.length > 0, `expected non-empty topics for ${route}`);
    }
    for (const t of topics) {
      assert.ok(canonicalTopicSet.has(t), `invalid topic "${t}" returned for ${route}`);
      assert.ok(sseEventSet.has(`${t}.delta`), `unregistered delta event "${t}.delta" for ${route}`);
    }
  }

  // Deep-link aliases & explicit zero-topic routes
  assert.deepEqual(topicsForRoute(parseHash('#system/processes')), ['processes']);
  assert.deepEqual(topicsForRoute(parseHash('#services/access-pppoe')), ['pppoe']);
  assert.deepEqual(topicsForRoute({ domain: 'services', subRoute: 'pppoe' }), ['pppoe']);
  assert.deepEqual(topicsForRoute({ domain: 'services', subRoute: 'portal' }), ['portal']);
  assert.deepEqual(topicsForRoute(parseHash('#system/setup')), []);
  assert.deepEqual(topicsForRoute(parseHash('#lab/blackbox')), []);
  assert.deepEqual(topicsForRoute(parseHash('#overview/timemachine')), []);
  assert.deepEqual(topicsForRoute(parseHash('#security/pppoe')), ['pppoe']);
  assert.deepEqual(topicsForRoute(parseHash('#security/portal')), ['portal']);
  assert.deepEqual(topicsForRoute(parseHash('#wan/ipv6')), ['interfaces']);
  assert.deepEqual(topicsForRoute(parseHash('#wireless/wifi7')), ['radios']);
  assert.deepEqual(topicsForRoute(parseHash('#system/cron')), ['sys_services']);

  // Every canonical route in route-registry must also resolve only to valid canonical topics
  for (const r of getAllCanonicalRoutes()) {
    const topics = topicsForRoute(parseHash(`#${r.route}`));
    for (const t of topics) {
      assert.ok(canonicalTopicSet.has(t), `canonical route ${r.route} resolved invalid topic "${t}"`);
    }
  }
});

test('SSE client handles stream.hello, dynamic setTopics deduplication, setPaused toggle, and onTopic/wildcard dispatch', async () => {
  const store = createStore();
  const posts = [];
  const api = {
    post: async (url, body, opts) => {
      posts.push({ url, body, opts });
      return { ok: true };
    },
  };

  let capturedUrl = '';
  let capturedOpts = null;
  const listeners = new Map();
  class FakeES {
    constructor(url, opts) {
      capturedUrl = url;
      capturedOpts = opts;
      this.readyState = 1;
    }
    addEventListener(name, fn) { listeners.set(name, fn); }
    close() { this.readyState = 2; }
  }

  const sse = createSseClient({ store, api, EventSourceImpl: FakeES });
  try {
    assert.equal(sse.connect(['pon']), true);
    assert.equal(capturedUrl, '/api/stream?topics=pon');
    assert.equal(capturedUrl.includes('token='), false);
    assert.equal(capturedOpts?.withCredentials, true);
    assert.equal(posts.length, 0);

    // stream.hello establishes stream_id without redundant POST when server topics match desired topics
    listeners.get('stream.hello')({
      lastEventId: '1',
      data: JSON.stringify({ stream_id: 7, topics: ['pon'] }),
    });
    assert.equal(sse.getStreamId(), 7);
    assert.equal(posts.length, 0);

    // Dynamic setTopics sends POST /api/stream/topics and deduplicates identical sets
    await sse.setTopics(['mesh', 'clients']);
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/stream/topics');
    assert.deepEqual(posts[0].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: false });
    assert.equal(posts[0].opts?.keepCache, true);
    assert.equal(posts[0].opts?.allowInReplay, true);

    await sse.setTopics(['mesh', 'clients']);
    assert.equal(posts.length, 1, 'identical setTopics call must be deduplicated');

    // Pause updates store.livePaused and sends empty topics list; resume restores topics with refresh: true
    sse.setPaused(true);
    await Promise.resolve();
    assert.equal(store.getState().livePaused, true);
    assert.equal(sse.isPaused(), true);
    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1].body, { stream_id: 7, topics: [], refresh: false });

    sse.setPaused(true);
    await Promise.resolve();
    assert.equal(posts.length, 2, 'repeated setPaused(true) must be a no-op');

    sse.setPaused(false);
    await Promise.resolve();
    assert.equal(store.getState().livePaused, false);
    assert.equal(sse.isPaused(), false);
    assert.equal(posts.length, 3);
    assert.deepEqual(posts[2].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: true });

    // Order-insensitive deduplication and explicit refresh override
    await sse.setTopics(['clients', 'mesh']);
    assert.equal(posts.length, 3, 'reordered identical topic set must be deduplicated');
    await sse.setTopics(['mesh', 'clients'], { refresh: true });
    assert.equal(posts.length, 4);
    assert.deepEqual(posts[3].body, { stream_id: 7, topics: ['mesh', 'clients'], refresh: true });

    // onTopic exact and '*' wildcard dispatch + unsubscribe
    const ponCalls = [];
    const wildCalls = [];
    const unsubPon = sse.onTopic('pon.delta', (payload, evName, seq) => {
      ponCalls.push({ payload, evName, seq });
    });
    const unsubWild = sse.onTopic('*', (evName, payload, seq) => {
      wildCalls.push({ evName, payload, seq });
    });

    listeners.get('pon.delta')({
      lastEventId: '11',
      data: JSON.stringify({ state: 'O5', rx_dbm: -19.2 }),
    });
    assert.deepEqual(ponCalls, [{ payload: { state: 'O5', rx_dbm: -19.2 }, evName: 'pon.delta', seq: 11 }]);
    assert.deepEqual(wildCalls, [{ evName: 'pon.delta', payload: { state: 'O5', rx_dbm: -19.2 }, seq: 11 }]);
    assert.equal(store.getState().sseLastSeq, 11);

    listeners.get('mesh.delta')({
      lastEventId: '12',
      data: JSON.stringify({ nodes: 2 }),
    });
    assert.equal(ponCalls.length, 1, 'exact listener must ignore unrelated delta events');
    assert.equal(wildCalls.length, 2);
    assert.deepEqual(wildCalls[1], { evName: 'mesh.delta', payload: { nodes: 2 }, seq: 12 });

    unsubPon();
    unsubWild();
    listeners.get('pon.delta')({
      lastEventId: '13',
      data: JSON.stringify({ state: 'O5', rx_dbm: -18.8 }),
    });
    assert.equal(ponCalls.length, 1, 'unsubscribed exact listener must not fire');
    assert.equal(wildCalls.length, 2, 'unsubscribed wildcard listener must not fire');
  } finally {
    sse.disconnect();
  }
});

test('api client primeCache (consume-once), withSilentReuse, and POST cache invalidation vs keepCache', async () => {
  const store = createStore();
  let getCalls = 0;
  let postCalls = 0;
  let seq = 0;
  const api = createApiClient({
    store,
    fetchImpl: async (url, init) => {
      if (init.method === 'GET') getCalls += 1;
      if (init.method === 'POST') postCalls += 1;
      seq += 1;
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify({ url, method: init.method, seq, source: 'network' }),
      };
    },
  });

  // 1. primeCache serves primed payload with 0 fetch calls (consume-once)
  const primedIptv = { enabled: true, vlan: 43, source: 'sse-primed' };
  api.primeCache('/api/wan/iptv', primedIptv, 5000);
  const firstGet = await api.get('/api/wan/iptv');
  assert.deepEqual(firstGet, primedIptv);
  assert.equal(getCalls, 0, 'primed GET must consume cache with 0 fetch calls');

  const secondGet = await api.get('/api/wan/iptv');
  assert.equal(getCalls, 1, 'second GET after consume-once prime must hit fetch');
  assert.equal(secondGet.source, 'network');

  // 2. withSilentReuse reuses recent GET responses without calling fetch and restores depth on error
  const silentHit = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.deepEqual(silentHit, secondGet);
  assert.equal(getCalls, 1, 'withSilentReuse must serve recent GET from cache');

  await assert.rejects(
    () => api.withSilentReuse(async () => { throw new Error('render-abort'); }),
    /render-abort/
  );
  const afterErrorGet = await api.get('/api/wan/iptv');
  assert.equal(getCalls, 2, 'GET outside withSilentReuse after error must hit fetch');

  // 3. POST with { keepCache: true } preserves both recentGetCache and primedCache
  const primedDns = { upstream: ['223.5.5.5'], source: 'sse-primed' };
  api.primeCache('/api/services/dns', primedDns, 5000);
  await api.post('/api/stream/topics', { stream_id: 7, topics: ['iptv'] }, { keepCache: true });
  assert.equal(postCalls, 1);

  const reusedAfterKeep = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.deepEqual(reusedAfterKeep, afterErrorGet);
  assert.equal(getCalls, 2, 'POST with keepCache:true must keep recent GET cache');

  const dnsPrimedHit = await api.get('/api/services/dns');
  assert.deepEqual(dnsPrimedHit, primedDns);
  assert.equal(getCalls, 2, 'POST with keepCache:true must keep primed cache');

  // 4. Normal POST clears both recentGetCache and primedCache
  api.primeCache('/api/services/dhcp', { leases: [], source: 'sse-primed' }, 5000);
  await api.post('/api/wan/iptv', { enabled: false });
  assert.equal(postCalls, 2);

  const afterNormalPost = await api.withSilentReuse(() => api.get('/api/wan/iptv'));
  assert.equal(getCalls, 3, 'normal POST must invalidate recent GET cache');
  assert.equal(afterNormalPost.source, 'network');

  const dhcpAfterPost = await api.get('/api/services/dhcp');
  assert.equal(getCalls, 4, 'normal POST must invalidate primed cache');
  assert.equal(dhcpAfterPost.source, 'network');

  // 5. Explicit clearCache clears both caches
  api.primeCache('/api/services/lan', { ip: '192.168.1.1', source: 'sse-primed' }, 5000);
  api.clearCache();
  const lanAfterClear = await api.withSilentReuse(() => api.get('/api/services/lan'));
  assert.equal(getCalls, 5, 'clearCache must evict primed and recent caches');
  assert.equal(lanAfterClear.source, 'network');
});

test('system panel switch applies immediately, preserves edits, ignores pending SSE and rolls back on failure', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const feedback = [];
    let fail = false;
    let onGeneral;
    const store = createStore();
    store.toast = (message, tone) => feedback.push([message, tone]);
    const host = await renderSystemView({
      store,
      sse: { onTopic: (_, fn) => { onGeneral = fn; return () => {}; } },
      api: {
        get: async () => ({ hostname: 'G100', timezone: 'CST-8', zonename: 'Asia/Shanghai', led_enabled: true }),
        post: async (url, body) => {
          posts.push([url, body]);
          if (fail) throw new Error('设备繁忙');
          return { saved: true, applied_live: true, led_enabled: body.enabled };
        },
      },
    }, 'general');
    host.firstChild.isConnected = true;
    const toggle = dom.findAll(host, (n) => n.attrs?.['aria-label'] === '面板指示灯')[0];
    const hostname = dom.findAll(host, (n) => n.value === 'G100')[0];
    hostname.value = 'unsaved';
    assert.equal(toggle.checked, true);
    toggle.checked = false;
    const pending = toggle.dispatch('change');
    assert.equal(toggle.disabled, true);
    onGeneral({ led_enabled: true });
    assert.equal(toggle.checked, false);
    await pending;
    assert.deepEqual(posts, [['/api/system/general', { action: 'set_led', enabled: false }]]);
    assert.match(dom.collectText(host), /已熄灯/);
    assert.equal(toggle.disabled, false);
    fail = true;
    toggle.checked = true;
    await toggle.dispatch('change');
    assert.equal(toggle.checked, false);
    assert.match(feedback.at(-1)[0], /设备繁忙/);
    onGeneral({ led_enabled: true });
    assert.equal(toggle.checked, true);
    assert.equal(hostname.value, 'unsaved');
    host._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('system/ota patches sys_general.delta in-place preserving update banner and app-shell omits manual live pill', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    store.bindHooks({
      refreshTxStatus: async () => {},
      navigate: () => {},
      refreshOverview: async () => {},
    });
    const listeners = new Map();
    let unsubCount = 0;
    const sse = {
      onTopic(ev, fn) {
        listeners.set(ev, fn);
        return () => {
          unsubCount += 1;
          if (listeners.get(ev) === fn) listeners.delete(ev);
        };
      },
      setTopics: async () => {},
    };
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/system/ota') {
          return {
            board_id: 'g100s-17n3',
            current_version: '5.0.6',
            boot_confirmed: true,
            phase: 'idle',
            update_available: false,
            mem_total_bytes: 512 * 1024 * 1024,
            mem_available_bytes: 256 * 1024 * 1024,
          };
        }
        if (url === '/api/system/ota?check=1') {
          return {
            board_id: 'g100s-17n3',
            current_version: '5.0.6',
            boot_confirmed: true,
            phase: 'idle',
            checked_at: 1700000100,
            update_available: false,
            check_message: '当前固件已是最新稳定版',
          };
        }
        if (url === '/api/system/general') {
          return {
            hostname: 'FerroOS-G100',
            timezone: 'CST-8',
            zonename: 'Asia/Shanghai',
            uptime_sec: 3660,
            loadavg: '0.12 0.10 0.08',
            mem_total_kib: 524288,
            mem_available_kib: 262144,
            soc_temp_millic: 48200,
            cpufreq: { cur_freq_khz: 900000, governor: 'schedutil', available_freqs_khz: [500000, 900000, 1200000] },
          };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      del: async () => ({ ok: true }),
      authStatus: async () => ({ password_empty: false }),
    };

    const host = await renderSystemView({ api, store, sse, board: { board_id: 'g100s-17n3', model: 'G100S-17N3' } }, 'ota');
    assert.equal(host._handlesSse, true, 'system/ota host must declare _handlesSse === true');
    assert.equal(typeof listeners.get('sys_general.delta'), 'function', 'system/ota must register sys_general.delta via ctx.sse.onTopic');

    const wrapBefore = host.firstChild;
    wrapBefore.isConnected = true;
    const chkBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('检查更新'))[0];
    assert.ok(chkBtn, '检查更新 button must exist');
    await chkBtn.click();

    const bannerBefore = dom.findAll(host, (n) => String(n.className).includes('alert-ok'))[0];
    assert.ok(bannerBefore, 'check-update result banner must render');
    assert.ok(dom.collectText(bannerBefore).includes('已是最新版本 5.0.6'));

    // Fire sys_general.delta and verify surgical in-place update without DOM rebuild
    listeners.get('sys_general.delta')({
      uptime_sec: 7265,
      soc_temp_millic: 61500,
      loadavg: '0.42 0.38 0.30',
      cpufreq: { cur_freq_khz: 1200000, governor: 'performance' },
    });

    assert.equal(host.firstChild, wrapBefore, 'sys_general.delta must not rebuild system/ota DOM');
    assert.equal(dom.findAll(host, (n) => n === bannerBefore).length, 1, 'check-update result banner node must be preserved');
    const updatedTxt = dom.collectText(host);
    assert.ok(updatedTxt.includes('已运行 2 小时 1 分'), `expected updated runtime in Hero, got: ${updatedTxt}`);
    assert.ok(updatedTxt.includes('61.5 °C'), `expected updated SoC temp, got: ${updatedTxt}`);
    assert.ok(updatedTxt.includes('1200 MHz'), `expected updated CPU freq, got: ${updatedTxt}`);
    assert.ok(updatedTxt.includes('当前固件已是最新稳定版'), 'check-update banner text must remain intact');

    host._cleanup?.();
    assert.equal(unsubCount, 1, 'system/ota cleanup must unsubscribe sys_general.delta');

    // Verify mountAppShell topbar renders ZERO manual live-refresh toggle pill
    const shellRoot = document.createElement('div');
    const shell = mountAppShell({ rootEl: shellRoot, store, api, sse });
    await ft.flushMicrotasks(24);
    const manualPills = dom.findAll(shellRoot, (n) => {
      const cls = String(n.className || '');
      return cls.includes('tb-live-pill') || cls.includes('live-refresh-pill');
    });
    assert.equal(manualPills.length, 0, 'topbar must render zero tb-live-pill / live-refresh-pill manual toggle buttons');
    shell.destroy();
    await ft.flushMicrotasks(24);
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('system/ota defaults keep_config=true in error/idle states even when stale keep_config=false, and inherits keep_config only in ready state', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => ({ boot_id: 'boot-test-1' }) });
  const baseGeneral = {
    hostname: 'FerroOS-G100',
    timezone: 'CST-8',
    zonename: 'Asia/Shanghai',
    uptime_sec: 1200,
    loadavg: '0.10 0.10 0.10',
    mem_total_kib: 524288,
    mem_available_kib: 262144,
  };
  const findKeepCheckbox = (root) => {
    const lbl = dom.findAll(root, (n) => n.tagName === 'LABEL' && dom.collectText(n).includes('保留当前配置'))[0];
    assert.ok(lbl, 'expected 保留当前配置 label');
    const cb = dom.findAll(lbl, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[0];
    assert.ok(cb, 'expected 保留当前配置 checkbox');
    return cb;
  };
  try {
    // 1. Error state with stale keep_config: false must still default keep checkbox to true and submit keep_config: true
    const errStore = createStore();
    const errPosts = [];
    const errHost = await renderSystemView({
      store: errStore,
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              latest_version: '5.0.6',
              boot_confirmed: true,
              phase: 'error',
              state_error: '上次下载超时',
              update_available: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async (url, body) => {
          errPosts.push({ url, body });
          return { ok: true, phase: 'downloading', keep_config: body.keep_config };
        },
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    const errCb = findKeepCheckbox(errHost);
    assert.equal(errCb.checked, true, 'error phase must default 保留当前配置 to checked even if ota.keep_config === false');
    await dom.findAll(errHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即升级'))[0].click();
    await dom.findAll(errStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始下载并升级'))[0].click();
    await ft.flushMicrotasks(24);
    assert.deepEqual(errPosts[0], { url: '/api/system/ota/apply', body: { action: 'download', keep_config: true } });
    errHost._cleanup?.();

    // 2. Idle state with stale keep_config: false also defaults keep checkbox to true
    const idleHost = await renderSystemView({
      store: createStore(),
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              latest_version: '5.0.6',
              boot_confirmed: true,
              phase: 'idle',
              update_available: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async () => ({ ok: true }),
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(idleHost).checked, true, 'idle phase must default 保留当前配置 to checked');
    idleHost._cleanup?.();

    // 3. Ready state inherits ota.keep_config === false and submits keep_config: false on apply
    const readyFalseStore = createStore();
    const readyFalsePosts = [];
    const readyFalseHost = await renderSystemView({
      store: readyFalseStore,
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              state_version: '5.0.6',
              boot_confirmed: true,
              phase: 'ready',
              ready_to_flash: true,
              keep_config: false,
            }
          : baseGeneral),
        post: async (url, body) => {
          readyFalsePosts.push({ url, body });
          return { ok: true };
        },
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(readyFalseHost).checked, false, 'ready phase must inherit ota.keep_config === false');
    await dom.findAll(readyFalseHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即刷写并重启'))[0].click();
    await dom.findAll(readyFalseStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认立即刷写'))[0].click();
    await ft.flushMicrotasks(24);
    assert.deepEqual(readyFalsePosts[0], { url: '/api/system/ota/apply', body: { action: 'apply', keep_config: false } });
    readyFalseHost._cleanup?.();

    // 4. Ready state with keep_config: true inherits checked === true
    const readyTrueHost = await renderSystemView({
      store: createStore(),
      board: { board_id: 'g100s-17n3', model: 'G100S-17N3' },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota'
          ? {
              board_id: 'g100s-17n3',
              current_version: '5.0.3',
              state_version: '5.0.6',
              boot_confirmed: true,
              phase: 'ready',
              ready_to_flash: true,
              keep_config: true,
            }
          : baseGeneral),
        post: async () => ({ ok: true }),
        del: async () => ({ ok: true }),
      },
    }, 'ota');
    assert.equal(findKeepCheckbox(readyTrueHost).checked, true, 'ready phase must inherit ota.keep_config === true');
    readyTrueHost._cleanup?.();
  } finally {
    globalThis.fetch = prevFetch;
    ft.restore();
    dom.restore();
  }
});

test('global proxy and app-store preserve & expose saved Mihomo config/subscription when binary is missing', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const savedApps = [
      {
        id: 'mihomo',
        zh_name: 'Mihomo (Clash Meta) 代理核心',
        category: 'proxy_sec',
        installed: false,
        running: false,
        enabled: true,
        has_native_config: true,
        webui_port: 0,
        webui_path: '',
        route_hint: '#security/proxy',
        mode: 'tun',
        summary: '内核未安装 · 已保留配置与订阅',
        tproxy_port: 7893,
        self_mark: '0xff',
        has_saved_config: true,
        config_bytes: 2048,
        has_sub_url: true,
        sub_url_host: 'sub.airport.example',
        sub_url_preview: 'https://sub.airport.example/***',
        sub_updated_at: 1770000123,
      },
      {
        id: 'sing-box',
        zh_name: 'Sing-box 透明代理核心',
        category: 'proxy_sec',
        installed: false,
        running: false,
        enabled: false,
        has_native_config: true,
        webui_port: 0,
        webui_path: '',
        route_hint: '#security/proxy',
        mode: 'tproxy',
        summary: '未安装',
        tproxy_port: 7895,
        self_mark: '0xff',
        has_saved_config: false,
        config_bytes: 0,
        has_sub_url: false,
        sub_url_host: '',
        sub_url_preview: '',
        sub_updated_at: 0,
      },
    ];
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/security/ipsec-gw') {
          return { installed: true, enabled: false, tunnel_up: false, route_mode: 'split' };
        }
        if (url === '/api/system/app-config?app=all') {
          return { ok: true, apps: savedApps };
        }
        if (url === '/api/system/app-config?app=mihomo') {
          return {
            ok: true,
            app: 'mihomo',
            installed: false,
            running: false,
            enabled: true,
            mode: 'tun',
            webui_port: 9090,
            tproxy_port: 7893,
            self_mark: '0xff',
            has_saved_config: true,
            has_sub_url: true,
            sub_url_host: 'sub.airport.example',
            sub_url_preview: 'https://sub.airport.example/***',
            sub_updated_at: 1770000123,
            config_path: '/etc/mihomo/config.yaml',
            config_content: 'mixed-port: 7890\nmode: rule\n',
            config_bytes: 28,
            logs: [],
          };
        }
        if (url === '/api/system/packages') {
          return { ok: true, packages: [], catalog: [] };
        }
        return {};
      },
      post: async (url, body) => {
        posts.push({ url, body });
        return { ok: true, version: 'v1.19.15', message: 'Mihomo 已安装' };
      },
    };
    const ctx = { api, store, viewState: {}, board: { board_id: 'g100s-17n3' } };

    // 1. Global Proxy view auto-selects proxy tab, displays preserved config & subscription preview,
    //    offers 查看配置 + 一键恢复内核 (never hides subscription when !installed).
    const host = await renderGlobalProxyView(ctx);
    const txt = dom.collectText(host);
    assert.equal(ctx.viewState.proxyTab, 'proxy', 'must auto-focus proxy tab when preserved config exists');
    assert.ok(txt.includes('已保留配置'), `must show preserved config indicator: ${txt}`);
    assert.ok(txt.includes('https://sub.airport.example/***'), `must show subscription preview even when !installed: ${txt}`);
    assert.ok(txt.includes('一键恢复内核'), `must show prominent kernel recovery CTA: ${txt}`);
    assert.ok(txt.includes('查看配置'), `must keep view-config entrypoint when !installed: ${txt}`);

    const offline = (node) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '离线恢复')[0];
    await offline(host).click();
    assert.ok(dom.findAll(store.getState().modal.content, (n) => n.attrs?.type === 'file').length);
    store.closeModal();

    // Clicking 查看配置 opens drawer showing saved YAML content + 一键恢复内核 button
    const viewBtn = dom.findAll(host, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '查看配置')[0];
    assert.ok(viewBtn, '查看配置 button must exist');
    await viewBtn.click();
    const drawer = store.getState().drawer;
    assert.ok(drawer && drawer.open && drawer.content, 'drawer must open for preserved uninstalled Mihomo');
    const dText = dom.collectText(drawer.content);
    assert.ok(offline(drawer.content));
    assert.ok(dText.includes('历史配置已安全保留'), `drawer must explain preserved config: ${dText}`);
    assert.ok(dText.includes('一键恢复内核'), `drawer must offer recovery button: ${dText}`);
    const textarea = dom.findAll(drawer.content, (n) => n.tagName === 'TEXTAREA')[0];
    assert.ok(textarea && textarea.value.includes('mixed-port: 7890'), 'drawer textarea must contain preserved YAML');
    store.closeDrawer();

    // 2. App Store tab also surfaces 待恢复, 查看配置, and 一键恢复内核 for uninstalled Mihomo with saved config
    const storeNode = await renderAppStoreTab(
      ctx,
      async () => {},
      {},
      { mkPills: (opts) => document.createElement('div') },
    );
    const sTxt = dom.collectText(storeNode);
    await offline(storeNode).click();
    assert.ok(dom.collectText(store.getState().modal.content).includes('SCP'));
    assert.equal(posts.length, 0, 'opening an upload dialog must not trigger an install');
    assert.ok(sTxt.includes('待恢复'), `app-store must show 待恢复 status: ${sTxt}`);
    assert.ok(sTxt.includes('内核未安装 · 已保留配置与订阅'), `app-store must show preserved summary: ${sTxt}`);
    assert.ok(sTxt.includes('查看配置'), `app-store must provide 查看配置: ${sTxt}`);
    assert.ok(sTxt.includes('一键恢复内核'), `app-store must provide 一键恢复内核: ${sTxt}`);
  } finally {
    dom.restore();
  }
});

test('Mihomo offline dialog streams Blob slices through the regular live client and checks each receipt', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const chunks = [];
    const mib = 1024 * 1024;
    let refreshed = 0;
    const api = createApiClient({ store, fetchImpl: async (url, opts) => {
      assert.ok(url.startsWith('/api/system/app-config/mihomo-upload?'));
      assert.equal(opts.method, 'POST');
      assert.equal(opts.credentials, 'same-origin');
      assert.equal(opts.headers['X-Ferro-View-Mode'], 'live');
      assert.equal(opts.headers['Content-Type'], 'application/octet-stream');
      assert.ok(opts.body instanceof Blob);
      const q = new URLSearchParams(url.split('?')[1]);
      assert.equal(+q.get('generation'), chunks.length ? 42 : 0);
      assert.equal(+q.get('offset'), chunks.length * mib);
      assert.equal(+q.get('total'), 2 * mib + 37);
      chunks.push(opts.body.size);
      const last = q.get('final') === '1';
      return new Response(JSON.stringify({
        ok: true, final: last, received_bytes: +q.get('offset') + opts.body.size,
        generation: 42, message: '已按保留配置恢复',
      }), { headers: { 'Content-Type': 'application/json' } });
    } });
    openMihomoUpload({ store, api }, async () => { refreshed += 1; });
    const { content, footer } = store.getState().modal;
    const chooser = dom.findAll(content, (n) => n.attrs?.type === 'file')[0];
    const submit = dom.findAll(footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '上传并恢复')[0];
    chooser.files = [{ size: 80 * mib + 1 }];
    await submit.click();
    assert.match(dom.collectText(content), /80 MiB/);
    assert.equal(chunks.length, 0);
    chooser.files = [new Blob([new Uint8Array(2 * mib + 37)])];
    await submit.click();
    assert.deepEqual(chunks, [mib, mib, 37]);
    assert.equal(dom.findAll(content, (n) => n.tagName === 'PROGRESS')[0].value, 100);
    assert.match(dom.collectText(content), /已按保留配置恢复/);
    assert.equal(refreshed, 1);
    assert.equal(submit.disabled, true);
    await assert.rejects(uploadMihomo({ post: async () => ({ ok: true, received_bytes: 0 }) },
      chooser.files[0], () => {}), /进度不匹配/);
    store.closeModal();
    store.setState({ viewMode: 'replay' });
    openMihomoUpload({ store, api }, () => {});
    assert.equal(store.getState().modal.open, false);
  } finally {
    dom.restore();
  }
});

test('Tailscale defaults router DNS control off, supports opt-in and renders saved value', async () => {
  const dom = installMiniDom();
  try {
    for (const enabled of [undefined, true]) {
      const store = createStore();
      let saved = null;
      const api = {
        get: async (url) => {
          if (url === '/api/system/packages') return { packages: [], catalog: [] };
          if (url.endsWith('app=all')) return { apps: [{ id: 'tailscale', installed: true, zh_name: 'Tailscale' }] };
          return { app: 'tailscale', installed: true, accept_dns: enabled };
        },
        post: async (_url, body) => { saved = body; return { ok: true, app: 'tailscale', ...body }; },
      };
      const host = await renderAppStoreTab({ api, store }, async () => {}, {}, { mkPills: () => document.createElement('div') });
      const button = (node, text) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === text)[0];
      await button(host, '配置').click();
      const { content, footer } = store.getState().modal;
      const label = dom.findAll(content, (n) => n.tagName === 'LABEL' && dom.collectText(n).includes('accept-dns'))[0];
      assert.match(dom.collectText(label), /透明代理/);
      const toggle = dom.findAll(label, (n) => n.tagName === 'INPUT')[0];
      assert.equal(toggle.checked, Boolean(enabled));
      toggle.checked = !toggle.checked;
      await button(footer, '应用并上线').click();
      assert.equal(saved.accept_dns, !enabled);
      assert.equal(saved.action, 'save');
    }
  } finally {
    dom.restore();
  }
});

// ============================================================================
// Wave 3 Unified Global Transaction UX Tests
// ============================================================================

test('normalizeTxPayload supports Wave 3 nested tx, legacy flat, state:Pending, 90s default fallback, and domain labels', () => {
  // 1. Wave 3 nested payload
  const nested = normalizeTxPayload({
    ok: true,
    tx: {
      id: 'tx-w3-wifi',
      kind: 'ferro_tx',
      domains: ['wireless_core', 'firewall_core'],
      phase: 'pending',
      remaining_secs: 75,
      redirect_url: 'https://192.168.10.1/#wireless/radios',
      detail: 'wifi apply',
    },
  });
  assert.equal(isTxPending(nested), true);
  assert.equal(nested.tx_id, 'tx-w3-wifi');
  assert.equal(nested.tx_kind, 'ferro_tx');
  assert.deepEqual(nested.domains, ['wireless_core', 'firewall_core']);
  assert.equal(nested.domain, 'wireless_core');
  assert.equal(nested.deadline_remaining_s, 75);
  assert.equal(nested.remaining_secs, 75);
  assert.equal(nested.redirect_url, 'https://192.168.10.1/#wireless/radios');
  assert.equal(nested.detail, 'wifi apply');
  assert.equal(formatTxDomains(nested), '无线配置、防火墙配置');

  // 2. Legacy flat payload + confirmation_required + net_tx_id + rollback_timeout_s
  const flatLegacy = normalizeTxPayload({
    ok: true,
    confirmation_required: true,
    net_tx_id: 'net-legacy-7',
    tx_kind: 'net_tx',
    rollback_timeout_s: 80,
  });
  assert.equal(isTxPending(flatLegacy), true);
  assert.equal(flatLegacy.tx_id, 'net-legacy-7');
  assert.equal(flatLegacy.tx_kind, 'net_tx');
  assert.equal(flatLegacy.deadline_remaining_s, 80);

  // 3. Case-insensitive state: 'Pending' + 90s default fallback when remaining omitted
  const pendingState = normalizeTxPayload({
    state: 'Pending',
    head_gen: 3,
    pending_gen: 4,
  });
  assert.equal(isTxPending(pendingState), true);
  assert.equal(pendingState.deadline_remaining_s, 90, 'missing remaining must default to 90s (not 60s)');
  assert.equal(pendingState.pending_gen, 4, 'extra SSE gen fields must be preserved');

  const nestedNoTimeout = normalizeTxPayload({
    tx: { id: 'tx-no-rem', domain: 'pon_uplink', phase: 'pending' },
  });
  assert.equal(nestedNoTimeout.deadline_remaining_s, 90);
  assert.equal(nestedNoTimeout.tx_kind, '');
  assert.equal(formatTxDomains(nestedNoTimeout), '光口配置');

  // 4. All domain labels + unsafe redirect_url rejection
  const domainCases = [
    ['network_core', '网络配置'],
    ['wireless_core', '无线配置'],
    ['firewall_core', '防火墙配置'],
    ['dhcp_dns_core', 'DHCP/DNS 配置'],
    ['pon_uplink', '光口配置'],
    ['multiwan_routing', '多线路由配置'],
    ['proxy', '透明代理配置'],
    ['ipsec_gw', 'IPsec 网关配置'],
    ['system_access', '管理访问配置'],
    ['vpn', 'VPN 配置'],
    ['portal', '认证门户配置'],
  ];
  for (const [key, label] of domainCases) {
    assert.equal(formatTxDomains({ domain: key }), label);
  }
  const unsafeRedirect = normalizeTxPayload({
    tx: { id: 'tx-xss', phase: 'pending', redirect_url: 'javascript:alert(1)' },
  });
  assert.equal(unsafeRedirect.redirect_url, null);

  // 5. Terminal / failed payloads & non-tx async operations
  const rolledBack = normalizeTxPayload({ ok: true, tx_id: 'tx-1', phase: 'rolled_back', rolled_back: true });
  assert.equal(isTxPending(rolledBack), false);
  assert.equal(isTxTerminal(rolledBack), true);
  assert.equal(isTxFailed(rolledBack), false);

  const failed = normalizeTxPayload({ tx: { id: 'tx-2', phase: 'rollback_failed', domains: ['ipsec_gw'], detail: 'corrupt backup' } });
  assert.equal(isTxFailed(failed), true);
  assert.equal(isTxTerminal(failed), true);
  assert.equal(isTxPending(failed), false);

  assert.equal(normalizeTxPayload({ ok: true }), null);
  assert.equal(normalizeTxPayload({ ok: true, pending: true, operation_id: 'op-mlo-1' }), null);
  assert.equal(normalizeTxPayload(null), null);
});

test('api.js global interceptor activates tx banner for any domain POST and clears banner on rollback despite refresh error', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let revertedCount = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { revertedCount += 1; });
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'csrf-1', error: '' },
    });
    const mkRes = (body) => ({
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(body),
    });
    let dropStatusGet = false;
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if (url === '/api/tx/status' && dropStatusGet) {
          throw new Error('ECONNRESET during network reload');
        }
        if (url === '/api/wireless/radios' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-wifi-1', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending', remaining_secs: 90 } });
        }
        if (url === '/api/security/firewall' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-fw-2', kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', remaining_secs: 85 } });
        }
        if (url === '/api/security/access' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-acc-3', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', redirect_url: 'https://192.168.10.1/#security/access' } });
        }
        if (url === '/api/stream/topics' && init.method === 'POST') {
          return mkRes({ ok: true, tx: { id: 'tx-ignored', phase: 'pending' } });
        }
        if (url === '/api/tx/rollback' && init.method === 'POST') {
          return mkRes({ ok: true, tx_id: 'tx-acc-3', tx_kind: 'ferro_tx', phase: 'rolled_back', rolled_back: true });
        }
        if (url === '/api/tx/confirm' && init.method === 'POST') {
          return mkRes({ ok: true, tx_id: 'tx-wifi-1', tx_kind: 'ferro_tx', phase: 'confirmed', confirmed: true });
        }
        return mkRes({ ok: true });
      },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        const res = await api.get('/api/tx/status');
        store.setState({ txStatus: res });
        return res;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    // /api/stream/topics must be excluded
    await api.post('/api/stream/topics', { stream_id: 1, topics: ['overview'] });
    assert.equal(store.getState().txStatus, null);

    // Wireless POST automatically activates global banner with zero per-view wiring
    await api.post('/api/wireless/radios', { action: 'save' });
    await ft.flushMicrotasks();
    assert.equal(store.getState().txStatus?.tx_id, 'tx-wifi-1');
    let banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(banner && dom.collectText(banner).includes('无线配置'));

    // Confirm clears banner immediately even if follow-up GET /api/tx/status drops, without firing ferro:tx-reverted
    dropStatusGet = true;
    const [confirmBtn] = dom.findAll(banner, (n) => n.tagName === 'BUTTON');
    await confirmBtn.click();
    await ft.flushMicrotasks();
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'confirm must clear banner even if GET /api/tx/status fails');
    assert.equal(revertedCount, 0, 'confirm must NOT fire ferro:tx-reverted');

    // Firewall POST & Access POST activate domain-aware banner with redirect_url
    await api.post('/api/security/firewall', { action: 'save' });
    assert.equal(store.getState().txStatus?.domains?.[0], 'firewall_core');
    assert.ok(dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]).includes('防火墙配置'));

    await api.post('/api/security/access', { action: 'save_settings' });
    await ft.flushMicrotasks();
    banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(dom.collectText(banner).includes('管理访问配置'));
    assert.ok(dom.collectText(banner).includes('90 秒'));
    const redirectA = dom.findAll(banner, (n) => n.tagName === 'A')[0];
    assert.ok(redirectA && redirectA.attrs.href === 'https://192.168.10.1/#security/access');
    assert.equal(dom.collectText(redirectA).trim(), '前往新管理地址 ↗');

    // Rollback immediately clears pending banner even when follow-up GET /api/tx/status throws (Bug 2)
    const [, rollbackBtn] = dom.findAll(banner, (n) => n.tagName === 'BUTTON');
    await rollbackBtn.click();
    await ft.flushMicrotasks();
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'rollback must clear banner even when GET /api/tx/status throws');
    assert.equal(revertedCount, 1, 'rollback must emit ferro:tx-reverted exactly once');
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('wall-clock countdown tracks simulated tab-sleep jump, same-key server resync, and SSE visibilitychange refresh', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const docEt = new EventTarget();
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.document.visibilityState = 'visible';
  globalThis.document.addEventListener = docEt.addEventListener.bind(docEt);
  globalThis.document.removeEventListener = docEt.removeEventListener.bind(docEt);
  try {
    let refreshCalls = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-sleep-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        refreshCalls += 1;
        return store.getState().txStatus;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });

    const sseListeners = new Map();
    class FakeES {
      constructor() { this.readyState = 1; }
      addEventListener(name, fn) { sseListeners.set(name, fn); }
      close() { this.readyState = 2; }
    }
    const sse = createSseClient({ store, EventSourceImpl: FakeES });
    sse.connect(['overview']);

    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      sse,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    await ft.flushMicrotasks();

    // Simulate background tab throttling: clock jumps +55s with zero interval ticks
    globalThis.document.visibilityState = 'hidden';
    docEt.dispatchEvent(new Event('visibilitychange'));
    ft.jumpClock(55_000);
    globalThis.document.visibilityState = 'visible';
    docEt.dispatchEvent(new Event('visibilitychange'));
    await ft.flushMicrotasks();

    const bannerTextAfterWake = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(bannerTextAfterWake.includes('剩余 35 秒'), `expected wall-clock 35s after 55s tab sleep, got: ${bannerTextAfterWake}`);
    assert.equal(refreshCalls, 1, 'visibilitychange -> visible must call refreshTxStatus when tx is pending');

    // viewMode re-render must NOT reset wall-clock countdown back to 90s
    store.enterReplay({ seq: 1, ts_sec: 1700000000 });
    await ft.flushMicrotasks();
    const textDuringReplay = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(textDuringReplay.includes('剩余 35 秒'), `viewMode re-render must preserve wall-clock 35s: ${textDuringReplay}`);
    store.exitReplay();

    // Same-key fresher server remaining via SSE tx.state updates deadline accurately
    sseListeners.get('tx.state')({
      lastEventId: '20',
      data: JSON.stringify({ tx: { id: 'tx-sleep-1', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', remaining_secs: 18 } }),
    });
    await ft.flushMicrotasks();
    const textAfterServerSync = dom.collectText(dom.findAll(root, (n) => n.className === 'tx-banner')[0]);
    assert.ok(textAfterServerSync.includes('剩余 18 秒'), `same-key server remaining must resync to 18s: ${textAfterServerSync}`);

    // Another tab sleep past deadline expires immediately
    ft.jumpClock(20_000);
    await ft.advanceBy(1_000);
    assert.equal(refreshCalls, 2, 'sleeping past deadline must immediately expire and refreshTxStatus');

    // When tx is idle, visibilitychange -> visible must NOT spam refreshTxStatus
    store.setState({ txStatus: { phase: 'idle', pending: false } });
    await ft.flushMicrotasks();
    const callsBeforeIdleVis = refreshCalls;
    globalThis.document.visibilityState = 'hidden';
    docEt.dispatchEvent(new Event('visibilitychange'));
    globalThis.document.visibilityState = 'visible';
    docEt.dispatchEvent(new Event('visibilitychange'));
    await ft.flushMicrotasks();
    assert.equal(refreshCalls, callsBeforeIdleVis, 'visibilitychange must not call refreshTxStatus when tx is idle');

    sse.disconnect();
    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('txActionInFlight lock survives renderBanners re-render preventing double-submit and re-enables live buttons on error', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-race-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    let postCount = 0;
    let rejectInFlight;
    const api = {
      isReplayMode: () => false,
      get: async () => ({}),
      post: () => new Promise((_res, rej) => { postCount += 1; rejectInFlight = rej; }),
      authStatus: async () => ({ password_empty: false }),
    };

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.flushMicrotasks();

    const getBtns = () => dom.findAll(dom.findAll(root, (n) => n.className === 'tx-banner')[0], (n) => n.tagName === 'BUTTON');
    const [firstConfirm] = getBtns();
    const clickPromise = firstConfirm.click();
    assert.equal(postCount, 1);

    // Trigger banner re-render mid-flight via SSE tx.state and viewMode change
    store.setState({
      txStatus: { tx_id: 'tx-race-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 88 },
    });
    store.enterReplay({ seq: 5, ts_sec: 1700000000 });
    store.exitReplay();
    await ft.flushMicrotasks();

    const [rerenderedConfirm, rerenderedRollback] = getBtns();
    assert.notEqual(rerenderedConfirm, firstConfirm, 'banner buttons were recreated by re-render');
    assert.equal(rerenderedConfirm.disabled, true, 're-rendered confirm button must stay disabled while in flight');
    assert.equal(rerenderedRollback.disabled, true, 're-rendered rollback button must stay disabled while in flight');

    // Programmatic click during in-flight must NOT fire a duplicate POST
    await rerenderedConfirm.click();
    await rerenderedRollback.click();
    assert.equal(postCount, 1, 'must prevent duplicate tx action POST while in flight');

    // Failing in-flight request must re-enable the LIVE re-rendered buttons
    rejectInFlight(new Error('transient timeout'));
    await clickPromise;
    await ft.flushMicrotasks();
    assert.equal(rerenderedConfirm.disabled, false, 'live confirm button must re-enable after failure');
    assert.equal(rerenderedRollback.disabled, false, 'live rollback button must re-enable after failure');

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('exhausted txExpireRetries >= 5 renders inline 重新检测 button that recovers cleanly on click', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  let reverted = 0;
  winEt.addEventListener('ferro:tx-reverted', () => { reverted += 1; });
  try {
    let online = false;
    let refreshCount = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-exh-1', tx_kind: 'ferro_tx', domains: ['pon_uplink'], phase: 'pending_confirm', deadline_remaining_s: 2 },
    });
    store.bindHooks({
      refreshTxStatus: async () => {
        refreshCount += 1;
        if (!online) throw new Error('router recovering');
        const idle = { tx_id: 'tx-exh-1', phase: 'rolled_back', pending: false };
        store.setState({ txStatus: idle });
        return idle;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    await ft.flushMicrotasks();

    // Advance past 2s countdown + 5 * 3s retries = 17s+
    await ft.advanceBy(25_000);
    assert.equal(refreshCount, 6, '1 initial check + 5 automatic retries');
    assert.equal(ft.pendingCount, 0, 'polling stops cleanly after exhaustion');

    const banner = dom.findAll(root, (n) => n.className === 'tx-banner')[0];
    assert.ok(banner, 'banner must still be present with manual escape hatch');
    const retryBtn = dom.findAll(banner, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '重新检测')[0];
    assert.ok(retryBtn, 'exhausted banner must render inline 重新检测 button');
    assert.equal(retryBtn.disabled, false);

    // Bring router back online and click 重新检测 -> recovers cleanly and emits ferro:tx-reverted
    online = true;
    await retryBtn.click();
    await ft.flushMicrotasks();
    assert.equal(refreshCount, 7);
    assert.equal(dom.findAll(root, (n) => n.className === 'tx-banner').length, 0, 'manual retry clears banner upon recovery');
    assert.equal(reverted, 1);

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('non-network failure alerts, ledger card dynamic tx_kind, LAN IP redirect modal, and HTTPS switch tx-aware guidance', async () => {
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const winEt = new EventTarget();
  let replacedUrl = null;
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.location = {
    protocol: 'http:',
    hostname: '192.168.10.1',
    port: '',
    pathname: '/',
    search: '',
    hash: '#security/access',
    replace: (u) => { replacedUrl = u; },
  };
  try {
    // 1. Non-network failure alert copy in app-shell uses domain label instead of hardcoded 网络配置
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-wf-fail', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'rollback_failed', detail: 'sha mismatch' },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    const alertTxt = dom.collectText(dom.findAll(root, (n) => String(n.className).includes('alert-danger'))[0]);
    assert.ok(alertTxt.includes('无线配置回滚失败'), `expected domain-aware alert title: ${alertTxt}`);
    assert.equal(alertTxt.includes('网络配置'), false, 'must not hardcode 网络配置 for wireless domain');
    shell.destroy();

    // 2. system/index.js ledger card sends dynamic tx_kind and avoids hardcoded /etc/config/network
    const ledPosts = [];
    const ledStore = createStore();
    ledStore.bindHooks({ refreshTxStatus: async () => null });
    const ledCtx = {
      store: ledStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/tx/ledger') {
            return {
              current_phase: 'pending_confirm',
              package_count: 8,
              live_config_sha256: 'abcdef1234567890',
              pending_tx: { tx_id: 'tx-led-9', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', remaining_sec: 72 },
            };
          }
          return {};
        },
        post: async (url, body) => { ledPosts.push({ url, body }); return { ok: true, phase: 'confirmed' }; },
      },
    };
    const ledView = await renderSystemView(ledCtx, 'ledger');
    const ledTxt = dom.collectText(ledView);
    assert.ok(ledTxt.includes('防火墙配置'), `ledger card must show domain label: ${ledTxt}`);
    assert.equal(ledTxt.includes('/etc/config/network'), false, 'ledger card must not hardcode /etc/config/network');
    const cfBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留改动'))[0];
    await cfBtn.click();
    assert.deepEqual(ledPosts[0], { url: '/api/tx/confirm', body: { tx_id: 'tx-led-9', tx_kind: 'ferro_tx' } });
    ledView._cleanup?.();

    // 3. #wan/interfaces LAN IP change opens 管理地址已变更 modal with 前往新管理地址 ↗
    const ifStore = createStore();
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const ifApi = createApiClient({
      store: ifStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({ ok: true, tx: { id: 'tx-lan-ip', kind: 'ferro_tx', domains: ['network_core'], phase: 'pending', remaining_secs: 90, redirect_url: 'http://192.168.50.1/#wan/interfaces' } });
        }
        if (url === '/api/wan/interfaces') {
          return mkJson({
            devices: [],
            interfaces: [{ name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', protected: true, up: true }],
            zones: ['lan', 'wan'],
          });
        }
        return mkJson({});
      },
    });
    const ifView = await renderInterfacesTab({ store: ifStore, api: ifApi }, 'interfaces');
    await dom.findAll(ifView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '编辑')[0].click();
    const ipIn = dom.findAll(ifStore.getState().modal.content, (n) => n.tagName === 'INPUT' && n.value === '192.168.10.1')[0];
    ipIn.value = '192.168.50.1';
    await ipIn.dispatch('input');
    await dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(ifStore.getState().txStatus?.tx_id, 'tx-lan-ip');
    assert.equal(ifStore.getState().modal.open, true, 'LAN IP change in #wan/interfaces must open redirect modal');
    const jumpLink = dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'A')[0];
    assert.ok(jumpLink && jumpLink.attrs.href === 'http://192.168.50.1/#wan/interfaces');
    assert.equal(dom.collectText(jumpLink).trim(), '前往新管理地址 ↗');
    ifView._cleanup?.();

    // 4. #security/access HTTP -> HTTPS shows tx-aware auto-rollback modal instead of blindly calling location.replace
    const secStore = createStore();
    const secApi = createApiClient({
      store: secStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({
            ok: true,
            reloading_http_plane: true,
            tx: { id: 'tx-https-1', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', remaining_secs: 90, redirect_url: 'https://192.168.10.1/#security/access' },
          });
        }
        if (url === '/api/security/access') {
          return mkJson({ dropbear: { port: 22, interface: 'lan', password_auth: true, root_password_auth: true }, uhttpd: { redirect_https: false }, ssh_keys: [] });
        }
        return mkJson({ sessions: [] });
      },
    });
    const secView = await renderSecurityView({ store: secStore, api: secApi, viewState: { accTab: 'ssh' } }, 'access');
    const httpsCheckbox = dom.findAll(secView, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[2];
    httpsCheckbox.checked = true;
    const sshForm = dom.findAll(secView, (n) => n.tagName === 'FORM')[0];
    await sshForm.dispatch('submit');
    assert.equal(replacedUrl, null, 'must NOT blindly call location.replace() on HTTPS toggle');
    assert.equal(secStore.getState().txStatus?.tx_id, 'tx-https-1');
    assert.equal(secStore.getState().modal.open, true, 'must open tx-aware protocol switch modal');
    assert.ok(dom.collectText(secStore.getState().modal.content).includes('90 秒'));
    assert.ok(dom.collectText(secStore.getState().modal.content).includes('自动回滚'));
    const secJump = dom.findAll(secStore.getState().modal.footer, (n) => n.tagName === 'A')[0];
    assert.ok(secJump && secJump.attrs.href === 'https://192.168.10.1/#security/access');
    secView._cleanup?.();
  } finally {
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    dom.restore();
  }
});

test('notifyTxReverted clears API cache and auto-refreshes active view when idle, but skips refresh when modal or form input is active', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    let clearCacheCalls = 0;
    let firewallGets = 0;
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'firewall', hash: '#security/firewall' },
      txStatus: { tx_id: 'tx-rev-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    const api = {
      isReplayMode: () => false,
      clearCache: () => { clearCacheCalls += 1; },
      get: async (url) => {
        if (url === '/api/security/firewall') {
          firewallGets += 1;
          return { defaults: { input: 'ACCEPT', output: 'ACCEPT', forward: 'REJECT' }, zones: [], rules: [] };
        }
        return {};
      },
      post: async () => ({ ok: true }),
      authStatus: async () => ({ password_empty: false }),
    };

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    await ft.advanceBy(100);
    assert.equal(firewallGets, 1, 'initial firewall view mount fetches once');

    // 1. Idle revert: clears API cache and auto-refreshes active view without any per-view listener
    store.setState({ txStatus: { tx_id: 'tx-rev-1', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 1, 'notifyTxReverted must clear API cache');
    assert.equal(firewallGets, 2, 'notifyTxReverted must auto-refresh active view when idle');

    // 2. Open modal active: clears API cache but skips disruptive active view refresh
    store.setState({ txStatus: { tx_id: 'tx-rev-2', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 } });
    await ft.flushMicrotasks();
    store.openModal('编辑规则', document.createElement('div'));
    store.setState({ txStatus: { tx_id: 'tx-rev-2', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 2);
    assert.equal(firewallGets, 2, 'must skip active view refresh while modal is open');
    store.closeModal();

    // 3. Focused form input active: clears API cache but skips disruptive active view refresh
    store.setState({ txStatus: { tx_id: 'tx-rev-3', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 90 } });
    await ft.flushMicrotasks();
    globalThis.document.activeElement = document.createElement('input');
    store.setState({ txStatus: { tx_id: 'tx-rev-3', phase: 'rolled_back', pending: false } });
    await ft.advanceBy(100);
    assert.equal(clearCacheCalls, 3);
    assert.equal(firewallGets, 2, 'must skip active view refresh while user is focused in an input');
    globalThis.document.activeElement = null;

    shell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('P1-1: sanitizeRedirectUrl blocks open-redirects & userinfo, accepts local router hosts, and blocks Captive Portal tx.redirect_url: null leak', () => {
  const prevLoc = globalThis.location;
  globalThis.location = { hostname: 'my-router.example.test' };
  try {
    // Rejected open-redirects, userinfo, schemes, and malformed hosts -> null
    for (const bad of [
      '//evil.com',
      '//evil.com/phish',
      '/\\evil.com',
      '/\\evil.com/phish',
      'https://evil.com',
      'https://evil.com/fake-router-login',
      'http://192.168.10.1@evil.com',
      'http://192.168.10.1@evil.com/',
      'http://user:pass@192.168.10.1/',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'http://.lan/',
      'http://evil.lan.attacker.com/',
      'http://192.168.10.1\\@evil.com/',
    ]) {
      const tx = normalizeTxPayload({ tx: { id: 'tx-bad', phase: 'pending', redirect_url: bad } });
      assert.equal(tx.redirect_url, null, `must reject unsafe redirect_url: ${bad}`);
    }

    // Accepted relative, IPv4, IPv6, localhost, *.lan, *.local, and matching location.hostname
    for (const good of [
      '/#wan/interfaces',
      '#security/access',
      'http://192.168.10.2/',
      'https://[::1]/',
      'http://router.lan/',
      'http://gateway.local/#overview',
      'http://localhost:8080/',
      'https://my-router.example.test/#security/access',
    ]) {
      const tx = normalizeTxPayload({ tx: { id: 'tx-good', phase: 'pending', redirect_url: good } });
      assert.equal(tx.redirect_url, good, `must accept safe redirect_url: ${good}`);
    }

    // Captive Portal response with top-level guest redirect_url and nested tx.redirect_url: null
    const portalExternal = normalizeTxPayload({
      ok: true,
      redirect_url: 'https://example.com/welcome',
      tx: { id: 't1', phase: 'pending', redirect_url: null },
    });
    assert.equal(portalExternal.tx_id, 't1');
    assert.equal(portalExternal.redirect_url, null, 'explicit tx.redirect_url: null must NOT fall back to top-level guest redirect_url');

    const portalLanGuest = normalizeTxPayload({
      ok: true,
      redirect_url: 'http://192.168.10.200/splash',
      tx: { id: 't2', phase: 'pending', redirect_url: null },
    });
    assert.equal(portalLanGuest.redirect_url, null, 'explicit tx.redirect_url: null must NOT fall back even to LAN guest URL');

    // Empty operation_id with pending_count (P2-3) must NOT be treated as a pending tx
    assert.equal(normalizeTxPayload({ ok: true, pending: true, pending_count: 1, operation_id: '' }), null);
  } finally {
    globalThis.location = prevLoc;
  }
});

test('P1-2: ferro:tx-reverted skips clobbering focused inline inputs on #wan/interfaces & #wan/multiwan, and logout/401 clears txTickTimer without wiping #ferro-login-pass', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  const attachContains = (node) => {
    node.contains = (target) => {
      if (!target) return false;
      let hit = false;
      dom.walk(node, (n) => { if (n === target) hit = true; });
      return hit;
    };
  };
  try {
    // 1. #wan/interfaces IPv6 inline ULA input preserved across ferro:tx-reverted when focused
    let ifGets = 0;
    const ifStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    const ifCtx = {
      store: ifStore,
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u === '/api/wan/interfaces') {
            ifGets += 1;
            return { interfaces: [], devices: [], globals: { ula_prefix: 'fd00::/48' } };
          }
          if (u === '/api/wan/ipv6') return { interfaces: [], ra_mode: 'server', dhcpv6_mode: 'server' };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const ifView = await renderInterfacesTab(ifCtx, 'ipv6');
    attachContains(ifView);
    const ulaInput = dom.findAll(ifView, (n) => n.tagName === 'INPUT' && n.value === 'fd00::/48')[0];
    assert.ok(ulaInput, 'expected inline ULA input on #wan/interfaces ipv6 subtab');
    ulaInput.value = 'fd99:dead:beef::/48';
    await ulaInput.dispatch('input');
    globalThis.document.activeElement = ulaInput;
    const ifGetsBefore = ifGets;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(ifGets, ifGetsBefore, '#wan/interfaces must skip reload on ferro:tx-reverted while inline input is focused');
    assert.equal(ulaInput.value, 'fd99:dead:beef::/48');
    globalThis.document.activeElement = null;
    ifView._cleanup?.();

    // 2. #wan/multiwan balance inline weight input preserved across ferro:tx-reverted when focused
    let mwGets = 0;
    const mwStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
    });
    const mwCtx = {
      store: mwStore,
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u === '/api/wan/multiwan') {
            mwGets += 1;
            return {
              lines: [
                { logical_wan_id: 'wan', proto: 'pppoe', device: 'pon.41', up: true, weight: 5 },
                { logical_wan_id: 'wan2', proto: 'dhcp', device: 'eth1', up: true, weight: 5 },
              ],
            };
          }
          if (u === '/api/wan/mwan-policy') {
            return {
              enabled: true,
              mode: 'weighted_balance',
              weights: { wan: 5, wan2: 5 },
              available_wans: [
                { iface: 'wan', up: true, weight: 5 },
                { iface: 'wan2', up: true, weight: 5 },
              ],
            };
          }
          return { mode: 'router' };
        },
        post: async () => ({ ok: true }),
      },
    };
    const mwView = await renderMultiwanTab(mwCtx, 'balance');
    attachContains(mwView);
    const weightIn = dom.findAll(mwView, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number')[0];
    assert.ok(weightIn, 'expected inline weight number input on #wan/multiwan balance subtab');
    weightIn.value = '42';
    globalThis.document.activeElement = weightIn;
    const mwGetsBefore = mwGets;
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await ft.flushMicrotasks();
    assert.equal(mwGets, mwGetsBefore, '#wan/multiwan must skip reload on ferro:tx-reverted while inline input is focused');
    assert.equal(weightIn.value, '42');
    globalThis.document.activeElement = null;
    mwView._cleanup?.();

    // 3. app-shell notifyTxReverted gates ferro:tx-reverted when shellMounted && !canRefreshActiveViewOnRevert()
    let shellReverted = 0;
    const onShellRev = () => { shellReverted += 1; };
    winEt.addEventListener('ferro:tx-reverted', onShellRev);
    const gStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'firewall', hash: '#security/firewall' },
      txStatus: { tx_id: 'tx-gate-1', tx_kind: 'ferro_tx', domains: ['firewall_core'], phase: 'pending_confirm', deadline_remaining_s: 30 },
    });
    gStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const gRoot = document.createElement('div');
    const gShell = mountAppShell({
      rootEl: gRoot,
      store: gStore,
      api: {
        isReplayMode: () => false,
        clearCache: () => {},
        get: async () => ({ defaults: {}, zones: [], rules: [] }),
        post: async () => ({ ok: true }),
        authStatus: async () => ({ password_empty: false }),
      },
    });
    await ft.advanceBy(100);
    gStore.openModal('编辑', document.createElement('div'));
    gStore.setState({ txStatus: { tx_id: 'tx-gate-1', phase: 'rolled_back', pending: false } });
    await ft.flushMicrotasks();
    assert.equal(shellReverted, 0, 'notifyTxReverted must NOT dispatch ferro:tx-reverted while modal/input is busy');
    gStore.closeModal();
    winEt.removeEventListener('ferro:tx-reverted', onShellRev);
    gShell.destroy();

    // 4. Logout / 401 during pending tx clears txTickTimer and NEVER wipes #ferro-login-pass
    let txStatusChecks = 0;
    const authStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'tok', error: '' },
      route: { domain: 'overview', subRoute: 'overview', hash: '#overview' },
      txStatus: { tx_id: 'tx-logout-1', tx_kind: 'ferro_tx', domains: ['network_core'], phase: 'pending_confirm', deadline_remaining_s: 5 },
    });
    const authApi = createApiClient({
      store: authStore,
      fetchImpl: async (url) => {
        if (url === '/api/tx/status') {
          txStatusChecks += 1;
          return {
            ok: false,
            status: 401,
            headers: new Map([['content-type', 'application/json']]),
            text: async () => JSON.stringify({ code: 'UNAUTHORIZED', message: 'session expired' }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: new Map([['content-type', 'application/json']]),
          text: async () => JSON.stringify({ password_empty: false }),
        };
      },
    });
    authStore.bindHooks({
      refreshTxStatus: async () => {
        const res = await authApi.get('/api/tx/status');
        authStore.setState({ txStatus: res });
        return res;
      },
      navigate: () => {},
      refreshOverview: async () => ({}),
    });
    const loginRoot = document.createElement('div');
    const authShell = mountAppShell({ rootEl: loginRoot, store: authStore, api: authApi });
    await ft.flushMicrotasks();
    assert.equal(ft.intervalCount(), 1, 'pending tx must have active txTickTimer before logout');

    // Simulate logout / 401 auth transition
    authStore.setState({
      auth: { checked: true, authenticated: false, username: '', csrfToken: '', error: '' },
      txStatus: null,
    });
    await ft.flushMicrotasks();
    assert.equal(ft.intervalCount(), 0, 'logout/401 must clear txTickTimer immediately');

    const passInput = dom.findAll(loginRoot, (n) => n.tagName === 'INPUT' && n.attrs?.id === 'ferro-login-pass')[0];
    assert.ok(passInput, 'login screen must render #ferro-login-pass');
    passInput.value = 'MySecretAdminPass!';

    // Advance well past original 5s deadline + 5 * 3s retries
    await ft.advanceBy(30_000);
    assert.equal(txStatusChecks, 0, 'orphaned expiry timer must NEVER fire GET /api/tx/status after logout/401');
    const passInputAfter = dom.findAll(loginRoot, (n) => n.tagName === 'INPUT' && n.attrs?.id === 'ferro-login-pass')[0];
    assert.equal(passInputAfter, passInput, '#ferro-login-pass DOM node must not be destroyed');
    assert.equal(passInputAfter.value, 'MySecretAdminPass!', '#ferro-login-pass value must remain intact');

    authShell.destroy();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('P2-1 & P2-3: non-LAN save during chained tx skips blank-IP redirect modal, and ledger card disables both buttons in flight', async () => {
  const dom = installMiniDom();
  try {
    // 1. P2-1: Non-LAN (wan PPPoE) save while chained tx inherits redirect_url must NOT open blank-IP modal
    const ifStore = createStore();
    let ifGetCount = 0;
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const ifApi = createApiClient({
      store: ifStore,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          return mkJson({
            ok: true,
            tx: { id: 'tx-chain-1', kind: 'ferro_tx', domains: ['network_core'], phase: 'pending', remaining_secs: 90, redirect_url: 'http://192.168.50.1/#wan/interfaces' },
          });
        }
        if (url === '/api/wan/interfaces') {
          ifGetCount += 1;
          return mkJson({
            devices: [],
            interfaces: [
              { name: 'wan', device: 'pon.41', config_device: 'pon.41', proto: 'pppoe', username: 'isp-user', zone: 'wan', up: true },
            ],
            zones: ['lan', 'wan'],
          });
        }
        return mkJson({});
      },
    });
    const ifView = await renderInterfacesTab({ store: ifStore, api: ifApi }, 'interfaces');
    assert.equal(ifGetCount, 1);
    await dom.findAll(ifView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '编辑')[0].click();
    await dom.findAll(ifStore.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.equal(ifStore.getState().modal.open, false, 'non-LAN save must NOT pop blank-IP redirect modal');
    assert.equal(ifGetCount, 2, 'non-LAN save must complete onReload()');
    ifView._cleanup?.();

    // 2. P2-3: system/index.js netTxLedgerCard disables BOTH cfBtn and rbBtn while in flight and re-enables both on error
    let rejectPost;
    const ledStore = createStore();
    ledStore.bindHooks({ refreshTxStatus: async () => null });
    const ledView = await renderSystemView({
      store: ledStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/tx/ledger'
          ? {
              current_phase: 'pending_confirm',
              package_count: 6,
              live_config_sha256: '1234567890abcdef',
              pending_tx: { tx_id: 'tx-mut-1', tx_kind: 'ferro_tx', domains: ['network_core'], phase: 'pending_confirm', remaining_sec: 80 },
            }
          : {}),
        post: () => new Promise((_res, rej) => { rejectPost = rej; }),
      },
    }, 'ledger');
    const cfBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留改动'))[0];
    const rbBtn = dom.findAll(ledView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即回滚'))[0];
    assert.equal(cfBtn.disabled, false);
    assert.equal(rbBtn.disabled, false);

    const p = cfBtn.click();
    assert.equal(cfBtn.disabled, true, 'cfBtn must be disabled while confirm is in flight');
    assert.equal(rbBtn.disabled, true, 'rbBtn must ALSO be disabled while confirm is in flight');
    rejectPost(new Error('temporary error'));
    await p;
    assert.equal(cfBtn.disabled, false, 'cfBtn must re-enable after error');
    assert.equal(rbBtn.disabled, false, 'rbBtn must ALSO re-enable after error');
    ledView._cleanup?.();
  } finally {
    dom.restore();
  }
});

// ============================================================================
// FerroOS 6.0 Frontend Regression Tests
// ============================================================================

test('FerroOS 6.0 overview: flowtable_hw_pct 24/24 -> 100% + 活跃连接 104, hw=0 keeps 0 (未命中硬解), Triple Engine strip, Health Radar modal & 6.0 shield footer', async () => {
  const dom = installMiniDom();
  try {
    const navTargets = [];
    const store = createStore();
    store.bindHooks({ navigate: (t) => navTargets.push(t) });
    const fullOv = {
      board_id: 'g100s-17n3',
      compatible: 'zte,g100s-17n3',
      home: {
        device: { model: 'G100S-17N3', fw_version: 'FerroOS 6.0.0' },
        wan: { up: true, rx_bps: 120_000_000, tx_bps: 35_000_000, rtt_ms: 4.2 },
        pon: { online: true, mode: 'XG-PON', state: 'O5', rx_dbm: -16.5 },
        npu: {
          flowtable_hw: 24,
          flowtable_total: 24,
          flowtable_hw_pct: 100,
          conntrack_total: 104,
          ct_total: 104,
          ddr_flows: 24,
          zcam_used: 24,
          zcam_capacity: 5120,
          fullcone: true,
        },
        engines: {
          npu: { flowtable_hw: 24, flowtable_total: 24, flowtable_hw_pct: 100, conntrack_total: 104 },
          woe: { active: true, enabled: true, stas: 4, errors: 0 },
          sec: { present: true, active: true, hw_packets: 12800, hw_errors: 0 },
        },
        ferro6: { version: '6.0.0', schema_version: 14, tx_domains: 8 },
        wifi: { mlo_active: true, woe_enabled: true, stas: 4 },
      },
      memory: { total_kb: 405504, available_kb: 245760, buffers_kb: 16384, cached_kb: 32768, slab_kb: 12288 },
    };
    const mkCtx = (ov) => ({
      store,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url.startsWith('/api/overview')) return ov;
          if (url.startsWith('/api/clients/list')) return { clients: [{ mac: 'aa:bb:cc:11:22:33', online: true, access: 'MLO' }] };
          if (url.startsWith('/api/wireless/fttr')) return { onus: [] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    });

    const v1 = await renderOverviewView(mkCtx(fullOv), 'overview');
    const txt1 = dom.collectText(v1);
    assert.ok(txt1.includes('转发硬解 100% (24/24)'), `expected 24/24 100% flowtable offload: ${txt1}`);
    assert.ok(txt1.includes('活跃连接 104'), `expected 活跃连接 104: ${txt1}`);

    const engStrip = dom.findAll(v1, (n) => n.className === 'hw-engine-strip')[0];
    assert.ok(engStrip, 'expected .hw-engine-strip');
    const engTxt = dom.collectText(engStrip);
    assert.ok(engTxt.includes('NPU 转发') && engTxt.includes('WOE Wi-Fi 7') && engTxt.includes('BTTL SEC'), `expected triple engines: ${engTxt}`);
    assert.ok(engTxt.includes('4 STA · 0 错') && engTxt.includes('硬件加密加速'), `expected WOE & SEC telemetry: ${engTxt}`);

    const shieldFoot = dom.findAll(v1, (n) => n.className === 'ferro6-shield')[0];
    assert.ok(shieldFoot, 'expected .ferro6-shield footer');
    const shieldTxt = dom.collectText(shieldFoot);
    assert.ok(shieldTxt.includes('FerroOS 6.0.0') && shieldTxt.includes('配置变更自动回滚保护'), `expected clean 6.0 shield copy: ${shieldTxt}`);
    assert.equal(shieldTxt.includes('8 域事务护盾') || shieldTxt.includes('Schema v14'), false, `must not leak internal jargon: ${shieldTxt}`);

    const ledgerLink = dom.findAll(shieldFoot, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('配置记录'))[0];
    await ledgerLink.click();
    assert.equal(navTargets[navTargets.length - 1], 'system/ledger');

    const auditBtn = dom.findAll(shieldFoot, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('全链路体检'))[0];
    await auditBtn.click();
    assert.equal(store.getState().modal.open, true);
    assert.equal(store.getState().modal.title, 'FerroOS 6.1.0 全链路健康体检');
    const modalTxt = dom.collectText(store.getState().modal.content);
    assert.ok(modalTxt.includes('NPU 转发硬解') && modalTxt.includes('WOE Wi-Fi 7') && modalTxt.includes('BTTL SEC'), `expected health radar items: ${modalTxt}`);
    store.closeModal();
    v1._cleanup?.();

    // Anti-false-green 0/0 invariant
    const zeroOv = {
      board_id: 'g100s-17n3',
      home: {
        npu: { flowtable_hw: 0, flowtable_total: 0, flowtable_hw_pct: 0, conntrack_total: 40, ct_total: 40, ct_hw_offload: 0, ddr_flows: 0, zcam_used: 0, zcam_capacity: 5120 },
      },
      npu: { zcam_used: 0, zcam_capacity: 5120, conntrack_complete: true, ct_total: 40, ct_hw_offload: 0, ct_sw_offload: 40 },
    };
    const v0 = await renderOverviewView(mkCtx(zeroOv), 'overview');
    const txt0 = dom.collectText(v0);
    assert.ok(txt0.includes('0 (未命中硬解)'), `0/0 must preserve honest hw=0 label: ${txt0}`);
    assert.equal(txt0.includes('转发硬解 100%'), false, '0/0 must never render fake 100%');
    v0._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 Flow C: Force HTTPS rollback immediately unchecks checkbox and keeps saveB enabled on #security/access', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  globalThis.location = { protocol: 'http:', hostname: '192.168.10.1', port: '', pathname: '/', search: '', hash: '#security/access' };
  try {
    let httpsEnabled = false;
    let accessGets = 0;
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'security', subRoute: 'access', hash: '#security/access' },
    });
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          const body = init?.body ? JSON.parse(init.body) : {};
          if (url === '/api/security/access') {
            httpsEnabled = Boolean(body.redirect_https);
            return mkJson({
              ok: true,
              reloading_http_plane: true,
              tx: { id: 'tx-flowc-https', kind: 'ferro_tx', domains: ['system_access'], phase: 'pending', remaining_secs: 90, redirect_url: 'https://192.168.10.1/#security/access' },
            });
          }
          if (url === '/api/tx/rollback') {
            httpsEnabled = false;
            return mkJson({ ok: true, tx_id: 'tx-flowc-https', phase: 'rolled_back', pending: false });
          }
        }
        if (url === '/api/security/access') {
          accessGets += 1;
          return mkJson({ dropbear: { port: 22, interface: 'lan', password_auth: true, root_password_auth: true }, uhttpd: { redirect_https: httpsEnabled }, ssh_keys: [] });
        }
        return mkJson({ sessions: [], password_empty: false });
      },
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });

    const root = document.createElement('div');
    const shell = mountAppShell({ rootEl: root, store, api });
    try {
      await ft.flushMicrotasks(40);

      // Switch #security/access to SSH 与 HTTPS sub-tab
      const sshTabBtn = dom.findAll(root, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('SSH 与 HTTPS'))[0];
      assert.ok(sshTabBtn, 'expected SSH 与 HTTPS tab');
      await sshTabBtn.click();
      await ft.flushMicrotasks(40);
      const getsBeforeSubmit = accessGets;

      const getHttpsChk = () => dom.findAll(root, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[2];
      const getSaveB = () => dom.findAll(root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存访问策略'))[0];
      assert.equal(getHttpsChk().checked, false);
      getHttpsChk().checked = true;
      await getHttpsChk().dispatch('change');
      const sshForm = dom.findAll(root, (n) => n.tagName === 'FORM')[0];
      await sshForm.dispatch('submit');
      await ft.flushMicrotasks(40);

      // Modal opened for protocol switch, saveB must be re-enabled immediately (not stuck disabled)
      assert.equal(store.getState().modal.open, true);
      assert.equal(getSaveB().disabled, false, 'saveB must be re-enabled immediately after opening HTTPS protocol modal');
      store.closeModal();
      await ft.flushMicrotasks(16);

      // Rollback via topbar tx-banner -> immediately reloads #security/access, unchecks Force HTTPS, and keeps saveB enabled
      const rbBtn = dom.findAll(root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即恢复'))[0];
      assert.ok(rbBtn, 'expected 立即恢复 button on tx-banner');
      await rbBtn.click();
      await ft.flushMicrotasks(40);

      assert.ok(accessGets > getsBeforeSubmit, 'rollback must immediately re-fetch /api/security/access');
      assert.equal(getHttpsChk().checked, false, 'Force HTTPS checkbox must uncheck immediately after rollback');
      assert.equal(getSaveB().disabled, false, 'saveB must stay enabled after rollback');
    } finally {
      shell.destroy();
    }
  } finally {
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.0 #system/ledger 2-tab view, ⌘K EXTRA_SEARCH_ENTRIES (system/ledger, services/socat), and 45/35 route invariants', async () => {
  assert.equal(getAllCanonicalRoutes().length, 45, 'canonical route count must remain 45');
  const sidebarRoutes = Object.values(SIDEBAR_SUBMENUS).flat();
  assert.equal(sidebarRoutes.length, 35, 'sidebar route count must remain 35');
  assert.equal(Object.keys(ROUTE_TOPIC_MAP).length, 35, 'ROUTE_TOPIC_MAP count must remain 35');

  const searchable = getSearchableRoutes();
  assert.ok(searchable.some((r) => r.route === 'system/ledger' && r.title.includes('事务账本')), '⌘K search must include system/ledger');
  assert.ok(searchable.some((r) => r.route === 'services/socat' && r.title.includes('socat')), '⌘K search must include services/socat');

  const dom = installMiniDom();
  try {
    const store = createStore();
    const fetched = [];
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          fetched.push(url);
          if (url === '/api/tx/ledger') return { current_phase: 'idle', package_count: 8, live_config_sha256: 'deadbeef00112233', history: [] };
          if (url === '/api/system/backup') return { uci_files: [] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const ledView = await renderSystemView(ctx, 'ledger');
    const tabBtns = dom.findAll(ledView, (n) => n.attrs?.role === 'tab');
    assert.deepEqual(tabBtns.map((b) => dom.collectText(b).trim()), ['备份与维护', '事务账本']);
    assert.ok(fetched.includes('/api/tx/ledger'), '#system/ledger must open directly on 事务账本 tab');
    assert.ok(dom.collectText(ledView).includes('deadbeef'), 'ledger view must render tx ledger card');

    await tabBtns[0].click();
    assert.ok(fetched.includes('/api/system/backup'), 'clicking 备份与维护 must switch to backup tab');
    ledView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 PR #40 SMB password validation/badges & hardened structured socat sub-tab inside services/ddns', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/services/storage') {
            return {
              disks: [],
              mounts: [{ mountpoint: '/mnt/sda1', fstype: 'ext4' }],
              shares: [
                { name: 'pub', path: '/mnt/sda1/pub', read_only: false, guest_ok: true, browseable: true },
                { name: 'work', path: '/mnt/sda1/work', read_only: false, guest_ok: false, has_password: true, users: 'alice', browseable: true },
                { name: 'tmp', path: '/mnt/sda1/tmp', read_only: true, guest_ok: false, has_password: false, users: 'bob', browseable: true },
              ],
              smb_users: ['alice'],
            };
          }
          if (url === '/api/services/ddns') return { installed: true, services: [] };
          if (url === '/api/services/upnp') return { installed: true, enabled: false, leases: [] };
          if (url === '/api/services/socat') {
            return {
              installed: true,
              enabled: true,
              running: true,
              active_instances: 1,
              rules: [{ id: 'rule_1', name: 'NAS-HTTPS', proto: 'tcp6', listen_addr: '', listen_port: 8443, dest_addr: '192.168.10.50', dest_port: 443, open_wan: true, enabled: true }],
            };
          }
          return {};
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };

    // 1. SMB badges & password validation
    const stView = await renderServicesView(ctx, 'storage');
    const stTxt = dom.collectText(stView);
    assert.ok(stTxt.includes('免密'), 'guest share badge missing');
    assert.ok(stTxt.includes('认证 · 已设密'), 'has_password badge missing');
    assert.ok(stTxt.includes('认证 · 未设密'), 'missing-password badge missing');

    const addShareB = dom.findAll(stView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加共享目录'))[0];
    await addShareB.click();
    const shContent = store.getState().modal.content;
    const shFooter = store.getState().modal.footer;
    const shInputs = dom.findAll(shContent, (n) => n.tagName === 'INPUT');
    const [nameIn, pathIn, userIn, pwIn, _roChk, guestChk] = shInputs;
    nameIn.value = 'media';
    pathIn.value = '/mnt/sda1/media';
    guestChk.checked = false;
    await guestChk.dispatch('change');
    userIn.value = 'alice';
    // Control char in password must be rejected without POST
    pwIn.value = 'bad\x07pass';
    const saveShareB = dom.findAll(shFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加'))[0];
    await saveShareB.click();
    assert.equal(posts.length, 0, 'SMB password with control chars must be rejected client-side');

    pwIn.value = 'StrongPass#60';
    await saveShareB.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/services/storage');
    assert.equal(posts[0].body.action, 'add_share');
    assert.equal(posts[0].body.guest_ok, false);
    assert.equal(posts[0].body.users, 'alice');
    assert.equal(posts[0].body.password, 'StrongPass#60');

    // 2. Hardened structured socat sub-tab inside services/ddns
    const scView = await renderServicesView(ctx, 'socat');
    const scTabs = dom.findAll(scView, (n) => n.attrs?.role === 'tab');
    assert.deepEqual(scTabs.map((b) => dom.collectText(b).trim()), ['DDNS 与 UPnP', 'IPv4/IPv6 端口转发 (socat)']);
    assert.ok(dom.collectText(scView).includes('NAS-HTTPS'), 'socat sub-tab must render rules table');

    const addRuleB = dom.findAll(scView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('新增规则'))[0];
    await addRuleB.click();
    const scContent = store.getState().modal.content;
    const scFooter = store.getState().modal.footer;
    const scInputs = dom.findAll(scContent, (n) => n.tagName === 'INPUT');
    const [rNameIn, _lAddrIn, lPortIn, dAddrIn, dPortIn, owChk] = scInputs;
    const protoSel = dom.findAll(scContent, (n) => n.tagName === 'SELECT')[0];
    rNameIn.value = 'Web-V6';
    protoSel.value = 'tcp6';
    lPortIn.value = '9443';
    dAddrIn.value = '192.168.10.20,exec:sh'; // Injection attempt rejected
    dPortIn.value = '443';
    owChk.checked = true;
    const saveRuleB = dom.findAll(scFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加转发规则'))[0];
    await saveRuleB.click();
    assert.equal(posts.length, 1, 'socat injection payload must be blocked client-side');

    dAddrIn.value = '192.168.10.20';
    await saveRuleB.click();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].url, '/api/services/socat');
    assert.deepEqual(posts[1].body, {
      action: 'add',
      name: 'Web-V6',
      proto: 'tcp6',
      listen_addr: '',
      listen_port: 9443,
      dest_addr: '192.168.10.20',
      dest_port: 443,
      enabled: true,
      open_wan: true,
    });
    assert.equal('spec' in posts[1].body, false, 'socat must use structured fields, never raw spec');
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 Issue #50: Tailscale netfilter_mode selector defaults off, renders saved mode, and posts updated value', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    let saved = null;
    const api = {
      get: async (url) => {
        if (url === '/api/system/packages') return { packages: [], catalog: [] };
        if (url.endsWith('app=all')) return { apps: [{ id: 'tailscale', installed: true, zh_name: 'Tailscale' }] };
        return { app: 'tailscale', installed: true, accept_dns: false, netfilter_mode: 'nodivert' };
      },
      post: async (_url, body) => { saved = body; return { ok: true, app: 'tailscale', ...body }; },
    };
    const host = await renderAppStoreTab({ api, store }, async () => {}, {}, { mkPills: () => document.createElement('div') });
    const btnBy = (node, text) => dom.findAll(node, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === text)[0];
    await btnBy(host, '配置').click();
    const { content, footer } = store.getState().modal;
    const nfSel = dom.findAll(content, (n) => n.tagName === 'SELECT')[0];
    assert.ok(nfSel, 'expected netfilter_mode <select> in Tailscale modal');
    assert.equal(nfSel.value, 'nodivert');
    assert.deepEqual(nfSel.options.map((o) => o.attrs?.value ?? o.value), ['off', 'nodivert', 'on']);
    nfSel.value = 'on';
    await btnBy(footer, '应用并上线').click();
    assert.equal(saved.action, 'save');
    assert.equal(saved.netfilter_mode, 'on');
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 ZMesh PR #543: switch_bands + warnings/tx, null-safe radio pills, set_node_radio & wireless-backhaul guard', async () => {
  const dom = installMiniDom();
  try {
    // 1. summarizeRadio null-safety & states
    assert.equal(summarizeRadio({ subband: '2g', channel: 6, bw_mhz: 20, live: true, up: true }).text, '2.4G ch6 · 20M');
    assert.equal(summarizeRadio({ subband: '5g', channel: 149, bw_mhz: 80, live: true, up: true, cfg_state: 'pending' }).text, '5G ch149 · 80M · 待生效');
    assert.equal(summarizeRadio({ subband: '2g', disabled: true, mesh_off: true }).text, '2.4G 已关');
    const offlineSum = summarizeRadio({ subband: '5g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, cfg_state: 'rejected', cfg_error: 'caps' });
    assert.equal(offlineSum.text, '5G 被拒绝');
    assert.equal(offlineSum.tone, 'danger');

    // 2. renderMeshTab mesh-wide band switch + node list live radio pills
    const store = createStore();
    const posts = [];
    const mkJson = (b) => ({ ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(b) });
    const meshPayload = {
      enabled: true,
      running: true,
      arch_mode: 'zmesh_hybrid',
      role: 'controller',
      al_mac: '02:5a:4d:00:00:01',
      backhaul_policy: 'auto',
      band_2g_disabled: false,
      band_5g_disabled: true,
      nodes: [
        {
          al_mac: 'aa:bb:cc:dd:ee:01',
          name: 'Study-AP',
          role: 'agent',
          online: true,
          backhaul_type: 'ethernet',
          radios: [
            { subband: '2g', band: '2.4G', live: true, up: true, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, chan_util_pct: 18, sta_count: 3, disabled: false, mesh_off: false, cfg_state: 'applied', cfg_error: '', supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HT20', 'HE20', 'HE40'] },
            { subband: '5g', band: '5G', live: false, up: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, disabled: false, mesh_off: true, cfg_state: 'pending', cfg_error: '' },
          ],
        },
        {
          al_mac: 'aa:bb:cc:dd:ee:02',
          name: 'Bedroom-Wireless',
          role: 'agent',
          online: true,
          backhaul_type: 'wireless',
          radios: [
            { subband: '5g', band: '5G', live: true, up: true, channel: 149, bw_mhz: 80, htmode: 'HE80', txpower: 20, chan_util_pct: 25, sta_count: 1, disabled: false, mesh_off: false, cfg_state: 'rejected', cfg_error: 'caps' },
          ],
        },
      ],
      discovered: [],
    };
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST') {
          const body = init?.body ? JSON.parse(init.body) : {};
          posts.push({ url, body });
          if (body.action === 'switch_bands') {
            return mkJson({
              ok: true,
              saved: true,
              tx_id: 'tx-zmesh-543',
              tx: { id: 'tx-zmesh-543', kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending', remaining_secs: 90 },
              band_2g_disabled: body.band === '2g' ? body.disabled : meshPayload.band_2g_disabled,
              band_5g_disabled: body.band === '5g' ? body.disabled : meshPayload.band_5g_disabled,
              warnings: body.disabled ? ['已跳过非有线回程节点 Bedroom-Wireless 的 2g 关闭操作'] : [],
            });
          }
          return mkJson({ ok: true, saved: true, queued: false, online: true });
        }
        if (url === '/api/wireless/mesh') return mkJson(meshPayload);
        return mkJson({ clients: [] });
      },
    });
    const ctx = { store, api };
    const mView = await renderMeshTab(ctx);

    const sw2g = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '2g')[0];
    const sw5g = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '5g')[0];
    assert.ok(sw2g && sw5g, 'expected 全网 2.4G & 全网 5G switches');
    assert.equal(sw2g.checked, true, '2.4G enabled => checked=true');
    assert.equal(sw5g.checked, false, '5G disabled => checked=false');

    // Switch to 节点列表 tab and verify null-safe radio summary pills
    const listTab = dom.findAll(mView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '节点列表')[0];
    await listTab.click();
    const listTxt = dom.collectText(mView);
    assert.ok(listTxt.includes('2.4G ch6 · 20M'), `expected live 2.4G pill: ${listTxt}`);
    assert.ok(listTxt.includes('5G 已关') && listTxt.includes('待生效'), `expected mesh_off/pending pill: ${listTxt}`);
    assert.ok(listTxt.includes('5G ch149 · 80M · 被拒绝'), `expected rejected pill: ${listTxt}`);
    assert.equal(/\b(null|undefined|NaN)\b/.test(listTxt), false, `must never print null/undefined/NaN: ${listTxt}`);

    // Disabling 2.4G opens confirmation modal with wireless-backhaul warning -> confirm triggers switch_bands + txStatus + warning toast
    sw2g.checked = false;
    await sw2g.dispatch('change');
    assert.equal(store.getState().modal.open, true);
    assert.ok(dom.collectText(store.getState().modal.content).includes('无线回程'), 'disable modal must warn about wireless backhaul');
    const confirmDisableB = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认关闭'))[0];
    await confirmDisableB.click();
    assert.deepEqual(posts[0], { url: '/api/wireless/mesh', body: { action: 'switch_bands', band: '2g', disabled: true } });
    assert.equal(store.getState().txStatus?.tx_id, 'tx-zmesh-543', 'Class A switch_bands must trigger global txStatus via api.js');
    assert.ok(store.getState().toasts.some((t) => t.tone === 'warn' && t.message.includes('Bedroom-Wireless')), 'warnings[] must surface as warn toast');

    // Enabling 5G directly sends switch_bands { band: '5g', disabled: false }
    const sw5gReloaded = dom.findAll(mView, (n) => n.tagName === 'INPUT' && n.dataset?.meshBand === '5g')[0];
    sw5gReloaded.checked = true;
    await sw5gReloaded.dispatch('change');
    assert.deepEqual(posts[1], { url: '/api/wireless/mesh', body: { action: 'switch_bands', band: '5g', disabled: false } });
    mView._cleanup?.();

    // 3. subont-drawer.js per-band set_node_radio + supported_channels/htmodes + null telemetry + wireless backhaul guard
    openSubOntConsole(ctx, { node: meshPayload.nodes[0], meshData: meshPayload, allNodes: meshPayload.nodes, initialTab: 'rf' });
    const drw = store.getState().drawer.content;
    const drwTxt = dom.collectText(drw);
    assert.ok(drwTxt.includes('全网已关') && drwTxt.includes('待生效'), `expected mesh_off & pending badges: ${drwTxt}`);
    assert.equal(/\b(null|undefined|NaN)\b/.test(drwTxt), false, `subont drawer must never render null/undefined/NaN: ${drwTxt}`);

    const card2g = dom.findAll(drw, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    const chSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'channel')[0];
    const htSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'htmode')[0];
    const plSel2g = dom.findAll(card2g, (n) => n.dataset?.radioField === 'power_level')[0];
    const enChk2g = dom.findAll(card2g, (n) => n.dataset?.radioEnable === '2g')[0];
    assert.deepEqual(chSel2g.options.map((o) => o.attrs?.value ?? o.value), ['auto', '1', '6', '11']);
    assert.deepEqual(htSel2g.options.map((o) => o.attrs?.value ?? o.value), ['auto', 'HT20', 'HE20', 'HE40']);
    chSel2g.value = '11';
    htSel2g.value = 'HE40';
    plSel2g.value = 'middle';
    enChk2g.checked = false;
    const apply2g = dom.findAll(card2g, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0];
    await apply2g.click();
    assert.deepEqual(posts[2], {
      url: '/api/wireless/mesh',
      body: {
        action: 'set_node_radio',
        al_mac: 'aa:bb:cc:dd:ee:01',
        band: '2g',
        channel: 11,
        htmode: 'HE40',
        disabled: true,
        is_local: false,
        power_level: 'middle',
      },
    });
    store.closeDrawer();

    // 4. Wireless backhaul satellite guard blocks disabling radio (0 POSTs)
    openSubOntConsole(ctx, { node: meshPayload.nodes[1], meshData: meshPayload, allNodes: meshPayload.nodes, initialTab: 'rf' });
    const wDrw = store.getState().drawer.content;
    assert.ok(dom.collectText(wDrw).includes('被拒绝') && dom.collectText(wDrw).includes('能力不支持'), 'rejected cfg_error must render clearly');
    const wCard5g = dom.findAll(wDrw, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '5g')[0];
    const wEnChk = dom.findAll(wCard5g, (n) => n.dataset?.radioEnable === '5g')[0];
    wEnChk.checked = false;
    await wEnChk.dispatch('change');
    assert.equal(wEnChk.checked, true, 'wireless backhaul guard must immediately revert disable toggle');
    wEnChk.checked = false;
    const wApply = dom.findAll(wCard5g, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0];
    const postsBeforeGuard = posts.length;
    await wApply.click();
    assert.equal(posts.length, postsBeforeGuard, 'wireless backhaul guard must block set_node_radio disabled:true POST');
    store.closeDrawer();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0 sticky .tx-banner-progress countdown bar & clients live sparkline / quick actions', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // 1. Sticky .tx-banner-progress countdown bar tracks remaining seconds
    const shellStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      txStatus: { tx_id: 'tx-prog-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    shellStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = document.createElement('div');
    const shell = mountAppShell({
      rootEl: root,
      store: shellStore,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    try {
      await ft.flushMicrotasks(24);
      const progWrap = dom.findAll(root, (n) => n.className === 'tx-banner-progress')[0];
      assert.ok(progWrap, 'expected .tx-banner-progress inside .tx-banner');
      assert.equal(progWrap.children[0].style.width, '100.0%');
      await ft.advanceBy(45_000);
      assert.equal(progWrap.children[0].style.width, '50.0%', 'progress bar must shrink to 50.0% after 45s of 90s countdown');
    } finally {
      shell.destroy();
    }

    // 2. Clients live rate emphasis, VIP/限速/拉黑 quick actions, and live SVG sparkline + offload breakdown in drawer
    const cliStore = createStore();
    const cliPosts = [];
    const clientRow = {
      mac: 'aa:bb:cc:11:22:33',
      hostname: 'MacBook-Pro',
      ip: '192.168.10.22',
      online: true,
      access: 'MLO',
      access_type: 'wifi',
      mld_sta: true,
      wifi_standard: 'Wi-Fi 7 MLO',
      signal_dbm: -52,
      rx_bit_s: 24_000_000,
      tx_bit_s: 4_000_000,
      hw_offload_conns: 18,
      active_conns: 20,
      member_groups: [],
    };
    const cliCtx = {
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/clients/list') return { clients: [clientRow] };
          if (url === '/api/clients/groups') return { groups: [] };
          if (url === '/api/traffic/limits') return { used: 0, max: 32, entries: [] };
          if (url === '/api/traffic/ikuai') return { conn_limits: [], schedules: [] };
          return {};
        },
        post: async (url, body) => { cliPosts.push({ url, body }); return { ok: true }; },
        del: async () => ({ ok: true }),
      },
    };
    const cView = await renderClientsView(cliCtx, 'list');
    const cTxt = dom.collectText(cView);
    assert.ok(cTxt.includes('↓') && cTxt.includes('↑'), 'active client must display live ↓/↑ rates');
    const vipBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === 'VIP')[0];
    const limBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '限速')[0];
    const blkBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '拉黑')[0];
    assert.ok(vipBtn && limBtn && blkBtn, 'expected VIP, 限速, 拉黑 quick action controls');

    await vipBtn.click();
    assert.equal(cliPosts[0].url, '/api/clients/groups');
    assert.equal(cliPosts[0].body.id, 'ferro_vip');
    assert.deepEqual(cliPosts[0].body.members, ['AA:BB:CC:11:22:33']);

    const mgrBtn = dom.findAll(cView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '管理')[0];
    await mgrBtn.click();
    const drawerContent = cliStore.getState().drawer.content;
    const svgs = dom.findAll(drawerContent, (n) => n.tagName === 'SVG');
    const polylines = dom.findAll(drawerContent, (n) => n.tagName === 'POLYLINE');
    assert.ok(svgs.length >= 1 && polylines.length >= 2, 'client drawer must render inline SVG DL/UL sparkline');
    const dTxt = dom.collectText(drawerContent);
    assert.ok(dTxt.includes('极佳'), `expected signal quality badge 极佳: ${dTxt}`);
    assert.ok(dTxt.includes('硬件卸载 18 (90%)'), `expected offload breakdown: ${dTxt}`);
    cliStore.closeDrawer();
    cView._cleanup?.();
  } finally {
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.0 final audit fixes: P1-1 backhaul_policy, P1-2 sticky .wb-banners, P1-3 isMeshOff override, P2-1 armed SSE guard, P2-2 cmdkOpen logout reset, P2-3 audit timer cleanup', async () => {
  const dom = installMiniDom();
  const ft = installFakeTimers();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = {
    innerWidth: 1280,
    addEventListener: winEt.addEventListener.bind(winEt),
    removeEventListener: winEt.removeEventListener.bind(winEt),
    dispatchEvent: winEt.dispatchEvent.bind(winEt),
  };
  try {
    // [P1-1] ZMesh backhaul_policy init (prefers backhaul_policy over legacy backhaul_mode, defaults to 'wired') & POST
    const meshPosts = [];
    const mkMeshCtx = (payload) => ({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/mesh' ? payload : { clients: [] }),
        post: async (url, body) => { meshPosts.push({ url, body }); return { ok: true }; },
      },
    });
    const mView1 = await renderMeshTab(mkMeshCtx({
      enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller',
      backhaul_policy: 'wired', backhaul_mode: 'auto', smart_connect: true,
      ssid: 'MeshHome', encryption: 'sae-mixed', nodes: [], discovered: [],
    }));
    const findBhSel = (root) => dom.findAll(root, (n) => n.tagName === 'SELECT').find((s) =>
      dom.findAll(s, (o) => o.tagName === 'OPTION' && (o.attrs?.value ?? o.value) === 'wireless').length > 0
    );
    const bhSel1 = findBhSel(mView1);
    assert.ok(bhSel1, 'expected 回程策略 <select>');
    assert.equal(bhSel1.value, 'wired', 'P1-1: must read backhaul_policy (wired) over legacy backhaul_mode (auto)');
    bhSel1.value = 'wireless';
    await dom.findAll(mView1, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    await ft.flushMicrotasks(24);
    assert.equal(meshPosts[0].body.backhaul_policy, 'wireless', 'P1-1: save payload must include backhaul_policy');
    assert.equal(meshPosts[0].body.backhaul_mode, 'wireless', 'P1-1: save payload must also keep backhaul_mode');
    mView1._cleanup?.();

    const mViewDef = await renderMeshTab(mkMeshCtx({
      enabled: true, running: true, arch_mode: 'zmesh_hybrid', role: 'controller',
      smart_connect: true, ssid: 'MeshHome', encryption: 'sae-mixed', nodes: [], discovered: [],
    }));
    assert.equal(findBhSel(mViewDef).value, 'wired', 'P1-1: missing backhaul_policy/backhaul_mode must default to wired');
    mViewDef._cleanup?.();

    // [P1-2] Sticky .tx-banner containing block: .wb-banners class + CSS display: contents & flex: none
    const cssText = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/app.css'), 'utf8');
    assert.match(cssText, /\.wb-banners\s*\{\s*display:\s*contents;\s*\}/, 'P1-2: app.css must declare .wb-banners { display: contents; }');
    assert.match(cssText, /\.tx-banner,\s*\.replay-banner\s*\{[^}]*flex:\s*none;/, 'P1-2: .tx-banner, .replay-banner must declare flex: none;');

    const shellStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't1', error: '' },
      txStatus: { tx_id: 'tx-sticky-1', tx_kind: 'ferro_tx', domains: ['wireless_core'], phase: 'pending_confirm', deadline_remaining_s: 90 },
    });
    shellStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const shellRoot = document.createElement('div');
    const shell = mountAppShell({
      rootEl: shellRoot,
      store: shellStore,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    try {
      await ft.flushMicrotasks(24);
      const bannersHost = dom.findAll(shellRoot, (n) => n.className === 'wb-banners')[0];
      assert.ok(bannersHost, 'P1-2: bannerHost must have class wb-banners');
      assert.ok(dom.findAll(bannersHost, (n) => n.className === 'tx-banner').length === 1, 'P1-2: .tx-banner must render inside .wb-banners');

      // [P2-2] cmdkOpen must reset on logout/401 so re-login does not pop stale ⌘K palette
      shellStore.setCmdkOpen(true);
      await ft.flushMicrotasks(16);
      assert.equal(shellStore.getState().cmdkOpen, true);
      assert.ok(dom.findAll(shellRoot, (n) => String(n.className).includes('cmdk-box')).length === 1, 'P2-2: cmdk box should render while open');

      shellStore.setState({ auth: { checked: true, authenticated: false, username: '', csrfToken: '', error: '' }, txStatus: null });
      await ft.flushMicrotasks(16);
      assert.equal(shellStore.getState().cmdkOpen, false, 'P2-2: cmdkOpen must reset to false on logout/401');

      shellStore.setState({ auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't2', error: '' } });
      await ft.flushMicrotasks(24);
      assert.equal(shellStore.getState().cmdkOpen, false, 'P2-2: cmdkOpen must remain false after re-login');
      assert.equal(dom.findAll(shellRoot, (n) => String(n.className).includes('cmdk-box')).length, 0, 'P2-2: stale ⌘K palette must NOT re-open upon re-login');
    } finally {
      shell.destroy();
    }

    // [P1-3] subont-drawer.js isMeshOff: omit disabled when reqOv.disabled == null, preserve explicit reqOv.disabled, allow wireless-backhaul edits
    const rfStore = createStore();
    const rfPosts = [];
    const rfCtx = {
      store: rfStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({}),
        post: async (url, body) => { rfPosts.push({ url, body }); return { ok: true, saved: true, queued: false }; },
      },
    };
    const meshOffNode = {
      al_mac: 'aa:bb:cc:dd:ee:10',
      name: 'Wired-Sat',
      role: 'agent',
      online: true,
      backhaul_type: 'ethernet',
      radios: [
        { subband: '5g', band: '5G', live: true, up: false, channel: 36, bw_mhz: 80, htmode: 'HE80', txpower: 20, disabled: true, mesh_off: true, requested: { disabled: null }, supported_channels: ['auto', '36', '149'], supported_htmodes: ['HE40', 'HE80'] },
        { subband: '2g', band: '2.4G', live: true, up: false, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, disabled: true, mesh_off: true, requested: { disabled: true }, supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HE20', 'HE40'] },
      ],
    };
    const wirelessMeshOffNode = {
      al_mac: 'aa:bb:cc:dd:ee:11',
      name: 'Wireless-Sat',
      role: 'agent',
      online: true,
      backhaul_type: 'wireless',
      radios: [
        { subband: '2g', band: '2.4G', live: true, up: false, channel: 6, bw_mhz: 20, htmode: 'HE20', txpower: 17, disabled: true, mesh_off: true, requested: { disabled: null }, supported_channels: ['auto', '1', '6', '11'], supported_htmodes: ['HE20', 'HE40'] },
      ],
    };
    openSubOntConsole(rfCtx, { node: meshOffNode, meshData: { al_mac: '02:5a:4d:00:00:01', band_5g_disabled: true, band_2g_disabled: true }, allNodes: [meshOffNode, wirelessMeshOffNode], initialTab: 'rf' });
    const drwRf = rfStore.getState().drawer.content;
    const card5gOff = dom.findAll(drwRf, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '5g')[0];
    dom.findAll(card5gOff, (n) => n.dataset?.radioField === 'channel')[0].value = '149';
    await dom.findAll(card5gOff, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 1);
    assert.equal(rfPosts[0].body.channel, 149);
    assert.equal('disabled' in rfPosts[0].body, false, 'P1-3: isMeshOff with reqOv.disabled==null must omit disabled from set_node_radio payload');

    const card2gExplicit = dom.findAll(drwRf, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    dom.findAll(card2gExplicit, (n) => n.dataset?.radioField === 'channel')[0].value = '11';
    await dom.findAll(card2gExplicit, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 2);
    assert.equal(rfPosts[1].body.channel, 11);
    assert.equal(rfPosts[1].body.disabled, true, 'P1-3: isMeshOff with explicit reqOv.disabled=true must preserve disabled:true');
    rfStore.closeDrawer();

    openSubOntConsole(rfCtx, { node: wirelessMeshOffNode, meshData: { al_mac: '02:5a:4d:00:00:01', band_2g_disabled: true }, allNodes: [meshOffNode, wirelessMeshOffNode], initialTab: 'rf' });
    const wCard2gOff = dom.findAll(rfStore.getState().drawer.content, (n) => n.className === 'subont-radio-card' && n.attrs?.['data-band'] === '2g')[0];
    dom.findAll(wCard2gOff, (n) => n.dataset?.radioField === 'channel')[0].value = '11';
    await dom.findAll(wCard2gOff, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用射频设置'))[0].click();
    assert.equal(rfPosts.length, 3, 'P1-3: wireless-backhaul satellite channel edit under isMeshOff must NOT be falsely blocked');
    assert.equal(rfPosts[2].body.channel, 11);
    assert.equal('disabled' in rfPosts[2].body, false, 'P1-3: wireless-backhaul isMeshOff edit must omit disabled');
    rfStore.closeDrawer();

    // [P2-1] clients/list SSE clients.delta does NOT reset armed 拉黑 confirmBtn mid-confirmation, and flushes deferred repaint after disarm timeout
    const cliStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't', error: '' },
      route: { domain: 'clients', subRoute: 'list', hash: '#clients/list' },
    });
    const cliPosts = [];
    const baseClient = {
      mac: 'aa:bb:cc:11:22:33', hostname: 'Studio-Mac', ip: '192.168.10.25',
      online: true, access: 'MLO', access_type: 'wifi', rx_bit_s: 10_000_000, tx_bit_s: 2_000_000,
    };
    const cliView = await renderClientsView({
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/clients/list' ? { clients: [baseClient] } : {}),
        post: async (url, body) => { cliPosts.push({ url, body }); return { ok: true }; },
      },
    }, 'list');
    cliView.isConnected = true;

    const getBlkBtn = () => dom.findAll(cliView, (n) => n.tagName === 'BUTTON' && (n.textContent === '确认拉黑?' || dom.collectText(n).trim() === '拉黑'))[0];
    const blk1 = getBlkBtn();
    assert.equal(dom.collectText(blk1).trim(), '拉黑');
    await blk1.click();
    assert.equal(blk1.textContent, '确认拉黑?');
    assert.equal(blk1.dataset.armed, '1');

    // Simulate 4s SSE clients.delta arriving while confirmBtn is armed
    cliStore.setState({ clients: [{ ...baseClient, hostname: 'Studio-Mac-SSE' }] });
    await ft.flushMicrotasks(12);
    assert.equal(getBlkBtn(), blk1, 'P2-1: SSE clients.delta must NOT destroy armed confirmBtn');
    assert.equal(blk1.textContent, '确认拉黑?', 'P2-1: armed confirmBtn label must stay intact across SSE frame');
    assert.equal(blk1.dataset.armed, '1');

    // Letting 3.5s disarm window expire flushes deferred SSE repaint cleanly
    await ft.advanceBy(3600);
    assert.ok(dom.collectText(cliView).includes('Studio-Mac-SSE'), 'P2-1: deferred SSE repaint must flush once confirmBtn disarms');

    // Arm again, survive SSE frame, and complete 2nd click -> POST block
    const blk2 = getBlkBtn();
    await blk2.click();
    assert.equal(blk2.textContent, '确认拉黑?');
    cliStore.setState({ clients: [{ ...baseClient, hostname: 'Studio-Mac-SSE2' }] });
    await ft.flushMicrotasks(12);
    assert.equal(getBlkBtn(), blk2);
    assert.equal(blk2.dataset.armed, '1');
    await blk2.click();
    await ft.flushMicrotasks(12);
    assert.equal(cliPosts.length, 1, 'P2-1: 2nd click after SSE frame must execute block POST');
    assert.equal(cliPosts[0].body.action, 'block');
    cliView.isConnected = false;
    cliView._cleanup?.();

    // [P2-3] overview/index.js tracks 40ms __ferroPendingHealthAudit timer in staggerTimers so _cleanup clears it
    globalThis.window.__ferroPendingHealthAudit = true;
    const ovStore = createStore({ route: { domain: 'overview', subRoute: 'overview', hash: '#overview' } });
    const timersBeforeOv = ft.pendingCount;
    const ovView = await renderOverviewView({
      store: ovStore,
      board: { board_id: 'g100s-17n3', compatible: 'zte,g100s-17n3', capabilities: {} },
      api: {
        isReplayMode: () => false,
        get: async () => ({ home: { device: { model: 'G100S-17N3' } } }),
      },
    }, 'overview');
    assert.equal(globalThis.window.__ferroPendingHealthAudit, false);
    assert.equal(ft.pendingCount, timersBeforeOv + 4, 'P2-3: 3 stagger timers + 40ms health audit timer must be scheduled');
    ovView._cleanup();
    assert.equal(ft.pendingCount, timersBeforeOv, 'P2-3: _cleanup() must cancel the 40ms health audit timer deterministically');
    await ft.advanceBy(100);
    assert.equal(ovStore.getState().modal.open, false, 'P2-3: cancelled 40ms timer must not open health audit modal');
  } finally {
    delete globalThis.window?.__ferroPendingHealthAudit;
    globalThis.window = prevWin;
    ft.restore();
    dom.restore();
  }
});

test('FerroOS 6.0.1 Pillar 4C: app-icons-map, createAppMultiPicker, per-device multi-app control, ikuai multi-create & peak EQ bars', async () => {
  // 1. app-icons-map newly added apps + specific-before-general ordering
  assert.equal(matchAppIdentity('汽水音乐')?.code, '汽');
  assert.equal(matchAppIdentity('Kimi')?.code, 'KM');
  assert.equal(matchAppIdentity('腾讯元宝')?.code, '元');
  assert.equal(matchAppIdentity('通义千问')?.code, '问');
  assert.equal(matchAppIdentity('得物')?.code, '物');
  assert.equal(matchAppIdentity('BOSS直聘')?.code, '聘');
  assert.equal(matchAppIdentity('酷安')?.code, '酷');
  assert.equal(matchAppIdentity('懂车帝')?.code, '车');
  assert.equal(matchAppIdentity('百度贴吧')?.code, '吧', '百度贴吧 must match before generic 百度');
  assert.equal(matchAppIdentity('百度搜索')?.code, '度');

  const dom = installMiniDom();
  try {
    // 2. createAppMultiPicker: search, category filter, multi-select, select-all/clear, existingMap badges
    const sampleApps = [
      { id: 'oaf:5201', name: '抖音', category: '影音流媒' },
      { id: 'oaf:5210', name: '汽水音乐', category: '影音流媒' },
      { id: 'oaf:6101', name: '王者荣耀', category: '游戏对战' },
      { id: 'oaf:4103', name: 'Kimi', category: '办公协作' },
    ];
    let lastChanged = [];
    const existingMap = new Map([['oaf:5201', { action: 'block', enabled: true }]]);
    const picker = createAppMultiPicker({
      apps: sampleApps,
      existingMap,
      onChange: (ids) => { lastChanged = ids; },
    });
    assert.ok(dom.collectText(picker.el).includes('已阻断'), 'picker must render existing rule badge');

    // Category filter -> 影音流媒 (2 apps) -> 全选当前
    const mediaChip = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '影音流媒')[0];
    await mediaChip.click();
    assert.equal(dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox').length, 2);
    const selectAllBtn = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '全选当前')[0];
    await selectAllBtn.click();
    assert.deepEqual(picker.getSelected(), ['oaf:5201', 'oaf:5210']);
    assert.deepEqual(lastChanged, ['oaf:5201', 'oaf:5210']);

    // Search filter -> Kimi -> toggle checkbox adds 3rd app
    const allChip = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '全部')[0];
    await allChip.click();
    const searchIn = dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'search')[0];
    searchIn.value = 'Kimi';
    await searchIn.dispatch('input');
    const kimiChk = dom.findAll(picker.el, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:4103')[0];
    assert.ok(kimiChk, 'search must narrow checklist to Kimi');
    kimiChk.checked = true;
    await kimiChk.dispatch('change');
    assert.deepEqual(picker.getSelected(), ['oaf:5201', 'oaf:5210', 'oaf:4103']);
    assert.ok(dom.collectText(picker.el).includes('已选 3 个应用'));

    // Clear all
    const clearBtn = dom.findAll(picker.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '清空已选')[0];
    await clearBtn.click();
    assert.deepEqual(picker.getSelected(), []);

    // 3. clients/index.js: per-device app_policies badge + drawer 应用与时段管控 tab + + 多选添加应用 modal -> save_app_policies
    const cliStore = createStore();
    const cliPosts = [];
    const ikuaiState = {
      nft_active: true,
      connlimit_kmod_ready: true,
      conn_limits: [],
      schedules: [],
      builtin_apps: sampleApps,
      custom_apps: [{ id: 'c_lab', name: '内网云盘', category: '自定义', enabled: true }],
      app_policies: [
        { id: 'ap_1', app_id: 'oaf:5201', app_name: '抖音', target_mac: 'aa:bb:cc:11:22:33', action: 'block', rate_mbps: 0, wan_iface: '', enabled: true },
        { id: 'ap_all', app_id: 'oaf:6101', app_name: '王者荣耀', target_mac: 'all', action: 'limit', rate_mbps: 5, wan_iface: '', enabled: true },
      ],
    };
    const cliCtx = {
      store: cliStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/clients/list') {
            return { clients: [{ mac: 'aa:bb:cc:11:22:33', hostname: 'Kids-iPad', ip: '192.168.10.33', online: true, access_type: 'wifi' }] };
          }
          if (url === '/api/traffic/ikuai') return ikuaiState;
          if (url === '/api/wan/multiwan') return { lines: [{ logical_wan_id: 'wan', proto: 'pppoe', link_up: true }] };
          return {};
        },
        post: async (url, body) => {
          cliPosts.push({ url, body });
          if (url === '/api/traffic/ikuai' && body.action === 'save_app_policies') {
            for (const appId of body.app_ids) {
              if (!ikuaiState.app_policies.some((p) => p.app_id === appId && p.target_mac === body.target_mac)) {
                ikuaiState.app_policies.push({ id: `ap_${appId}`, app_id: appId, app_name: appId, target_mac: body.target_mac, action: body.policy_action, rate_mbps: body.rate_mbps, wan_iface: body.wan_iface, enabled: body.enabled });
              }
            }
            return { ok: true, applied: true, kernel_dpi_synced: true, saved_count: body.app_ids.length };
          }
          return { ok: true, applied: true };
        },
        del: async () => ({ ok: true }),
      },
    };
    const cView = await renderClientsView(cliCtx, 'list');
    assert.ok(dom.collectText(cView).includes('应用 1'), 'clients table must show 应用 1 badge');

    // Click status cell -> opens drawer directly on 应用与时段管控 tab
    const appBadge = dom.findAll(cView, (n) => n.className === 'badge badge-info' && dom.collectText(n).trim() === '应用 1')[0];
    const clickCell = dom.findAll(cView, (n) => String(n.className).includes('cli-click-cell') && dom.findAll(n, (x) => x === appBadge).length > 0)[0];
    await clickCell.click();
    const drwTxt = dom.collectText(cliStore.getState().drawer.content);
    assert.ok(drwTxt.includes('应用与时段管控') && drwTxt.includes('应用管控 (1)') && drwTxt.includes('抖音'), `drawer control tab must render per-device app policies: ${drwTxt}`);
    assert.ok(drwTxt.includes('另有 1 条全网应用策略'), 'drawer must show subtle global policy notice');

    // Open + 多选添加应用 modal, pick 2 apps, submit atomic save_app_policies
    const addMultiBtn = dom.findAll(cliStore.getState().drawer.content, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('多选添加应用'))[0];
    await addMultiBtn.click();
    const modalContent = cliStore.getState().modal.content;
    const modalFooter = cliStore.getState().modal.footer;
    assert.ok(dom.collectText(modalContent).includes('内网云盘'), 'modal picker must include enabled custom apps');
    const c1 = dom.findAll(modalContent, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:5210')[0];
    const c2 = dom.findAll(modalContent, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:4103')[0];
    c1.checked = true; await c1.dispatch('change');
    c2.checked = true; await c2.dispatch('change');
    const submitMulti = dom.findAll(modalFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('批量生效 (2 个应用)'))[0];
    assert.ok(submitMulti, 'submit button must show 批量生效 (2 个应用)');
    await submitMulti.click();
    assert.equal(cliPosts.length, 1);
    assert.deepEqual(cliPosts[0], {
      url: '/api/traffic/ikuai',
      body: {
        action: 'save_app_policies',
        target_mac: 'aa:bb:cc:11:22:33',
        app_ids: ['oaf:5210', 'oaf:4103'],
        policy_action: 'block',
        rate_mbps: 0,
        wan_iface: '',
        enabled: true,
      },
    });
    assert.equal(cliStore.getState().modal.open, false);
    assert.ok(dom.collectText(cliStore.getState().drawer.content).includes('应用管控 (3)'), 'drawer must refresh with newly added policies');
    cliStore.closeDrawer();
    cView._cleanup?.();

    // 4. traffic/ikuai.js create drawer multi-select posts save_app_policies
    const ikStore = createStore();
    const ikPosts = [];
    const ikCtx = {
      store: ikStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/traffic/ikuai') return ikuaiState;
          if (url === '/api/wan/multiwan') return { lines: [{ logical_wan_id: 'wan', proto: 'pppoe', link_up: true }] };
          if (url === '/api/clients/list') return { clients: [] };
          return {};
        },
        post: async (url, body) => { ikPosts.push({ url, body }); return { ok: true, applied: true, saved_count: body.app_ids?.length || 1 }; },
      },
    };
    const ikView = await renderIkuaiPoliciesTab(ikCtx, false);
    const newPolBtn = dom.findAll(ikView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 新建策略'))[0];
    await newPolBtn.click();
    const ikDrw = ikStore.getState().drawer.content;
    const ikC1 = dom.findAll(ikDrw, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:5201')[0];
    const ikC2 = dom.findAll(ikDrw, (n) => n.tagName === 'INPUT' && n.attrs?.['data-app-id'] === 'oaf:6101')[0];
    ikC1.checked = true; await ikC1.dispatch('change');
    ikC2.checked = true; await ikC2.dispatch('change');
    const createBatchBtn = dom.findAll(ikDrw, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('批量创建 (2 条策略)'))[0];
    assert.ok(createBatchBtn, 'ikuai create drawer must show 批量创建 (2 条策略)');
    await createBatchBtn.click();
    assert.equal(ikPosts.length, 1);
    assert.equal(ikPosts[0].body.action, 'save_app_policies');
    assert.deepEqual(ikPosts[0].body.app_ids, ['oaf:5201', 'oaf:6101']);
    ikView._cleanup?.();

    // 5. Carbon NPU 8-Queue EQ bar peak-relative --fill polish (exact pct text preserved, dominant 30% queue scales to 100% fill)
    const qosView = await renderTrafficView({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          enabled: true,
          profile: 'smart',
          sqm_live: {
            qos_available: true,
            queues: [
              { id: 0, flows: 5, bytes: 100 },
              { id: 1, flows: 20, bytes: 300 },
              { id: 2, flows: 10, bytes: 150 },
              { id: 3, flows: 10, bytes: 150 },
              { id: 4, flows: 10, bytes: 150 },
              { id: 5, flows: 10, bytes: 150 },
              { id: 6, flows: 0, bytes: 0 },
              { id: 7, flows: 0, bytes: 0 },
            ],
          },
        }),
      },
    }, 'qos');
    const meters = dom.findAll(qosView, (n) => n.className === 'npu-ch-meter');
    assert.equal(meters.length, 8);
    assert.equal(meters[1].style['--fill'], '100.0%', 'dominant 30% queue must scale --fill to 100.0%');
    assert.ok(dom.collectText(qosView).includes('30.0%'), 'exact 30.0% readout must be preserved');
    qosView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroOS 6.0.2 Apple 27 Liquid Glass Mandates: 1x8 ports strip, open App Store .apk dropzone + save_repos, System NTP/Syslog & zero banned jargon', async () => {
  const dom = installMiniDom();
  try {
    // The topology links to the dedicated clients view; don't duplicate its table.
    const ovStore = createStore({
      clients: [
        { mac: 'AA:BB:CC:DD:EE:01', ip: '192.168.10.21', hostname: 'iPhone', device_model: 'iPhone 18 Pro Max', vendor: 'Apple', online: true, access_type: 'wifi', mld_sta: true, signal_dbm: -46, rx_bit_s: 142000000, tx_bit_s: 12000000 },
        { mac: 'AA:BB:CC:DD:EE:02', ip: '240e:3b3:2f10:8a40:c8d2:7a9f:fe12:4b91', hostname: 'HEROICUS-MAC', vendor: 'Apple', online: true, access_type: 'wired', interface: 'lan1', rx_bit_s: 8800000, tx_bit_s: 2100000 },
      ],
    });
    const ovView = await renderOverviewView({
      store: ovStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({
          board_id: 'g100s-17n3',
          home: {
            pon: { mode: 'xgpon', state: 'O5', rx_dbm: -18.4, tx_dbm: 2.3 },
            wan: { up: true, rx_bps: 120000000, tx_bps: 25000000, rtt_ms: 9 },
            npu: { flowtable_hw: 12, flowtable_total: 12, flowtable_hw_pct: 100, ct_total: 32 },
          },
          live_apps: [
            { app_id: 101, cat_id: 4, name: '视频 · 抖音', live_bps: 42000000, devices: [{ ip: '192.168.10.21', mac: 'AA:BB:CC:DD:EE:01', live_bps: 42000000 }] },
          ],
        }),
        post: async () => ({ ok: true }),
      },
    }, 'overview');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'ports-strip-1x8').length, 1, 'expected 1x8 ports backplane');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'port-diag-strip').length, 0, 'must remove persistent .port-diag-strip');
    assert.equal(dom.findAll(ovView, (n) => n.className === 'health-inline-strip').length, 1, 'expected inline health strip');
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-apps-tile-grid')).length, 1, 'expected horizontal apps tile grid');
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-app-meter')).length, 0, 'apps tiles must not render progress bars');
    const bento = dom.findAll(ovView, (n) => String(n.className || '').includes('ov-bento'))[0];
    assert.equal(bento.children.length, 5, 'expected 5 overview cards');
    assert.deepEqual(
      bento.children.map((c) => dom.collectText(dom.findAll(c, (n) => n.tagName === 'H3')[0])),
      ['全链路光路与网络拓扑', '活跃应用', '网络总览', '系统与硬件加速', '物理端口'],
      'overview cards must follow the current top-to-bottom order'
    );
    assert.equal(dom.findAll(ovView, (n) => String(n.className || '').includes('ov-clients-table')).length, 0);
    const summary = dom.findAll(ovView, (n) => String(n.className || '').includes('ov-client-summary'));
    assert.equal(summary.length, 1);
    assert.match(dom.collectText(summary[0]), /在线 2 台/);
    const firstPortBtn = dom.findAll(ovView, (n) => n.tagName === 'BUTTON' && String(n.className || '').includes('port-tile'))[0];
    await firstPortBtn.click();
    assert.equal(ovStore.getState().modal.open, true, 'clicking a physical port must open port detail modal directly');
    ovStore.closeModal();
    const ovTxt = dom.collectText(ovView);
    assert.ok(ovTxt.includes('iPhone 18 Pro Max'), 'active app tile must resolve friendly device model from clients');
    assert.equal(ovTxt.includes('延迟健康雷达') || ovTxt.includes('8 域事务护盾') || ovTxt.includes('Schema v14'), false);
    const iconsSrc = fs.readFileSync(path.join(WEB_ROOT, 'src/lib/icons.js'), 'utf8');
    const logoFnSrc = iconsSrc.slice(iconsSrc.indexOf('export function renderBrandLogoSvg'), iconsSrc.indexOf('export function renderForgeCheckSvg'));
    const idxHtml = fs.readFileSync(path.join(WEB_ROOT, 'index.html'), 'utf8');
    const wwwRootHtml = fs.readFileSync(path.join(WEB_ROOT, 'files/www-root-index.html'), 'utf8');
    for (const darkHex of ['#334155', '#1E293B', '#0F172A', '#0B1120']) {
      assert.equal(logoFnSrc.toUpperCase().includes(darkHex), false, `renderBrandLogoSvg must not contain dark logo hex ${darkHex}`);
      assert.equal(idxHtml.toUpperCase().includes(darkHex), false, `index.html must not contain dark logo hex ${darkHex}`);
      assert.equal(wwwRootHtml.toUpperCase().includes(darkHex), false, `www-root-index.html must not contain dark logo hex ${darkHex}`);
    }
    ovView._cleanup?.();

    // 2. Open App Store: .apk dropzone + custom save_repos + zero <text> monogram icons
    const storePosts = [];
    const storeState = createStore();
    const storeView = await renderAppStoreTab({
      store: storeState,
      api: {
        isReplayMode: () => false,
        get: async (url) =>
          url.includes('/api/system/packages')
            ? { ok: true, compatible: 'aarch64_cortex-a53', catalog: [], packages: [], repositories: ['https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/packages/packages.adb'] }
            : { ok: true, apps: {} },
        post: async (url, body) => {
          storePosts.push({ url, body });
          return { ok: true, results: [{ name: 'mosdns', version: '5.3.3-r1', zh_name: 'MosDNS 分流解析' }], message: '自定义软件源已保存' };
        },
      },
    }, async () => {});
    assert.ok(dom.findAll(storeView, (n) => String(n.className || '').includes('apk-dropzone')).length >= 1, 'expected .apk-dropzone');
    assert.equal(dom.findAll(storeView, (n) => n.tagName === 'TEXT').length, 0, 'store vector icons must have 0 <text> monogram fallbacks');
    const repoBtn = dom.findAll(storeView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('自定义软件源'))[0];
    assert.ok(repoBtn, 'expected 自定义软件源 button');
    await repoBtn.click();
    assert.equal(storeState.getState().modal.open, true);
    const saveRepoBtn = dom.findAll(storeState.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存软件源'))[0];
    await saveRepoBtn.click();
    assert.equal(storePosts.some((p) => p.body?.action === 'save_repos'), true);

    // 3. System General: zero "一键满速优化" button & exposes LAN NTP + Syslog controls
    const sysView = await renderSystemView({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          hostname: 'FerroOS',
          timezone: 'CST-8',
          zonename: 'Asia/Shanghai',
          ntp_enabled: true,
          ntp_server_enabled: true,
          ntp_servers: ['ntp.aliyun.com'],
          log_size_kb: 512,
          log_ip: '',
          log_port: 514,
          log_proto: 'udp',
        }),
        post: async () => ({ ok: true, saved: true }),
      },
    }, 'general');
    const sysTxt = dom.collectText(sysView);
    assert.equal(sysTxt.includes('一键满速优化'), false, 'must remove 一键满速优化');
    assert.ok(sysTxt.includes('局域网内网 NTP 授时服务') && sysTxt.includes('日志缓冲区与远程 Syslog 转发'));
    sysView._cleanup?.();
  } finally {
    dom.restore();
  }
});
