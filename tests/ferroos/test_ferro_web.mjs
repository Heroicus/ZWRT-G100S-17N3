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
import { createApiClient, ApiError } from '../../package/zte/ferro-web/src/lib/api.js';
import { openMihomoUpload, uploadMihomo } from '../../package/zte/ferro-web/src/lib/mihomo-upload.js';
import { createSseClient } from '../../package/zte/ferro-web/src/lib/sse.js';
import { NAV_DOMAINS, SIDEBAR_SUBMENUS, getAllCanonicalRoutes, parseHash } from '../../package/zte/ferro-web/src/lib/router.js';
import { renderView as renderOverviewView } from '../../package/zte/ferro-web/src/views/overview/index.js';
import { renderView as renderClientsView } from '../../package/zte/ferro-web/src/views/clients/index.js';
import { renderView as renderTrafficView } from '../../package/zte/ferro-web/src/views/traffic/index.js';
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
import { renderMeshTab } from '../../package/zte/ferro-web/src/views/wireless/mesh.js';
import { renderView as renderSystemView } from '../../package/zte/ferro-web/src/views/system/index.js';
import { renderGlobalProxyView } from '../../package/zte/ferro-web/src/views/security/gateway.js';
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
        const e = { preventDefault() {}, target: this, ...eventObj };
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
    assert.match(overview, /3 台 · 无线 0 \/ 有线 2/);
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
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wan/interfaces' ? devicesPayload : {}),
        post: async (url, body) => {
          posts.push({ url, body });
          if (body?.action === 'delete_device' && deleteConflict) {
            throw new ApiError(409, 'DEVICE_IN_USE', '设备仍被引用', 'req-in-use', { references: ['network.iot', 'firewall.zone_iot'] });
          }
          return postResp;
        },
      },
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
    const origGet = ctx.api.get;
    ctx.api.get = async (url) => (url === '/api/wan/interfaces' ? ifacesPayload : url === '/api/wan/ipv6' ? ipv6Payload : origGet(url));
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
    const mwCtx = {
      store: mwStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wan/mode') {
            mwModeGet += 1;
            return { mode: 'router', wan_proto: 'pppoe', bridge_port: 'lan1', bridge_port_candidates: ['lan2', 'lan3'], br_lan_ports: ['lan1', 'lan2', 'lan3', 'fttr0', 'pon'], available_ports: ['lan1', 'lan2', 'lan3', 'lan4'], lan_ip: '192.168.10.1' };
          }
          return { lines: [] };
        },
        post: async () => ({ ok: true, confirm_required: true, tx_id: 'net-mw-1', deadline_remaining_s: 90 }),
      },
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
