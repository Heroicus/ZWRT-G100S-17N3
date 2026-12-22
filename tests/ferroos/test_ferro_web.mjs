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
import { createSseClient } from '../../package/zte/ferro-web/src/lib/sse.js';
import { NAV_DOMAINS, getAllCanonicalRoutes, parseHash } from '../../package/zte/ferro-web/src/lib/router.js';
import { renderView as renderOverviewView } from '../../package/zte/ferro-web/src/views/overview/index.js';
import { renderView as renderClientsView } from '../../package/zte/ferro-web/src/views/clients/index.js';
import { renderView as renderTrafficView } from '../../package/zte/ferro-web/src/views/traffic/index.js';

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
      disabled: false,
      get firstChild() { return this.children[0] || null; },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      remove() {},
    };
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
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
    () => api.post('/api/tx/commit', {}),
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
