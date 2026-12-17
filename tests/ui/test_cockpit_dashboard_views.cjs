// SPDX-License-Identifier: GPL-2.0-only
'use strict';
// FERRO_DASHBOARD_WEB=<rebuilt web directory> FERRO_CHROME=<Chrome executable> node --test this-file
// All page requests are intercepted over Chrome's process pipe; no test server or device is used.
const assert = require('node:assert/strict');
const { BrowserPipe } = require('./cockpit_browser_pipe.cjs');
const { readFile, mkdtemp, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { isAbsolute, join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { test } = require('node:test');

const web = process.env.FERRO_DASHBOARD_WEB;
const chrome = process.env.FERRO_CHROME;
const origin = 'https://ferro-dashboard.test';
const insecureOrigin = 'http://ferro-dashboard.test';
const loginPaths = ['/login', '/login/', '/login.html'];
const nativeStatus = '/api/v2/xray';
const nativeHistory = '/api/v2/flight/history';
const nativeLogin = '/api/v2/ferro-auth/login';
const epoch = 'a'.repeat(32);
const pages = [
  ['/network', '网络', ['wan', 'lan', 'ports', 'multiwan', 'firewall']],
  ['/wireless', '无线', ['wifi', 'guests', 'clients', 'advanced']],
  ['/fiber', '光纤与电视', ['optics', 'fttr', 'iptv']],
  ['/diagnosis', '诊断', ['checks', 'hardware', 'lab']],
  ['/system', '系统', ['account', 'backup', 'firmware', 'maintenance', 'extensions']],
];
const board = { status: 'detected', compatible: 'zte,g100s-17n3', profile_evidence: 'reference_baseline' };
const optics = {
  schema: 1, writes_allowed: false, boot_epoch: epoch, timestamp_ms: 10000, board_identity: board, net: {},
  access: { schema: 1, optical: { rx_dbm: {
    source: 'pon_bosa_ddm_raw_shm_v4', unit: 'dBm', value: -18.75, evidence: 'direct', freshness: 'fresh',
    phase: 'observed', support: 'reference_baseline', generation: null, health: null, reason: null,
    sampled_at: { clock: 'monotonic', sample_mono_ms: 9900, observed_mono_ms: 10000, max_age_ms: 32000 },
  } } },
};
const outlet = {
  schema: 1, writes_allowed: false, boot_epoch: epoch, timestamp_ms: 1300, board_identity: board, net: {},
  access: { schema: 1, wan_interfaces: {
    schema: 1, clock: 'boottime', expires_after_ms: 4000, internet_verified: null, freshness: 'fresh',
    source: 'netifd_interface_v1', sample_boottime_ms: 2400, snapshot_boottime_ms: 2500, role_epoch: '4',
    boot_epoch: epoch, items: [{ logical_interface: 'bound_wan', observed_state: 'up', availability: true,
      l3_ifindex: 7, internet_verified: null }],
  } },
};
const history = {
  schema: 1, writes_allowed: false, status: 'available', clock: 'boottime', freshness: 'fresh', boot_epoch: epoch,
  recorder_epoch: 'b'.repeat(32), started_boottime_ms: 1000, snapshot_boottime_ms: 3100,
  metric_source: 'npu_offload_summary', interval_ms: 1000, window_bins: 1020,
  oldest_bin: 2, latest_bin: 3, next_before_bin: null, events: [],
  rows: [
    { bin: 2, status: 'missing' },
    { bin: 3, status: 'captured', observed_boottime_ms: 3040, zcam_used: 0, zcam_evidence: 'direct' },
  ],
};

test('the bundled settings and standalone login preserve routes, permissions and honest states', {
  timeout: 30000,
  skip: !web && !chrome && 'requires rebuilt assets and the local Chrome executable',
}, async () => {
  assert.ok(web && isAbsolute(web), 'set FERRO_DASHBOARD_WEB to freshly rebuilt local browser assets');
  assert.ok(chrome && isAbsolute(chrome), 'set FERRO_CHROME to the existing local Chrome executable');
  const fileTypes = new Map([
    ['/react-home.js', 'text/javascript'], ['/react-settings.js', 'text/javascript'], ['/react-runtime.js', 'text/javascript'], ['/react-login.js', 'text/javascript'],
    ['/react-home.css', 'text/css'], ['/login.css', 'text/css'], ['/icon.svg', 'image/svg+xml'], ['/manifest.json', 'application/manifest+json'],
  ]);
  const assets = new Map(await Promise.all([...fileTypes].map(async ([file, type]) =>
    [file, [type, await readFile(join(web, file.slice(1)))]])));
  const html = await readFile(join(web, 'product.html'));
  const loginHtml = await readFile(join(web, 'login.html'));
  const homeHtml = await readFile(join(web, 'index.html'));
  const profile = await mkdtemp(join(tmpdir(), 'ferro-dashboard-browser-'));
  const browser = new BrowserPipe(profile);
  const failures = [];
  const calls = [];
  const cancelled = new Set();
  const staleInterceptions = [];
  const replies = new Set();
  let deniedStatus = 401;
  let fibreRead = false;
  let outletRead = false;
  let flightRead = true;
  let sessionMarker = null;
  try {
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await browser.send('Target.attachToTarget', { targetId, flatten: true });
    const send = (method, params) => browser.send(method, params, sessionId);
    async function reply(event) {
      const { request, requestId, networkId } = event;
      const url = new URL(request.url);
      try {
        assert.ok([origin, insecureOrigin].includes(url.origin));
        if (url.pathname.startsWith('/api/')) assert.equal(url.origin, origin, 'HTTP auth/telemetry is forbidden');
        calls.push([request.method, url.pathname]);
        let type = 'text/plain', body = Buffer.alloc(0), status = 200;
        let native = false;
        if (request.method === 'HEAD' && url.pathname === nativeLogin) status = sessionMarker ? 204 : 404;
        else {
          assert.equal(request.method, 'GET');
          if (url.pathname === nativeStatus || url.pathname === nativeHistory) {
            const frame = url.pathname === nativeStatus ? (fibreRead ? optics : outletRead && outlet) : (flightRead && history);
            if (frame) { body = Buffer.from(JSON.stringify(frame)); type = 'application/json'; native = true; }
            else status = url.pathname === nativeStatus ? deniedStatus : 401;
          } else if (assets.has(url.pathname)) [type, body] = assets.get(url.pathname);
          else if (url.pathname === '/') { type = 'text/html'; body = homeHtml; }
          else if (loginPaths.includes(url.pathname)) {
            type = 'text/html'; body = loginHtml;
          } else if (url.pathname === '/login/other') {
            // Even with a mistakenly served login shell, a descendant must never mount Account.
            type = 'text/html'; body = loginHtml;
          } else if (pages.some(([route]) => [route, route + '/'].includes(url.pathname)) || url.pathname === '/settings.html') {
            type = 'text/html'; body = html;
          } else if (url.pathname === '/favicon.ico' || url.pathname === '/sw.js') status = 404;
          else assert.fail('unexpected fixture request ' + url.pathname);
        }
        await send('Fetch.fulfillRequest', {
          requestId, responseCode: status, ...(status === 204 ? {} : { body: body.toString('base64') }),
          responseHeaders: [
            { name: 'Content-Type', value: type },
            ...(status === 204 ? [] : [{ name: 'Content-Length', value: String(body.length) }]),
            { name: 'Cache-Control', value: 'no-store' },
            ...(native ? [{ name: 'X-Ferro-Read', value: 'frread1' }] : []),
            ...(status === 204 && sessionMarker ? [{ name: 'X-Ferro-Session', value: sessionMarker }] : []),
          ],
        });
      } catch (error) {
        if (networkId && error.message === 'Fetch.fulfillRequest: Invalid InterceptionId.') {
          staleInterceptions.push([networkId, url.pathname]);
        } else {
          failures.push(url.pathname + ': ' + error.message);
          await send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
        }
      }
    }
    browser.onEvent = ({ method, params }) => {
      if (method === 'Fetch.requestPaused') {
        const handled = reply(params);
        replies.add(handled);
        void handled.finally(() => replies.delete(handled));
      }
      if (method === 'Network.loadingFailed' && params.canceled) cancelled.add(params.requestId);
      if (method === 'Runtime.exceptionThrown') failures.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
    };
    await send('Page.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Network.setBypassServiceWorker', { bypass: true });
    await send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });

    async function evaluate(fn, ...args) {
      const expression = '(' + fn.toString() + ')(...' + JSON.stringify(args) + ')';
      const result = await send('Runtime.evaluate', { expression, returnByValue: true });
      if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
      return result.result.value;
    }
    async function until(fn, ...args) {
      for (let attempt = 0; attempt < 80; ++attempt) {
        try { if (await evaluate(fn, ...args)) return; }
        catch (error) { if (!/context/i.test(error.message)) throw error; }
        await delay(50);
      }
      assert.fail('condition did not settle: ' + fn.toString() + '\n' + failures.join('\n'));
    }
    async function navigate(route, title, from = origin) {
      const moved = await send('Page.navigate', { url: from + route });
      assert.equal(moved.errorText, undefined);
      await until((expected, url) => location.href === url && document.querySelector('h1')?.textContent === expected, title, from + route);
    }
    const click = (selector) => evaluate((selected) => document.querySelector(selected).click(), selector);
    const viewport = (width) => send('Emulation.setDeviceMetricsOverride',
      { width, height: 900, deviceScaleFactor: 1, mobile: false });

    await viewport(390);
    for (const [route, title, ids] of pages) {
      await navigate(route, title);
      assert.deepEqual(await evaluate(() => [...document.querySelectorAll('nav a[aria-current=page]')].map(link =>
        link.getAttribute('href'))), [route], title + ' active navigation');
      for (const id of ids) {
        assert.equal(await evaluate((id, route) => {
          const panel = document.getElementById(id);
          const heading = id + '-title';
          return !!panel && panel.getAttribute('aria-labelledby') === heading &&
            !!panel.querySelector('h2#' + heading) && !!document.querySelector('nav a[href="#' + id + '"]') &&
            !!document.querySelector('#ferro-dash-sidebar nav a[href="' + route + '#' + id + '"]');
        }, id, route), true, id);
      }
      assert.equal(await evaluate(() => document.querySelectorAll('form,input,button[type=submit]').length), 0, title);
      assert.equal(await evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, title + ' mobile overflow');
    }
    assert.equal(await evaluate(() => document.querySelector('#firmware input[type=file]') === null), true);
    const store = '#ferro-nav-desktop-system a[href="/system#store"]';
    assert.equal(await evaluate((selector) => document.querySelector(selector)?.textContent, store), '插件市场');
    assert.ok(await evaluate(() => !!document.querySelector('#extensions a[href="#store"]') &&
      !document.querySelector('#store, a[href*="/luci/admin/store"]')));
    const beforeStore = calls.filter(([, path]) => path.startsWith('/api/')).length;
    await click('.ferro-dash__mobile-toggle');
    const mobileStore = '#ferro-nav-mobile-system a[href="/system#store"]';
    await until((selector) => !!document.querySelector(selector), mobileStore);
    await click(mobileStore);
    await until(() => location.hash === '#store' && !!document.querySelector('#store h2'));
    assert.ok(await evaluate((selector) => document.querySelector(selector).getAttribute('aria-current') === 'location' &&
      document.querySelector('#store h2').innerText === '插件市场' &&
      document.querySelector('#store [role=status]').innerText.includes('暂未接通') &&
      !document.querySelector('#store details, #store input, #store button:not(.ferro-help-hint__button), #store form, #account') &&
      document.documentElement.scrollWidth <= window.innerWidth, store));
    assert.deepEqual(await evaluate(() => [...document.querySelectorAll('#store dd')].map(item => item.textContent)),
      ['未知', '未取得已验签目录']);
    await click('#store a[href="#extensions"]');
    await until(() => location.hash === '#extensions' && !!document.querySelector('#extensions') && !document.querySelector('#store'));
    await viewport(1280);
    await click(store);
    await until(() => location.hash === '#store' && !!document.querySelector('#store'));
    await click('.ferro-section-nav a[href="#account"]');
    await until(() => location.hash === '#account' && !!document.querySelector('#account'));
    assert.equal(calls.filter(([, path]) => path.startsWith('/api/')).length, beforeStore);
    assert.equal(calls.some(([, path]) => path === '/cgi-bin/luci/admin/store'), false);
    await viewport(390);
    await click('#account button[type=button]');
    await until(() => document.querySelector('#account [role=status]').textContent.includes('不会提交口令'));
    assert.equal(await evaluate(() => document.querySelector('#account form') === null), true);

    await navigate('/settings.html#lan', '网络');
    assert.equal(await evaluate(() => location.hash === '#lan' && document.querySelectorAll('#lan').length === 1), true);
    assert.equal(await evaluate(() => document.querySelector('#wan-outlet [role=status]').textContent), '未知');
    assert.equal(await evaluate(() => document.querySelector('#lan input, #lan button') === null), true);
    const hasTip = (text) => [...document.querySelectorAll('[role=tooltip]')].some(tip =>
      tip.getClientRects().length > 0 && getComputedStyle(tip).visibility !== 'hidden' && tip.innerText.includes(text));
    const visitTip = async (selector, touch = false) => {
      const { x, y } = await evaluate((selector) => {
        const button = document.querySelector(selector);
        button.scrollIntoView({ block: 'center' });
        const rect = button.getBoundingClientRect();
        return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
      }, selector);
      if (touch) {
        await send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [{ x, y }] });
        await send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
      } else await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    };
    const key = async (name, keyCode) => {
      for (const type of ['keyDown', 'keyUp']) {
        await send('Input.dispatchKeyEvent', { type, key: name, code: name, windowsVirtualKeyCode: keyCode });
      }
    };
    assert.equal(await evaluate(() => document.querySelector('#wan').innerText.includes('同一根光纤可承载多条独立宽带连接')), false);
    await visitTip('#wan button[aria-label="接入光纤说明"]');
    await until(hasTip, '取决于运营商');
    await key('Escape', 27);
    await until(() => ![...document.querySelectorAll('[role=tooltip]')].some(tip => tip.getClientRects().length > 0));
    await key('Tab', 9);
    await evaluate(() => document.querySelector('#wan button[aria-label="宽带配置说明"]').focus());
    await until(hasTip, '可信配置清单');
    await key('Escape', 27);
    await until(() => ![...document.querySelectorAll('[role=tooltip]')].some(tip => tip.getClientRects().length > 0));
    assert.equal(await evaluate(hasTip, ''), false);
    const openPlanning = async () => {
      await click('#wan summary');
      await until(() => !!document.getElementById('wan-plan'));
    };
    const addLine = async (id) => {
      await click('#wan-plan .ferro-product__actions button');
      await until((id) => !!document.getElementById('wan-plan-row-' + id), id);
    };
    const changeLine = (id, value, field) => evaluate((id, field, value) => {
      const node = document.querySelector('#wan-plan-row-' + id + ' ' + field);
      if (node instanceof HTMLInputElement) {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(node, value);
        node.dispatchEvent(new Event('input', { bubbles: true }));
      } else {
        node.value = value;
        node.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }, id, field, value);
    const inspectOther = () => {
      const other = document.getElementById('wan-plan-row-2');
      return [other.querySelector('input').value, other.querySelector('input[inputmode=numeric]').value,
        other.querySelector('select').value, other.querySelector('input[inputmode=numeric]').getAttribute('aria-invalid')];
    };
    await openPlanning();
    assert.equal(await evaluate(() => document.querySelector('#wan-plan [role=status]').textContent), '草稿共 0 条');
    await addLine(1);
    await addLine(2);
    assert.deepEqual(await evaluate(() => [...document.querySelectorAll('#wan button[aria-describedby]')].map(button => {
      const id = button.getAttribute('aria-describedby');
      const tooltip = document.getElementById(id);
      return tooltip?.getAttribute('role') === 'tooltip' ? id : null;
    }).sort()), [
      'wan-outlet-help', 'wan-plan-help', 'wan-plan-row-1-mode-help', 'wan-plan-row-1-name-help', 'wan-plan-row-1-vlan-help',
      'wan-plan-row-2-mode-help', 'wan-plan-row-2-name-help', 'wan-plan-row-2-vlan-help', 'wan-pon-help', 'wan-services-help',
    ]);
    await changeLine(1, '计划甲', 'input');
    await changeLine(2, '计划乙', 'input');
    await changeLine(1, '35', 'input[inputmode=numeric]');
    await changeLine(2, '35', 'input[inputmode=numeric]');
    assert.deepEqual(await evaluate(inspectOther), ['计划乙', '35', 'pppoe', 'false']);
    assert.equal(await evaluate(() => document.querySelector('#wan-plan-row-1 input[inputmode=numeric]').getAttribute('aria-invalid')), 'false');
    assert.equal(await evaluate(() => document.querySelector('#wan-plan [role=status]').textContent), '草稿共 2 条');
    assert.equal(await evaluate(() => document.querySelector('#wan [aria-labelledby=wan-services-title]').innerText.includes('业务数、拨号数未知 · 暂不可配置')), true);
    assert.deepEqual(await evaluate(() => {
      const select = document.getElementById('wan-plan-row-1-mode');
      return [select.tagName, select.labels[0]?.textContent, [...select.options].map(option => option.value), getComputedStyle(select).appearance];
    }), ['SELECT', '连接方式', ['pppoe', 'dhcp-client', 'bridge-to-port'], 'none']);
    for (const width of [320, 375, 390, 430]) {
      await viewport(width);
      assert.equal(await evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'WAN drafts overflow at ' + width);
    }
    await changeLine(1, '4095', 'input[inputmode=numeric]');
    await until(() => {
      const error = document.getElementById('wan-plan-row-1-vlan-error');
      const field = document.getElementById('wan-plan-row-1-vlan');
      return error?.innerText.includes('1–4094') && field?.getAttribute('aria-describedby') === error.id;
    });
    await changeLine(1, '35', 'input[inputmode=numeric]');
    await until(() => !document.getElementById('wan-plan-row-1-vlan-error'));
    await changeLine(1, 'dhcp-client', 'select');
    const modeHint = '#wan-plan-row-1 button[aria-label="连接方式说明"]';
    assert.equal(await evaluate(() => document.getElementById('wan-plan-row-1').innerText.includes('不是给局域网设备分配地址')), false);
    await send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 1 });
    await visitTip(modeHint, true);
    await until(hasTip, '不是给局域网设备分配地址');
    await visitTip(modeHint, true);
    await until(() => ![...document.querySelectorAll('[role=tooltip]')].some(tip => tip.getClientRects().length > 0));
    await changeLine(1, 'bridge-to-port', 'select');
    assert.equal(await evaluate(() => document.getElementById('wan-plan-row-1').innerText.includes('草稿不指定真实端口')), true);
    await visitTip(modeHint, true);
    await until(hasTip, '不选择管理口');
    await visitTip('#wan-plan-row-1 h4', true);
    await until(() => ![...document.querySelectorAll('[role=tooltip]')].some(tip => tip.getClientRects().length > 0));
    await send('Emulation.setTouchEmulationEnabled', { enabled: false });
    assert.deepEqual(await evaluate(inspectOther), ['计划乙', '35', 'pppoe', 'false']);
    await click('#wan-plan-row-1 button[aria-label="移除计划连接 1"]');
    await until(() => !document.getElementById('wan-plan-row-1'));
    assert.deepEqual(await evaluate(inspectOther), ['计划乙', '35', 'pppoe', 'false']);
    assert.equal(await evaluate(() => document.querySelector('#wan form,#wan input[type=password],#wan button[type=submit]') === null), true);
    await evaluate(() => {
      Object.defineProperty(document, 'hidden', { value: true, configurable: true });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await until(() => !document.getElementById('wan-plan') && !document.querySelector('#wan details').open);
    await evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await openPlanning();
    assert.equal(await evaluate(() => document.querySelector('#wan-plan [role=status]').textContent), '草稿共 0 条');
    await addLine(1);
    await changeLine(1, '暂时记录', 'input');
    await click('#wan summary');
    await until(() => !document.getElementById('wan-plan') && !document.querySelector('#wan details').open);
    await openPlanning();
    assert.equal(await evaluate(() => document.querySelector('#wan-plan [role=status]').textContent), '草稿共 0 条');
    await addLine(1);
    await changeLine(1, '切页前记录', 'input');
    await navigate('/wireless#advanced', '无线');
    await evaluate(() => history.back());
    await until(() => document.querySelector('h1')?.textContent === '网络');
    assert.equal(await evaluate(() => document.querySelector('#wan input,#wan-plan') === null), true);
    await openPlanning();
    assert.equal(await evaluate(() => document.querySelector('#wan-plan [role=status]').textContent), '草稿共 0 条');
    await click('#wan summary');
    await until(() => !document.getElementById('wan-plan'));
    assert.equal(await evaluate(() => document.getElementById('wan').getBoundingClientRect().bottom <=
      document.getElementById('lan').getBoundingClientRect().top), true);
    await viewport(1280);
    assert.equal(await evaluate(() => Math.abs(document.getElementById('wan').getBoundingClientRect().top -
      document.getElementById('lan').getBoundingClientRect().top) < 2), true);
    outletRead = true;
    await navigate('/network/#wan', '网络');
    await until(() => document.querySelector('#wan-outlet [role=status]')?.textContent.includes('bound_wan'));
    assert.equal(await evaluate(() => document.querySelector('#wan-outlet [role=status]').textContent.includes('接口已建立')), true);
    assert.equal(await evaluate(() => document.querySelector('#wan [aria-labelledby=wan-services-title]').innerText.includes('业务数、拨号数未知 · 暂不可配置')), true);
    await navigate('/', '网络总览');
    await until(() => document.querySelector('#home-line')?.innerText.includes('bound_wan'));
    assert.ok(await evaluate(() => document.querySelector('#home-line').innerText.includes('接口可用标记：可用') &&
      !document.querySelector('.ferro-dash__status-strip [data-tone="good"]')));
    await navigate('/diagnosis#now', '诊断');
    await until(() => document.querySelector('#now')?.innerText.includes('bound_wan'));
    assert.ok(await evaluate(() => document.querySelector('#now').innerText.includes('不能判断是否已连上互联网')));
    outletRead = false;
    await until(() => document.querySelector('#now [role=status]')?.innerText.includes('登录后查看'));
    assert.ok(await evaluate(() => !document.querySelector('#now').innerText.includes('bound_wan')));
    deniedStatus = 403;
    await navigate('/?proof=denied', '网络总览');
    await until(() => document.querySelector('#home-next h2')?.textContent === '无权查看接入状态');
    assert.equal(await evaluate(() => document.querySelector('#home-next').innerText.includes('登录后查看')), false);
    await navigate('/diagnosis?proof=denied#now', '诊断');
    await until(() => document.querySelector('#now [role=status]')?.textContent === '无权查看接入状态');
    assert.ok(await evaluate(() => !document.querySelector('#now').innerText.includes('bound_wan')));
    deniedStatus = 503;
    await navigate('/?proof=unavailable', '网络总览');
    await until(() => document.querySelector('#home-next h2')?.textContent === '暂未取得设备上报');
    deniedStatus = 401;
    await navigate('/network?proof=missing#wan', '网络');
    await until(() => document.querySelector('#wan-outlet [role=status]')?.textContent === '未知');
    assert.equal(await evaluate(() => document.querySelector('a[href="/net#card-pppoe-wan"]') !== null), true);

    await navigate('/wireless#advanced', '无线');
    assert.equal(await evaluate(() => document.querySelector('#advanced details').open), false);
    await click('#advanced summary');
    assert.equal(await evaluate(() => document.querySelector('#advanced details').open), true);
    assert.equal(await evaluate(() => document.querySelector('#wifi input,#clients button') === null), true);

    fibreRead = true;
    await navigate('/fiber#optics', '光纤与电视');
    await until(() => document.querySelector('#optics dd')?.textContent === '-18.75 dBm');
    const powers = () => [...document.querySelectorAll('#optics dd')].map(row => row.textContent);
    assert.deepEqual(await evaluate(powers), ['-18.75 dBm', '未知']);
    fibreRead = false;
    await navigate('/fiber/#optics', '光纤与电视');
    assert.deepEqual(await evaluate(powers), ['未知', '未知']);

    assert.equal(calls.some(([, path]) => path === nativeHistory), false, 'Now did not request Flight');
    await navigate('/diagnosis#history', '诊断');
    const hasHistoryRows = () => location.hash === '#history' && document.querySelectorAll('#history tbody tr').length === 2;
    await until(hasHistoryRows);
    assert.deepEqual(await evaluate(() => [...document.querySelectorAll('#history tbody tr')].map(row =>
      [row.cells[1].textContent, row.cells[2].textContent])), [['已记录', '0'], ['缺测', '未知']]);
    assert.equal(await evaluate(() => document.querySelector('a[href="#history"][aria-current=location]').textContent), '最近 17 分钟');
    await click('#checks a[href="#now"]');
    await until(() => location.hash === '#now' && !!document.getElementById('now') && !document.getElementById('history'));
    await evaluate(() => history.back());
    await until(hasHistoryRows);
    flightRead = false;
    await click('#history button[type=button]');
    await until(() => document.querySelector('#history [role=status]')?.textContent.includes('需要登录'));
    assert.equal(await evaluate(() => document.querySelector('#history table, #lab button, a[href="/probe"]') === null), true);

    const authCalls = () => calls.filter(([, path]) => path === nativeLogin);
    const priorAuthCount = authCalls().length;
    const hasLoginPanel = () => !!document.querySelector('#react-login-root #account');
    const hasFields = () => !!document.querySelector('#react-login-root form input[type=password]');
    const loginTitle = '登录 FerroOS';
    await viewport(320);
    await navigate('/network', '网络');
    await click('.ferro-dash__mobile-toggle');
    const mobileLogin = '#ferro-dash-mobile-menu a[href="/login"]';
    await until((selector) => document.querySelector(selector)?.textContent.trim() === '登录', mobileLogin);
    await click(mobileLogin);
    await until((target) => location.href === target && !!document.querySelector('#react-login-root #account'), origin + '/login');
    assert.equal(authCalls().length, priorAuthCount, 'mobile navigation never probes or submits');
    await viewport(1280);
    await navigate('/system#account', '系统');
    const desktopLogin = '[data-slot="site-header"] .ferro-dash__bar-actions a[href="/login"]';
    assert.equal(await evaluate((selector) => document.querySelector(selector)?.getClientRects().length > 0, desktopLogin), true);
    await click(desktopLogin);
    await until((target) => location.href === target && !!document.querySelector('#react-login-root #account'), origin + '/login');
    await viewport(320);
    await navigate('/login', loginTitle);
    await until(hasLoginPanel);
    assert.equal(await evaluate(hasFields), false);
    assert.equal(await evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
    assert.deepEqual(await evaluate(() => [...document.querySelectorAll('#react-login-root nav a')].map(a =>
      a.getAttribute('href'))), ['/rescue', '/cgi-bin/luci/']);
    assert.equal(authCalls().length, priorAuthCount, 'opening login never probes or submits');
    await click('#react-login-root #account button[type=button]');
    await until(() => document.querySelector('#account [role=status]').textContent.includes('不会提交口令'));
    assert.equal(await evaluate(hasFields), false);

    sessionMarker = 'not-carrier-v1';
    await click('#react-login-root #account button[type=button]');
    await until(() => document.querySelector('#account [role=status]').textContent.includes('不会提交口令'));
    assert.equal(await evaluate(hasFields), false, 'wrong carrier marker cannot show the form');

    sessionMarker = 'carrier-v1';
    await navigate('/login/', loginTitle);
    await until(hasLoginPanel);
    assert.equal(await evaluate(hasFields), false, 'an alias also waits for the user action');
    await click('#react-login-root #account button[type=button]');
    await until(hasFields);
    assert.deepEqual(await evaluate(() => [...document.querySelectorAll('#react-login-root form input')].map(input =>
      [input.type, input.labels[0]?.textContent.trim(), input.name, input.autocomplete, input.value])), [
      ['text', '本机管理员', '', 'off', ''], ['password', '口令', '', 'off', ''],
    ]);
    assert.equal(await evaluate(() => document.querySelector('#react-login-root form button[type=submit]').textContent), '登录设备');
    assert.equal(await evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
    assert.equal(await evaluate(() => document.querySelector('meta[http-equiv="Content-Security-Policy"]')
      .content.includes("form-action 'none'")), true);

    await navigate('/login.html', loginTitle);
    await until(hasLoginPanel);
    assert.equal(await evaluate(hasFields), false, 'navigating away does not retain form availability');
    await navigate('/login/other', loginTitle);
    await until(() => document.readyState === 'complete');
    assert.equal(await evaluate(hasLoginPanel), false, 'the standalone bundle refuses non-allowlisted descendants');
    await navigate('/login', loginTitle, insecureOrigin);
    await until(hasLoginPanel);
    assert.equal(await evaluate(() => window.isSecureContext), false);
    assert.equal(await evaluate(() => document.querySelector('#account form, #account button') === null), true);
    assert.equal(authCalls().length, priorAuthCount + 3, 'only explicit secure clicks sent HEAD');
    assert.equal(calls.some(([, path]) => path === '/cgi-bin/luci/'), false, 'legacy console is an ordinary user link');

    await Promise.all(replies);
    for (const [id, path] of staleInterceptions) {
      assert.ok(cancelled.has(id), 'lost interception without a confirmed browser cancellation: ' + path);
    }
    assert.deepEqual(failures, []);
    assert.ok(calls.some(([method, path]) => method === 'GET' && path === nativeStatus));
    assert.ok(calls.some(([method, path]) => method === 'GET' && path === nativeHistory));
    assert.deepEqual(authCalls(), Array(4).fill(['HEAD', nativeLogin]));
    assert.equal(calls.every(([method]) => method === 'GET' || method === 'HEAD'), true);
  } finally {
    await browser.dispose();
    await rm(profile, { recursive: true, force: true });
  }
});
