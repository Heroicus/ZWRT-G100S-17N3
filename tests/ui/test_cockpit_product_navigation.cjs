// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript navigation output required');
const { NAVIGATION, productScreen, diagnosisTime, isLoginPath } = require(path.join(dist, 'navigation.js'));
const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
const read = (name) => fs.readFileSync(path.join(web, name), 'utf8');

test('exact six primary destinations with no overview subsections and one network owner', () => {
  assert.deepEqual(Object.values(NAVIGATION).map(({ title }) => title), ['总览','网络','无线','光纤与电视','诊断','系统']);
  assert.deepEqual(NAVIGATION.overview.sections, []);
  assert.equal(productScreen('/network'), 'network');
  assert.equal(productScreen('/settings#lan'), null, 'pathname matcher does not accept unparsed URLs');
  assert.equal(productScreen('/settings'), 'network');
  assert.equal(productScreen('/settings.html'), 'network');
  assert.equal(productScreen('/settings/'), 'network');
  for (const key of ['network','wireless','fiber','diagnosis','system']) {
    assert.equal(productScreen(NAVIGATION[key].href), key);
    assert.equal(new Set(NAVIGATION[key].sections.map((section) => section.id)).size, NAVIGATION[key].sections.length);
  }
  assert.equal(productScreen('/diagnosis/unknown'), null);
  assert.equal(productScreen('/probe'), null);
});

test('login is a public standalone landing path, not navigation or a cached auth route', () => {
  for (const route of ['/login', '/login/', '/login.html']) {
    assert.equal(isLoginPath(route), true);
    assert.equal(productScreen(route), null);
  }
  for (const route of ['/LOGIN', '/login?x=1', '/login//', '/login/a', '/login.html/', '/api/v2/ferro-auth/login', 'https://ferro.test/login']) {
    assert.equal(isLoginPath(route), false, route);
  }
  const login = read('login.html');
  assert.match(login, /src="\/react-login\.js"/);
  assert.match(login, /href="\/login\.css"/);
  assert.match(login, /href="\/rescue"/);
  assert.match(login, /href="\/cgi-bin\/luci\/"/);
  assert.match(login, /form-action 'none'/);
  assert.doesNotMatch(login, /<form|<input|http-equiv="refresh"|src="https?:/);
  const entry = read('react-home/login-entry.tsx');
  assert.match(entry, /isLoginPath\(location\.pathname\)/);
  assert.doesNotMatch(entry, /registerShellWorker|fetch|replace|location\.search/);
  const page = read('react-home/Login.tsx');
  assert.match(page, /<Account \/>/);
  assert.doesNotMatch(page, /fetch\(|setCookie|location\.search|unsafeHTML|localStorage|sessionStorage/);
});

test('approved secondary labels keep the existing page anchors and the two diagnostic views stay inside one entry', () => {
  const items = (group) => NAVIGATION[group].sections.map(({ id, title }) => [id, title]);
  assert.deepEqual(items('network'), [
    ['wan', '宽带上网'], ['lan', '局域网与地址分配'], ['ports', '网口与 VLAN'], ['multiwan', '多宽带'], ['firewall', '防火墙与端口转发'],
  ]);
  assert.deepEqual(items('wireless'), [
    ['wifi', 'Wi‑Fi 名称与密码'], ['guests', '访客网络'], ['clients', '无线设备'], ['advanced', '高级无线'],
  ]);
  assert.deepEqual(items('fiber'), [['optics', '光路状态'], ['fttr', '全光组网'], ['iptv', 'IPTV 与电视口']]);
  assert.deepEqual(items('diagnosis'), [['checks', '网络诊断'], ['hardware', '硬件加速与 X‑Ray'], ['lab', 'Ferro Lab 调优实验']]);
  assert.deepEqual(items('system'), [
    ['account', '账号与安全'], ['backup', '备份与恢复'], ['firmware', '固件升级'], ['maintenance', '日志与维护'], ['extensions', '扩展管理'], ['store', '插件市场'],
  ]);
});

test('checkup and recent symptoms share one diagnostic page and do not synthesize history', () => {
  assert.equal(diagnosisTime(''), 'now');
  assert.equal(diagnosisTime('#history'), 'history');
  assert.equal(diagnosisTime('#now', 'history'), 'now');
  assert.equal(diagnosisTime('#checks', 'history'), 'now');
  assert.equal(diagnosisTime('#hardware', 'history'), 'history');
  assert.deepEqual(NAVIGATION.diagnosis.sections.map((section) => section.id), ['checks','hardware','lab']);
  assert.match(read('react-home/Home.tsx'), /href="\/diagnosis#history">刚才卡过？/);
  const product = read('react-home/ProductPages.tsx');
  assert.match(product, /history \? <div id="history"><FlightHistory read=\{readNative\} \/><\/div> : <DiagnosisNow/);
  assert.doesNotMatch(read('react-home/FlightHistory.tsx'), /\/api\/v2\/xray|body:|method: 'POST'/);
  assert.doesNotMatch(read('react-home/HardwareDiagnostics.tsx'), /\/api\/v2\/flight\/history/);
});

test('canonical settings do not present ungranted controls or turn compatibility into config authority', () => {
  assert.match(read('product.html'), /src="\/react-settings\.js"/);
  assert.match(read('settings.html'), /href="\/network#lan"/);
  const file = read('react-home/ProductPages.tsx');
  assert.doesNotMatch(file, /\/api\/v2\/config|method: 'POST'|type="submit"/);
  const auth = read('react-home/Account.tsx');
  assert.match(auth, /managementSession\(trustedPage/);
  assert.doesNotMatch(auth, /\?token=|sessionStorage|localStorage|ubus|pair\/open|setBearer|document\.cookie/);
  const session = read('react-home/management-session.ts');
  assert.match(session, /\/api\/v2\/ferro-auth\/login/);
  assert.match(session, /\/api\/v2\/ferro-auth\/logout/);
  assert.doesNotMatch(session, /\/api\/v2\/auth|setBearer|sessionStorage|localStorage/);
  assert.doesNotMatch(read('react-home/Home.tsx'), /\/api\/v2\/(?:ferro-)?auth\/login/);
  for (const file of ['maintenance.html','upgrade.html','observations.html']) {
    assert.match(read(file), /class="ferro-home__card ferro-overview__fallback"/);
  }
});
