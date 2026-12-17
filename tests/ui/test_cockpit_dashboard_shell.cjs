// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { test } = require('node:test');
const crate = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit');
const read = (file) => fs.readFileSync(path.join(crate, file), 'utf8');

test('the default dashboard uses one labeled inset and retains the six original routes', () => {
  const shell = read('web/react-home/DashboardPrimitives.tsx');
  assert.match(shell, /data-slot="sidebar-wrapper"/);
  assert.match(shell, /data-slot="sidebar-inset"/);
  assert.doesNotMatch(shell, /<main\b/);
  assert.match(shell, /aria-controls="ferro-dash-sidebar"/);
  assert.match(shell, /aria-expanded=\{!compact\}/);
  assert.match(shell, /aria-controls="ferro-dash-mobile-menu" aria-expanded=\{open\}/);
  assert.match(shell, /id="ferro-dash-mobile-menu"[^>]*hidden=\{!open\}/);
  assert.match(shell, /<ProductNavigation active=\{active\}[^>]+scope="desktop" withIcons/);
  assert.match(shell, /<ProductNavigation active=\{active\}[^>]+scope="mobile" withIcons/);
  const nav = read('web/react-home/ProductNavigation.tsx');
  assert.match(nav, /child\.length > 0 && <button type="button" className="ferro-primary__toggle"/);
  assert.doesNotMatch(nav, /cgi-bin|luci/i);
  assert.match(nav, /key === 'store' && <DashboardIcon glyph="apps"/);
  assert.match(read('web/react-home/OverviewShell.tsx'), /<DashboardShell active="overview">/);
  assert.match(read('web/react-home/ProductNavigation.tsx'), /aria-current=\{id === active \? 'page' : undefined\}/);
  assert.match(read('web/react-home/Home.tsx'), /href="\/diagnosis#history">刚才卡过？/);
});

test('Home cannot fabricate application observations or obtain legacy credentials', () => {
  const home = read('web/react-home/Home.tsx');
  const apps = read('web/react-home/ActiveApplications.tsx');
  assert.match(home, /<ActiveApplications observations=\{null\} \/>/);
  assert.match(apps, /href="\/cgi-bin\/luci\/admin\/zwrt-home"/);
  assert.match(apps, /href="\/cgi-bin\/luci\/admin\/status\/apps"/);
  assert.match(apps, /observations === null \? /);
  assert.match(apps, /dialog\.showModal\(\)/);
  const forms = [...apps.matchAll(/<form\b[^>]*>/g)].map(([tag]) => tag);
  assert.equal(forms.length, 1);
  assert.match(forms[0], /\bmethod="dialog"(?=\s|>)/);
  assert.doesNotMatch(forms[0], /\b(?:action|onSubmit)\s*=/);
  assert.doesNotMatch(apps + home, /fetch\(|EventSource\(|XMLHttpRequest|localStorage|document\.cookie|\/api\/v2\/apps|<iframe/);
});

test('brand, favicon and manifest share the one textless approved static SVG', () => {
  const icon = read('web/icon.svg');
  assert.equal(crypto.createHash('sha256').update(icon).digest('hex'),
    '2be09ce81e2a21c1e0328c3d83fc1d2370ac2ab7420e7278bba7112c36acdf5f');
  assert.equal([...icon.matchAll(/<(?:circle|line)\s/g)].length, 16);
  assert.doesNotMatch(icon, /<!|<\?|<\/?(?:script|style|text|foreignObject|image|use|animate)\b|\son\w+=|\bhref=|url\s*\(/i);
  assert.match(read('web/react-home/DashboardPrimitives.tsx'), /<img src="\/icon.svg" alt=""/);
  assert.match(read('web/index.html'), /rel="icon"[^>]*href="\/icon.svg"/);
  assert.deepEqual(new Set(JSON.parse(read('web/manifest.json')).icons.map(({ src }) => src)), new Set(['/icon.svg']));
});

test('only the affected generated modules carry the shadcn MIT notice', () => {
  const license = read('web/react-home/LICENSE.shadcn');
  assert.match(license, /Copyright \(c\) 2023 shadcn/);
  assert.match(license, /THE SOFTWARE IS PROVIDED "AS IS"/);
  assert.match(read('tools/build_react_home.sh'), /name in \("react-home", "react-settings"\)/);
  assert.match(read('tools/build_react_home.sh'), /LICENSE\.shadcn"\)\.read_bytes\(\)/);
  const deps = JSON.parse(read('web/react-home/package.json'));
  assert.deepEqual(Object.keys(deps.dependencies).sort(), ['react', 'react-dom', 'scheduler']);
});

test('overview keeps the selected status strip, main and readiness rail', () => {
  const home = read('web/react-home/Home.tsx');
  const css = read('web/react-home.css');
  assert.match(home, /className="ferro-dash__status-strip"/);
  assert.match(home, /className="ferro-dash__home-grid"/);
  for (const id of ['home-traffic', 'home-devices', 'home-line', 'home-next', 'home-wireless']) {
    assert.ok(home.includes('id="' + id + '"'), id);
  }
  assert.match(css, /grid-template-areas: "traffic line" "devices next" "apps wireless"/);
  // Mobile prioritizes actionable notices and traffic without putting line detail above them.
  assert.match(css, /grid-template-areas: "next" "traffic" "devices" "apps" "line" "wireless"/);
  assert.match(home, /暂无可核实的实时流量/);
  assert.match(home, /当前在线数量未知/);
  assert.doesNotMatch(home, /['"](?:hardware|upgrade|xray)['"]|href="\/(?:upgrade|observations|xray)/,
    'engineering and firmware shortcuts belong to their existing product pages');
  assert.match(read('web/react-home/ProductPages.tsx'), /href="\/observations"/);
  assert.match(read('web/react-home/ProductPages.tsx'), /href="\/upgrade#firmware"/);
});
