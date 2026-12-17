// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
const js = fs.readFileSync(path.join(web, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(web, 'diagnostics.html'), 'utf8');
assert.match(html, /id="hud-offload"[^>]*>未知</);
assert.match(html, /id="svg-ppu-hit"[^>]*>HW 连接 未知</);
assert.doesNotMatch(html, /class="pill emerald" id="pill-offload"/);
const nodes = new Map(), timers = new Map();
let now = 0, nextId = 0;
const element = (id) => {
  if (!nodes.has(id)) nodes.set(id, {dataset: {}});
  return nodes.get(id);
};
const sandbox = {
  location: {protocol:'https:',hostname:'gateway.test'}, window: {},
  sessionStorage: {getItem: () => null},
  document: {readyState: 'loading', addEventListener(){}, getElementById: element, querySelectorAll: () => []},
  performance: {now: () => now},
  setTimeout(fn, delay) { const id = ++nextId; timers.set(id, [now + delay, fn]); return id; },
  clearTimeout(id) { timers.delete(id); },
};
const driver = [
  '  const renderEvidence = () => { renderHwConntrackIndicators(); renderStageInspector(); };',
  '  renderAllSubsystems = renderLiveTelemetry = renderEvidence;',
  '  globalThis.test = { applyTelemetryPayload, currentHwConntrack, formatHwConntrack, renderEvidence, state };',
  '})();',
].join('\n');
assert.match(js, /\n\}\)\(\);\s*$/);
vm.runInNewContext(js.replace(/\n\}\)\(\);\s*$/, '\n' + driver), sandbox);
const {applyTelemetryPayload: apply, currentHwConntrack: current, formatHwConntrack: format, renderEvidence, state} = sandbox.test;
state.selectedStage = 'ppu';
const frame = (timestamp_ms, total, hw, complete = true) => ({
  timestamp_ms, npu: {conntrack_complete: complete, conntrack_total: total, conntrack_hw: hw, offload_rate_pct: 100}
});
const shown = (label) => {
  assert.equal(element('hud-offload').textContent, label);
  assert.equal(element('svg-ppu-hit').textContent, 'HW 连接 ' + label);
  assert.equal(element('insp-badge').textContent, 'HW 连接 ' + label);
  assert.ok(element('insp-kpis').innerHTML.includes(label));
};
renderEvidence(); shown('未知');
apply(frame(1, 8, 0)); shown('0%');
assert.equal(element('pill-offload').className, 'pill');
apply({memory: {}}, false); shown('0%');
apply(frame(2, 8192, 8191)); shown('99.99%');
apply(frame(3, null, null, false)); shown('未知');
apply(frame(4, 1, 1)); shown('100%');
apply({timestamp_ms: 5, npu: {offload_rate_pct: 100, conntrack_total: 8, conntrack_hw: 8}}); shown('未知');
apply(frame(6, 0, 0)); shown('未知');
apply(frame(7, 1, 2)); shown('未知');
apply(frame(8, '8', 8)); shown('未知');
apply(frame(9, 2, 1)); shown('50.00%');
now = 2999; apply(frame(9, 2, 1)); shown('50.00%');
now = 3000;
for (const [id, [deadline, fn]] of [...timers]) if (deadline <= now) { timers.delete(id); fn(); }
assert.equal(current(), null); shown('未知');
apply(frame(9, 2, 1)); shown('未知');
apply(frame(10, 2, 1)); shown('50.00%');
apply({timestamp_ms: 11}); shown('未知');
state.mode = 'unavailable'; renderEvidence(); shown('未知');
assert.equal(format({hw: 999999, total: 1000000}, 'sse'), '>99.99%');
console.log('cockpit: source counts, missing/stale states, and truthful formatting pass');
