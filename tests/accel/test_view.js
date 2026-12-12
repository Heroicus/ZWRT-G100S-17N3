'use strict';
// LuCI view with offline RPC and form fixtures, run with node tests/accel/test_view.js.
const assert = require('node:assert/strict');
const path = require('node:path');
const src = require('node:fs').readFileSync(path.resolve(__dirname,
	'../../package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js'), 'utf8');
const calls = [], notices = [];
let data = {}, edits = {}, results = [], changes = {}, fields, inFlight = false;
const api = {
	async exec_direct(cmd) { return cmd.endsWith('status') ? data : { available: false }; },
	async exec(cmd, args) {
		assert.equal(inFlight, false, 'parallel setters');
		inFlight = true;
		calls.push(args.join(' '));
		await Promise.resolve();
		inFlight = false;
		return results.shift() || { code: 0, stdout: '{"ok":true}' };
	}
};
const form = { Map: class {
	constructor() { fields = {}; }
	section() {
		return { tab() {}, taboption(tab, type, name) {
			return fields[name] = { value() {} };
		} };
	}
	async render() { return fields._live_queues.render(); }
	async save(cb) {
		for (const key in edits) fields[key].write('wan', edits[key]);
		if (cb) cb();
	}
	reset() {}
} };
const stubs = {
	E: (tag, props, children) => ({ tag, children }),
	view: { extend: obj => obj }, L: { resource: s => s, hasViewPermission: () => true },
	document: { createElementNS: () => ({ appendChild() {}, setAttribute() {} }) },
	fs: api, dom: { content() {} }, form, widgets: {},
	rpc: { declare: () => async config => calls.push('commit ' + config) },
	uci: { changes: async () => changes, get: () => '1' },
	ui: { createHandlerFn() {}, changes: { init() {} },
		addNotification: (_, el, type) => notices.push([type, el.children]) }
};
const page = Function(...Object.keys(stubs), src)(...Object.values(stubs));
const text = node => JSON.stringify(node);
(async () => {
	await page.render({ npu: {}, sqm: {} });
	assert.match(text(page.buildHeaderBadges()), /硬件状态不可用/);
	assert.match(text(page.buildLiveStatusNode()), /SQM 状态不可用/);
	assert.equal(fields._npu_offload, undefined);
	assert.match(text(page.buildLinkStatus()), /ZX279201 状态不可用/);
	page.npuData = { offload: { zx279201_ready: true, zx279201_10g_link: true,
		zx279201_2500basex_link: true, zx279201_phy_link: true,
		zx279201_speed_mbps: 1000, zx279201_duplex: 'full' } };
	assert.match(text(page.buildLinkStatus()), /10G 主干已连接.*LAN1 1000 Mbps 全双工/);
	page.npuData.offload.zx279201_phy_link = null;
	assert.match(text(page.buildLinkStatus()), /10G 主干已连接.*LAN1 未知/);
	page.npuData.offload.zx279201_phy_link = false;
	assert.match(text(page.buildLinkStatus()), /LAN1 未连接/);
	page.npuData = { offload: { flow_offloading: true, flow_offloading_hw: true,
		ready: true, flowtable_hw: true, conntrack_total: 45, conntrack_offload: 14,
		conntrack_hw: 9, tcp_cc: 'bbr', fullcone: 2, fullcone_active: true },
		system: { cpu_gov: 'performance', cpu_cur_khz: 1000000, temp_cpu_c: 49.3 } };
	assert.match(text(page.buildHeaderBadges()), /NPU 就绪.*全锥型 NAT 规则已加载.*TCP BBR.*performance.*1000 MHz.*49.3/);
	assert.match(text(page.buildLinkStatus()), /硬件卸载 9.*合计 14.*跟踪连接 45/);
	page.npuData.offload.fullcone_active = null;
	page.npuData.offload.flowtable_hw = null;
	assert.match(text(page.buildHeaderBadges()), /流表状态未知.*NAT 规则读取失败/);
	for (const [mode, woe_enabled, expected] of [
		['linux-sw-only', false, /纯软件/], ['idm-direct-d15', false, /D-15/],
		['woe-hw-d16', true, /D-16/], ['woe-hw-d16', false, /状态不可用/],
		[null, null, /状态不可用/]
	]) {
		page.npuData = { wifi: { mode, woe_enabled, bands: [{ en: true, batches: 0 }] } };
		const wifi = text(page.buildWifiStatus());
		assert.match(wifi, expected);
		assert.match(wifi, /回收批次 0 · 硬件完成令牌 —/);
	}
	await page.render({ npu: { system: {}, offload: {
		flow_offloading: true, flow_offloading_hw: false, fullcone: 0
	} } });
	edits = { _npu_offload: '0' };
	await page.handleSaveApply();
	assert.deepEqual(calls, [], 'unchanged checkbox must not disable software offload');
	edits = { _npu_offload: '1', _npu_fullcone: '2' };
	await assert.rejects(page.handleSave(), /不能暂存/);
	for (const result of [{ code: 1 }, { code: 0, stdout: '{"ok":false}' }, { code: 0, stdout: '' }]) {
		results = [result];
		await page.handleSaveApply();
		assert.deepEqual(calls.splice(0), ['set-offload 1']);
		assert.equal(notices.at(-1)[0], 'error');
	}
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /回读/);
	calls.length = 0;
	data = { system: {}, offload: {
		flow_offloading: true, flow_offloading_hw: true, fullcone: 2, fullcone_active: true
	} };
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-offload 1', 'set-fullcone 2']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = {};
	changes = { firewall: [{}], 'sqm-npu': [{}] };
	await page.handleSaveApply();
	assert.deepEqual(calls, ['commit sqm-npu', 'apply']);
	assert.match(notices.at(-1)[1], /智能流控启用状态未能确认/);
	console.log('LuCI status, save, error and readback fixtures passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
