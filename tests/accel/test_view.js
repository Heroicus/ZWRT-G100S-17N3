'use strict';
// LuCI view with offline RPC and form fixtures, run with node tests/accel/test_view.js.
const assert = require('node:assert/strict');
const path = require('node:path');
const src = require('node:fs').readFileSync(path.resolve(__dirname,
	'../../package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js'), 'utf8');
const calls = [], notices = [];
let config = { enabled: '1' }, sqm = { available: false };
let data = {}, edits = {}, results = [], changes = {}, fields, inFlight = false;
const api = {
	async exec_direct(cmd) { return cmd.endsWith('status') ? data : sqm; },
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
			return fields[name] = { option: name, choices: {}, value(k, v) { this.choices[k] = v; }, formvalue() { return config[name]; } };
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
	uci: { changes: async () => changes, get: (_, sid, name) => config[name] },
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
	assert.equal(fields.enabled.default, '0');
	assert.equal(fields.autorate.default, '0');
	assert.equal(fields.enable_custom_oaf.default, '1');
	assert.match(fields.trust_dscp.choices['1'], /仅信任白名单/);
	assert.match(fields.trust_dscp.choices['2'], /所有内网/);
	assert.deepEqual(Object.keys(fields.profile.choices), ['smart', 'balanced']);
	assert.deepEqual(Object.keys(fields.ds_bt_mode.choices), ['auto', 'police', 'software', 'off']);
	assert.deepEqual(Object.keys(fields.sensitivity.choices), ['conservative', 'medium', 'high']);
	assert.equal(Object.keys(fields.wan_weights.choices).length, 4);
	for (const weights of Object.keys(fields.wan_weights.choices))
		assert.equal(fields.wan_weights.validate('wan', weights), true);
	for (const weights of ['1 2 3', '0 1 2 3 4 5 6 7', '1 2 3 4 5 6 7 262144'])
		assert.notEqual(fields.wan_weights.validate('wan', weights), true);
	assert.notEqual(fields.upload.validate('wan', '63'), true);
	assert.equal(fields.upload.validate('wan', '0'), true);
	config = { enabled: '1', autorate_max_pct: '105', autorate_min_pct: '80',
		ds_bt_mode: 'strict', profile: 'esports', sensitivity: 'low' };
	assert.equal(fields.profile.cfgvalue('wan'), 'smart');
	assert.equal(fields.ds_bt_mode.cfgvalue('wan'), 'auto');
	assert.equal(fields.sensitivity.cfgvalue('wan'), 'medium');
	assert.equal(fields.autorate_max_pct.cfgvalue('wan'), '100');
	assert.notEqual(fields.autorate_max_pct.validate('wan', '70'), true);
	assert.equal(config.autorate_max_pct, '105');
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
	page.npuData = { wifi: { mode: 'woe-hw-d16', woe_enabled: true, stas: 0, zcam: 0,
		bands: [{ mld: true, channel: 1, width_mhz: 20, ap_state: 'ENABLED', authorized: 3, up_mbps: 111 },
			{ channel: 44, width_mhz: 160, ap_state: 'DFS', mld: false, authorized: 1, down_mbps: 222 }] } };
	const mld = text(page.buildWifiStatus());
	assert.match(mld, /当前没有单链路 WOE 站点/);
	assert.match(mld, /MLO \/ MLD 走软件转发/);
	assert.match(mld, /主信道 44 · 带宽 160 MHz · AP DFS 信道检查中/);
	assert.doesNotMatch(mld, /111 Mbps|222 Mbps|硬件转发已启用/);
	Object.assign(page.npuData.wifi, { stas: 7, zcam: 7, bands: [
		{ channel: 6, width_mhz: 20, ap_state: 'ENABLED', mld: false, authorized: 2, up_mbps: 72.2 },
		{ channel: 44, width_mhz: 160, ap_state: 'ENABLED', mld: false, authorized: 5, up_mbps: 2593.5, down_mbps: 6 }
	] });
	const ap = text(page.buildWifiStatus());
	assert.match(ap, /单链路 WOE 站点 7 · ZCAM 7/);
	assert.match(ap, /已授权 2 台 · 上行最高 72.2 Mbps · 下行最高 未知/);
	assert.match(ap, /已授权 5 台 · 上行最高 2593.5 Mbps · 下行最高 6 Mbps/);
	assert.match(ap, /可能来自不同终端，不代表实收吞吐/);
	await page.render({ npu: { system: {}, offload: {
		flow_offloading: true, flow_offloading_hw: false, fullcone: 0
	} } });
	edits = { _npu_offload: '0' };
	await page.handleSaveApply();
	assert.deepEqual(calls, [], 'unchanged checkbox must not disable software offload');
	edits = { _npu_offload: '1', _npu_fullcone: '2' };
	await assert.rejects(page.handleSave(), /不能暂存/);
	changes = { firewall: [{}] };
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /防火墙另有待应用/);
	assert.deepEqual(calls, []);
	changes = {};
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
		flow_offloading: true, flow_offloading_hw: true, ready: true, flowtable_hw: true, fullcone: 2, fullcone_active: true
	} };
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-offload 1', 'set-fullcone 2']);
	assert.equal(notices.at(-1)[0], 'info');
	data.offload.flowtable_hw = null;
	await page.render({ npu: { system: {}, offload: {
		flow_offloading: false, flow_offloading_hw: false, fullcone: 0
	} } });
	edits = { _npu_offload: '1' };
	await page.handleSaveApply();
	assert.match(notices.at(-1)[1], /回读/);
	assert.deepEqual(calls.splice(0), ['set-offload 1']);
	data.system = { cpu_gov: 'performance', cpu_saved_gov: 'schedutil', cpu_configurable: true,
		cpu_avail_govs: 'performance schedutil', cpu_avail_freqs: '500000 1000000',
		cpu_min_khz: 500000, cpu_max_khz: 1000000, cpu_saved_max: '1000000' };
	data.offload.tcp_cc = 'reno';
	data.offload.tcp_available = 'reno cubic';
	await page.render({ npu: data });
	assert.deepEqual(Object.keys(fields._npu_tcp_cc.choices), ['reno', 'cubic']);
	assert.equal(fields._npu_cpu_gov.cfgvalue(), 'schedutil');
	edits = { _npu_cpu_max: '500000' };
	data.system.cpu_max_khz = 500000;
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq - 500000']);
	assert.match(notices.at(-1)[1], /回读/);
	data.system.cpu_saved_max = '500000';
	await page.handleSaveApply();
	assert.deepEqual(calls.splice(0), ['set-cpufreq - 500000']);
	assert.equal(notices.at(-1)[0], 'info');
	edits = {};
	changes = { firewall: [{}], 'sqm-npu': [{}] };
	await page.handleSaveApply();
	assert.deepEqual(calls, ['commit sqm-npu', 'apply']);
	assert.match(notices.at(-1)[1], /智能流控启用状态未能确认/);
	sqm = { available: true, experimental_sqm: 'Y', config: { enabled: 0 }, queues: [] };
	config.profile = 'balanced';
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'info');
	config.profile = 'smart';
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'error');
	sqm.config.enabled = 1;
	await page.handleSaveApply();
	assert.equal(notices.at(-1)[0], 'info');
	console.log('LuCI status, save, error and readback fixtures passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
