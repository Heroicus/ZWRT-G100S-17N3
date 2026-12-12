'use strict';
// Run real overview view methods with a fake clock and telemetry transport.
const assert = require('node:assert/strict');
const src = require('node:fs').readFileSync(require('node:path').resolve(__dirname,
	'../../package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/status.js'), 'utf8');
let now = 1, calls = 0, fail = false;
const live = { flow_offloading: true, flow_offloading_hw: true, ready: true, flowtable_hw: true,
	fullcone_active: true, conntrack_total: 9000, conntrack_offload: 8400 };
const api = {
	fmtNum: String,
	async execNpuStatus() {
		calls++;
		if (fail) throw Error('denied');
		return { offload: live };
	},
	async pollTelemetry() { return { engine: 'shm-seqlock-v4' }; }
};
const document = { hidden: true };
const view = Function('view', 'api', 'document', 'Date', src)(
	{ extend: obj => obj }, api, document, { now: () => now });
const summary = Function('api', 'return runtimeSummary;\n' + src)(api);
view.patchDom = () => {};
(async () => {
	await view.pollOnce(false);
	assert.equal(calls, 0);
	document.hidden = false;
	await view.pollOnce(false);
	assert.equal(calls, 1);
	const sample = summary(view.runtimeOffload, { conntrack_total: 12, conntrack_offload: 5 });
	assert.equal(sample.nat, '已加载');
	assert.equal(sample.flows, '5 / 12');
	assert.match(sample.label, /硬件流表已加载/);
	assert.equal(summary(live, {}).flows, '8400 / 9000');
	assert.equal(summary(live, { conntrack_total: 7 }).flows, '8400 / 9000');
	assert.equal(summary({}, { conntrack_total: 0, conntrack_offload: 0 }).flows, '0 / 0');
	assert.equal(summary({}, { conntrack_total: 4, conntrack_offload: 5 }).flows, '未知');
	assert.match(summary({ ...live, ready: false }, {}).label, /已配置硬件卸载.*未就绪/);
	assert.equal(summary({ ...live, flowtable_hw: null }, {}).tone, 'warn');
	assert.equal(summary({ fullcone_active: false }, {}).nat, '未检测到');
	assert.equal(summary({ fullcone_active: null }, {}).nat, '未知');
	now += 14000;
	await view.pollOnce(false);
	assert.equal(calls, 1);
	now += 1000;
	fail = true;
	await view.pollOnce(false);
	assert.equal(calls, 2);
	assert.equal(view.runtimeOffload, null);
	assert.equal(summary({}, { fullcone_active: true, fullcone: 2 }).nat, '未知');
	await view.refreshRuntime({ engine: 'compat-cli', npu: { offload: live } }, true);
	assert.equal(view.runtimeOffload, live);
	assert.equal(calls, 2);
	console.log('PASS: PON runtime counters, rule evidence, missing data and sampling interval');
})().catch(err => { console.error(err); process.exitCode = 1; });
