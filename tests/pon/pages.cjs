// SPDX-License-Identifier: GPL-2.0-only
// Production LuCI modules with simulated DOM, forms and RPC.
'use strict';
const assert = require('node:assert/strict');
const app = require('node:path').resolve(__dirname, '../../package/zte/luci-app-zte-pon/');
const read = path => require('node:fs').readFileSync(app + '/' + path, 'utf8');
const acl = JSON.parse(read('root/usr/share/rpcd/acl.d/luci-app-zte-pon.json'))['luci-app-zte-pon'];
const fields = {}, notices = [], applies = [], writes = [], values = {};
let snapshot, command, changes = {}, fail = false;
function E(tag, attr = {}, content = []) {
	const el = {
		tag, attr, style: {}, className: attr.class, children: [],
		textContent: typeof content === 'string' ? content : '',
		setAttribute(k,v) { attr[k] = v; },
		appendChild(c) { if (c && typeof c === 'object') { c.parentNode = this; this.children.push(c); } },
		querySelector(q) { return this.children.find(e => e.className === q.slice(1)); },
		addEventListener() {}
	};
	[].concat(content).forEach(c => el.appendChild(c));
	return el;
}
const all = el => [el].concat(...el.children.map(all));
class MapStub {
	chain() {}
	lookupOption(k,sid) { return fields[k] ? [fields[k], sid] : null; }
	section() {
		return { tab() {}, children: [], taboption(tab, type, option) {
			const f = {option, options: [], modes: [],
				formvalue() { return values[option]; },
				getUIElement() { return {getValue:()=>values[option], setValue:v=>{values[option]=v;}, triggerValidation() {}}; },
				value(k) { this.options.push(k); },
				depends(k,v) { if (k === 'mode') this.modes.push(v); } };
			this.children.push(f);
			return (fields[option] = f);
		} };
	}
	async render() { return E('div'); }
}
const extend = x => x;
const env = {
	baseclass: {extend}, view: {extend}, E, form: {Map: MapStub},
	poll: { add() {} }, dom: { content(el, node) { el.children = [node]; } },
	document: { hidden: true, createElement: E, head: E("head"), createElementNS: (_,tag) => E(tag), addEventListener() {},
		getElementById: () => null, querySelector: () => null },
	window: { confirm: () => false, setTimeout: f => f(), location: {hash: ''} },
	L: { resource: x => x, url: (...parts) => parts.join('/'), resolveDefault: (p,d) => p.catch(() => d) },
	rpc: { declare: d => async arg => {
		if (d.method === 'changes') {
			assert.equal(d.reject, true);
			if (fail) throw Error('changes failed');
			return {changes};
		}
		assert(['tick','snapshot'].includes(d.method));
		return snapshot;
	} },
	fs: { read: async () => '', exec: async (path, args) => command(args[0]), exec_direct: async () => null },
	uci: { sections: () => [], set: (...args) => writes.push(args), get: (c,s,k) => k === 'mode' ? 'xgpon' : null, add() {},
		changes: async () => changes, load: async () => {} },
	ui: { changes: {renderChangeIndicator() {}, apply: checked => applies.push(checked)}, addNotification: (_,el,type) => notices.push([type,el.textContent]) }
};
function load(name) {
	const code = read('htdocs/luci-static/resources/' + name + '.js');
	return Function(...Object.keys(env), code)(...Object.values(env));
}
const api = env.api = load('zte-pon/api');
const status = load('view/zte-pon/status');
const config = load('view/zte-pon/config');
const diag = load('view/zte-pon/diagnostics');
const reply = obj => ({code: 0, stdout: JSON.stringify(obj)});
const driver = {present:true, mode:'xgpon', onu_state:'O5 (Operation)', tx_enabled:'1', rx_los:'0'};
const data = {ok:true, engine:'shm-seqlock-v4', seq:2, static_gen:1, driver,
	factory:{model:'fixture'}, optical:{rx_power_dbm:-18.42, tx_power_dbm:2.46, vcc_v:3.31},
	pond:{authentication_status:1, backend_state:'ready'}, npu:{ports:[{name:'pon', up:true}]}};
async function test() {
	assert(!acl.write.ubus.uci?.includes('commit'));
	assert(!acl.write.file['/usr/sbin/zte-pon-mgr sync-factory']);
	assert(!acl.write.file['/usr/sbin/zte-npu-status']);
	assert(!acl.write.file['/usr/sbin/zte-npu-status *']);
	assert(!acl.read['cgi-io'].includes('download'));
	assert(acl.write['cgi-io'].includes('download'));
	assert(acl.read.file['/usr/sbin/zte-pon-mgr capabilities'].includes('exec'));
	snapshot = data;
	const initial = await api.pollTelemetry(null,true);
	status.render(initial);
	const r = status.refs;
	assert.equal(r.statRx.textContent,'-18.4 dBm');
	assert.equal(r.kvFec.textContent,'未上报');
	const bridge = {zx279201_ready:true, zx279201_10g_link:true, zx279201_2500basex_link:true,
		zx279201_phy_link:true, zx279201_speed_mbps:1000, zx279201_duplex:'full'};
	status.state = {...data,npu:{offload:bridge,ports:[{name:'lan1',up:false,speed:2500,rx_bytes:42}]}};
	status.patchDom();
	assert.match(r.bridgeBadge.children.at(-1).textContent,/10G 主干已锁定/);
	assert.equal(r.ports[2].rate.textContent,'1000 Mbps');
	assert.equal(status.getPortSlots()[2].rx_bytes,42);
	assert.match(status.getPortSlots()[2].detail,/1000 Mbps full/);
	assert(!status.getPortSlots()[1].up);
	bridge.zx279201_phy_link = null;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未上报');
	bridge.zx279201_phy_link = false;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未接入');
	bridge.zx279201_phy_link = true;
	bridge.zx279201_speed_mbps = 2500;
	bridge.zx279201_10g_link = false;
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'2.5 Gbps');
	assert.match(r.bridgeBadge.children.at(-1).textContent,/已就绪.*未锁定/);
	status.state.npu.offload = {zx279201_ready:null, zx279201_phy_link:null};
	status.patchDom();
	assert.equal(r.ports[2].rate.textContent,'未上报');
	assert.match(r.bridgeBadge.children.at(-1).textContent,/状态未上报/);
	assert.equal(api.fttrState({present:true,zx279201:{ready:false}}).title,'光口状态未知');
	assert.equal(r.statTx.textContent,'2.5 dBm');
	assert.equal(api.evalDdm('vcc',3.31).valueText,'3310 mV');
	assert.equal(api.evalDdm('bias',0).valueText,'0.00 mA');
	assert(!api.linkUp({...driver,onu_state:'UNREGISTERED'},{}));
	assert(!api.linkUp({...driver,onu_state_num:6},{}));
	for (const n of [1,2,3,4,5,6,7])
		assert.equal(api.linkUp({...driver,onu_state_num:n},{}),n === 5);
	assert(!api.linkUp({...driver,tx_enabled:'0'},{}));
	assert(!api.linkUp({...driver,present:false},{}));
	status.state = {...data,fttr:{present:true,zx279201:{ready:true,tx_disable:false},onu_online:0}};
	assert(!status.getPortSlots()[1].up);
	status.state.fttr.onu_online = 1;
	assert(status.getPortSlots()[1].up);
	status.state.fttr.zx279201.tx_disable = true;
	assert(!status.getPortSlots()[1].up);
	snapshot = {...data, delta:true};
	delete snapshot.factory;
	const tick = await api.pollTelemetry(initial,false);
	assert.equal(tick.factory.model,'fixture');
	assert.deepEqual(tick.rx_history_dbm,[-18.42]);
	snapshot = {...data,driver:{...driver,rx_los:'1'}};
	status.state = await api.pollTelemetry(tick,false);
	status.patchDom();
	assert.equal(r.statRx.textContent,'-- dBm');
	assert.equal(r.statTx.textContent,'-- dBm');
	assert.equal(r.rulerNeedle.style.display,'none');
	assert.deepEqual(status.state.rx_history_dbm,[]);
	assert(!status.getPortSlots()[0].up);
	const ep = {...driver,mode:'10gepon',onu_state:'EPON_LINK_UP',loid_auth_status:'1'};
	assert(!api.linkUp(ep,{authentication_status:2}));
	assert(api.linkUp(ep,{authentication_status:1}));
	snapshot = {...data,driver:{...ep,fec_rx_en:true,fec_tx_en:false}};
	status.state = await api.pollTelemetry(null,true);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'接收 开启 / 发送 关闭');
	snapshot = {...data,delta:true,driver:ep};
	status.state = await api.pollTelemetry(status.state,false);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'未上报');
	snapshot = {...data,driver:{...ep,fec_rx_en:false,fec_tx_en:false}};
	status.state = await api.pollTelemetry(null,true);
	status.patchDom();
	assert.equal(r.kvFec.textContent,'接收 关闭 / 发送 关闭');
	status.state = {...data,driver:ep};
	status.patchDom();
	assert.equal(r.kvOmci.parentNode.style.display,'none');
	assert.match(r.ports[0].name.textContent,/EPON/);
	assert.doesNotMatch(api.humanState(ep,data.pond).title,/O5/);
	snapshot = {ok:false};
	command = () => reply({driver,optical:{rx_power_dbm:null}});
	const compat = await api.pollTelemetry(initial,false);
	assert.equal(compat.engine,'compat-cli');
	assert.equal(compat.factory,undefined);
	assert.equal(compat.optical.rx_power_dbm,null);
	command = () => reply({capabilities:{}});
	await assert.rejects(api.pollTelemetry(compat,false));
	snapshot = data;
	command = () => reply({supported_modes:['xgpon','10gepon_asym']});
	await config.render(await config.load());
	assert.deepEqual(fields.mode.options,['xgpon','10gepon_asym']);
	assert.notEqual(fields.mode.validate('main','xgspon'),true);
	assert(fields.gemport.readonly && fields.oam_operator.retain);
	assert(fields.oam_operator.modes.includes('10gepon_asym'));
	assert(!fields.omci_tx_mode.modes.includes('epon'));
	assert.equal(fields.loid.validate('main','测'.repeat(8)),true);
	assert.notEqual(fields.loid.validate('main','测'.repeat(9)),true);
	assert.notEqual(fields.loid_password.validate('main','x'.repeat(13)),true);
	assert.equal(fields.registration_id.validate('main','a'.repeat(72)),true);
	assert.notEqual(fields.registration_id.validate('main','a'.repeat(71)),true);
	fields._fw_offload.write('main','2');
	assert.deepEqual(writes.map(w => w.slice(-2)),[['flow_offloading','1'],['flow_offloading_hw','1']]);
	fields._net_wan_proto.write('main','none');
	assert.deepEqual(writes.at(-1),['network','wan','proto','none']);
	command = () => ({code:1});
	await config.render(await config.load());
	assert(fields.mode.readonly);
	assert.deepEqual(fields.mode.options,['xgpon']);
	const preFillWrites = writes.length;
	values.serial_number = 'DEMO00000001';
	values.hardware_version = 'edited';
	values.loid = 'unsaved';
	command = () => { throw Error('unexpected manager command'); };
	fields._sync_factory.onclick({},'main');
	assert.equal(values.vendor_id,'DEMO');
	assert.equal(values.equipment_id,'fixture');
	assert.equal(values.hardware_version,'edited');
	assert.equal(values.loid,'unsaved');
	assert.equal(writes.length,preFillWrites);
	let saves = 0;
	let pending = {pon:[['set','main','mode','xgpon']]};
	config.handleSave = async () => { saves++; changes = pending; };
	for (const name of ['network','firewall','pon','other']) {
		changes = {[name]:[['set','other','option','1']]};
		await config.handleSaveApply();
		assert.equal(notices.at(-1)[0],'error');
	}
	assert.equal(saves,0);
	changes = {};
	fail = true;
	await config.handleSaveApply();
	assert.equal(saves,0);
	assert.match(notices.at(-1)[1],/changes failed/);
	fail = false;
	values.enabled = '0';
	await config.handleSaveApply();
	assert.equal(saves,0); // cancelled
	values.enabled = '1';
	await config.handleSaveApply({},'1');
	assert.equal(saves,0);
	await config.handleSaveApply({},'0');
	assert.equal(saves,1);
	assert.deepEqual(applies,[true]);
	changes = {};
	pending = {network:[['set','lan','ipaddr','fixture']]};
	await config.handleSaveApply();
	assert.deepEqual(applies,[true]);
	assert.equal(notices.at(-1)[0],'error');
	changes = {};
	pending = {network:[['set','wan','proto','dhcp']]};
	await config.handleSaveApply();
	assert.deepEqual(applies,[true,true]);
	changes = null;
	await config.handleSaveApply();
	assert.deepEqual(applies,[true,true]);
	const events = JSON.stringify([{sequence:4,timestamp_ms:1200,kind:'link',message:'sample'}]);
	const page = diag.render([data,events]);
	assert.match(diag.outputEl.textContent,/#4 1.2s .*sample/);
	const buttons = el => all(el).filter(e=>e.tag==='button' && /OMCI/.test(e.textContent));
	assert.equal(buttons(page).length,1);
	assert.equal(buttons(diag.render([{...data,driver:ep},events])).length,0);
	diag.omciData = {frames:[{mic_ok:true,class_id:332},{mic_ok:false,class_id:84}]};
	for (const [filter,n] of Object.entries({all:2,sec:1,flow:1,err:1})) {
		diag.omciFilter = filter;
		diag.renderOmciTable();
		assert.equal(all(diag.omciWrapEl).filter(e=>e.tag==='tbody')[0].children.length,n);
	}
	for (const action of ['apply','register','calibrate','stop']) {
		assert(acl.write.file['/usr/sbin/zte-pon-mgr ' + action].includes('exec'));
		command = cmd => {
			assert.equal(cmd,action);
			return {code:0,stdout:'progress\n{"ok":true}\n'};
		};
		await diag.runAction({},action,action);
		assert.equal(notices.at(-1)[0],'info');
	}
	for (const [cmd,name] of [['backup-param','zte-pon-mtd-param.bin'], ['backup-calib','zte-pon-mtd-calib.bin'], ['collect-debug','zte-pon-debug.tar.gz']]) {
		const path = '/tmp/' + name;
		assert(!acl.read.file[path]);
		assert(acl.write.file[path].includes('read') && acl.write.file[path].includes('remove'));
		let downloaded;
		api.downloadTmpFile = async (p,n) => { downloaded = [p,n]; };
		command = () => reply({ok:true,path});
		await diag.runBackupDownload({},cmd,name,cmd);
		assert.deepEqual(downloaded,[path,name]);
	}
	command = () => reply({ok:false,path:'/tmp/other'});
	await diag.runAction({},'register','test');
	assert.equal(notices.at(-1)[0],'error');
	await diag.runBackupDownload({},'backup-param','zte-pon-mtd-param.bin','test');
	assert.equal(notices.at(-1)[0],'error');
	console.log('PASS: PON overview, configuration, diagnostics (mock transport and DOM)');
}
test().catch(e => {console.error(e); process.exitCode = 1;});
