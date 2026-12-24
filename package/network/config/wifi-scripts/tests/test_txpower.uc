'use strict';
/* Run by tests/test_txpower.sh: ucode test_txpower.uc <dir with the scripts and stubs> */
import { readfile, writefile } from 'fs';

const dir = ARGV[0];
let log = [], fails = 0;

global.netdir = dir + '/class/net';
global.pending = [];
global.trace = (msg) => push(log, msg);
global.system = () => 0;

function run_pending() {
	while (length(global.pending))
		shift(global.pending)(0, null);
}

function check(name, want) {
	let got = join(', ', log);
	log = [];
	printf('%s %s\n', got == want ? 'ok  ' : 'FAIL', name);
	if (got == want)
		return;
	printf('  got:  %s\n  want: %s\n', got, want);
	fails++;
}

/* wpa_supplicant.uc */
global.wpas = {
	data: {}, interfaces: {},
	printf: () => null, getpid: () => 1, udebug_set: () => null,
	add_iface: function(c) { this.interfaces[c.iface] = { status: () => ({}), config: () => null }; },
	remove_iface: function(name) { delete this.interfaces[name]; },
};
const wpas_hooks = loadfile(dir + '/wpa_supplicant.uc')();
const wpas = global.methods;

function supplicant(radio, list) {
	const msg = { phy: 'phy0', radio, num_global_macaddr: 1, macaddr_base: '' };
	wpas.config_set.call({ args: { ...msg, defer: true, config: list } });
	wpas.config_set.call({ args: msg });
}
function wif(iface, mode, txpower, extra) {
	return { iface, mode, config: '/dev/null', ...(txpower != null ? { txpower } : {}), ...(extra ?? {}) };
}

for (let mode in [ 'sta', 'mesh', 'adhoc' ]) {
	supplicant(0, [ wif('w0', mode, 15) ]);
	check(`${mode}: nothing before the timer`, '');
	run_pending();
	check(`${mode}: limit set before up`, 'new w0, power w0 1500, up w0');
	supplicant(0, [ wif('w0', mode, 12) ]);
	run_pending();
	check(`${mode}: new limit without a restart`, 'power w0 1200');
	supplicant(0, [ wif('w0', mode, -1) ]);
	run_pending();
	check(`${mode}: limit removed`, 'power w0 auto');
	supplicant(0, []);
	check(`${mode}: removed`, 'del w0');
}

supplicant(0, [ wif('w0', 'sta', 15) ]);
run_pending();
log = [];
for (let stop in [ true, false ])
	wpas.phy_set_state.call({ args: { phy: 'phy0', radio: 0, stop } });
check('sta: limit kept over a stop and start by hostapd', 'del w0, new w0, power w0 1500, up w0');

supplicant(-1, [ wif('w1', 'sta') ]);
run_pending();
check('sta: own wiphy is not touched', 'new w1, up w1');
supplicant(-1, [ wif('w1', 'sta') ]);
run_pending();
check('sta: own wiphy is not touched on reload', '');

wpas.mld_set.call({ args: { config: { mld0: { mode: 'sta', phy: 'phy0', radios: [ 0, 1 ] } } } });
supplicant(0, [ wif('w0', 'sta', 15), wif('mld0', 'sta', 15, { mlo: true, freq_list: [] }) ]);
supplicant(1, [ wif('mld0', 'sta', -1, { mlo: true, freq_list: [] }) ]);
run_pending();
log = [];
wpas.mld_start.call({ args: {} });
check('sta mld: lowest limit of its radios', 'new mld0, power mld0 1500, up mld0');
wpas_hooks.state('mld0', { status: () => ({}) }, 'SCANNING');
check('sta mld: not connected', '');
wpas_hooks.state('mld0', { status: () => ({}) }, 'COMPLETED');
check('sta mld: again for the links of the connection', 'power mld0 1500');

/* hostapd.uc */
let hooks;
function bss_new(phy, name, create) {
	if (create)
		global.trace(`new ${name}`);
	hostapd.bss[phy] ??= {};
	hostapd.bss[phy][name] = {
		set_config: () => 0, ctrl: () => '',
		delete: () => { global.trace(`del ${name}`); delete hostapd.bss[phy][name]; },
	};
	hooks.bss_create(phy, name);
	return hostapd.bss[phy][name];
}
global.hostapd = {
	data: {}, interfaces: {}, bss: {},
	printf: () => null, getpid: () => 1, udebug_set: () => null, sha1: (s) => s,
	remove_iface: function(phy) { delete this.interfaces[phy]; delete this.bss[phy]; },
	add_iface: function(arg) {
		let phy = match(arg, /^bss_config=([^:]+):/)[1];
		let names = map(match(arg, /\n(interface|bss)=([^\n]+)/g), (m) => m[2]);
		this.interfaces[phy] = {
			state: () => 'ENABLED',
			set_bss_order: () => true,
			add_bss: (config, i) => bss_new(phy, match(config, /\n(interface|bss)=([^\n]+)/g)[i][2], true),
		};
		for (let i, name in names)
			bss_new(phy, name, i > 0);
		global.trace('beacon');
		return 0;
	},
};
hooks = loadfile(dir + '/hostapd.uc')();
const hapd = global.methods;

function ap(radio, txpower, names) {
	let file = `${dir}/hostapd-${radio}.conf`;
	let conf = 'driver=nl80211\nchannel=1\n' + (txpower != null ? `#txpower=${txpower}\n` : '');
	for (let i, name in names)
		conf += `\n${i ? 'bss' : 'interface'}=${name}\nbssid=02:00:5e:00:53:${radio + 1}${i}\nssid=${name}\n`;
	writefile(file, conf);
	hapd.config_set.call({ args: { phy: 'phy0', radio, config: file } });
	run_pending();
}

ap(0, 15, [ 'ap0', 'owe0' ]);
check('ap: every bss before it beacons, also OWE transition',
      'new ap0, power ap0 1500, power ap0 1500, new owe0, power owe0 1500, beacon');
ap(0, 12, [ 'ap0', 'owe0' ]);
check('ap: new limit without a restart', 'power ap0 1200, power owe0 1200');
hapd.reload.call({ args: { phy: 'phy0', radio: 0 } });
check('ap: limit kept on reload', 'power ap0 1200, power owe0 1200');
ap(0, 12, [ 'ap0', 'owe0', 'ap2' ]);
check('ap: added bss', 'new ap2, power ap2 1200, power ap0 1200, power owe0 1200, power ap2 1200');
ap(0, -1, [ 'ap0', 'owe0', 'ap2' ]);
check('ap: limit removed', 'power ap0 auto, power owe0 auto, power ap2 auto');
ap(-1, null, [ 'ap9', 'ap8' ]);
check('ap: own wiphy is not touched', 'new ap9, new ap8, beacon');

/* wdev.uc: monitor, and adhoc/mesh without wpa_supplicant */
function wdev(phy, config) {
	global.ARGV = [ phy, 'set_config', sprintf('%J', config) ];
	loadfile(dir + '/wdev.uc')();
}
for (let mode in [ 'monitor', 'adhoc', 'mesh' ]) {
	wdev('phy0:0', { m0: { mode, txpower: 15 } });
	check(`${mode}: limit set before up`, 'new m0, power m0 1500, up m0');
	wdev('phy0:0', { m0: { mode, txpower: -1 } });
	check(`${mode}: limit removed without a restart`, 'power m0 auto');
	wdev('phy0:0', {});
	check(`${mode}: removed`, 'del m0');
	wdev('phy0', { m0: { mode } });
	check(`${mode}: own wiphy is not touched`, 'new m0, up m0');
	wdev('phy0', {});
	log = [];
}

exit(fails ? 1 : 0);
