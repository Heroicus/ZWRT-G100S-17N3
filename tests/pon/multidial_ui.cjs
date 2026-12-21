// SPDX-License-Identifier: GPL-2.0-only
// Multi-dial rpcd/UCI generation and LuCI wizard regression tests.
'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '../..');
const appDir = path.join(repoRoot, 'package/zte/luci-app-zte-pon');
const rpcdPath = path.join(appDir, 'root/usr/libexec/rpcd/luci.zte-pon');
const viewPath = path.join(appDir, 'htdocs/luci-static/resources/view/zte-pon/multidial.js');
const menuPath = path.join(appDir, 'root/usr/share/luci/menu.d/luci-app-zte-pon.json');
const aclPath = path.join(appDir, 'root/usr/share/rpcd/acl.d/luci-app-zte-pon.json');
const defaultCfgPath = path.join(appDir, 'root/etc/config/multidial');
const makefilePath = path.join(appDir, 'Makefile');

// ── 1. Static contract ────────────────────────────────────────────────────
for (const p of [rpcdPath, viewPath, menuPath, aclPath, defaultCfgPath, makefilePath])
	assert.equal(fs.existsSync(p), true, 'Missing expected file: ' + p);

execFileSync(process.execPath, ['--check', viewPath], { stdio: 'pipe' });
execFileSync('/bin/sh', ['-n', rpcdPath], { stdio: 'pipe' });

const menuJson = JSON.parse(fs.readFileSync(menuPath, 'utf8'));
assert.deepEqual(menuJson['admin/ont/multidial'], {
	title: '多拨上网',
	order: 15,
	action: { type: 'view', path: 'zte-pon/multidial' },
	depends: { acl: ['luci-app-zte-pon'] }
});
const aclJson = JSON.parse(fs.readFileSync(aclPath, 'utf8'))['luci-app-zte-pon'];
assert.deepEqual(aclJson.read.ubus['luci.zte-pon'], ['olt_overview', 'multidial_status']);
assert.deepEqual(aclJson.write.ubus['luci.zte-pon'], ['olt_apply', 'olt_set', 'olt_discover', 'multidial_apply']);
const makefile = fs.readFileSync(makefilePath, 'utf8');
assert.match(makefile, /\/etc\/config\/multidial/);
const defaultCfg = fs.readFileSync(defaultCfgPath, 'utf8');
assert.match(defaultCfg, /option enabled '0'/);
assert.match(defaultCfg, /option mode 'failover'/);
assert.match(defaultCfg, /option base_ifname 'pon'/);

// ── 2. Real rpcd execution against a temp UCI database ────────────────────
function makeExecutable(filePath, content) {
	fs.writeFileSync(filePath, content, { mode: 0o755 });
}

const UCI_MOCK = String.raw`#!/usr/bin/env python3
import json, os, shlex, sys

db_path = os.environ['MOCK_UCI_DB']
log_path = os.environ['MOCK_UCI_LOG']
with open(db_path, 'r', encoding='utf-8') as f:
    db = json.load(f)

args = sys.argv[1:]
if args and args[0] == '-q':
    args = args[1:]
if args:
    with open(log_path, 'a', encoding='utf-8') as log:
        log.write(json.dumps(args, ensure_ascii=False) + '\n')

def split_key(raw):
    parts = raw.split('.')
    if len(parts) == 2:
        return parts[0], parts[1], None
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    raise SystemExit('bad key')

def save():
    with open(db_path, 'w', encoding='utf-8') as f:
        json.dump(db, f, ensure_ascii=False)

def do_set(assignment):
    key, value = assignment.split('=', 1)
    pkg, sec, opt = split_key(key)
    if opt is None:
        db.setdefault(pkg, {})[sec] = {'__type__': value}
    else:
        if sec not in db.get(pkg, {}):
            raise SystemExit(1)
        db[pkg][sec][opt] = value

def do_delete(key):
    pkg, sec, opt = split_key(key)
    if sec not in db.get(pkg, {}):
        raise SystemExit(1)
    if opt is None:
        del db[pkg][sec]
    elif opt in db[pkg][sec]:
        del db[pkg][sec][opt]
    else:
        raise SystemExit(1)

cmd = args[0] if args else ''
if cmd == 'batch':
    for line in sys.stdin.read().splitlines():
        line = line.strip()
        if not line:
            continue
        tokens = shlex.split(line)
        if tokens[0] == 'set':
            do_set(tokens[1])
        elif tokens[0] == 'delete':
            do_delete(tokens[1])
        else:
            raise SystemExit(1)
    save()
elif cmd == 'get':
    pkg, sec, opt = split_key(args[1])
    if sec not in db.get(pkg, {}):
        raise SystemExit(1)
    if opt is None:
        print(db[pkg][sec]['__type__'])
    elif opt not in db[pkg][sec]:
        raise SystemExit(1)
    else:
        v = db[pkg][sec][opt]
        print(' '.join(v) if isinstance(v, list) else v)
elif cmd == 'set':
    do_set(args[1]); save()
elif cmd == 'delete':
    do_delete(args[1]); save()
elif cmd in ('add_list', 'del_list'):
    key, value = args[1].split('=', 1)
    pkg, sec, opt = split_key(key)
    if sec not in db.get(pkg, {}) or opt is None:
        raise SystemExit(1)
    cur = db[pkg][sec].get(opt, [])
    if not isinstance(cur, list):
        cur = [cur] if cur != '' else []
    if cmd == 'add_list':
        if value not in cur:
            cur.append(value)
    elif value in cur:
        cur.remove(value)
    db[pkg][sec][opt] = cur
    save()
elif cmd == 'commit':
    pass
elif cmd == 'show':
    pkg_filter = args[1] if len(args) > 1 else None
    for pkg, secs in db.items():
        if pkg_filter and pkg != pkg_filter:
            continue
        for sec, opts in secs.items():
            print(pkg + '.' + sec + '=' + opts.get('__type__', ''))
            for opt, value in opts.items():
                if opt == '__type__':
                    continue
                if isinstance(value, list):
                    rendered = ' '.join("'" + str(x) + "'" for x in value)
                else:
                    rendered = "'" + str(value) + "'"
                print(pkg + '.' + sec + '.' + opt + '=' + rendered)
else:
    raise SystemExit(2)
`;

function runBackendTests() {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zwrt-multidial-test-'));
	try {
		const binDir = path.join(tmp, 'bin');
		const sysNet = path.join(tmp, 'sys-net');
		const pppoe1 = path.join(sysNet, 'pppoe-mdial1', 'statistics');
		const pppoe2 = path.join(sysNet, 'pppoe-mdial2', 'statistics');
		const dbPath = path.join(tmp, 'uci.json');
		const logPath = path.join(tmp, 'uci-argv.log');
		const reloadLog = path.join(tmp, 'reload.log');
		const reloadFail = path.join(tmp, 'reload.fail');
		const ipLog = path.join(tmp, 'ip.log');
		const multidialFile = path.join(tmp, 'multidial');
		fs.mkdirSync(binDir, { recursive: true });
		fs.mkdirSync(pppoe1, { recursive: true });
		fs.mkdirSync(pppoe2, { recursive: true });
		fs.writeFileSync(path.join(pppoe1, 'rx_bytes'), '123456\n');
		fs.writeFileSync(path.join(pppoe1, 'tx_bytes'), '654321\n');
		fs.writeFileSync(path.join(pppoe2, 'rx_bytes'), '2048\n');
		fs.writeFileSync(path.join(pppoe2, 'tx_bytes'), '4096\n');
		fs.writeFileSync(multidialFile, '');

		const initialDb = {
			firewall: {
				'@zone[0]': { __type__: 'zone', name: 'lan', network: ['lan'], input: 'ACCEPT' },
				'@zone[1]': { __type__: 'zone', name: 'wan', network: ['wan', 'wan6'], input: 'REJECT', masq: '1' },
				'@forwarding[0]': { __type__: 'forwarding', src: 'lan', dest: 'wan' }
			},
			network: {
				'@device[0]': { __type__: 'device', name: 'br-lan', type_opt: 'bridge', ports: ['lan1', 'lan2'] },
				lan: { __type__: 'interface', device: 'br-lan', proto: 'static', ipaddr: '192.168.100.1' },
				wan: { __type__: 'interface', device: 'pon.41', proto: 'pppoe', username: 'old_user', password: 'old_secret', auto: '1', ipv6: '1' }
			},
			multidial: {
				globals: { __type__: 'globals', enabled: '0', mode: 'failover', count: '0', base_ifname: 'pon', ipv6: '1', wan_disabled: '0' }
			}
		};
		fs.writeFileSync(dbPath, JSON.stringify(initialDb));
		const mockUci = path.join(binDir, 'uci');
		makeExecutable(mockUci, UCI_MOCK);
		const reloadScript = path.join(binDir, 'reload.sh');
		makeExecutable(reloadScript, '#!/bin/sh\necho reload >> "$MOCK_RELOAD_LOG"\n[ -f "$MOCK_RELOAD_FAIL" ] && exit 1\nexit 0\n');
		const mockIp = path.join(binDir, 'ip');
		makeExecutable(mockIp, [
			'#!/bin/sh',
			'echo "$*" >> "$MOCK_IP_LOG"',
			'case "$*" in',
			'"-4 -o addr show dev pppoe-mdial1") echo "5: pppoe-mdial1    inet 100.64.0.11 peer 100.64.0.1/32 scope global pppoe-mdial1";;',
			'"-4 -o addr show dev pppoe-mdial2") echo "6: pppoe-mdial2    inet 100.65.0.22 peer 100.65.0.1/32 scope global pppoe-mdial2";;',
			'"-4 route show default") echo "default via 100.64.0.1 dev pppoe-mdial1 metric 10"; echo "default via 100.65.0.1 dev pppoe-mdial2 metric 20";;',
			'*) exit 1;;',
			'esac',
			'exit 0'
		].join('\n') + '\n');
		const dummyPppd = path.join(binDir, 'pppd');
		makeExecutable(dummyPppd, '#!/bin/sh\nexit 0\n');

		const baseEnv = Object.assign({}, process.env, {
			PATH: binDir + ':' + (process.env.PATH || '/usr/bin:/bin'),
			UCI_BIN: mockUci,
			MOCK_UCI_DB: dbPath,
			MOCK_UCI_LOG: logPath,
			MOCK_RELOAD_LOG: reloadLog,
			MOCK_RELOAD_FAIL: reloadFail,
			MOCK_IP_LOG: ipLog,
			ZWRT_MULTIDIAL_CONFIG_FILE: multidialFile,
			ZWRT_MULTIDIAL_SYS_NET_ROOT: sysNet,
			ZWRT_MULTIDIAL_IP_BIN: mockIp,
			ZWRT_MULTIDIAL_RELOAD_BIN: reloadScript,
			ZWRT_MULTIDIAL_PPPD_BIN: dummyPppd,
			ZWRT_MULTIDIAL_CAP_PPPOE: '1',
			ZWRT_MULTIDIAL_CAP_VLAN: '1',
			ZWRT_MULTIDIAL_CAP_MWAN3: '0',
			ZWRT_MULTIDIAL_CAP_MACVLAN: '0'
		});
		const readDb = () => JSON.parse(fs.readFileSync(dbPath, 'utf8'));
		const callRpcd = (method, payload, envOverride) => {
			const input = payload === undefined ? '' : (typeof payload === 'string' ? payload : JSON.stringify(payload));
			const out = execFileSync('/bin/sh', [rpcdPath, 'call', method], {
				env: envOverride ? Object.assign({}, baseEnv, envOverride) : baseEnv,
				input, encoding: 'utf8'
			});
			return JSON.parse(out);
		};
		const line = (i, username, password, vlan, priority, name) => ({
			[`line${i}_name`]: name || `宽带 ${i}`,
			[`line${i}_username`]: username,
			[`line${i}_password`]: password,
			[`line${i}_vlan`]: String(vlan),
			[`line${i}_priority`]: priority
		});
		const payload = (overrides) => Object.assign({
			enabled: 1, mode: 'failover', count: 2, base_ifname: 'pon', ipv6: 1
		}, overrides);

		// 2a. list + default status
		const listed = JSON.parse(execFileSync('/bin/sh', [rpcdPath, 'list'], { env: baseEnv, encoding: 'utf8' }));
		assert.ok(listed.multidial_status && listed.multidial_apply);
		assert.equal(listed.multidial_apply.line1_username, 'string');
		assert.equal(listed.multidial_apply.line4_priority, 0);
		let st = callRpcd('multidial_status');
		assert.equal(st.ok, true);
		assert.equal(st.config.enabled, 0);
		assert.equal(st.config.mode, 'failover');
		assert.equal(st.config.count, 0);
		assert.deepEqual(st.lines, []);
		assert.equal(st.available.pppoe, true);
		assert.equal(st.available.vlan, true);
		assert.equal(st.available.mwan3, false);
		assert.equal(st.available.macvlan, false);
		assert.equal(st.existing_wan.present, true);
		assert.equal(st.existing_wan.proto, 'pppoe');
		assert.equal(st.existing_wan.username, 'old_user');
		assert.equal(st.existing_wan.vlan, '41');
		assert.equal(st.existing_wan.auto, '1');

		// 2b. Validation failures must not mutate UCI or reload services.
		const beforeInvalid = fs.readFileSync(dbPath, 'utf8');
		const badPayloads = [
			'not-json',
			payload({ enabled: 2, count: 1, ...line(1, 'user', 'pass', 0, 1) }),
			payload({ mode: 'weird', count: 1, ...line(1, 'user', 'pass', 0, 1) }),
			payload({ count: 5 }),
			payload({ count: 1, ...line(1, 'bad\nuser', 'pass', 0, 1) }),
			payload({ count: 1, ...line(1, 'user', '', 0, 1) }),
			payload({ count: 1, ...line(1, 'user', 'bad\tpass', 0, 1) }),
			payload({ count: 1, ...line(1, 'user', 'pass', '4095', 1) }),
			payload({ count: 1, ...line(1, 'user', 'pass', '41x', 1) }),
			payload({ count: 1, ...line(1, 'user', 'pass', 0, 11) }),
			payload({ count: 1, base_ifname: 'br-lan', ...line(1, 'user', 'pass', 0, 1) }),
			payload({ count: 1, base_ifname: 'pon;id', ...line(1, 'user', 'pass', 0, 1) })
		];
		for (const bad of badPayloads) {
			const res = callRpcd('multidial_apply', bad);
			assert.equal(res.ok, false, 'Expected rejection for ' + JSON.stringify(bad));
			assert.equal(res.config_saved, false);
		}
		assert.equal(fs.readFileSync(dbPath, 'utf8'), beforeInvalid, 'Rejected payloads must not touch UCI');
		assert.equal(fs.existsSync(reloadLog), false, 'Rejected payloads must not reload network');

		// 2c. Enable two lines: line 1 on VLAN 41, line 2 on base pon, blank password reuse on re-apply.
		const secret = "Pa ss'\\#$=!";
		const first = callRpcd('multidial_apply', payload({
			...line(1, 'user1@isp', secret, 41, 1, '主线路'),
			...line(2, 'user2@isp', 'second_secret', 0, 2, '备用线路')
		}));
		assert.equal(first.ok, true, JSON.stringify(first));
		assert.equal(first.config_saved, true);
		assert.equal(first.service_reloaded, true);
		assert.equal(first.enabled, 1);
		assert.equal(first.mode, 'failover');
		assert.equal(first.count, 2);
		assert.equal(first.wan_disabled, true);
		assert.equal(fs.readFileSync(reloadLog, 'utf8').trim(), 'reload');
		let db = readDb();
		assert.equal(db.network.wan.auto, '0', 'existing single WAN pauses while multi-dial is enabled');
		assert.equal(db.network.wan.username, 'old_user');
		assert.equal(db.network.mdial1.__type__, 'interface');
		assert.equal(db.network.mdial1.proto, 'pppoe');
		assert.equal(db.network.mdial1.device, 'pon.41');
		assert.equal(db.network.mdial1.username, 'user1@isp');
		assert.equal(db.network.mdial1.password, secret);
		assert.equal(db.network.mdial1.metric, '10');
		assert.equal(db.network.mdial1.ipv6, '1');
		assert.equal(db.network.mdial1.keepalive, '3 10');
		assert.equal(db.network.mdial1.persist, '1');
		assert.equal(db.network.mdial2.device, 'pon');
		assert.equal(db.network.mdial2.metric, '20');
		assert.equal(db.network.mdial2.ipv6, '0');
		assert.equal(db.network.md_vlan_41.__type__, 'device');
		assert.equal(db.network.md_vlan_41.name, 'pon.41');
		assert.equal(db.network.md_vlan_41.type, '8021q');
		assert.equal(db.network.md_vlan_41.vid, '41');
		assert.equal(db.network.md_vlan_41.ifname, 'pon');
		assert.deepEqual(db.firewall['@zone[1]'].network, ['wan', 'wan6', 'mdial1', 'mdial2']);
		assert.equal(db.multidial.globals.enabled, '1');
		assert.equal(db.multidial.globals.count, '2');
		assert.equal(db.multidial.globals.wan_disabled, '1');
		assert.equal(db.multidial.globals.wan_auto_present, '1');
		assert.equal(db.multidial.globals.wan_auto_prev, '1');
		assert.equal(db.multidial.line1.password, secret);
		assert.equal(db.multidial.line2.password, 'second_secret');
		const argvLog = fs.readFileSync(logPath, 'utf8');
		assert.equal(argvLog.includes(secret), false, 'PPPoE password must never appear in uci argv');
		assert.equal(argvLog.includes('second_secret'), false);

		// Status must expose IP/exit/counters and never leak passwords.
		st = callRpcd('multidial_status');
		assert.equal(st.ok, true);
		assert.equal(st.config.enabled, 1);
		assert.equal(st.config.count, 2);
		assert.equal(st.lines.length, 2);
		assert.equal(st.lines[0].name, '主线路');
		assert.equal(st.lines[0].username, 'user1@isp');
		assert.equal(st.lines[0].password_set, true);
		assert.equal(st.lines[0].interface, 'mdial1');
		assert.equal(st.lines[0].device, 'pon.41');
		assert.equal(st.lines[0].l3_device, 'pppoe-mdial1');
		assert.equal(st.lines[0].state, 'up');
		assert.equal(st.lines[0].state_text, '已连接');
		assert.equal(st.lines[0].ipv4, '100.64.0.11');
		assert.equal(st.lines[0].default_route, true);
		assert.equal(st.lines[0].rx_bytes, 123456);
		assert.equal(st.lines[0].tx_bytes, 654321);
		assert.equal(st.lines[0].priority, 1);
		assert.equal(st.lines[0].metric, 10);
		assert.equal(st.lines[1].state, 'up');
		assert.equal(st.lines[1].ipv4, '100.65.0.22');
		assert.equal(st.lines[1].default_route, true);
		assert.equal(st.lines[1].metric, 20);
		assert.deepEqual(st.summary, { configured: 2, up: 2, total_rx_bytes: 125504, total_tx_bytes: 658417 });
		const statusText = JSON.stringify(st);
		assert.equal(statusText.includes(secret), false, 'status must redact PPPoE passwords');
		assert.equal(statusText.includes('second_secret'), false);

		// 2d. Re-apply with blank password preserves secret; balanced uses equal metric; old line 2 removed when count=1.
		const second = callRpcd('multidial_apply', payload({
			mode: 'balanced',
			count: 1,
			...line(1, 'user1@isp', '', 41, 1, '主线路'),
			...line(2, '', '', 0, 2, '')
		}));
		assert.equal(second.ok, true, JSON.stringify(second));
		db = readDb();
		assert.equal(db.multidial.line1.password, secret, 'blank password must preserve the stored secret');
		assert.equal(db.network.mdial1.password, secret);
		assert.equal(db.network.mdial1.metric, '10');
		assert.equal(db.network.mdial2, undefined, 'reducing count must remove stale interfaces');
		assert.deepEqual(db.firewall['@zone[1]'].network, ['wan', 'wan6', 'mdial1']);
		assert.equal(db.multidial.line2, undefined);
		assert.equal(db.network.md_vlan_41.name, 'pon.41');

		// 2e. No password on disk + blank input for new line must fail closed.
		const freshLine = callRpcd('multidial_apply', payload({ count: 2, mode: 'failover', ...line(1, 'user1@isp', '', 41, 1), ...line(2, 'u2', '', 0, 2) }));
		assert.equal(freshLine.ok, false);
		assert.equal(freshLine.config_saved, false);

		// 2f. Disable removes all managed sections, restores original WAN auto flag, keeps wan/wan6 in zone.
		const disabled = callRpcd('multidial_apply', { enabled: 0, mode: 'failover', count: 0, base_ifname: 'pon', ipv6: 1 });
		assert.equal(disabled.ok, true, JSON.stringify(disabled));
		assert.equal(disabled.enabled, 0);
		assert.equal(disabled.wan_disabled, false);
		db = readDb();
		assert.equal(db.network.wan.auto, '1', 'disable restores original WAN auto flag');
		assert.equal(db.network.mdial1, undefined);
		assert.equal(db.network.mdial2, undefined);
		assert.equal(db.network.md_vlan_41, undefined);
		assert.deepEqual(db.firewall['@zone[1]'].network, ['wan', 'wan6']);
		assert.equal(db.multidial.globals.enabled, '0');
		assert.equal(db.multidial.globals.count, '1', 'disabling keeps saved line count for easy re-enable');
		assert.equal(db.multidial.globals.wan_disabled, '0');
		assert.equal(db.multidial.globals.wan_auto_present, undefined);
		assert.equal(db.multidial.globals.wan_auto_prev, undefined);
		st = callRpcd('multidial_status');
		assert.equal(st.config.enabled, 0);
		assert.equal(st.config.count, 1);
		assert.equal(st.lines.length, 1);
		assert.equal(st.lines[0].state, 'disabled');
		assert.equal(st.lines[0].password_set, true);
		assert.equal(st.lines[0].rx_bytes, null);
		assert.equal(st.existing_wan.auto, '1');
		assert.equal(st.config.wan_disabled, false);

		// 2g. Capability degradation: missing VLAN rejects VLAN subinterfaces but allows VLAN 0.
		const noVlan = callRpcd('multidial_apply', payload({ count: 1, ...line(1, 'u', 'p', 41, 1) }), { ZWRT_MULTIDIAL_CAP_VLAN: '0' });
		assert.equal(noVlan.ok, false);
		assert.match(noVlan.error, /VLAN/);
		const noPpp = callRpcd('multidial_apply', payload({ count: 1, ...line(1, 'u', 'p', 0, 1) }), { ZWRT_MULTIDIAL_CAP_PPPOE: '0' });
		assert.equal(noPpp.ok, false);
		assert.match(noPpp.error, /pppd|PPPoE/);
		const noVlanBase = callRpcd('multidial_apply', payload({ count: 1, ...line(1, 'u', 'p', 0, 1) }), { ZWRT_MULTIDIAL_CAP_VLAN: '0' });
		assert.equal(noVlanBase.ok, true, JSON.stringify(noVlanBase));
		db = readDb();
		assert.equal(db.network.mdial1.device, 'pon');
		const disableAgain = callRpcd('multidial_apply', { enabled: 0, mode: 'failover', count: 0, base_ifname: 'pon', ipv6: 1 });
		assert.equal(disableAgain.ok, true);

		// 2g2. Per-line upstream identity: MAC via macvlan, LOID via service name, SN via host-uniq.
		const identity = callRpcd('multidial_apply', payload({
			count: 1, ...line(1, 'u', 'p', 0, 1),
			line1_mac: '02:11:22:33:44:55', line1_loid: 'loid-test', line1_sn: 'SN12345678'
		}), { ZWRT_MULTIDIAL_CAP_MACVLAN: '1' });
		assert.equal(identity.ok, true, JSON.stringify(identity));
		db = readDb();
		assert.equal(db.network.mdial1.device, 'mdmac1');
		assert.equal(db.network.mdial1.service, 'loid-test');
		assert.equal(db.network.mdial1.host_uniq, '534e3132333435363738');
		assert.equal(db.network.md_mac_1.__type__, 'device');
		assert.equal(db.network.md_mac_1.name, 'mdmac1');
		assert.equal(db.network.md_mac_1.type, 'macvlan');
		assert.equal(db.network.md_mac_1.ifname, 'pon');
		assert.equal(db.network.md_mac_1.macaddr, '02:11:22:33:44:55');
		assert.equal(db.multidial.line1.mac, '02:11:22:33:44:55');
		assert.equal(db.multidial.line1.loid, 'loid-test');
		assert.equal(db.multidial.line1.sn, 'SN12345678');
		st = callRpcd('multidial_status');
		assert.equal(st.lines[0].mac, '02:11:22:33:44:55');
		assert.equal(st.lines[0].loid, 'loid-test');
		assert.equal(st.lines[0].sn, 'SN12345678');
		const badMacIdentity = callRpcd('multidial_apply', payload({
			count: 1, ...line(1, 'u', 'p', 0, 1), line1_mac: 'not-a-mac'
		}), { ZWRT_MULTIDIAL_CAP_MACVLAN: '1' });
		assert.equal(badMacIdentity.ok, false);
		assert.match(badMacIdentity.error, /MAC/);
		callRpcd('multidial_apply', { enabled: 0, mode: 'failover', count: 0, base_ifname: 'pon', ipv6: 1 });

		// 2h. Reload failure is surfaced after saving config, never claims service_reloaded.
		fs.writeFileSync(reloadFail, '1');
		const failedReload = callRpcd('multidial_apply', payload({ count: 1, ...line(1, 'u', 'p', 0, 1) }));
		assert.equal(failedReload.ok, false);
		assert.equal(failedReload.config_saved, true);
		assert.equal(failedReload.service_reloaded, false);
		assert.match(failedReload.error, /重载失败/);
		fs.unlinkSync(reloadFail);
		callRpcd('multidial_apply', { enabled: 0, mode: 'failover', count: 0, base_ifname: 'pon', ipv6: 1 });
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}

async function runFrontendTests() {
	const app = path.join(appDir, 'htdocs/luci-static/resources');
	function makeDomEnv(rpcHandler, notices, confirmAnswer) {
		function E(tag, attr = {}, content = []) {
			const listeners = {};
			const el = {
				tag,
				attr: Object.assign({}, attr),
				style: {},
				className: attr.class || '',
				value: attr.value != null ? String(attr.value) : '',
				checked: attr.checked === true || attr.checked === 'checked',
				disabled: !!attr.disabled,
				placeholder: attr.placeholder || '',
				children: [],
				_text: null,
				get textContent() {
					if (this.children.length)
						return this.children.map(c => (typeof c === 'string' ? c : c.textContent)).join('');
					return this._text != null ? this._text : '';
				},
				set textContent(v) {
					this.children = [];
					this._text = String(v == null ? '' : v);
				},
				setAttribute(k, v) {
					this.attr[k] = String(v);
					if (k === 'class') this.className = String(v);
				},
				getAttribute(k) {
					return Object.prototype.hasOwnProperty.call(this.attr, k) ? this.attr[k] : null;
				},
				appendChild(c) {
					if (c === null || c === undefined || c === false || c === '')
						return;
					if (typeof c === 'string' || typeof c === 'number') {
						this.children.push(String(c));
					} else if (typeof c === 'object') {
						c.parentNode = this;
						this.children.push(c);
					}
				},
				querySelector(sel) {
					if (!sel || sel[0] !== '.')
						return null;
					const cls = sel.slice(1);
					const walk = node => {
						for (const ch of node.children) {
							if (typeof ch !== 'object') continue;
							if (String(ch.className || '').split(/\s+/).includes(cls)) return ch;
							const nested = walk(ch);
							if (nested) return nested;
						}
						return null;
					};
					return walk(this);
				},
				addEventListener(type, fn) {
					listeners[type] = listeners[type] || [];
					listeners[type].push(fn);
				},
				trigger(type) {
					if (this.disabled) return;
					const fns = (listeners[type] || []).slice();
					if (typeof this.attr[type] === 'function') fns.unshift(this.attr[type]);
					for (const fn of fns) fn({ currentTarget: this, target: this });
				},
				click() { this.trigger('click'); }
			};
			[].concat(content).forEach(c => el.appendChild(c));
			return el;
		}
		const allNodes = el => {
			if (!el || typeof el !== 'object') return [];
			const out = [el];
			for (const c of el.children) {
				if (typeof c === 'object') out.push(...allNodes(c));
			}
			return out;
		};
		const asserts = [];
		const head = E('head');
		const env = {
			baseclass: { extend: x => x },
			view: { extend: x => x },
			E,
			dom: {
				content(el, node) {
					el.children = [];
					el._text = null;
					[].concat(node).forEach(c => el.appendChild(c));
				}
			},
			document: {
				hidden: true,
				head,
				createElement: tag => E(tag),
				createElementNS: (_, tag) => E(tag),
				getElementById: id => head.children.find(c => c && c.id === id) || null,
				addEventListener() {}
			},
			window: {
				confirm(msg) {
					asserts.push('CONFIRM:' + msg);
					return confirmAnswer();
				},
				setTimeout: fn => { fn(); return 0; }
			},
			poll: { added: [], add(fn, interval) { env.poll.added.push({ fn, interval }); } },
			L: {
				resource: x => '/luci-static/resources/' + x,
				resolveDefault: (p, fb) => Promise.resolve(p).catch(() => fb)
			},
			rpc: {
				declare(spec) {
					return function() {
						const args = Array.prototype.slice.call(arguments);
						return Promise.resolve(rpcHandler(spec, args));
					};
				}
			},
			fs: { exec: async () => ({ code: 0, stdout: '' }), exec_direct: async () => null },
			ui: {
				addNotification(_, el, type) {
					notices.push([type || 'info', el.textContent]);
				}
			}
		};
		const loadModule = filePath => {
			const code = fs.readFileSync(filePath, 'utf8');
			return Function(...Object.keys(env), code)(...Object.values(env));
		};
		env.api = loadModule(path.join(app, 'zte-pon/api.js'));
		const view = loadModule(viewPath);
		return { view, env, allNodes, asserts };
	}

	const baseStatus = () => ({
		ok: true,
		available: { pppoe: true, vlan: true, mwan3: false, macvlan: false, reload: true },
		config: { enabled: 0, mode: 'failover', count: 0, base_ifname: 'pon', ipv6: 1, wan_disabled: false },
		existing_wan: { present: true, proto: 'pppoe', device: 'pon.41', vlan: '41', username: 'old_user', auto: '1' },
		lines: [],
		summary: { configured: 0, up: 0, total_rx_bytes: 0, total_tx_bytes: 0 }
	});
	const enabledStatus = (mode) => ({
		ok: true,
		available: { pppoe: true, vlan: true, mwan3: false, macvlan: false, reload: true },
		config: { enabled: 1, mode: mode || 'failover', count: 2, base_ifname: 'pon', ipv6: 1, wan_disabled: true },
		existing_wan: { present: true, proto: 'pppoe', device: 'pon.41', vlan: '41', username: 'old_user', auto: '0' },
		lines: [
			{ id: 1, name: '主线路', interface: 'mdial1', device: 'pon.41', l3_device: 'pppoe-mdial1', username: 'user1@isp', password_set: true, vlan: 41, priority: 1, metric: 10, enabled: true, link_up: true, up: true, state: 'up', state_text: '已连接', ipv4: '100.64.0.11', default_route: true, rx_bytes: 1000, tx_bytes: 500 },
			{ id: 2, name: '备用线路', interface: 'mdial2', device: 'pon', l3_device: 'pppoe-mdial2', username: 'user2@isp', password_set: true, vlan: 0, priority: 2, metric: 20, enabled: true, link_up: true, up: true, state: 'up', state_text: '已连接', ipv4: '100.65.0.22', default_route: false, rx_bytes: 2048, tx_bytes: 4096 }
		],
		summary: { configured: 2, up: 2, total_rx_bytes: 3048, total_tx_bytes: 4596 }
	});

	// 3a. Initial disabled page with existing PPPoE WAN import, recommendations and capabilities.
	let statusObj = baseStatus();
	const applyCalls = [];
	let applyResult = null;
	let confirmAnswer = true;
	let notices = [];
	const envPack = makeDomEnv((spec, args) => {
		if (spec.method === 'multidial_status')
			return JSON.parse(JSON.stringify(statusObj));
		if (spec.method === 'multidial_apply') {
			applyCalls.push(args);
			const res = applyResult || { ok: true, config_saved: true, enabled: args[0], mode: args[1], count: args[2] };
			if (res.config_saved && args[0] === 1) {
				const mode = args[1];
				statusObj = enabledStatus(mode);
				statusObj.lines[0].name = args[5] || '宽带 1';
				statusObj.lines[0].username = args[6];
				statusObj.lines[0].device = args[8] && args[8] !== '0' ? 'pon.' + args[8] : 'pon';
				statusObj.lines[0].vlan = Number(args[8]);
				statusObj.lines[1].name = args[10] || '宽带 2';
				statusObj.lines[1].username = args[11];
				statusObj.lines[1].device = args[13] && args[13] !== '0' ? 'pon.' + args[13] : 'pon';
				statusObj.lines[1].vlan = Number(args[13]);
			}
			if (res.config_saved && args[0] === 0) {
				statusObj = Object.assign({}, statusObj, {
					config: Object.assign({}, statusObj.config, { enabled: 0, wan_disabled: false }),
					lines: statusObj.lines.map(l => Object.assign({}, l, { state: 'disabled', state_text: '已停用', up: false, link_up: false, default_route: false, rx_bytes: null, tx_bytes: null })),
					existing_wan: Object.assign({}, statusObj.existing_wan, { auto: '1' }),
					summary: { configured: 2, up: 0, total_rx_bytes: 0, total_tx_bytes: 0 }
				});
			}
			return res;
		}
		return {};
	}, notices, () => confirmAnswer);
	const mv = envPack.view;
	const root = mv.render(await mv.load());
	let r = mv.refs;
	assert.match(root.textContent, /多拨上网/);
	assert.match(root.textContent, /主备容灾（推荐）/);
	assert.match(root.textContent, /并发多拨（进阶）/);
	assert.equal(r.hdrStateBadge.textContent, '多拨未启用');
	assert.match(r.existingWanBar.textContent, /检测到现有单拨 WAN/);
	assert.match(r.existingWanBar.textContent, /账号 old_user/);
	assert.match(r.capNotice.textContent, /未安装 mwan3/);
	assert.match(r.advancedCaps.textContent, /PPPoE 拨号：可用/);
	assert.match(r.advancedCaps.textContent, /802\.1Q VLAN：可用/);
	assert.match(r.advancedCaps.textContent, /mwan3：未安装/);
	assert.equal(mv.formState.count, 2, 'existing PPPoE WAN pre-fills a two-line starting point');
	assert.equal(r.lineRefs[0].username.value, 'old_user');
	assert.equal(r.lineRefs[0].vlan.value, '41');
	assert.equal(r.lineRefs[0].card.style.display, '');
	assert.equal(r.lineRefs[1].card.style.display, '');
	assert.equal(r.lineRefs[2].card.style.display, 'none');
	assert.match(r.lineRefs[0].title.textContent, /线路 1（首选主线路）/);
	assert.match(r.linesWrap.textContent, /尚未配置多拨线路/);
	assert.equal(envPack.env.poll.added.length, 1);
	assert.equal(envPack.env.poll.added[0].interval, 3);

	// Recommended fill preserves user-entered password and resets only recommended fields.
	r.lineRefs[1].password.value = 'keep-me';
	r.lineRefs[1].password.trigger('input');
	const recommendBtn = envPack.allNodes(root).find(n => n.tag === 'button' && n.textContent === '一键填入推荐值');
	assert.ok(recommendBtn);
	mv.formState.mode = 'balanced';
	r.baseInput.value = 'eth0'; r.baseInput.trigger('input');
	r.ipv6Input.checked = false; r.ipv6Input.trigger('change');
	r.lineRefs[1].priority.value = '9'; r.lineRefs[1].priority.trigger('input');
	recommendBtn.click();
	assert.equal(mv.formState.mode, 'failover');
	assert.equal(mv.formState.base_ifname, 'pon');
	assert.equal(mv.formState.ipv6, true);
	assert.equal(mv.formState.lines[1].priority, '2');
	assert.equal(r.lineRefs[1].password.value, 'keep-me', 'recommended fill must not clear typed PPPoE passwords');

	// 3b. Validation prevents bad requests; confirm cancel also blocks apply.
	r.enabledInput.checked = true; r.enabledInput.trigger('change');
	r.lineRefs[0].password.value = 'pw1'; r.lineRefs[0].password.trigger('input');
	// line 2 is empty -> validation warning
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 0);
	assert.equal(notices.at(-1)[0], 'warning');
	assert.match(notices.at(-1)[1], /线路 2：请填写 1 至 64 位/);
	r.countSelect.value = '1'; r.countSelect.trigger('change');
	assert.equal(r.lineRefs[1].card.style.display, 'none');
	confirmAnswer = false;
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 0, 'cancelled confirmation must not call apply');
	assert.equal(envPack.asserts.at(-1).startsWith('CONFIRM:'), true);
	assert.match(envPack.asserts.at(-1), /当前模式：主备容灾（推荐）/);
	assert.match(envPack.asserts.at(-1), /将发生什么：暂时停用现有单拨 WAN/);
	assert.match(envPack.asserts.at(-1), /如何恢复：保存后如拨号失败或想回退，点击“停用多拨”/);
	assert.match(envPack.asserts.at(-1), /原宽带线路 → pon\.41/);

	// 3c. Successful apply sends flat rpcd params, refreshes status and redacts passwords.
	r.countSelect.value = '2'; r.countSelect.trigger('change');
	r.lineRefs[1].username.value = 'user2@isp'; r.lineRefs[1].username.trigger('input');
	r.lineRefs[1].password.value = 'pw2'; r.lineRefs[1].password.trigger('input');
	r.lineRefs[1].vlan.value = '42'; r.lineRefs[1].vlan.trigger('input');
	confirmAnswer = true;
	notices.length = 0;
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 1);
	assert.deepEqual(applyCalls[0], [1, 'failover', 2, 'pon', 1,
		'原宽带线路', 'old_user', 'pw1', '41', '1', '', '', '',
		'', 'user2@isp', 'pw2', '42', '2', '', '', '',
		'', '', '', '0', '3', '', '', '',
		'', '', '', '0', '4', '', '', '']);
	assert.match(notices[0][1], /多拨配置已保存/);
	assert.equal(JSON.stringify(notices).includes('pw1'), false);
	assert.equal(JSON.stringify(notices).includes('pw2'), false);
	assert.equal(r.lineRefs[0].password.value, '');
	assert.equal(r.lineRefs[1].password.value, '');
	assert.match(r.lineRefs[0].password.placeholder, /••••••••/);
	assert.equal(r.hdrStateBadge.textContent, '多拨运行中');
	assert.equal(r.sumOnlineVal.textContent, '2 / 2');
	assert.equal(r.sumExitVal.textContent, '1 条默认出口');
	assert.equal(r.sumExitSub.textContent, '原宽带线路');
	assert.equal(r.sumRxVal.textContent, '2.98 KB');
	assert.equal(r.sumTxVal.textContent, '4.49 KB');
	assert.match(r.linesWrap.textContent, /已连接/);
	assert.match(r.linesWrap.textContent, /100\.64\.0\.11/);
	assert.match(r.linesWrap.textContent, /100\.65\.0\.22/);
	assert.match(r.linesWrap.textContent, /默认出口/);
	assert.match(r.linesWrap.textContent, /优先级 1 · metric 10/);
	assert.match(r.linesWrap.textContent, /优先级 2 · metric 20/);
	assert.match(r.linesWrap.textContent, /pon\.41/);
	assert.match(r.linesWrap.textContent, /VLAN 41/);
	assert.equal(r.stopBtn.disabled, false);
	assert.equal(mv.formState.enabled, true);
	assert.equal(mv.formState.lines[0].password_set, true);
	assert.equal(mv.formState.lines[1].password_set, true);

	// 3d. Traffic rate sampling and balanced-mode status label.
	const realNow = Date.now;
	let fakeNow = 200000;
	Date.now = () => fakeNow;
	envPack.env.document.hidden = false;
	try {
		statusObj = enabledStatus('balanced');
		statusObj.lines[0].rx_bytes = 1001000;
		statusObj.lines[0].tx_bytes = 500500;
		statusObj.summary.total_rx_bytes = 1003048;
		statusObj.summary.total_tx_bytes = 504596;
		await mv.pollStatus();
		fakeNow += 1000;
		statusObj.lines[0].rx_bytes = 2001000;
		statusObj.lines[0].tx_bytes = 1500500;
		await mv.pollStatus();
		assert.equal(Math.round(mv.rates[1].rx), 1000000);
		assert.equal(Math.round(mv.rates[1].tx), 1000000);
		assert.match(r.linesWrap.textContent, /8\.0 Mbps/);
		assert.match(r.linesWrap.textContent, /并发 metric 10/);
	} finally {
		Date.now = realNow;
	}

	// 3e. Disable flow restores WAN and keeps saved lines for re-enable.
	notices.length = 0;
	await mv.applySettings(0);
	assert.equal(applyCalls.length, 2);
	assert.equal(applyCalls[1][0], 0);
	assert.match(envPack.asserts.at(-1), /将发生什么：停用并删除所有多拨线路/);
	assert.match(envPack.asserts.at(-1), /原有单拨 WAN 自动启动会恢复/);
	assert.match(notices[0][1], /多拨已停用/);
	assert.equal(r.hdrStateBadge.textContent, '多拨未启用');
	assert.equal(r.stopBtn.disabled, true);
	assert.match(r.linesWrap.textContent, /已停用/);
	assert.equal(mv.formState.enabled, false);
	assert.equal(mv.formState.count, 2);
	assert.equal(mv.formState.lines[0].username, 'user1@isp');
	assert.equal(mv.formState.lines[0].password_set, true);

	// 3f. Capability degradation and validation warnings (VLAN/pppd).
	notices.length = 0;
	statusObj = baseStatus();
	statusObj.available.vlan = false;
	await mv.refreshStatus(false, true);
	r.enabledInput.checked = true; r.enabledInput.trigger('change');
	r.countSelect.value = '1'; r.countSelect.trigger('change');
	r.lineRefs[0].username.value = 'u@isp'; r.lineRefs[0].username.trigger('input');
	r.lineRefs[0].password.value = 'p'; r.lineRefs[0].password.trigger('input');
	r.lineRefs[0].vlan.value = '41'; r.lineRefs[0].vlan.trigger('input');
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 2, 'VLAN capability missing must block apply before RPC');
	assert.match(notices.at(-1)[1], /当前内核不支持 802\.1Q VLAN/);
	r.lineRefs[0].vlan.value = ''; r.lineRefs[0].vlan.trigger('input');
	statusObj.available.pppoe = false;
	await mv.refreshStatus(false, true);
	assert.match(r.statusBanner.textContent, /系统缺少 PPPoE 拨号组件/);
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 2);
	assert.match(notices.at(-1)[1], /系统缺少 PPPoE 拨号组件/);
	// Backend-rejected apply surfaces error and preserves form.
	statusObj = baseStatus();
	statusObj.available.pppoe = true;
	statusObj.available.vlan = true;
	await mv.refreshStatus(false, true);
	applyResult = { ok: false, config_saved: false, error: '第 1 路缺少 PPPoE 密码' };
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 3);
	assert.match(notices.at(-1)[1], /缺少 PPPoE 密码/);
	assert.equal(r.lineRefs[0].password.value, 'p');
	// Reload failure after save: error shown, status still refreshed from saved config.
	applyResult = { ok: false, config_saved: true, error: '多拨配置已保存，但网络服务重载失败' };
	await mv.applySettings(null);
	assert.equal(applyCalls.length, 4);
	assert.match(notices.at(-1)[1], /重载失败/);
}

async function main() {
	runBackendTests();
	console.log('PASS: multi-dial rpcd generation, validation, capabilities, WAN restoration and status overview');
	await runFrontendTests();
	console.log('PASS: multi-dial LuCI wizard, import/recommended presets, validation, status/rates and disable confirmation');
}

main().catch(err => {
	console.error(err);
	process.exitCode = 1;
});
