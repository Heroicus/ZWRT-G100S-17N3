'use strict';
'require view';
'require dom';
'require poll';
'require fs';
'require ui';
'require uci';
'require rpc';
'require form';
'require tools.widgets as widgets';

var CSS_ID = 'zont-stylesheet-v10';
var CSS_HREF = L.resource('zte-pon/zte-pon.css') + '?v=10';

function ensureCss() {
	if (typeof document === 'undefined' || document.getElementById(CSS_ID))
		return;
	var link = document.createElement('link');
	link.id = CSS_ID;
	link.rel = 'stylesheet';
	link.href = CSS_HREF;
	document.head.appendChild(link);
}

function cpuSvg(size) {
	var ns = 'http://www.w3.org/2000/svg';
	var px = size || 20;
	var svg = document.createElementNS(ns, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', String(px));
	svg.setAttribute('height', String(px));
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.9');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');
	[
		['rect', { x: 6, y: 6, width: 12, height: 12, rx: 2 }],
		['rect', { x: 9.5, y: 9.5, width: 5, height: 5, rx: 0.8 }],
		['path', { d: 'M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4' }]
	].forEach(function(item) {
		var el = document.createElementNS(ns, item[0]);
		Object.keys(item[1]).forEach(function(k) { el.setAttribute(k, String(item[1][k])); });
		svg.appendChild(el);
	});
	return svg;
}

function badge(tone, text, showDot) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	var children = [];
	if (showDot !== false)
		children.push(E('span', { 'class': 'zont-dot' }));
	children.push(E('span', {}, String(text || '-')));
	return E('span', { 'class': cls }, children);
}

var QUEUE_NAMES = [
	'Q0 · 控制信令与实时通话',
	'Q1 · 游戏对战与实时会议',
	'Q2 · 即时通讯与社交',
	'Q3 · 直播与优先网页',
	'Q4 · 影音流媒体与常规流量',
	'Q5 · 长视频缓冲流',
	'Q6 · 云盘与高速下载',
	'Q7 · BT / P2P 后台让路'
];

var WEIGHT_PRESETS = {
	smart:   '245760 65536 65536 16384 16384 16384 4096 1536',
	esports: '262143 131072 65536 16384 16384 8192 3072 1536',
	stream:  '196608 65536 49152 32768 32768 24576 4096 1536',
	equal:   '16384 16384 16384 16384 16384 16384 16384 16384'
};

// sqm_ctl.c limits a scheduler to 8 nonzero 18-bit weights.
function validWeights(section, value) {
	if (!value) return true;
	var weights = value.trim().split(/[ ,\t]+/);
	return (value.length < 256 && weights.length === 8 && weights.every(function(w) {
		return /^\d+$/.test(w) && Number(w) >= 1 && Number(w) <= 262143;
	})) || '请按 Q0 到 Q7 输入 8 个 1 至 262143 的整数。';
}

function bandwidth(section, value) {
	return !value || value === '0' || (/^\d+$/.test(value) && Number(value) >= 64 && Number(value) <= 10000000)
		|| '带宽应为 0 或 64 至 10000000 kbit/s。';
}

// Normalise obsolete UI aliases for display without rewriting the UCI value on unrelated saves.
function policyChoice(option, choices, fallback) {
	Object.keys(choices).forEach(function(key) { option.value(key, choices[key]); });
	option.default = fallback;
	option.rmempty = false;
	option.cfgvalue = function(sid) {
		var key = String(uci.get('sqm-npu', sid, option.option) || fallback).toLowerCase();
		return Object.prototype.hasOwnProperty.call(choices, key) ? key : fallback;
	};
}

function checkSqm(sqm) {
	var enabled = uci.get('sqm-npu', 'wan', 'enabled') === '1';
	var smart = String(uci.get('sqm-npu', 'wan', 'profile') || '').toLowerCase() !== 'balanced';
	if (!sqm.available || !sqm.config || sqm.experimental_sqm !== (enabled ? 'Y' : 'N') ||
	    sqm.config.enabled !== (enabled && smart ? 1 : 0))
		throw new Error('智能流控启用状态未能确认。');
}

function parseJsonSafe(raw, fallback) {
	if (raw && typeof raw === 'object')
		return raw;
	if (typeof raw !== 'string')
		return fallback;
	var text = raw.trim();
	if (!text)
		return fallback;
	try {
		return JSON.parse(text);
	} catch (e) {
		return fallback;
	}
}

function fmtBytes(b) {
	var n = Number(b) || 0;
	if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
	if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
	if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
	return n + ' B';
}

function notify(type, msg) {
	ui.addNotification(null, E('p', {}, msg), type || 'info');
}

var NPU = '/usr/sbin/zte-npu-status';
var SQM = '/usr/sbin/sqm-npu-ctl';
var commitConfig = rpc.declare({ object: 'uci', method: 'commit', params: ['config'], reject: true });

function runChecked(command, args) {
	return fs.exec(command, args).then(function(result) {
		if (!result || result.code !== 0)
			throw new Error(args[0] + ' 执行失败，请检查权限和系统日志。');
		if (command === NPU && (parseJsonSafe(result.stdout, null) || {}).ok !== true)
			throw new Error(args[0] + ' 未返回成功确认。');
	});
}

function fetchNpuStatus() {
	return fs.exec_direct(NPU, ['status'], 'json').then(function(res) {
		var data = parseJsonSafe(res, null);
		return data && data.offload && data.system ? data : {};
	}).catch(function() { return {}; });
}

function fetchSqmStatus() {
	return fs.exec_direct(SQM, ['status'], 'json').then(function(res) {
		var data = parseJsonSafe(res, null);
		return data && data.available === true && data.config && Array.isArray(data.queues) ? data : {};
	}).catch(function() { return {}; });
}

var WIFI7 = {
	mru: {
		title: 'MRU 多资源单元', path: '/usr/sbin/zte-mru', command: 'set',
		hint: '采用原厂 5 GHz MRU 开关对应的前导码打孔策略。固件确认只表示策略已下发，实际空口分配取决于终端和流量。'
	},
	mlo: {
		title: 'MLO 多链路', path: '/usr/sbin/zte-wifi7', command: 'set-mlo',
		hint: '同一设备的 2.4 GHz 和 5 GHz 热点须已启用 802.11be，名称和口令相同。开启后原位合并为一个双频 MLO 热点，沿用原名称，不新增 SSID。仅使用 WPA3-SAE 并强制启用 PMF，只支持 WPA2 的终端将无法连接。保留原配置，关闭后恢复。'
	}
};

function wifi7Request(key, enabled) {
	var spec = WIFI7[key];
	var args = enabled == null ? ['status'] : [spec.command, enabled ? '1' : '0'];
	return fs.exec(spec.path, args).then(function(result) {
		var data = parseJsonSafe(result && result.stdout, null);
		if (!result || result.code !== 0 || !data || data.ok !== true)
			throw new Error(data && typeof data.error === 'string' && data.error || '助手执行失败或未返回有效状态。');
		// A successful setter only acknowledges the request. Always read status separately.
		if (enabled != null) return;
		var state = data[key];
		if (!state || typeof state.supported !== 'boolean' || typeof state.configured !== 'boolean' ||
		    (state.active !== null && typeof state.active !== 'boolean') ||
		    (key === 'mlo' && typeof state.managed !== 'boolean') ||
		    (key === 'mru' && typeof state.pending !== 'boolean'))
			throw new Error('助手返回的状态不完整。');
		return state;
	}, function() {
		throw new Error('无法连接状态助手，请检查连接和访问权限。');
	});
}

function fetchWifi7() {
	function read(key) {
		return wifi7Request(key).catch(function(err) { return { reason: err.message }; });
	}
	return Promise.all([read('mru'), read('mlo')]).then(function(states) {
		return { mru: states[0], mlo: states[1] };
	});
}

function wifi7Label(key, state) {
	if (typeof state.configured !== 'boolean') return '状态不可用';
	if (key === 'mlo' && state.pending) return '无线重载中';
	var active = state.active === true ? '已启用' : state.active === false ? '未启用' : '未知';
	if (key === 'mlo') {
		if (!state.managed) return state.supported === false ? '无法安全合并' : '本页未启用 MLO';
		active = state.active === true ? '已运行' : state.active === false ? '未运行' : '未知';
		if (Number.isInteger(state.links) && state.links >= 0) active += ' · ' + state.links + ' 条链路';
	}
	if (state.pending) return '当前策略' + active + ' · 配置尚未生效';
	var label = (key === 'mru' ? '当前策略' : 'MLO 接入点') + active;
	if (typeof state.active === 'boolean' && state.active !== state.configured) label += ' · 配置尚未生效';
	return label;
}

function bridgeLabel(off) {
	if (off.zx279201_ready !== true)
		return off.zx279201_ready === false ? 'ZX279201 未就绪' : 'ZX279201 状态不可用';
	function state(link) {
		return link === true ? '已连接' : link === false ? '未连接' : '未知';
	}
	var port = state(off.zx279201_phy_link);
	if (off.zx279201_phy_link && Number.isInteger(off.zx279201_speed_mbps) && off.zx279201_speed_mbps > 0) {
		port = off.zx279201_speed_mbps + ' Mbps';
		if (off.zx279201_duplex === 'full') port += ' 全双工';
		if (off.zx279201_duplex === 'half') port += ' 半双工';
	}
	return 'ZX279201 已就绪 · 10G 主干' + state(off.zx279201_10g_link) +
		(off.zx279201_2500basex_link == null ? '' : ' · 2.5G 内部链路' + state(off.zx279201_2500basex_link)) +
		' · LAN1 ' + port;
}

function wifiLabel(wifi) {
	if (wifi && wifi.mode === 'woe-hw-d16' && wifi.woe_enabled === true) {
		if (wifi.stas === 0) return 'D-16 · 当前没有单链路 WOE 站点';
		if (!Number.isSafeInteger(wifi.stas) || wifi.stas < 0) return 'D-16 · WOE 已启用，站点数未知';
		return 'D-16 · 单链路 WOE 站点 ' + wifi.stas + ' · ZCAM ' + counterText(wifi.zcam);
	}
	if (wifi && wifi.woe_enabled === false) {
		if (wifi.mode === 'idm-direct-d15') return 'D-15 · IDM 直连，WOE 关闭';
		if (wifi.mode === 'linux-sw-only') return '纯软件转发，WOE 关闭';
	}
	return '状态不可用';
}

function radioDetails(band) {
	var states = { ENABLED: '运行中', DISABLED: '已停用', DFS: 'DFS 信道检查中', ACS: '自动选频中',
		HT_SCAN: '扫描中', COUNTRY_UPDATE: '更新区域中', UNINITIALIZED: '未初始化', NO_IR: '禁止发射' };
	function rate(value) {
		return Number.isFinite(value) && value > 0 ? value + ' Mbps' : '未知';
	}
	var channel = Number.isInteger(band.channel) && band.channel > 0 ? band.channel : '未知';
	var width = Number.isInteger(band.width_mhz) && band.width_mhz > 0 ? band.width_mhz + ' MHz' : '未知';
	var status = '主信道 ' + channel + ' · 带宽 ' + width + ' · AP ' + (states[band.ap_state] || '状态未知');
	var stationInfo = '授权站点与 PHY 速率未知';
	if (band.mld === true) {
		stationInfo = 'MLO / MLD 走软件转发，不按单频段统计终端速率';
	} else if (band.mld === false && band.ap_state === 'ENABLED' && Number.isInteger(band.authorized) && band.authorized >= 0) {
		stationInfo = '已授权 ' + band.authorized + ' 台';
		if (band.authorized > 0)
			stationInfo += ' · 上行最高 ' + rate(band.up_mbps) + ' · 下行最高 ' + rate(band.down_mbps);
	}
	return [E('p', {}, status), E('p', {}, stationInfo)];
}

function counterText(value) {
	return Number.isSafeInteger(value) && value >= 0 ? String(value) : '—';
}

return view.extend({
	npuData: null,
	sqmData: null,
	formMap: null,
	pendingSys: null,
	liveContainer: null,
	headerRightEl: null,

	buildHeaderBadges: function() {
		var off = (this.npuData && this.npuData.offload) || {};
		var sys = (this.npuData && this.npuData.system) || {};

		if (typeof off.flow_offloading !== 'boolean' || typeof off.flow_offloading_hw !== 'boolean')
			return [badge('warn', '硬件状态不可用，请检查状态助手及访问权限')];
		var hw = off.flow_offloading && off.flow_offloading_hw;
		var offTone = hw ? (off.ready ? 'ok' : 'warn') : (off.flow_offloading ? 'info' : 'muted');
		var offLabel = hw ? (off.ready ? '硬件卸载已配置 · NPU 就绪' : '硬件卸载已配置 · 就绪状态未确认')
			: (off.flow_offloading ? '软件卸载已配置' : '流卸载关闭');

		var fcTone = off.fullcone_active ? 'ok' : (off.fullcone > 0 ? 'warn' : 'muted');
		var fcLabel = off.fullcone_active === true ? '全锥型 NAT 规则已加载' :
			off.fullcone_active === false ? '未检测到全锥型 NAT 规则' : 'NAT 规则读取失败';

		if (hw && off.ready && off.flowtable_hw === true) {
			offLabel = 'NPU 就绪 · 已加载硬件流表';
		} else if (hw && off.flowtable_hw !== true) {
			offTone = 'warn';
			offLabel += off.flowtable_hw === false ? ' · 流表未开启硬件卸载' : ' · 流表状态未知';
		}
		var ccLabel = off.tcp_cc ? 'TCP ' + String(off.tcp_cc).toUpperCase() : 'TCP 状态未知';
		var cpuMhz = sys.cpu_cur_khz ? (Math.round(sys.cpu_cur_khz / 1000) + ' MHz') : '-';
		if (sys.cpu_gov) cpuMhz = sys.cpu_gov + ' · ' + cpuMhz;
		var cpuTemp = (sys.temp_cpu_c != null) ? (' · ' + Number(sys.temp_cpu_c).toFixed(1) + ' °C') : '';

		return [
			badge(offTone, offLabel),
			badge(fcTone, fcLabel),
			badge('accent', ccLabel, false),
			badge('info', cpuMhz + cpuTemp, false)
		];
	},

	load: function() {
		ensureCss();
		return Promise.all([
			uci.load('sqm-npu'),
			fetchNpuStatus(),
			fetchSqmStatus(),
			fetchWifi7()
		]).then(function(res) {
			if (!uci.get('sqm-npu', 'wan'))
				uci.add('sqm-npu', 'wan', 'wan');
			return {
				npu: res[1] || {},
				sqm: res[2] || {},
				wifi7: res[3]
			};
		});
	},

	canSwitchWifi7: function(key) {
		var state = this.wifi7Data[key] || {};
		if (this.wifi7Busy || this.applying || this.formMap.readonly || !L.hasViewPermission() ||
		    typeof state.configured !== 'boolean') return false;
		if (key === 'mlo') {
			if (state.pending) return false;
			// Older helpers created another SSID. Never send an enable request to one.
			if (state.managed === true) return state.supported === true || state.legacy == null;
			if (state.configured || state.legacy !== false) return false;
		}
		return state.supported === true;
	},

	buildWifi7: function() {
		var self = this;
		var cards = ['mru', 'mlo'].map(function(key) {
			var spec = WIFI7[key], state = self.wifi7Data[key] || {};
			var known = typeof state.configured === 'boolean', on = state.configured === true;
			var available = self.canSwitchWifi7(key);
			var label = known ? (on ? '已保存为开启' : '已保存为关闭') : '配置未知';
			if (key === 'mru' && state.policy === 'default') label = '固件默认';
			if (key === 'mru' && state.policy === 'invalid') label = '配置冲突';
			var legacy = key === 'mlo' && state.legacy !== false;
			var switchText = known ? (on ? '开' : '关') : '—';
			if (key === 'mru' && state.policy === 'default' && !on) switchText = '默认';
			if (key === 'mlo' && state.managed && !on) {
				label = '存在未恢复的配置';
				switchText = '恢复';
			}
			var parts = [
				E('div', { 'class': 'zont-toolbar' }, [
					E('strong', {}, spec.title),
					E('span', { 'class': 'zont-toolbar-spacer' }),
					E('button', {
						'type': 'button', 'role': 'switch', 'aria-checked': String(on),
						'aria-label': spec.title + '，' + label, 'disabled': available ? null : 'disabled',
						'class': 'cbi-button cbi-button-neutral',
						'click': function() { return self.changeWifi7(key); }
					}, [
						E('span', { 'aria-hidden': 'true', 'style': 'display:inline-flex;align-items:center;vertical-align:middle;' +
							'width:2.2rem;height:1.25rem;border-radius:1rem;padding:.16rem;box-sizing:border-box;margin-right:.5rem;' +
							'background:' + (on ? '#266daf' : '#757e88') + ';justify-content:' + (on ? 'flex-end' : 'flex-start') }, [
							E('span', { 'style': 'width:.9rem;height:.9rem;border-radius:50%;background:white' })
						]),
						E('span', {}, switchText)
					])
				]),
				E('p', {}, label + ' · ' + wifi7Label(key, state)),
				E('p', { 'class': 'cbi-section-descr' }, spec.hint)
			];
			if (key === 'mlo' && typeof state.last_error === 'string' && state.last_error)
				parts.push(E('p', { 'class': 'alert-message warning' }, [document.createTextNode(state.last_error)]));
			if (key === 'mlo' && known) {
				if (legacy)
					parts.push(E('p', { 'class': 'alert-message warning' }, state.managed
						? '检测到旧版配置，仅可关闭。' : '请先升级无线助手，当前版本不能原位合并。'));
				else if (state.ssid)
					parts.push(E('p', {}, [document.createTextNode('原热点名称 ' + state.ssid)]));
				if (state.active === true)
					parts.push(E('p', {}, '链路数来自接入点，尚未确认有终端同时接入两条链路。'));
			}
			if (typeof state.reason === 'string' && state.reason)
				parts.push(E('p', {}, [document.createTextNode(state.reason)]));
			else if (state.supported === false)
				parts.push(E('p', {}, '当前设备或无线配置不支持此功能。'));
			return E('div', { 'class': 'zont-fact' }, parts);
		});
		return E('div', { 'class': 'cbi-section' }, [
			E('div', { 'class': 'zont-toolbar' }, [
				E('h3', {}, 'Wi-Fi 7 · 5 GHz'),
				E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-action',
					'disabled': self.wifi7Busy ? 'disabled' : null,
					'click': ui.createHandlerFn(self, 'refreshWifi7') }, '刷新 Wi-Fi 7 状态')
			]),
			E('p', {}, self.wifi7Busy || '两个开关分别确认并提交，无需点击页底「保存并应用」。切换 MLO 会重载无线，建议通过网线操作。'),
			E('div', { 'class': 'zont-facts', 'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,275px),1fr));gap:1rem' }, cards)
		]);
	},

	refreshWifi7: function() {
		var self = this;
		if (self.wifi7Busy) return Promise.resolve();
		var seq = self.wifi7Seq = (self.wifi7Seq || 0) + 1;
		return fetchWifi7().then(function(data) {
			if (seq !== self.wifi7Seq) return;
			self.wifi7Data = data;
			dom.content(self.wifi7Container, self.buildWifi7());
		});
	},

	changeWifi7: function(key) {
		if (!this.canSwitchWifi7(key)) return Promise.resolve();
		var self = this, spec = WIFI7[key], current = self.wifi7Data[key];
		var enable = key === 'mlo' ? !current.managed : !current.configured;
		var impact = key === 'mru' ? '会立即向 5 GHz 固件下发策略，确认后保存，不会自动重启。'
			: (enable ? spec.hint : current.legacy !== false
				? '只移除旧版本创建的额外热点，不改动原有热点。'
				: '将恢复合并前的 2.4 GHz 和 5 GHz 两份热点配置。') +
			  '无线将重载，连接可能短暂中断。建议通过网线操作。';
		if (!window.confirm('确认' + (enable ? '开启' : '关闭') + spec.title + '？' + impact))
			return Promise.resolve();
		self.wifi7Seq = (self.wifi7Seq || 0) + 1;
		self.wifi7Busy = key === 'mlo' ? '正在重载无线并检查接入点状态…' : '正在保存 MRU 配置…';
		dom.content(self.wifi7Container, self.buildWifi7());

		// A radio reload can disconnect the browser. Never replay a write.
		// Allow a complete ACS/DFS cycle on both apply and rollback.
		var deadline = Date.now() + 330000;
		function pollAgain() {
			if (Date.now() >= deadline) throw new Error('无线重载尚未确认，DFS 信道检查可能需要更长时间，请稍后刷新状态。');
			return new Promise(function(resolve) { window.setTimeout(resolve, 2000); }).then(readBack);
		}
		function readBack() {
			return wifi7Request(key).then(function(state) {
				if (key === 'mlo' && state.pending) return pollAgain();
				if (key === 'mlo' && state.last_error) throw new Error(state.last_error);
				if (state.configured !== enable)
					throw new Error('配置回读与请求不符，请刷新后检查。');
				if (key === 'mlo' && enable && state.legacy !== false)
					throw new Error('未能确认原位合并，请检查无线助手版本。');
				if (key === 'mlo' && (state.active !== enable || state.managed !== enable))
					throw new Error('MLO 接入点运行状态尚未确认。');
				return state;
			}, function(err) {
				if (key === 'mlo') return pollAgain();
				throw err;
			});
		}
		return wifi7Request(key, enable).then(readBack).then(function(state) {
			notify('info', spec.title + ' 配置已保存。' + wifi7Label(key, state));
		}).catch(function(err) {
			notify('error', spec.title + ' 操作未确认。' + err.message);
		}).then(function() {
			self.wifi7Busy = '';
			return self.refreshWifi7();
		});
	},

	buildLinkStatus: function() {
		var off = this.npuData.offload || {};
		var count = function(value) { return Number.isInteger(value) && value >= 0 ? String(value) : '未知'; };
		var state = typeof off.conntrack_hw === 'number' && off.conntrack_hw > 0 ?
			'当前有硬件卸载连接' : off.conntrack_hw === 0 ? '当前没有硬件卸载连接' : '连接统计不可用';
		return E('div', {}, [
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'NPU 实时转发'),
				E('p', {}, state + ' · 硬件卸载 ' + count(off.conntrack_hw) + ' · 软件与硬件卸载合计 ' +
					count(off.conntrack_offload) + ' · 跟踪连接 ' + count(off.conntrack_total)),
				E('p', { 'class': 'cbi-section-descr' }, '读取内核连接跟踪表，Wi-Fi 硬件转发单独统计。')
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'LAN1 网口与桥接芯片'),
				E('p', {}, bridgeLabel(this.npuData.offload || {}))
			]),
			this.buildWifiStatus()
		]);
	},

	buildWifiStatus: function() {
		var self = this;
		var wifi = this.npuData.wifi || {};
		var bands = Array.isArray(wifi.bands) ? wifi.bands : [];
		var facts = ['2.4 GHz', '5 GHz'].map(function(name, index) {
			var band = bands[index] || {};
			var state = band.en === true ? '已启用' : band.en === false ? '关闭' : '未知';
			return E('div', { 'class': 'zont-fact' }, [
				E('div', { 'class': 'zont-fact-label' }, name + ' · WOE 引擎' + state),
				E('div', {}, radioDetails(band)),
				E('div', { 'class': 'zont-fact-val' }, '回收批次 ' + counterText(band.batches) +
					' · 硬件完成令牌 ' + counterText(band.hw_free))
			]);
		});
		return E('div', { 'class': 'cbi-section' }, [
			E('div', { 'class': 'zont-toolbar' }, [
				E('h3', {}, 'Wi-Fi 硬件加速'),
				badge(wifiLabel(wifi) === '状态不可用' || (wifi.woe_enabled && !wifi.stas) ? 'warn' : 'info', wifiLabel(wifi)),
				E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(self, 'refreshStatus') }, '刷新状态')
			]),
			E('div', { 'class': 'zont-facts', 'style': 'grid-template-columns:repeat(auto-fit,minmax(210px,1fr))' }, facts),
			E('p', { 'class': 'cbi-section-descr' },
				'上下行分别取普通 AP 已授权终端最近报告的最高 PHY 速率，可能来自不同终端，不代表实收吞吐。WOE 计数按频段累计，不能证明当前终端已收包。MLO / MLD 走软件转发。')
		]);
	},

	refreshStatus: function() {
		var self = this;
		var seq = self.statusSeq = (self.statusSeq || 0) + 1;
		return Promise.all([fetchNpuStatus(), fetchSqmStatus()]).then(function(r) {
			if (seq !== self.statusSeq) return;
			self.npuData = r[0];
			self.sqmData = r[1];
			if (self.hwSummaryEl) self.hwSummaryEl.textContent = self.hwSummaryText();
			if (self.headerRightEl) dom.content(self.headerRightEl, self.buildHeaderBadges());
			if (self.linkContainer) dom.content(self.linkContainer, self.buildLinkStatus());
			if (self.liveContainer) dom.content(self.liveContainer, self.buildLiveStatusNode());
		});
	},

	buildLiveStatusNode: function() {
		var self = this;
		var sqm = this.sqmData || {};
		var queues = Array.isArray(sqm.queues) ? sqm.queues.filter(Boolean) : [];
		var appHits = Array.isArray(sqm.app_hits) ? sqm.app_hits : [];
		var ruleHits = Array.isArray(sqm.rule_hits) ? sqm.rule_hits : [];
		var ar = sqm.autorate || {};
		var cfg = sqm.config || {};

		var qRows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, '优先级队列'),
				E('th', { 'class': 'th' }, 'DWRR 权重（无调度快照时取配置）'),
				E('th', { 'class': 'th' }, '活跃流'),
				E('th', { 'class': 'th' }, '数据包'),
				E('th', { 'class': 'th' }, '累计流量')
			])
		];

		if (queues.length) {
			queues.forEach(function(q) {
				var idx = Number(q.id);
				qRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, QUEUE_NAMES[idx] || ('Q' + idx)),
					E('td', { 'class': 'td left' }, counterText(q.weight)),
					E('td', { 'class': 'td left' }, counterText(q.flows)),
					E('td', { 'class': 'td left' }, counterText(q.pkts)),
					E('td', { 'class': 'td left' }, q.bytes == null ? '—' : fmtBytes(q.bytes))
				]));
			});
		} else {
			qRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'colspan': '5' }, '暂无硬件队列数据（请确认 SQM 已启用）')
			]));
		}

		var appRows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, '识别应用 / 规则'),
				E('th', { 'class': 'th' }, '分配队列'),
				E('th', { 'class': 'th' }, '识别方式'),
				E('th', { 'class': 'th' }, '命中次数')
			])
		];

		appHits.filter(Boolean).slice(0, 15).forEach(function(a) {
			appRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, a.name || '-'),
				E('td', { 'class': 'td left' }, 'Q' + (a.queue !== undefined ? a.queue : '-')),
				E('td', { 'class': 'td left' }, String(a.kind || '-').toUpperCase()),
				E('td', { 'class': 'td left' }, counterText(a.hits))
			]));
		});

		ruleHits.filter(Boolean).forEach(function(r) {
			if (Number(r.pkts || 0) > 0) {
				appRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, r.name || '-'),
					E('td', { 'class': 'td left' }, '策略规则'),
					E('td', { 'class': 'td left' }, 'NFT'),
					E('td', { 'class': 'td left' }, String(r.pkts || 0) + ' 包 (' + fmtBytes(r.bytes || 0) + ')')
				]));
			}
		});

		if (appRows.length === 1) {
			appRows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'colspan': '4' }, sqm.available ? '当前尚未命中 DPI 识别应用。' : '应用识别状态不可用。')
			]));
		}

		var arText = ar.running
			? ('运行中 (' + (ar.state || '-') + ' · ' + (ar.rtt_ms == null ? '—' : ar.rtt_ms) + ' ms)')
			: '待机';

		return E('div', { 'style': 'width:100%;' }, [
			sqm.available ? E('div', { 'class': 'zont-facts', 'style': 'margin-bottom: 14px; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));' }, [
				E('div', { 'class': 'zont-fact' }, [
					E('div', { 'class': 'zont-fact-label' }, '策略代次'),
					E('div', { 'class': 'zont-fact-val zont-mono' }, '#' + (cfg.policy_gen || 0))
				]),
				E('div', { 'class': 'zont-fact' }, [
					E('div', { 'class': 'zont-fact-label' }, 'WAN 出口设备'),
					E('div', { 'class': 'zont-fact-val zont-mono' }, cfg.wan_dev || '-')
				]),
				E('div', { 'class': 'zont-fact' }, [
					E('div', { 'class': 'zont-fact-label' }, '识别规则库'),
					E('div', { 'class': 'zont-fact-val zont-mono' }, '域名 ' + (cfg.domain_rules || 0) + ' / 特征 ' + (cfg.sig_rules || 0))
				]),
				E('div', { 'class': 'zont-fact' }, [
					E('div', { 'class': 'zont-fact-label' }, '动态调速 (Autorate)'),
					E('div', { 'class': 'zont-fact-val' + (ar.running ? ' zont-ok' : ' zont-muted') }, arText)
				])
			]) : E('p', {}, 'SQM 状态不可用，请检查流控服务和访问权限。'),
			E('div', { 'class': 'zont-toolbar' }, [
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(self, 'refreshStatus')
				}, '刷新实时状态'),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'disabled': self.formMap.readonly || null,
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						runChecked(SQM, ['apply']).then(function() {
							return fetchSqmStatus();
						}).then(function(s) {
							self.sqmData = s || {};
							checkSqm(self.sqmData);
							notify('info', '已请求重载并核对流控启用状态。');
							if (self.liveContainer)
								dom.content(self.liveContainer, self.buildLiveStatusNode());
						}).catch(function(err) {
							notify('error', '下发流控规则失败：' + (err && err.message ? err.message : String(err)));
						}).then(function() { b.disabled = false; });
					}
				}, '立即重载流控规则'),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-neutral',
					'disabled': self.formMap.readonly || null,
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						runChecked(SQM, ['flow-limit', 'clear']).then(function() {
							return runChecked(SQM, ['app-limit', 'clear']);
						}).then(function() {
							notify('info', '已清空所有临时单流与单应用限速规则。');
							return fetchSqmStatus();
						}).then(function(s) {
							self.sqmData = s || {};
							if (self.liveContainer)
								dom.content(self.liveContainer, self.buildLiveStatusNode());
						}).catch(function(err) {
							notify('error', '临时限速未全部清空。' + err.message);
						}).then(function() { b.disabled = false; });
					}
				}, '清空临时限速')
			]),
			E('h4', {}, '8 级队列分布'),
			E('table', { 'class': 'table' }, qRows),
			E('h4', { 'style': 'margin-top: 16px;' }, '实时识别应用与策略命中'),
			E('table', { 'class': 'table' }, appRows)
		]);
	},

	render: function(data) {
		var self = this;
		this.npuData = (data && data.npu) || {};
		this.sqmData = (data && data.sqm) || {};
		this.wifi7Data = (data && data.wifi7) || {};
		this.pendingSys = {};
		// Refresh telemetry without changing the baseline of unsaved edits.
		this.formStatus = this.npuData;

		var off = this.npuData.offload || {};
		var sys = this.npuData.system || {};

		var m = new form.Map('sqm-npu', '硬件加速与流控',
			'统一管理 ZX279133 NPU 硬件流卸载、全锥型 NAT、TCP/CPU 性能调优以及 8 级硬件队列智能流控 (SQM)。修改参数后点击底部「保存并应用」生效。');
		this.formMap = m;

		var s = m.section(form.NamedSection, 'wan', 'wan');
		s.anonymous = true;
		s.addremove = false;

		s.tab('accel', '硬件加速与系统');
		s.tab('basic', '智能流控 (SQM)');
		s.tab('autorate', '动态调速 (Autorate)');
		s.tab('advanced', '高级流控参数');
		s.tab('live', '队列与实时状态');

		var o;

		/* =====================================================================
		 * Tab 1: 硬件加速与系统 (NPU Offload / FullCone NAT / TCP CC / CPU)
		 * ===================================================================== */
		o = s.taboption('accel', form.DummyValue, '_hw_summary', '硬件引擎摘要');
		o.rawhtml = false;
		self.hwSummaryText = function() {
			var curOff = (self.npuData && self.npuData.offload) || {};
			if (typeof curOff.flow_offloading !== 'boolean')
				return '状态不可用。请检查助手执行权限和 RPC 权限后重新加载页面。';
			var parts = [];
			var details = [];
			if (curOff.api > 0) details.push('API v' + curOff.api);
			if (curOff.seddr_mb > 0) details.push('SE-DDR ' + curOff.seddr_mb + ' MB');
			parts.push('NPU 卸载：' + (curOff.ready ? '就绪' + (details.length ? ' (' + details.join(', ') + ')' : '')
				: curOff.ready === false ? '未就绪' : '状态不可用'));
			parts.push('全锥型 NAT ' + (curOff.fullcone_active === true ? '规则已加载' :
				curOff.fullcone_active === false ? '未检测到规则' : '状态未知'));
			var currentSys = self.npuData.system || {};
			if (!curOff.tcp_available) parts.push('TCP 算法列表或保存位置不可用');
			if (!currentSys.cpu_configurable) parts.push('CPU 调频配置不可用');
			parts.push(bridgeLabel(curOff));
			return parts.join(' · ');
		};
		o.cfgvalue = self.hwSummaryText;
		o.renderWidget = function() {
			self.hwSummaryEl = E('span', {}, self.hwSummaryText());
			return self.hwSummaryEl;
		};

		if (typeof off.flow_offloading === 'boolean' && typeof off.flow_offloading_hw === 'boolean' && Number.isInteger(off.fullcone)) {
			o = s.taboption('accel', form.Flag, '_npu_offload', '启用 NPU 硬件流量卸载',
				'开启后允许符合条件的连接使用硬件流表。关闭时同时关闭软件流卸载。');
			o.default = '1';
			o.rmempty = false;
			o.cfgvalue = function() {
				var curOff = (self.formStatus && self.formStatus.offload) || {};
				return (curOff.flow_offloading && curOff.flow_offloading_hw) ? '1' : '0';
			};
			o.write = function(sid, value) {
				if (value !== this.cfgvalue(sid)) self.pendingSys.offload = value;
			};
			o.remove = function() {};

			o = s.taboption('accel', form.ListValue, '_npu_fullcone', '全锥型 NAT (FullCone NAT)',
				'开启高性能全锥型 NAT（masquerade fullcone）可提升联机游戏 NAT 类型与 P2P 穿透率，更改后会重载防火墙，现有连接可能受影响。');
			o.value('0', '关闭');
			o.value('2', '高性能全锥型 NAT（推荐）');
			o.default = '2';
			o.rmempty = false;
			o.cfgvalue = function() {
				var curOff = (self.formStatus && self.formStatus.offload) || {};
				return (Number(curOff.fullcone) > 0) ? '2' : '0';
			};
			o.write = function(sid, value) {
				self.pendingSys.fullcone = value === '2' ? '2' : '0';
			};
			o.remove = function() {
				self.pendingSys.fullcone = '0';
			};
		}

		var algorithms = String(off.tcp_available || '').split(/\s+/).filter(Boolean);
		if (off.tcp_cc && algorithms.indexOf(off.tcp_cc) !== -1) {
			o = s.taboption('accel', form.ListValue, '_npu_tcp_cc', 'TCP 拥塞控制算法',
				'只列出内核当前支持的算法。影响光猫本机建立的 TCP 连接。');
			algorithms.forEach(function(cc) { o.value(cc, cc.toUpperCase()); });
			o.rmempty = false;
			o.cfgvalue = function() { return self.formStatus.offload.tcp_cc; };
			o.write = function(sid, value) { self.pendingSys.tcp_cc = value; };
			o.remove = function() {};
		}

		if (sys.cpu_configurable && sys.cpu_gov && sys.cpu_avail_govs) {
			var availGovs = String(sys.cpu_avail_govs || '').trim().split(/\s+/).filter(Boolean);
			var govLabels = {
				schedutil: 'schedutil — 智能按需变频（推荐，低温节能）',
				performance: 'performance — 始终最高主频（高性能）',
				ondemand: 'ondemand — 按负载变频',
				powersave: 'powersave — 最低功耗',
				userspace: 'userspace — 手动频率'
			};
			o = s.taboption('accel', form.ListValue, '_npu_cpu_gov', 'CPU 调频策略',
				'选择框优先显示已保存的策略，当前运行策略和频率见页首。');
			availGovs.forEach(function(g) {
				o.value(g, govLabels[g] || g);
			});
			var curGov = String(sys.cpu_saved_gov || sys.cpu_gov).trim();
			if (curGov && availGovs.indexOf(curGov) === -1)
				o.value(curGov, curGov);
			o.rmempty = false;
			o.cfgvalue = function() {
				var curSys = (self.formStatus && self.formStatus.system) || {};
				return String(curSys.cpu_saved_gov || curSys.cpu_gov).trim();
			};
			o.write = function(sid, value) { self.pendingSys.cpu_gov = value; };
			o.remove = function() {};
		}

		if (sys.cpu_configurable && sys.cpu_gov && sys.cpu_avail_govs && sys.cpu_avail_freqs && sys.cpu_max_khz > 0 && sys.cpu_max_khz <= 1000000 && Number(sys.cpu_saved_max || 0) <= 1000000) {
			var availFreqs = String(sys.cpu_avail_freqs || '').trim().split(/\s+/).filter(Boolean);
			o = s.taboption('accel', form.ListValue, '_npu_cpu_max', 'CPU 最高频率上限',
				'显示保存的频率上限。只修改此项不会改变调频策略。');
			availFreqs.forEach(function(f) {
				if (Number(f) > 1000000 || Number(f) < Number(sys.cpu_min_khz)) return;
				var mhz = Math.round(Number(f) / 1000);
				o.value(f, mhz + ' MHz');
			});
			var curMaxFreq = String(sys.cpu_saved_max || sys.cpu_max_khz);
			if (curMaxFreq && availFreqs.indexOf(curMaxFreq) === -1)
				o.value(curMaxFreq, Math.round(Number(curMaxFreq) / 1000) + ' MHz');
			o.rmempty = false;
			o.cfgvalue = function() {
				var curSys = (self.formStatus && self.formStatus.system) || {};
				return String(curSys.cpu_saved_max || curSys.cpu_max_khz);
			};
			o.write = function(sid, value) { self.pendingSys.cpu_max = value; };
			o.remove = function() {};
		}

		/* =====================================================================
		 * Tab 2: 智能流控 (SQM)
		 * ===================================================================== */
		o = s.taboption('basic', form.Flag, 'enabled', '启用 NPU 硬件智能流控 (SQM)',
			'使用 ZX279133 的八级队列管理带宽和优先级。');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('basic', widgets.DeviceSelect, 'wan_ifname', 'WAN 物理接口',
			'留空自动检测当前宽带 WAN 出口设备（如 pon）。');
		o.noaliases = true;
		o.rmempty = true;

		o = s.taboption('basic', form.Value, 'upload', '上行带宽上限 (kbit/s)',
			'填写实际测速的 90–95%（例如 100M 上行填 95000）；填 0 表示不限制总上行仅按优先级调度。');
		o.validate = bandwidth;
		o.placeholder = '0';

		o = s.taboption('basic', form.Value, 'download', '下行带宽上限 (kbit/s)',
			'填 0 不限制总下行带宽，也无法按带宽比例计算下行共享限额。');
		o.validate = bandwidth;
		o.placeholder = '0';

		o = s.taboption('basic', form.ListValue, 'profile', '队列调度模式',
			'均分模式固定每队列权重为 4096，暂停智能分类、动态调速和行为历史。已保存的自定义权重会保留。');
		policyChoice(o, { smart: '智能调度', balanced: '八队列均分' }, 'smart');

		o = s.taboption('basic', form.Value, 'wan_weights', '智能调度权重',
			'选择场景或输入 Q0 至 Q7 的 8 个整数权重（1–262143），仅智能调度模式生效。');
		o.value(WEIGHT_PRESETS.smart, '智能均衡');
		o.value(WEIGHT_PRESETS.esports, '电竞与通话优先');
		o.value(WEIGHT_PRESETS.stream, '直播与影音优先');
		o.value(WEIGHT_PRESETS.equal, '等权重，保留智能分类');
		o.placeholder = WEIGHT_PRESETS.smart;
		o.validate = validWeights;

		o = s.taboption('basic', form.ListValue, 'ds_bt_mode', '下行 BT / P2P 抑制模式',
			'按比例限速需要设置下行带宽。软件模式会让 BT 下行流量退出硬件卸载。');
		policyChoice(o, {
			auto: '自动（依据前台流量调节）', police: '持续限制 Q7',
			software: 'BT 下行使用软件转发', off: '关闭下行抑制'
		}, 'auto');

		/* =====================================================================
		 * Tab 3: 动态调速 (Autorate)
		 * ===================================================================== */
		o = s.taboption('autorate', form.Flag, 'autorate', '启用负载自适应动态调速 (Autorate)',
			'仅智能调度模式可用，需启用流控且至少一个方向的带宽上限大于 0。');
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('autorate', form.Value, 'autorate_reflectors', '延迟探测目标节点',
			'以空格分隔的稳定公网 DNS/IP 地址。');
		o.placeholder = '223.5.5.5 119.29.29.29 1.1.1.1';

		o = s.taboption('autorate', form.Value, 'autorate_inc_ms', '安全延迟增量上限 (ms)',
			'当延迟增量低于此值时允许逐步恢复/提升速率。');
		o.datatype = 'uinteger';
		o.placeholder = '5';

		o = s.taboption('autorate', form.Value, 'autorate_dec_ms', '拥塞延迟增量阈值 (ms)',
			'当延迟增量超过此值时触发降速缓冲保护。');
		o.datatype = 'uinteger';
		o.placeholder = '12';

		o = s.taboption('autorate', form.Value, 'autorate_min_pct', '最低限速比例 (%)',
			'拥塞降速时允许压低的最低百分比。');
		o.datatype = 'range(10,100)';
		o.placeholder = '35';
		var minPercent = o;

		o = s.taboption('autorate', form.Value, 'autorate_max_pct', '最高限速比例 (%)',
			'网络空闲时允许自动上浮的最高百分比。');
		o.datatype = 'range(10,100)';
		o.placeholder = '100';
		// Legacy builds ship 105; the daemon clamps it to 100. Preserve it until edited.
		o.cfgvalue = function(sid) {
			var value = uci.get('sqm-npu', sid, 'autorate_max_pct');
			return Number(value) > 100 ? '100' : value;
		};
		o.validate = function(sid, value) {
			var minimum = minPercent.formvalue(sid) || 35;
			return !value || Number(value) >= Number(minimum) || '最高比例不得低于最低比例。';
		};

		/* =====================================================================
		 * Tab 4: 高级流控参数 (完整保留全部 sqm-npu 参数)
		 * ===================================================================== */
		o = s.taboption('advanced', form.Flag, 'strict_q0', '启用 Q0 严格优先级 (Strict Priority)',
			'让 Q0 最高优先级队列绝对优先发送；建议配合下方 Q0 带宽上限防止饿死低优先级队列。');
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'q0_cap_percent', 'Q0 队列安全带宽上限 (%)');
		o.datatype = 'range(5,90)';
		o.placeholder = '25';

		o = s.taboption('advanced', form.Value, 'ds_bt_percent', '下行 Q7 (BT/P2P) 共享限额 (%)');
		o.datatype = 'range(5,100)';
		o.placeholder = '65';

		o = s.taboption('advanced', form.Value, 'ds_bulk_percent', '下行 Q6 (云盘/CDN 大流量) 共享限额 (%)');
		o.datatype = 'range(10,100)';
		o.placeholder = '85';

		o = s.taboption('advanced', form.Flag, 'enable_oaf_sigs', '启用 OAF TLS SNI 与 L7 特征库识别');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'enable_custom_oaf', '启用扩展自定义 OAF 规则文件 (/etc/sqm-npu/custom_oaf.cfg)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'enable_dns_sets', '启用 dnsmasq 动态 nftset 加速识别');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'preset_wifi_calling', '优先保障 WiFi Calling (IPSec UDP 500/4500 → Q0)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'preset_cloud_gaming', '优先保障云游戏串流 (Moonlight / Parsec / GeForce NOW → Q1)');
		o.default = '1';

		o = s.taboption('advanced', form.ListValue, 'sensitivity', 'P2P / BT 自动学习敏感度');
		policyChoice(o, { conservative: '低（保守识别）', medium: '中', high: '高' }, 'medium');

		o = s.taboption('advanced', form.Value, 'obs_pkts', '慢路径观测窗口 (数据包数)');
		o.datatype = 'range(3,63)';
		o.placeholder = '12';

		o = s.taboption('advanced', form.Value, 'udp_game_max_pps', 'UDP 游戏流 PPS 判定上限 (包/秒)');
		o.datatype = 'range(0,20000)';
		o.placeholder = '450';

		o = s.taboption('advanced', form.Value, 'ack_demote_ratio', '非对称下行纯 ACK 降级比例');
		o.datatype = 'range(0,500)';
		o.placeholder = '20';

		o = s.taboption('advanced', form.Value, 'elephant_mb', '未分类大象流降级阈值 (MiB)');
		o.datatype = 'range(2,1024)';
		o.placeholder = '24';

		o = s.taboption('advanced', form.Value, 'port_ttl', '已学习 BT 端口记忆时长 (秒)');
		o.datatype = 'range(30,86400)';
		o.placeholder = '300';

		o = s.taboption('advanced', form.Value, 'p2p_ttl', '客户端 P2P 惩罚记忆时长 (秒)');
		o.datatype = 'range(30,86400)';
		o.placeholder = '180';

		o = s.taboption('advanced', form.ListValue, 'trust_dscp', '内网 DSCP 信任策略');
		o.value('0', '忽略内网 DSCP');
		o.value('1', '仅信任白名单设备 DSCP');
		o.value('2', '信任所有内网设备 DSCP');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'wash_dscp_up', 'WAN 上行出口清洗 DSCP (置为 CS0)');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'wash_dscp_down', 'WAN 下行入口清洗 DSCP (置为 CS0)');
		o.default = '0';

		o = s.taboption('advanced', form.DynamicList, 'whitelist_ip', '免限速白名单 IP / CIDR');
		o.datatype = 'ipmask';

		o = s.taboption('advanced', form.Flag, 'history_enabled', '启用低磨损每日行为历史统计');
		o.default = '1';

		o = s.taboption('advanced', form.ListValue, 'history_flush_min', '历史统计落盘周期（保护闪存）');
		o.value('0', '仅跨日或关机时落盘');
		o.value('60', '每 1 小时');
		o.value('180', '每 3 小时');
		o.value('360', '每 6 小时（推荐）');
		o.value('720', '每 12 小时');
		o.default = '360';

		o = s.taboption('advanced', form.Value, 'history_retain_days', '历史统计保留天数');
		o.datatype = 'range(1,365)';
		o.placeholder = '30';

		/* =====================================================================
		 * Tab 5: 队列与实时状态 (纯净原生表格)
		 * ===================================================================== */
		o = s.taboption('live', form.DummyValue, '_live_queues');
		o.render = function() {
			self.liveContainer = E('div', { 'style': 'padding: 1rem 1.25rem;' }, [
				self.buildLiveStatusNode()
			]);
			return self.liveContainer;
		};

		this.linkContainer = E('div', {}, [this.buildLinkStatus()]);
		this.headerRightEl = E('div', { 'class': 'zont-header-right' }, this.buildHeaderBadges());
		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [cpuSvg(20)]),
				E('div', {}, [
					E('div', { 'class': 'zont-kicker' }, 'ZX279133 NPU · HARDWARE OFFLOAD & SQM'),
					E('h2', { 'class': 'zont-header-title' }, '硬件加速与流控'),
					E('div', { 'class': 'zont-header-sub' },
						'统一管理 ZX279133 NPU 硬件流卸载、全锥型 NAT、TCP/CPU 性能调优以及 8 级硬件队列智能流控 (SQM)。')
				])
			]),
			this.headerRightEl
		]);

		return m.render().then(function(mapNode) {
			if (typeof poll !== 'undefined' && poll.add) {
				poll.add(function() {
					if (document.hidden || self.wifi7Busy || self.applying) return;
					return self.refreshStatus();
				}, 5);
			}
			self.wifi7Container = E('div', {}, [self.buildWifi7()]);
			return E('div', { 'class': 'zont-page' }, [
				headerEl,
				self.linkContainer,
				self.wifi7Container,
				mapNode
			]);
		});
	},

	handleSave: function() {
		var self = this;
		this.pendingSys = {};
		return this.formMap.save(function() {
			if (Object.keys(self.pendingSys).length)
				throw new Error('系统设置不能暂存，请点击「保存并应用」。');
		});
	},

	handleSaveApply: function() {
		if (this.applying || this.wifi7Busy) {
			notify('warning', '另一项设置正在应用，请稍后再试。');
			return Promise.resolve();
		}
		var self = this;
		this.pendingSys = {};
		self.applying = true;
		var applied = [];
		var checks = [];
		var changedSqm = false;

		function submit(label, args, matches) {
			return runChecked(NPU, args).then(function() {
				applied.push(label);
				checks.push({ label: label, matches: matches });
			});
		}

		// Commit only this map. A global apply would include unrelated pending changes.
		return this.formMap.save().then(function() {
			return uci.changes();
		}).then(function(changes) {
			var ps = self.pendingSys;
			if (changes && changes.firewall && changes.firewall.length &&
			    (ps.offload !== undefined || ps.fullcone !== undefined))
				throw new Error('防火墙另有待应用的修改，请先应用或撤销后再更改卸载和 NAT。');
			changedSqm = !!(changes && changes['sqm-npu'] && changes['sqm-npu'].length);
			if (changedSqm)
				return commitConfig('sqm-npu').then(function() {
					return runChecked(SQM, ['apply']);
				}).then(function() {
					applied.push('智能流控');
				});
		}).then(function() {
			// The firewall setters share a UCI package and must run serially.
			var ps = self.pendingSys;
			if (ps.offload !== undefined)
				return submit('流卸载', ['set-offload', ps.offload], function(off) {
					return off.flow_offloading === (ps.offload === '1') && off.flow_offloading_hw === (ps.offload === '1') &&
						(ps.offload === '1' ? off.ready === true && off.flowtable_hw === true : off.flowtable_hw === false);
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.fullcone !== undefined)
				return submit('全锥型 NAT', ['set-fullcone', ps.fullcone], function(off) {
					return off.fullcone === Number(ps.fullcone) && off.fullcone_active === (ps.fullcone === '2');
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.tcp_cc !== undefined)
				return submit('TCP 拥塞控制', ['set-tcp-cc', ps.tcp_cc], function(off) {
					return off.tcp_cc === ps.tcp_cc;
				});
		}).then(function() {
			var ps = self.pendingSys;
			if (ps.cpu_gov !== undefined || ps.cpu_max !== undefined) {
				var args = ['set-cpufreq', ps.cpu_gov || '-'];
				if (ps.cpu_max !== undefined) args.push(ps.cpu_max);
				return submit('CPU 调频', args, function(off, sys) {
					return (ps.cpu_gov === undefined || (sys.cpu_gov === ps.cpu_gov && sys.cpu_saved_gov === ps.cpu_gov)) &&
						(ps.cpu_max === undefined || (String(sys.cpu_max_khz) === ps.cpu_max && sys.cpu_saved_max === ps.cpu_max));
				});
			}
		}).then(function() {
			return self.refreshStatus();
		}).then(function() {
			checks.forEach(function(check) {
				if (!check.matches(self.npuData.offload || {}, self.npuData.system || {}))
					throw new Error(check.label + ' 回读与请求不符或状态不可用。');
			});
			if (changedSqm) checkSqm(self.sqmData);
			if (typeof (self.npuData.offload || {}).flow_offloading === 'boolean') self.formStatus = self.npuData;
			return self.formMap.reset();
		}).then(function() {
			notify('info', applied.length ? '已提交并核对运行状态：' + applied.join('、') + '。' : '配置未发生变化。');
		}).catch(function(err) {
			notify('error', '保存或应用未完成，部分设置可能已写入。' + (err.message || String(err)));
			return self.refreshStatus();
		}).then(function() {
			self.applying = false;
			return ui.changes.init();
		});
	}
});
