'use strict';
'require view';
'require dom';
'require rpc';
'require poll';
'require zte-pon.api as api';

var MAX_LINES = 4;

var callMultidialStatus = rpc.declare({
	object: 'luci.zte-pon',
	method: 'multidial_status',
	expect: { '': {} }
});

var MULTIDIAL_APPLY_PARAMS = [
	'enabled', 'mode', 'count', 'base_ifname', 'ipv6',
	'line1_name', 'line1_username', 'line1_password', 'line1_vlan', 'line1_priority', 'line1_mac', 'line1_loid', 'line1_sn',
	'line2_name', 'line2_username', 'line2_password', 'line2_vlan', 'line2_priority', 'line2_mac', 'line2_loid', 'line2_sn',
	'line3_name', 'line3_username', 'line3_password', 'line3_vlan', 'line3_priority', 'line3_mac', 'line3_loid', 'line3_sn',
	'line4_name', 'line4_username', 'line4_password', 'line4_vlan', 'line4_priority', 'line4_mac', 'line4_loid', 'line4_sn'
];

var callMultidialApply = rpc.declare({
	object: 'luci.zte-pon',
	method: 'multidial_apply',
	params: MULTIDIAL_APPLY_PARAMS,
	expect: { '': {} }
});

var MODE_INFO = {
	failover: {
		title: '主备容灾（推荐）',
		desc: '前面的线路优先，掉线后自动切换到下一条。'
	},
	balanced: {
		title: '并发多拨（进阶）',
		desc: '多条线路同时拨号，按系统默认路由分流。'
	}
};

var SERVICE_TEXT = {
	up: '已连接',
	connecting: '拨号中',
	disabled: '已停用'
};

function defaultLine(i) {
	return { name: '', username: '', password: '', vlan: '', priority: String(i + 1), mac: '', loid: '', sn: '', password_set: false };
}

function emptyState() {
	var lines = [];
	for (var i = 0; i < MAX_LINES; i++)
		lines.push(defaultLine(i));
	return {
		enabled: false,
		mode: 'failover',
		count: 1,
		base_ifname: 'pon',
		ipv6: true,
		lines: lines
	};
}

function normalizeStatus(raw) {
	raw = (raw && typeof raw === 'object') ? raw : {};
	var cfg = (raw.config && typeof raw.config === 'object') ? raw.config : {};
	var av = (raw.available && typeof raw.available === 'object') ? raw.available : {};
	var ew = (raw.existing_wan && typeof raw.existing_wan === 'object') ? raw.existing_wan : {};
	var list = Array.isArray(raw.lines) ? raw.lines : [];
	var lines = [];
	for (var i = 0; i < list.length; i++) {
		var l = list[i] || {};
		lines.push({
			id: Number(l.id) || (i + 1),
			name: l.name ? String(l.name) : ('宽带 ' + (i + 1)),
			interface: l.interface ? String(l.interface) : '',
			l3_device: l.l3_device ? String(l.l3_device) : '',
			device: l.device ? String(l.device) : '',
			username: l.username ? String(l.username) : '',
			password_set: l.password_set === true,
			vlan: l.vlan != null ? Number(l.vlan) : 0,
			priority: l.priority != null ? Number(l.priority) : (i + 1),
			mac: l.mac ? String(l.mac) : '',
			loid: l.loid ? String(l.loid) : '',
			sn: l.sn ? String(l.sn) : '',
			metric: l.metric != null ? Number(l.metric) : 0,
			up: l.up === true,
			link_up: l.link_up === true,
			default_route: l.default_route === true,
			state: typeof l.state === 'string' ? l.state : 'disabled',
			state_text: l.state_text ? String(l.state_text) : '已停用',
			ipv4: l.ipv4 ? String(l.ipv4) : '',
			rx_bytes: (typeof l.rx_bytes === 'number') ? l.rx_bytes : null,
			tx_bytes: (typeof l.tx_bytes === 'number') ? l.tx_bytes : null
		});
	}
	var summary = (raw.summary && typeof raw.summary === 'object') ? raw.summary : {};
	return {
		ok: raw.ok !== false,
		available: {
			pppoe: av.pppoe === true,
			vlan: av.vlan === true,
			mwan3: av.mwan3 === true,
			macvlan: av.macvlan === true,
			reload: av.reload === true
		},
		config: {
			enabled: cfg.enabled === 1 || cfg.enabled === true,
			mode: cfg.mode === 'balanced' ? 'balanced' : 'failover',
			count: Math.max(0, Math.min(MAX_LINES, Number(cfg.count) || 0)),
			base_ifname: cfg.base_ifname ? String(cfg.base_ifname) : 'pon',
			ipv6: !(cfg.ipv6 === 0 || cfg.ipv6 === '0' || cfg.ipv6 === false),
			wan_disabled: cfg.wan_disabled === true
		},
		existing_wan: {
			present: ew.present === true,
			proto: ew.proto ? String(ew.proto) : '',
			device: ew.device ? String(ew.device) : '',
			vlan: ew.vlan ? String(ew.vlan) : '',
			username: ew.username ? String(ew.username) : '',
			auto: ew.auto != null ? String(ew.auto) : ''
		},
		lines: lines,
		summary: {
			configured: Number(summary.configured) || lines.length,
			up: Number(summary.up) || 0,
			total_rx_bytes: (typeof summary.total_rx_bytes === 'number') ? summary.total_rx_bytes : 0,
			total_tx_bytes: (typeof summary.total_tx_bytes === 'number') ? summary.total_tx_bytes : 0
		}
	};
}

function setText(el, txt) {
	var value = (txt === null || txt === undefined || txt === '') ? '-' : String(txt);
	if (el && el.textContent !== value)
		el.textContent = value;
}

function makeBadgeRef(tone, text) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	return E('span', { 'class': cls }, [
		E('span', { 'class': 'zont-dot' }),
		E('span', { 'class': 'zont-pill-txt' }, String(text || '-'))
	]);
}

function setBadge(el, tone, text) {
	if (!el)
		return;
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	if (el.className !== cls)
		el.className = cls;
	var span = el.querySelector ? el.querySelector('.zont-pill-txt') : null;
	if (span)
		setText(span, text);
	else
		setText(el, text);
}

function makeSummaryTile(label) {
	var valEl = E('div', { 'class': 'zont-kpi-val is-md' }, '-');
	var subEl = E('div', { 'class': 'zont-kpi-sub' }, '-');
	return {
		el: E('div', { 'class': 'zont-kpi' }, [
			E('div', { 'class': 'zont-kpi-label' }, label),
			valEl,
			subEl
		]),
		val: valEl,
		sub: subEl
	};
}

function modeTitle(mode) {
	return (MODE_INFO[mode] || MODE_INFO.failover).title;
}

function fmtVlanText(vlan) {
	var n = Number(vlan);
	return (isFinite(n) && n > 0) ? ('VLAN ' + n) : '不使用 VLAN';
}

function validateLine(line, index, state, available) {
	var prefix = '线路 ' + (index + 1) + '：';
	var username = String(line.username || '').trim();
	if (!/^[\x20-\x7e]{1,64}$/.test(username))
		return prefix + '请填写 1 至 64 位可打印 ASCII 字符的 PPPoE 账号。';
	var password = String(line.password || '');
	if (!password && !line.password_set)
		return prefix + '请填写 PPPoE 密码（系统不会显示已保存的密码）。';
	if (password && !/^[\x20-\x7e]{1,64}$/.test(password))
		return prefix + '密码需为 1 至 64 位可打印 ASCII 字符。';
	var vlan = line.vlan === '' || line.vlan == null ? '0' : String(line.vlan).trim();
	if (!/^(0|[1-9][0-9]{0,3})$/.test(vlan) || Number(vlan) > 4094)
		return prefix + 'VLAN 只能填写 0（直连）或 1 至 4094。';
	if (vlan !== '0' && available && available.vlan === false)
		return prefix + '当前内核不支持 802.1Q VLAN，请把 VLAN 留空后重试。';
	var prio = String(line.priority == null ? '' : line.priority).trim();
	if (!/^([1-9]|10)$/.test(prio))
		return prefix + '优先级只能填写 1 至 10（数字越小越优先）。';
	var mac = String(line.mac || '').trim();
	if (mac && !/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(mac))
		return prefix + 'MAC 地址格式应为 aa:bb:cc:dd:ee:ff。';
	if (mac && available && available.macvlan === false)
		return prefix + '当前内核缺少 macvlan，无法为线路创建独立 MAC 接口。';
	var loid = String(line.loid || '').trim();
	if (loid && !/^[\x20-\x7e]{1,64}$/.test(loid))
		return prefix + 'LOID 需为 1 至 64 位可打印 ASCII 字符。';
	var sn = String(line.sn || '').trim();
	if (sn && !/^[\x20-\x7e]{1,64}$/.test(sn))
		return prefix + 'SN 需为 1 至 64 位可打印 ASCII 字符（或 0x 开头的十六进制）。';
	var name = String(line.name || '').trim();
	if (name && name.length > 24)
		return prefix + '线路名称最多 24 个字符（可留空自动命名）。';
	return '';
}

function rateText(bytesPerSec) {
	if (bytesPerSec === null || bytesPerSec === undefined || !isFinite(bytesPerSec) || bytesPerSec < 0)
		return '采样中';
	return api.fmtBps(bytesPerSec * 8);
}

return view.extend({
	status: null,
	formState: null,
	refs: null,
	initialError: '',
	busy: false,
	inFlight: false,
	prevTraffic: null,
	rates: {},
	pollRegistered: false,

	load: function() {
		var self = this;
		api.ensureCss();
		this.initialError = '';
		return callMultidialStatus().then(function(res) {
			return normalizeStatus(res);
		}).catch(function(err) {
			self.initialError = err && err.message ? err.message : String(err);
			return normalizeStatus(null);
		});
	},

	buildFormState: function(status) {
		var st = emptyState();
		st.enabled = status.config.enabled;
		st.mode = status.config.mode;
		st.base_ifname = status.config.base_ifname;
		st.ipv6 = status.config.ipv6;
		var saved = status.lines || [];
		var existing = status.existing_wan || {};
		var count = status.config.count > 0 ? status.config.count : saved.length;
		var prefillFirst = false;
		if (count < 1) {
			count = 1;
			if (existing.present && existing.proto === 'pppoe' && existing.username) {
				count = 2;
				prefillFirst = true;
			}
		}
		st.count = Math.max(1, Math.min(MAX_LINES, count));
		for (var i = 0; i < MAX_LINES; i++) {
			var s = saved[i];
			if (s) {
				st.lines[i] = {
					name: s.name && s.name.indexOf('宽带 ') !== 0 ? s.name : '',
					username: s.username || '',
					password: '',
					vlan: s.vlan > 0 ? String(s.vlan) : '',
					priority: String(s.priority || (i + 1)),
					password_set: s.password_set === true
				};
			} else {
				st.lines[i] = defaultLine(i);
			}
		}
		if (prefillFirst) {
			st.lines[0].name = '原宽带线路';
			st.lines[0].username = existing.username;
			st.lines[0].vlan = existing.vlan || '';
		}
		return st;
	},

	setBusy: function(flag) {
		this.busy = !!flag;
		var r = this.refs;
		if (!r) return;
		var enabled = !!(this.status && this.status.config && this.status.config.enabled);
		if (r.applyBtn) r.applyBtn.disabled = !!flag;
		if (r.stopBtn) r.stopBtn.disabled = !!flag || !enabled;
		if (r.refreshBtn) r.refreshBtn.disabled = !!flag;
	},

	syncModeCards: function() {
		var r = this.refs;
		if (!r || !r.modeCards || !this.formState) return;
		for (var i = 0; i < r.modeCards.length; i++) {
			var card = r.modeCards[i];
			var active = card.mode === this.formState.mode;
			card.el.className = 'zont-mode-card ont_olt_policy_card' + (active ? ' is-active' : '');
			card.el.setAttribute('aria-checked', active ? 'true' : 'false');
		}
	},

	syncControls: function(resetInputs) {
		var r = this.refs;
		var st = this.formState;
		if (!r || !st) return;
		this.syncModeCards();
		if (r.enabledInput) r.enabledInput.checked = !!st.enabled;
		if (r.countSelect) r.countSelect.value = String(st.count);
		if (r.baseInput) r.baseInput.value = st.base_ifname || 'pon';
		if (r.ipv6Input) r.ipv6Input.checked = !!st.ipv6;
		for (var i = 0; i < MAX_LINES; i++) {
			var line = st.lines[i];
			var lr = r.lineRefs[i];
			if (!lr) continue;
			lr.card.style.display = i < st.count ? '' : 'none';
			setText(lr.title, '线路 ' + (i + 1) + (i === 0 && st.mode === 'failover' ? '（首选主线路）' : ''));
			setText(lr.roleHint, st.mode === 'balanced'
				? '并发模式：按系统默认路由分流。'
				: '主备模式：数字越小越优先，掉线自动切换。');
			if (resetInputs) {
				lr.name.value = line.name || '';
				lr.username.value = line.username || '';
				lr.password.value = line.password || '';
				lr.password.placeholder = line.password_set ? '••••••••（已保存，留空保留）' : '请输入宽带密码';
				lr.vlan.value = line.vlan || '';
				lr.priority.value = line.priority || String(i + 1);
				lr.mac.value = line.mac || '';
				lr.loid.value = line.loid || '';
				lr.sn.value = line.sn || '';
			}
		}
	},

	refreshStatus: function(syncForm, silent) {
		var self = this;
		if (this.inFlight) {
			if (!syncForm) return Promise.resolve();
			// An explicit post-apply refresh must not be dropped by a poll that
			// happened to be in flight. Wait for it, then read the new state.
			return (this.inFlightPromise || Promise.resolve()).then(function() {
				return self.refreshStatus(syncForm, silent);
			});
		}
		this.inFlight = true;
		if (!silent) this.setBusy(true);
		var request = callMultidialStatus().then(function(res) {
			self.status = normalizeStatus(res);
			self.initialError = '';
			self.updateTrafficRates(self.status.lines);
			if (syncForm) {
				self.formState = self.buildFormState(self.status);
				self.syncControls(true);
			}
			self.patchDom();
		}).catch(function(err) {
			self.initialError = err && err.message ? err.message : String(err);
			self.patchDom();
			if (!silent)
				api.notify('error', '刷新多拨状态失败：' + self.initialError);
		}).then(function() {
			self.inFlight = false;
			self.inFlightPromise = null;
			if (!silent) self.setBusy(false);
		});
		this.inFlightPromise = request;
		return request;
	},

	pollStatus: function() {
		if (this.inFlight) return Promise.resolve();
		if (typeof document !== 'undefined' && document.hidden) return Promise.resolve();
		return this.refreshStatus(false, true);
	},

	updateTrafficRates: function(lines) {
		var now = Date.now();
		var prev = this.prevTraffic || {};
		var next = {};
		var rates = {};
		for (var i = 0; i < (lines || []).length; i++) {
			var line = lines[i];
			if (!line || !line.l3_device || line.rx_bytes == null || line.tx_bytes == null)
				continue;
			var key = line.l3_device;
			var p = prev[key];
			if (p && now > p.t && line.rx_bytes >= p.rx && line.tx_bytes >= p.tx) {
				rates[line.id] = {
					rx: (line.rx_bytes - p.rx) * 1000 / (now - p.t),
					tx: (line.tx_bytes - p.tx) * 1000 / (now - p.t)
				};
			}
			next[key] = { rx: line.rx_bytes, tx: line.tx_bytes, t: now };
		}
		this.prevTraffic = next;
		this.rates = rates;
	},

	renderLinesTable: function(lines) {
		if (!lines || !lines.length)
			return E('div', { 'class': 'zont-empty' }, '尚未配置多拨线路。');
		var self = this;
		var mode = (this.status && this.status.config) ? this.status.config.mode : 'failover';
		var rows = lines.map(function(line) {
			var tone = line.state === 'up' ? 'ok' : (line.state === 'disabled' ? 'muted' : 'warn');
			var stateText = line.state_text || SERVICE_TEXT[line.state] || '未知';
			var rate = self.rates[line.id];
			var metricText = mode === 'balanced' ? ('并发 metric ' + line.metric) : ('优先级 ' + line.priority + ' · metric ' + line.metric);
			return E('tr', {}, [
				E('td', {}, [
					E('div', { 'style': 'font-weight:600;' }, line.name || ('宽带 ' + line.id)),
					E('div', { 'class': 'zont-mono zont-muted', 'style': 'font-size:11.5px;' }, line.interface || ('mdial' + line.id))
				]),
				E('td', { 'class': 'zont-mono' }, line.username || '-'),
				E('td', {}, [
					E('div', { 'class': 'zont-mono' }, line.device || '-'),
					E('div', { 'class': 'zont-muted', 'style': 'font-size:11.5px;' }, fmtVlanText(line.vlan))
				]),
				E('td', {}, api.badge(tone, stateText, false)),
				E('td', { 'class': 'zont-mono' }, line.ipv4 || (line.state === 'disabled' ? '-' : '等待分配')),
				E('td', {}, [
					E('div', { 'class': 'zont-mono' }, line.priority != null ? metricText : '-'),
					line.default_route ? E('div', { 'style': 'margin-top:4px;' }, api.badge('ok', '默认出口', false)) : ''
				]),
				E('td', { 'class': 'zont-mono' }, [
					E('div', {}, '↓ ' + (rate ? rateText(rate.rx) : '采样中')),
					E('div', {}, '↑ ' + (rate ? rateText(rate.tx) : '采样中'))
				]),
				E('td', { 'class': 'zont-mono' }, [
					E('div', {}, '↓ ' + api.fmtBytes(line.rx_bytes)),
					E('div', {}, '↑ ' + api.fmtBytes(line.tx_bytes))
				])
			]);
		});
		return E('div', { 'class': 'zont-table-wrap' }, [
			E('table', { 'class': 'zont-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, '线路'),
						E('th', {}, 'PPPoE 账号'),
						E('th', {}, '绑定接口 / VLAN'),
						E('th', {}, '状态'),
						E('th', {}, '出口 IP'),
						E('th', {}, '优先级 / 路由'),
						E('th', {}, '实时下行 / 上行'),
						E('th', {}, '累计下行 / 上行')
					])
				]),
				E('tbody', {}, rows)
			])
		]);
	},

	patchDom: function() {
		var r = this.refs;
		if (!r) return;
		var st = this.status || normalizeStatus(null);
		var cfg = st.config;
		var lines = st.lines || [];
		var upCount = 0, exitCount = 0, exitNames = [];
		for (var i = 0; i < lines.length; i++) {
			if (lines[i].up) upCount++;
			if (lines[i].default_route) {
				exitCount++;
				exitNames.push(lines[i].name || ('宽带 ' + lines[i].id));
			}
		}
		if (r.statusBanner) {
			if (this.initialError) {
				r.statusBanner.style.display = '';
				r.statusBanner.className = 'alert-message error';
				setText(r.statusBanner, '多拨状态读取失败：' + this.initialError);
			} else if (!st.available.pppoe) {
				r.statusBanner.style.display = '';
				r.statusBanner.className = 'ont_olt_notice is-err';
				setText(r.statusBanner, '系统缺少 PPPoE 拨号组件（pppd），当前无法启用多拨。');
			} else if (!cfg.enabled) {
				r.statusBanner.style.display = '';
				r.statusBanner.className = 'ont_olt_notice';
				setText(r.statusBanner, '多拨未启用：当前由原有宽带拨号上网。');
			} else if (upCount === 0) {
				r.statusBanner.style.display = '';
				r.statusBanner.className = 'ont_olt_notice is-warn';
				setText(r.statusBanner, '多拨配置已生效，但还没有线路拨通。请检查宽带账号、密码与 VLAN。');
			} else {
				r.statusBanner.style.display = '';
				r.statusBanner.className = 'ont_olt_notice';
				setText(r.statusBanner, '多拨运行中：' + upCount + ' / ' + lines.length + ' 条线路已连接（' + modeTitle(cfg.mode) + '）。');
			}
		}
		if (r.capNotice) {
			var capParts = [];
			if (!st.available.vlan) capParts.push('内核未启用 802.1Q VLAN（只能使用 pon 直连）');
			if (!st.available.mwan3) capParts.push('未安装 mwan3（并发模式按系统默认路由分流）');
			if (st.available.vlan && st.available.mwan3) capParts.push('VLAN 与 mwan3 均已就绪');
			r.capNotice.style.display = capParts.length ? '' : 'none';
			setText(r.capNotice, '能力提示：' + capParts.join('；') + '。');
		}
		setBadge(r.hdrStateBadge, cfg.enabled ? (upCount > 0 ? 'ok' : 'warn') : 'muted',
			cfg.enabled ? (upCount > 0 ? '多拨运行中' : '等待拨号') : '多拨未启用');
		setBadge(r.hdrModeBadge, cfg.enabled ? 'info' : 'muted', modeTitle(cfg.mode));

		setText(r.sumOnlineVal, upCount + ' / ' + lines.length);
		setText(r.sumOnlineSub, cfg.enabled ? ('已启用 · 共 ' + lines.length + ' 路') : '未启用');
		if (cfg.enabled && exitCount > 0) {
			setText(r.sumExitVal, exitCount + ' 条默认出口');
			setText(r.sumExitSub, exitNames.slice(0, 2).join('、') + (exitNames.length > 2 ? ' 等' : ''));
		} else {
			setText(r.sumExitVal, '无');
			setText(r.sumExitSub, cfg.enabled ? '等待线路拨通' : '多拨未启用');
		}
		setText(r.sumRxVal, api.fmtBytes(st.summary.total_rx_bytes));
		setText(r.sumRxSub, '所有已保存线路累计');
		setText(r.sumTxVal, api.fmtBytes(st.summary.total_tx_bytes));
		setText(r.sumTxSub, '所有已保存线路累计');

		if (r.stopBtn) r.stopBtn.disabled = this.busy || !cfg.enabled;
		if (r.applyBtn) r.applyBtn.disabled = this.busy;
		if (r.refreshBtn) r.refreshBtn.disabled = this.busy;
		if (r.applyBtn) setText(r.applyBtn, cfg.enabled ? '保存并更新多拨' : '保存并启用多拨');

		if (r.advancedCaps) {
			setText(r.advancedCaps,
				'PPPoE 拨号：' + (st.available.pppoe ? '可用' : '缺失') +
				' · 802.1Q VLAN：' + (st.available.vlan ? '可用' : '缺失') +
				' · mwan3：' + (st.available.mwan3 ? '已安装' : '未安装') +
				' · macvlan：' + (st.available.macvlan ? '可用' : '未安装（本功能不需要）') +
				' · 服务重载：' + (st.available.reload ? '可用' : '缺失'));
		}
		if (r.existingWanBar) {
			if (st.existing_wan.present) {
				r.existingWanBar.style.display = '';
				setText(r.existingWanBar,
					'检测到现有单拨 WAN：' + (st.existing_wan.proto || '未配置') +
					(st.existing_wan.device ? ' · 绑定 ' + st.existing_wan.device : '') +
					(st.existing_wan.username ? ' · 账号 ' + st.existing_wan.username : '') +
					(cfg.enabled ? '（多拨启用期间已暂停，停用后恢复）' : '') + '。');
			} else {
				r.existingWanBar.style.display = 'none';
			}
		}
		if (r.linesWrap)
			dom.content(r.linesWrap, this.renderLinesTable(lines));
	},

	buildApplyArgs: function(enabledOverride) {
		var st = this.formState;
		var enabled = (typeof enabledOverride === 'number') ? enabledOverride : (st.enabled ? 1 : 0);
		var args = [enabled, st.mode, st.count, st.base_ifname || 'pon', st.ipv6 ? 1 : 0];
		for (var i = 0; i < MAX_LINES; i++) {
			var line = st.lines[i] || defaultLine(i);
			args.push(line.name || '');
			args.push(String(line.username || '').trim());
			args.push(line.password || '');
			args.push(line.vlan === '' || line.vlan == null ? '0' : String(line.vlan).trim());
			args.push(String(line.priority == null ? (i + 1) : line.priority).trim());
			args.push(String(line.mac || '').trim());
			args.push(String(line.loid || '').trim());
			args.push(String(line.sn || '').trim());
		}
		return args;
	},

	applySettings: function(enabledOverride) {
		var self = this;
		var st = this.formState;
		var enabling = (typeof enabledOverride === 'number') ? enabledOverride === 1 : !!st.enabled;
		if (enabling) {
			if (!this.status || !this.status.available.pppoe) {
				api.notify('warning', '系统缺少 PPPoE 拨号组件（pppd），无法启用多拨。');
				return Promise.resolve();
			}
			if (!/^[A-Za-z0-9_.-]{1,15}$/.test(st.base_ifname || 'pon')) {
				api.notify('warning', '承载接口名只能包含字母、数字、_、.、-，且不超过 15 个字符。');
				return Promise.resolve();
			}
			for (var i = 0; i < st.count; i++) {
				var msg = validateLine(st.lines[i], i, st, this.status.available);
				if (msg) {
					api.notify('warning', msg);
					return Promise.resolve();
				}
			}
		}
		var confirmMsg;
		if (enabling) {
			var binds = [];
			for (var j = 0; j < st.count; j++) {
				var line = st.lines[j];
				var vlan = line.vlan === '' || line.vlan == null ? '0' : String(line.vlan).trim();
				binds.push((line.name || ('线路 ' + (j + 1))) + ' → ' + (vlan === '0' ? (st.base_ifname || 'pon') : ((st.base_ifname || 'pon') + '.' + vlan)));
			}
			confirmMsg = '当前模式：' + modeTitle(st.mode) + '\n' +
				'将发生什么：暂时停用现有单拨 WAN，创建 ' + st.count + ' 条 PPPoE 线路并重新加载网络，上网会短暂中断。\n' +
				'线路安排：' + binds.join('；') + '\n' +
				'如何恢复：保存后如拨号失败或想回退，点击“停用多拨”，会删除多拨线路并恢复原有单拨 WAN。\n' +
				'确认保存并应用？';
		} else {
			confirmMsg = '将发生什么：停用并删除所有多拨线路，当前多拨连接会断开。\n' +
				'如何恢复：原有单拨 WAN 自动启动会恢复，配置保留，重新开启时会再次载入。\n确认停用多拨？';
		}
		if (typeof window !== 'undefined' && typeof window.confirm === 'function' && !window.confirm(confirmMsg))
			return Promise.resolve();
		this.setBusy(true);
		var args = this.buildApplyArgs(enabledOverride);
		if (!enabling) {
			args[2] = st.count;
		}
		return callMultidialApply.apply(null, args).then(function(res) {
			if (!res || res.ok !== true) {
				api.notify('error', (res && res.error) ? String(res.error) : '保存多拨配置失败，请刷新状态重试。');
				if (res && res.config_saved)
					return self.refreshStatus(true);
				return;
			}
			api.notify('info', enabling
				? '多拨配置已保存，网络正在重新拨号。'
				: '多拨已停用，原有单拨 WAN 自动启动已恢复。');
			return self.refreshStatus(true);
		}).catch(function(err) {
			api.notify('error', '提交多拨配置失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			self.setBusy(false);
		});
	},

	importExistingWan: function() {
		var st = this.formState;
		var ew = this.status && this.status.existing_wan;
		if (!st || !ew || !ew.present || ew.proto !== 'pppoe' || !ew.username) {
			api.notify('warning', '没有可导入的 PPPoE 单拨 WAN 配置。');
			return;
		}
		if (st.count < 1) st.count = 1;
		st.lines[0].username = ew.username;
		st.lines[0].vlan = ew.vlan || '';
		if (!st.lines[0].name) st.lines[0].name = '原宽带线路';
		st.lines[0].password = '';
		st.lines[0].password_set = false;
		var lr = this.refs && this.refs.lineRefs ? this.refs.lineRefs[0] : null;
		if (lr) {
			lr.name.value = st.lines[0].name;
			lr.username.value = st.lines[0].username;
			lr.vlan.value = st.lines[0].vlan;
			lr.password.value = '';
			lr.password.placeholder = '请输入原宽带密码';
		}
		this.syncControls(false);
		api.notify('info', '已导入现有宽带账号到线路 1，请重新输入宽带密码。');
	},

	fillRecommended: function() {
		var st = this.formState;
		if (!st) return;
		st.mode = 'failover';
		st.base_ifname = 'pon';
		st.ipv6 = true;
		for (var i = 0; i < MAX_LINES; i++)
			st.lines[i].priority = String(i + 1);
		for (var j = 0; j < MAX_LINES; j++) {
			if (this.refs && this.refs.lineRefs && this.refs.lineRefs[j])
				this.refs.lineRefs[j].priority.value = String(j + 1);
		}
		if (this.refs) {
			if (this.refs.baseInput) this.refs.baseInput.value = 'pon';
			if (this.refs.ipv6Input) this.refs.ipv6Input.checked = true;
		}
		this.syncControls(false);
		api.notify('info', '已填入推荐值（主备容灾、按线路顺序设置优先级、仅第一路启用 IPv6），账号、密码与 VLAN 未改动。');
	},

	render: function(initialData) {
		var self = this;
		this.status = normalizeStatus(initialData);
		this.formState = this.buildFormState(this.status);
		this.prevTraffic = null;
		this.rates = {};
		var r = { lineRefs: [], modeCards: [] };
		this.refs = r;

		r.hdrStateBadge = makeBadgeRef('muted', '多拨未启用');
		r.hdrModeBadge = makeBadgeRef('muted', '主备容灾（推荐）');
		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('network', 20) ]),
				E('div', {}, [
					E('h2', { 'class': 'zont-header-title' }, '多拨上网')
				])
			]),
			E('div', { 'class': 'zont-header-right' }, [ r.hdrStateBadge, r.hdrModeBadge ])
		]);
		r.statusBanner = E('div', { 'class': 'ont_olt_notice' }, '');
		r.capNotice = E('div', { 'class': 'zont-context-bar' }, '');

		r.enabledInput = E('input', {
			'type': 'checkbox',
			'id': 'md_enabled',
			'change': function(ev) { self.formState.enabled = !!ev.currentTarget.checked; }
		});
		r.countSelect = E('select', {
			'class': 'ont_olt_select',
			'aria-label': '拨号路数',
			'change': function(ev) {
				self.formState.count = Math.max(1, Math.min(MAX_LINES, Number(ev.currentTarget.value) || 1));
				self.syncControls(false);
			}
		}, [1, 2, 3, 4].map(function(n) {
			return E('option', { 'value': String(n) }, n + ' 路');
		}));
		r.baseInput = E('input', {
			'type': 'text', 'class': 'ont_olt_select', 'maxlength': 15, 'placeholder': 'pon',
			'aria-label': '承载接口',
			'input': function(ev) { self.formState.base_ifname = String(ev.currentTarget.value || '').trim(); }
		});
		r.ipv6Input = E('input', {
			'type': 'checkbox',
			'change': function(ev) { self.formState.ipv6 = !!ev.currentTarget.checked; }
		});
		r.existingWanBar = E('div', { 'class': 'zont-context-bar', 'style': 'display:none;' }, '');
		var importBtn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-neutral',
			'click': function() { self.importExistingWan(); }
		}, '导入现有宽带账号');
		var recommendBtn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-neutral',
			'click': function() { self.fillRecommended(); }
		}, '一键填入推荐值');

		var modeCards = ['failover', 'balanced'].map(function(mode) {
			var info = MODE_INFO[mode];
			var el = E('button', {
				'type': 'button', 'role': 'radio', 'aria-checked': 'false',
				'class': 'zont-mode-card ont_olt_policy_card', 'data-mode': mode,
				'click': function() {
					self.formState.mode = mode;
					self.syncControls(false);
				}
			}, [
				E('div', { 'class': 'zont-mode-title' }, [
					E('span', { 'class': 'ont_olt_policy_head' }, [
						E('span', { 'class': 'ont_olt_radio' }),
						E('span', {}, info.title)
					])
				]),
				E('div', { 'class': 'zont-mode-desc' }, info.desc)
			]);
			r.modeCards.push({ mode: mode, el: el });
			return el;
		});

		var lineEls = [];
		for (var i = 0; i < MAX_LINES; i++) {
			(function(idx) {
				var lr = {};
				lr.title = E('h3', { 'class': 'zont-card-title' }, '线路 ' + (idx + 1));
				lr.name = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 24, 'placeholder': '例如：主线路 / 备用线路（可留空）',
					'aria-label': '线路 ' + (idx + 1) + ' 名称',
					'input': function(ev) { self.formState.lines[idx].name = ev.currentTarget.value; }
				});
				lr.username = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 64, 'autocomplete': 'off', 'spellcheck': 'false',
					'placeholder': '运营商给的宽带账号', 'aria-label': '线路 ' + (idx + 1) + ' PPPoE 账号',
					'input': function(ev) { self.formState.lines[idx].username = ev.currentTarget.value; }
				});
				lr.password = E('input', {
					'type': 'password', 'class': 'ont_olt_select', 'maxlength': 64, 'autocomplete': 'new-password',
					'aria-label': '线路 ' + (idx + 1) + ' PPPoE 密码',
					'input': function(ev) { self.formState.lines[idx].password = ev.currentTarget.value; }
				});
				lr.vlan = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 4, 'inputmode': 'numeric',
					'placeholder': '留空 = 不使用 VLAN（直连 pon）', 'aria-label': '线路 ' + (idx + 1) + ' VLAN',
					'input': function(ev) { self.formState.lines[idx].vlan = ev.currentTarget.value; }
				});
				lr.priority = E('input', {
					'type': 'number', 'class': 'ont_olt_select', 'min': 1, 'max': 10, 'step': 1,
					'aria-label': '线路 ' + (idx + 1) + ' 优先级',
					'input': function(ev) { self.formState.lines[idx].priority = ev.currentTarget.value; }
				});
				lr.mac = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 17, 'autocomplete': 'off', 'spellcheck': 'false',
					'placeholder': 'aa:bb:cc:dd:ee:ff（留空使用承载接口 MAC）', 'aria-label': '线路 ' + (idx + 1) + ' MAC 地址',
					'input': function(ev) { self.formState.lines[idx].mac = ev.currentTarget.value; }
				});
				lr.loid = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 64, 'autocomplete': 'off', 'spellcheck': 'false',
					'placeholder': 'LOID / PPPoE Service-Name（部分局端使用，可留空）', 'aria-label': '线路 ' + (idx + 1) + ' LOID',
					'input': function(ev) { self.formState.lines[idx].loid = ev.currentTarget.value; }
				});
				lr.sn = E('input', {
					'type': 'text', 'class': 'ont_olt_select', 'maxlength': 64, 'autocomplete': 'off', 'spellcheck': 'false',
					'placeholder': 'SN / Host-Uniq（普通文本或 0x 十六进制）', 'aria-label': '线路 ' + (idx + 1) + ' SN',
					'input': function(ev) { self.formState.lines[idx].sn = ev.currentTarget.value; }
				});
				lr.roleHint = E('div', { 'class': 'ont_olt_field_hint' }, '');
				lr.card = E('div', { 'class': 'zont-card', 'style': 'margin-bottom:14px;' }, [
					E('div', { 'class': 'zont-card-head' }, [
						E('div', { 'class': 'zont-card-head-left' }, [ lr.title ]),
						E('div', { 'class': 'zont-card-head-right' }, [
							E('span', { 'class': 'zont-pill is-sm' }, 'PPPoE')
						])
					]),
					lr.roleHint,
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, '线路名称（可选）'), lr.name
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'PPPoE 宽带账号'), lr.username
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'PPPoE 宽带密码'), lr.password
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'VLAN（可选）'), lr.vlan
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, '优先级（1 最高，10 最低）'), lr.priority
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'MAC 地址（可选）'), lr.mac
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'LOID / Service-Name（可选）'), lr.loid
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'SN / Host-Uniq（可选）'), lr.sn
					]),
					E('div', { 'class': 'ont_olt_field_hint' }, '上游身份字段按地区策略使用：MAC 会为该线路创建独立 macvlan 源 MAC；LOID 写入 PPPoE Service-Name；SN 以文本自动转十六进制写入 Host-Uniq。不知道就留空，不影响原账号拨号。')
				]);
				r.lineRefs.push(lr);
				lineEls.push(lr.card);
			})(i);
		}

		r.applyBtn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-apply',
			'click': function() { self.applySettings(null); }
		}, '保存并启用多拨');
		r.stopBtn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-negative',
			'click': function() { self.applySettings(0); }
		}, '停用多拨');
		r.refreshBtn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-neutral',
			'click': function() { self.refreshStatus(false); }
		}, '刷新状态');

		var configCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('sliders', 18),
						E('span', {}, '多拨配置')
					])
				]),
				E('div', { 'class': 'zont-card-head-right' }, [
					E('label', { 'style': 'display:inline-flex; align-items:center; gap:8px; font-weight:600;' }, [
						r.enabledInput, '启用多拨'
					])
				])
			]),
			E('div', { 'class': 'ont_olt_form_row' }, [
				E('div', { 'class': 'ont_olt_field_label' }, '拨号路数'),
				E('div', {}, [
					r.countSelect,
					E('div', { 'class': 'ont_olt_field_hint' }, '同一宽带支持多会话时再增加，最多 4 路。')
				])
			]),
			E('div', { 'class': 'ont_olt_section_label' }, '多拨模式'),
			E('div', { 'class': 'ont_olt_policy_grid', 'role': 'radiogroup', 'aria-label': '多拨模式' }, modeCards),
			E('div', { 'class': 'ont_olt_actions', 'style': 'margin-top:0; padding-top:0; border-top:0; margin-bottom:14px;' }, [
				recommendBtn,
				importBtn
			]),
			r.existingWanBar,
			E('div', { 'class': 'ont_olt_section_label' }, '宽带线路（每条线路单独拨号）'),
			E('div', {}, lineEls),
			E('details', { 'class': 'zont-drawer', 'style': 'margin-bottom:16px;' }, [
				E('summary', {}, [
					E('span', { 'style': 'display:inline-flex; align-items:center; gap:7px;' }, [
						api.svgIcon('sliders', 16),
						E('span', {}, '高级选项')
					])
				]),
				E('div', { 'class': 'zont-drawer-body' }, [
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, '上游承载接口'),
						E('div', {}, [
							r.baseInput,
							E('div', { 'class': 'ont_olt_field_hint' }, '默认 pon（光猫自带上联口）。')
						])
					]),
					E('div', { 'class': 'ont_olt_form_row' }, [
						E('div', { 'class': 'ont_olt_field_label' }, 'IPv6 上网'),
						E('div', {}, [
							E('label', { 'style': 'display:inline-flex; align-items:center; gap:8px;' }, [
								r.ipv6Input, '仅第一条线路协商 IPv6（推荐）'
							]),
							E('div', { 'class': 'ont_olt_field_hint' }, '其余线路只走 IPv4。')
						])
					]),
					r.advancedCaps = E('div', { 'class': 'zont-kv-val zont-mono', 'style': 'white-space:normal; line-height:1.7;' }, '')
				])
			]),
			r.capNotice,
			E('div', { 'class': 'ont_olt_actions' }, [
				r.applyBtn,
				r.stopBtn,
				r.refreshBtn
			])
		]);

		r.sumOnline = makeSummaryTile('在线线路');
		r.sumExit = makeSummaryTile('当前默认出口');
		r.sumRx = makeSummaryTile('累计下行流量');
		r.sumTx = makeSummaryTile('累计上行流量');
		r.sumOnlineVal = r.sumOnline.val; r.sumOnlineSub = r.sumOnline.sub;
		r.sumExitVal = r.sumExit.val; r.sumExitSub = r.sumExit.sub;
		r.sumRxVal = r.sumRx.val; r.sumRxSub = r.sumRx.sub;
		r.sumTxVal = r.sumTx.val; r.sumTxSub = r.sumTx.sub;
		r.linesWrap = E('div', {});

		var statusCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('activity', 18),
						E('span', {}, '拨号状态与出口流量')
					])
				])
			]),
			E('div', { 'class': 'zont-kpi-grid' }, [ r.sumOnline.el, r.sumExit.el, r.sumRx.el, r.sumTx.el ]),
			r.linesWrap
		]);

		this.syncControls(true);
		this.patchDom();

		if (typeof poll !== 'undefined' && poll.add && !this.pollRegistered) {
			this.pollRegistered = true;
			poll.add(function() { return self.pollStatus(); }, 3);
		}

		return E('div', { 'class': 'zont-page' }, [
			headerEl,
			r.statusBanner,
			configCard,
			statusCard
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
