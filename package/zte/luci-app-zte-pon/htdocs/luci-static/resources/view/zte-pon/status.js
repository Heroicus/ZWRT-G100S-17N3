'use strict';
'require view';
'require poll';
'require zte-pon.api as api';

var SVG_NS = 'http://www.w3.org/2000/svg';

function clamp(n, lo, hi) {
	var v = Number(n);
	if (!isFinite(v)) return lo;
	return v < lo ? lo : (v > hi ? hi : v);
}

function fmtPortRate(p) {
	if (!p || p.up == null) return '未上报';
	if (!api.flagOn(p.up))
		return '未接入';
	var spd = Number(p.speed);
	if (spd >= 10000)
		return (spd / 1000).toFixed(0) + ' Gbps';
	if (spd >= 2500)
		return (spd / 1000).toFixed(1) + ' Gbps';
	if (spd > 0)
		return spd + ' Mbps';
	return '已连接';
}

function runtimeSummary(live, shm) {
	var label = '卸载状态未知', tone = 'muted';
	if (live.flow_offloading === false) {
		label = '流卸载配置关闭';
	} else if (live.flow_offloading === true && live.flow_offloading_hw === false) {
		label = '已配置软件流卸载';
		tone = 'info';
	} else if (live.flow_offloading === true && live.flow_offloading_hw === true) {
		var ready = live.ready === true && live.flowtable_hw === true;
		label = ready ? 'NPU 就绪 · 硬件流表已加载'
			: '已配置硬件卸载 · ' + (live.ready === false ? 'NPU 未就绪' :
				live.flowtable_hw === false ? '硬件流表未加载' : '运行状态未知');
		tone = ready ? 'ok' : 'warn';
	}
	// Never mix counters from different scans. A bounded SHM scan may be incomplete.
	function complete(data) {
		return Number.isInteger(data.conntrack_total) && data.conntrack_total >= 0 &&
			data.conntrack_total < 4294967295 && Number.isInteger(data.conntrack_offload) &&
			data.conntrack_offload >= 0 && data.conntrack_offload <= data.conntrack_total;
	}
	var counts = complete(shm) ? shm : live;
	return {
		label: label, tone: tone,
		nat: live.fullcone_active === true ? '已加载' : live.fullcone_active === false ? '未检测到' : '未知',
		flows: complete(counts) ? api.fmtNum(counts.conntrack_offload) + ' / ' + api.fmtNum(counts.conntrack_total) : '未知'
	};
}

function setText(el, txt) {
	var s = (txt !== null && txt !== undefined && txt !== '') ? String(txt) : '-';
	if (el && el.textContent !== s)
		el.textContent = s;
}

function setBadge(el, tone, text) {
	if (!el) return;
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	if (el.className !== cls)
		el.className = cls;
	var span = el.querySelector('.zont-pill-txt');
	if (span)
		setText(span, text);
}

function makeBadgeRef(tone, text, showDot) {
	var cls = 'zont-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '');
	var children = [];
	if (showDot !== false)
		children.push(E('span', { 'class': 'zont-dot' }));
	children.push(E('span', { 'class': 'zont-pill-txt' }, String(text || '-')));
	return E('span', { 'class': cls }, children);
}

function makeMeterRefs(label) {
	var valEl = E('span', { 'class': 'zont-meter-val' }, '-');
	var fillEl = E('div', { 'class': 'zont-meter-fill', 'style': 'width:0%;' });
	var leftEl = E('span', {}, '');
	var rightEl = E('span', {}, '');
	var root = E('div', { 'class': 'zont-meter-row' }, [
		E('div', { 'class': 'zont-meter-head' }, [
			E('span', { 'class': 'zont-meter-label' }, label),
			valEl
		]),
		E('div', { 'class': 'zont-meter-track' }, [ fillEl ]),
		E('div', { 'class': 'zont-meter-hint' }, [ leftEl, rightEl ])
	]);
	return { root: root, val: valEl, fill: fillEl, left: leftEl, right: rightEl };
}

function patchMeter(ref, valText, pct, tone, leftHint, rightHint) {
	if (!ref) return;
	setText(ref.val, valText);
	var w = clamp(Math.round(pct || 0), 0, 100) + '%';
	if (ref.fill.style.width !== w)
		ref.fill.style.width = w;
	var cls = 'zont-meter-fill' + (tone ? (' is-' + tone) : '');
	if (ref.fill.className !== cls)
		ref.fill.className = cls;
	setText(ref.left, leftHint || '');
	setText(ref.right, rightHint || '');
}

return view.extend({
	state: null,
	refs: null,
	selectedPort: 'pon',
	hoverIdx: null,
	inFlight: false,
	visHandler: null,
	runtimeOffload: null,
	nextRuntimeRead: 0,

	// Read nft rules only while the overview is visible. Compatibility mode
	// already carries the very same helper output, so never start a second copy.
	refreshRuntime: function(snapshot, force) {
		var self = this;
		if (snapshot.engine === 'compat-cli') {
			this.nextRuntimeRead = 0;
			this.runtimeOffload = (snapshot.npu && snapshot.npu.offload) || null;
			return Promise.resolve();
		}
		if (!force && Date.now() < this.nextRuntimeRead) return Promise.resolve();
		this.nextRuntimeRead = Date.now() + 15000;
		return api.execNpuStatus().then(function(data) {
			self.runtimeOffload = data && data.offload || null;
		}).catch(function() { self.runtimeOffload = null; });
	},

	load: function() {
		api.ensureCss();
		return api.pollTelemetry(null, true).catch(function() { return {}; });
	},

	pollOnce: function(forceFull) {
		var self = this;
		if (this.inFlight)
			return Promise.resolve();
		if (!forceFull && typeof document !== 'undefined' && document.hidden) {
			if (this.refs && this.refs.engineTag)
				setText(this.refs.engineTag, '后台休眠 · 已暂停采样');
			return Promise.resolve();
		}
		this.inFlight = true;
		return api.pollTelemetry(this.state, !!forceFull).then(function(next) {
			self.state = next || {};
			return self.refreshRuntime(self.state, forceFull);
		}).then(function() {
			self.patchDom();
		}).catch(function(err) {
			self.state = {};
			self.runtimeOffload = null;
			self.nextRuntimeRead = 0;
			self.patchDom();
			if (self.refs && self.refs.errBanner) {
				self.refs.errBanner.style.display = '';
				setText(self.refs.errBanner, '遥测更新异常：' + (err && err.message ? err.message : String(err)));
			}
		}).then(function() {
			self.inFlight = false;
		});
	},

	getPortSlots: function() {
		var st = this.state || {};
		var drv = st.driver || {};
		var fttr = st.fttr || {};
		var npu = st.npu || {};
		var bridge = npu.offload || {};
		var rawPorts = Array.isArray(npu.ports) ? npu.ports : [];
		var byName = {};
		rawPorts.forEach(function(p) {
			if (p && p.name)
				byName[p.name] = p;
		});

		var ponName = (st.pond && st.pond.pon_netdev) || (st.netdevs && st.netdevs.pon && st.netdevs.pon.name) || 'pon';
		var ponP = byName[ponName] || {};
		var ponUp = api.linkUp(drv, st.pond);
		var fttrPresent = api.flagOn(fttr.present);
		var fttrZx = fttr.zx279201 || {};
		var txKnown = api.flagOn(fttrZx.ready) && fttrZx.tx_disable != null;
		var fttrTxOff = txKnown && api.flagOn(fttrZx.tx_disable);
		var fttrUp = fttrPresent && txKnown && !fttrTxOff && Number(fttr.onu_online) > 0;
		var fttrStatus = api.fttrState(fttr).title;

		var slots = [
			{
				key: 'pon',
				tag: 'OPT-WAN',
				name: drv.mode ? api.modeLabel(drv.mode).split(' ')[0] : 'PON',
				role: '上联主光口',
				isOpt: true,
				is2g5: false,
				up: ponUp,
				standby: false,
				rateText: ponUp ? '已注册' : api.humanState(drv, st.pond).title,
				rx_bps: ponP.rx_bps,
				tx_bps: ponP.tx_bps,
				rx_bytes: ponP.rx_bytes,
				tx_bytes: ponP.tx_bytes,
				detail: '上联主光口 (' + (ponName) + ') · 状态 ' + (drv.onu_state || '-') + ' · I2C BOSA ' + ((st.optical && st.optical.chip) || '-')
			},
			{
				key: 'fttr',
				tag: 'OPT-LAN',
				name: 'FTTR',
				role: '下行从光口 (Mini-OLT)',
				isOpt: true,
				is2g5: false,
				up: fttrUp,
				standby: fttrPresent && fttrTxOff,
				rateText: fttrStatus,
				rx_bps: 0,
				tx_bps: 0,
				rx_bytes: 0,
				tx_bytes: 0,
				detail: fttrPresent
					? ('ZX279201 Mini-OLT + ' + ((fttr.bosa && fttr.bosa.chip) || '模块型号未上报') + ' · 1490nm ' + fttrStatus + ' · 从光猫 ' + (fttr.onu_online || 0) + ' 台')
					: '未收到 FTTR 模块状态'
			}
		];

		['lan1', 'lan2', 'lan3', 'lan4', 'lan5'].forEach(function(lname, idx) {
			var lp = byName[lname] || { name: lname };
			var is25 = (idx === 0);
			var path = 'ZX279133 内置千兆交换';
			if (is25) {
				path = 'ZX279201';
				if (bridge.zx279201_2500basex_link != null)
					path += api.flagOn(bridge.zx279201_2500basex_link) ? ' · 2500BASE-X 已连接' : ' · 2500BASE-X 未连接';
				// Netdev carrier and speed may describe the internal fixed link.
				if ('zx279201_phy_link' in bridge) {
					lp = Object.assign({}, lp, {
						up: bridge.zx279201_phy_link,
						speed: bridge.zx279201_speed_mbps,
						duplex: bridge.zx279201_duplex
					});
				}
			}
			slots.push({
				key: lname,
				tag: is25 ? '2.5GbE' : '1GbE',
				name: lname.toUpperCase(),
				role: is25 ? '2.5G 高速电口 (ZX279201)' : ('千兆交换电口 LAN' + (idx + 1)),
				isOpt: false,
				is2g5: is25,
				up: api.flagOn(lp.up),
				standby: false,
				rateText: fmtPortRate(lp),
				rx_bps: lp.rx_bps,
				tx_bps: lp.tx_bps,
				rx_bytes: lp.rx_bytes,
				tx_bytes: lp.tx_bytes,
				detail: lname.toUpperCase() + ' (' + path + ') · ' +
					(api.flagOn(lp.up) ? (fmtPortRate(lp) + ' ' + (lp.duplex || '')) : fmtPortRate(lp))
			});
		});

		return slots;
	},

	patchSparkline: function(hist) {
		var r = this.refs;
		if (!r || !r.sparkLine) return;
		var pts = Array.isArray(hist) ? hist.filter(function(v) { return isFinite(Number(v)); }) : [];
		if (!pts.length) {
			r.sparkDot.style.display = 'none';
			r.sparkLine.setAttribute('points', '');
			r.sparkArea.setAttribute('d', '');
			setText(r.sparkMeta, '等待光功率采样...');
			return;
		}

		var w = 360, h = 54, padY = 5;
		var minV = Math.min.apply(null, pts);
		var maxV = Math.max.apply(null, pts);
		var span = maxV - minV;
		var lo = span < 0.8 ? (minV - 0.4) : (minV - span * 0.15);
		var hi = span < 0.8 ? (maxV + 0.4) : (maxV + span * 0.15);
		if (hi <= lo) hi = lo + 1;

		var coords = pts.map(function(v, i) {
			var x = pts.length === 1 ? (w / 2) : ((i / (pts.length - 1)) * w);
			var y = padY + (1 - ((v - lo) / (hi - lo))) * (h - padY * 2);
			return [ Number(x.toFixed(1)), Number(clamp(y, 2, h - 2).toFixed(1)) ];
		});

		var poly = coords.map(function(c) { return c[0] + ',' + c[1]; }).join(' ');
		var area = 'M ' + coords[0][0] + ' ' + h + ' L ' +
			coords.map(function(c) { return c[0] + ' ' + c[1]; }).join(' L ') +
			' L ' + coords[coords.length - 1][0] + ' ' + h + ' Z';

		r.sparkLine.setAttribute('points', poly);
		r.sparkArea.setAttribute('d', area);

		if (this.hoverIdx !== null && this.hoverIdx >= 0 && this.hoverIdx < pts.length) {
			var hiIdx = this.hoverIdx;
			var hc = coords[hiIdx];
			r.sparkDot.style.display = '';
			r.sparkDot.setAttribute('cx', String(hc[0]));
			r.sparkDot.setAttribute('cy', String(hc[1]));
			setText(r.sparkMeta, '采样 ' + (hiIdx + 1) + ' / ' + pts.length + '：' + Number(pts[hiIdx]).toFixed(1) + ' dBm');
		} else {
			r.sparkDot.style.display = 'none';
			setText(r.sparkMeta, '最近 ' + pts.length + ' 次采样 · 波动 ' + minV.toFixed(2) + ' ~ ' + maxV.toFixed(2) + ' dBm');
		}
	},

	patchDom: function() {
		var r = this.refs;
		if (!r) return;

		var st = this.state || {};
		var drv = st.driver || {};
		var pond = st.pond || {};
		var opt = st.optical || {};
		var fac = st.factory || {};
		var npu = st.npu || {};
		var off = npu.offload || {};
		var sys = npu.system || {};
		var dp = st.datapath || {};
		var l2br = st.l2br || {};
		var netdevs = st.netdevs || {};

		if (r.errBanner && st.driver)
			r.errBanner.style.display = 'none';

		var hs = api.humanState(drv, pond);
		setText(r.kicker, (fac.model ? String(fac.model).toUpperCase() : 'ZTE ZXEN G100S-17N3') + ' · PRECISION TELEMETRY');
		setBadge(r.hdrStateBadge, hs.tone, hs.title);

		var engLabel = st.engine === 'shm-seqlock-v4'
			? ('SHM 零拷贝' + (st.rpc_us !== undefined ? (' · ' + (Number(st.rpc_us) / 1000).toFixed(2) + 'ms') : '') + (st.sample_interval_ms ? ' · ' + (st.sample_interval_ms / 1000) + 's' : ''))
			: (st.engine ? '兼容采样模式' : '等待遥测');
		setText(r.engineTag, engLabel);

		/* 1. Patch 7-Port Chassis Matrix in-place */
		var slots = this.getPortSlots();
		var selectedObj = slots[0];
		for (var i = 0; i < slots.length; i++) {
			var sl = slots[i];
			var pr = r.ports[i];
			if (!pr) continue;
			if (sl.key === this.selectedPort)
				selectedObj = sl;

			var pCls = 'zont-port' +
				(sl.is2g5 ? ' is-2g5' : '') +
				(sl.up ? ' is-up' : '') +
				(sl.standby ? ' is-standby' : '') +
				(sl.key === this.selectedPort ? ' is-selected' : '');
			if (pr.root.className !== pCls)
				pr.root.className = pCls;
			setText(pr.name, sl.name);
			setText(pr.rate, sl.rateText);
			if (sl.key === 'fttr') {
				setText(pr.rxBps, '1490nm 下行监测');
				setText(pr.txBps, sl.rateText);
			} else {
				setText(pr.rxBps, '↓ ' + (sl.rx_bps != null ? api.fmtBps(sl.rx_bps) : api.fmtBytes(sl.rx_bytes)));
				setText(pr.txBps, '↑ ' + (sl.tx_bps != null ? api.fmtBps(sl.tx_bps) : api.fmtBytes(sl.tx_bytes)));
			}
		}

		setText(r.inspTitle, selectedObj.detail);
		setText(r.inspStats, selectedObj.key === 'fttr'
			? ('校准分区：' + (((st.fttr && st.fttr.bosa && st.fttr.bosa.calib_partition) || '-')) + ' · Phase 1 安全只读遥测')
			: ('实时吞吐 ↓ ' + api.fmtBps(selectedObj.rx_bps) + ' / ↑ ' + api.fmtBps(selectedObj.tx_bps) +
			   ' · 累计 ↓ ' + api.fmtBytes(selectedObj.rx_bytes) + ' / ↑ ' + api.fmtBytes(selectedObj.tx_bytes)));

		var brReady = api.flagOn(off.zx279201_ready);
		var br10g = api.flagOn(off.zx279201_10g_link);
		setBadge(r.bridgeBadge, (brReady && br10g) ? 'ok' : (brReady ? 'warn' : 'muted'),
			brReady ? ('ZX279201 已就绪 · 10G 主干' + (off.zx279201_10g_link == null ? '未上报' : br10g ? '已锁定' : '未锁定'))
				: off.zx279201_ready == null ? 'ZX279201 状态未上报' : 'ZX279201 待检测');

		/* 2. Patch Optical Horizon Card */
		var rxEval = api.evalDdm('rx', opt.rx_power_dbm);
		var txEval = api.evalDdm('tx', opt.tx_power_dbm);
		var biasEval = api.evalDdm('bias', opt.tx_bias_ma);
		var tempEval = api.evalDdm('temp', opt.temp_c);
		var vccEval = api.evalDdm('vcc', opt.vcc_v);

		var auth = api.authStatus(drv, pond);
		var online = api.linkUp(drv, pond);
		var labels = ['等待认证', 'LOID 认证通过', 'LOID 不存在', 'LOID 密码不匹配', 'LOID 冲突'];
		setBadge(r.authBadge, auth === 1 && online ? 'ok' : (auth >= 2 ? 'err' : 'muted'),
			auth === 1 && !online ? '当前链路未注册' : labels[auth] || (api.flagOn(pond.loid_configured) ? '等待认证' : '认证状态未上报'));

		setText(r.statRx, rxEval.valueText);
		r.statRx.className = 'zont-stat-v zont-' + rxEval.tone;
		setText(r.statTx, txEval.valueText);
		setText(r.statOnu, (drv.onu_id != null && drv.onu_id !== '' ? drv.onu_id : '-') + ' / ' + (drv.eqd !== undefined ? drv.eqd : '-'));
		var vlans = Array.isArray(pond.vlan_ids) && pond.vlan_ids.length ? pond.vlan_ids.join(', ') : '-';
		setText(r.statVlan, vlans);

		setText(r.rulerStatus, hs.title + ' · ' + api.modeLabel(drv.mode) + ' · ' + api.oltVendorLabel(pond.olt_vendor_id));
		setText(r.rulerAssess, rxEval.assessment + ' (' + rxEval.valueText + ')');

		r.rulerNeedle.style.display = rxEval.hasVal ? '' : 'none';
		var pct = api.rxScalePct(rxEval.num);
		var barW = r.rulerBar.clientWidth || 0;
		if (barW > 0) {
			var px = ((pct / 100) * barW).toFixed(1);
			r.rulerNeedle.style.left = '0px';
			r.rulerNeedle.style.transform = 'translate3d(' + px + 'px, 0, 0)';
		} else {
			r.rulerNeedle.style.left = pct.toFixed(1) + '%';
			r.rulerNeedle.style.transform = 'translate3d(0, 0, 0)';
		}

		this.patchSparkline(st.rx_history_dbm || []);

		patchMeter(r.mOptTemp, tempEval.valueText + ' · ' + vccEval.valueText, tempEval.pct,
			tempEval.tone === 'muted' ? 'blue' : tempEval.tone,
			'BOSA 温度与供电电压', '偏置电流 ' + biasEval.valueText);

		setText(r.optFootLeft, 'BOSA 芯片：' + (opt.chip || '-') + ' (I2C-' + (opt.i2c_bus !== undefined ? opt.i2c_bus : '-') + ')');
		setText(r.optFootRight, '校准：' + (opt.calib_status || '-') + ' (' + (opt.calib_partition || '-') + ')');

		/* 3. Patch NPU & System Telemetry Card */
		var summary = runtimeSummary(this.runtimeOffload || {}, off);
		setBadge(r.npuBadge, summary.tone, summary.label);
		setText(r.statFc, summary.nat);
		r.statFc.className = 'zont-stat-v ' + (summary.nat === '已加载' ? 'zont-ok' : 'zont-muted');
		setText(r.statCc, String(off.tcp_cc || '-').toUpperCase() + (api.flagOn(off.qos_enabled) ? ' · QoS' : ''));
		setText(r.statFlows, summary.flows);
		setText(r.statUptime, api.fmtUptime(sys.uptime_sec));

		var curMhz = sys.cpu_cur_khz ? Math.round(sys.cpu_cur_khz / 1000) : 0;
		var maxMhz = sys.cpu_max_khz ? Math.round(sys.cpu_max_khz / 1000) : 0;
		var cpuPct = maxMhz > 0 ? Math.round((curMhz / maxMhz) * 100) : 0;
		patchMeter(r.mCpu, curMhz ? (curMhz + ' / ' + (maxMhz || '—') + ' MHz') : '-', cpuPct, 'blue',
			'调频器：' + (sys.cpu_gov || '-') + (sys.load1 ? (' · 负载 ' + sys.load1) : ''),
			'NPU API v' + (off.api || '-') + ' · SE-DDR ' + (off.seddr_mb || '—') + ' MB');

		var memTotMb = sys.mem_total_kb ? Math.round(sys.mem_total_kb / 1024) : 0;
		var memUsedMb = sys.mem_used_kb ? Math.round(sys.mem_used_kb / 1024) : 0;
		var memAvailMb = sys.mem_avail_kb ? Math.round(sys.mem_avail_kb / 1024) : 0;
		var memPct = memTotMb > 0 ? Math.round((memUsedMb / memTotMb) * 100) : 0;
		var zUsedMb = sys.zram_used_kb ? Math.round(sys.zram_used_kb / 1024) : 0;
		var zTotMb = sys.zram_total_kb ? Math.round(sys.zram_total_kb / 1024) : 0;
		patchMeter(r.mMem, memTotMb ? (memUsedMb + ' / ' + memTotMb + ' MB (' + memPct + '%)') : '-',
			memPct, memPct >= 85 ? 'err' : (memPct >= 70 ? 'warn' : 'ok'),
			'可用内存 ' + memAvailMb + ' MB',
			'ZRAM ' + zUsedMb + ' / ' + zTotMb + ' MB');

		var cpuTemp = (sys.temp_cpu_c != null && isFinite(Number(sys.temp_cpu_c))) ? Number(sys.temp_cpu_c) : null;
		var wTemps = [];
		if (sys.temp_wifi24_c != null && isFinite(Number(sys.temp_wifi24_c)))
			wTemps.push('2.4G ' + Number(sys.temp_wifi24_c).toFixed(1) + '°C');
		if (sys.temp_wifi5_c != null && isFinite(Number(sys.temp_wifi5_c)))
			wTemps.push('5G ' + Number(sys.temp_wifi5_c).toFixed(1) + '°C');
		patchMeter(r.mTemp, cpuTemp !== null ? (cpuTemp.toFixed(1) + ' °C') : '-',
			cpuTemp !== null ? Math.round((cpuTemp / 85) * 100) : 0,
			cpuTemp === null ? 'blue' : (cpuTemp >= 75 ? 'err' : (cpuTemp >= 62 ? 'warn' : 'ok')),
			wTemps.length ? ('射频温度：' + wTemps.join(' · ')) : '射频温度未上报',
			'阈值 85 °C');

		/* 4. Patch Collapsible Protocol & D-13 L2 Bridge Drawer */
		var epon = api.isEpon(drv);
		[r.kvOmci, r.kvPloam, r.kvGem].forEach(function(el) {
			el.parentNode.style.display = epon ? 'none' : '';
		});
		r.statOnu.parentNode.style.display = epon ? 'none' : '';
		var fecKnown = epon && api.flagOn(drv.present) &&
			typeof drv.fec_rx_en === 'boolean' && typeof drv.fec_tx_en === 'boolean';
		setText(r.kvFec, fecKnown ? ('接收 ' + (drv.fec_rx_en ? '开启' : '关闭') +
			' / 发送 ' + (drv.fec_tx_en ? '开启' : '关闭')) : '未上报');
		var locks = [];
		if (api.flagOn(drv.pll_locked)) locks.push('PLL');
		if (api.flagOn(drv.cdr_locked)) locks.push('CDR');
		if (api.flagOn(drv.ds_synced)) locks.push('SYNC');
		if (api.flagOn(drv.omci_mic_verified)) locks.push('MIC');

		setText(r.drawerSummaryMeta,
			epon ? 'EPON · OAM' : api.fmtNum(dp.count) + ' 条业务流 · OMCI 收 ' + api.fmtNum(drv.omci_rx_cnt || 0) +
			' / 发 ' + api.fmtNum(drv.omci_tx_cnt || 0) +
			(api.flagOn(l2br.ppu_armed) ? (' · L2BR 硬件桥接已激活 (' + (l2br.fdb_hw_programmed || 0) + ' FDB)') : ''));

		setText(r.kvLocks, api.flagOn(drv.rx_los) ? 'LOS=1 无光告警' : (locks.join(' / ') || '未检测到锁定'));
		setText(r.kvSn, (drv.sn || fac.sn || '-') + (drv.loid ? (' · LOID ' + drv.loid) : ''));
		setText(r.kvOmci, 'RX ' + api.fmtNum(drv.omci_rx_cnt || 0) + ' / TX ' + api.fmtNum(drv.omci_tx_cnt || 0) + ' · 解析错误 ' + api.fmtNum(pond.parse_errors || 0));
		setText(r.kvPloam, 'RX ' + api.fmtNum(drv.ploam_rx_cnt || 0) + ' / TX ' + api.fmtNum(drv.ploam_tx_cnt || 0) + ' · O5 恢复 ' + api.fmtNum(drv.o5_stall_recoveries || 0));
		setText(r.kvGem, 'Alloc-ID ' + (pond.active_alloc_id || '-') + ' / GEM-ID ' + (pond.active_gem_id || '-') + ' · MIB ' + api.fmtNum(pond.mib_count || 0) + ' 项');
		var subifs = (netdevs.vlans && netdevs.vlans.length)
			? netdevs.vlans.map(function(v) { return v.name + (api.flagOn(v.carrier) ? '(UP)' : '(DOWN)'); }).join(', ')
			: ((netdevs.pon && netdevs.pon.name) || 'pon');
		setText(r.kvSubifs, subifs);
		var l2Slots = Array.isArray(l2br.slots) ? l2br.slots : [];
		setText(r.kvL2br, api.flagOn(l2br.ppu_armed)
			? ('已启用 · 硬件 FDB ' + (l2br.fdb_hw_programmed || 0) + ' 条 · ' +
			   l2Slots.map(function(s) { return (s.bridge || 'br') + '(' + (s.pon_ifname || '-') + ' GEM ' + (s.gem_id || '-') + ')'; }).join(', '))
			: '未激活（当前为三层路由 WAN 或等待网桥绑定）');
		setText(r.kvDaemon, pond.version ? ('zte-pond v' + pond.version + ' (' + String(pond.protocol || 'omci').toUpperCase() + ' · ' + (pond.backend_state || '-') + ')') : '-');
	},

	render: function(initialData) {
		var self = this;
		this.state = initialData || {};

		var r = { ports: [] };
		this.refs = r;

		r.kicker = E('div', { 'class': 'zont-kicker' }, 'ZTE ZXEN G100S-17N3 · PRECISION TELEMETRY');
		r.engineTag = E('span', { 'class': 'zont-pill zont-mono' }, 'SHM 零拷贝 · 2s');
		r.hdrStateBadge = makeBadgeRef('muted', '读取中...');
		r.errBanner = E('div', { 'class': 'alert-message error', 'style': 'display:none;' }, '');

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('fiber', 19) ]),
				E('div', {}, [
					r.kicker,
					E('h2', { 'class': 'zont-header-title' }, '光猫概览'),
					E('div', { 'class': 'zont-header-sub' },
						'双光口与 2.5G 端口矩阵 · 光功率参考标尺 · NPU 硬件流卸载实时遥测')
				])
			]),
			E('div', { 'class': 'zont-header-right' }, [
				r.engineTag,
				r.hdrStateBadge,
				api.pillCta('光猫配置', L.url('admin', 'ont', 'config')),
				api.pillCta('硬件加速', L.url('admin', 'ont', 'npu'), 'dark')
			])
		]);

		/* 1:1 7-Port Chassis Card */
		r.bridgeBadge = makeBadgeRef('muted', 'ZX279201 检测中');
		var portDefs = [
			{ key: 'pon', tag: 'OPT-WAN', name: 'PON', isOpt: true, is2g5: false },
			{ key: 'fttr', tag: 'OPT-LAN', name: 'FTTR', isOpt: true, is2g5: false },
			{ key: 'lan1', tag: '2.5GbE', name: 'LAN1', isOpt: false, is2g5: true },
			{ key: 'lan2', tag: '1GbE', name: 'LAN2', isOpt: false, is2g5: false },
			{ key: 'lan3', tag: '1GbE', name: 'LAN3', isOpt: false, is2g5: false },
			{ key: 'lan4', tag: '1GbE', name: 'LAN4', isOpt: false, is2g5: false },
			{ key: 'lan5', tag: '1GbE', name: 'LAN5', isOpt: false, is2g5: false }
		];

		var portEls = portDefs.map(function(pd) {
			var nameEl = E('div', { 'class': 'zont-port-name' }, pd.name);
			var rateEl = E('div', { 'class': 'zont-port-rate' }, '-');
			var rxEl = E('div', {}, '↓ 0 bps');
			var txEl = E('div', {}, '↑ 0 bps');
			var tile = E('div', {
				'class': 'zont-port' + (pd.is2g5 ? ' is-2g5' : ''),
				'click': function() {
					self.selectedPort = pd.key;
					self.patchDom();
				}
			}, [
				E('div', { 'class': 'zont-port-top' }, [
					E('span', { 'class': 'zont-port-tag' }, pd.tag),
					E('span', { 'class': 'zont-port-led' })
				]),
				E('div', { 'class': 'zont-port-socket' }, [
					api.svgIcon(pd.isOpt ? 'port-opt' : 'port-eth', 18)
				]),
				nameEl,
				rateEl,
				E('div', { 'class': 'zont-port-bps' }, [ rxEl, txEl ])
			]);
			r.ports.push({ root: tile, name: nameEl, rate: rateEl, rxBps: rxEl, txBps: txEl });
			return tile;
		});

		r.inspTitle = E('span', { 'style': 'font-weight:600;' }, '-');
		r.inspStats = E('span', { 'class': 'zont-mono zont-muted' }, '-');

		var chassisCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'CHASSIS PORT MATRIX · G100S-17N3'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('network', 16),
						E('span', {}, '机身物理接口与实时吞吐（点击端口查看链路详情）')
					])
				]),
				r.bridgeBadge
			]),
			E('div', { 'class': 'zont-chassis' }, portEls),
			E('div', { 'class': 'zont-port-inspector' }, [ r.inspTitle, r.inspStats ])
		]);

		/* Optical Horizon & 60s Sparkline Card */
		r.authBadge = makeBadgeRef('muted', '等待认证');
		r.statRx = E('div', { 'class': 'zont-stat-v' }, '-- dBm');
		r.statTx = E('div', { 'class': 'zont-stat-v' }, '-- dBm');
		r.statOnu = E('div', { 'class': 'zont-stat-v' }, '- / -');
		r.statVlan = E('div', { 'class': 'zont-stat-v' }, '-');

		r.rulerStatus = E('span', { 'style': 'font-weight:600;' }, '-');
		r.rulerAssess = E('span', { 'class': 'zont-mono zont-muted' }, '-');
		r.rulerNeedle = E('div', { 'class': 'zont-ruler-needle' });
		r.rulerBar = E('div', { 'class': 'zont-ruler-bar' }, [ r.rulerNeedle ]);

		r.sparkMeta = E('span', { 'class': 'zont-mono' }, '最近 60 次采样');
		var svg = document.createElementNS(SVG_NS, 'svg');
		svg.setAttribute('viewBox', '0 0 360 56');
		svg.setAttribute('preserveAspectRatio', 'none');
		svg.setAttribute('class', 'zont-spark-svg');

		r.sparkArea = document.createElementNS(SVG_NS, 'path');
		r.sparkArea.setAttribute('fill', 'rgba(16, 185, 129, 0.10)');
		r.sparkLine = document.createElementNS(SVG_NS, 'polyline');
		r.sparkLine.setAttribute('fill', 'none');
		r.sparkLine.setAttribute('stroke', '#10b981');
		r.sparkLine.setAttribute('stroke-width', '1.8');
		r.sparkLine.setAttribute('stroke-linejoin', 'round');
		r.sparkLine.setAttribute('stroke-linecap', 'round');
		r.sparkDot = document.createElementNS(SVG_NS, 'circle');
		r.sparkDot.setAttribute('r', '3.2');
		r.sparkDot.setAttribute('fill', '#111827');
		r.sparkDot.style.display = 'none';

		svg.appendChild(r.sparkArea);
		svg.appendChild(r.sparkLine);
		svg.appendChild(r.sparkDot);

		svg.addEventListener('mousemove', function(ev) {
			var hist = (self.state && self.state.rx_history_dbm) || [];
			if (!hist.length) return;
			var rect = svg.getBoundingClientRect();
			if (!rect.width) return;
			var ratio = clamp((ev.clientX - rect.left) / rect.width, 0, 1);
			self.hoverIdx = Math.round(ratio * (hist.length - 1));
			self.patchSparkline(hist);
		});
		svg.addEventListener('mouseleave', function() {
			self.hoverIdx = null;
			self.patchSparkline((self.state && self.state.rx_history_dbm) || []);
		});

		r.mOptTemp = makeMeterRefs('BOSA 温度与模块供电');
		r.optFootLeft = E('span', { 'class': 'zont-mono' }, '-');
		r.optFootRight = E('span', { 'class': 'zont-mono' }, '-');

		var opticalCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'OPTICAL POWER'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('laser', 16),
						E('span', {}, '光路物理标尺与 60 点收光趋势')
					])
				]),
				r.authBadge
			]),
			E('div', { 'class': 'zont-opt-hero' }, [
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'RX 接收光功率'), r.statRx ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'TX 发射光功率'), r.statTx ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, 'ONU-ID / EqD'), r.statOnu ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '业务 VLAN'), r.statVlan ])
			]),
			E('div', { 'class': 'zont-ruler-wrap' }, [
				E('div', { 'class': 'zont-ruler-head' }, [ r.rulerStatus, r.rulerAssess ]),
				r.rulerBar,
				E('div', { 'class': 'zont-ruler-ticks' }, [
					E('span', {}, '-32'),
					E('span', {}, '-28'),
					E('span', {}, '-18'),
					E('span', {}, '-8'),
					E('span', {}, '-5 dBm')
				])
			]),
			E('div', { 'class': 'zont-spark-box', 'style': 'margin-bottom: 12px;' }, [
				E('div', { 'class': 'zont-spark-head' }, [
					E('span', {}, 'RX 接收光功率连续采样曲线（悬停查看精确点）'),
					r.sparkMeta
				]),
				svg
			]),
			r.mOptTemp.root,
			E('div', { 'class': 'zont-card-foot' }, [ r.optFootLeft, r.optFootRight ])
		]);

		/* NPU & System Telemetry Card */
		r.npuBadge = makeBadgeRef('muted', '读取中');
		r.statFc = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statCc = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statFlows = E('div', { 'class': 'zont-stat-v' }, '-');
		r.statUptime = E('div', { 'class': 'zont-stat-v' }, '-');
		r.mCpu = makeMeterRefs('CPU 主频与调频策略');
		r.mMem = makeMeterRefs('系统内存与 ZRAM 压缩交换');
		r.mTemp = makeMeterRefs('SoC 核心与 Wi-Fi 射频温度');

		var npuCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'NPU FLOW ENGINE & SOC HEALTH'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('cpu', 16),
						E('span', {}, 'NPU 硬件卸载与系统健康度')
					])
				]),
				r.npuBadge
			]),
			E('div', { 'class': 'zont-opt-hero' }, [
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '全锥型 NAT 规则'), r.statFc ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '拥塞算法 / QoS'), r.statCc ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '软硬卸载合计 / 总连接'), r.statFlows ]),
				E('div', { 'class': 'zont-stat-box' }, [ E('div', { 'class': 'zont-stat-k' }, '运行时间'), r.statUptime ])
			]),
			E('div', { 'class': 'zont-meters', 'style': 'margin-top: 8px;' }, [
				r.mCpu.root,
				r.mMem.root,
				r.mTemp.root
			]),
			E('div', { 'class': 'zont-card-foot' }, [
				E('span', { 'class': 'zont-mono' }, 'ZX279133 双核 Cortex-A53 + 硬件 PPU/ZCAM 流表引擎'),
				E('a', { 'href': L.url('admin', 'ont', 'diagnostics'), 'class': 'zont-mono', 'style': 'text-decoration:none;' }, '前往 OMCI 抓包与诊断 →')
			])
		]);

		/* Default-Collapsed Protocol & D-13 L2 Bridge Drawer */
		r.drawerSummaryMeta = E('span', { 'class': 'zont-mono zont-muted', 'style': 'font-size:12px; font-weight:500;' }, '-');
		var mkKv = function(k) {
			var vEl = E('span', { 'class': 'zont-kv-v zont-mono' }, '-');
			return { row: E('div', { 'class': 'zont-kv-row' }, [ E('span', { 'class': 'zont-kv-k' }, k), vEl ]), val: vEl };
		};
		var kv1 = mkKv('光信号与时钟锁定 (SERDES)'),
		    kv2 = mkKv('当前激活 SN / LOID'),
		    kv3 = mkKv('OMCI 控制报文统计'),
		    kv4 = mkKv('PLOAM 物理层消息统计'),
		    kv5 = mkKv('活跃 T-CONT / GEM / MIB 实体'),
		    kv6 = mkKv('光口 VLAN 子接口状态'),
		    kv7 = mkKv('D-13 NPU 二层硬件桥接 (L2BR)'),
		    kv8 = mkKv('控制面守护进程'),
		    fec = mkKv('前向纠错 (FEC) · 驱动状态');
		r.kvFec = fec.val;

		r.kvLocks = kv1.val; r.kvSn = kv2.val; r.kvOmci = kv3.val; r.kvPloam = kv4.val;
		r.kvGem = kv5.val; r.kvSubifs = kv6.val; r.kvL2br = kv7.val; r.kvDaemon = kv8.val;

		var protoDrawer = E('details', { 'class': 'zont-drawer' }, [
			E('summary', {}, [
				E('span', { 'style': 'display:inline-flex; align-items:center; gap:7px;' }, [
					api.svgIcon('activity', 16),
					E('span', {}, '底层协议栈、OMCI/PLOAM 计数与 D-13 硬件桥接详情（点击展开）')
				]),
				r.drawerSummaryMeta
			]),
			E('div', { 'class': 'zont-drawer-body' }, [
				E('div', { 'class': 'zont-kv-list' }, [
					kv1.row, fec.row, kv2.row, kv3.row, kv4.row, kv5.row, kv6.row, kv7.row, kv8.row
				])
			])
		]);

		var pageEl = E('div', { 'class': 'zont-page' }, [
			headerEl,
			r.errBanner,
			chassisCard,
			E('div', { 'class': 'zont-grid-2' }, [ opticalCard, npuCard ]),
			protoDrawer
		]);

		window.setTimeout(function() { self.patchDom(); }, 0);
		this.pollOnce(false);

		if (typeof document !== 'undefined' && !this.visHandler) {
			this.visHandler = function() {
				if (!document.hidden)
					self.pollOnce(false);
			};
			document.addEventListener('visibilitychange', this.visHandler);
		}

		poll.add(function() {
			return self.pollOnce(false);
		}, 2);

		return pageEl;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
