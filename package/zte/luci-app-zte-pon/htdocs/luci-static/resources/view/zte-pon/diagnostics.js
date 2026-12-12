'use strict';
'require view';
'require dom';
'require ui';
'require zte-pon.api as api';

function parseEvents(raw) {
	var parsed = api.parseJsonSafe(raw, null);
	if (Array.isArray(parsed))
		return parsed;
	if (parsed && Array.isArray(parsed.events))
		return parsed.events;
	var lines = String(raw || '').split(/\r?\n/).filter(function(l) { return l.trim().length > 0; });
	return lines.map(function(l, idx) {
		return { sequence: idx + 1, kind: 'log', message: l };
	});
}

function formatEventsText(list) {
	if (!Array.isArray(list) || !list.length)
		return '暂无 zte-pond 运行事件记录。';
	return list.slice(-80).reverse().map(function(ev) {
		var seq = (ev.sequence !== undefined) ? ('#' + ev.sequence) : (ev.seq !== undefined ? ('#' + ev.seq) : '');
		var tsMs = (ev.timestamp_ms !== undefined) ? Number(ev.timestamp_ms) : Number(ev.ts_ms || ev.ts);
		var ts = '';
		if (isFinite(tsMs) && tsMs > 0) {
			if (tsMs >= 1e12) {
				var d = new Date(tsMs);
				ts = String(d.getHours()).padStart(2, '0') + ':' +
					String(d.getMinutes()).padStart(2, '0') + ':' +
					String(d.getSeconds()).padStart(2, '0');
			} else {
				ts = (tsMs / 1000).toFixed(1) + 's';
			}
		}
		var kind = ev.kind || ev.type || ev.event || 'event';
		var detail = ev.message || ev.detail || ev.msg || '';
		return [seq, ts, '[' + kind + ']', detail].filter(Boolean).join(' ');
	}).join('\n');
}

function copyText(text) {
	if (navigator.clipboard && navigator.clipboard.writeText)
		return navigator.clipboard.writeText(text);
	return new Promise(function(resolve, reject) {
		var ta = document.createElement('textarea');
		ta.value = text;
		ta.setAttribute('readonly', 'readonly');
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		try {
			var ok = document.execCommand('copy');
			document.body.removeChild(ta);
			if (ok) resolve(); else reject(new Error('复制失败'));
		} catch (e) {
			document.body.removeChild(ta);
			reject(e);
		}
	});
}

function kvRow(label, value) {
	return E('div', { 'class': 'zont-kv-row' }, [
		E('span', { 'class': 'zont-kv-k' }, label),
		E('span', { 'class': 'zont-kv-v zont-mono' }, (value !== null && value !== undefined && value !== '') ? String(value) : '-')
	]);
}

function actionRow(title, desc, btnEl) {
	return E('div', { 'class': 'zont-action-item' }, [
		E('div', {}, [
			E('div', { 'class': 'zont-action-title' }, title),
			E('div', { 'class': 'zont-action-desc' }, desc)
		]),
		btnEl
	]);
}

function matchOmciFilter(frame, filterKey) {
	var cid = Number(frame.class_id);
	if (filterKey === 'err')
		return frame.mic_ok === false || Number(frame.result) > 0;
	if (filterKey === 'sec')
		return cid === 332 || cid === 131;
	if (filterKey === 'flow')
		return [84, 171, 262, 266, 268, 272, 277, 281, 309].indexOf(cid) !== -1;
	return true;
}

return view.extend({
	outputEl: null,
	omciWrapEl: null,
	consoleWrapEl: null,
	omciData: null,
	omciFilter: 'all',
	filterChipEls: null,
	loadError: null,

	load: function() {
		var self = this;
		api.ensureCss();
		return Promise.all([
			api.pollTelemetry(null, true).then(function(st) {
				self.loadError = null;
				return st || {};
			}).catch(function(err) {
				self.loadError = err && err.message ? err.message : String(err);
				return {};
			}),
			api.execMgr('events').catch(function() { return '运行事件读取失败，服务可能未启动。'; })
		]);
	},

	runAction: function(btn, cmd, label) {
		btn.disabled = true;
		return api.runAction(cmd).then(function() {
			api.notify('info', cmd === 'stop' ? '驱动已接受停用请求，物理发光状态未确认。' : label + ' 请求已处理，请刷新概览核对运行状态。');
		}).catch(function(err) {
			api.notify('error', label + ' 失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			btn.disabled = false;
		});
	},

	runBackupDownload: function(btn, cmd, filename, label) {
		btn.disabled = true;
		return api.execMgrJson(cmd).then(function(res) {
			if (!res || res.ok !== true || res.path !== '/tmp/' + filename)
				throw new Error('备份回执或文件路径异常');
			var dlName = (res.filename && String(res.filename).trim()) ? String(res.filename).trim() : filename;
			return api.downloadTmpFile(res.path, dlName).then(function() {
				api.notify('info', label + ' 已生成并开始下载。');
			});
		}).catch(function(err) {
			api.notify('error', label + ' 失败：' + (err && err.message ? err.message : String(err)));
		}).then(function() {
			btn.disabled = false;
		});
	},

	renderOmciTable: function() {
		if (!this.omciWrapEl) return;
		var d = this.omciData || {};
		var frames = Array.isArray(d.frames) ? d.frames : [];
		var filtered = frames.filter(function(f) { return matchOmciFilter(f, this.omciFilter); }, this);

		if (!filtered.length) {
			dom.content(this.omciWrapEl, E('div', { 'style': 'padding:18px; text-align:center;', 'class': 'zont-muted' },
				frames.length ? '当前筛选条件下无匹配 OMCI 报文。' : '内核环形缓冲区暂无 OMCI 报文记录。'));
			return;
		}

		var rows = filtered.map(function(f, idx) {
			var ts = isFinite(Number(f.mono_ns)) ? (Number(f.mono_ns) / 1e9).toFixed(3) + 's' : '-';
			var dir = String(f.dir || '-').toUpperCase();
			var tci = isFinite(Number(f.tci)) ? ('0x' + Number(f.tci).toString(16).padStart(4, '0')) : '-';
			var eid = isFinite(Number(f.entity_id)) ? ('0x' + Number(f.entity_id).toString(16).padStart(4, '0')) : '-';
			var act = (f.action_name || String(f.action || '-')) + (f.ak ? ' Resp' : '');
			var me = (f.me_name || 'ME') + ' (' + f.class_id + ')';
			var hexShort = String(f.hex || '');
			if (hexShort.length > 44)
				hexShort = hexShort.slice(0, 44) + '…';

			return E('tr', {}, [
				E('td', {}, String(idx + 1)),
				E('td', {}, ts),
				E('td', {}, api.badge(dir === 'RX' ? 'info' : 'muted', dir, false)),
				E('td', {}, api.badge(f.mic_ok === false ? 'err' : 'muted', f.mic_ok === false ? 'FAIL' : (dir === 'RX' && f.mic_ok === true ? '未报错' : '-'), false)),
				E('td', {}, tci),
				E('td', {}, act),
				E('td', {}, me + ' : ' + eid),
				E('td', { 'title': f.hex || '' }, hexShort)
			]);
		});

		dom.content(this.omciWrapEl, E('table', { 'class': 'zont-pkt-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '#'),
					E('th', {}, '单调时钟'),
					E('th', {}, '方向'),
					E('th', {}, 'MIC'),
					E('th', {}, 'TCI'),
					E('th', {}, 'OMCI 动作'),
					E('th', {}, '管理实体 (Class : Entity)'),
					E('th', {}, 'PDU 载荷摘要 (悬停查看完整 Hex)')
				])
			]),
			E('tbody', {}, rows)
		]));
	},

	render: function(res) {
		var self = this;
		var status = (res && res[0]) || {};
		var drv = status.driver || {};
		var pond = status.pond || {};
		var fac = status.factory || {};
		var opt = status.optical || {};
		var eventsList = parseEvents(res && res[1]);
		var hs = api.humanState(drv, pond);
		var epon = api.isEpon(drv);

		var headerEl = E('div', { 'class': 'zont-header' }, [
			E('div', { 'class': 'zont-header-left' }, [
				E('div', { 'class': 'zont-header-icon' }, [ api.svgIcon('wrench', 19) ]),
				E('div', {}, [
					E('div', { 'class': 'zont-kicker' }, 'DIAGNOSTICS · OMCI PACKET ANALYZER & MTD BACKUP'),
					E('h2', { 'class': 'zont-header-title' }, '诊断与维护'),
					E('div', { 'class': 'zont-header-sub' },
						'执行光路重注册与 BOSA 校准，备份参数和校准分区，以及结构化筛选分析内核 32 帧 OMCI 握手报文。')
				])
			]),
			E('div', { 'class': 'zont-header-right' }, [
				api.badge(hs.tone, hs.title),
				api.pillCta('返回概览', L.url('admin', 'ont', 'status'), 'dark')
			])
		]);

		var actionCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'OPTICAL LINK CONTROL'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('fiber', 16),
						E('span', {}, '光路控制与校准操作')
					])
				]),
				api.badge('info', '即时执行', false)
			]),
			actionRow('重新注册光猫', '请求重新注册，期间会中断光纤业务。',
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) { self.runAction(ev.currentTarget, 'register', '重新注册光猫'); }
				}, '重新注册')),
			actionRow('重载光猫配置', '将 /etc/config/pon 参数同步至内核驱动与 zte-pond。',
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) { self.runAction(ev.currentTarget, 'apply', '重载光猫配置'); }
				}, '重载配置')),
			actionRow('重新校准 BOSA 光模块', '从原厂校准分区读取校准数据并写入光模块。',
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) { self.runAction(ev.currentTarget, 'calibrate', '光模块校准'); }
				}, '执行校准')),
			actionRow('临时停用光口', '请求停止光口和 zte-pond，可能断网。此操作不修改开机配置。',
				E('button', {
					'class': 'cbi-button cbi-button-negative',
					'click': function(ev) {
						var btn = ev.currentTarget;
						ui.showModal('确认停用光口', [
							E('p', {}, '请求停用光口可能中断宽带。驱动回执不能证明激光器已停止发光，确定继续？'),
							E('div', { 'class': 'right' }, [
								E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
								' ',
								E('button', {
									'class': 'cbi-button cbi-button-negative',
									'click': function() { ui.hideModal(); self.runAction(btn, 'stop', '停用光口'); }
								}, '确认停用')
							])
						]);
					}
				}, '停用光口'))
		]);

		var backupCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'FACTORY MTD PARTITIONS'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('shield', 16),
						E('span', {}, '原厂分区身份与二进制备份')
					])
				]),
				api.badge('muted', fac.param_partition || '分区未上报', false)
			]),
			E('div', { 'class': 'zont-kv-list', 'style': 'margin-bottom: 10px;' }, [
				kvRow('设备型号', fac.model || '-'),
				kvRow('出厂 SN', fac.sn || '-'),
				kvRow('出厂 MAC', fac.mac || '-'),
				kvRow('关键 MTD 分区', '参数 ' + (fac.param_partition || '-') + ' · 校准 ' + (opt.calib_partition || '-'))
			]),
			actionRow('备份原厂参数与校准分区', '下载保存原始 parameter tags 与 BOSA 校准二进制镜像。',
				E('div', { 'style': 'display:flex; flex-wrap:wrap; gap:6px;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'backup-param', 'zte-pon-mtd-param.bin', '参数分区备份'); }
					}, '参数分区 (.bin)'),
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'backup-calib', 'zte-pon-mtd-calib.bin', '校准分区备份'); }
					}, '校准分区 (.bin)')
				])),
			actionRow('导出诊断压缩包', '含光路快照、事件和报文，可能包含身份与认证信息，请妥善保管。',
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) { self.runBackupDownload(ev.currentTarget, 'collect-debug', 'zte-pon-debug.tar.gz', '诊断包'); }
				}, '导出 .tar.gz'))
		]);

		var consoleTagEl = E('span', {}, 'zte-pon-mgr events');
		this.outputEl = E('textarea', {
			'class': 'zont-textarea',
			'readonly': 'readonly',
			'wrap': 'off',
			'rows': '18'
		}, formatEventsText(eventsList));

		this.consoleWrapEl = E('div', { 'class': 'zont-console-tray' }, [
			E('div', { 'class': 'zont-console-bar' }, [ consoleTagEl, E('span', {}, 'READ-ONLY SNAPSHOT') ]),
			this.outputEl
		]);

		var filters = [
			{ key: 'all', label: '全部帧' },
			{ key: 'err', label: '仅异常 / MIC 失败' },
			{ key: 'sec', label: 'ME 332 / 131 安全认证' },
			{ key: 'flow', label: 'VLAN & GEM 业务流' }
		];
		this.filterChipEls = [];
		var filterBarEl = E('div', { 'class': 'zont-toolbar', 'style': 'display:none;' },
			filters.map(function(fl) {
				var chip = E('button', {
					'class': 'zont-filter-chip' + (self.omciFilter === fl.key ? ' is-active' : ''),
					'click': function() {
						self.omciFilter = fl.key;
						self.filterChipEls.forEach(function(c, idx) {
							c.className = 'zont-filter-chip' + (filters[idx].key === fl.key ? ' is-active' : '');
						});
						self.renderOmciTable();
					}
				}, fl.label);
				self.filterChipEls.push(chip);
				return chip;
			})
		);

		this.omciWrapEl = E('div', { 'class': 'zont-table-wrap', 'style': 'display:none;' });

		var showConsoleMode = function(showTable) {
			self.consoleWrapEl.style.display = showTable ? 'none' : '';
			self.omciWrapEl.style.display = showTable ? '' : 'none';
			filterBarEl.style.display = showTable ? '' : 'none';
		};

		var diagCard = E('div', { 'class': 'zont-card' }, [
			E('div', { 'class': 'zont-card-head' }, [
				E('div', { 'class': 'zont-card-head-left' }, [
					E('div', { 'class': 'zont-kicker' }, 'STRUCTURED PACKET & EVENT INSPECTOR'),
					E('h3', { 'class': 'zont-card-title' }, [
						api.svgIcon('terminal', 16),
						E('span', {}, epon ? 'EPON 运行控制台' : '结构化 OMCI 抓包分析与底层运行控制台')
					])
				]),
				api.badge('muted', '只读快照', false)
			]),
			E('div', { 'class': 'zont-toolbar' }, [
				epon ? '' : E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						self.omciData = null;
						showConsoleMode(true);
						dom.content(self.omciWrapEl, E('div', { 'style': 'padding:16px;', 'class': 'zont-muted' }, '正在读取内核 OMCI 环形抓包缓冲区...'));
						api.execMgrJson('capture-omci-json').then(function(d) {
							if (!d || !Array.isArray(d.frames)) throw new Error('OMCI 报文格式异常');
							self.omciData = d;
							self.renderOmciTable();
						}).catch(function(err) {
							dom.content(self.omciWrapEl, E('div', { 'style': 'padding:16px;', 'class': 'zont-err' },
								'抓取失败：' + (err && err.message ? err.message : String(err))));
						}).then(function() { b.disabled = false; });
					}
				}, '结构化 OMCI 抓包分析'),
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						showConsoleMode(false);
						consoleTagEl.textContent = 'zte-pon-mgr events';
						self.outputEl.value = '正在读取 zte-pond 运行事件...';
						api.execMgr('events').then(function(raw) {
							self.outputEl.value = formatEventsText(parseEvents(raw));
						}).catch(function(err) {
							self.outputEl.value = '读取失败：' + (err && err.message ? err.message : String(err));
						}).then(function() { b.disabled = false; });
					}
				}, '运行事件流 (zte-pond)'),
				E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						showConsoleMode(false);
						consoleTagEl.textContent = 'zte-pon-mgr hw-regs';
						self.outputEl.value = '正在读取 ZX279133 PON / NPU 硬件寄存器...';
						api.execMgr('hw-regs').then(function(txt) {
							self.outputEl.value = txt || '(无输出)';
						}).catch(function(err) {
							self.outputEl.value = '读取失败：' + (err && err.message ? err.message : String(err));
						}).then(function() { b.disabled = false; });
					}
				}, 'PON / NPU 寄存器快照'),
				E('span', { 'class': 'zont-toolbar-spacer' }),
				E('button', {
					'class': 'zont-btn-outline',
					'click': function() {
						var txt = self.omciWrapEl.style.display !== 'none'
							? self.omciWrapEl.innerText
							: (self.outputEl.value || '');
						copyText(txt).then(function() {
							api.notify('info', '诊断内容已复制到剪贴板。');
						}).catch(function(err) {
							api.notify('error', '复制失败：' + (err && err.message ? err.message : String(err)));
						});
					}
				}, '复制当前输出')
			]),
			filterBarEl,
			this.omciWrapEl,
			this.consoleWrapEl
		]);

		return E('div', { 'class': 'zont-page' }, [
			headerEl,
			this.loadError ? E('div', { 'class': 'alert-message error' }, '状态读取异常：' + this.loadError) : '',
			E('div', { 'class': 'zont-grid-2' }, [ actionCard, backupCard ]),
			diagCard
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
