'use strict';
// Static + contract checks for the 3.1.0 UI rollback:
// 3.0.5 layouts, concise copy and direct tab visibility are restored; the
// 3.0.6 "simple/advanced" wrappers, folded panels and verbose guidance blocks
// must not regress.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8');

const homeJs = read('package/zte/luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js');
const homeCss = read('package/zte/luci-app-zte-home/htdocs/luci-static/zte-home/home.css');
const sqmJs = read('package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/network/zte-sqm.js');
const appsJs = read('package/zte/luci-app-zte-sqm/htdocs/luci-static/resources/view/status/apps.js');
const roamJs = read('package/zte/luci-app-zte-roam/htdocs/luci-static/resources/view/network/zte-roam.js');
const iptvJs = read('package/zte/luci-app-zte-iptv/htdocs/luci-static/resources/view/zte-iptv/main.js');
const fwslotJs = read('package/zte/luci-app-zte-fwslot/htdocs/luci-static/resources/view/system/zte-fwslot.js');
const configJs = read('package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/config.js');
const diagJs = read('package/zte/luci-app-zte-pon/htdocs/luci-static/resources/view/zte-pon/diagnostics.js');

const oldUiMarkers = [
	'普通用户看这里', '简洁模式', '高级模式已展开', '运营商专网（高级）',
	'普通家庭保持默认即可', '显示高级设置', '恢复推荐默认', '高级：门限微调',
	'确认应用专网配置', '当前选择：均衡模式', '推荐保持均衡模式', '当前模式：将发生什么'
];
for (const source of [homeJs, sqmJs, appsJs, roamJs, iptvJs, fwslotJs, configJs, diagJs]) {
	for (const marker of oldUiMarkers)
		assert.equal(source.includes(marker), false, '3.0.6 verbose UI marker must not regress: ' + marker);
}

// Home: classic 3.0.5 dashboard restored directly on the page; no glance card / folded advanced drawer.
assert.match(homeJs, /return view\.extend/);
assert.match(homeJs, /callPonHome/);
assert.match(homeJs, /id: 'sidebar'/);
assert.match(homeJs, /card topology/);
assert.match(homeJs, /card system/);
assert.match(homeJs, /card chassis/);
assert.match(homeJs, /sfp_combo/, 'SFP Combo logic must be preserved');
assert.match(homeJs, /kind === 'sfp'/, 'SFP port rendering must be preserved');
assert.match(homeCss, /\.ports\.has-sfp/, 'SFP grid CSS must be preserved');
assert.match(homeCss, /\.topology/, '3.0.5 dashboard layout CSS must be preserved');
assert.match(homeJs, /multidial:\{ title: '多拨上网'/);
for (const marker of ['glanceBadge', 'glanceAlert', 'glance-grid', 'home-advanced-drawer', '高级状态与排障']) {
	assert.equal(homeJs.includes(marker) || homeCss.includes(marker), false, '3.0.6 home simplification must be gone: ' + marker);
}

// NPU / SQM: four visible tabs; 3.0.5 field ownership restored; single game-preset button.
for (const tab of ['accel', 'basic', 'autorate', 'advanced'])
	assert.match(sqmJs, new RegExp("s\\.tab\\('" + tab + "'"), tab + ' tab must be visible');
for (const opt of ['_npu_tcp_cc', '_npu_cpu_gov', '_npu_cpu_min', '_npu_cpu_max', '_lowlat_aql_mode'])
	assert.match(sqmJs, new RegExp("s\\.taboption\\('accel', [^\\n]+, '" + opt + "'"), opt + ' must be back on accel tab');
for (const opt of ['profile', 'wan_weights', 'ds_bt_mode'])
	assert.match(sqmJs, new RegExp("s\\.taboption\\('basic', [^\\n]+, '" + opt + "'"), opt + ' must be back on basic SQM tab');
assert.match(sqmJs, /_apply_game_preset/);
assert.match(sqmJs, /一键填入电竞优先/);
assert.match(sqmJs, /WEIGHT_PRESETS\.esports/);
for (const gone of ['_apply_family_preset', '_reset_advanced_safe', 'applySqmViewMode', 'sqmModeNote'])
	assert.equal(sqmJs.includes(gone), false, '3.0.6 SQM simplification must be gone: ' + gone);

// Apps: charts and table rendered directly; no 3.0.6 fold/simple-summary wrapper.
for (const gone of ['zsa-simple-summary', 'zsa-more-details', 'simpleSummaryEl'])
	assert.equal(appsJs.includes(gone), false, '3.0.6 apps summary/fold must be gone: ' + gone);
assert.match(appsJs, /buildTable/);
assert.match(appsJs, /buildLan24hTrend/);
assert.match(appsJs, /zsa-donut-slice/);
assert.match(appsJs, /zsa-detail-row/);

// Roam: 3 progressive tabs and non-shadowing preset cards; no mode toggle / restore button.
assert.match(roamJs, /s\.tab\('basic', '基础开关与策略预设'\)/);
assert.match(roamJs, /s\.tab\('thresholds', '高级门限微调'\)/);
assert.match(roamJs, /s\.tab\('compat', '防乒乓与终端兼容'\)/);
assert.match(roamJs, /presetCards/);
for (const gone of ['restoreRecommended', 'toggleAdvanced', 'applyTabVisibility', 'modeToggleBtn', '恢复推荐默认（均衡）'])
	assert.equal(roamJs.includes(gone), false, '3.0.6 roam simplification must be gone: ' + gone);

// IPTV: three operator tabs (plus MSD tabs) restored directly; no scenario cards or folded advanced panel.
assert.match(iptvJs, /s\.tab\('basic', _\('基础拓扑与 VLAN'\)\)/);
assert.match(iptvJs, /s\.tab\('auth', _\('IPoE 认证与 Option 60'\)\)/);
assert.match(iptvJs, /s\.tab\('subnet', _\('专网子网与路由隔离'\)\)/);
assert.match(iptvJs, /runMapApply/);
assert.match(iptvJs, /handleRouterSingleCablePreset/);
for (const gone of ['renderScenarioCard', 'applyScenarioPreset', 'ziptv-advanced-details', '确认应用专网配置', '如何恢复：', 'doMapApply', 'doRouterSingleCablePreset'])
	assert.equal(iptvJs.includes(gone), false, '3.0.6 IPTV simplification must be gone: ' + gone);

// fwslot: 3.0.5 single-step switch confirmation modal (What will happen / How to recover); no two-step wrapper.
assert.match(fwslotJs, /What will happen:/);
assert.match(fwslotJs, /How to recover:/);
assert.match(fwslotJs, /Switch and reboot/);
assert.match(fwslotJs, /callSwitch\(true\)/);
assert.match(fwslotJs, /systemName/);
for (const gone of ['Current running system', 'Starts next boot', 'System health', 'Technical details', 'showFinalSwitchConfirm', 'Confirm switch and reboot'])
	assert.equal(fwslotJs.includes(gone), false, '3.0.6 fwslot simplification must be gone: ' + gone);

// config/diagnostics: dangerous-change confirmations and export privacy gates stay (not only copy changes).
assert.match(configJs, /将改变光纤接入制式/);
assert.match(configJs, /将关闭增强安全握手/);
assert.match(diagJs, /确认导出参数分区/);
assert.match(diagJs, /确认导出诊断包/);

console.log('PASS: 3.0.5 UI restored across home/SQM/apps/roam/IPTV/fwslot; 3.0.6 verbose wrappers absent; confirmations retained');
