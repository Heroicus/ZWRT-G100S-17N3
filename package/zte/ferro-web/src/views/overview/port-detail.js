// SPDX-License-Identifier: GPL-2.0-only
import { h, fmtBytes, fmtSpeedPair, ponInfo } from '../../lib/ui-kit.js';
import { ALL_SFP_MODES } from '../wan/common.js';
import { optical } from './link.js';
import { renderPortVisualSvg } from './ports.js';

const numeric = v => (typeof v === 'number' || (typeof v === 'string' && v.trim())) && Number.isFinite(+v);
const measured = (v, unit, digits) => numeric(v) ? (digits == null ? +v : (+v).toFixed(digits)) + ' ' + unit : null;
const duplexText = v => v === 'full' ? '全双工' : v === 'half' ? '半双工' : null;
const flag = (v, yes, no) => v === true ? yes : v === false ? no : '待确认';
const missing = () => h('span', { class: 'ov-jack-missing', title: '未采集', 'aria-label': '未采集' }, '—');
const field = (title, value, tone) => h('dl', { class: 'ov-jack-field' },
  h('dt', null, title), h('dd', { 'data-tone': tone }, value || missing()));
const facts = (...items) => h('div', { class: 'ov-jack-facts' }, ...items);

function meter(port, power) {
  const hasCounters = port && ['rx_bps', 'tx_bps', 'rx_bytes', 'tx_bytes'].some(k => numeric(port[k]) && +port[k] >= 0);
  const count = (v, rate) => {
    if (!numeric(v) || +v < 0) return missing();
    if (!rate) return fmtBytes(v);
    const { val, unit } = fmtSpeedPair(v);
    return [h('b', null, val), ' ', h('small', null, unit)];
  };
  const row = (label, rx, tx) => h('tr', null, h('th', { scope: 'row' }, label),
    h('td', null, rx || missing()), h('td', null, tx || missing()));
  return h('table', { class: 'ov-jack-meter', 'aria-label': '端口收发数据' },
    h('thead', null, h('tr', null,
      h('th', { scope: 'col' }, !hasCounters && !power?.some(numeric) ? '未采集' : '端口指标'),
      h('th', { scope: 'col' }, '↓ 接收 · RX'),
      h('th', { scope: 'col' }, '↑ 发送 · TX'))),
    h('tbody', null,
      port && row('实时速率', count(port.rx_bps, true), count(port.tx_bps, true)),
      port && row('累计流量', count(port.rx_bytes), count(port.tx_bytes)),
      power && row('光功率', ...power.map(v => measured(v, 'dBm', 2)))));
}

function fttrData(p) {
  const olt = p.fttrOlt || {}, mod = p.fttrMod || olt['光模块'] || {};
  const state = String(olt['运行状态'] || '').toLowerCase();
  const failed = olt['故障状态'] === true || ['error', 'failed'].includes(state);
  const running = state === 'running' || olt.running === true;
  const stopped = ['stopped', 'disabled', 'inactive'].includes(state) || olt.running === false;
  const service = failed ? '运行异常' : running ? '运行中' : stopped ? '已停用' : '待确认';
  const laser = olt['下行激光已开启'] ?? mod['激光已开启'] ?? olt.laser_on;
  const onus = [olt['在线从光猫数'], olt['已登记从光猫总数']].map(n => numeric(n) && +n >= 0 ? +n : '—');
  const rx = (olt.olt_rx_supported ?? mod['接收光功率已采样']) === false ? null : mod['接收光功率dBm'] ?? olt.olt_rx_dbm;
  return [
    [field('下联服务', service, failed ? 'danger' : running ? 'ok' : 'muted'),
      field('下行激光', flag(laser, '已开启', '已关闭')), field('从光猫在线 / 登记', onus.join(' / '))],
    meter(null, [rx, mod['发射光功率dBm'] ?? olt.olt_tx_dbm]),
    facts(field('光模块型号', mod['光模块型号']),
      field('模块温度', measured(mod['模块温度C'] ?? olt.olt_temp_c, '°C', 1)),
      field('供电电压', measured(mod['供电电压V'] ?? olt.olt_vcc_v, 'V')),
      field('偏置电流', measured(mod['偏置电流mA'] ?? olt.olt_bias_ma, 'mA'))),
  ];
}

export function portDetail(p, ov) {
  const home = ov?.home || {}, npu = home.npu || {};
  const body = (fields, ...details) => h('div', { class: 'ov-jack-detail' },
    h('div', { class: 'ov-jack-head' }, renderPortVisualSvg(p.name, p.up, p.speed, { present: p.present }), fields),
    ...details);
  if (p.name === 'usb') {
    const usb = home.usb || {}, mounted = usb.mounted ?? p.mounted;
    return body([field('外接存储', mounted == null ? '状态未知' : flag(mounted, '存储已挂载', '存储未挂载'), mounted === true ? 'ok' : 'muted'),
      field('外设连接', '未上报逐口插拔状态')],
      mounted === true && (usb.device || usb.mountpoint) && facts(field('设备', usb.device), field('挂载点', usb.mountpoint)));
  }
  if (p.name === 'fttr' || p.name === 'fttr0') return body(...fttrData(p));
  if (p.name === 'pon') {
    const pon = home.pon || {}, info = ponInfo(pon), reg = optical(pon, info);
    const duplex = duplexText(p.duplex);
    return body([field('光路注册', reg.title, reg.tone), field('下行 / 上行', p.cap),
      duplex ? field('双工模式', duplex) : field('模块温度', measured(pon.temp_c ?? home.thermal?.optical_c, '°C', 1))],
      meter(p, [pon.rx_dbm, pon.tx_dbm]));
  }

  // buildPorts zeroes inactive tiles and defaults SFP duplex. Only use reported
  // counters for the active medium; never show the other half of a combo jack.
  const sfp = p.name === 'sfp';
  const ports = home.ports?.length ? home.ports : ov?.npu_live?.ports;
  const raw = ports?.find?.(r => String(r?.name).toLowerCase() === (sfp ? 'lan1' : p.name));
  const shared = p.sfpOccupied || (sfp && npu.sfp_active !== true);
  const source = shared ? {} : raw || (!sfp && p.up ? p : {});
  const up = sfp ? npu.sfp_active === false ? false : npu.sfp_link ?? source.up : source.up;
  const status = p.sfpOccupied ? 'SFP 占用' : p.lan1Occupied ? 'LAN1 占用' : flag(up, '已连接', '未接入');
  const speed = up && +p.speed > 0 && numeric(p.speed) ? +p.speed : null;
  const duplex = up && duplexText(source.duplex);
  const spec = [String(p.cap || '').replace(/\s*光电复用$/, ''), duplex].filter(Boolean).join(' · ');
  const mode = npu.sfp_mode;
  return body([field('链路状态', status, up ? 'ok' : 'muted'),
    field('协商速率', speed >= 1000 ? speed / 1000 + ' Gbps' : speed && speed + ' Mbps'),
    field(duplex ? '规格 · 双工' : '端口规格', spec)],
    meter(source),
    sfp && facts(field('模块在位', flag(npu.sfp_present, '已插入', '未插入')),
      field('复用通路', flag(npu.sfp_active, 'SFP 光口', 'LAN1 电口')),
      field('当前模式', ALL_SFP_MODES.find(([key]) => key === mode)?.[1] || mode)));
}
