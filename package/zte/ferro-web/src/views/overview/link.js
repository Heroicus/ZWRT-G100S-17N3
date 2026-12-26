// SPDX-License-Identifier: GPL-2.0-only
// Direct interface evidence only. With wan_known=false the backend can report
// internet.up=true solely from O5, without a routed WAN or a PPP session.
export function broadband(home = {}) {
  const wan = home.wan || {}, net = home.internet || {};
  const iface = String(wan.ifname || '').trim();
  const proto = String(wan.proto || '').toLowerCase();
  const bridge = net.bridge_mode === true || net.reason === 'bridge' || net.reason === 'bridge_down';
  const ppp = /pppoe/.test(proto) || /^pppoe[-.]/i.test(iface);
  const dhcp = /dhcp/.test(proto);
  const type = bridge ? '桥接' : ppp ? 'PPPoE' : dhcp ? 'DHCP' : proto === 'static' ? '静态 IP' : 'WAN';
  const wired = /^(?:lan\d+|eth[1-9]\d*|sfp\d*)(?:\.\d+)?$/i.test(iface);
  const ips = [wan.ipv4, wan.ip, net.ip, wan.ipv6, net.ipv6];
  const hasIp = ips.some(ip => typeof ip === 'string' && ip.trim() && !/^(?:0\.0\.0\.0|::|--|fe80:)/i.test(ip));
  const verdict = (tone, label, detail) => ({ tone, label, detail, type, iface, wired, bridge, up: tone === 'ok' });
  if (bridge) {
    if (net.reason === 'bridge_down') return verdict('danger', '桥接未就绪', '桥接接口未运行。');
    if (net.reason === 'bridge' || net.up === true) return verdict('ok', '桥接已启用', '由下级设备拨号或获取地址。');
    return verdict('muted', '桥接待确认', '未收到桥接通路状态。');
  }
  if (net.wan_known === false) return verdict('muted', '宽带待确认', '尚未识别到宽带接口。');
  if (wan.up === false) return verdict('danger', ppp ? '拨号未连接' : '接口未连接', '宽带接口未建立连接。');
  if (dhcp && !hasIp && ips.some(ip => ip === '' || ip === '0.0.0.0') && net.wan_up !== true && wan.default_route !== true) {
    return verdict('warn', '等待地址', 'DHCP 尚未返回可用地址。');
  }
  if (wan.default_route === false) return verdict('warn', '无默认路由', '当前宽带接口没有默认路由。');
  if (net.wan_up === false || net.reason === 'wan_down') return verdict('warn', '宽带未就绪', '宽带通路尚未建立。');
  if (net.up === false && net.reason !== 'pon_offline') return verdict('warn', '外网未连通', '未确认到外网连接。');
  if (net.wan_up === true || (wan.up === true && (wan.default_route === true || hasIp))) {
    return verdict('ok', ppp ? '拨号已连接' : dhcp && hasIp ? '已获取地址' : '宽带在线', '宽带接口已连接。');
  }
  if (wan.up === true) return verdict('info', '接口已启用', '尚未确认地址或默认路由。');
  return verdict('muted', '宽带待确认', '未收到宽带连接状态。');
}

// A numbered activation step is not evidence of LOS, rejection or a bad password.
export const PON_STAGE_META = [
  ['初始化', '正在初始化光路。'],
  ['待机', '等待局端下发参数。'],
  ['序列号发现', '等待局端识别光猫并分配标识。'],
  ['测距', '光猫与局端正在校准传输时延。'],
  ['已注册', '光路已注册，宽带连接状态请看互联网节点。'],
  ['重新同步', '正在尝试恢复光路同步。'],
  ['紧急停止', '光路处于紧急停止状态。'],
].map(([label, reason], i) => ({ label, reason, num: i + 1, code: 'O' + (i + 1) }));

export function optical(pon = {}, pi) {
  const state = String(pon.state || '').trim();
  const step = pon.present === false ? 0 : Number(/^O([1-7])\b/i.exec(state)?.[1] || pon.state_num);
  const meta = !pi.isEpon && PON_STAGE_META[step - 1];
  const los = pon.los === true || /^(?:LOS\b|NO[_ ]SIGNAL)/i.test(state);
  const online = pon.present !== false && !los && (meta ? step === 5 : pi.online);
  const tone = los || step === 7 ? 'danger' : online ? 'ok' : meta || pon.registered === false ? 'warn' : 'muted';
  const code = meta ? meta.code : '';
  const label = los ? '光信号丢失' : meta ? meta.label : online ? '已注册' : pon.registered === false ? '未注册' : '注册待确认';
  const reason = los ? '设备报告 LOS，请检查光纤连接。' : meta ? meta.reason
    : online ? '设备报告光路已上线。' : '尚未确认具体注册阶段。';
  return { online, tone, stageNum: meta ? step : 0, code, title: [code, label].filter(Boolean).join(' '), reason };
}

export function wanRates(ov) {
  const wan = ov?.home?.wan || {};
  const last = Array.isArray(ov?.traffic_history) ? ov.traffic_history.at(-1) : null;
  const value = key => {
    const n = wan[key] ?? last?.[key];
    return n == null || n === '' || !Number.isFinite(+n) || +n < 0 ? null : +n;
  };
  return { down: value('rx_bps'), up: value('tx_bps') };
}

// A single default interface is not a summary of parallel uplinks.
export function overviewLink(home, verdict) {
  const link = broadband(home);
  if (!verdict || verdict.total < 2 || link.bridge) return link;
  const { total, online, down, unknown } = verdict;
  const detail = `共 ${total} 条线路，在线 ${online} 条，断开 ${down} 条，待确认 ${unknown} 条。`;
  if (online === total) {
    // Keep explicit end-to-end failures separate from interface availability.
    if (home.internet?.up === false && home.internet.reason !== 'wan_down') {
      return { ...link, up: false, tone: 'warn', label: '外网待确认', detail };
    }
    return { ...link, up: true, tone: 'ok', label: '多线在线', detail };
  }
  if (online > 0) return { ...link, up: true, tone: 'warn', label: `部分在线 ${online}/${total}`, detail };
  if (down === total) return { ...link, up: false, tone: 'danger', label: '全部线路断开', detail };
  return { ...link, up: false, tone: down ? 'warn' : 'muted', label: '线路待确认', detail };
}
