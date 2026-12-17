// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useState } from 'react';
import { loadConfirmedLan, type AuthorizedLanRead, type ConfirmedLanRead } from './lan-settings';
import { activeNativeReadOrigin } from './native-read';

export function LocalNetworkSettings({ read }: { read?: AuthorizedLanRead }) {
  const [receipt, setReceipt] = useState<{ from: AuthorizedLanRead; proof: ConfirmedLanRead } | null>(null);
  useEffect(() => {
    const loader = read;
    if (!loader) return;
    let request: AbortController | null = null;
    function clear() {
      request?.abort();
      request = null;
      setReceipt(null);
    }
    const refresh = () => {
      clear();
      const origin = activeNativeReadOrigin();
      if (!origin) return;
      const current = new AbortController();
      request = current;
      void loadConfirmedLan(loader, current.signal).then((next) => {
        if (request === current && activeNativeReadOrigin() === origin) setReceipt({ from: loader, proof: next });
      });
    };
    const restore = (event: PageTransitionEvent) => { if (event.persisted) refresh(); };
    document.addEventListener('visibilitychange', refresh);
    window.addEventListener('pageshow', restore);
    window.addEventListener('pagehide', clear);
    refresh();
    return () => {
      request?.abort();
      request = null;
      document.removeEventListener('visibilitychange', refresh);
      window.removeEventListener('pageshow', restore);
      window.removeEventListener('pagehide', clear);
    };
  }, [read]);

  const proof = receipt?.from === read ? receipt?.proof : null;
  const value = proof?.kind === 'confirmed' ? proof.value : null;
  return <section className="ferro-home__card ferro-product__panel" id="lan" aria-labelledby="lan-title">
    <h2 id="lan-title">局域网与地址分配</h2>
    <p role="status">{!read ? '此管理页面尚未接通受信的 LAN 配置读取。'
      : value ? '已读取确认配置，不等于已验证连通。'
        : proof?.kind === 'denied' ? '当前会话无权读取 LAN 配置。' : '未核实当前 LAN 配置。'}</p>
    <dl>
      <div><dt>IPv4 地址</dt><dd>{value?.address ?? '未知'}</dd></div>
      <div><dt>网络前缀</dt><dd>{value?.prefix ?? '未知'}</dd></div>
      <div><dt>确认代际</dt><dd>{value?.head ?? '未知'}</dd></div>
    </dl>
    <p className="ferro-diag__hint">此区块不读取旧工程接口，也不会保存或修改设备设置。</p>
  </section>;
}
