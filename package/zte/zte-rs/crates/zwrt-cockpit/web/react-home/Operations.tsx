// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useRef, useState } from 'react';
import { readMaintenanceReport, requestReportDownload } from './maintenance-report';
import { activeNativeReadOrigin } from './native-read';
import { ProductNavigation, ProductToolbar } from './ProductNavigation';

export function Maintenance() {
  const [result, setResult] = useState<'' | 'busy' | 'requested' | 'denied' | 'unavailable' | 'no-evidence'>('');
  const request = useRef<AbortController | null>(null);

  useEffect(() => {
    const close = () => {
      request.current?.abort();
      request.current = null;
    };
    const leave = () => { close(); setResult(''); };
    window.addEventListener('pagehide', leave);
    return () => { close(); window.removeEventListener('pagehide', leave); };
  }, []);

  async function exportDiagnostics(): Promise<void> {
    if (request.current) return;
    if (!activeNativeReadOrigin()) { setResult('unavailable'); return; }
    const ctrl = new AbortController();
    request.current = ctrl;
    setResult('busy');
    try {
      const outcome = await readMaintenanceReport(activeNativeReadOrigin, (url, options) => window.fetch(url, options),
        ctrl.signal, () => performance.now());
      if (request.current !== ctrl || ctrl.signal.aborted) return;
      if (outcome.kind !== 'report') { setResult(outcome.kind); return; }
      requestReportDownload(outcome.report);
      setResult('requested');
    } catch {
      if (request.current === ctrl) setResult('unavailable');
    } finally {
      if (request.current === ctrl) request.current = null;
    }
  }
  return <>
    <ProductToolbar />
    <div className="ferro-home ferro-product">
      <ProductNavigation active="system" />
      <section className="ferro-home__content ferro-diag">
      <header className="ferro-home__header">
        <h1>诊断维护</h1>
        <p>查看证据或下载去敏报告，不修改设备设置。</p>
      </header>
      <article id="diagnostics" className="ferro-home__card">
        <div className="ferro-home__card-title">
          <h2>去敏诊断报告</h2>
          <button className="ferro-overview__button" type="button" disabled={result === 'busy'}
            onClick={() => { void exportDiagnostics(); }}>
            {result === 'busy' ? '准备报告…' : '下载去敏报告'}
          </button>
        </div>
        <p>此报告只含有限运行证据，不包含设备配置、凭据或原始日志，也不能用作恢复备份。</p>
        <p role="status">
          {result === 'requested' ? '已请求浏览器下载，请在浏览器中核对文件。'
            : result === 'denied' ? <>设备未授权此次读取。<a href="/system#account">检查本机管理员登录</a>。</>
              : result === 'no-evidence' ? '设备目前没有可核实的连接或表槽记录，未生成文件。'
                : result === 'unavailable' ? '未取得受信 HTTPS 诊断响应，未生成文件。' : ''}
        </p>
        <p><a href="/observations">查看硬件状态与历史</a> · <a href="/sys#card-flight">原有工程诊断书签</a></p>
      </article>
      <article className="ferro-home__card ferro-diag__history">
        <h2>管理地址不可用时</h2>
        <p><a href="/rescue">查看独立救援说明</a>。此入口不执行恢复、重置或固件写入。</p>
      </article>
      </section>
    </div>
  </>;
}

// The packaged site has no trusted native signed-upload carrier. A page with
// no transport or file input cannot send firmware, regardless of HTTP replies.
export function FirmwareInformation() {
  return <>
    <ProductToolbar />
    <div className="ferro-home ferro-product">
      <ProductNavigation active="system" />
      <section id="firmware" className="ferro-home__content ferro-diag">
        <header className="ferro-home__header">
          <h1>固件升级</h1>
          <p>此管理页面尚未接通受信的签名预检，不接收固件文件，也不执行安装。</p>
        </header>
        <article className="ferro-home__card">
          <h2>升级前必须确认</h2>
          <p>设备需要核验正式签名和完整文件，确认精确机型，并核实配置恢复与重启后的检查条件。文件结构匹配不能代替这些检查。</p>
          <p><a href="/rescue">查看独立救援说明</a>。查阅说明不会上传、安装或恢复设备。</p>
        </article>
        <p><a href="/system#firmware">返回系统设置</a> · <a href="/maintenance#diagnostics">返回诊断维护</a></p>
      </section>
    </div>
  </>;
}
