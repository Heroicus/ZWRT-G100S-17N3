// SPDX-License-Identifier: GPL-2.0-only
import { Surface } from './DashboardPrimitives';
import { HelpHint } from './HelpHint';
import { readCatalog, type CatalogItem } from './plugin-catalog';

const compatibility: Record<CatalogItem['abi'], string> = {
  match: '架构或内核检查通过', arch_mismatch: '架构不匹配', kernel_mismatch: '内核不匹配', unknown: '兼容性未知',
};
const kinds: Record<CatalogItem['kind'], string> = {
  app: '应用', module: '内核模块', kernel: '内核', package: '软件包',
};

export function PluginMarket({ page }: { page: unknown }) {
  const catalog = readCatalog(page);
  const installed = catalog?.inventory === 'present';
  const verified = catalog?.feed === 'verified';
  return <Surface id="store" title="插件市场">
    <div className="ferro-dash__card-label">
      <p role="status">{installed || verified ? '只读 · 安装和卸载暂不可用' : '暂未接通设备软件包清单'}</p>
      <HelpHint id="store-help" label="插件兼容性说明">软件源签名和架构检查不代表依赖齐全、空间充足或允许安装。未取得本机清单时不能判断插件是否已安装。</HelpHint>
    </div>
    <dl className="ferro-product__facts">
      <div><dt>本机已安装</dt><dd>{installed ? '已取得清单' : '未知'}</dd></div>
      <div><dt>软件源</dt><dd>{verified ? '已验签' : '未取得已验签目录'}</dd></div>
    </dl>
    {catalog && (installed || verified) && <>
      <p className="ferro-diag__hint">{catalog.total
        ? '当前显示第 ' + (catalog.offset + 1) + '–' + (catalog.offset + catalog.items.length) + ' 项，共 ' + catalog.total + ' 项'
        : '已取得的清单中没有条目。'}</p>
      {catalog.items.map((item) => <details key={item.name}>
        <summary>{item.name} · {kinds[item.kind]}</summary>
        <dl>
          <div><dt>本机版本</dt><dd>{item.installed ?? (installed ? '未安装' : '未知')}</dd></div>
          <div><dt>软件源版本</dt><dd>{item.available ?? (verified ? '未收录' : '未知')}</dd></div>
          <div><dt>架构</dt><dd>{item.arch}</dd></div>
          <div><dt>兼容性</dt><dd>{compatibility[item.abi]}</dd></div>
        </dl>
      </details>)}
    </>}
    <p className="ferro-product__actions"><a href="#extensions">返回扩展管理</a></p>
  </Surface>;
}
