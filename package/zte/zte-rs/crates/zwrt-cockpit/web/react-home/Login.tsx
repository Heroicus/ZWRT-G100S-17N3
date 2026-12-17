// SPDX-License-Identifier: GPL-2.0-only
import { Account } from './Account';

export function Login() {
  return <div className="ferro-login__shell">
    <a className="ferro-login__brand ferro-dash__brand" href="/" aria-label="FerroOS 总览">
      <img src="/icon.svg" alt="" width="32" height="32" /><strong>FerroOS</strong>
    </a>
    <header className="ferro-login__heading">
      <h1>登录 FerroOS</h1>
      <p>请先核对地址栏是你的设备，再检查安全登录入口。</p>
    </header>
    <Account />
    <nav className="ferro-login__links" aria-label="登录帮助">
      <a href="/rescue">独立救援指引</a>
      <a href="/cgi-bin/luci/">原 LuCI 管理入口</a>
    </nav>
  </div>;
}
