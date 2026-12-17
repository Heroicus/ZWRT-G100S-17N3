// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { managementSession, type SessionProblem } from './management-session';
import { activeNativeReadOrigin as trustedPage, readNative, XRAY_ROUTE } from './native-read';

const session = managementSession(trustedPage, (url, options) => window.fetch(url, options));
const CLOSED = '未核实设备的安全登录入口。此时不会提交口令。';
const LOGIN_PROBLEMS: Record<SessionProblem, string> = {
  closed: CLOSED,
  denied: '设备未接受该账户或口令。',
  forbidden: '设备不允许从当前管理地址或账户登录。',
  'rate-limited': '尝试过多，请稍后再试。本页不会自动重试。',
  invalid: '账户或口令不符合设备要求。',
  unknown: '未取得完整的登录回执，不能确认是否登录成功。',
};

export function Account() {
  const [entry, setEntry] = useState<'unchecked' | 'ready' | 'closed'>('unchecked');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [canLogout, setCanLogout] = useState(false);
  const request = useRef<AbortController | null>(null);
  const csrf = useRef<string | null>(null);
  const account = useRef<HTMLInputElement>(null);
  const password = useRef<HTMLInputElement>(null);
  const secure = window.isSecureContext && location.protocol === 'https:' && window.top === window;

  useEffect(() => {
    function pause(): void {
      request.current?.abort();
      request.current = null;
      if (account.current) account.current.value = '';
      if (password.current) password.current.value = '';
    }
    function hide(): void {
      if (!document.hidden) return;
      const interrupted = request.current !== null;
      pause();
      setBusy(false);
      if (!csrf.current) setEntry('unchecked');
      setMessage(interrupted ? '操作中断，结果未确认。' : '');
    }
    function leave(): void {
      pause();
      csrf.current = null;
      setCanLogout(false);
      setBusy(false);
      setEntry('unchecked');
      setMessage('');
    }
    document.addEventListener('visibilitychange', hide);
    window.addEventListener('pagehide', leave);
    return () => {
      pause();
      csrf.current = null;
      document.removeEventListener('visibilitychange', hide);
      window.removeEventListener('pagehide', leave);
    };
  }, []);

  function begin(text: string): AbortController | null {
    if (!trustedPage() || request.current) return null;
    const ctrl = new AbortController();
    request.current = ctrl;
    setBusy(true);
    setMessage(text);
    return ctrl;
  }

  function done(ctrl: AbortController): boolean {
    if (request.current !== ctrl) return false;
    request.current = null;
    setBusy(false);
    return true;
  }

  async function findEntry(): Promise<void> {
    const ctrl = begin('正在核实设备的登录入口…');
    if (!ctrl) return;
    const ready = await session.available(ctrl.signal);
    if (!done(ctrl)) return;
    setEntry(ready ? 'ready' : 'closed');
    setMessage(ready ? '可使用设备已有的本机管理员账户。' : CLOSED);
  }

  async function signIn(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (entry !== 'ready' || csrf.current || !account.current || !password.current) return;
    const ctrl = begin('正在请求设备核验本机管理员账户…');
    if (!ctrl) return;
    const result = session.login(account.current.value, password.current.value, ctrl.signal);
    account.current.value = '';
    password.current.value = '';
    const receipt = await result;
    if (!done(ctrl)) return;
    if (receipt.kind === 'issued') {
      csrf.current = receipt.csrf;
      setCanLogout(true);
      setMessage('设备已接受本次登录。各项权限仍由设备单独核验。');
    } else {
      if (receipt.kind === 'closed') setEntry('closed');
      setMessage(LOGIN_PROBLEMS[receipt.kind]);
    }
  }

  // Login and read grants are independent. This one explicit GET carries
  // only the browser-managed cookie; never expose data or imply write access.
  async function checkRead(): Promise<void> {
    if (!csrf.current) return;
    const ctrl = begin('正在核实设备状态读取权限…');
    if (!ctrl) return;
    const { status } = await readNative(XRAY_ROUTE, ctrl.signal);
    if (!done(ctrl)) return;
    if (status === 401) {
      csrf.current = null;
      setCanLogout(false);
      setEntry('unchecked');
    }
    setMessage(status === 200 ? '刚才成功读取设备状态，不代表可以修改设置。'
      : status === 401 ? '设备未接受当前会话，可能已过期。请重新登录。'
        : status === 403 ? '设备未授权读取状态。'
          : '本次未能核实读取权限。');
  }

  async function signOut(): Promise<void> {
    if (!csrf.current) return;
    const ctrl = begin('正在请求设备注销本次会话…');
    if (!ctrl) return;
    const result = await session.logout(csrf.current, ctrl.signal);
    if (!done(ctrl)) return;
    if (result === 'revoked' || result === 'denied' || result === 'forbidden') {
      csrf.current = null;
      setCanLogout(false);
    }
    setMessage(result === 'revoked' ? '设备已注销本次会话。'
      : result === 'denied' || result === 'forbidden' ? '设备未接受当前注销凭据，不能确认注销完成。'
        : '未取得设备的注销回执；不会自动重试。');
  }

  return <section className="ferro-home__card" id="account" aria-labelledby="account-title">
    <h2 id="account-title">账号安全</h2>
    {secure ? <>
      <p>只使用设备已有的本机管理员账户。这里不会开通账户、设置默认密码或打开配对窗口。</p>
      {entry !== 'ready' && <button className="ferro-overview__button" type="button" disabled={busy}
        onClick={() => { void findEntry(); }}>{entry === 'closed' ? '重新检查登录入口' : '检查登录入口'}</button>}
      {entry === 'ready' && !canLogout && <form method="post" autoComplete="off"
        onSubmit={(event) => { void signIn(event); }} className="ferro-inline-form">
        <label>本机管理员 <input ref={account} maxLength={128} autoComplete="off" spellCheck={false} required disabled={busy} /></label>
        <label>口令 <input ref={password} type="password" maxLength={1024} autoComplete="off" required disabled={busy} /></label>
        <button className="ferro-overview__button" type="submit" disabled={busy}>登录设备</button>
      </form>}
      {canLogout && <>
        <p><button className="ferro-overview__button" type="button" disabled={busy}
          onClick={() => { void checkRead(); }}>检查设备状态读取权限</button></p>
        <p><button className="ferro-overview__button" type="button" disabled={busy}
          onClick={() => { void signOut(); }}>注销本次会话</button></p>
        <a href="/">返回总览</a>
      </>}
      <p className="ferro-diag__hint">离开或重载后，本页不保留注销凭据，也不会自动登录或注销。设备继续管理原会话及其有效期。</p>
    </> : <p>请在顶层页面打开受信的设备 HTTPS 地址。此处不会发送账户或口令。</p>}
    <p role="status">{message}</p>
    <p className="ferro-diag__hint">离线首用需要设备侧可信动作授权，当前网页不开放首次配对。</p>
  </section>;
}
