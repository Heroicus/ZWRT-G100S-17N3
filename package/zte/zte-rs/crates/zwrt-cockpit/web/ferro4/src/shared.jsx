// SPDX-License-Identifier: GPL-2.0-only
import React, { useEffect, useState } from 'react';
import { ask } from './device.mjs';

export function useRead(transport, method, decode, input = undefined) {
  const [read, setRead] = useState({kind:'unavailable'});
  useEffect(() => {
    let ctrl = null;
    const blocked = () => setRead({kind:'unavailable'});
    function pause() {
      ctrl?.abort();
      ctrl = null;
      blocked();
    }
    function load() {
      pause();
      if (!transport || transport.revoked?.aborted || document.hidden || !transport.authorize(method)) return;
      const signal = ctrl = new AbortController();
      setRead({kind:'loading'});
      void ask(transport,method,input,signal.signal,decode).then((result) => {
        if (ctrl === signal && !document.hidden) setRead(result);
      });
    }
    const resume = (ev) => { if (ev.persisted) load(); };
    transport?.revoked?.addEventListener('abort',pause,{once:true});
    window.addEventListener('pagehide',pause);
    window.addEventListener('pageshow',resume);
    document.addEventListener('visibilitychange',load);
    load();
    return () => {
      ctrl?.abort();
      ctrl = null;
      transport?.revoked?.removeEventListener('abort',pause);
      window.removeEventListener('pagehide',pause);
      window.removeEventListener('pageshow',resume);
      document.removeEventListener('visibilitychange',load);
    };
  }, [transport,method,decode,input]);
  return read;
}

const message = {
  loading:'正在读取设备…', unauthenticated:'需要有效的本机管理会话。',
  forbidden:'当前会话未获授权。', conflict:'配置已变化，请重新读取。',
  unavailable:'暂未取得可信设备上报。',
};
export const summary = (read) => message[read.kind] ?? '';
export function Facts({ values }) {
  return <dl className="facts">{values.map(([label,value]) =>
    <div key={label}><dt>{label}</dt><dd>{value ?? '未知'}</dd></div>)}</dl>;
}
export function Card({ title, description, action, children, className = '', id }) {
  return <section className={'panel ' + className} id={id}><header><div>
    <h2>{title}</h2>{description && <p>{description}</p>}
  </div>{action}</header>{children}</section>;
}
export function Pill({ children,tone }) {
  return <span className={'pill' + (tone ? ' ' + tone : '')}>{children ?? '未知'}</span>;
}
export function Hint({ label, children }) {
  return <details className="inline-hint"><summary aria-label={label}>!</summary><p>{children}</p></details>;
}
