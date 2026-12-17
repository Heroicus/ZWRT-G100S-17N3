// SPDX-License-Identifier: GPL-2.0-only
import React, { lazy, Suspense, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { GROUPS, href, route } from './navigation.mjs';
import { Dashboard } from './overview.jsx';

const Secondary = lazy(() => import('./settings.jsx'));
const icons = {
  overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  network:'M3 14h18v6H3zM7 17h.01M10 17h.01M4 13l2-4h12l2 4M15 9V4M19 9V4',
  wireless:'M3 9a14 14 0 0 1 18 0M6 12a9 9 0 0 1 12 0M9 15a5 5 0 0 1 6 0M12 19h.01',
  fiber:'M3 12h4l2-5 4 10 2-5h6M3 4h18v16H3z',
  diagnosis:'M3 12h5l3-7 3 14 3-7h4',
  system:'M4 6h16M8 3v6M4 12h16M16 9v6M4 18h16M10 15v6',
};
function Icon({ name }) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={icons[name]}/></svg>;
}
function Brand() {
  return <a className="brand" href={href('overview')}><span className="mark" aria-hidden="true">F</span>FerroOS</a>;
}
function Menu({ current, onFollow }) {
  return <nav aria-label="主要导航" className="nav">
    <p>本机管理</p>
    <ul>{GROUPS.map(([id,label,icon,sections]) => <li key={id}>
      <a className="primary" href={href(id)} onClick={onFollow}
        aria-current={current.group === id ? 'page' : undefined}><Icon name={icon}/>{label}</a>
      {current.group === id && sections.length > 0 && <ul className="branch">{sections.map(([key,title]) => <li key={key}>
        <a className="secondary" href={href(id,key)} onClick={onFollow}
          aria-current={current.section === key ? 'location' : undefined}>{title}</a>
      </li>)}</ul>}
    </li>)}</ul>
  </nav>;
}
const descriptions = {
  overview:'查看光纤、网络状态与下一步建议。',
  network:'查看宽带连接、局域网和网口。',
  wireless:'管理本机无线和访客网络。',
  fiber:'查看接入光纤、全光组网与电视业务。',
  diagnosis:'检查当前连接，或回看刚才的异常。',
  system:'管理插件、设备账号、固件和维护。',
};
function App({ transport }) {
  const [current,setRoute] = useState(() => route(location.hash));
  const [menu,setMenu] = useState(false);
  useEffect(() => {
    const follow = () => {
      const next = route(location.hash);
      setRoute(next);
      setMenu(false);
      document.title = next.title + ' · FerroOS';
    };
    window.addEventListener('hashchange', follow);
    follow();
    return () => window.removeEventListener('hashchange', follow);
  }, []);
  return <div className="shell">
    <aside className="sidebar"><Brand/><Menu current={current}/></aside>
    <div>
      <header className="bar">
        <span className="title-line">FerroOS<span>{current.title}</span></span>
        <details className="mobile-nav" open={menu} onToggle={(e)=>setMenu(e.currentTarget.open)}>
          <summary className="menu-toggle">菜单</summary>
          {menu && <div className="mobile-panel"><Menu current={current} onFollow={()=>setMenu(false)}/></div>}
        </details>
      </header>
      <main className="page">
        <header className="heading"><h1>{current.group === 'overview' ? '网络总览' : current.title}</h1><p>{descriptions[current.group]}</p></header>
        {current.sections.length > 0 && <nav className="group-nav" aria-label={current.title + '分区'}>
          {current.sections.map(([id,label]) => <a key={id} href={href(current.group,id)}
            aria-current={current.section === id ? 'location' : undefined}>{label}</a>)}
        </nav>}
        {current.group === 'overview' ? <Dashboard transport={transport}/>
          : <Suspense fallback={<p role="status">正在打开页面…</p>}>
            <Secondary key={current.group + '/' + current.section} current={current} transport={transport}/>
          </Suspense>}
      </main>
    </div>
  </div>;
}

// Mount with the trusted local transport supplied by firmware packaging. No
// provider is inferred from a browser global, query, password or sample.
export function mount(element, transport = null) {
  const root = createRoot(element);
  root.render(<App transport={transport}/>);
  return () => root.unmount();
}
