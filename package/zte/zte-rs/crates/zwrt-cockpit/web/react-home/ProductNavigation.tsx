// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useState, type MouseEvent } from 'react';
import { DashboardIcon } from './DashboardIcons';
import { NAVIGATION, type ProductScreen, type Screen } from './navigation';

const LOGIN = '/login';
const screens = Object.keys(NAVIGATION) as Screen[];
export function useCurrentSection(screen: Screen) {
  function fromLocation() {
    if (typeof window === 'undefined') return null;
    let hash = window.location.hash;
    if (!hash && screen === 'network' && /^\/settings(?:\/|\.html)?$/.test(window.location.pathname)) hash = '#lan';
    if (screen === 'diagnosis') {
      if (hash === '#history') return { id: 'checks', title: '最近 17 分钟' };
      if (hash === '#now') hash = '#checks';
    }
    return NAVIGATION[screen].sections.find((section) => '#' + section.id === hash) ?? null;
  }
  const [section, setSection] = useState(fromLocation);
  useEffect(() => {
    const follow = () => setSection(fromLocation());
    follow();
    window.addEventListener('hashchange', follow);
    window.addEventListener('popstate', follow);
    return () => {
      window.removeEventListener('hashchange', follow);
      window.removeEventListener('popstate', follow);
    };
  }, [screen]);
  return section;
}

export function ProductNavigation({ active, withIcons = false, scope, section, onNavigate }: {
  active: Screen;
  withIcons?: boolean;
  scope?: 'desktop' | 'mobile';
  section?: string;
  onNavigate?: () => void;
}) {
  const [opened, setOpened] = useState<Partial<Record<Screen, boolean>>>({});
  function follow(event: MouseEvent<HTMLAnchorElement>) {
    if (!event.defaultPrevented && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      onNavigate?.();
    }
  }
  function primary(id: Screen) {
    const item = NAVIGATION[id];
    return <a key={id} href={item.href} className={id === active ? 'ferro-home__current' : undefined}
      aria-current={id === active ? 'page' : undefined} onClick={follow}>{withIcons ? <>
        <DashboardIcon glyph={id} /><span className="ferro-dash__nav-label">{item.title}</span>
      </> : item.title}</a>;
  }

  return <nav className="ferro-home__side ferro-primary" aria-label="主要导航">
    {!scope ? screens.map(primary) :
      <ul className="ferro-primary__groups">
        {screens.map((id) => {
          const item = NAVIGATION[id];
          const child = item.sections;
          const expanded = opened[id] ?? (id === active);
          const branch = 'ferro-nav-' + scope + '-' + id;
          return <li key={id} className="ferro-primary__group">
            <div className="ferro-primary__row">
              {primary(id)}
              {child.length > 0 && <button type="button" className="ferro-primary__toggle"
                aria-controls={branch} aria-expanded={expanded}
                aria-label={(expanded ? '收起' : '展开') + item.title + '子菜单'}
                onClick={() => setOpened((prior) => ({ ...prior, [id]: !(prior[id] ?? (id === active)) }))}>
                <span aria-hidden="true" />
              </button>}
            </div>
            {child.length > 0 && <ul id={branch} className="ferro-primary__children" hidden={!expanded}>
              {expanded && child.map(({ id: key, title }) => <li key={key}>
                <a href={item.href + '#' + key} onClick={follow}
                  className={key === 'store' ? 'ferro-primary__store' : undefined}
                  aria-current={id === active && section === key ? 'location' : undefined}>
                  {key === 'store' && <DashboardIcon glyph="apps" />}{title}
                </a>
              </li>)}
            </ul>}
          </li>;
        })}
      </ul>}
  </nav>;
}

export function LoginLink({ className }: { className?: string }) {
  return <a className={className} href={LOGIN}><DashboardIcon glyph="account" />登录</a>;
}

export function ProductToolbar({ inAccount = false }: { inAccount?: boolean }) {
  return <header className="ferro-overview__bar">
    <div className="ferro-overview__brand"><img src="/icon.svg" alt="" /><strong>FerroOS</strong></div>
    {inAccount ? <span>设备管理</span> : <a href={LOGIN}>登录</a>}
  </header>;
}

export function SectionLinks({ page }: { page: ProductScreen }) {
  const current = NAVIGATION[page];
  const section = useCurrentSection(page);
  return <nav className="ferro-section-nav" aria-label={current.title + '页面项目'}>
    {current.sections.map((item) => <a key={item.id} href={'#' + item.id}
      aria-current={section?.id === item.id ? 'location' : undefined}>
      {item.title}
    </a>)}
  </nav>;
}
