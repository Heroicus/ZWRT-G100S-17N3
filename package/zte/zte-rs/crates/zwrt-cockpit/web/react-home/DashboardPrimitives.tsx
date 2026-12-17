// SPDX-License-Identifier: GPL-2.0-only
// SidebarProvider / inset / SiteHeader and the Card slots are adapted from MIT shadcn/ui.
// Exact upstream provenance and the unmodified license notice are in LICENSE.shadcn.
import { useRef, useState, type ComponentProps, type ReactNode } from 'react';
import { DashboardIcon } from './DashboardIcons';
import { NAVIGATION, type Screen } from './navigation';
import { LoginLink, ProductNavigation, useCurrentSection } from './ProductNavigation';

const classes = (base: string, extra?: string) => extra ? base + ' ' + extra : base;

function SidebarProvider({ children, compact }: { children: ReactNode; compact: boolean }) {
  return <div data-slot="sidebar-wrapper" className="ferro-dash" data-compact={compact ? 'true' : 'false'}>{children}</div>;
}

function SidebarInset({ children }: { children: ReactNode }) {
  // The static document already provides the main landmark.
  return <div data-slot="sidebar-inset" className="ferro-dash__workspace">{children}</div>;
}

function MobileNavigation({ active, section }: { active: Screen; section?: string }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  return <div className="ferro-dash__mobile-navigation" onBlur={(event) => {
    if (open && !event.currentTarget.contains(event.relatedTarget)) setOpen(false);
  }} onKeyDown={(event) => {
    if (open && event.key === 'Escape') {
      event.preventDefault();
      setOpen(false);
      trigger.current?.focus();
    }
  }}>
    <button type="button" ref={trigger} className="ferro-dash__mobile-toggle"
      aria-controls="ferro-dash-mobile-menu" aria-expanded={open} aria-label={open ? '关闭导航菜单' : '打开导航菜单'}
      onClick={() => setOpen(!open)}>
      <DashboardIcon glyph="sidebar" />菜单
    </button>
    <div id="ferro-dash-mobile-menu" className="ferro-dash__mobile-menu" hidden={!open}>
      {open && <>
        <ProductNavigation active={active} section={section} scope="mobile" withIcons onNavigate={() => {
          setOpen(false);
          trigger.current?.focus({ preventScroll: true });
        }} />
        <LoginLink className="ferro-dash__mobile-account" />
      </>}
    </div>
  </div>;
}

export function DashboardShell({ active, children }: { active: Screen; children: ReactNode }) {
  const [compact, setCompact] = useState(false);
  const currentSection = useCurrentSection(active);
  return <SidebarProvider compact={compact}>
    <aside data-slot="sidebar" className="ferro-dash__sidebar">
      <a href="/" className="ferro-dash__brand">
        <img src="/icon.svg" alt="" width="32" height="32" />
        <span className="ferro-dash__brand-copy"><strong>FerroOS</strong><small>本机管理</small></span>
      </a>
      <div id="ferro-dash-sidebar" className="ferro-dash__menu">
        <p className="ferro-dash__menu-label">管理导航</p>
        <ProductNavigation active={active} section={currentSection?.id} scope="desktop" withIcons />
      </div>
    </aside>
    <SidebarInset>
      <header data-slot="site-header" className="ferro-dash__bar">
        <a href="/" className="ferro-dash__mobile-brand">
          <img src="/icon.svg" alt="" width="26" height="26" /><strong>FerroOS</strong>
        </a>
        <button type="button" className="ferro-dash__trigger" aria-controls="ferro-dash-sidebar"
          aria-expanded={!compact} aria-label={compact ? '展开导航' : '收起导航'} onClick={() => setCompact(!compact)}>
          <DashboardIcon glyph="sidebar" />
        </button>
        <span className="ferro-dash__bar-separator" aria-hidden="true" />
        <span className="ferro-dash__crumb">
          {NAVIGATION[active].title}
          {currentSection && <small className="ferro-dash__crumb-section"><span aria-hidden="true"> / </span>{currentSection.title}</small>}
        </span>
        <div className="ferro-dash__bar-actions"><LoginLink /></div>
        <MobileNavigation active={active} section={currentSection?.id} />
      </header>
      <div className={active === 'overview' ? 'ferro-home ferro-dash__main' : 'ferro-home ferro-product ferro-dash__main'}>
        <div className="ferro-home__content ferro-dash__content">{children}</div>
      </div>
    </SidebarInset>
  </SidebarProvider>;
}

export function PageHeading({ title, description }: { title: string; description?: string }) {
  return <header className="ferro-home__header ferro-dash__heading">
    <h1>{title}</h1>
    {description && <p>{description}</p>}
  </header>;
}

export function Card({ className, ...props }: ComponentProps<'article'>) {
  return <article data-slot="card" className={classes('ferro-home__card ferro-dash__card', className)} {...props} />;
}

export function CardHeader({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="card-header" className={classes('ferro-dash__card-head', className)} {...props} />;
}

export function CardTitle(props: ComponentProps<'h2'>) {
  return <h2 data-slot="card-title" {...props} />;
}

export function CardDescription(props: ComponentProps<'p'>) {
  return <p data-slot="card-description" {...props} />;
}

export function CardAction(props: ComponentProps<'div'>) {
  return <div data-slot="card-action" {...props} />;
}

export function CardContent(props: ComponentProps<'div'>) {
  return <div data-slot="card-content" {...props} />;
}

export function CardFooter(props: ComponentProps<'div'>) {
  return <div data-slot="card-footer" {...props} />;
}

export function Surface({ id, title, children, className }: { id?: string; title?: string; children: ReactNode; className?: string }) {
  return <section data-slot="card" id={id} aria-labelledby={id && title ? id + '-title' : undefined}
    className={classes('ferro-home__card ferro-product__panel ferro-dash__card', className)}>
    {title && <CardHeader><CardTitle id={id ? id + '-title' : undefined}>{title}</CardTitle></CardHeader>}
    <CardContent>{children}</CardContent>
  </section>;
}
