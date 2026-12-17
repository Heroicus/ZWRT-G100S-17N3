// SPDX-License-Identifier: GPL-2.0-only
import type { Screen } from './navigation';

type Glyph = Screen | 'sidebar' | 'fiber' | 'devices' | 'apps' | 'arrow' | 'notice' | 'account' | 'shortcuts';

const paths: Record<Glyph, string> = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  network: 'M3 14h18v6H3z M7 17h.01 M10 17h.01 M15 9V4 M19 9V4 M3 14l2-4h14l2 4',
  wireless: 'M3 9a14 14 0 0 1 18 0 M6 12a9 9 0 0 1 12 0 M9 15a5 5 0 0 1 6 0 M12 19h.01',
  fiber: 'M3 12h4l2-5 4 10 2-5h6 M3 4h18v16H3z',
  diagnosis: 'M3 12h4l3-7 4 14 3-7h4',
  system: 'M4 7h16 M8 4v6 M4 12h16 M16 9v6 M4 17h16 M10 14v6',
  sidebar: 'M9 5v14 M3 5h18v14H3z',
  devices: 'M3 4h13v10H3z M9 14v4 M6 18h6 M17 9h4v11h-4z M19 17h.01',
  apps: 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 17h6 M17 14v6',
  arrow: 'M5 12h14 M13 6l6 6-6 6',
  notice: 'M12 22a10 10 0 1 1 0-20 10 10 0 0 1 0 20z M12 11v6 M12 7h.01',
  account: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M5 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1',
  shortcuts: 'M13 3 5 14h6l-1 7 9-11h-6z',
};

export function DashboardIcon({ glyph }: { glyph: Glyph }) {
  return <svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round"><path d={paths[glyph]} /></svg>;
}
