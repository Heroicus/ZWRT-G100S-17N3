// SPDX-License-Identifier: GPL-2.0-only
import type { HomeConnection } from './connection';
import { CockpitHome, type CockpitNavigation } from './Home';
import { DashboardShell } from './DashboardPrimitives';

export function OverviewShell({ connection, navigate }: CockpitNavigation & { connection: HomeConnection }) {
  return <DashboardShell active="overview">
    <CockpitHome connection={connection} navigate={navigate} />
  </DashboardShell>;
}
