// SPDX-License-Identifier: GPL-2.0-only
import { createRoot } from 'react-dom/client';
import { atPageReady, registerShellWorker } from './browser';
import { FirmwareInformation, Maintenance } from './Operations';

atPageReady(() => {
  const maintenance = document.getElementById('react-maintenance-root');
  const upgrade = document.getElementById('react-upgrade-root');
  if (maintenance) createRoot(maintenance).render(<Maintenance />);
  else if (upgrade) createRoot(upgrade).render(<FirmwareInformation />);
  else return;
  registerShellWorker();
});
