// SPDX-License-Identifier: GPL-2.0-only
import { createRoot } from 'react-dom/client';
import { atPageReady, registerShellWorker } from './browser';
import { readNative } from './native-read';
import { HardwareDiagnostics } from './HardwareDiagnostics';

atPageReady(() => {
  const target = document.getElementById('react-diagnostics-root');
  if (!target) return;
  createRoot(target).render(<HardwareDiagnostics read={readNative} />);
  registerShellWorker();
});
