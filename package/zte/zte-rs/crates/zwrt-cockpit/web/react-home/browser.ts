// SPDX-License-Identifier: GPL-2.0-only
export function secureCredentialOrigin(): boolean {
  return location.protocol === 'https:' ||
    ['127.0.0.1', '[::1]', 'localhost'].includes(location.hostname);
}

export function registerShellWorker(): void {
  if ('serviceWorker' in navigator && secureCredentialOrigin()) {
    navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' }).catch(() => {});
  }
}

export function atPageReady(boot: () => void): void {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
  else boot();
}
