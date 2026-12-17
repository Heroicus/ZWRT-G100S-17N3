/* ZWRT-OS Cockpit · split offline shell */
// SPDX-License-Identifier: GPL-2.0-only
'use strict';

const CACHE_NAME = 'zwrt-cockpit-local-network-v10';
// The packaged overview and everything it loads initially are never drawn
// from a previous boot/site's CacheStorage or the browser's HTTP cache.
const HOME_NETWORK_ONLY = new Set([
  '/', '/index.html', '/react-home.js', '/react-runtime.js',
  '/react-home.css', '/manifest.json', '/icon.svg', '/sw.js',
]);
// The authentication entry must never revive an offline HTML or executable.
const LOGIN_NETWORK_ONLY = new Set(['/login', '/login/', '/login.html', '/react-login.js', '/login.css']);
const HARDWARE_PATHS = new Set(['/observations', '/observations/', '/observations.html']);
const SETTINGS_PATHS = new Set(['/settings', '/settings/', '/settings.html']);
const PRODUCT_PATHS = new Set([
  '/network', '/network/', '/wireless', '/wireless/', '/fiber', '/fiber/',
  '/diagnosis', '/diagnosis/', '/system', '/system/', '/product.html',
]);
const MAINTENANCE_PATHS = new Set(['/maintenance', '/maintenance/', '/maintenance.html']);
const UPGRADE_PATHS = new Set(['/upgrade', '/upgrade/', '/upgrade.html']);
const DIAGNOSTICS_PATHS = new Set([
  '/diagnostics.html', '/diagnostics', '/diagnostics/', '/xray', '/net', '/pon', '/wifi', '/sys',
  '/xray/', '/net/', '/pon/', '/wifi/', '/sys/', '/mesh/nodes', '/mesh/nodes/',
]);
const STATIC_ASSETS = new Set([
  '/app.css', '/app.js', '/transport.js',
  '/react-diagnostics.js', '/react-settings.js', '/react-operations.js',
]);

// Installation makes no asset request, including the Home resources that
// the document has already requested. Only controlled fetch events cache.
self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys
    .filter((key) => key.startsWith('zwrt-cockpit-') && key !== CACHE_NAME)
    .map((key) => caches.delete(key))))
    .then(() => self.clients.claim()));
});

// Explicitly describes this shipped worker's route policy to the optional exact
// same-origin Probe page. It is not a credential or a cryptographic attestation.
self.addEventListener('message', (event) => {
  const request = event.data;
  const client = event.source;
  const port = event.ports?.[0];
  if (!port || !client || client.type !== 'window' || !request ||
      request.type !== 'ferro-probe-policy-v1' || request.endpoint !== '/api/v2/health' ||
      typeof request.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(request.nonce)) return;
  const page = new URL(client.url);
  if (page.origin !== self.location.origin || page.pathname !== '/probe') return;
  port.postMessage({
    type: 'ferro-probe-policy-v1', nonce: request.nonce, endpoint: '/api/v2/health',
    policy: 'same-origin-health-network-passthrough-v1',
  });
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Probe must reach the network even under this worker's root scope.
  if (url.pathname === '/api/v2/health') return;
  // Never intercept live telemetry, REST API, SSE streams, or MCP RPC.
  if (['/api', '/rpc', '/mcp'].some((route) => url.pathname === route || url.pathname.startsWith(route + '/'))) return;
  const navigation = req.mode === 'navigate';
  if (HOME_NETWORK_ONLY.has(url.pathname) || LOGIN_NETWORK_ONLY.has(url.pathname)) {
    // Keep the device's real navigation redirects and error status. Static
    // dependencies must come directly from this origin, not a redirect.
    const options = navigation ? { cache: 'no-store' } : { cache: 'no-store', redirect: 'error' };
    event.respondWith(fetch(req, options).catch(() => Response.error()));
    return;
  }
  if (!navigation && !STATIC_ASSETS.has(url.pathname)) return;
  if (navigation && !HARDWARE_PATHS.has(url.pathname) && !SETTINGS_PATHS.has(url.pathname) &&
      !PRODUCT_PATHS.has(url.pathname) && !MAINTENANCE_PATHS.has(url.pathname) &&
      !UPGRADE_PATHS.has(url.pathname) && !DIAGNOSTICS_PATHS.has(url.pathname)) return;
  // Only the on-demand pages retain their separate compatibility cache slots.
  const cacheKey = !navigation ? url.pathname : HARDWARE_PATHS.has(url.pathname) ? '/observations.html'
    : SETTINGS_PATHS.has(url.pathname) ? '/settings.html'
      : PRODUCT_PATHS.has(url.pathname) ? '/product.html'
        : MAINTENANCE_PATHS.has(url.pathname) ? '/maintenance.html'
          : UPGRADE_PATHS.has(url.pathname) ? '/upgrade.html' : '/diagnostics.html';
  event.respondWith(fetch(req).then(async (res) => {
    if (res.ok && res.type === 'basic') {
      try { await (await caches.open(CACHE_NAME)).put(cacheKey, res.clone()); } catch (_) {}
    }
    return res;
  }).catch(() => caches.match(cacheKey).then((cached) => cached || Response.error())));
});
