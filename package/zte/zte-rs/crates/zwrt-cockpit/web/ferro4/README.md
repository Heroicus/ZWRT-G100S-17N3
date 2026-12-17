# FerroOS React management site

Build with Node 22+ and the pinned npm lock:

`npm ci --ignore-scripts` then `npm test && npm run build`. Only the files
in `dist/` are embedded or served. The build reports actual raw Home and
complete core sizes; settings are only imported when navigated to. No
proprietary UI templates, external fonts, off-device telemetry, credential
stores, fallback LuCI requests, additional daemons or service worker are used.

The opt-in entry belongs in a protected first-party static path. It does not
replace the existing release's management path. The packaged entry uses
no transport by default. The installation owner supplies an authenticated
same-origin adapter in `src/transport.mjs`, or imports `mount` from the app
custom entry. The adapter exposes `authorize(exactMethod)`,
`invoke(exactMethod, typedBody, abortSignal)`, and a per-session
`revoked:AbortSignal`. It must set independent permissions for reads,
preview, apply and recovery, never leak legacy browser credentials, and
enforce current-session, CSRF and bounded receipt checks natively.
No authorization is manufactured by the browser. The public d772 source
did not have this adapter. Only the opt-in read-only `ferro4` rpcd producer
can attest uptime and one WAN interface; it does not grant permission to
edit. Package inventory is distinct from signed feed availability and installability.

Six primary routes and their secondary sections are independent of old LuCI.
Unsupported views show Unknown. Future authorized WAN edits require a real
pinned revision; preview never reports a change, and apply/recovery completion
requires the exact transaction and new/prior confirmed generation readback.
The multi-WAN editor accepts separate provisional PPPoE plans on one VLAN
but does not validate carrier provisioning, bridge ownership, or connectivity.
