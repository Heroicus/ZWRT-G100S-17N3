# Network Overview: React Home

The default Cockpit route is the lightweight React Network Overview. Left groups and the status/next-step-first
layout take their cues from the f41-era LuCI home at
`package/zte/luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js`
(`NAV_GROUPS`, `ROUTE_META`, and the 网络总览 view). The existing X-Ray, PON, WAN, Wi-Fi
and maintenance screens remain in their separate diagnostics shell. Home links only navigate existing
sections; they do not submit configuration, enable a setting, or talk to a device.

The UI mounts with React and ReactDOM `createRoot`, built from strict TypeScript source
with TypeScript 5.9.3 and Bun 1.3.11. Author-time dependencies are exactly pinned in
`package-lock.json`. React, ReactDOM and Scheduler MIT license notices are included in
the bundled JS. The production static package ships browser assets separately from the core,
not Bun, Node, npm or a new service. Build after procuring the pinned registry.npmjs.org packages into a
local npm cache; the production asset step itself makes no network request:

```sh
sh tools/build_react_home.sh /absolute/path/to/npm-cache
```

The helper uses `npm ci --offline --ignore-scripts` with an isolated temporary
directory, runs the strict JSX check and emits TypeScript's production JSX before bundling, then
regenerates the gzip assets and Rust manifest. Run twice from the same inputs with
the pinned tools to compare exact hashes. The existing 256 KiB core gzip asset budget still
applies. The minimal TypeScript-only model/controller can be tested separately with
`tsc -p web/react-home/tsconfig.model.json --outDir /tmp/ferro-home-model`, then set
`FERRO_HOME_MODEL_DIST=/tmp/ferro-home-model` and run
`node --test tests/ui/test_cockpit_react_home_model.cjs` from the repo root.

Packaged React telemetry (Home, Hardware, Network, Fiber, Diagnosis and the
maintenance report) reads only the fixed same-origin HTTPS `GET /api/v2/xray`
and `GET /api/v2/flight/history` (with an optional exact backward cursor).
The shared reader does not follow redirects or allocate beyond 4/32 KiB. It
requires the exact response URL, no-store, the native read-only schema and
`X-Ferro-Read: frread1` from the correlated authorized uhttpd carrier. It
does not load the engineering transport, reuse a bearer, invent a board or
accept telemetry from an unmounted carrier. Usual device credentials remain
browser-managed same-origin cookies; the reader never accesses their value.
No SSE, simulation or WAN port-role fallback. PON requires the typed schema-1 publisher receipt; its
source age is accounted separately from other producers. Connection/auth
failure, missing/malformed/unsupported evidence, and expired observations are
Unknown. Native X-Ray can provide one enrolled netifd outlet's phase and availability
flag, not Internet reachability, configured service count, or a new write
grant. Home, Network and Diagnosis / Now share the same bounded evidence
model (including watcher epoch, device boot and per-role publisher floor). The browser discards
late old-session responses and does not read while Home or the page is hidden.
Known BOOTTIME boot epochs separate source stamps; once known, a missing epoch
cannot downgrade the viewer. On a boot transition the previous values clear
immediately, and only a second advancing GET authorized by the current device
can show status again. If the current device denies that request, the viewer
stops polling until an explicit reconnect or authorized return. Transient
outage cannot refresh a prior publisher stamp. With evidenced active PON or netifd cadence
it polls once per completed second; otherwise it backs off to four seconds,
with a small bounded offset to avoid a repeatedly busy producer slot. Home never loads the diagnostics JS/SSE; following a link
navigates to its original route. The independent production uhttpd package
installs one uncompressed representation per asset. Home is limited to a
300 KiB actual cold download; the necessary core asset union is limited to
400 KiB of deduplicated raw files. No worker install preloads anything.

Once this worker controls the page, Home and its initial resources always
go to the local device, bypassing both HTTP cache and CacheStorage. A
device error is returned unchanged; losing the local link yields the
browser's unavailable state, not a previous Home shell. Internet access
is not needed as long as the device service is reachable. Some separately
opened legacy pages retain their compatibility cache. The API, Probe and
independent rescue routes do not depend on a cached response. A previously
installed worker that has not yet updated is not claimed to be removed.
The source inventory is not a cold browser measurement:
initial API bytes, transfer headers and repeated requests are checked in acceptance.
Unloading the browser bundle preserves a static Unknown view and the other tabs.

Host tests cover parser, auth/transport/expiry, immutable packaged assets and
native Rust dispatcher → sampler fixtures. A synthetic preview is not validation
on an OLT/router, image/board certification, or a release decision.

`/login` and `/system#account` check the exact device HTTPS session carrier before
showing its login form, and again before submitting. The credential-free
check sends no cookie or identity. Only an intentional local administrator
login uses the native Ferro session POST. The device owns the HttpOnly cookie;
React retains the separate logout proof only in the current page's memory.
A 204 must match the exact basic HTTPS URL, no-store and carrier marker,
and have no body or a stream already at EOF on the first read. An
unexpected chunk, late reply, aborted stream or missing marker cannot open
the form or confirm logout. Tab hiding clears the form and cancels pending
requests. The optional post-login check makes a single separate native
X-Ray read on explicit request. A successful read is historical evidence
only, not write permission. An unrecognized session (401) prompts a new
login without asserting that the server session was revoked. A 403 or
unavailable service does not show a stale positive result.
The optional browser regression runs on a temporary HTTPS loopback server
with an isolated profile, ephemeral certificate pin and synthetic identity:
set `FERRO_DASHBOARD_WEB` to the absolute generated web directory and
`FERRO_CHROME` to the local Chrome executable, then run
`node --test tests/ui/test_cockpit_session_https.cjs`. It uses OpenSSL and
real browser network responses, not the production credential provider.
There is no legacy bearer or login fallback, and an unsupported or failed
carrier does not become an offline enrollment page. The old engineer shell
keeps its separate compatibility credential flow. Neither the React bundle
nor the read-only X-Ray API activates or proves the native session provider.

`/settings` remains a read-only React bookmark for the LAN section. It shows
Unknown and does not call a settings endpoint while the native authorized LAN
read is absent. Its injected reader uses the existing confirmed projection
contract: first confirm HEAD, then read exactly that generation. A native
commit or restore is recognized only with a correlated terminal and matching
confirmed readback. Cleanup pending and uncertain commits never become
success, rollback, or an automatic retry. No browser writer or confirmation
transport is registered here. The old experimental read-only adapter does
not establish kernel reachability, WAN, DHCP, or firewall state.

The standalone hardware view accepts both the older typed conntrack record
and the compact native `[age_ms, hardware, total]` form on a read-only frame.
The compact form needs the supported board and the same device boot and typed
BOOTTIME anchor; ZCAM does not have to measure a table for that clock to be
usable. An absent scan remains Unknown. A complete scan with `0/0` shows zero
connections, not a percentage or traffic share.

Flight binds every older page to the exact device boot, recorder incarnation,
actual start, and exclusive cursor of the open page. A new recorder on the
same boot resets the view; it cannot make earlier buckets belong to its run.
A native recorder with a verified start but unavailable epoch entropy still
allows viewing the latest page, but does not permit linking another page.
The packaged reader does not accept the separate adapter that omits both
lifetime fields. The UI marks
unknown pre-start buckets, without inferring the length of an interruption or
copying current measurements into earlier rows.

On the latest Flight page only, the separately labelled current extension
cgroup panel displays authorized Linux memory-accounting and limit receipts
or Unknown. It does not write, change an admission limit, refresh a history
row, or treat cgroup usage, a kernel threshold or an OOM count as measured
PSS, a product fuse event, or permission to raise the default 64 MiB PSS budget.

The existing maintenance download uses one strict same-origin HTTPS GET to
native X-Ray. It requires the read-carrier marker, no-store, and a bounded
native response. The file contains only support class, complete connection
counts, ZCAM slots, and source ages if available. It contains no addresses,
device identifiers, credentials, private logs, or raw response and cannot
restore configuration. Without usable hardware evidence, it produces no
file. The UI reports only that it requested a browser download, not completion.

The root, diagnostics, LAN settings and operations have separate, fixed ESM
entry files and one pinned local React runtime. Only Home and the shared runtime
are in the cold Home cohort. The legacy engineer shell keeps previous URLs;
the old firmware bookmark links to an information-only React page, with
no file input, upload or install path. The independent rescue guide needs no React,
credentials, service worker or API to display its read-only instructions.

### Dashboard source selection

The six product routes use the inset layout from upstream shadcn/ui
`dashboard-01`, pinned to commit
`c666d3cf934de461faf5ebfb24717cf06ab3bbd5`:

- `apps/v4/registry/new-york-v4/blocks/dashboard-01/page.tsx` and
  `components/site-header.tsx` for the sidebar, inset and site header;
- `apps/v4/registry/new-york-v4/ui/card.tsx` for native Card slots.

`DashboardPrimitives.tsx` adapts these to the current React/TypeScript/Bun
build and scoped plain CSS. The product already owns the HTML main landmark.
No upstream sample data, chart runtime, Tailwind/Next.js, external fonts,
remote paths, additional lockfile dependencies or ForgeUI code are included.
The MIT notice is preserved in `LICENSE.shadcn` and in the generated Home
and product bundles. The active-apps card intentionally does not call the
legacy RPC or import any LuCI session. The two local compatibility links
preserve the original independently authenticated app sheet and list. The
React component can present a dialog when given verified observations, but
the current production transport supplies none, so the UI reports unavailable.
The official reference is <https://ui.shadcn.com/blocks#dashboard-01>.

The existing `web/icon.svg` is the textless static derivative of the project
owner's supplied `holographic_ai_core.svg`. Only its blue circle and line
geometry is present. The brand, favicon, and manifest reuse that one URL
and have no animated or external resources.

`系统 → 插件市场` selects the independent `/system#store` React view,
not a link to the old LuCI store. Only this selection mounts the market.
The catalogue projection accepts one bounded page at a time from the
companion Rust read-only model. Inventory and signed-index availability
are independent; neither an architecture match nor an entry in the index
establishes installability. The four synthetic contract examples live only
in `tests/ui/fixtures/ferro-store/catalog.json`. No authorized browser
carrier for that source is mounted yet: the production view receives no
page, displays unknown, and never initiates package reads, uploads or
changes. This is not legacy plugin or package installation support. The fixed mihomo
owner exposes a separately testable result adapter: owner revision must
advance by exactly one and match the authorized operation. It does not
infer installs from the catalogue or perform an install by itself.
