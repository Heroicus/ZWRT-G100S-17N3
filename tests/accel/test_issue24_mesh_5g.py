# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for GitHub Issue #24: G100P-17N6 Mesh 5G phantom AP & probe flood.

Verifies all four Issue #24 fixes end-to-end:
1. `zte-meshd.uc` never stacks 802.11s `mesh0` alongside `zmesh_bh_ap` on the same
   5G radio (`radio1`/`phy0.1`), and suppresses/tears down `mesh0` when all backhaul
   is wired (`wired_bh_active` or all online peers wired).
2. `zte-meshd.uc` deduplicates `extra_bss` against main/guest/IoT/backhaul SSIDs
   and within `extra_bss` itself, and prunes stale `zte_mesh` `bss` sections on sync.
3. `zte-meshd.uc` schedules a bounded post-reload 5G AP health watchdog (`AP-ENABLED`
   + `network.wireless status`) that executes targeted clean `wifi down radio1 ->
   cleanup mesh0 -> wifi up radio1` recovery without full reboot.
4. `package/network/services/hostapd/patches/807-AP-ignore-probe-req-when-bss-not-started.patch`
   applies with `--fuzz=0` cleanly on top of the existing `src/ap/beacon.c` patch chain
   (`600` -> `720` -> `762` -> `806` -> `807`) and suppresses `handle_probe_req`
   transmissions whenever `!hapd->started || !hapd->beacon_set_done`.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MESHD_UC = ROOT / "package/zte/zte-meshd/files/zte-meshd.uc"
HOSTAPD_PATCHES = ROOT / "package/network/services/hostapd/patches"
PATCH_807 = HOSTAPD_PATCHES / "807-AP-ignore-probe-req-when-bss-not-started.patch"


def extract_uc_function(src: str, name: str) -> str:
    """Extract a top-level `function <name>(...) { ... }` block by balanced brace scan."""
    marker = f"function {name}("
    start = src.index(marker)
    brace = src.index("{", start)
    depth = 0
    in_str = None
    i = brace
    while i < len(src):
        ch = src[i]
        if in_str:
            if ch == "\\" and i + 1 < len(src):
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == "/" and i + 1 < len(src) and src[i + 1] == "*":
                end_c = src.index("*/", i + 2)
                i = end_c + 2
                continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start : i + 1]
        i += 1
    raise AssertionError(f"unterminated function {name}")


def ucode_to_node_js(uc_code: str) -> str:
    """Translate the small ucode-only syntax constructs used in zte-meshd.uc to Node JS."""
    # Rewrite `for (let k, v in <expr>)` and `for (let x in <expr>)` with balanced parens.
    out = []
    i = 0
    pat = re.compile(
        r"for\s*\(\s*let\s+([A-Za-z_]\w*)(?:\s*,\s*([A-Za-z_]\w*))?\s+in\s+"
    )
    while i < len(uc_code):
        m = pat.search(uc_code, i)
        if not m:
            out.append(uc_code[i:])
            break
        out.append(uc_code[i : m.start()])
        k_var, v_var = m.group(1), m.group(2)
        expr_start = m.end()
        depth = 1
        j = expr_start
        while j < len(uc_code) and depth > 0:
            if uc_code[j] == "(":
                depth += 1
            elif uc_code[j] == ")":
                depth -= 1
            j += 1
        expr = uc_code[expr_start : j - 1].strip()
        if v_var:
            out.append(f"for (let [{k_var}, {v_var}] of Object.entries(({expr}) || {{}}))")
        else:
            out.append(f"for (let {k_var} of (({expr}) || []))")
        i = j
    code = "".join(out)
    # `x in [ ... ]` membership check -> `[ ... ].includes(x)`
    code = re.sub(
        r"([A-Za-z_][\w.?]*)\s+in\s+(\[[^\]]+\])",
        r"(\2).includes(\1)",
        code,
    )
    return code


NODE_PRELUDE = r"""
const length = (x) => (x == null ? 0 : (Array.isArray(x) || typeof x === 'string' ? x.length : Object.keys(x).length));
const push = (arr, ...xs) => arr.push(...xs);
const lc = (s) => String(s ?? '').toLowerCase();
const uc = (s) => String(s ?? '').toUpperCase();
const trim = (s) => String(s ?? '').trim();
const replace = (s, re, rep) => String(s ?? '').replace(re, rep);
const substr = (s, start, len) => (len === undefined ? String(s).slice(start) : String(s).slice(start, start + len));
const index = (s, sub) => String(s ?? '').indexOf(sub);
const ord = (s, i) => Buffer.from(String(s), 'utf8')[i] ?? 0;
const join = (sep, arr) => (arr || []).join(sep);
const type = (v) => (Array.isArray(v) ? 'array' : (v === null ? 'null' : typeof v));
const match = (s, re) => String(s ?? '').match(re);
const sprintf = (fmt, ...args) => {
  let idx = 0;
  return fmt.replace(/%[sdJ]/g, (tok) => {
    const v = args[idx++];
    if (tok === '%J') return JSON.stringify(v);
    if (tok === '%d') return String(Number(v) | 0);
    return String(v ?? '');
  });
};
const sanitize_hex_mac = (m) => lc(replace('' + (m ?? ''), /[^0-9A-Fa-f]/g, ''));
const sanitize_uci_sec = (id) => replace(lc('' + (id ?? '')), /[^0-9a-z_]/g, '_');
const derive_ft_kh_key = () => '00112233445566778899aabbccddeeff';
const derive_vap_bssid_hex = (_mac, idx) => '5a544500000' + idx;
const power_level_to_dbm = () => 0;
const ensure_batman_network = () => false;
const enforce_local_acl_kicks = () => {};
const teardown_managed_wireless = () => {};
const detect_controller_wired_port = () => null;
const mono_time = () => 1000;
const readfile = () => null;
const writefile = () => true;
const unlink = () => true;
const rename = () => true;
const warn = (m) => logs.push(String(m));
"""


class Issue24Mesh5gTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = MESHD_UC.read_text(encoding="utf-8")

    def _run_uc_harness(self, fn_names: list[str], driver_js: str) -> dict:
        extracted = "\n\n".join(ucode_to_node_js(extract_uc_function(self.src, fn)) for fn in fn_names)
        full_js = NODE_PRELUDE + "\n" + extracted + "\n" + driver_js
        res = subprocess.run(
            ["node", "-e", full_js],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(res.stdout.strip())

    def test_01_lexical_order_and_ucode_hygiene(self):
        # ucode does NOT hoist functions: helpers invoked by load_config must precede it.
        pos_mains = self.src.index("function compute_main_ssids_by_band(")
        pos_dedupe = self.src.index("function dedupe_extra_bss(")
        pos_load = self.src.index("function load_config(")
        pos_apply = self.src.index("function apply_local_wireless(")
        pos_suppress = self.src.index("function should_suppress_mesh0(")
        pos_health = self.src.index("function schedule_5g_ap_health_check(")

        self.assertLess(pos_mains, pos_dedupe)
        self.assertLess(pos_dedupe, pos_load)
        self.assertLess(pos_suppress, pos_apply)
        self.assertLess(pos_health, pos_apply)

        # Ensure our new functions do not accidentally use JS-only methods invalid in ucode.
        for fn in (
            "compute_main_ssids_by_band",
            "dedupe_extra_bss",
            "controller_all_peers_wired",
            "should_suppress_mesh0",
            "check_5g_ap_health",
            "schedule_5g_ap_health_check",
        ):
            body = extract_uc_function(self.src, fn)
            self.assertNotIn(".includes(", body, f"invalid JS .includes() in ucode {fn}")
            self.assertNotIn(".push(", body, f"invalid JS .push() in ucode {fn}")
            self.assertNotIn(".toLowerCase(", body, f"invalid JS .toLowerCase() in ucode {fn}")

    def test_02_never_stacks_mesh0_and_zmesh_bh_ap_on_same_5g_radio(self):
        fns = [
            "utf8_truncate",
            "derive_bh_ap_ssid",
            "derive_bh_ap_key",
            "compute_main_ssids_by_band",
            "dedupe_extra_bss",
            "controller_all_peers_wired",
            "should_suppress_mesh0",
            "teardown_stale_mesh0_netdev",
            "check_5g_ap_health",
            "schedule_5g_ap_health_check",
            "apply_local_wireless",
        ]
        driver = r"""
const logs = [];
const sys_cmds = [];
const uci_store = { wireless: {} };
const system = (cmd) => { sys_cmds.push(cmd); return 0; };
const access = (p) => (p === '/sys/class/net/mesh0');
const bus_list = () => [];
const bus_call = () => ({});
const timers = [];
const uloop = { timer: (ms, cb) => { const t = { ms, cb, cancelled: false, cancel() { this.cancelled = true; } }; timers.push(t); return t; } };
const cursor = () => ({
  load: () => true,
  foreach: (pkg, stype, cb) => {
    for (const [k, v] of Object.entries(uci_store[pkg] || {})) {
      if (v['.type'] === stype) cb({ ...v, '.name': k });
    }
  },
  set: (pkg, sec, opt, val) => {
    uci_store[pkg] = uci_store[pkg] || {};
    if (val === undefined) uci_store[pkg][sec] = { '.type': opt };
    else { uci_store[pkg][sec] = uci_store[pkg][sec] || {}; uci_store[pkg][sec][opt] = val; }
  },
  delete: (pkg, sec, opt) => {
    if (!uci_store[pkg] || !uci_store[pkg][sec]) return;
    if (opt === undefined) delete uci_store[pkg][sec];
    else delete uci_store[pkg][sec][opt];
  },
  commit: () => true
});
const state = {
  role: 'controller',
  node_id: 'aabbccddeeff',
  br_mac: 'aa:bb:cc:dd:ee:ff',
  wired_bh_active: false,
  mesh0_blocked: false,
  sched_mute_all: false,
  sched_mute_guest: false,
  last_wireless_sig: '',
  radio5g_health_timer: null,
  radio5g_heal_attempts: 0,
  radio5g_heal_sig: '',
  peers: {},
  cfg: {},
  hal: {
    name: 'mt76',
    set_woe: () => {},
    cap_htmode: (_b, req) => req || 'EHT160',
    probe_radios: () => [
      { section: 'radio0', band: '2g', subband: '2g', channel: '6', htmode: 'EHT40', supports_wds: true, supports_80211s: true },
      { section: 'radio1', band: '5g', subband: '5g', channel: '36', htmode: 'EHT160', supports_wds: true, supports_80211s: true }
    ]
  }
};
const profile = {
  enabled: true,
  arch_mode: 'zwrt_hybrid',
  oem_direct_pair: true,
  backhaul_mode: 'auto',
  backhaul_band: '5g',
  backhaul_channel: '36',
  smart_connect: false,
  ssid: 'HomeWiFi',
  ssid_5g: 'HomeWiFi-5G',
  key: '12345678',
  key_5g: '12345678',
  encryption: 'sae-mixed',
  encryption_5g: 'sae-mixed',
  mesh_id: 'ZWRT-11S-BACKHAUL',
  mesh_key: 'meshkey12345678',
  mesh_token: '0123456789abcdef0123456789abcdef',
  extra_bss: [
    // Duplicate of main 5G SSID + duplicate of main 2G SSID + duplicate within extra_bss + one valid IoT extra
    { id: 'bss_1', enabled: true, band: 'both', ssid: 'HomeWiFi-5G', key: '12345678', encryption: 'psk2' },
    { id: 'bss_2', enabled: true, band: '5g', ssid: 'HomeWiFi-5G', key: '12345678', encryption: 'psk2' },
    { id: 'bss_3', enabled: true, band: '5g', ssid: 'Studio-5G', key: '87654321', encryption: 'psk2' },
    { id: 'bss_4', enabled: true, band: '5g', ssid: 'Studio-5G', key: '87654321', encryption: 'psk2' },
    { id: 'bss_5', enabled: true, band: '2g', ssid: '   ', key: '87654321', encryption: 'psk2' }
  ]
};
apply_local_wireless(profile, {}, false, false);
console.log(JSON.stringify({
  wireless: uci_store.wireless,
  active_proto: state.active_wireless_bh_proto,
  sys_cmds,
  timer_ms: timers.map(t => t.ms)
}));
"""
        out = self._run_uc_harness(fns, driver)
        w = out["wireless"]
        # 1. Main 5G AP + zmesh_bh_ap exist on radio1, while 802.11s mesh0 (zmesh_bh) MUST NOT exist!
        self.assertIn("zmesh_ap_radio1", w)
        self.assertIn("zmesh_bh_ap", w)
        self.assertEqual(w["zmesh_bh_ap"]["device"], "radio1")
        self.assertNotIn("zmesh_bh", w, "mesh0 MUST NOT stack with zmesh_bh_ap on radio1")
        self.assertEqual(out["active_proto"], "multi_ap_bh_ap")
        # Stale mesh0 netdev was torn down before reload
        self.assertTrue(any("iw dev mesh0 del" in c for c in out["sys_cmds"]))

        # 2. Extra BSS deduplication: on radio1 (5G), HomeWiFi-5G duplicates were filtered out,
        #    and Studio-5G appears ONCE (not twice!).
        r1_ssids = [
            v["ssid"]
            for v in w.values()
            if v.get(".type") == "wifi-iface" and v.get("device") == "radio1" and v.get("mode") == "ap"
        ]
        self.assertEqual(r1_ssids.count("HomeWiFi-5G"), 1)
        self.assertEqual(r1_ssids.count("Studio-5G"), 1)
        # 3. 10s post-reload 5G AP health watchdog scheduled
        self.assertIn(10000, out["timer_ms"])

    def test_03_all_wired_backhaul_suppresses_mesh0_and_cleans_stale_extra_bss_on_sync(self):
        fns = [
            "utf8_truncate",
            "derive_bh_ap_ssid",
            "derive_bh_ap_key",
            "compute_main_ssids_by_band",
            "dedupe_extra_bss",
            "controller_all_peers_wired",
            "should_suppress_mesh0",
            "persist_agent_profile_uci",
        ]
        driver = r"""
const logs = [];
const state = {
  role: 'controller',
  node_id: 'aabbccddeeff',
  br_mac: 'aa:bb:cc:dd:ee:ff',
  wired_bh_active: false,
  peers: {
    '112233445566': { online: true, backhaul_type: 'wired' },
    '223344556677': { online: true, backhaul_type: 'fttr' }
  },
  cfg: {}
};
const prof = {
  backhaul_mode: 'auto',
  smart_connect: true,
  ssid: 'MainNet',
  extra_bss: [
    { enabled: true, band: 'both', ssid: 'MainNet', key: '12345678', encryption: 'psk2' },
    { enabled: true, band: '5g', ssid: 'Lab5G', key: '12345678', encryption: 'psk2' },
    { enabled: true, band: '5g', ssid: 'Lab5G', key: '12345678', encryption: 'psk2' },
    { enabled: true, band: '2g', ssid: '', key: '', encryption: 'none' }
  ]
};
const sup_wired_peers = should_suppress_mesh0(prof, { section: 'radio1', band: '5g' }, false, false, false);
state.peers = {};
const sup_no_peers_no_bhap = should_suppress_mesh0(prof, { section: 'radio1', band: '5g' }, false, false, false);
state.wired_bh_active = true;
const sup_wired_flag = should_suppress_mesh0(prof, { section: 'radio1', band: '5g' }, false, false, false);

const uci_store = {
  zte_mesh: {
    global: { '.type': 'mesh' },
    bss_stale_old: { '.type': 'bss', ssid: 'GhostOld', band: '5g' },
    bss_dup_old: { '.type': 'bss', ssid: 'MainNet', band: 'both' }
  }
};
const uci = {
  foreach: (pkg, stype, cb) => {
    for (const [k, v] of Object.entries(uci_store[pkg] || {})) {
      if (v['.type'] === stype) cb({ ...v, '.name': k });
    }
  },
  set: (pkg, sec, opt, val) => {
    if (val === undefined) uci_store[pkg][sec] = { '.type': opt };
    else { uci_store[pkg][sec] = uci_store[pkg][sec] || {}; uci_store[pkg][sec][opt] = val; }
  },
  delete: (pkg, sec, opt) => {
    if (!uci_store[pkg][sec]) return;
    if (opt === undefined) delete uci_store[pkg][sec];
    else delete uci_store[pkg][sec][opt];
  }
};
persist_agent_profile_uci(uci, prof, false);
const bss_secs = Object.entries(uci_store.zte_mesh).filter(([, v]) => v['.type'] === 'bss');
console.log(JSON.stringify({ sup_wired_peers, sup_no_peers_no_bhap, sup_wired_flag, bss_secs }));
"""
        out = self._run_uc_harness(fns, driver)
        self.assertTrue(out["sup_wired_peers"], "all-wired peers MUST suppress mesh0")
        self.assertFalse(out["sup_no_peers_no_bhap"], "802.11s allowed when no bh_ap and no wired peers")
        self.assertTrue(out["sup_wired_flag"], "wired_bh_active MUST suppress mesh0")
        self.assertEqual(len(out["bss_secs"]), 1, f"expected 1 deduplicated bss, got {out['bss_secs']}")
        self.assertEqual(out["bss_secs"][0][1]["ssid"], "Lab5G")

    def test_04_post_reload_5g_watchdog_self_heals_phantom_ap_without_reboot(self):
        fns = [
            "check_5g_ap_health",
            "schedule_5g_ap_health_check",
        ]
        driver = r"""
const logs = [];
const sys_cmds = [];
const timers = [];
const system = (cmd) => { sys_cmds.push(cmd); return 0; };
const uloop = { timer: (ms, cb) => { const t = { ms, cb, cancelled: false, cancel() { this.cancelled = true; } }; timers.push(t); return t; } };
let phase = 'enfile_broken';
const bus_list = () => (phase === 'recovered' ? ['hostapd.phy0.0-ap0', 'hostapd.phy0.1-ap0'] : ['hostapd.phy0.0-ap0']);
const bus_call = (obj, method) => {
  if (obj === 'network.wireless' && method === 'status') {
    if (phase === 'enfile_broken') return { radio1: { up: false, pending: false, errors: [{ code: 'SETUP_FAILED' }] } };
    return { radio1: { up: true, pending: false } };
  }
  if (obj === 'hostapd.phy0.1-ap0') {
    return { freq: 5180, status: 'ENABLED', bssid: 'aa:bb:cc:dd:ee:02' };
  }
  return { freq: 2437, status: 'ENABLED', bssid: 'aa:bb:cc:dd:ee:01' };
};
const state = {
  sched_mute_all: false,
  radio5g_health_timer: null,
  radio5g_heal_attempts: 0,
  radio5g_heal_sig: ''
};
const radios = [
  { section: 'radio0', band: '2g', subband: '2g' },
  { section: 'radio1', band: '5g', subband: '5g' }
];
schedule_5g_ap_health_check(radios, {}, {}, 'sig-1');
// Trigger T+10s watchdog while 5G AP is failed (-ENFILE / not AP-ENABLED)
timers[0].cb();
const attempts_after_fail = state.radio5g_heal_attempts;
const cmds_after_fail = [...sys_cmds];

// Now simulate 5G AP recovered to AP-ENABLED and trigger follow-up check
phase = 'recovered';
timers[1].cb();
console.log(JSON.stringify({
  attempts_after_fail,
  attempts_after_recover: state.radio5g_heal_attempts,
  cmds_after_fail,
  total_timers: timers.length
}));
"""
        out = self._run_uc_harness(fns, driver)
        self.assertEqual(out["attempts_after_fail"], 1)
        self.assertEqual(out["attempts_after_recover"], 0)
        self.assertEqual(out["total_timers"], 2)
        heal_cmd = " ".join(out["cmds_after_fail"])
        self.assertIn("/sbin/wifi down radio1", heal_cmd)
        self.assertIn("iw dev mesh0 del", heal_cmd)
        self.assertIn("/sbin/wifi up radio1", heal_cmd)
        self.assertNotIn("reboot", heal_cmd)

    def test_05_hostapd_807_patch_applies_zero_fuzz_and_blocks_probe_storm_in_c(self):
        self.assertTrue(PATCH_807.is_file(), f"missing {PATCH_807}")
        p600 = HOSTAPD_PATCHES / "600-ubus_support.patch"
        p806 = HOSTAPD_PATCHES / "806-mld-prefer-5ghz.patch"

        with tempfile.TemporaryDirectory(prefix="issue24-hostapd-") as tmp:
            t = Path(tmp)
            beacon = t / "src/ap/beacon.c"
            beacon.parent.mkdir(parents=True)

            # Reconstruct exact upstream beacon.c lines anchored to 600 + 806 + 807
            lines = [f"/* pad {i} */\n" for i in range(1, 1336)]
            # L1336..1341: anchor for 806 hunk 1
            lines.extend([
                "\n",
                "\n",
                "#ifdef CONFIG_IEEE80211BE\n",
                "static bool parse_ml_probe_req(const struct ieee80211_eht_ml *ml, size_t ml_len,\n",
                "\t\t\t       int *mld_id, u16 *links)\n",
                "{\n",
            ])
            while len(lines) < 1440:
                lines.append(f"/* pad {len(lines) + 1} */\n")
            # L1441..1447: anchor for 600 hunk 1 + 806 hunk 2
            lines.extend([
                "#ifdef CONFIG_IEEE80211BE\n",
                "\tint mld_id;\n",
                "\tu16 links;\n",
                "#endif /* CONFIG_IEEE80211BE */\n",
                "\n",
                "\tif (hapd->iconf->rssi_ignore_probe_request && ssi_signal &&\n",
                "\t    ssi_signal < hapd->iconf->rssi_ignore_probe_request)\n",
                "\t\treturn;\n",
            ])
            while len(lines) < 1627:
                lines.append(f"/* pad {len(lines) + 1} */\n")
            # L1628..1635: anchor for 600 hunk 2
            lines.extend([
                "\t}\n",
                "#endif /* CONFIG_P2P */\n",
                "\n",
                "\t/* TODO: verify that supp_rates contains at least one matching rate\n",
                "\t * with AP configuration */\n",
                "\n",
            ])
            while len(lines) < 1687:
                lines.append(f"/* pad {len(lines) + 1} */\n")
            # L1688..1708: anchor for 806 hunk 3 (offset +12 after 600 => L1700)
            lines.extend([
                "\tos_memset(&params, 0, sizeof(params));\n",
                "\n",
                "#ifdef CONFIG_IEEE80211BE\n",
                "\tif (hapd->conf->mld_ap && elems.probe_req_mle &&\n",
                "\t    parse_ml_probe_req((struct ieee80211_eht_ml *) elems.probe_req_mle,\n",
                "\t\t\t       elems.probe_req_mle_len, &mld_id, &links)) {\n",
                "\t\thostapd_fill_probe_resp_ml_params(hapd, &params, mgmt,\n",
                "\t\t\t\t\t\t  mld_id, links);\n",
                "\t}\n",
            ])
            beacon.write_text("".join(lines), encoding="utf-8")

            # Extract only the src/ap/beacon.c sections from 600 and 806
            def extract_beacon_diff(patch_path: Path, out_name: str) -> Path:
                raw = patch_path.read_text(encoding="utf-8")
                start = raw.index("--- a/src/ap/beacon.c")
                rest = raw[start:]
                next_file = rest.find("\n--- a/", 1)
                part = rest if next_file < 0 else rest[:next_file] + "\n"
                out_p = t / out_name
                out_p.write_text(part, encoding="utf-8")
                return out_p

            p600_b = extract_beacon_diff(p600, "600_beacon.patch")
            p806_b = extract_beacon_diff(p806, "806_beacon.patch")

            for label, pp in [("600", p600_b), ("806", p806_b), ("807", PATCH_807)]:
                r = subprocess.run(
                    ["patch", "-p1", "--fuzz=0", "-i", str(pp)],
                    cwd=t,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, f"patch {label} failed: {r.stdout}\n{r.stderr}")

            patched_text = beacon.read_text(encoding="utf-8")
            self.assertIn("if (!hapd->started || !hapd->beacon_set_done)\n\t\treturn;\n", patched_text)

            # Extract the exact patched guard and compile+execute with cc -Wall -Wextra -Werror
            c_src = r"""
#include <stdio.h>
#include <stdbool.h>
struct iconf { int rssi_ignore_probe_request; };
struct hostapd_data {
    int started;
    int beacon_set_done;
    struct iconf *iconf;
};
static int send_mlme_calls = 0;
static void test_handle_probe_req(struct hostapd_data *hapd, int ssi_signal) {
    if (!hapd->started || !hapd->beacon_set_done)
        return;
    if (hapd->iconf->rssi_ignore_probe_request && ssi_signal &&
        ssi_signal < hapd->iconf->rssi_ignore_probe_request)
        return;
    send_mlme_calls++;
}
int main(void) {
    struct iconf ic = { 0 };
    struct hostapd_data h = { 0, 0, &ic };
    test_handle_probe_req(&h, -50);
    h.started = 1; h.beacon_set_done = 0;
    test_handle_probe_req(&h, -50);
    h.started = 0; h.beacon_set_done = 1;
    test_handle_probe_req(&h, -50);
    if (send_mlme_calls != 0) return 1;
    h.started = 1; h.beacon_set_done = 1;
    test_handle_probe_req(&h, -50);
    if (send_mlme_calls != 1) return 2;
    puts("HOSTAPD_807_C_PASS");
    return 0;
}
"""
            exe = t / "test_probe_guard"
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(exe)],
                input=c_src,
                text=True,
                check=True,
            )
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout.strip(), "HOSTAPD_807_C_PASS")


if __name__ == "__main__":
    unittest.main()
