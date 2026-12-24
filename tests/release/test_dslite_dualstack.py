#!/usr/bin/env python3
"""Regression tests for dual-stack DS-Lite auto-derivation guard and AFTR_DNS_FAIL backoff."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DHCPV6_SCRIPT = ROOT / "package/network/ipv6/odhcp6c/files/dhcpv6.script"
DSLITE_SCRIPT = ROOT / "package/network/ipv6/ds-lite/files/dslite.sh"


class DsLiteDualStackTests(unittest.TestCase):
    def test_shell_syntax_clean(self):
        for path in (DHCPV6_SCRIPT, DSLITE_SCRIPT):
            proc = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"sh -n failed for {path}: {proc.stderr}")

    def _run_dhcpv6_setup(
        self,
        *,
        interface="wan_6",
        device="pppoe-wan",
        aftr="aftr.gd.ct.example.invalid",
        iface_dslite=None,
        ip4_default_route="",
        ip4_dev_addr="",
        parent_ip4="",
    ):
        """Execute real dhcpv6.script setup_interface() against isolated mock helpers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ubus_log = root / "ubus.log"
            ubus_log.write_text("", encoding="utf-8")
            fake_dslite = root / "dslite.sh"
            fake_dslite.write_text("#!/bin/sh\n", encoding="utf-8")

            # Extract function definitions from real dhcpv6.script (skip top-level /lib sources)
            raw = DHCPV6_SCRIPT.read_text(encoding="utf-8")
            body_start = raw.index("has_native_ipv4()")
            body_end = raw.index('case "$2" in')
            funcs = raw[body_start:body_end]

            harness = f'''#!/bin/sh
set -u
export INTERFACE="{interface}"
export AFTR="{aftr}"
export DYNAMIC=1
export ZONE="wan"
export DSLITE_PROTO="{fake_dslite}"
export RA_HOPLIMIT="" RA_MTU="" RA_REACHABLE="" RA_RETRANSMIT=""
export RA_DNS="" RDNSS="" RA_DOMAINS="" DOMAINS=""
export PREFIXES="" USERPREFIX="" RA_ADDRESSES="" ADDRESSES=""
export RA_ROUTES="" NOSOURCEFILTER=0 FAKE_ROUTES=0 EXTENDPREFIX=""
export PASSTHRU="" SERVER=""
export MAPE="" MAPT="" LW4O6=""
export IFACE_MAP="" ZONE_MAP="" ENCAPLIMIT_MAP="" IFACE_MAP_DELEGATE=""
export ZONE_DSLITE="" MTU_DSLITE="" ENCAPLIMIT_DSLITE="" IFACE_DSLITE_DELEGATE=""
export IFACE_464XLAT="" ZONE_464XLAT="" IFACE_464XLAT_DELEGATE=""
{f'export IFACE_DSLITE="{iface_dslite}"' if iface_dslite is not None else 'export IFACE_DSLITE=""'}

cat() {{
    case "$1" in
        /proc/sys/net/ipv6/conf/*/hop_limit) echo 64 ;;
        *) command cat "$@" ;;
    esac
}}
fw3() {{ echo wan; }}
network_generate_iface_iaid() {{ eval "$1=00000001"; }}
network_get_ipaddr() {{
    if [ -n "{parent_ip4}" ] && [ "$2" = "wan" ]; then
        eval "$1='{parent_ip4}'"
        return 0
    fi
    return 1
}}
proto_init_update() {{ :; }}
proto_add_dns_server() {{ :; }}
proto_add_dns_search() {{ :; }}
proto_add_ipv6_prefix() {{ :; }}
proto_add_ipv6_address() {{ :; }}
proto_add_ipv6_route() {{ :; }}
proto_add_data() {{ :; }}
proto_close_data() {{ :; }}
proto_send_update() {{ :; }}

JSON_BUF=""
json_init() {{ JSON_BUF="{{"; }}
json_add_string() {{
    [ "$JSON_BUF" != "{{" ] && JSON_BUF="$JSON_BUF,"
    JSON_BUF="$JSON_BUF\\"$1\\":\\"$2\\""
}}
json_add_boolean() {{
    [ "$JSON_BUF" != "{{" ] && JSON_BUF="$JSON_BUF,"
    local b=false
    [ "$2" = "1" ] && b=true
    JSON_BUF="$JSON_BUF\\"$1\\":$b"
}}
json_close_object() {{ JSON_BUF="$JSON_BUF}}"; }}
json_dump() {{ printf '%s' "$JSON_BUF"; }}

ubus() {{
    printf '%s\\n' "$*" >> "{ubus_log}"
}}

ip() {{
    if [ "$1" = "-4" ] && [ "$2" = "route" ]; then
        printf '%s' "{ip4_default_route}"
        return 0
    fi
    if [ "$1" = "-4" ] && [ "$2" = "-o" ] && [ "$3" = "addr" ]; then
        printf '%s' "{ip4_dev_addr}"
        return 0
    fi
    return 0
}}

{funcs}
setup_interface "{device}"
'''
            script = root / "run_dhcpv6.sh"
            script.write_text(harness, encoding="utf-8")
            proc = subprocess.run(["sh", str(script)], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            calls = [ln for ln in ubus_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            parsed = []
            for ln in calls:
                if "add_dynamic " in ln:
                    parsed.append(json.loads(ln.split("add_dynamic ", 1)[1]))
            return parsed

    def test_dual_stack_native_ipv4_route_skips_auto_dslite(self):
        # 1. Native PPPoE IPv4 default route present + IFACE_DSLITE unset -> MUST NOT derive wan_6_4
        calls = self._run_dhcpv6_setup(
            ip4_default_route="default via 100.110.0.1 dev pppoe-wan proto static \n",
        )
        self.assertEqual(calls, [], f"Dual-stack with native IPv4 route must not create wan_6_4: {calls}")

        # 2. Multi-WAN without default route, but device pppoe-wan has global IPv4 -> MUST NOT derive
        calls_dev = self._run_dhcpv6_setup(
            ip4_dev_addr="12: pppoe-wan inet 100.110.111.195 peer 100.110.0.1/32 scope global pppoe-wan\\n",
        )
        self.assertEqual(calls_dev, [])

        # 3. Parent logical interface `wan` reports IPv4 via network_get_ipaddr -> MUST NOT derive
        calls_parent = self._run_dhcpv6_setup(parent_ip4="100.110.111.195")
        self.assertEqual(calls_parent, [])

    def test_ipv6_only_still_derives_auto_dslite_even_with_existing_ds_route(self):
        # 1. Pure IPv6-only (no IPv4 default route, no device IPv4, no parent IPv4) -> derives wan_6_4
        calls = self._run_dhcpv6_setup()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "wan_6_4")
        self.assertEqual(calls[0]["proto"], "dslite")
        self.assertEqual(calls[0]["peeraddr"], "aftr.gd.ct.example.invalid")
        self.assertTrue(calls[0]["auto_dslite"])

        # 2. Renewal after DS-Lite is already up: default route is `dev ds-wan_6_4` (must be ignored!)
        calls_renew = self._run_dhcpv6_setup(
            ip4_default_route="default dev ds-wan_6_4 proto static \n",
        )
        self.assertEqual(len(calls_renew), 1)
        self.assertEqual(calls_renew[0]["name"], "wan_6_4")
        self.assertTrue(calls_renew[0]["auto_dslite"])

    def test_explicit_iface_dslite_1_custom_and_0_strictly_honored(self):
        # Explicit IFACE_DSLITE=1 overrides native IPv4 presence and omits auto_dslite flag
        calls_one = self._run_dhcpv6_setup(
            iface_dslite="1",
            ip4_default_route="default via 100.110.0.1 dev pppoe-wan proto static \n",
        )
        self.assertEqual(len(calls_one), 1)
        self.assertEqual(calls_one[0]["name"], "wan_6_4")
        self.assertNotIn("auto_dslite", calls_one[0])

        # Explicit custom name overrides native IPv4 presence
        calls_custom = self._run_dhcpv6_setup(
            iface_dslite="my_aftr",
            ip4_default_route="default via 100.110.0.1 dev pppoe-wan proto static \n",
        )
        self.assertEqual(len(calls_custom), 1)
        self.assertEqual(calls_custom[0]["name"], "my_aftr")
        self.assertNotIn("auto_dslite", calls_custom[0])

        # Explicit IFACE_DSLITE=0 never derives even on pure IPv6-only
        calls_zero = self._run_dhcpv6_setup(iface_dslite="0")
        self.assertEqual(calls_zero, [])

    def test_dslite_sh_aftr_dns_fail_exponential_backoff_and_race_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev_log = root / "events.log"
            backoff_dir = root / "backoff"
            backoff_dir.mkdir()

            def run_dslite(*, peeraddr="aftr.invalid", resolve_out="", auto_dslite="0", ip4_route=""):
                ev_log.write_text("", encoding="utf-8")
                harness = f'''#!/bin/sh
INCLUDE_ONLY=1
. "{DSLITE_SCRIPT}"
export DSLITE_BACKOFF_DIR="{backoff_dir}"
export DSLITE_RETRY_DELAY=0

json_get_vars() {{
    mtu=1280
    ttl=64
    peeraddr="{peeraddr}"
    ip6addr="240e:304::1"
    tunlink="wan_6"
    zone="wan"
    weakif=""
    encaplimit=""
    auto_dslite="{auto_dslite}"
}}
proto_add_host_dependency() {{ echo "dep:$*" >> "{ev_log}"; }}
proto_notify_error() {{ echo "err:$1:$2" >> "{ev_log}"; }}
proto_block_restart() {{ echo "block:$1" >> "{ev_log}"; }}
proto_init_update() {{ echo "init:$1:$2" >> "{ev_log}"; }}
proto_add_ipv4_route() {{ echo "route4:$*" >> "{ev_log}"; }}
proto_add_ipv4_address() {{ echo "addr4:$*" >> "{ev_log}"; }}
proto_add_tunnel() {{ :; }}
proto_close_tunnel() {{ :; }}
proto_add_data() {{ :; }}
proto_close_data() {{ :; }}
proto_send_update() {{ echo "send:$1" >> "{ev_log}"; }}
json_add_string() {{ :; }}
json_add_int() {{ :; }}
json_add_object() {{ :; }}
json_close_object() {{ :; }}
json_add_array() {{ :; }}
json_close_array() {{ :; }}
network_get_device() {{ return 1; }}
network_get_ipaddr() {{ return 1; }}
resolveip() {{ printf '%s' "{resolve_out}"; }}
sleep() {{ echo "sleep:$1" >> "{ev_log}"; }}
ip() {{
    if [ "$1" = "-4" ] && [ "$2" = "route" ]; then
        printf '%s' "{ip4_route}"
    fi
    return 0
}}

proto_dslite_setup "wan_6_4" "ds-wan_6_4"
'''
                proc = subprocess.run(["sh", "-c", harness], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                return ev_log.read_text(encoding="utf-8").splitlines()

            # 1. Repeated AFTR_DNS_FAIL applies capped exponential backoff: 15 -> 30 -> 60 -> 120 -> 300 -> 300
            for expected_delay in ("15", "30", "60", "120", "300", "300"):
                evs = run_dslite(resolve_out="")
                self.assertIn("err:wan_6_4:AFTR_DNS_FAIL", evs)
                self.assertIn(f"sleep:{expected_delay}", evs)
                self.assertNotIn("send:wan_6_4", evs)

            # 2. Successful DNS resolution brings up tunnel and resets backoff state
            ok_evs = run_dslite(resolve_out="240e::aftr")
            self.assertIn("send:wan_6_4", ok_evs)
            self.assertNotIn("err:wan_6_4:AFTR_DNS_FAIL", ok_evs)
            self.assertEqual(list(backoff_dir.iterdir()), [])

            # 3. After reset, next DNS failure starts back at 15s (not 300s)
            reset_evs = run_dslite(resolve_out="")
            self.assertIn("sleep:15", reset_evs)

            # 4. Race-condition guard: auto_dslite=1 + native IPv4 route -> blocks restart cleanly, zero DNS/tunnel
            race_evs = run_dslite(
                auto_dslite="1",
                ip4_route="default via 100.110.0.1 dev pppoe-wan proto static \n",
            )
            self.assertIn("err:wan_6_4:NATIVE_IPV4_PRESENT", race_evs)
            self.assertIn("block:wan_6_4", race_evs)
            self.assertNotIn("err:wan_6_4:AFTR_DNS_FAIL", race_evs)
            self.assertNotIn("send:wan_6_4", race_evs)

            # 5. Explicit user DS-Lite (auto_dslite=0) + native IPv4 route -> still allowed to set up!
            explicit_evs = run_dslite(
                auto_dslite="0",
                resolve_out="240e::aftr",
                ip4_route="default via 100.110.0.1 dev pppoe-wan proto static \n",
            )
            self.assertIn("send:wan_6_4", explicit_evs)
            self.assertNotIn("block:wan_6_4", explicit_evs)


if __name__ == "__main__":
    unittest.main()
