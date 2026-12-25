#!/usr/bin/env python3
"""Regression tests for dual-stack DS-Lite auto-derivation guard, Multi-WAN scoping,
ra-updated dedup, fw4-only zone lookup, Option 64 ORO gating, and AFTR_DNS_FAIL backoff."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DHCPV6_SCRIPT = ROOT / "package/network/ipv6/odhcp6c/files/dhcpv6.script"
DHCPV6_SH = ROOT / "package/network/ipv6/odhcp6c/files/dhcpv6.sh"
DSLITE_SCRIPT = ROOT / "package/network/ipv6/ds-lite/files/dslite.sh"


class DsLiteDualStackTests(unittest.TestCase):
    def test_shell_syntax_clean(self):
        for path in (DHCPV6_SCRIPT, DHCPV6_SH, DSLITE_SCRIPT):
            proc = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"sh -n failed for {path}: {proc.stderr}")

    def _run_dhcpv6_setup(
        self,
        *,
        interface="wan_6",
        device="pppoe-wan",
        aftr="aftr.gd.ct.example.invalid",
        iface_dslite=None,
        zone="wan",
        fw_uci_text=None,
        has_fw3=False,
        uci_network=None,
        ip4_routes_by_dev=None,
        ip4_addrs_by_dev=None,
        parent_ip4_map=None,
        parent_dev_map=None,
        existing_dslite_status="",
        spec_dir=None,
        repeat_calls=1,
    ):
        """Execute real dhcpv6.script setup_interface() against isolated mock helpers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ubus_log = root / "ubus.log"
            ubus_log.write_text("", encoding="utf-8")
            fake_dslite = root / "dslite.sh"
            fake_dslite.write_text("#!/bin/sh\n", encoding="utf-8")
            effective_spec_dir = Path(spec_dir) if spec_dir else (root / "specs")
            effective_spec_dir.mkdir(parents=True, exist_ok=True)

            fw_path = root / "firewall"
            if fw_uci_text is not None:
                fw_path.write_text(fw_uci_text, encoding="utf-8")

            uci_cases = []
            for key, val in (uci_network or {}).items():
                uci_cases.append(f'        "{key}") printf "%s\\n" "{val}"; return 0 ;;')
            uci_case_block = "\n".join(uci_cases)

            ip4_route_cases = []
            for dev_name, out in (ip4_routes_by_dev or {}).items():
                ip4_route_cases.append(f'            "{dev_name}") printf "%s" "{out}"; return 0 ;;')
            ip4_route_block = "\n".join(ip4_route_cases)

            ip4_addr_cases = []
            for dev_name, out in (ip4_addrs_by_dev or {}).items():
                ip4_addr_cases.append(f'            "{dev_name}") printf "%s" "{out}"; return 0 ;;')
            ip4_addr_block = "\n".join(ip4_addr_cases)

            parent_ip4_cases = []
            for iface_name, ip4 in (parent_ip4_map or {}).items():
                parent_ip4_cases.append(f'        "{iface_name}") eval "$1=\'{ip4}\'"; return 0 ;;')
            parent_ip4_block = "\n".join(parent_ip4_cases)

            parent_dev_cases = []
            for iface_name, dev_name in (parent_dev_map or {}).items():
                parent_dev_cases.append(f'        "{iface_name}") eval "$1=\'{dev_name}\'"; return 0 ;;')
            parent_dev_block = "\n".join(parent_dev_cases)

            fw3_def = 'fw3() { echo wan; }' if has_fw3 else ''

            raw = DHCPV6_SCRIPT.read_text(encoding="utf-8")
            body_start = raw.index("has_native_ipv4()")
            body_end = raw.index('case "$2" in')
            funcs = raw[body_start:body_end]

            status_file = root / "dslite_status.json"
            status_file.write_text(existing_dslite_status, encoding="utf-8")

            call_lines = "\n".join(f'setup_interface "{device}"' for _ in range(repeat_calls))

            harness = f'''#!/bin/sh
set -u
export INTERFACE="{interface}"
export AFTR="{aftr}"
export DYNAMIC=1
export ZONE="{zone}"
export DSLITE_PROTO="{fake_dslite}"
export DSLITE_SPEC_DIR="{effective_spec_dir}"
export FW_UCI_CONFIG="{fw_path}"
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
{fw3_def}
uci() {{
    [ "$1" = "-q" ] && shift
    [ "$1" = "get" ] || return 1
    case "$2" in
{uci_case_block}
        *) return 1 ;;
    esac
}}
network_generate_iface_iaid() {{ eval "$1=00000001"; }}
network_get_ipaddr() {{
    case "$2" in
{parent_ip4_block}
        *) return 1 ;;
    esac
}}
network_get_device() {{
    case "$2" in
{parent_dev_block}
        *) return 1 ;;
    esac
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
    if [ "$1" = "call" ] && [ "$3" = "status" ]; then
        command cat "{status_file}"
        return 0
    fi
    printf '%s\\n' "$*" >> "{ubus_log}"
    if [ "$1" = "call" ] && [ "$2" = "network" ] && [ "$3" = "add_dynamic" ]; then
        printf '%s\\n' "$4" > "{status_file}"
    fi
}}

ip() {{
    if [ "$1" = "-4" ] && [ "$2" = "route" ]; then
        # Expect: ip -4 route show default dev <dev>
        local want_dev=""
        while [ $# -gt 0 ]; do
            if [ "$1" = "dev" ] && [ $# -ge 2 ]; then
                want_dev="$2"
                break
            fi
            shift
        done
        case "$want_dev" in
{ip4_route_block}
            *) return 0 ;;
        esac
    fi
    if [ "$1" = "-4" ] && [ "$2" = "-o" ] && [ "$3" = "addr" ]; then
        local want_dev=""
        while [ $# -gt 0 ]; do
            if [ "$1" = "dev" ] && [ $# -ge 2 ]; then
                want_dev="$2"
                break
            fi
            shift
        done
        case "$want_dev" in
{ip4_addr_block}
            *) return 0 ;;
        esac
    fi
    return 0
}}

{funcs}
{call_lines}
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
        # 1. Native PPPoE IPv4 default route on same device + IFACE_DSLITE unset -> MUST NOT derive wan_6_4
        calls = self._run_dhcpv6_setup(
            ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
        )
        self.assertEqual(calls, [], f"Dual-stack with native IPv4 route must not create wan_6_4: {calls}")

        # 2. Multi-WAN without default route, but device pppoe-wan has global IPv4 -> MUST NOT derive
        calls_dev = self._run_dhcpv6_setup(
            ip4_addrs_by_dev={"pppoe-wan": "12: pppoe-wan inet 100.110.111.195 peer 100.110.0.1/32 scope global pppoe-wan\\n"},
        )
        self.assertEqual(calls_dev, [])

        # 3. Parent logical interface `wan` reports IPv4 via network_get_ipaddr -> MUST NOT derive
        calls_parent = self._run_dhcpv6_setup(parent_ip4_map={"wan": "100.110.111.195"})
        self.assertEqual(calls_parent, [])

    def test_static_wan6_at_wan_resolves_parent_and_skips_auto_dslite(self):
        # Static UCI `wan6` referencing `@wan` (or default `wan6 -> wan`) on L2 device `pon.41`
        # while parent `wan` runs PPPoE (`pppoe-wan`) with native IPv4 -> MUST NOT derive wan6_4!
        calls_at = self._run_dhcpv6_setup(
            interface="wan6",
            device="pon.41",
            uci_network={"network.wan6.device": "@wan"},
            parent_ip4_map={"wan": "100.110.111.195"},
        )
        self.assertEqual(calls_at, [], f"Static wan6 @wan with parent IPv4 must skip auto DS-Lite: {calls_at}")

        # Custom-named IPv6 interface `isp_v6` with UCI `device='@isp_v4'` whose parent_dev has native IPv4
        calls_custom_at = self._run_dhcpv6_setup(
            interface="isp_v6",
            device="pon.42",
            uci_network={"network.isp_v6.device": "@isp_v4"},
            parent_dev_map={"isp_v4": "pppoe-isp_v4"},
            ip4_addrs_by_dev={"pppoe-isp_v4": "15: pppoe-isp_v4 inet 100.64.1.2/32 scope global pppoe-isp_v4\\n"},
        )
        self.assertEqual(calls_custom_at, [])

    def test_multiwan_ipv6_only_not_suppressed_by_unrelated_wan1_ipv4(self):
        # WAN1 (`pppoe-wan`) has native IPv4 default route + global IPv4 address,
        # while WAN2 (`wan2_6` on `pppoe-wan2`) is pure IPv6-only -> MUST derive `wan2_6_4`!
        calls = self._run_dhcpv6_setup(
            interface="wan2_6",
            device="pppoe-wan2",
            ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
            ip4_addrs_by_dev={"pppoe-wan": "12: pppoe-wan inet 100.110.111.195/32 scope global pppoe-wan\\n"},
            parent_ip4_map={"wan": "100.110.111.195"},
            parent_dev_map={"wan": "pppoe-wan", "wan2": "pppoe-wan2"},
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "wan2_6_4")
        self.assertEqual(calls[0]["proto"], "dslite")
        self.assertEqual(calls[0]["tunlink"], "wan2_6")
        self.assertTrue(calls[0]["auto_dslite"])

    def test_ipv6_only_still_derives_auto_dslite_even_with_existing_ds_route(self):
        # 1. Pure IPv6-only (no IPv4 default route, no device IPv4, no parent IPv4) -> derives wan_6_4
        calls = self._run_dhcpv6_setup()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "wan_6_4")
        self.assertEqual(calls[0]["proto"], "dslite")
        self.assertEqual(calls[0]["peeraddr"], "aftr.gd.ct.example.invalid")
        self.assertTrue(calls[0]["auto_dslite"])

        # 2. Renewal after DS-Lite is already up: route is on `ds-wan_6_4`, NOT `pppoe-wan`
        calls_renew = self._run_dhcpv6_setup(
            ip4_routes_by_dev={"ds-wan_6_4": "default dev ds-wan_6_4 proto static \\n"},
        )
        self.assertEqual(len(calls_renew), 1)
        self.assertEqual(calls_renew[0]["name"], "wan_6_4")
        self.assertTrue(calls_renew[0]["auto_dslite"])

    def test_ra_updated_dedup_skips_redundant_add_dynamic_and_reissues_on_aftr_change(self):
        with tempfile.TemporaryDirectory() as spec_tmp:
            # 1. Two consecutive setup_interface calls (e.g. bound + ra-updated) with identical AFTR
            #    must emit exactly ONE add_dynamic call!
            calls = self._run_dhcpv6_setup(spec_dir=spec_tmp, repeat_calls=2)
            self.assertEqual(len(calls), 1, f"ra-updated with identical AFTR must be deduplicated: {calls}")

            # 2. Existing status without peeraddr field falls back to persisted .spec signature
            calls_spec_dedup = self._run_dhcpv6_setup(
                spec_dir=spec_tmp,
                existing_dslite_status='{"up":true,"proto":"dslite"}',
            )
            self.assertEqual(calls_spec_dedup, [], "Identical .spec signature must suppress redundant add_dynamic")

            # 3. Changing AFTR MUST re-issue add_dynamic with the new peeraddr
            calls_changed = self._run_dhcpv6_setup(
                spec_dir=spec_tmp,
                aftr="aftr-new.gd.ct.example.invalid",
                existing_dslite_status='{"up":true,"proto":"dslite","peeraddr":"aftr.gd.ct.example.invalid"}',
            )
            self.assertEqual(len(calls_changed), 1)
            self.assertEqual(calls_changed[0]["peeraddr"], "aftr-new.gd.ct.example.invalid")

    def test_fw4_only_zone_resolution_without_fw3(self):
        # Pure fw4 system (no `fw3` binary, ZONE env empty): resolve_fw_zone parses /etc/config/firewall
        fw_cfg = (
            "config zone\n"
            "\toption name 'lan'\n"
            "\tlist network 'lan'\n\n"
            "config zone\n"
            "\toption name 'wan_ext'\n"
            "\tlist network 'wan'\n"
            "\tlist network 'wan6'\n"
        )
        calls = self._run_dhcpv6_setup(
            interface="wan_6",
            zone="",
            has_fw3=False,
            fw_uci_text=fw_cfg,
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["zone"], "wan_ext")

        # Also verify space-separated `option network 'wan wan2'` syntax
        fw_cfg_opt = (
            "config zone\n"
            "\toption name 'wan_multi'\n"
            "\toption network 'wan wan2'\n"
        )
        calls_opt = self._run_dhcpv6_setup(
            interface="wan2_6",
            device="pppoe-wan2",
            zone="",
            has_fw3=False,
            fw_uci_text=fw_cfg_opt,
        )
        self.assertEqual(len(calls_opt), 1)
        self.assertEqual(calls_opt[0]["zone"], "wan_multi")

    def test_explicit_iface_dslite_1_custom_and_0_strictly_honored(self):
        # Explicit IFACE_DSLITE=1 overrides native IPv4 presence and omits auto_dslite flag
        calls_one = self._run_dhcpv6_setup(
            iface_dslite="1",
            ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
        )
        self.assertEqual(len(calls_one), 1)
        self.assertEqual(calls_one[0]["name"], "wan_6_4")
        self.assertNotIn("auto_dslite", calls_one[0])

        # Explicit custom name overrides native IPv4 presence
        calls_custom = self._run_dhcpv6_setup(
            iface_dslite="my_aftr",
            ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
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

            def run_dslite(
                *,
                cfg="wan_6_4",
                tunlink="wan_6",
                peeraddr="aftr.invalid",
                resolve_out="",
                auto_dslite="0",
                dev_map=None,
                ip4_map=None,
                ip4_routes_by_dev=None,
                appear_ip4_after_sleep=False,
                run_teardown=False,
            ):
                ev_log.write_text("", encoding="utf-8")
                dev_map = dev_map if dev_map is not None else {"wan_6": "pppoe-wan", "wan": "pppoe-wan"}
                ip4_map = ip4_map or {}
                ip4_routes_by_dev = ip4_routes_by_dev or {}

                dev_cases = "\n".join(
                    f'        "{k}") eval "$1=\'{v}\'"; return 0 ;;' for k, v in dev_map.items()
                )
                ip4_cases = "\n".join(
                    f'        "{k}") eval "$1=\'{v}\'"; return 0 ;;' for k, v in ip4_map.items()
                )
                route_cases = "\n".join(
                    f'            "{k}") printf "%s" "{v}"; return 0 ;;' for k, v in ip4_routes_by_dev.items()
                )
                flag_file = root / "ip4_appeared.flag"
                if flag_file.exists():
                    flag_file.unlink()

                sleep_hook = (
                    f'echo "sleep:$1" >> "{ev_log}"; touch "{flag_file}"'
                    if appear_ip4_after_sleep
                    else f'echo "sleep:$1" >> "{ev_log}"'
                )
                ip4_appear_check = (
                    f'if [ -f "{flag_file}" ] && [ "$2" = "wan" ]; then eval "$1=\'100.64.9.9\'"; return 0; fi'
                    if appear_ip4_after_sleep
                    else ''
                )
                action_cmd = (
                    f'proto_dslite_teardown "{cfg}"'
                    if run_teardown
                    else f'proto_dslite_setup "{cfg}" "ds-{cfg}"'
                )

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
    tunlink="{tunlink}"
    zone="wan"
    weakif=""
    encaplimit=""
    auto_dslite="{auto_dslite}"
}}
uci() {{ return 1; }}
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
network_get_device() {{
    case "$2" in
{dev_cases}
        *) return 1 ;;
    esac
}}
network_get_ipaddr() {{
    {ip4_appear_check}
    case "$2" in
{ip4_cases}
        *) return 1 ;;
    esac
}}
resolveip() {{ printf '%s' "{resolve_out}"; }}
sleep() {{ {sleep_hook}; }}
ip() {{
    if [ "$1" = "-4" ] && [ "$2" = "route" ]; then
        local want_dev=""
        while [ $# -gt 0 ]; do
            if [ "$1" = "dev" ] && [ $# -ge 2 ]; then
                want_dev="$2"
                break
            fi
            shift
        done
        case "$want_dev" in
{route_cases}
            *) return 0 ;;
        esac
    fi
    return 0
}}

{action_cmd}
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

            # 3. After reset, next DNS failure starts back at 15s (not 300s) and teardown clears backoff
            reset_evs = run_dslite(resolve_out="")
            self.assertIn("sleep:15", reset_evs)
            self.assertTrue(list(backoff_dir.iterdir()))
            run_dslite(run_teardown=True)
            self.assertEqual(list(backoff_dir.iterdir()), [])

            # 4. Race-condition guard: auto_dslite=1 + same-uplink native IPv4 route -> blocks cleanly
            race_evs = run_dslite(
                auto_dslite="1",
                ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
            )
            self.assertIn("err:wan_6_4:NATIVE_IPV4_PRESENT", race_evs)
            self.assertIn("block:wan_6_4", race_evs)
            self.assertNotIn("err:wan_6_4:AFTR_DNS_FAIL", race_evs)
            self.assertNotIn("send:wan_6_4", race_evs)

            # 5. Race-condition guard via parent logical interface IPv4 (`network_get_ipaddr`)
            race_parent_evs = run_dslite(
                auto_dslite="1",
                ip4_map={"wan": "100.110.111.195"},
            )
            self.assertIn("err:wan_6_4:NATIVE_IPV4_PRESENT", race_parent_evs)
            self.assertIn("block:wan_6_4", race_parent_evs)

            # 6. Multi-WAN IPv6-only (`wan2_6` -> `pppoe-wan2`) is NOT suppressed by `pppoe-wan` IPv4!
            mwan_evs = run_dslite(
                cfg="wan2_6_4",
                tunlink="wan2_6",
                auto_dslite="1",
                resolve_out="240e::aftr2",
                dev_map={"wan2_6": "pppoe-wan2", "wan2": "pppoe-wan2", "wan": "pppoe-wan"},
                ip4_map={"wan": "100.110.111.195"},
                ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
            )
            self.assertIn("send:wan2_6_4", mwan_evs)
            self.assertNotIn("block:wan2_6_4", mwan_evs)

            # 7. 5s-sliced backoff early exit: native IPv4 arrives during 1st 5s slice -> yields early!
            early_evs = run_dslite(
                auto_dslite="1",
                resolve_out="",
                appear_ip4_after_sleep=True,
            )
            self.assertIn("err:wan_6_4:AFTR_DNS_FAIL", early_evs)
            self.assertEqual(early_evs.count("sleep:5"), 1, f"Expected single 5s slice before early exit: {early_evs}")
            self.assertIn("err:wan_6_4:NATIVE_IPV4_PRESENT", early_evs)
            self.assertIn("block:wan_6_4", early_evs)
            self.assertEqual(list(backoff_dir.iterdir()), [])

            # 8. Explicit user DS-Lite (auto_dslite=0) + native IPv4 route -> still allowed to set up!
            explicit_evs = run_dslite(
                auto_dslite="0",
                resolve_out="240e::aftr",
                ip4_routes_by_dev={"pppoe-wan": "default via 100.110.0.1 dev pppoe-wan proto static \\n"},
            )
            self.assertIn("send:wan_6_4", explicit_evs)
            self.assertNotIn("block:wan_6_4", explicit_evs)

    def test_dhcpv6_sh_skips_option_64_oro_on_dualstack_and_disabled(self):
        raw = DHCPV6_SH.read_text(encoding="utf-8")
        fn_start = raw.index("proto_dhcpv6_parent_has_native_ipv4()")
        fn_end = raw.index("proto_dhcpv6_renew()")
        funcs = raw[fn_start:fn_end]

        def run_dhcpv6_sh(*, cfg="wan_6", dev="pppoe-wan", iface_dslite="", dev_ip4="", parent_ip4=""):
            harness = f'''#!/bin/sh
append() {{
    local var="$1" value="$2" sep="${{3:- }}"
    eval "local cur=\\${{$var:-}}"
    if [ -n "$cur" ]; then
        eval "$var=\\"\\$cur\\$sep\\$value\\""
    else
        eval "$var=\\"\\$value\\""
    fi
}}
json_get_vars() {{
    for _v in "$@"; do
        eval "$_v=''"
    done
    iface_dslite="{iface_dslite}"
    iface_map="0"
    reqprefix="no"
    reqaddress="try"
    defaultreqopts="1"
}}
json_get_var() {{
    case "$2" in
        dslite) eval "$1=1" ;;
        *) eval "$1=''" ;;
    esac
}}
json_for_each_item() {{ :; }}
json_load() {{ :; }}
ubus() {{ echo '{{}}'; }}
uci() {{ return 1; }}
uci_get() {{ return 1; }}
network_get_ipaddr() {{
    if [ -n "{parent_ip4}" ] && [ "$2" = "wan" ]; then
        eval "$1='{parent_ip4}'"
        return 0
    fi
    return 1
}}
ip() {{
    if [ "$1" = "-4" ] && [ "$2" = "-o" ] && [ "$3" = "addr" ]; then
        printf '%s' "{dev_ip4}"
    fi
    return 0
}}
proto_export() {{ :; }}
proto_run_command() {{ printf '%s\\n' "$*"; }}
{funcs}
proto_dhcpv6_setup "{cfg}" "{dev}"
'''
            proc = subprocess.run(["sh", "-c", harness], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            return proc.stdout

        # 1. Explicit iface_dslite=0 -> omit -r64
        self.assertNotIn("-r64", run_dhcpv6_sh(iface_dslite="0"))
        # 2. Auto + dual-stack parent IPv4 -> omit -r64
        self.assertNotIn("-r64", run_dhcpv6_sh(iface_dslite="", parent_ip4="100.110.111.195"))
        # 3. Auto + device IPv4 -> omit -r64
        self.assertNotIn(
            "-r64",
            run_dhcpv6_sh(iface_dslite="", dev_ip4="12: pppoe-wan inet 100.110.111.195/32 scope global pppoe-wan\n"),
        )
        # 4. Auto + pure IPv6-only -> request -r64
        self.assertIn("-r64", run_dhcpv6_sh(iface_dslite=""))
        # 5. Explicit iface_dslite=1 even with native IPv4 -> request -r64
        self.assertIn("-r64", run_dhcpv6_sh(iface_dslite="1", parent_ip4="100.110.111.195"))


if __name__ == "__main__":
    unittest.main()
