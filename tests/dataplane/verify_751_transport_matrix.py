#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Automated FTTR RX 751-v2 UDP/IPv6/full-frame/fragment E2E matrix.

Host-side orchestrator. It never fakes a pass when GM232 is disconnected or a
runner/tool is missing: --execute exits 2 and writes BLOCKED_PRECONDITION.

Remote runners must accept: `<runner> <timeout_seconds>` and read a shell
command on stdin, printing the remote stdout. Examples used in this lab:
  export DP_MAIN_RUN=/tmp/mrun.sh
  export DP_GM232_RUN=/tmp/gm232_runner.sh   # wrapper around jump.py/gmrun.py

Prerequisites on main cat: /tmp/fttr_cap_matrix (compiled from tools/fttr_cap_matrix.c)
Prerequisites on GM232: /var/tmp/raw_matrix_probe (compiled from tools/raw_matrix_probe.c)
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

GM232_MAC = "2c:33:41:17:02:8a"
MASTER_BR_MAC = "d6:5f:2c:fb:a2:88"
GM232_IP = "192.168.100.105"
MASTER_IP = "192.168.100.1"

CASES = [
    ("udp4_dns", "UDP DNS-like IPv4 :53000→:53", 2),
    ("udp4_iperf_full", "UDP iperf-like IPv4 1500B full :50000→:5201", 2),
    ("frag4", "IPv4 fragmented UDP 2008B (2 fragments × 2 datagrams)", 2),
    ("icmp6_ping", "ICMPv6 Echo Request link-local", 2),
    ("tcp6", "IPv6 TCP SYN :50000→:80", 2),
    ("udp6", "IPv6 UDP :50001→:5353", 2),
    ("udp6_full", "IPv6 UDP 1500B full :50001→:5201", 2),
    ("frag6", "IPv6 fragmented UDP 2008B (2 fragments × 2 datagrams)", 2),
]


@dataclasses.dataclass
class CaptureEntry:
    rx: int
    length: int
    eth_type: int
    proto: Optional[int] = None
    src_ip: str = ""
    dst_ip: str = ""
    sp: Optional[int] = None
    dp: Optional[int] = None
    dst_mac: str = ""
    src_mac: str = ""
    hex: bytes = b""

    def ipv6_next_header(self) -> Optional[int]:
        if self.eth_type != 0x86DD or len(self.hex) < 21:
            return None
        return self.hex[20]

    def ipv6_payload(self) -> bytes:
        return self.hex[54:]


_HEAD = re.compile(r"^\s*[\d.]+ RX=(\d+) len=(\d+) et=([0-9a-fA-F]{4})\s+(.*)$")
_V4 = re.compile(
    r"proto=(\d+) (\d+\.\d+\.\d+\.\d+)->(\d+\.\d+\.\d+\.\d+) ipck=[0-9a-fA-F]+"
)
_V4_PORTS = re.compile(r"sp=(\d+) dp=(\d+)")
_MAC = re.compile(r"dst=([0-9a-fA-F:]{17}) src=([0-9a-fA-F:]{17})")


def parse_capture_line(line: str) -> Optional[CaptureEntry]:
    m = _HEAD.match(line.rstrip("\n"))
    if not m:
        return None
    rx, length, et = int(m.group(1)), int(m.group(2)), int(m.group(3), 16)
    rest = m.group(4)
    hm = re.search(r"hex=([0-9a-fA-F]+)", rest)
    hex_bytes = bytes.fromhex(hm.group(1)) if hm else b""
    entry = CaptureEntry(rx=rx, length=length, eth_type=et, hex=hex_bytes)
    vm = _V4.search(rest)
    if vm:
        entry.proto = int(vm.group(1))
        entry.src_ip, entry.dst_ip = vm.group(2), vm.group(3)
        pm = _V4_PORTS.search(rest)
        if pm:
            entry.sp, entry.dp = int(pm.group(1)), int(pm.group(2))
    else:
        mm = _MAC.search(rest)
        if mm:
            entry.dst_mac, entry.src_mac = mm.group(1).lower(), mm.group(2).lower()
    return entry


def parse_capture(text: str) -> list[CaptureEntry]:
    out = []
    for line in text.splitlines():
        e = parse_capture_line(line)
        if e is not None:
            out.append(e)
    return out


def _match_entry(mode: str, e: CaptureEntry) -> Optional[dict]:
    if e.rx != 1:
        return None
    if mode in ("udp4_dns", "udp4_iperf_full"):
        want_sp, want_dp = (53000, 53) if mode == "udp4_dns" else (50000, 5201)
        want_len = 71 if mode == "udp4_dns" else 1500
        if (
            e.eth_type == 0x0800
            and e.proto == 17
            and e.src_ip == GM232_IP
            and e.dst_ip == MASTER_IP
            and e.sp == want_sp
            and e.dp == want_dp
            and e.length == want_len
        ):
            return {"len": e.length, "sp": e.sp, "dp": e.dp}
        return None
    if mode == "frag4":
        if not (
            e.eth_type == 0x0800
            and e.proto == 17
            and e.src_ip == GM232_IP
            and e.dst_ip == MASTER_IP
            and len(e.hex) >= 34
        ):
            return None
        ip_id = (e.hex[18] << 8) | e.hex[19]
        frag = (e.hex[20] << 8) | e.hex[21]
        if (ip_id >> 8) != 0x44:
            return None
        return {
            "id": ip_id,
            "offset": (frag & 0x1FFF) * 8,
            "mf": 1 if frag & 0x2000 else 0,
            "len": e.length,
        }
    if e.eth_type != 0x86DD or e.src_mac != GM232_MAC or e.dst_mac != MASTER_BR_MAC:
        return None
    nh = e.ipv6_next_header()
    payload = e.ipv6_payload()
    if mode == "icmp6_ping":
        if nh == 58 and len(payload) >= 8 and payload[0] == 128 and payload[1] == 0:
            return {"len": e.length, "icmp_type": payload[0]}
        return None
    if mode == "tcp6":
        if nh == 6 and len(payload) >= 20:
            sp = (payload[0] << 8) | payload[1]
            dp = (payload[2] << 8) | payload[3]
            flags = payload[13]
            if sp == 50000 and dp == 80 and flags & 0x02:
                return {"len": e.length, "sp": sp, "dp": dp, "flags": flags}
        return None
    if mode in ("udp6", "udp6_full"):
        want_dp = 5353 if mode == "udp6" else 5201
        want_len = 86 if mode == "udp6" else 1500
        if nh == 17 and len(payload) >= 8:
            sp = (payload[0] << 8) | payload[1]
            dp = (payload[2] << 8) | payload[3]
            if sp == 50001 and dp == want_dp and e.length == want_len:
                return {"len": e.length, "sp": sp, "dp": dp}
        return None
    if mode == "frag6":
        if nh != 44 or len(payload) < 8 or payload[0] != 17:
            return None
        off_m = (payload[2] << 8) | payload[3]
        fid = int.from_bytes(payload[4:8], "big")
        if (fid >> 8) != 0x112233:
            return None
        return {
            "id": fid,
            "offset": (off_m >> 3) * 8,
            "mf": off_m & 1,
            "len": e.length,
        }
    return None


def evaluate_case(
    mode: str, count: int, fttr_entries: list[CaptureEntry], eth_entries: list[CaptureEntry]
) -> dict:
    fttr_hits = [x for e in fttr_entries if (x := _match_entry(mode, e)) is not None]
    eth_hits = [x for e in eth_entries if (x := _match_entry(mode, e)) is not None]
    ok = len(eth_hits) == 0
    reason = ""
    detail: dict = {}
    if mode in ("frag4", "frag6"):
        by_id: dict[int, list[dict]] = {}
        for hit in fttr_hits:
            by_id.setdefault(hit["id"], []).append(hit)
        if mode == "frag4":
            want = ((0, 1, 1514), (1480, 0, 562))
        else:
            want = ((0, 1, 1494), (1432, 0, 638))
        complete = 0
        for frags in by_id.values():
            got = {(f["offset"], f["mf"], f["len"]) for f in frags}
            if all(w in got for w in want):
                complete += 1
        detail = {"fttr_fragments": len(fttr_hits), "fttr_complete_datagrams": complete,
                  "eth_matches": len(eth_hits)}
        if complete < count:
            ok = False
            reason = f"expected {count} complete fragmented datagrams, got {complete}"
    else:
        detail = {"fttr_matches": len(fttr_hits), "eth_matches": len(eth_hits)}
        if len(fttr_hits) < count:
            ok = False
            reason = f"expected >= {count} fttr0 matches, got {len(fttr_hits)}"
    if eth_hits:
        ok = False
        reason = (reason + "; " if reason else "") + f"leaked {len(eth_hits)} matches to eth0"
    detail["ok"] = ok
    detail["reason"] = reason
    return detail


def run_runner(runner: str, timeout_s: int, command: str) -> str:
    argv = shlex.split(runner) + [str(timeout_s)]
    proc = subprocess.run(
        argv, input=command, text=True, capture_output=True, timeout=timeout_s + 8
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"runner {runner!r} rc={proc.returncode}: {proc.stderr[-500:]}"
        )
    return proc.stdout


def preflight(main_runner: str, gm232_runner: str, cap_path: str, probe_path: str) -> tuple[bool, str, str]:
    main_cmd = (
        "echo ===STATE; cat /var/run/zwrt-olt/state.json 2>/dev/null;"
        "echo ===SYM; grep -c zx279133_fttr_rx_lookup_gem /proc/kallsyms 2>/dev/null || true;"
        f"echo ===CAP; test -x {shlex.quote(cap_path)} && echo CAP_OK || echo CAP_MISSING;"
        "echo ===GEMS; cat /sys/class/net/fttr0/fttr_gem_list 2>/dev/null || true;"
        "echo ===END"
    )
    gm_cmd = (
        f"test -x {shlex.quote(probe_path)} && echo PROBE_OK || echo PROBE_MISSING;"
        "echo ===MAC; cat /sys/class/net/nbif3/address 2>/dev/null || true;"
        "echo ===PON; sigpon -gstate 2>/dev/null || true;"
        "echo ===END"
    )
    try:
        main_out = run_runner(main_runner, 10, main_cmd)
        gm_out = run_runner(gm232_runner, 10, gm_cmd)
    except Exception as exc:
        return False, f"runner unavailable: {exc}", ""
    problems = []
    if "CAP_OK" not in main_out:
        problems.append(f"main capture tool missing at {cap_path}")
    if "zx279133_fttr_rx_lookup_gem" not in main_out or "===SYM" not in main_out:
        problems.append("loaded npu lacks 751-v2 zx279133_fttr_rx_lookup_gem symbol")
    else:
        try:
            sym_block = main_out.split("===SYM", 1)[1].split("===CAP", 1)[0]
            if int(sym_block.strip().splitlines()[0]) < 1:
                problems.append("zx279133_fttr_rx_lookup_gem count < 1")
        except Exception:
            problems.append("cannot parse kallsyms symbol count")
    if "CAP_MISSING" in main_out:
        problems.append("capture tool missing")
    if not main_out.split("===GEMS", 1)[-1].split("===END", 1)[0].strip():
        problems.append("fttr0 gem list empty")
    state_text = main_out.split("===STATE", 1)[-1].split("===SYM", 1)[0]
    if '"running":true' not in state_text.replace(" ", ""):
        problems.append("zwrt-olt state not running")
    online_m = re.search(r'"在线从光猫数"\s*:\s*(\d+)', state_text)
    if not online_m or int(online_m.group(1)) < 1:
        problems.append("no online ONU in state")
    if "PROBE_OK" not in gm_out:
        problems.append(f"GM232 probe missing at {probe_path}")
    if "[O5]" not in gm_out:
        problems.append("GM232 not O5")
    if GM232_MAC not in gm_out.lower():
        problems.append(f"nbif3 MAC is not {GM232_MAC}")
    report = "=== MAIN PREFLIGHT ===\n" + main_out + "\n=== GM232 PREFLIGHT ===\n" + gm_out
    return not problems, "; ".join(problems) if problems else "OK", report


def execute_matrix(args: argparse.Namespace) -> int:
    main_runner = args.main_run or os.environ.get("DP_MAIN_RUN", "")
    gm_runner = args.gm232_run or os.environ.get("DP_GM232_RUN", "")
    if not main_runner or not gm_runner:
        msg = "BLOCKED_PRECONDITION: DP_MAIN_RUN and DP_GM232_RUN wrappers are required"
        print(msg)
        if args.report:
            Path(args.report).write_text(f"# t14 transport matrix\n\n{msg}\n")
        return 2
    ok, detail, preflight_text = preflight(
        main_runner, gm_runner, args.main_cap, args.gm232_probe
    )
    if not ok:
        msg = f"BLOCKED_PRECONDITION: {detail}"
        print(msg)
        if args.report:
            Path(args.report).write_text(
                f"# t14 transport matrix\n\n{msg}\n\n```\n{preflight_text}\n```\n"
            )
        return 2
    results = []
    all_ok = True
    for mode, title, count in CASES:
        tag = re.sub(r"[^a-zA-Z0-9_]", "_", mode)
        main_start = (
            f"rm -f /tmp/t14_fttr_{tag}.log /tmp/t14_eth0_{tag}.log;"
            f"(setsid {shlex.quote(args.main_cap)} 3.5 fttr0 >/tmp/t14_fttr_{tag}.log 2>&1 </dev/null &);"
            f"(setsid {shlex.quote(args.main_cap)} 3.5 eth0 >/tmp/t14_eth0_{tag}.log 2>&1 </dev/null &);"
            "sleep 1; echo CAPTURE_STARTED"
        )
        try:
            started = run_runner(main_runner, 8, main_start)
            if "CAPTURE_STARTED" not in started:
                raise RuntimeError("capture did not start")
            probe_cmd = f"{shlex.quote(args.gm232_probe)} nbif3 {mode} {count}"
            probe_out = run_runner(gm_runner, 8, probe_cmd)
            if f"sent mode={mode} count={count}" not in probe_out:
                raise RuntimeError(f"probe output unexpected: {probe_out[-300:]}")
            time.sleep(0.3)
            fetch_cmd = (
                "sleep 3; echo ===FTTR; cat /tmp/t14_fttr_"
                + tag + ".log 2>/dev/null; echo ===ETH0; cat /tmp/t14_eth0_" + tag + ".log 2>/dev/null"
            )
            fetched = run_runner(main_runner, 10, fetch_cmd)
            fttr_text, eth_text = fetched.split("===FTTR", 1)[1].split("===ETH0", 1)
            fttr_entries = parse_capture(fttr_text)
            eth_entries = parse_capture(eth_text)
            ev = evaluate_case(mode, count, fttr_entries, eth_entries)
            ev.update({"mode": mode, "title": title, "probe": probe_out.strip()})
            results.append(ev)
            all_ok &= ev["ok"]
            print(f"{'PASS' if ev['ok'] else 'FAIL'} {mode}: {ev}")
        except Exception as exc:
            all_ok = False
            results.append({"mode": mode, "title": title, "ok": False, "reason": str(exc)})
            print(f"FAIL {mode}: {exc}")
        time.sleep(0.4)
    if args.report:
        lines = [
            "# t14 751-v2 UDP/IPv6/full-frame/fragment E2E matrix",
            "",
            f"generated: {time.strftime('%Y-%m-%d %H:%M:%S %z')}",
            f"result: {'PASS' if all_ok else 'FAIL'}",
            "",
            "| case | description | fttr0 | eth0 | result | detail |",
            "|---|---|---|---|---|---|",
        ]
        for r in results:
            detail = json.dumps(r, ensure_ascii=False)
            lines.append(
                f"| {r.get('mode')} | {r.get('title')} | {r.get('fttr_matches', r.get('fttr_fragments', '-'))} | "
                f"{r.get('eth_matches', '-')} | {'PASS' if r.get('ok') else 'FAIL'} | `{detail}` |"
            )
        lines += ["", "## Preflight", "```", preflight_text, "```", ""]
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if all_ok else 1


def self_test() -> int:
    # Synthetic capture parsing and evaluator checks (no hardware needed).
    def v4_line(proto, src, dst, sp, dp, length, ip_id, frag, payload: bytes):
        # Minimal Ethernet+IPv4 header hex for parser/evaluator self-test.
        eth = bytes.fromhex("d65f2cfba2882c334117028a0800")
        ip = bytearray(20)
        ip[0] = 0x45
        ip[2:4] = (20 + len(payload)).to_bytes(2, "big")
        ip[4:6] = ip_id.to_bytes(2, "big")
        ip[6:8] = frag.to_bytes(2, "big")
        ip[8] = 64
        ip[9] = proto
        ip[12:16] = bytes(map(int, src.split(".")))
        ip[16:20] = bytes(map(int, dst.split(".")))
        l4 = bytearray(payload[: max(40, len(payload))])
        if proto in (6, 17) and len(l4) >= 4:
            l4[0:2] = sp.to_bytes(2, "big")
            l4[2:4] = dp.to_bytes(2, "big")
        h = eth + bytes(ip) + bytes(l4)
        if proto in (6, 17):
            return (
                f" 1.000 RX=1 len={length} et=0800 proto={proto} {src}->{dst} ipck=0000 "
                f"sp={sp} dp={dp} ck=0000 hex={h.hex()}"
            )
        return f" 1.000 RX=1 len={length} et=0800 proto={proto} {src}->{dst} ipck=0000 hex={h.hex()}"

    def v6_line(nh, src_mac, payload: bytes, length: int):
        eth = bytes.fromhex(f"d65f2cfba288{src_mac.replace(':','')}86dd")
        ip = bytearray(40)
        ip[0] = 0x60
        ip[4:6] = len(payload).to_bytes(2, "big")
        ip[6] = nh
        ip[7] = 64
        h = eth + bytes(ip) + payload
        return (
            f" 1.000 RX=1 len={length} et=86dd dst={MASTER_BR_MAC} src={src_mac} hex={h.hex()}"
        )

    # UDP IPv4 full and IPv4 fragment parse/evaluate.
    udp_full = v4_line(17, GM232_IP, MASTER_IP, 50000, 5201, 1500, 0x1410, 0x4000, b"\0" * 80)
    e = parse_capture_line(udp_full)
    assert e and e.proto == 17 and e.sp == 50000 and e.dp == 5201 and e.length == 1500
    assert evaluate_case("udp4_iperf_full", 1, [e], [])["ok"]
    assert not evaluate_case("udp4_iperf_full", 1, [], [e])["ok"]
    dns = v4_line(17, GM232_IP, MASTER_IP, 53000, 53, 71, 0x1400, 0x4000, b"\0" * 37)
    de = parse_capture_line(dns)
    assert de and evaluate_case("udp4_dns", 1, [de], [])["ok"]
    f1 = parse_capture_line(v4_line(17, GM232_IP, MASTER_IP, 50000, 5201, 1514, 0x4400, 0x2000, b"\0" * 80))
    f2 = parse_capture_line(v4_line(17, GM232_IP, MASTER_IP, 50000, 5201, 562, 0x4400, 185, b"\0" * 80))
    assert f1 and f2 and evaluate_case("frag4", 1, [f1, f2], [])["ok"]
    assert not evaluate_case("frag4", 2, [f1, f2], [])["ok"]
    # IPv6 ICMP/TCP/UDP/full/fragment parse/evaluate.
    icmp_payload = bytearray(40)
    icmp_payload[0] = 128
    il = parse_capture_line(v6_line(58, GM232_MAC, bytes(icmp_payload), 94))
    assert il and evaluate_case("icmp6_ping", 1, [il], [])["ok"]
    tcp = bytearray(20)
    tcp[0:4] = b"\xc3\x50\x00\x50"
    tcp[13] = 2
    tl = parse_capture_line(v6_line(6, GM232_MAC, bytes(tcp), 74))
    assert tl and evaluate_case("tcp6", 1, [tl], [])["ok"]
    udp = bytearray(32)
    udp[0:4] = b"\xc3\x51\x14\xe9"  # 50001 -> 5353
    ul = parse_capture_line(v6_line(17, GM232_MAC, bytes(udp), 86))
    assert ul and evaluate_case("udp6", 1, [ul], [])["ok"]
    udp6full = bytearray(1446)
    udp6full[0:4] = b"\xc3\x51\x14\x51"  # 50001 -> 5201
    ufl = parse_capture_line(v6_line(17, GM232_MAC, bytes(udp6full), 1500))
    assert ufl and evaluate_case("udp6_full", 1, [ufl], [])["ok"]
    frag_h = bytearray(8)
    frag_h[0] = 17
    frag_h[2:4] = (1).to_bytes(2, "big")
    frag_h[4:8] = (0x11223300).to_bytes(4, "big")
    ff1 = parse_capture_line(v6_line(44, GM232_MAC, bytes(frag_h) + b"\0" * 1432, 1494))
    frag_h[2:4] = ((1432 // 8) << 3).to_bytes(2, "big")
    ff2 = parse_capture_line(v6_line(44, GM232_MAC, bytes(frag_h) + b"\0" * 576, 638))
    assert ff1 and ff2 and evaluate_case("frag6", 1, [ff1, ff2], [])["ok"]
    assert not evaluate_case("frag6", 1, [ff1, ff2], [ff2])["ok"]
    assert len(CASES) == 8
    print(f"SELF_TEST_OK cases={len(CASES)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--main-run", default="")
    ap.add_argument("--gm232-run", default="")
    ap.add_argument("--main-cap", default="/tmp/fttr_cap_matrix")
    ap.add_argument("--gm232-probe", default="/var/tmp/raw_matrix_probe")
    ap.add_argument("--report", default="")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.dry_run or not args.execute:
        self_test()
        print("DRY_RUN_OK: E2E matrix plan (not executed):")
        for mode, title, count in CASES:
            print(f"  {mode:18s} count={count}  {title}")
        print("Prereqs: main /tmp/fttr_cap_matrix + GM232 /var/tmp/raw_matrix_probe;")
        print("runners: DP_MAIN_RUN and DP_GM232_RUN wrappers; use --execute in GM232 window.")
        return 0
    return execute_matrix(args)


if __name__ == "__main__":
    sys.exit(main())
