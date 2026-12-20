# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for GitHub Issue #25: DPI precision on IoT / Smart TV traffic.

Compiles the real `package/zte/sqm-npu-policy/src/signatures.src` via
`scripts/compile-oaf-db.py` into a ZOAF v2 binary database, parses every record,
and verifies:
1. Xiaomi / Aqara / Viomi / ESP IoT UDP ports (8053, 8000, 54321, 7000..8181)
   NEVER match Valorant (5018) or any other named game.
2. TCL / OTT Smart TV random high-port UDP P2P streams across the formerly
   over-broad game ranges (5000..5500, 9000..9100, 10000..13999, 16000..16284,
   16403..18200, 20000..20100, 22101..22110, 23301..23310, 24000..24100,
   26000..27100, 37000..37100) NEVER fabricate named game attribution.
3. No named game (category 1, app_id 5001..5022) carries a wide bare UDP port
   range (> 4 ports) without host/dict predicates.
4. Domain / SNI / DNS attribution remains accurate for all named games and IoT
   services, and narrow QoS/protocol ports (UDP 3074, 47998-48010, 3478-3479,
   51820, 123, TCP 1935/2099/17500/25565) remain intact.
"""
from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPILER = ROOT / "package/zte/sqm-npu-policy/scripts/compile-oaf-db.py"
SIGNATURES = ROOT / "package/zte/sqm-npu-policy/src/signatures.src"

PROTO_TCP = 6
PROTO_UDP = 17
CAT_GAME = 1


def parse_zoaf_v2(blob: bytes) -> dict:
    assert len(blob) >= 28, f"oaf.db too short: {len(blob)}"
    magic, ver, flags, _rsv, rec_cnt, payload_len, crc = struct.unpack("<4sHHQIII", blob[:28])
    assert magic == b"ZOAF", f"bad magic {magic!r}"
    assert ver == 2, f"unexpected ZOAF version {ver}"
    payload = blob[28:]
    assert len(payload) == payload_len, "payload length mismatch"
    assert (zlib.crc32(payload) & 0xFFFFFFFF) == crc, "CRC32 mismatch"

    apps: dict[int, tuple[int, str]] = {}
    domains: list[dict] = []
    sigs: list[dict] = []

    off = 0
    for _ in range(rec_cnt):
        kind = payload[off]
        if kind == 3:
            _, cat_id, app_id, label_len = struct.unpack("<BBHB", payload[off : off + 5])
            off += 5
            label = payload[off : off + label_len].decode("utf-8")
            off += label_len
            apps[app_id] = (cat_id, label)
        elif kind == 1:
            _, tid, cat_id, app_id, pat_len = struct.unpack("<BBBHB", payload[off : off + 6])
            off += 6
            pat = payload[off : off + pat_len].decode("ascii")
            off += pat_len
            domains.append({"tid": tid, "cat_id": cat_id, "app_id": app_id, "pattern": pat})
        elif kind == 2:
            (
                _,
                tid,
                proto,
                cat_id,
                app_id,
                sp_lo,
                sp_hi,
                dp_lo,
                dp_hi,
                n_len,
                d_len,
                r_len,
                h_len,
            ) = struct.unpack("<BBBBHHHHHBBBB", payload[off : off + 18])
            off += 18
            name = payload[off : off + n_len].decode("ascii")
            off += n_len
            dict_s = payload[off : off + d_len].decode("ascii")
            off += d_len
            req_s = payload[off : off + r_len].decode("ascii")
            off += r_len
            host_s = payload[off : off + h_len].decode("ascii")
            off += h_len
            sigs.append(
                {
                    "tid": tid,
                    "proto": proto,
                    "cat_id": cat_id,
                    "app_id": app_id,
                    "sp_lo": sp_lo,
                    "sp_hi": sp_hi,
                    "dp_lo": dp_lo,
                    "dp_hi": dp_hi,
                    "name": name,
                    "dict": dict_s,
                    "req": req_s,
                    "host": host_s,
                }
            )
        else:
            raise AssertionError(f"unknown ZOAF record kind {kind}")

    assert off == payload_len, "unconsumed trailing bytes in ZOAF payload"
    return {"apps": apps, "domains": domains, "sigs": sigs}


def match_bare_sig(db: dict, proto: int, sport: int, dport: int) -> list[dict]:
    """Match a bare L4 flow (no DNS/SNI host, no HTTP req, no dict payload) against compiled sigs."""
    hits = []
    for s in db["sigs"]:
        if s["proto"] not in (0, proto):
            continue
        if s["dict"] or s["req"] or s["host"]:
            continue
        if s["sp_hi"] != 0 and not (s["sp_lo"] <= sport <= s["sp_hi"]):
            continue
        if s["dp_hi"] != 0 and not (s["dp_lo"] <= dport <= s["dp_hi"]):
            continue
        hits.append(s)
    return hits


def match_domain(db: dict, host: str) -> dict | None:
    h = host.lower().strip(".")
    for d in db["domains"]:
        pat = d["pattern"]
        if pat.startswith("*") and pat.endswith("*"):
            if pat[1:-1] in h:
                return d
        elif h == pat or h.endswith("." + pat):
            return d
    return None


class Issue25DpiPrecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="issue25-oaf-")
        cls.out_db = Path(cls._tmp.name) / "oaf.db"
        res = subprocess.run(
            [sys.executable, "-B", str(COMPILER), "-i", str(SIGNATURES), "-o", str(cls.out_db)],
            capture_output=True,
            text=True,
            check=True,
        )
        cls.compiler_stdout = res.stdout
        cls.db = parse_zoaf_v2(cls.out_db.read_bytes())

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_01_compiled_db_valid_and_healthy_catalog(self):
        self.assertGreaterEqual(len(self.db["apps"]), 100)
        self.assertGreaterEqual(len(self.db["domains"]), 250)
        self.assertGreaterEqual(len(self.db["sigs"]), 20)

    def test_02_xiaomi_aqara_viomi_esp_iot_udp_never_hits_valorant_or_any_game(self):
        # Issue #25 primary trigger: Xiaomi/Aqara/Viomi/ESP IoT heartbeat & cloud UDP 8053/8000/54321
        # plus the entire formerly over-broad 7000..8181 range for 5018 无畏契约.
        iot_ports = [7000, 7500, 8000, 8053, 8080, 8181, 54321]
        for dp in iot_ports:
            hits = match_bare_sig(self.db, PROTO_UDP, 51234, dp)
            game_hits = [
                (h["app_id"], self.db["apps"].get(h["app_id"]))
                for h in hits
                if h["cat_id"] == CAT_GAME
            ]
            self.assertEqual(
                game_hits,
                [],
                f"IoT UDP dport {dp} MUST NOT misclassify as game, got {game_hits}",
            )

    def test_03_tcl_tv_random_high_port_udp_p2p_never_fabricates_named_games(self):
        # Sample every range formerly claimed by the 8+ over-broad bare UDP game rules:
        # 5001 LoLM (16000-16999), 5002 HoK (10000-10150), 5003 PUBG (17501-18200, 20000-20100),
        # 5009 Tencent (10401-11000, 12000-12500, 13000-13999), 5010 Naraka (26000-26999),
        # 5014-5016 Hoyoverse (22101-24100), 5018 Valorant (7000-8181),
        # 5019 Apex (3659, 9960-9969, 37026-37100), 5020 Battle.net (1119, 3724, 6112-6120, 27000-27100),
        # 5021 Steam wide (27015-27060), 5022 wide (9000-9100), plus 5000-5500 & 10151-10400 & 17000-17500.
        tv_p2p_ports = [
            1119, 3659, 3724, 5050, 5499, 6115, 7200, 8053, 9050, 9965,
            10050, 10200, 10600, 12200, 13500, 16050, 16300, 16500, 17200,
            17800, 20050, 22105, 23305, 24050, 26500, 27010, 27030, 27080,
            37010, 37050,
        ]
        for dp in tv_p2p_ports:
            hits = match_bare_sig(self.db, PROTO_UDP, 49152 + (dp % 1000), dp)
            game_hits = [
                (h["app_id"], self.db["apps"].get(h["app_id"]))
                for h in hits
                if h["cat_id"] == CAT_GAME
            ]
            self.assertEqual(
                game_hits,
                [],
                f"Smart TV / P2P random UDP dport {dp} MUST NOT misclassify as game, got {game_hits}",
            )

    def test_04_no_named_game_has_wide_bare_udp_port_sweep(self):
        for s in self.db["sigs"]:
            if s["cat_id"] == CAT_GAME and s["proto"] == PROTO_UDP and not (s["dict"] or s["req"] or s["host"]):
                if 5001 <= s["app_id"] <= 5090:
                    span = (s["dp_hi"] - s["dp_lo"] + 1) if s["dp_hi"] else 0
                    self.assertLessEqual(
                        span,
                        4,
                        f"Named game app_id={s['app_id']} ({self.db['apps'][s['app_id']]}) "
                        f"must not have wide bare UDP sweep {s['dp_lo']}-{s['dp_hi']}",
                    )

    def test_05_domain_attribution_accurate_for_all_games_and_xiaomi_iot(self):
        expected = {
            "val.qq.com": (5018, "无畏契约"),
            "playvalorant.com": (5018, "无畏契约"),
            "lolm.qq.com": (5001, "英雄联盟手游"),
            "auth.riotgames.com": (5001, "英雄联盟手游"),
            "pvp.qq.com": (5002, "王者荣耀"),
            "sgame.qq.com": (5002, "王者荣耀"),
            "gp.qq.com": (5003, "和平精英"),
            "pubgmobile.com": (5003, "和平精英"),
            "wegame.com.cn": (5009, "腾讯竞技对战"),
            "narakatheblade.com": (5010, "永劫无间"),
            "yuanshen.com": (5014, "原神"),
            "sr.mihoyo.com": (5015, "崩坏星穹铁道"),
            "zzz.mihoyo.com": (5016, "绝区零"),
            "api.ea.com": (5019, "Apex英雄"),
            "us.battle.net": (5020, "暴雪战网"),
            "store.steampowered.com": (5021, "Steam游戏"),
            "io.mi.com": (5515, "小米服务"),
            "cloud.aqara.com": (5515, "小米服务"),
            "api.viomi.com.cn": (5515, "小米服务"),
        }
        for host, (exp_id, exp_name) in expected.items():
            m = match_domain(self.db, host)
            self.assertIsNotNone(m, f"expected domain match for {host}")
            self.assertEqual(m["app_id"], exp_id, f"{host} mapped to wrong app_id {m}")
            self.assertEqual(self.db["apps"][m["app_id"]][1], exp_name)

    def test_06_narrow_qos_and_well_known_protocol_ports_preserved(self):
        # Console UDP 3074, Cloud Gaming 47998-48010, STUN 3478, RTMP TCP 1935,
        # WireGuard UDP 51820, NTP UDP 123, LoL TCP 2099, Minecraft TCP 25565
        checks = [
            (PROTO_UDP, 50000, 3074, "主机联机服务"),
            (PROTO_UDP, 50000, 47998, "云游戏串流"),
            (PROTO_UDP, 50000, 3478, "实时音视频通话"),
            (PROTO_TCP, 50000, 1935, "推拉流直播"),
            (PROTO_UDP, 50000, 51820, "加密组网互联"),
            (PROTO_UDP, 50000, 123, "NTP时间同步"),
            (PROTO_TCP, 50000, 2099, "英雄联盟手游"),
            (PROTO_TCP, 50000, 25565, "国际竞技联机"),
        ]
        for proto, sp, dp, exp_label in checks:
            hits = match_bare_sig(self.db, proto, sp, dp)
            self.assertTrue(hits, f"narrow QoS port proto={proto} dp={dp} lost")
            labels = [self.db["apps"][h["app_id"]][1] for h in hits]
            self.assertIn(exp_label, labels, f"expected {exp_label} for proto={proto} dp={dp}, got {labels}")


if __name__ == "__main__":
    unittest.main()
