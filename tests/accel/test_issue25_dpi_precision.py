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
    """Mirror kernel `nf_sqm_domain_match_pass_locked`: exact -> longest suffix -> wildcard."""
    h = host.lower().strip(".")
    exact_map: dict[str, dict] = {}
    wildcards: list[dict] = []
    for d in db["domains"]:
        pat = d["pattern"]
        if pat.startswith("*") and pat.endswith("*"):
            wildcards.append(d)
        else:
            exact_map[pat] = d
    cur = h
    while cur:
        if cur in exact_map:
            return exact_map[cur]
        if "." not in cur:
            break
        cur = cur.split(".", 1)[1]
    for d in wildcards:
        if d["pattern"][1:-1] in h:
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
        self.assertGreaterEqual(len(self.db["apps"]), 110)
        self.assertGreaterEqual(len(self.db["domains"]), 700)
        # Keep NF_SQM_MAX_DOMAINS = 1536 safety margin (>=300 free slots for custom_oaf.cfg)
        self.assertLess(len(self.db["domains"]), 1200)
        self.assertGreaterEqual(len(self.db["sigs"]), 19)

    def test_07_zero_shared_cdn_leaks_and_zero_mac_ephemeral_udp_false_positives(self):
        # Shared multi-tenant CDNs MUST NOT attribute traffic to a single app (Taobao/QQ/JD/etc.)
        shared_cdns = [
            "alicdn.com",
            "g.alicdn.com",
            "gtimg.cn",
            "mat1.gtimg.cn",
            "qlogo.cn",
            "p.qlogo.cn",
            "qpic.cn",
            "shp.qpic.cn",
            "myqcloud.com",
            "cos.ap-shanghai.myqcloud.com",
            "jdcloud.com",
            "s3.jdcloud.com",
            "snssdk.com",
            "is.snssdk.com",
            "byteimg.com",
            "p3-sign.byteimg.com",
            "zjcdn.com",
        ]
        for host in shared_cdns:
            m = match_domain(self.db, host)
            self.assertIsNone(m, f"shared CDN {host} MUST NOT match a single app, got {m}")

        # macOS / iOS / Linux ephemeral UDP ports 50000-50100 MUST NEVER falsely hit 语音开黑通话
        for dp in [50000, 50001, 50025, 50050, 50099, 50100]:
            hits = match_bare_sig(self.db, PROTO_UDP, 54321, dp)
            self.assertEqual(
                hits,
                [],
                f"ephemeral UDP port {dp} MUST NOT match rtc_voice_udp, got {hits}",
            )

        # Narrow verified VoIP/FaceTime UDP ports remain preserved
        ft_hits = match_bare_sig(self.db, PROTO_UDP, 54321, 16385)
        self.assertTrue(any(self.db["apps"][h["app_id"]][1] == "Apple通话" for h in ft_hits))
        voip_hits = match_bare_sig(self.db, PROTO_UDP, 54321, 16285)
        self.assertTrue(any(self.db["apps"][h["app_id"]][1] == "即时音视频通话" for h in voip_hits))

    def test_08_zero_domain_collisions_and_compile_time_collision_gate(self):
        seen: dict[str, int] = {}
        for d in self.db["domains"]:
            pat = d["pattern"]
            self.assertNotIn(pat, seen, f"duplicate domain pattern {pat} in compiled oaf.db")
            seen[pat] = d["app_id"]

        with tempfile.TemporaryDirectory(prefix="oaf-collide-") as td:
            src = Path(td) / "bad.src"
            out = Path(td) / "bad.db"
            src.write_text(
                "#class 社交通讯 @q2\n"
                "5101 微信:[;;;dup.example.com;;]\n"
                "5102 QQ:[;;;dup.example.com;;]\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, "-B", str(COMPILER), "-i", str(src), "-o", str(out)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "compiler MUST fail on cross-app domain collision")
            self.assertIn("collision", res.stderr.lower())

    def test_09_enriched_exclusive_domains_and_new_apps_match_accurately(self):
        expected = {
            # Enriched exclusive subdomains beating shared parents cleanly
            "thirdwx.qlogo.cn": (5101, "微信"),
            "mp.weixin.qq.com": (5101, "微信"),
            "finder.video.qq.com": (5101, "微信"),
            "weixin.com": (5101, "微信"),
            "q.qlogo.cn": (5102, "QQ"),
            "thirdqq.qlogo.cn": (5102, "QQ"),
            "qzonestyle.gtimg.cn": (5102, "QQ"),
            "vip.qq.com": (5102, "QQ"),
            "aweme.snssdk.com": (5201, "抖音"),
            "douyinliving.com": (5201, "抖音"),
            "www.tiktok.com": (5201, "抖音"),
            "kuaishouzt.com": (5202, "快手"),
            "biligame.com": (5203, "哔哩哔哩"),
            "wetv.vip": (5204, "腾讯视频"),
            "stream.qqmusic.qq.com": (5212, "QQ音乐"),
            "rednote.com": (5103, "小红书"),
            "tmall.hk": (5501, "淘宝天猫"),
            "2.taobao.com": (5518, "闲鱼"),
            "jdl.com": (5502, "京东"),
            "pddcdn.com": (5503, "拼多多"),
            "maoyan.com": (5504, "美团"),
            "eleme.cn": (5505, "饿了么"),
            "alipayplus.com": (5506, "支付宝"),
            "mdap.alipay.com": (5506, "支付宝"),
            "bytelark.com": (5401, "飞书"),
            "dingpan.com": (5402, "钉钉"),
            "deepseek.ai": (5413, "DeepSeek"),
            "coze.cn": (5414, "豆包"),
            "riotcdn.net": (5001, "英雄联盟手游"),
            "smoba.qq.com": (5002, "王者荣耀"),
            "proximabeta.com": (5003, "和平精英"),
            "playdeltaforce.com": (5004, "三角洲行动"),
            "hk4e-sdk.mihoyo.com": (5014, "原神"),
            "hkrpg-sdk.mihoyo.com": (5015, "崩坏星穹铁道"),
            "nap-sdk.mihoyo.com": (5016, "绝区零"),
            "kurogame.com": (5017, "鸣潮"),
            "vg.qq.com": (5018, "无畏契约"),
            "steam-chat.com": (5021, "Steam游戏"),
            # Newly added high-frequency apps
            "qishui.douyin.com": (5217, "汽水音乐"),
            "luna.music.douyin.com": (5217, "汽水音乐"),
            "kimi.moonshot.cn": (5417, "Kimi"),
            "kimi.ai": (5417, "Kimi"),
            "yuanbao.tencent.com": (5418, "腾讯元宝"),
            "hunyuan.tencent.com": (5418, "腾讯元宝"),
            "tongyi.aliyun.com": (5419, "通义千问"),
            "qwen.ai": (5419, "通义千问"),
            "dewu.com": (5521, "得物"),
            "poizon.com": (5521, "得物"),
            "zhipin.com": (5522, "BOSS直聘"),
            "coolapk.com": (5523, "酷安"),
            "dongchedi.com": (5524, "懂车帝"),
            "tieba.baidu.com": (5525, "百度贴吧"),
            "www.baidu.com": (5509, "百度"),
            # Curated upstream v2fly/domain-list-community exclusive additions
            "idouyinvod.com": (5201, "抖音"),
            "bili2233.cn": (5203, "哔哩哔哩"),
            "ykimg.alicdn.com": (5206, "优酷视频"),
            "tv.apple.com": (5218, "Apple TV+"),
            "vzuu.com": (5510, "知乎"),
            "hicloud.com": (5519, "华为服务"),
            "kanimg.com": (5704, "迅雷下载"),
        }
        for host, (exp_id, exp_name) in expected.items():
            m = match_domain(self.db, host)
            self.assertIsNotNone(m, f"expected domain match for {host}")
            self.assertEqual(m["app_id"], exp_id, f"{host} mapped to wrong app_id {m}")
            self.assertEqual(self.db["apps"][m["app_id"]][1], exp_name)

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
