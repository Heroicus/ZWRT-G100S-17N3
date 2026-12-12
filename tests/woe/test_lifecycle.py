# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks. MT76_ARCHIVE may point to the local .tar.zst or '-' for stdin."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
MT76 = HERE.parents[1] / "package/kernel/mt76"
WOE = MT76 / "woe"
DRIVER = (WOE / "zte_woe.c").read_text()
PATCH = next((WOE / "patches").glob("211-*")).read_text()
ADDED = "\n".join(line[1:] for line in PATCH.splitlines() if line.startswith("+"))
ARCHIVE = os.environ.get("MT76_ARCHIVE")


def check_order(case, text, *markers):
    offset = 0
    for marker in markers:
        pos = text.find(marker, offset)
        case.assertNotEqual(pos, -1, marker)
        offset = pos + len(marker)


class WoeLifecycleTests(unittest.TestCase):
    def test_tx_only_release(self):
        core = next((WOE / "patches").glob("210-*")).read_text()
        source = DRIVER + core + ADDED
        for experiment in ("zte_woe_inject", "zte_woe_rx_off", "zte_prof",
                           "zte_woe_dbg", "MT_QFLAG_ZTE_WOE_RX", "rx_slab_"):
            self.assertNotIn(experiment, source)
        self.assertIn("mt7996_woe_op_rx_poll_complete", DRIVER)
        self.assertIn("zte_woe_tx_free_batch", DRIVER)

    def test_platform_and_token_partition(self):
        init = DRIVER.split("void mt7996_zte_woe_init(", 1)[1].split("\n}", 1)[0]
        check_order(self, init, "!is_mt7990(mdev)", 'of_machine_is_compatible("zte,g100s-17n3")',
                    'of_machine_is_compatible("zte,g100p-17n3-256m")',
                    "woe_init_all(i, mt76_chip(mdev)", "token_start < 1024",
                    "token_start <= ctx->bands[0].token_end", "zte_woe_register_wifi_ops",
                    "mdev->token_size = 1024", "fail:", "zte_woe_unregister_wifi_ops")
        self.assertNotIn("module_param(zte_woe_rx_bind", DRIVER)
        self.assertNotIn("zte_woe_bind_rx_ring(", DRIVER)

    def test_both_queues_before_enable(self):
        self.assertEqual(ADDED.count("mt7996_zte_woe_attach_queues("), 1)
        attach = DRIVER.split("void mt7996_zte_woe_attach_queues(", 1)[1].split("\n}", 1)[0]
        check_order(self, attach, "q[0] == q[1]", "zte_woe_set_tx_wr_ptr_addr",
                    "woe_set_phyaddr_of_wifi_tx_ring_rd", "!mt7996_woe_op_tx_sync_idx",
                    "if (woe_enable(i, 1U))", "goto fail", "fail:",
                    "mt7996_zte_woe_ser_enter", "mt7996_woe_detach(dev, true)")
        self.assertIn("mt76_queue_reset(dev, b->tx_q, true)", DRIVER)

    def test_no_token_reuse_before_dma_stop(self):
        dma = PATCH.split("--- a/mt7996/dma.c", 1)[1].split("--- a/mt7996/mac.c", 1)[0]
        check_order(self, dma, "mt7996_zte_woe_ser_enter(dev)", "mt76_clear(dev, MT_WFDMA0_GLO_CFG",
                    "mt7996_dma_disable(dev, force)", "mt7996_zte_woe_exit(dev)",
                    "mt7996_tx_token_put(dev)", "idr_init(&dev->mt76.token)")
        check_order(self, DRIVER, "void mt7996_zte_woe_ser_enter(", "woe_set_ser_mode(i, 1)",
                    "woe_get_ser_tx_ready(i)", "woe_enable(i, 0U)", "zte_woe_unregister_wifi_ops(i)",
                    "static void mt7996_woe_detach", "zte_woe_set_tx_wr_ptr_addr(i, 0)",
                    "woe_set_phyaddr_of_wifi_tx_ring_rd(i, 0)", "b->reset_ready && !probe_rollback",
                    "woe_ser_reset_tx(i)", "woe_set_ser_mode(i, 0)", "~MT_QFLAG_ZTE_WOE_TX",
                    "mdev->token_size = ctx->native_token_size", "WRITE_ONCE(mdev->woe, NULL)")
        self.assertIn("if (!mt76_zte_woe_active(mdev))", ADDED)
        self.assertIn("if (!woe)", ADDED)

    def test_station_retirement(self):
        check_order(self, DRIVER, "void mt7996_zte_woe_sta_update(", "vport = link->woe_vport",
                    "zte_wltbl_sta_update(wcid, vport, sta->addr, valid)", "ret == -ESTALE",
                    "link->woe_vport = 0", "if (ret)", "return;",
                    "link->woe_vport = valid ? vport : 0")
        check_order(self, ADDED, "msta_link->woe_vport && mt76_zte_woe_active",
                    "dev->recovery.restart = true", "queue_work(", "return;",
                    "msta->deflink.woe_vport", "new_state == IEEE80211_STA_NOTEXIST",
                    "mt7996_zte_woe_sta_update(dev, vif, sta, false)")
        self.assertEqual(ADDED.count("mt7996_zte_woe_sta_update("), 2)

    @unittest.skipUnless(ARCHIVE, "set MT76_ARCHIVE to validate against the pinned mt76 source")
    def test_pinned_patch_stack(self):
        archive = sys.stdin.buffer.read() if ARCHIVE == "-" else Path(ARCHIVE).read_bytes()
        expected = re.search(r"^PKG_MIRROR_HASH:=(\w+)$", (MT76 / "Makefile").read_text(), re.M)
        self.assertEqual(hashlib.sha256(archive).hexdigest(), expected[1])
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            raw = subprocess.check_output(["zstd", "-dc"], input=archive)
            subprocess.run(["tar", "-xf", "-", "--strip-components=1"], cwd=tmp, input=raw, check=True)
            for folder in (MT76 / "patches", WOE / "patches"):
                for patch in sorted(folder.glob("*.patch")):
                    cmd = ["patch", "-f", "-p1", "-i", str(patch)]
                    if folder.parent == WOE:
                        cmd.extend(["-F", "0"])
                    result = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, f"{patch.name}: {result.stdout} {result.stderr}")
            base = Path(tmp)
            self.assertIn("mt76_chip(dev) == 0x7993", (base / "mt76_connac.h").read_text())
            init = (base / "mt7996/init.c").read_text()
            check_order(self, init, "mt7996_register_phy(dev, MT_BAND1)",
                        "mt7996_zte_woe_attach_queues(dev", "mt76_register_device(&dev->mt76")
            main = (base / "mt7996/main.c").read_text()
            check_order(self, main, "void mt7996_mac_sta_deinit_link(", "msta_link->woe_vport &&",
                        "return;", "mt76_wcid_mask_clear(")


if __name__ == "__main__":
    unittest.main()
