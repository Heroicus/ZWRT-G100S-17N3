# SPDX-License-Identifier: GPL-2.0-only
"""Run the applied mt7996 AP startup callbacks against a recording MCU."""
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .test_backend import body
    from .test_ps_sync import compile_run, prepare
else:
    from test_backend import body
    from test_ps_sync import compile_run, prepare


def between(source, start, end):
    pos = source.index(start)
    return source[pos:source.index(end, pos)]


def replay(tree):
    radio = tree / 'mt7996'
    main = (radio / 'main.c').read_text()
    mcu = (radio / 'mcu.c').read_text()
    mac = (radio / 'mac.c').read_text()
    change = body(main, 'static void\nmt7996_link_info_changed(')
    init = body(main, 'static int\nmt7996_mac_sta_init_link(')
    txs = body(mac, 'static bool\nmt7996_mac_add_txs_skb(')
    test = Path(__file__).with_name('mlo_startup.c').read_text()
    # Only the surrounding kernel glue is stubbed; ordering relative to the
    # actual BSS update and the per-link BMC TLV is part of this test.
    snippet = between(change, 'phy = mphy->priv;', 'if (changed & (BSS_CHANGED_QOS')
    test = test.replace('/* BSS */', snippet)
    test = test.replace('/* BMC */', body(mcu, 'static void\nmt7996_mcu_bss_bmc_tlv('))
    test = test.replace('/* INITIAL_PS */', between(
        init, 'msta_link->woe_rx_ps = false;', 'msta_link->rx_pm_at = 0;'))
    return test.replace('/* SAMPLE */', between(
        txs.split('ieee80211_refresh_tx_agg_session_timer(sta, tid);', 1)[1],
        '}', 'txrate = FIELD_GET(MT_TXS0_TX_RATE, txs);')[1:])


class Startup(unittest.TestCase):
    def test_bmc_link_admission_and_zero_attempt_txs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            prepare(tree)
            compile_run(tree, replay(tree))


if __name__ == '__main__':
    unittest.main()
