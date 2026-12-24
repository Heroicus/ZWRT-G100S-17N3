# SPDX-License-Identifier: GPL-2.0-only
"""Run the patched MLO data path from host link selection to v7 TX_FREE."""
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .test_backend import body
    from .test_ps_sync import MT76, compile_run, prepare
else:
    from test_backend import body
    from test_ps_sync import MT76, compile_run, prepare


def replay(tree, woe):
    radio = tree / 'mt7996'
    mac = (radio / 'mac.c').read_text()
    main = (radio / 'main.c').read_text()
    desc = (tree / 'mt76_connac3_mac.h').read_text()
    txp = (tree / 'mt76_connac.h').read_text()
    definitions = (desc[desc.index('enum {'):desc.index('#define MT_RXD0_LENGTH')] +
                   desc[desc.index('enum tx_header_format'):desc.index('#define MT_TXS_HDR_SIZE')] +
                   txp[txp.index('#define MT_TXP_MAX_BUF_NUM'):txp.index('struct mt76_connac_tx_free')])
    functions = ''.join(body(mac, s) for s in (
        'static struct mt76_wcid *mt7996_rx_get_wcid(',
        'struct mt76_wcid *mt7996_get_tx_wcid(',
        'static void\nmt7996_mac_write_txwi_8023(',
        'static void\nmt7996_mac_write_txwi_80211(',
        'void mt7996_mac_write_txwi(', 'static bool\nmt7996_tx_use_mgmt(',
        'static bool\nmt7996_mlo_link_usable(', 'static u8\nmt7996_mlo_tx_link_id(',
        'static bool\nmt7996_mlo_pin_setup(', 'int mt7996_tx_prepare_skb(',
        'static void\nmt7996_txwi_free(', 'static void\nmt7996_count_tx_free(',
        'static void\nmt7996_v7_drop_pair(', 'static void\nmt7996_mac_tx_free('))
    functions += body(main, 'static void mt7996_tx(')
    functions += body(main, 'static void\nmt7996_link_sta_statistics(')
    functions = body(woe, 'bool mt7996_zte_woe_tx_free_collect(') + functions
    return (Path(__file__).with_name('mlo_tx.c').read_text()
            .replace('/* DESCRIPTORS */', definitions)
            .replace('/* DRIVER */', functions))


class MloTx(unittest.TestCase):
    def test_awake_setup_txd_and_cross_link_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)
            compile_run(work, replay(work, (MT76 / 'woe/zte_woe.c').read_text()))


if __name__ == '__main__':
    unittest.main()
