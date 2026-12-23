# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual patched G100 station state machine with in-memory hardware stubs."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PATCHES = HERE.parents[1] / 'target/linux/zte/patches-7.3'


def build_sources(work):
    for path in sorted(PATCHES.glob('*.patch')):
        for block in re.split(r'(?m)(?=^--- (?:a/|/dev/null))', path.read_text(errors='replace')):
            if not re.search(r'^\+\+\+ b/drivers/net/ethernet/zte/zx279133-(?:wifi\.[ch]|woe\.c)$',
                             block, re.M):
                continue
            result = subprocess.run(['patch', '-p5', '-f', '-F', '0'], cwd=work, input=block,
                                    text=True, capture_output=True)
            if result.returncode:
                raise AssertionError(f'{path.name}: {result.stdout} {result.stderr}')


def body(code, head, end='}'):
    start = code.index(head)
    return code[start:code.index('\n' + end, start) + 1 + len(end)] + '\n'


class BackendTests(unittest.TestCase):
    def test_table_order_and_withdrawal(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            src = (work / 'zx279133-wifi.c').read_text()
            hdr = (work / 'zx279133-wifi.h').read_text()
            types = ''.join(body(hdr, f'struct zx279133_wifi_{k}_entry {{', '};')
                            for k in ('sta', 'ba'))
            types += body(hdr, 'struct zx279133_mld_retire {', '};')
            logic = body(src, 'static bool zx279133_wifi_sta_ready(')
            logic += body(src[src.index('/* Shared by AP link removal'):],
                          'static void zx279133_mld5_retire(')
            for name in ('staid', 'mul'):
                logic += body(src, f'static void zx279133_wifi_{name}_zcam_build(')
            for name in ('pending', 'retry', 'retiring'):
                logic += body(src, f'static bool zx279133_wifi_sta_{name}(')
            logic += body(src, 'static int zx279133_tcf_retire_locked(')
            logic += body(src, 'static int zx279133_tcf_admit_locked(')
            worker = body(src, 'static void zx279133_wifi_sta_work_fn(')
            logic += worker.split('zte_nppt_end(np);', 1)[0]
            logic += 'zte_nppt_end(np); fixture_retry = retry; fixture_peer_changed = peer_changed; (void)retry_fast; (void)retry_slow; (void)sta_changed;\n}\n'
            fixture = (HERE / 'table.c').read_text().replace('/* STATION_TYPES */', types)
            (work / 'test.c').write_text(fixture.replace('/* WORKER */', logic))
            exe = work / 'test'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', '-Wno-unused-parameter',
                            '-I', HERE.parents[1] / 'target/linux/zte/files/drivers/net/ethernet/zte',
                            work / 'test.c', '-o', exe], check=True)
            subprocess.run([exe], check=True)

    def test_station_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            src = (work / 'zx279133-wifi.c').read_text()
            hdr = (work / 'zx279133-wifi.h').read_text()
            woe = (work / 'zx279133-woe.c').read_text()
            parts = [body(hdr, f'struct zx279133_wifi_{k}_entry {{', '};') for k in ('sta', 'ba')]
            parts += [body(hdr, 'struct zx279133_mld_retire {', '};'), '#include "hardware.h"\n']
            parts += [body(src, f'static bool zx279133_wifi_sta_{k}(')
                      for k in ('ready', 'pending', 'retry', 'retiring')]
            parts += [body(src, 'static inline u32 zx279133_wifi_mac_hash('),
                      body(src, 'static void zx279133_wifi_sta_hash_unlink_locked('),
                      body(src, 'static void zx279133_wifi_sta_hash_link_locked(')]
            # Run the driver's actual post-reset station and BA requeue loops.
            reprogram = body(src, 'static void zx279133_mtk_woe_hw_reprogram_locked(')
            parts += ['static void requeue_after_reset(struct zx279133_eth *eth) {\n'
                      'unsigned int i, b; unsigned long flags; bool any_sta_dirty = false;\n',
                      reprogram[reprogram.index('/* Re-queue active STAs'):],
                      body(src[src.index('/* Shared by AP link removal'):],
                           'static void zx279133_mld5_retire('),
                      body(src, 'static bool zx279133_mld5_retire_parent('),
                      body(src, 'void zte_wifi_mld5_remove('),
                      body(src, 'static void zx279133_mld5_netdev_event(')]
            self.assertIn('zx279133_mld5_netdev_event(eth, dev, event, ptr);',
                          body(src, 'static int zx279133_wifi_netdev_event('))
            self.assertIn('ret = register_switchdev_blocking_notifier(&eth->wifi_switchdev_nb);', src)
            self.assertIn('unregister_switchdev_blocking_notifier(&eth->wifi_switchdev_nb);', src)
            parts += [body(src, 'static inline u32\nzx279133_wifi_slot_policy_flags('),
                      body(src, 'static int zx279133_wifi_vport_set_flag(')]
            parts += [body(src, f'int zte_wifi_vport_set_{k}(')
                      for k in ('isolate', 'hairpin_cpu', 'mc2uc')]
            parts += [body(src, 'static void zx279133_mtk_woe_switchdev_event('),
                      body(src, 'static bool zx279133_mld5_policy_ready('),
                      body(src, 'bool zx279133_wifi_woe_tables_empty('),
                      body(src, 'int zte_wltbl_sta_update('),
                      body(woe, 'bool zte_woe_any_enabled('),
                      body(src, 'static bool zx279133_mld5_eligible('),
                      body(src, 'int zte_wifi_mld_add_ps('),
                      body(src, 'int zte_wifi_mld_add('),
                      body(src, 'int zte_wifi_mld5_add('),
                      body(src, 'static int zx279133_mld5_program('),
                      body(src, 'int zx279133_wifi_peer_port('),
                      body(src, 'void zx279133_mld5_drain_complete('),
                      body(src, 'static struct net_device *\nzx279133_mtk_woe_vport_ndev_rcu(')]
            (work / 'driver.h').write_text(''.join(parts))
            exe = work / 'test'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', work, '-I', HERE,
                            HERE / 'station.c', '-o', exe], check=True)
            subprocess.run([exe], check=True)
            worker = body(src, 'static void zx279133_wifi_sta_work_fn(')
            self.assertLess(worker.index('zx279133_wifi_sta_retiring('), worker.index('snap = eth->wifi_stas[i]'))
            for field in ('zblock', 'mul_zblock'):
                erase = worker.index('if (!zte_nppt_zcam_write(np, snap.' + field)
                release = worker.index('zte_nppt_zcam_release(np, snap.' + field)
                self.assertLess(erase, release)
            check = worker[worker.index('if (peer_changed)'):]
            self.assertIn('zx279133_nppt_topology_reset(np)', check)
            self.assertNotIn('zx279133_mld5_drain_complete(eth)', check)
            self.assertIn('w->ports[0].enabled && w->ports[1].enabled', woe)
            self.assertIn('!zx279133_wifi_woe_tables_empty()', woe)

    def test_mld_vport_quota_and_2g_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            src = (work / 'zx279133-wifi.c').read_text()
            hdr = (work / 'zx279133-wifi.h').read_text()
            woe = (work / 'zx279133-woe.c').read_text()
            hw = (HERE / 'hardware.h').read_text()
            hw = hw.replace('wifi_slots[3];', 'wifi_slots[31];')
            hw = hw.replace('wifi_sta_slot_used[1];', 'wifi_sta_slot_used[4];')
            hw = hw.replace('#define ZX279133_WIFI_DYN_VPORT_COUNT 3U',
                            '#define ZX279133_WIFI_DYN_VPORT_COUNT 31U')
            hw = hw.replace('#define ZX279133_WIFI_DYN_VPORT_MAX 18U',
                            '#define ZX279133_WIFI_DYN_VPORT_MAX 46U')
            parts = [
                '#include <assert.h>\n#include <stdbool.h>\n#include <stdint.h>\n'
                '#include <string.h>\n#include <errno.h>\n'
                'typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;\n'
                '#define ETH_ALEN 6\n'
                '#define ZX279133_WIFI_MAX_WCIDS 64\n'
                '#define ZX279133_WIFI_MAX_STA_SLOTS 32\n'
                '#define ZX279133_WIFI_VPORT_BASE 16\n'
                '#define ZX279133_WIFI_VPORT_MAX 46\n'
                '#define ZTE_WOE_REORDER_MAX_BAIDS 2\n'
                'struct hlist_node { struct hlist_node *next, **pprev; };\n'
                'struct hlist_head { struct hlist_node *first; };\n',
                body(hdr, 'struct zx279133_wifi_sta_entry {', '};'),
                body(hdr, 'struct zx279133_wifi_ba_entry {', '};'),
                body(hdr, 'struct zx279133_mld_retire {', '};'),
                hw,
                body(src, 'static bool zx279133_wifi_sta_ready('),
                body(src, 'static bool zx279133_wifi_sta_pending('),
                body(src, 'static inline u32 zx279133_wifi_mac_hash('),
                body(src, 'static void zx279133_wifi_sta_hash_unlink_locked('),
                body(src, 'static void zx279133_wifi_sta_hash_link_locked('),
                body(src, 'static inline u32\nzx279133_wifi_slot_policy_flags('),
                body(woe, 'bool zte_woe_any_enabled('),
                body(src, 'static bool zx279133_mld5_policy_ready('),
                body(src, 'static bool zx279133_mld5_eligible('),
                body(src, 'int zte_wifi_mld_add_ps('),
                r"""
int main(void)
{
	struct zx279133_eth *eth = &eth_context;
	struct net_device dev = {.ifindex = 7, .running = true, .carrier = true,
				 .bridge = true, .dev_addr = {2, 0, 0, 0, 0, 0xff}};
	const u8 bss2g[ETH_ALEN] = {2, 0, 0, 0, 1, 0};
	const u8 bss5g[ETH_ALEN] = {2, 0, 0, 0, 2, 0};

	individual_port = 1;
	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++)
		eth->wifi_stas[i].sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	eth->wifi_slots[0] = (struct zx279133_wifi_slot){
		.used = true, .up = true, .ndev = &dev, .vport = 16, .ifindex = 7,
		.hairpin_cpu = true, .mc2uc = true,
	};
	dev.flags = BR_HAIRPIN_MODE | BR_MULTICAST_TO_UNICAST;
	eth->woe_ops = &zx279133_mtk_woe_ops;
	eth->hardware_prepared = eth->wifi_woe_hw_active = eth->wifi_woe_ppu_armed = true;
	eth->ppu_wifi_d17_loaded = true;

	/* 2.4 GHz MLD bindings cap at 8 active slots; 9th is rejected. */
	for (int i = 0; i < 8; i++) {
		u8 mac[ETH_ALEN] = {2, 0, 0, 1, 0, (u8)(i + 1)};
		int vp = zte_wifi_mld_add_ps(&dev, bss2g, 8, (u16)(i + 1), mac, true, 0, false);
		assert(vp == 17 + i);
	}
	{
		u8 extra2g[ETH_ALEN] = {2, 0, 0, 1, 0, 99};
		assert(zte_wifi_mld_add_ps(&dev, bss2g, 8, 9, extra2g, true, 0, false) == -ENOSPC);
	}

	/* 5 GHz / MLO peers still retain all 15 dedicated slots (total reserved = 23). */
	for (int i = 0; i < 15; i++) {
		u8 mac[ETH_ALEN] = {2, 0, 0, 2, 0, (u8)(i + 1)};
		int vp = zte_wifi_mld_add_ps(&dev, bss5g, 9, (u16)(20 + i), mac, true, 1, true);
		assert(vp == 25 + i);
	}

	/* 24th reserved slot is rejected so 8 dynamic slots stay free for ordinary VAPs. */
	{
		u8 extra5g[ETH_ALEN] = {2, 0, 0, 2, 0, 99};
		assert(zte_wifi_mld_add_ps(&dev, bss5g, 9, 40, extra5g, true, 1, true) == -ENOSPC);
	}
	assert(!locked && !reading && !spinning);
	return 0;
}
""",
            ]
            (work / 'quota.c').write_text(''.join(parts))
            exe = work / 'quota'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                            '-Wno-unused-parameter', work / 'quota.c', '-o', exe], check=True)
            subprocess.run([exe], check=True)


if __name__ == '__main__':
    unittest.main()
