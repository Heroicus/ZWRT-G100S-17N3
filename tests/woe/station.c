/* SPDX-License-Identifier: GPL-2.0-only */
/* Test the driver code extracted by test_backend.py with small tables. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_WCIDS 8
#define ZX279133_WIFI_MAX_STA_SLOTS 4
#define ZX279133_WIFI_VPORT_BASE 16
#define ZX279133_WIFI_VPORT_MAX 17
#define ZTE_WOE_REORDER_MAX_BAIDS 2
#include "driver.h"

int main(void)
{
	const u8 first[ETH_ALEN] = {2, 0, 0, 0, 0, 1};
	const u8 other[ETH_ALEN] = {2, 0, 0, 0, 0, 2};
	struct zx279133_eth *eth = &eth_context;
	struct zx279133_wifi_sta_entry *old = &eth->wifi_stas[3];
	struct zx279133_wifi_sta_entry *new = &eth->wifi_stas[1];

	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++)
		eth->wifi_stas[i].sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	assert(zx279133_wifi_woe_tables_empty());
	individual_port = 1;
	assert(zte_woe_any_enabled());
	woe_context.paired_ports = true;
	assert(!zte_woe_any_enabled());
	woe_context.pair_ready = true;
	assert(zte_woe_any_enabled());

	assert(zte_wltbl_sta_update(3, 16, NULL, true) == -EINVAL);
	assert(zte_wltbl_sta_update(3, 15, first, true) == -EINVAL);
	assert(zte_wltbl_sta_update(8, 16, first, false) == -EINVAL);
	assert(!zte_wltbl_sta_update(3, 16, first, true));
	assert(!zx279133_wifi_woe_tables_empty() && pending_work);
	assert(!zx279133_wifi_sta_ready(old));
	old->dirty = false;
	old->hw_programmed = old->zcam_valid = true;
	assert(zx279133_wifi_sta_ready(old));
	assert(zte_wltbl_sta_update(3, 16, other, false) == -ESTALE);
	assert(zte_wltbl_sta_update(3, 17, first, false) == -ESTALE);
	assert(old->valid && !flushes && eth->wifi_roam_stale_del_ignored == 2);

	/* A same-MAC cross-band roam claims a different WCID. */
	eth->wifi_bas[0] = (struct zx279133_wifi_ba_entry){.valid = true, .wcid = 3, .vport = 16};
	assert(!zte_wltbl_sta_update(1, 17, first, true));
	assert(!old->valid && old->dirty && !eth->wifi_bas[0].valid);
	assert(new->valid && !zx279133_wifi_sta_ready(new));
	assert(zx279133_wifi_sta_retiring(eth, first));
	assert(!zx279133_wifi_sta_retiring(eth, other));
	fail_erase = 1;
	assert(zte_wltbl_sta_update(3, 16, first, false) == -EIO);
	for (int i = 0; i < 3; i++)
		assert(zx279133_wifi_sta_retry(old));
	assert(!zx279133_wifi_sta_retry(old));
	assert(old->dirty && old->zcam_valid && zx279133_wifi_sta_retiring(eth, first));
	fail_erase = 0;
	assert(!zte_wltbl_sta_update(3, 16, first, false));
	assert(!zx279133_wifi_sta_retiring(eth, first));
	assert(zx279133_wifi_sta_ready(new));
	assert(!zte_wltbl_sta_update(3, 16, first, false));
	assert(flushes == 2 && new->valid);
	assert(!zte_wltbl_sta_update(1, 17, first, false));
	assert(zx279133_wifi_woe_tables_empty() && flushes == 3);
	zx279133_wifi_primary_eth = NULL;
	assert(zte_wltbl_sta_update(1, 17, first, false) == -ENODEV);
	assert(!zx279133_wifi_woe_tables_empty());
	assert(!locked && !reading && !spinning);
	return 0;
}
