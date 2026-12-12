/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the production sampler with temporary sysfs files, never live nodes. */
#include <assert.h>
#include "pon_shm.c"

static void fixture(const char *path, const char *value)
{
	FILE *fp = fopen(path, "w");
	assert(fp);
	assert(fputs(value, fp) >= 0);
	assert(!fclose(fp));
}

#define LOCKED "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n" \
	"innerport_status=0x3 innerport_xmac0_link=1 rj45_xmac3_link=1\n"

int main(void)
{
	struct zte_pon_shm st = { 0 };
	struct zte_fttr_status ft = { 0 };
	char json[4096];
	struct zte_pon_shm_port *lan = &st.ports[ZTE_ZX201_LAN1_INDEX];
	const char *links = "spi4.2/ethernet_links";
	const char *compat = "spi4.2/of_node/compatible";
	const char *legacy = "legacy_status";

	assert(mkdir("spi4.2", 0700) == 0);
	assert(mkdir("spi4.2/of_node", 0700) == 0);
	fixture(compat, "zte,zx279201-other");
	fixture(links, LOCKED "rj45_link=1 rj45_speed_mbps=1000 rj45_duplex=full\n");
	shm_sample_zx201(&st, ".", legacy);
	assert(!st.npu_zx201_flags);
	fixture(legacy, "ready=1 xmac2_10g_link=0 xmac3_phy_link=0 chip_id=test\n");
	shm_sample_zx201(&st, ".", legacy);
	assert(st.npu_zx201_ready && !st.npu_zx201_10g_link && !strcmp(st.npu_zx201_id, "test"));

	FILE *fp = fopen(compat, "wb");
	const char values[] = "vendor,unrelated\0zte,zx279201";
	assert(fp && fwrite(values, 1, sizeof(values), fp) == sizeof(values));
	assert(!fclose(fp));
	lan->speed_mbps = 2500;
	lan->rx_bytes = 42;
	shm_sample_zx201(&st, ".", legacy);
	assert(st.npu_zx201_ready && st.npu_zx201_10g_link && st.npu_zx201_phy_link);
	assert(st.npu_zx201_flags & ZTE_ZX201_XMAC3_UP);
	assert(!st.npu_zx201_id[0] && !st.fttr_present);
	assert(lan->up && lan->speed_mbps == 1000 && !strcmp(lan->duplex, "full"));
	assert(lan->rx_bytes == 42);

	fixture(links, LOCKED "rj45_phy_error=-19\n");
	shm_sample_zx201(&st, ".", legacy);
	assert(st.npu_zx201_ready && st.npu_zx201_10g_link);
	assert(!(st.npu_zx201_flags & ZTE_ZX201_PHY_VALID));
	assert(lan->speed_mbps < 0 && !lan->duplex[0]);
	fixture(links, LOCKED "rj45_link=0 rj45_speed_mbps=0 rj45_duplex=unknown\n");
	shm_sample_zx201(&st, ".", legacy);
	assert((st.npu_zx201_flags & ZTE_ZX201_PHY_VALID) && !st.npu_zx201_phy_link && !lan->up);

	fixture(links, "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=0 rj45_2500basex_pll_locked=1\n"
		"innerport_xmac0_link=1 rj45_xmac3_link=0\n"
		"rj45_link=1 rj45_speed_mbps=2500 rj45_duplex=full\n");
	shm_sample_zx201(&st, ".", legacy);
	assert(st.npu_zx201_ready && !st.npu_zx201_10g_link && st.npu_zx201_phy_link);
	assert(!(st.npu_zx201_flags & ZTE_ZX201_XMAC3_UP));
	assert(lan->speed_mbps == 2500);
	fixture(links, "cpu_10g_pll_locked=0 cpu_10g_cdr_locked=\nrj45_link=2\n");
	shm_sample_zx201(&st, ".", legacy);
	assert(st.npu_zx201_flags == ZTE_ZX201_SPI_LINKS);
	assert(!st.npu_zx201_ready && !st.npu_zx201_phy_link);
	assert(zte_fttr_format_json(&ft, json, sizeof(json)) > 0);
	assert(strstr(json, "\"chip_id\":null"));
	ft.zx201.chip_id = 123U;
	assert(zte_fttr_format_json(&ft, json, sizeof(json)) > 0);
	assert(strstr(json, "\"chip_id\":\"0x0000007b\""));
	return 0;
}
