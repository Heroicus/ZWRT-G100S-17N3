// SPDX-License-Identifier: GPL-2.0-only
/* ZX279133 passive FXS inventory. No bus, pinctrl, reset or power operations. */
#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/property.h>

#include "zx279133_fxs_id.h"

/*
 * ELF section-relative metadata only, never MMIO addresses or payloads.
 * usrline.ko (Si), usrline_zlk.ko (Le), dossier §§3, 7, 8, 9, 12.
 * One entry describes one possible device, not a populated board.
 */
struct zx_fxs_profile {
	const char *symbol;
	const char *section;
	u32 offset;
	u32 bytes;
};

static const struct zx_fxs_profile si3219x_profiles[] = {
	{ "Si3219x_PCM_Presets", ".data", 0x1e8, 0x14 },
	{ "Si3219x_Impedance_Presets", ".data", 0x258, 0x200 },
	{ "Si3219x_DCfeed_Presets", ".data", 0x458, 0x360 },
	{ "Si3219x_Ring_Presets", ".data", 0x7b8, 0x258 },
	{ "Si3219x_General_Configuration_MultiBOM", ".data", 0xa40, 0xa0 },
	{ "si3219xPatchRevALCQC", ".rodata", 0x17e8, 0x28 },
};

static const struct zx_fxs_profile si3226x_profiles[] = {
	{ "Si3226x_PCM_Presets", ".data", 0xb88, 0x14 },
	{ "Si3226x_Impedance_Presets", ".data", 0xbf8, 0x200 },
	{ "Si3226x_DCfeed_Presets", ".data", 0xdf8, 0x360 },
	{ "Si3226x_Ring_Presets", ".data", 0x1158, 0x258 },
	{ "Si3226x_General_Configuration_MultiBOM", ".data", 0x13e8, 0x620 },
	{ "si3226xPatchRevCFlbk", ".rodata", 0x24a8, 0x28 },
};

static const struct zx_fxs_profile le9642_profiles[] = {
	{ "DEV_PROFILE_ZLR964124_IB90V", ".data", 0x288, 0x32 },
	{ "RING_25HZ_SINE_ARRAY_ZLR964124", ".rodata", 0x938, 0x6e },
	{ "DC_ZLR9641_18MA", ".rodata", 0x9a8, 0x10 },
	{ "DC_FEED_V_MA_ZLR964124", ".rodata", 0x9b8, 0x80 },
	{ "AC_china_680_ZLR964124", ".rodata", 0xa38, 0xf0 },
	{ "AC_FXS_600_ZLR964124", ".rodata", 0xb28, 0xf0 },
};

struct zx_fxs_chip {
	const char *name;
	unsigned int channels;
	const struct zx_fxs_profile *profiles;
	unsigned int count;
};

static const struct zx_fxs_chip zx_chips[] = {
	[ZX_FXS_SI3219X] = { "Si3219x", 1, si3219x_profiles, ARRAY_SIZE(si3219x_profiles) },
	[ZX_FXS_SI3226X] = { "Si3226x", 2, si3226x_profiles, ARRAY_SIZE(si3226x_profiles) },
	[ZX_FXS_LE9642] = { "Le9642", 2, le9642_profiles, ARRAY_SIZE(le9642_profiles) },
};

static int zx_fxs_id_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	const struct zx_fxs_chip *chip;
	enum zx_fxs_family family;
	unsigned int i;
	u32 mode;
	u8 id[2];
	int len, ret;

	if (device_property_read_bool(dev, "zte,request-boost"))
		return zx_fxs_authorize_boost(
			device_property_read_bool(dev, "zte,bench-verified"), true);

	/* A copied ID is inventory evidence only. Never fabricate a live read. */
	if (!device_property_present(dev, "zte,id-snapshot") &&
	    !device_property_present(dev, "zte,stock-mode")) {
		dev_info(dev, "no ID snapshot; bus untouched, power control unavailable\n");
		return 0;
	}
	if (device_property_count_u32(dev, "zte,stock-mode") != 1)
		return -EINVAL;
	ret = device_property_read_u32(dev, "zte,stock-mode", &mode);
	if (ret)
		return ret;
	len = device_property_count_u8(dev, "zte,id-snapshot");
	if (len <= 0 || (unsigned int)len != zx_fxs_id_length(mode))
		return -EINVAL;
	ret = device_property_read_u8_array(dev, "zte,id-snapshot", id, len);
	if (ret)
		return ret;
	family = zx_fxs_identify(mode, id, len);
	if (family == ZX_FXS_UNKNOWN)
		return -ENODEV;
	chip = &zx_chips[family];
	dev_info(dev, "snapshot only: mode=%u id=%*ph family=%s channels/chip=%u; power unavailable\n",
		 mode, len, id, chip->name, chip->channels);
	for (i = 0; i < chip->count; i++) {
		const struct zx_fxs_profile *p = &chip->profiles[i];

		dev_dbg(dev, "stock metadata: %s %s+%#x (%u bytes)\n",
			p->symbol, p->section, p->offset, p->bytes);
	}
	return 0;
}

static const struct of_device_id zx_fxs_id_of_match[] = {
	{ .compatible = "zte,zx279133-fxs-id" },
	{}
};
MODULE_DEVICE_TABLE(of, zx_fxs_id_of_match);

static struct platform_driver zx_fxs_id_driver = {
	.probe = zx_fxs_id_probe,
	.driver = {
		.name = "zx279133-fxs-id",
		.of_match_table = zx_fxs_id_of_match,
	},
};
module_platform_driver(zx_fxs_id_driver);

MODULE_DESCRIPTION("ZX279133 Stage-0 passive FXS ID inventory");
MODULE_LICENSE("GPL");
