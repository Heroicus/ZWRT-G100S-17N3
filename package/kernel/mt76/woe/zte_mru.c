// SPDX-License-Identifier: GPL-2.0-only
/*
 * G100S/G100P 5 GHz MRU setting. Stock MRUEnable maps to PP_EN_CTRL
 * (WM UNI 0x38, tag 0), not the STA_REC_MURU OFDMA/MU-MIMO fields.
 * The firmware result acknowledges policy only, never per-packet RU use.
 */
#include <linux/debugfs.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include "mt7996.h"
#include "mcu.h"

static int mru_boot = -1;
module_param_named(zte_mru, mru_boot, int, 0444);
MODULE_PARM_DESC(zte_mru, "5 GHz PP policy on MT7993: -1 firmware default, 0 off, 1 auto");

static bool zte_mru_supported(struct mt7996_dev *dev)
{
	return is_mt7990(&dev->mt76) && dev->has_eht &&
	       (of_machine_is_compatible("zte,g100s-17n3") ||
		of_machine_is_compatible("zte,g100p-17n3-256m"));
}

static int zte_mru_apply(struct mt7996_dev *dev, bool enable)
{
	struct mt7996_phy *phy = mt7996_band_phy(dev, NL80211_BAND_5GHZ);
	struct {
		u8 reserved[4];
		__le16 tag, len;
		u8 management, band, forced_bitmap, automatic;
		__le16 bitmap;
		u8 csa, pad;
	} __packed cmd = {
		.len = cpu_to_le16(sizeof(cmd) - 4),
		.management = !enable,
		.band = MT_BAND1,
		.automatic = enable,
	};
	int ret;

	static_assert(sizeof(cmd) == 16);
	lockdep_assert_held(&dev->mt76.mutex);
	if (!zte_mru_supported(dev))
		return -EOPNOTSUPP;
	if (!phy || !dev->zte_mru_bss || phy->mt76->band_idx != MT_BAND1 ||
	    !phy->mt76->chandef.chan ||
	    phy->mt76->chandef.chan->band != NL80211_BAND_5GHZ ||
	    !test_bit(MT76_STATE_RUNNING, &phy->mt76->state) ||
	    test_bit(MT76_MCU_RESET, &dev->mphy.state))
		return -ENETDOWN;

	ret = mt76_mcu_send_msg(&dev->mt76, MCU_WM_UNI_CMD(PP), &cmd,
				sizeof(cmd), true);
	if (ret) {
		dev->zte_mru_ack = 0;
		return ret < 0 ? ret : -EREMOTEIO;
	}
	dev->zte_mru_ack = enable + 1;
	dev->zte_mru_request = enable + 1;
	return 0;
}

void mt7996_zte_mru_bss(struct mt7996_phy *phy, u8 idx, bool active)
{
	struct mt7996_dev *dev = phy->dev;
	int mode, ret;

	lockdep_assert_held(&dev->mt76.mutex);
	if (!zte_mru_supported(dev) || phy->mt76->band_idx != MT_BAND1 ||
	    idx >= 64)
		return;

	if (!active) {
		dev->zte_mru_bss &= ~BIT_ULL(idx);
		if (!dev->zte_mru_bss)
			dev->zte_mru_ack = 0;
		return;
	}

	dev->zte_mru_bss |= BIT_ULL(idx);
	mode = dev->zte_mru_request ? dev->zte_mru_request - 1 : mru_boot;
	if (mode != 0 && mode != 1)
		return;
	ret = zte_mru_apply(dev, mode);
	if (ret)
		dev_warn_ratelimited(dev->mt76.dev, "5 GHz MRU policy failed: %d\n", ret);
}

static int zte_mru_get(void *data, u64 *val)
{
	struct mt7996_dev *dev = data;

	mutex_lock(&dev->mt76.mutex);
	/* 2: no policy acknowledgement, 3: no active 5 GHz EHT BSS. */
	*val = !dev->zte_mru_bss ? 3 :
		dev->zte_mru_ack ? dev->zte_mru_ack - 1 : 2;
	mutex_unlock(&dev->mt76.mutex);
	return 0;
}

static int zte_mru_set(void *data, u64 val)
{
	struct mt7996_dev *dev = data;
	int ret;

	if (val > 1)
		return -EINVAL;
	mutex_lock(&dev->mt76.mutex);
	ret = zte_mru_apply(dev, val);
	mutex_unlock(&dev->mt76.mutex);
	return ret;
}

DEFINE_DEBUGFS_ATTRIBUTE(zte_mru_fops, zte_mru_get, zte_mru_set, "%llu\n");

void mt7996_zte_mru_debugfs(struct mt7996_dev *dev, struct dentry *dir)
{
	if (zte_mru_supported(dev))
		debugfs_create_file("zte_mru", 0600, dir, dev, &zte_mru_fops);
}
