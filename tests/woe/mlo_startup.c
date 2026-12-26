// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>

typedef uint8_t u8;
#define BIT(i) (1U << (i))
#define BSS_CHANGED_BASIC_RATES BIT(0)
#define BSS_CHANGED_MCAST_RATE BIT(1)
#define BSS_CHANGED_BEACON_ENABLED BIT(2)
#define BSS_CHANGED_BSSID BIT(3)
#define BSS_CHANGED_ERP_SLOT BIT(4)
#define BSS_CHANGED_HT BIT(5)
#define BSS_CHANGED_ERP_CTS_PROT BIT(6)
#define NL80211_IFTYPE_AP 3
#define MT_WCID_FLAG_PS 1
#define MT_TXS0_TXS_FORMAT (3U<<23)
#define MT_TXS0_QUEUE_TIMEOUT BIT(18)
#define MT_TXS5_F0_TX_COUNT (31U<<25)
#define FIELD_GET(mask,x) (((x)&(mask))>>__builtin_ctz(mask))
#define le32_get_bits(x,mask) FIELD_GET(mask,x)
#define is_mt7990(d) (true)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define set_bit(b,f) (*(f)|=BIT(b))
#define clear_bit(b,f) (*(f)&=~BIT(b))
#define is_zero_ether_addr(a) false
#define mt7996_mcu_set_protection(...) assert(0)
#define mt7996_mcu_set_timing(...) assert(0)
#define mt7996_mcu_add_sta(...) (++sta_updates)
#define dev_warn_ratelimited(...) assert(0)
#define mt7996_mcu_add_uni_tlv(s,t,l) ((struct tlv *)&(s)->bmc)
enum nl80211_band { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ };
struct channel { enum nl80211_band band; };
struct cfg80211_chan_def { struct channel *chan; };
struct mt76_phy { struct cfg80211_chan_def chandef; void *priv; };
struct mt7996_phy { struct mt76_phy *mt76; int slottime; };
struct mt76_vif_link { int basic_rates_idx, mcast_rates_idx; bool offchannel; };
struct mt7996_vif_link { struct mt76_vif_link mt76; };
struct ieee80211_vif { int type; bool mld; };
struct ieee80211_bss_conf {
    struct ieee80211_vif *vif;
    unsigned basic_rates, mcast_rate[2];
    bool enable_beacon, use_short_slot;
};
struct bss_rate_tlv { bool short_preamble; u8 mc_fixed_rate, bc_fixed_rate; };
struct sk_buff { struct bss_rate_tlv bmc; };
static int sta_updates, rate_updates, failures;
static struct sk_buff cmd;
static struct channel chan;
static struct mt76_phy mp = { .chandef.chan=&chan };
static struct mt7996_phy radio = { .mt76=&mp };
static struct mt7996_vif_link member;
static struct ieee80211_vif ap = { NL80211_IFTYPE_AP, true };
/* BMC */

static int update(struct mt7996_phy *phy, struct mt76_vif_link *mlink)
{
    mt7996_mcu_bss_bmc_tlv(&cmd, mlink, phy);
    rate_updates++;
    return 0;
}
#define mt7996_mcu_update_bss_bmc(p,l) update(p,l)
#define mt7996_mcu_add_bss_info(p,v,i,l,s,e) update(p,l)
static unsigned mt7996_get_rates_table(struct mt7996_phy *phy,
        struct ieee80211_bss_conf *info, bool beacon, bool mcast)
{
    unsigned band=phy->mt76->chandef.chan->band;
    unsigned i=mcast && info->mcast_rate[band] ? info->mcast_rate[band]-1 :
               __builtin_ctz(info->basic_rates);
    return 31 + 2 * (i + (band ? 4 : 0));
}
static void change(struct ieee80211_bss_conf *info, unsigned changed)
{
    struct mt7996_vif_link *link=&member;
    struct ieee80211_vif *vif=info->vif;
    struct mt76_phy *mphy=&mp;
    struct mt7996_phy *phy;
    bool mld_ap=false;
    (void)mld_ap; (void)vif;
    /* BSS */
}
static int initial_ps(unsigned setup, unsigned link_id, bool mlo)
{
    struct { bool mlo; } peer={mlo}, *sta=&peer;
    struct { unsigned deflink_id, woe_setup_id; } owner={setup,setup}, *msta=&owner;
    struct { bool woe_rx_ps; struct { unsigned flags; } wcid; } member={0}, *msta_link=&member;
    struct ieee80211_bss_conf bss={.vif=&ap}, *link_conf=&bss;
    (void)link_conf; (void)sta; (void)msta;
    /* INITIAL_PS */
    return !!(msta_link->wcid.flags & BIT(MT_WCID_FLAG_PS));
}
static int sample(unsigned txs, unsigned attempts)
{
    struct { bool link_valid; } link={true}, *wcid=&link;
    unsigned txs_data[6]={[5]=attempts<<25};
    (void)wcid; (void)txs_data;
    if (false) goto out;
    /* SAMPLE */
    return 1;
out:
    return 0;
}
#define EXPECT(e) do { if (!(e)) { fprintf(stderr,"failed: %s\n",#e); ++failures; } } while (0)
int main(void)
{
    mp.priv=&radio;
    for (unsigned setup=0; setup<2; setup++) {
        EXPECT(!initial_ps(setup,setup,true));
        EXPECT(initial_ps(setup,1-setup,true));
        EXPECT(!initial_ps(setup,1-setup,false));
        chan.band=setup;
        struct ieee80211_bss_conf bss={.vif=&ap,.enable_beacon=true,
            .basic_rates=setup ? BIT(0) : BIT(4)|BIT(6)|BIT(8)};
        member.mt76=(struct mt76_vif_link){.basic_rates_idx=31,.mcast_rates_idx=31};
        sta_updates=rate_updates=0;
        change(&bss,BSS_CHANGED_BASIC_RATES|BSS_CHANGED_BEACON_ENABLED);
        EXPECT(cmd.bmc.bc_fixed_rate==39 && cmd.bmc.mc_fixed_rate==39);
        EXPECT(rate_updates==1 && sta_updates==1);
        bss.mcast_rate[setup]=setup ? 3 : 7;
        change(&bss,BSS_CHANGED_MCAST_RATE);
        EXPECT(cmd.bmc.bc_fixed_rate==43 && cmd.bmc.mc_fixed_rate==43);
        bss.mcast_rate[setup]=0;
        change(&bss,BSS_CHANGED_MCAST_RATE);
        EXPECT(cmd.bmc.bc_fixed_rate==39 && rate_updates==3 && sta_updates==1);
        bss.enable_beacon=false;
        change(&bss,BSS_CHANGED_BASIC_RATES|BSS_CHANGED_BEACON_ENABLED);
        EXPECT(rate_updates==3 && sta_updates==1);
    }
    ap.mld=false;
    EXPECT(!initial_ps(0,1,true));
    struct ieee80211_bss_conf legacy={.vif=&ap,.basic_rates=BIT(0),.enable_beacon=true};
    change(&legacy,BSS_CHANGED_BASIC_RATES);
    EXPECT(rate_updates==3 && sta_updates==1);
    EXPECT(!sample(MT_TXS0_QUEUE_TIMEOUT,0));
    EXPECT(sample(MT_TXS0_QUEUE_TIMEOUT,1));
    EXPECT(sample(MT_TXS0_QUEUE_TIMEOUT|BIT(23),0));
    EXPECT(sample(0,1)); /* real CCK 1 Mb/s remains representable */
    if (!failures) puts("BMC, initial PS, TXS: PASS");
    return failures!=0;
}
