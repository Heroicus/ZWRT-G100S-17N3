// SPDX-License-Identifier: GPL-2.0-only
/* Host shims only. The descriptor definitions, selection, packing, token
 * classification, and TX_FREE parser are extracted from the driver. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
typedef unsigned int atomic_t;
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m,v) (((v)&(m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define u32_get_bits(v,m) FIELD_GET(m,v)
#define le32_get_bits(v,m) FIELD_GET(m,v)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define __packed __attribute__((packed))
#define __aligned(n) __attribute__((aligned(n)))
#define likely(x) (x)
#define unlikely(x) (x)
#define cpu_to_le16(v) (v)
#define cpu_to_le32(v) (v)
#define cpu_to_be16(v) __builtin_bswap16(v)
#define le16_to_cpu(v) (v)
#define le32_to_cpu(v) (v)
#define get_unaligned_be16(p) (((p)[0]<<8)|(p)[1])
#define READ_ONCE(v) (v)
#define test_bit(b,p) (!!(*(p)&BIT(b)))
#define atomic_inc(p) (++*(p))
#define atomic_read(p) (*(p))
#define atomic64_add(n,p) (*(p)+=(n))
static unsigned int atomic_cmpxchg(atomic_t *p, unsigned int old, unsigned int val)
{ unsigned int prev=*p; if (prev==old) *p=val; return prev; }

/* DESCRIPTORS */
#define MT_BAND0 0
#define MT_BAND1 1
#define MT_BAND2 2
#define MT_WCID_FLAG_PS 3
#define MT_PACKET_ID_FIRST 3
#define MT_TX_HW_QUEUE_PHY GENMASK(3,2)
#define MT7996_BASIC_RATES_TBL 31
#define MT7996_MAX_WMM_SETS 4
#define CONFIG_MT7996_ZTE_WOE 1
#define ZTE_WOE_MAX_PORTS 2
#define MT7996_ZTE_WOE_BATCH_MAX 128
enum mt76_txq_id { MT_TXQ_BE=2, MT_TXQ_PSD=4 };
#define NL80211_IFTYPE_AP 3
#define ETH_P_PAE 0x888e
#define ETH_P_802_3_MIN 1536
#define ETH_ALEN 6
#define ETH_HLEN 14
#define IEEE80211_MLD_MAX_NUM_LINKS 3
#define IEEE80211_LINK_UNSPECIFIED 15
#define IEEE80211_TX_CTRL_MLO_LINK GENMASK(31,28)
#define IEEE80211_TX_CTRL_PS_RESPONSE BIT(1)
#define IEEE80211_TX_CTRL_PORT_CTRL_PROTO BIT(0)
#define IEEE80211_TX_CTL_HW_80211_ENCAP BIT(1)
#define IEEE80211_TX_CTL_USE_MINRATE BIT(2)
#define IEEE80211_TX_CTL_NO_ACK BIT(3)
#define IEEE80211_TX_CTL_INJECTED BIT(4)
#define IEEE80211_TX_CTL_TX_OFFCHAN BIT(5)
#define IEEE80211_TX_CTL_REQ_TX_STATUS BIT(6)
#define RATE_INFO_FLAGS_EHT_MCS BIT(7)
#define time_after_eq(a,b) ((long)((a)-(b))>=0)
#define msecs_to_jiffies(n) (n)
static unsigned long jiffies;
static unsigned long cmpxchg(unsigned long *p, unsigned long old, unsigned long val)
{ unsigned long prev=*p; if (prev==old) *p=val; return prev; }
#define IEEE80211_FCTL_FTYPE 0x0c
#define IEEE80211_FCTL_STYPE 0xf0
#define IEEE80211_FTYPE_DATA 8
#define IEEE80211_STYPE_QOS_DATA 0x80
#define IEEE80211_QOS_CTL_TID_MASK 15
#define IEEE80211_SEQ_TO_SN(sn) ((sn)>>4)
#define IEEE80211_MIN_ACTION_SIZE 25
#define WLAN_CATEGORY_BACK 3
#define WLAN_CATEGORY_PROTECTED_EHT 37
#define WLAN_PROTECTED_EHT_ACTION_TTLM_TEARDOWN 2
#define WLAN_ACTION_ADDBA_REQ 0
#define BSS_CHANGED_BEACON BIT(0)
#define BSS_CHANGED_BEACON_ENABLED BIT(1)
#define BSS_CHANGED_UNSOL_BCAST_PROBE_RESP BIT(2)
#define BSS_CHANGED_FILS_DISCOVERY BIT(3)
#define ieee80211_is_mgmt(f) (((f)&12)==0)
#define ieee80211_is_data(f) (((f)&12)==8)
#define ieee80211_is_data_qos(f) (((f)&0x8c)==0x88)
#define ieee80211_is_data_present(f) (((f)&0x4c)==8)
#define ieee80211_has_a4(f) (((f)&0x300)==0x300)
#define ieee80211_has_tods(f) ((f)&0x100)
#define ieee80211_has_fromds(f) ((f)&0x200)
#define ieee80211_has_morefrags(f) ((f)&0x400)
#define ieee80211_is_first_frag(sc) (!((sc)&15))
#define ieee80211_is_action(f) ((f)==0xd0)
#define ieee80211_is_beacon(f) ((f)==0x80)
#define ieee80211_is_nullfunc(f) (((f)&0xfc)==0x48)
#define ieee80211_is_qos_nullfunc(f) (((f)&0xfc)==0xc8)
#define ieee80211_is_back_req(f) ((f)==0x84)
#define ieee80211_is_robust_mgmt_frame(s) false
#define ieee80211_get_hdrlen_from_skb(s) 26
#define ieee80211_vif_is_mld(v) ((v)->active_links)
#define is_multicast_ether_addr(p) ((p)[0]&1)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define IEEE80211_SKB_CB(s) (&(s)->cb)
struct ieee80211_hdr { u16 frame_control,duration; u8 addr1[6],addr2[6],addr3[6]; u16 seq_ctrl; u8 addr4[6]; };
struct ieee80211_bar { u16 start_seq_num; };
struct ieee80211_mgmt {
    u8 header[24];
    struct { struct { u8 category; union { struct { u8 action_code; } addba_req, ttlm_req; } u; } action; } u;
};
#define IEEE80211_KEY_FLAG_PAIRWISE BIT(0)
struct ieee80211_key_conf { int keyidx,flags,link_id; };
struct ieee80211_bss_conf { u8 addr[6],link_id; bool csa_active; };
struct ieee80211_vif { void *drv_priv; u8 type,addr[6]; u16 active_links; struct ieee80211_bss_conf *link_conf[3]; };
struct ieee80211_link_sta { struct ieee80211_sta *sta; u8 addr[6],link_id; };
struct ieee80211_sta { void *drv_priv; bool mlo,wme; u16 valid_links; u8 addr[6]; struct ieee80211_link_sta *link[3]; };
struct ieee80211_tx_info { u32 flags,hw_queue; struct { struct ieee80211_vif *vif; struct ieee80211_key_conf *hw_key; u32 flags,enqueue_time; } control; };
struct sk_buff { u8 *data; u16 len,priority,protocol; struct ieee80211_tx_info cb; };
struct ieee80211_hw { void *priv; };
struct ieee80211_tx_control { struct ieee80211_sta *sta; };
struct mt76_tx_info { struct sk_buff *skb; int nbuf; struct { u32 len,addr; bool skip_unmap; } buf[2]; };
#define RATE_INFO_FLAGS_SHORT_GI BIT(2)
#define NL80211_STA_INFO_TX_BITRATE 8
#define BIT_ULL(i) (1ULL<<(i))
struct rate_info { u16 legacy,flags; u8 mcs,nss; };
struct link_station_info { struct rate_info txrate; uint64_t filled; };
struct mt76_wcid {
    struct sk_buff *pktid; int list;
    struct rate_info rate;
    u16 idx; u8 phy_idx,link_id,hw_key_idx2;
    bool sta,link_valid,sta_disabled,offchannel,amsdu;
    unsigned long flags,ampdu_state;
    struct mt76_wcid *def_wcid; struct ieee80211_sta *peer;
    struct { unsigned tx_retries,tx_failed; } stats;
};
struct mt7996_v7_drop { atomic_t key,headers,no_try,no_try_ps; };
struct mt7996_sta_link {
    struct mt76_wcid wcid; struct mt7996_sta *sta;
    bool woe_ptk_ready,woe_mld_secure; u8 woe_vport,rx_pm;
    struct { u8 flowid_mask; } twt;
    atomic_t free_stat[3],free_no_try,free_ps,host_free,woe_free;
    atomic_t host_cross,host_fl_cross,hw_cross_band,mlo_fl;
    unsigned long mlo_probe_at;
    atomic_t data_txs,data_6m,data_eht;
    struct mt7996_v7_drop v7_drop[8]; atomic_t v7_overflow,v7_overflow_no_try;
};
struct mt7996_sta {
    struct mt7996_sta_link deflink,*link[3]; u8 deflink_id,seclink_id,woe_setup_id;
    u16 woe_setup_wcid; u32 woe_link_gen; struct mt7996_vif *vif;
};
struct mt76_phy { struct mt76_vif_link *roc_link; };
struct mt76_vif_link {
    struct mt76_wcid *wcid; struct mt76_phy *phy;
    u8 idx,band_idx,omac_idx,wmm_idx,mcast_rates_idx,beacon_rates_idx,basic_rates_idx;
    bool offchannel;
};
struct mt7996_vif {
    u32 woe_link_gen;
    struct { struct mt76_vif_link *link[3],*offchannel_link; struct mt76_phy *roc_phy; u8 deflink_id; } mt76;
    struct { struct mt76_vif_link mt76; } deflink;
};
struct mt7996_zte_woe_free_batch { u16 tokens[2][128],count[2]; bool need_sync[2]; };
struct mt7996_woe_band { bool configured; u16 token_start,token_end; };
struct mt7996_zte_woe_ctx { bool active; struct mt7996_woe_band bands[2]; struct mt7996_zte_woe_free_batch *pcpu_free; };
struct mt76_dev {
    struct mt76_wcid global_wcid,*wcid[32]; struct mt76_phy *phys[3];
    struct mt7996_zte_woe_ctx *woe; int token_size,token_count,tx_worker,status_lock;
    struct driver { unsigned txwi_size; } *drv;
};
struct mt7996_dev { struct mt76_dev mt76; };
struct mt76_txwi_cache { struct sk_buff *skb; };
struct list_head { int unused; };

static struct mt7996_dev chip;
static struct mt7996_sta owner;
static struct mt7996_sta_link secondary;
static struct mt7996_sta_link *hi=&owner.deflink, *lo=&secondary;
static struct mt7996_vif mvif;
static struct ieee80211_vif vif={.drv_priv=&mvif,.type=NL80211_IFTYPE_AP,.active_links=3};
static struct ieee80211_sta sta={.drv_priv=&owner,.mlo=true,.wme=true,.valid_links=3};
static struct mt7996_zte_woe_free_batch batch;
static struct mt7996_zte_woe_ctx ctx={true,{{true,1024,2047},{true,2048,3071}},&batch};
static struct mt76_phy phy[2];
static struct mt76_vif_link vl[2];
static struct ieee80211_link_sta ls[2];
static struct ieee80211_bss_conf bss[2];
static struct ieee80211_key_conf key={.flags=IEEE80211_KEY_FLAG_PAIRWISE,.link_id=-1};
static struct sk_buff packet;
static struct descriptor { u32 dw[32]; struct mt76_txwi_cache cache; } desc;
static int bh, rcu, pid=1, submitted, completed, outstanding, issue=42;
static bool mt7993=true;
#define is_mt7990(d) mt7993
#define is_mt7996(d) false
#define mt7996_has_wa(d) false
#define mt7996_hw_dev(h) (&chip)
#define mt76_vif_link_phy(l) ((l)->phy)
#define mt7996_band_valid(d,i) ((i)<2)
#define mt76_wcid_ptr(d,i) ((d)->mt76.wcid[i])
#define wcid_to_sta(w) ((w) ? (w)->peer : NULL)
#define mt7996_sta_link(m,i) ((i)<3 ? (m)->link[i] : NULL)
#define mt76_zte_woe_active(d) ((d)->woe!=NULL)
#define mt76_connac_lmac_mapping(q) (q)
#define skb_get_queue_mapping(s) 0
#define rcu_dereference(p) (p)
#define rcu_read_lock() (++rcu)
#define rcu_read_unlock() (--rcu)
#define spin_lock_bh(p) do { assert(rcu && !*(p)); ++*(p); } while(0)
#define spin_unlock_bh(p) do { assert(rcu && *(p)); --*(p); } while(0)
#define local_bh_disable() (++bh)
#define local_bh_enable() (--bh)
#define this_cpu_ptr(p) (p)
#define mt7996_woe_drain_free(b,f,x) assert(0)
#define dma_sync_single_for_cpu(...) ((void)0)
#define dma_sync_single_for_device(...) ((void)0)
#define ieee80211_free_txskb(...) assert(0)
#define mt76_tx(p,s,w,b) do { assert(rcu); submitted=(w)->idx; } while(0)
#define mt76_token_consume(d,t) (assert(!outstanding),outstanding=issue>=0,issue)
static struct mt76_txwi_cache *mt76_token_release(struct mt76_dev *d, u16 id, bool *wake)
{ assert(outstanding && id==42); outstanding=0; return &desc.cache; }
struct mt76_tx_cb { u8 pktid; u16 wcid; };
static struct mt76_tx_cb txcb;
#define mt76_tx_skb_cb(s) (&txcb)
#define MT_PACKET_ID_NO_SKB 1
#define U16_MAX UINT16_MAX
#define __mt76_wcid_ptr(d,i) ((i)<ARRAY_SIZE((d)->wcid) ? (d)->wcid[i] : NULL)
#define mt76_connac_txp_skb_unmap(d,t) assert((t)==&desc.cache)
#define idr_find(p,i) (assert(*(p)==NULL || (i)==9),*(p))
#define idr_remove(p,i) (*(p)=NULL)
#define idr_is_empty(p) (!*(p))
#define list_del_init(p) (*(p)=0)
static int mt76_tx_status_skb_add(struct mt76_dev *d, struct mt76_wcid *w, struct sk_buff *skb)
{
    skb->cb.control.flags=0;
    txcb=(struct mt76_tx_cb){.pktid=pid,.wcid=w->idx};
    return pid;
}
#define mt7996_txp_skb_unmap(d,t) assert((t)==&desc.cache)
#define mt76_get_txwi_ptr(d,t) (desc.dw)
#define mt7996_tx_check_aggr(l,w,s) assert((w)==&owner.deflink.wcid)
#define __mt76_tx_complete_skb(d,i,s,list) do { assert(d); completed=(i); } while(0)
#define mt76_put_txwi(d,t) assert(!(t)->skb)
#define mt7996_zte_woe_check_tx_ba(d,w,t) assert((w)==&owner.deflink.wcid)
#define mt76_queue_tx_cleanup(...) ((void)0)
#define WARN_ON_ONCE(x) (x)
#define LIST_HEAD(n) struct list_head n={0}
#define for_each_set_bit(i,p,n) for ((i)=0;(i)<(n);(i)++) if (*(p)&BIT(i))
#define mt76_wcid_add_poll(d,w) ((void)0)
#define mt7996_woe_poll_due(d) false
#define mt7996_mac_sta_poll(d) ((void)0)
#define mt76_set_tx_blocked(d,b) ((void)0)
#define mt76_worker_schedule(w) (++*(w))
#define list_for_each_entry_safe(s,t,l,m) for ((s)=(t)=NULL; (s)!=(t); (s)=(t))
#define skb_list_del_init(s) ((void)0)
#define napi_consume_skb(s,n) ((void)0)

/* DRIVER */

static void init(int setup)
{
    static struct driver drv={offsetof(struct descriptor,cache)};
    chip.mt76.drv=&drv; chip.mt76.woe=&ctx; chip.mt76.token_size=1024;
    owner=(struct mt7996_sta){.vif=&mvif,.deflink_id=setup,.woe_setup_id=setup,
        .seclink_id=1-setup,.woe_setup_wcid=5};
    secondary=(struct mt7996_sta_link){0};
    hi=setup ? &owner.deflink : &secondary;
    lo=setup ? &secondary : &owner.deflink;
    for (int i=0;i<2;i++) {
        struct mt7996_sta_link *l=i ? hi : lo;
        owner.link[i]=l; l->sta=&owner; l->woe_ptk_ready=l->woe_mld_secure=true;
        l->wcid=(struct mt76_wcid){.idx=i==setup ? 5 : 6,.link_id=i,.phy_idx=i,.sta=true,
            .link_valid=true,.peer=&sta,.def_wcid=&owner.deflink.wcid};
        chip.mt76.wcid[l->wcid.idx]=&l->wcid;
        mvif.mt76.link[i]=&vl[i]; vl[i]=(struct mt76_vif_link){.phy=&phy[i],.idx=i,.band_idx=i,.omac_idx=3+i};
        sta.link[i]=&ls[i]; ls[i].link_id=i; ls[i].sta=&sta; ls[i].addr[5]=12+i;
        vif.link_conf[i]=&bss[i]; bss[i].link_id=i; bss[i].addr[5]=22+i;
    }
    hi->woe_vport=setup ? 21 : 0; lo->wcid.flags=BIT(MT_WCID_FLAG_PS);
}

static void frame(bool encap, int link, int tid)
{
    static u32 data[32];
    memset(data,0,sizeof(data)); memset(&desc,0,sizeof(desc));
    packet=(struct sk_buff){.len=sizeof(data),.data=(u8 *)data,.priority=tid,
        .cb={.flags=encap ? IEEE80211_TX_CTL_HW_80211_ENCAP : 0,
             .control={.vif=&vif,.hw_key=&key,.flags=FIELD_PREP(IEEE80211_TX_CTRL_MLO_LINK,link)}}};
    if (encap) {
        packet.data[0]=2; packet.data[6]=4; packet.data[12]=8;
    } else {
        ((struct ieee80211_hdr *)data)->frame_control=0x0288;
    }
}

static void submit(int target, bool apply, bool fl)
{
    struct mt76_tx_info tx={.skb=&packet,.nbuf=2,.buf={{0},{.len=packet.len}}};
    struct mt76_connac_fw_txp *p=(void *)&desc.dw[8];
    assert(!mt7996_tx_prepare_skb(&chip.mt76,desc.dw,MT_TXQ_BE,&owner.deflink.wcid,&sta,&tx));
    assert(!tx.skb && outstanding && p->token==42 && p->rept_wds_wcid==target);
    assert(p->bss_idx==chip.mt76.wcid[target]->phy_idx);
    assert(chip.mt76.wcid[target]->def_wcid==&owner.deflink.wcid && txcb.wcid==target);
    assert(!!(p->flags & MT_CT_INFO_APPLY_TXD)==apply);
    assert(!!(desc.dw[5] & MT_TXD5_FL)==fl);
    if (apply) {
        assert(FIELD_GET(MT_TXD1_WLAN_IDX,desc.dw[1])==(unsigned)target);
        assert(FIELD_GET(MT_TXD1_TGID,desc.dw[1])==p->bss_idx);
        assert(FIELD_GET(MT_TXD1_OWN_MAC,desc.dw[1])==3U+p->bss_idx);
        assert(FIELD_GET(MT_TXD1_TID,desc.dw[1])==packet.priority);
        assert(!!(desc.dw[5]&MT_TXD5_TX_STATUS_HOST)==(pid>=MT_PACKET_ID_FIRST));
    }
    bool encap = packet.cb.flags & IEEE80211_TX_CTL_HW_80211_ENCAP;
    if (apply && encap)
        assert(!(desc.dw[3] & MT_TXD3_SW_POWER_MGMT));
    if (fl && !encap && ieee80211_is_qos_nullfunc(((struct ieee80211_hdr *)packet.data)->frame_control)) {
        assert(desc.dw[6]&MT_TXD6_DIS_MAT);
    } else if (fl && packet.protocol!=cpu_to_be16(ETH_P_PAE)) {
        assert(!(desc.dw[6]&MT_TXD6_DIS_MAT));
        assert(desc.dw[3]&MT_TXD3_PROTECT_FRAME);
        assert(!(desc.dw[1]&MT_TXD1_FIXED_RATE));
        assert(!(desc.dw[3]&MT_TXD3_BA_DISABLE));
        assert(!(desc.dw[6]&(MT_TXD6_FIXED_BW|MT_TXD6_TX_RATE)));
    }
}

static void release(u16 pair, u16 token, u32 status)
{
    u32 words[]={FIELD_PREP(MT_TXFREE0_MSDU_CNT,1),FIELD_PREP(MT_TXFREE1_VER,7),
        MT_TXFREE_INFO_PAIR|FIELD_PREP(MT_TXFREE_INFO_WLAN_ID,pair),
        MT_TXFREE_INFO_PAIR,MT_TXFREE_INFO_HEADER|status,token|(0x7fffU<<15)};
    mt7996_mac_tx_free(&chip,words,sizeof(words));
    assert(!bh && !outstanding);
    if (token==42) assert(completed==pair && !desc.cache.skb);
}

static void check(int target, bool apply, bool fl)
{ submit(target,apply,fl); release(target,42,BIT(24)); }

static void update_rate(struct mt76_wcid *wcid, struct sk_buff *skb,
                        struct rate_info rate, u32 txs)
{
    struct mt76_dev *mdev=&chip.mt76;
    (void)mdev;
    /* TXS UPDATE */
out:
    return;
}

static void check_mlo_data_rate(void)
{
    struct rate_info eht={.flags=RATE_INFO_FLAGS_EHT_MCS,.mcs=9,.nss=2};
    struct rate_info cck={.legacy=10}, ofdm={.legacy=60};
    for (int setup=0; setup<2; ++setup) {
        init(setup);
        struct mt76_wcid *wcid=&lo->wcid;
        frame(true,0,0);
        update_rate(wcid,&packet,eht,0);
        frame(false,0,0);
        ((struct ieee80211_hdr *)packet.data)->frame_control=0xc8; /* QoS Null */
        update_rate(wcid,&packet,cck,0);
        ((struct ieee80211_hdr *)packet.data)->frame_control=0xd0; /* action */
        update_rate(wcid,&packet,ofdm,0);
        frame(false,0,0);
        packet.protocol=cpu_to_be16(ETH_P_PAE);
        update_rate(wcid,&packet,cck,0);
        update_rate(wcid,NULL,cck,0);
        frame(false,0,0);
        update_rate(wcid,&packet,cck,MT_TXS0_ACK_ERROR_MASK);
        assert(wcid->rate.flags==RATE_INFO_FLAGS_EHT_MCS && wcid->rate.mcs==9);
        assert(lo->data_txs==1 && lo->data_eht==1);
        /* A confirmed CCK data frame must remain visible, including 1 Mbps. */
        update_rate(wcid,&packet,cck,0);
        assert(wcid->rate.legacy==10 && lo->data_txs==2);
        frame(true,0,0);
        update_rate(wcid,&packet,ofdm,0);
        assert(wcid->rate.legacy==60 && lo->data_6m==1);
        sta.mlo=false;
        update_rate(wcid,NULL,cck,0);
        assert(wcid->rate.legacy==10);
        sta.mlo=true;
    }
}

int main(void)
{
    check_mlo_data_rate();
    init(1);
    for (int action=0;action<=3;action++) {
        frame(false,1,7);
        ((struct ieee80211_hdr *)packet.data)->frame_control=0xd0;
        packet.data[24]=WLAN_CATEGORY_PROTECTED_EHT;
        packet.data[25]=action;
        mt7996_mac_write_txwi(&chip,desc.dw,&packet,&hi->wcid,&key,1,MT_TXQ_BE,0,1);
        /* PKB #90 + 253: MLD unicast mgmt pins link via MT_TXD5_FL without ALTX0 override. */
        assert((desc.dw[5] & MT_TXD5_FL) && FIELD_GET(MT_TXD0_Q_IDX,desc.dw[0])!=MT_LMAC_ALTX0);
    }
    struct ieee80211_hw hw={&phy[1]};
    struct ieee80211_tx_control control={&sta};
    struct link_station_info info={0};
    hi->wcid.rate=(struct rate_info){.flags=BIT(7),.mcs=11,.nss=2};
    lo->wcid.rate.legacy=60;
    mt7996_link_sta_statistics(&hw,&vif,&ls[0],&info);
    assert(info.txrate.legacy==60 && info.filled==BIT_ULL(NL80211_STA_INFO_TX_BITRATE));
    mt7996_link_sta_statistics(&hw,&vif,&ls[1],&info);
    assert(!info.txrate.legacy && info.txrate.mcs==11 && !chip.mt76.status_lock && !rcu);
    info.filled=0; lo->wcid.rate=(struct rate_info){.flags=RATE_INFO_FLAGS_SHORT_GI};
    mt7996_link_sta_statistics(&hw,&vif,&ls[0],&info);
    assert(!info.filled);
    chip.mt76.wcid[5]=NULL;
    mt7996_link_sta_statistics(&hw,&vif,&ls[1],&info);
    assert(!info.filled && !rcu);
    chip.mt76.wcid[5]=&hi->wcid;
    frame(true,0,5);
    u8 saved[32]; memcpy(saved,packet.data,sizeof(saved));
    mt7996_tx(&hw,&control,&packet);
    assert(!rcu && submitted==5 && !memcmp(saved,packet.data,sizeof(saved)));
    assert(mt7996_rx_get_wcid(&chip,5,0)==&lo->wcid);
    mvif.mt76.link[0]=NULL;
    assert(!mt7996_rx_get_wcid(&chip,5,0));
    mvif.mt76.link[0]=&vl[0]; chip.mt76.wcid[6]=NULL;
    assert(!mt7996_rx_get_wcid(&chip,5,0));
    chip.mt76.wcid[6]=&lo->wcid;

    for (int i=0;i<16;i++) {
        frame(true,0,i); check(5,true,true);
        frame(false,15,i); check(5,true,true);
    }
    pid=9; frame(true,0,6); check(5,true,true); pid=1;
    assert(hi->mlo_fl==33);
    frame(false,0,3); check(6,true,false); /* explicit link */
    frame(false,15,3); ((struct ieee80211_hdr *)packet.data)->frame_control=0xc8;
    check(5,true,true); /* QoS Null: translated and link-specific */
    frame(false,15,0); packet.protocol=cpu_to_be16(ETH_P_PAE); check(5,true,true);
    frame(true,0,0); packet.data[0]=1; check(5,false,false);
    frame(true,0,0); packet.cb.control.flags|=IEEE80211_TX_CTRL_PS_RESPONSE; check(5,false,false);
    frame(true,0,0); packet.cb.flags|=IEEE80211_TX_CTL_TX_OFFCHAN; check(5,false,false);
    frame(true,0,0); packet.cb.control.hw_key=NULL; check(5,false,false);
    lo->wcid.flags=0; frame(true,0,7); check(5,true,true); /* both awake */
    hi->wcid.flags=BIT(MT_WCID_FLAG_PS); frame(true,0,7); check(6,true,true);
    /* A link removed from the active mask must not get FL on a stale wake. */
    vif.active_links=BIT(1);
    frame(true,0,7); check(5,false,false);
    vif.active_links=3;
    lo->wcid.flags=BIT(MT_WCID_FLAG_PS); frame(true,0,7); check(5,false,false); /* TIM */
    hi->wcid.flags=0;
#define EXCLUDE(field,value) do { __typeof__(field) orig=(field); (field)=(value); \
    frame(true,0,5); check(5,false,false); (field)=orig; } while(0)
    EXCLUDE(vl[0].offchannel,true); EXCLUDE(lo->woe_ptk_ready,false);
    EXCLUDE(hi->woe_mld_secure,false); EXCLUDE(hi->twt.flowid_mask,1);
    EXCLUDE(lo->twt.flowid_mask,1); EXCLUDE(lo->wcid.sta_disabled,true);
    EXCLUDE(chip.mt76.wcid[6],NULL); EXCLUDE(owner.woe_setup_wcid,8);
    EXCLUDE(vif.active_links,2); EXCLUDE(sta.valid_links,2);
    EXCLUDE(vif.type,1); EXCLUDE(chip.mt76.woe,NULL); EXCLUDE(mt7993,false);
    EXCLUDE(key.keyidx,1); EXCLUDE(mvif.woe_link_gen,1); EXCLUDE(vl[1].offchannel,true);
    sta.mlo=false; sta.valid_links=2; frame(false,15,1); check(5,true,false);
    sta.mlo=true; sta.valid_links=3;
    assert(hi->mlo_fl==34 && lo->mlo_fl==1);
    frame(true,0,0);
    struct mt76_tx_info tx={.skb=&packet,.nbuf=2};
    issue=-ENOMEM;
    assert(mt7996_tx_prepare_skb(&chip.mt76,desc.dw,MT_TXQ_BE,&owner.deflink.wcid,&sta,&tx)==-ENOMEM);
    assert(!outstanding && !desc.cache.skb && hi->mlo_fl==34);
    issue=42;

    /* Synthetic PAIR=6: distinguish a host TXP targeting 5, a 5G WOE
     * token and a 2G WOE token. Zero attempts are not token counts. */
    for (int i=0;i<333;i++) {
        frame(true,0,5); submit(5,true,true);
        release(6,42,0x30000010);
    }
    for (int i=0;i<67;i++) release(6,2048+i,0x30000010);
    assert(lo->free_stat[2]==400 && lo->free_no_try==400 && !lo->free_ps);
    assert(lo->host_cross==333 && lo->host_fl_cross==333 && lo->hw_cross_band==67);
    assert(lo->woe_free==67 && batch.count[1]==67 && !batch.count[0]);
    assert(lo->v7_drop[0].key==((2<<7)|(3<<5)|16) && lo->v7_drop[0].headers==333);
    assert(lo->v7_drop[1].key==((1<<7)|(3<<5)|16) && lo->v7_drop[1].no_try==67);
    assert(lo->v7_drop[0].no_try_ps==333 && lo->v7_drop[1].no_try_ps==67);
    lo->wcid.flags=0;
    for (int i=0;i<22;i++) {
        frame(false,0,3); submit(6,true,false);
        release(6,42,i<13 ? 0x10000010 : 0x11000010);
    }
    release(6,1024,BIT(24));
    assert(lo->free_no_try==413 && lo->free_stat[0]==22 && lo->v7_drop[2].key==((2<<7)|(1<<5)));
    assert(lo->v7_drop[2].no_try==13 && !lo->v7_drop[2].no_try_ps);
    assert(batch.count[0]==1 && lo->hw_cross_band==67 && lo->host_cross==333);
    /* A status header may cover multiple tokens; never split a mixed PAIR. */
    frame(true,0,7); packet.cb.control.flags|=IEEE80211_TX_CTRL_PS_RESPONSE; submit(5,false,false);
    u32 mixed[]={FIELD_PREP(MT_TXFREE0_MSDU_CNT,2), FIELD_PREP(MT_TXFREE1_VER,7),
        MT_TXFREE_INFO_PAIR|(6U<<12), MT_TXFREE_INFO_PAIR, 0x70000010, 42U|(1025U<<15)};
    mt7996_mac_tx_free(&chip,mixed,sizeof(mixed));
    assert(!outstanding && !bh && lo->v7_drop[3].key==((3<<7)|(3<<5)|16));
    assert(lo->v7_drop[3].headers==1 && lo->v7_drop[3].no_try==1);
    assert(lo->host_cross==334 && lo->host_fl_cross==333 && lo->hw_cross_band==67);


    /* Same policy in both association orders, independent of vport and TID. */
    for (int setup=0; setup<2; setup++) {
        init(setup);
        hi->woe_vport=0;
        int h=hi->wcid.idx, l=lo->wcid.idx;
        frame(false,15,5);
        memcpy(saved,packet.data,sizeof(saved));
        mt7996_tx(&hw,&control,&packet);
        assert(submitted==5 && !memcmp(saved,packet.data,sizeof(saved)));
        frame(false,0,5);
        mt7996_tx(&hw,&control,&packet);
        assert(submitted==l && ((struct ieee80211_hdr *)packet.data)->addr1[5]==ls[0].addr[5]);
        for (int ps=0; ps<4; ps++) {
            hi->wcid.flags=ps&2 ? BIT(MT_WCID_FLAG_PS) : 0;
            lo->wcid.flags=ps&1 ? BIT(MT_WCID_FLAG_PS) : 0;
            int target=ps==3 ? 5 : ps==2 ? l : h;
            for (int tid=0; tid<16; tid++) {
                frame(true,0,tid); check(target,ps!=3,ps!=3);
                frame(false,15,tid); check(target,true,ps!=3);
            }
        }
        assert(hi->mlo_fl==64 && lo->mlo_fl==32);
        assert(!hi->host_cross && !lo->host_cross);
        hi->wcid.flags=0;
        jiffies+=249; frame(true,0,0); check(h,true,true);
        assert(!(packet.cb.flags&IEEE80211_TX_CTL_REQ_TX_STATUS));
        jiffies++; pid=9; frame(true,0,6); submit(h,true,true);
        assert(packet.cb.flags&IEEE80211_TX_CTL_REQ_TX_STATUS);
        release(l,42,0x30000010); pid=1;
        assert(lo->host_cross==1 && lo->host_fl_cross==1);
        frame(true,0,0); check(h,true,true);
        assert(!(packet.cb.flags&IEEE80211_TX_CTL_REQ_TX_STATUS));
        struct rate_info eht={.flags=RATE_INFO_FLAGS_EHT_MCS}, basic={.legacy=60};
        mt7996_mlo_count_txs(&hi->wcid,&packet,&eht);
        mt7996_mlo_count_txs(&lo->wcid,&packet,&basic);
        frame(false,15,0); ((struct ieee80211_hdr *)packet.data)->frame_control=0xd0;
        mt7996_mlo_count_txs(&hi->wcid,&packet,&basic);
        frame(false,15,0); packet.protocol=cpu_to_be16(ETH_P_PAE);
        mt7996_mlo_count_txs(&hi->wcid,&packet,&basic);
        assert(hi->data_txs==1 && hi->data_eht==1 && !hi->data_6m);
        assert(lo->data_txs==1 && !lo->data_eht && lo->data_6m==1);
        frame(false,0,3); check(l,true,false);
        frame(false,15,3); ((struct ieee80211_hdr *)packet.data)->frame_control=0xc8;
        check(5,true,true);
        frame(false,15,0); packet.protocol=cpu_to_be16(ETH_P_PAE); check(5,true,true);
        frame(true,0,0); packet.data[0]=1; check(h,false,false);
        frame(true,0,0); packet.cb.control.flags|=IEEE80211_TX_CTRL_PS_RESPONSE; check(h,false,false);
        frame(true,0,0); packet.cb.control.flags|=IEEE80211_TX_CTRL_PORT_CTRL_PROTO; check(h,false,false);
        frame(true,0,0); packet.cb.flags|=IEEE80211_TX_CTL_TX_OFFCHAN; check(h,false,false);
        frame(true,0,0); packet.cb.flags|=IEEE80211_TX_CTL_USE_MINRATE; check(h,false,false);
        frame(true,0,0); packet.cb.control.hw_key=NULL; check(h,false,false);
#undef EXCLUDE
#define EXCLUDE(field,value) do { __typeof__(field) orig=(field); (field)=(value); \
    frame(true,0,5); check(h,false,false); (field)=orig; } while(0)
        EXCLUDE(hi->woe_ptk_ready,false); EXCLUDE(lo->woe_ptk_ready,false);
        EXCLUDE(hi->woe_mld_secure,false); EXCLUDE(lo->woe_mld_secure,false);
        EXCLUDE(hi->twt.flowid_mask,1); EXCLUDE(lo->twt.flowid_mask,1);
        EXCLUDE(vl[0].offchannel,true); EXCLUDE(vl[1].offchannel,true);
        EXCLUDE(key.flags,0); EXCLUDE(key.link_id,0); EXCLUDE(sta.link[1],NULL);
        EXCLUDE(bss[0].csa_active,true); EXCLUDE(bss[1].link_id,0);
        EXCLUDE(vl[1].band_idx,0); EXCLUDE(owner.woe_setup_wcid,8);
        EXCLUDE(mvif.woe_link_gen,1); EXCLUDE(key.keyidx,1);
        EXCLUDE(vif.type,1); EXCLUDE(chip.mt76.woe,NULL); EXCLUDE(mt7993,false);
        assert(hi->mlo_fl==67 && lo->mlo_fl==32);
        frame(true,0,0); tx=(struct mt76_tx_info){.skb=&packet,.nbuf=2};
        issue=-ENOMEM;
        assert(mt7996_tx_prepare_skb(&chip.mt76,desc.dw,MT_TXQ_BE,&owner.deflink.wcid,&sta,&tx)==-ENOMEM);
        assert(!outstanding && !desc.cache.skb && hi->mlo_fl==67);
        issue=42;

        /* Failure after PID allocation: same numeric PID on both WCIDs. */
        struct sk_buff unrelated={0};
        pid=9; frame(true,0,5); submit(h,true,true); pid=1;
        hi->wcid.pktid=&packet; hi->wcid.list=1; lo->wcid.pktid=&unrelated;
        tx.skb=NULL;
        mt7996_woe_abort_txwi(&chip.mt76,&owner.deflink.wcid,desc.dw,&desc.cache,&tx);
        assert(!outstanding && !rcu && !desc.cache.skb && tx.skb==&packet);
        assert(!hi->wcid.pktid && !hi->wcid.list && lo->wcid.pktid==&unrelated);
        assert(txcb.wcid==U16_MAX && txcb.pktid==MT_PACKET_ID_NO_SKB);
    }
    return 0;
}
