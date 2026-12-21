// SPDX-License-Identifier: GPL-2.0-only
// Host shims only. fttr_native.inc contains the patched driver's routines.
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned long long u64;
typedef int netdev_tx_t;
#define ETH_ALEN 6
#define ETH_HLEN 14
#define VLAN_ETH_HLEN 18
#define VLAN_VID_MASK 4095
#define ZX279133_FTTR_FDB_AGE 100
#define ZX279133_FTTR_FDB_MAX 256
#define ZX279133_FTTR_MAX_GEMS 100
#define ZX279133_FTTR_GEM_MIN 1
#define ZX279133_FTTR_GEM_MAX 4095
#define ZX279133_ZX201_FTTR_BC_GEM 0xffe
#define ZX279133_ZX201_FTTR_MC_GEM 0xffd
#define BIT(n) (1U << (n))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define likely(x) (x)
#define unlikely(x) (x)
#define time_after(a,b) ((a)>(b))
#define __ffs(mask) __builtin_ctz(mask)
#define NETDEV_TX_OK 0
struct hlist_node { struct hlist_node *next; };
struct rcu_head { int unused; };
struct zx279133_fttr_zcam_row { int unused; };
struct net_device { struct zx279133_eth *priv; int tx, rx; };
struct sk_buff { u8 data[24]; unsigned len; u16 vid, in; };
struct zx279133_eth {
    bool fttr_enabled, fttr_hairpin_en, fttr_client_isolate, fttr_stopping, companion_fttr;
    int fttr_isolate_lock, fttr_fdb_lock, fttr_fdb_count, fttr_zcam_work;
    u64 fttr_isolate_rx_drops, fttr_isolate_tx_drops;
    u32 fttr_onu_reg_mask, fttr_onu_fdb_mask;
    u16 fttr_onu_gem[32];
    struct hlist_node *fttr_fdb_ht[1];
    struct net_device *ndev, *companion_fttr_ndev;
    struct zx279133_fttr_gems *fttr_gems;
};
struct device { struct zx279133_eth *eth; };
struct device_attribute { int unused; };
static int rcu, admin, scrub, sent, freed;
static u16 last;
static unsigned long jiffies=1;
static const u8 router[]={2,0,0,0,0,1}, host[]={2,0,0,0,0,2}, peer[]={2,0,0,0,0,3};
#define netdev_priv(dev) (&(dev)->priv)
#define netif_running(dev) (!!(dev))
#define mutex_lock(p) assert(++*(p)==1)
#define mutex_unlock(p) assert(--*(p)==0)
#define spin_lock_bh mutex_lock
#define spin_unlock_bh mutex_unlock
#define rcu_read_lock() (rcu++)
#define rcu_read_unlock() assert(--rcu>=0)
#define rcu_dereference(p) (p)
#define rcu_dereference_protected(p,c) (p)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define synchronize_rcu() assert(!rcu)
#define hlist_for_each_entry(e,head,member) for ((e)=(void*)*(head);(e);(e)=(void*)(e)->member.next)
#define hlist_for_each_entry_rcu hlist_for_each_entry
#define hlist_add_head_rcu(n,h) do { (n)->next=*(h); *(h)=(n); } while (0)
#define kzalloc(n,gfp) calloc(1,n)
#define kstrndup(buf,n,gfp) strndup(buf,n)
#define kfree free
#define kfree_rcu(p,r) free(p)
#define atomic64_inc(p) (++*(p))
#define atomic64_read(p) (*(p))
#define dev_core_stats_rx_dropped_inc(d) (++(d)->rx)
#define dev_core_stats_tx_dropped_inc(d) (++(d)->tx)
#define dev_kfree_skb_any(s) (++freed)
#define skb_copy_expand(s,h,t,g) (s)
#define skb_vlan_tag_present(s) ((s)->vid!=0)
#define skb_vlan_tag_get_id(s) ((s)->vid)
#define eth_type_vlan(t) false
#define get_unaligned_be16(p) (((p)[0]<<8)|(p)[1])
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define is_multicast_ether_addr(a) ((a)[0]&1)
#define is_valid_ether_addr(a) (!is_multicast_ether_addr(a) && memcmp(a,"\0\0\0\0\0",6))
#define is_broadcast_ether_addr(a) ((a)[0]==255)
#define dev_dbg(...) ((void)0)
#define schedule_work(p) (++*(p))
#define flush_work(p) (*(p)=0)
#define capable(c) (admin)
#define sysfs_emit(b,...) snprintf(b,128,__VA_ARGS__)
#define zx279133_fttr_eth_from_dev(d) ((d)->eth)
#define zx279133_fttr_fdb_hash(a,v) 0
#define zx279133_fttr_is_local_mac_rcu(e,d,m) ((d) && ether_addr_equal(m,router))
#define zx279133_fttr_refresh_onu_mask_locked(e) assert((e)->fttr_fdb_lock)
#define zx279133_fttr_evict_aged_locked(e,d) false
#define zx279133_fttr_scrub_local_macs(e) (scrub)
#define zx279133_fttr_skb_take_ingress(s,n) ((s)->in)
#define zx279133_companion_fttr_push_xmit(e,n,s,g) (sent++,last=(g),0)
static int kstrtobool(const char *s,bool *v) {
    if(strcmp(s,"1") && strcmp(s,"0")) return -EINVAL;
    *v = *s=='1'; return 0;
}
static int kstrtou16(const char *s,int base,u16 *v) {
    char *end;
    unsigned long n=strtoul(s,&end,base);
    if(n>65535 || *end) return -EINVAL;
    *v=n;return 0;
}
#include "fttr_native.inc"
int main(void) {
    struct zx279133_eth e={.fttr_enabled=true,.companion_fttr=true};
    struct net_device nd={.priv=&e};
    struct device dev={.eth=&e};
    struct sk_buff skb={.len=14,.vid=41};
    e.ndev=e.companion_fttr_ndev=&nd;
    assert(fttr_client_isolate_store(&dev,NULL,"1",1)==-EPERM);
    assert(fttr_gem_list_store(&dev,NULL,"257",3)==-EPERM);
    admin=1;
    assert(fttr_gem_list_store(&dev,NULL,"257 257,258",11)==11);
    assert(e.fttr_gems->count==2 && zx279133_fttr_gem_allowed(&e,257));
    assert(fttr_gem_list_store(&dev,NULL,"4096",4)==-EINVAL);
    assert(!zx279133_fttr_gem_allowed(&e,259) && zx279133_fttr_gem_allowed(&e,0xffd));
    assert(fttr_client_isolate_store(&dev,NULL,"?",1)==-EINVAL);
    scrub=-EIO;
    assert(fttr_client_isolate_store(&dev,NULL,"1",1)==-EIO && !e.fttr_client_isolate);
    scrub=0;
    assert(fttr_client_isolate_store(&dev,NULL,"1",1)==1 && e.fttr_client_isolate);
    zx279133_fttr_learn_rx(&e,router,41,257);
    assert(!e.fttr_fdb_count);
    zx279133_fttr_learn_rx(&e,peer,41,257);
    assert(e.fttr_fdb_count==2);
    assert(zx279133_fttr_lookup_gem(&e,peer,41)==257);
    zx279133_fttr_learn_rx(&e,peer,41,258);
    assert(e.fttr_fdb_count==2 && zx279133_fttr_lookup_sa_gem(&e,peer,0)==258);
    memcpy(skb.data,peer,6); memcpy(skb.data+6,host,6);
    assert(zx279133_fttr_rx_check(&e,&nd,&skb,41));
    memcpy(skb.data,router,6);
    assert(!zx279133_fttr_rx_check(&e,&nd,&skb,41));
    memset(skb.data,255,6);
    assert(!zx279133_fttr_rx_check(&e,&nd,&skb,41));
    memcpy(skb.data+6,router,6);
    assert(zx279133_fttr_rx_check(&e,&nd,&skb,41));
    skb.len=7; assert(zx279133_fttr_rx_check(&e,&nd,&skb,41)); skb.len=14;
    memcpy(skb.data+6,peer,6);
    zx279133_companion_fttr_xmit(&skb,&nd);
    skb.in=257; memcpy(skb.data+6,host,6);
    zx279133_companion_fttr_xmit(&skb,&nd);
    assert(!sent && freed==2 && nd.tx==2 && nd.rx==3);
    char stats[128];
    fttr_isolate_stats_show(&dev,NULL,stats);
    assert(strstr(stats,"enabled=1 tx_drops=2 rx_drops=3 total_drops=5"));
    skb.in=0; memcpy(skb.data,peer,6);
    zx279133_companion_fttr_xmit(&skb,&nd);
    assert(sent==1 && last==258);
    assert(fttr_client_isolate_store(&dev,NULL,"0",1)==1);
    assert(!zx279133_fttr_rx_check(&e,&nd,&skb,41));
    skb.in=257;
    zx279133_companion_fttr_xmit(&skb,&nd);
    assert(sent==1);
    e.fttr_hairpin_en=true;
    zx279133_companion_fttr_xmit(&skb,&nd);
    assert(sent==2 && last==258);
    jiffies+=101;
    assert(!zx279133_fttr_lookup_sa_gem(&e,peer,41));
    assert(!rcu && !e.fttr_isolate_lock && !e.fttr_fdb_lock);
    while (e.fttr_fdb_ht[0]) {
        struct hlist_node *n=e.fttr_fdb_ht[0];
        e.fttr_fdb_ht[0]=n->next;free(n);
    }
    free(e.fttr_gems);
    return 0;
}
