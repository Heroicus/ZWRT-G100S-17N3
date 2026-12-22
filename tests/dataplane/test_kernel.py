# SPDX-License-Identifier: GPL-2.0-only
"""Run the real patched algorithms with a host lock/timer and list harness."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

if __package__:
    from .replay import NET, SEC, replay
else:
    from replay import NET, SEC, replay


def region(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


class VendorKernels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.checked = replay(cls.root)
        cls.sec = (cls.root / SEC).read_text()
        cls.flow = (cls.root / NET / 'zx279133-offload.c').read_text()
        cls.host = (cls.root / NET / 'zx279133-host.c').read_text()
        cls.api = (cls.root / NET / 'zx279133-offload-api.c').read_text()

    def run_c(self, src):
        if not shutil.which('clang'):
            self.skipTest('requires clang')
        binary = self.root / 'run'
        subprocess.run(['clang', '-std=gnu11', '-Wall', '-Werror', '-x', 'c',
                        '-o', binary, '-'], input=src, text=True, check=True)
        subprocess.run([binary], check=True)

    def test_series_dry_run_and_lifetimes(self):
        self.assertEqual([p[:3] for p in self.checked], ['259', '749'])
        summary = region(self.api, 'static ssize_t offload_summary_show', 'static DEVICE_ATTR_RO(offload_summary)')
        self.assertIn('version=1 ready=%u generation=%llu zcam_used=%u zcam_capacity=%u', summary)
        self.assertNotIn('xa_for_each', summary)
        self.assertEqual(self.host.count('atomic_inc(&manager->zcam_occupied)'), 1)
        self.assertEqual(self.host.count('atomic_dec(&manager->zcam_occupied)'), 1)
        self.assertIn('test_and_clear_bit(zx279133_zcam_slot', self.host)
        self.assertIn('bpool_idle_timeout_ms = 120000;', self.sec)
        self.assertRegex(self.sec, r'#define\s+ZX_BOUNCE_POOL_DEF_SLOTS\s+128')
        alloc_fn = region(self.sec, 'static int zx_bpool_alloc(', 'static void zx_bpool_put_locked(')
        put_locked = region(self.sec, 'static void zx_bpool_put_locked(', 'static void zx_bpool_free(')
        single_free = region(self.sec, 'static void zx_bpool_free(', 'static void zx_bpool_free_batch(')
        batch_free = region(self.sec, 'static void zx_bpool_free_batch(', '/*\n * Stage key span')
        init_locked = region(self.sec, 'static int zx_bpool_init_locked(', 'static int zx_bpool_ensure(')
        destroy_locked = region(self.sec, 'static void zx_bpool_destroy_locked(', '/* Hold the published singleton')
        self.assertIn('DECLARE_BITMAP(bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);', self.sec)
        self.assertIn('bitmap_zero(priv->bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);', init_locked)
        self.assertIn('bitmap_zero(priv->bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);', destroy_locked)
        self.assertIn('set_bit(idx, priv->bpool_slot_in_use);', alloc_fn)
        self.assertIn('lockdep_assert_held(&priv->bpool_lock);', put_locked)
        self.assertIn('!priv->bpool_in_use ||', put_locked)
        self.assertIn('!test_and_clear_bit(idx, priv->bpool_slot_in_use)', put_locked)
        self.assertLess(put_locked.index('!priv->bpool_in_use'), put_locked.index('priv->bpool_free_ring['))
        self.assertLess(put_locked.index('test_and_clear_bit(idx, priv->bpool_slot_in_use)'),
                        put_locked.index('priv->bpool_free_ring['))
        self.assertIn('if (!--priv->bpool_in_use)', put_locked)
        self.assertIn('zx_bpool_mark_idle_locked(priv);', put_locked)
        self.assertEqual(self.sec.count('--priv->bpool_in_use'), 1)
        self.assertIn('zx_bpool_put_locked(priv, idx);', single_free)
        self.assertIn('zx_bpool_put_locked(priv, ids[i]);', batch_free)
        self.assertNotIn('bpool_free_count++', single_free)
        self.assertNotIn('bpool_free_count++', batch_free)
        shutdown = region(self.sec, 'static void zx_bpool_shutdown', 'static int zx_bpool_alloc')
        for cancel in ['cancel_delayed_work_sync', 'cancel_work_sync']:
            self.assertLess(shutdown.index('bpool_removing, true'), shutdown.index(cancel))
            self.assertLess(shutdown.index(cancel), shutdown.index('zx_bpool_destroy_locked'))
        add = region(self.flow, 'static int zx279133_flow_replace(', 'static void zx279133_flow_entry_unindex(')
        self.assertLess(add.index('zx279133_wan_index(offload, entry);'), add.index('zx279133_flow_table_write('))
        self.assertIn('out_clear_ikey:\n\tzx279133_wan_unindex(entry);', add)
        remove = region(self.flow, '/* Take one entry out of the hardware', 'static int zx279133_flow_destroy')
        self.assertLess(remove.index('zx279133_flow_entry_hw_clear'), remove.index('zx279133_wan_unindex'))
        self.assertLess(remove.index('zx279133_wan_unindex'), remove.index('zte_nppt_wanid_put'))
        self.assertIn('static_assert(sizeof(struct hlist_node) * 2 <= 32)', self.flow)

    def test_idle_deadline_rollback_and_busy(self):
        self.run_c(r'''
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
static unsigned long jiffies, pending;
static unsigned int bpool_idle_timeout_ms = 120000;
enum { ZX_BPOOL_UNINIT, ZX_BPOOL_READY, ZX_BPOOL_RELEASING };
struct zx279133_ipsec_dev {
    unsigned long bpool_idle_since, bpool_fail_jiffies, bpool_src_bytes;
    int bpool_state, bpool_in_use, bpool_total_slots, bpool_free_count;
    bool bpool_removing;
    int bpool_releases, bpool_lock, bpool_mutex;
};
#define READ_ONCE(a) (a)
#define atomic_read(p) (*(p))
#define atomic_set(p,n) (*(p)=(n))
#define atomic64_inc(p) (++*(p))
#define mutex_lock(p) assert(++*(p) == 1)
#define mutex_unlock(p) assert(--*(p) == 0)
#define spin_lock_irqsave(p, f) do { f=0; mutex_lock(p); } while (0)
#define spin_unlock_irqrestore(p, f) do { (void)f; mutex_unlock(p); } while (0)
#define lockdep_assert_held(p) assert(*(p) == 1)
#define time_before(a,b) ((long)((a)-(b)) < 0)
#define msecs_to_jiffies(n) (n)
#define delayed_work_pending(p) (pending != 0)
#define schedule_delayed_work(p,n) do { if (!pending) pending = (n); } while(0)
#define dev_info(dev, fmt, bytes) ((void)(bytes))
#define ZX_BOUNCE_SLOT_SIZE 20480
static void zx_bpool_destroy_locked(struct zx279133_ipsec_dev *p) {
    assert(p->bpool_mutex && !p->bpool_lock && !p->bpool_in_use);
    assert(p->bpool_state == ZX_BPOOL_RELEASING);
}
''' + region(self.sec, 'static void zx_bpool_mark_idle_locked', 'static int zx_bpool_set_timeout') +
            region(self.sec, 'static int zx_bpool_release_idle(', 'static void zx_bpool_idle_work_fn') + r'''
int main(void) {
    struct zx279133_ipsec_dev p = {.bpool_state=ZX_BPOOL_READY, .bpool_total_slots=128,
                                   .bpool_free_count=128, .bpool_lock=1};
    zx_bpool_mark_idle_locked(&p);
    assert(pending==120000);
    jiffies=119999;
    zx_bpool_mark_idle_locked(&p);
    p.bpool_lock=0;
    pending=0;
    jiffies=120000;
    assert(!zx_bpool_release_idle(&p,true) && pending==119999);
    jiffies=239999;
    pending=0;
    p.bpool_in_use=1;
    assert(zx_bpool_release_idle(&p,true)==-EBUSY);
    p.bpool_in_use=0;
    p.bpool_free_count--;
    assert(zx_bpool_release_idle(&p,true)==-EBUSY);
    p.bpool_free_count++;
    bpool_idle_timeout_ms=0;
    assert(!zx_bpool_release_idle(&p,true) && !p.bpool_releases);
    bpool_idle_timeout_ms=120000;
    p.bpool_removing=true;
    assert(!zx_bpool_release_idle(&p,true) && !p.bpool_releases && !pending);
    p.bpool_removing=false;
    assert(!zx_bpool_release_idle(&p,true) && p.bpool_releases==1);
    assert(!zx_bpool_release_idle(&p,true) && p.bpool_releases==1);
    p.bpool_state=ZX_BPOOL_READY;
    bpool_idle_timeout_ms=0;
    assert(!zx_bpool_release_idle(&p,false) && p.bpool_releases==2);
}
''')

    def test_shared_profile_vlan_session_and_quarantine(self):
        header = (self.root / 'include/uapi/linux/zte_npu_ctl.h').read_text()
        self.run_c(r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint32_t u32, __u32;
typedef uint16_t u16, __u16;
''' + region(header, '#define ZTE_NPU_WAN_BIND_F_FLUSH', '#define ZTE_NPU_CTL_IOC_WAN_BINDING') + r'''
_Static_assert(sizeof(struct zte_npu_wan_binding_req)==32, "bad ioctl size");
_Static_assert(offsetof(struct zte_npu_wan_binding_req, wanid_mask)==16, "bad mask offset");
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
struct zx279133_flow_entry {
    struct hlist_node wan_node, binding_node, cookie_node;
    int upstream, wanid, wan_sid, failed, retired, cookie, reply_indexed, fblock;
    struct zx279133_flow_entry *reply_key;
    struct {
        int egress_base_ifindex, ingress_base_ifindex;
        struct { struct {int vid, tagged;} vlan; } data;
    } spec;
};
struct zx279133_flow_offload {
    int lock, detached;
    struct hlist_head *cookie_ht;
    unsigned cookie_ht_bits;
    struct hlist_head wan_buckets[32], wan_bindings[1];
};
#define ZTE_NPPT_WANID_COUNT 32
#define zx279133_vlan_egress_vid(data) ((data)->vlan.vid)
#define jhash_2words(i,v,x) ((i) + (v))
#define lockdep_assert_held(p) assert(*(p) == 1)
#define READ_ONCE(a) (a)
#define BIT(n) (1u << (n))
#define mutex_lock(p) assert(++*(p) == 1)
#define mutex_unlock(p) assert(--*(p) == 0)
#define schedule_work(x) ((void)0)
#define rhashtable_lookup_fast(t,key,p) (key)
''' + region(self.flow, '#define zx279133_flows_for_each_safe(', 'static DEFINE_MUTEX(zx279133_offload_instances_lock)') + r'''
static void hlist_add_head(struct hlist_node *n, struct hlist_head *h) {
    n->next=h->first;
    n->pprev=&h->first;
    if(n->next) n->next->pprev=&n->next;
    h->first=n;
}
static void hlist_del_init(struct hlist_node *n) {
    if (!n->pprev) return;
    *n->pprev=n->next;
    if (n->next) n->next->pprev=n->pprev;
    n->pprev=NULL;
    n->next=NULL;
}
/* Deliberately collide every logical binding. The exact key must still win. */
#define hash_add(t,n,k) hlist_add_head((n), &(t)[(k)&0])
#define hash_del(n) hlist_del_init(n)
#define hlist_for_each_entry_safe(e,tmp,head,member) \
    for (struct hlist_node *cur=(head)->first; cur && \
        (((tmp)=cur->next), ((e)=(void*)((char*)cur - offsetof(struct zx279133_flow_entry,member))),1);cur=(tmp))
#define hash_for_each_possible_safe(t,e,tmp,member,k) hlist_for_each_entry_safe(e,tmp,&(t)[(k)&0],member)
''' + region(self.flow, 'static int zx279133_binding_ifindex(', 'static int zx279133_flow_replace(') + r'''
static int zx279133_flow_entry_remove(struct zx279133_flow_offload *o,
                                      struct zx279133_flow_entry *e,
                                      int cookie, void *stats, bool retire) {
    assert(o->lock && retire && !e->retired);
    if(e->failed) return -EIO;
    zx279133_wan_unindex(e);
    e->retired=1;
    return 0;
}
''' + region(self.flow, 'static int zx279133_retire_one(', 'static int zx279133_offload_flush_ifindex(') + r'''
int main(void) {
    struct zx279133_flow_offload o={.lock=1};
    struct zx279133_flow_entry rows[6]={0};
    struct zte_npu_wan_binding_req r={.ifindex=13,.vlan_id=41,.pppoe_sid=7,.wanid_mask=~0U};
    for (int i=0;i<6;i++) {
        struct zx279133_flow_entry *e=&rows[i];
        e->upstream=i%2==0;
        e->wanid=e->upstream ? (i==4?11:9) : 31;
        e->wan_sid=i<2 ? 7 : 8;
        e->spec.egress_base_ifindex=e->spec.ingress_base_ifindex=13;
        e->spec.data.vlan.tagged=1;
        e->spec.data.vlan.vid=i<4 ? 41 : 42;
        e->reply_indexed=e->upstream;
        e->reply_key=e->upstream ? e+1 : NULL;
        zx279133_wan_index(&o,e);
    }
    o.lock=0;
    assert(!zx279133_wan_binding(&o,&r));
    assert(r.matched==2 && r.wanid_mask==(BIT(9)|BIT(31)) && !r.flushed);
    r.flags=ZTE_NPU_WAN_BIND_F_FLUSH;
    rows[0].failed=1;
    assert(zx279133_wan_binding(&o,&r)==-EIO && r.flushed==1);
    assert(!rows[0].retired && rows[1].retired && !rows[2].retired);
    rows[0].failed=0;
    assert(!zx279133_wan_binding(&o,&r) && r.matched==1 && r.flushed==1);
    assert(!zx279133_wan_binding(&o,&r) && !r.matched && !r.wanid_mask);
    u32 flushed=0;
    assert(!zx279133_offload_flush_wanid(&o,9,&flushed) && flushed==2);
    assert(rows[2].retired && rows[3].retired && !rows[4].retired && !rows[5].retired);
    r.vlan_id=42; r.pppoe_sid=0;
    assert(!zx279133_wan_binding(&o,&r) && r.flushed==2);
    assert(!o.wan_bindings[0].first && !o.wan_buckets[31].first);
    struct hlist_head ht[2]={0};
    o.cookie_ht=ht; o.cookie_ht_bits=1;
    struct zx279133_flow_entry orphan={0};
    hlist_add_head(&orphan.cookie_node,&ht[1]);
    assert(!zx279133_offload_flush_wanid(&o,-1,&flushed));
    assert(orphan.retired && flushed==1);
    o.detached=1;
    assert(zx279133_wan_binding(&o,&r)==-ENODEV);
    assert(zx279133_offload_flush_wanid(&o,32,&flushed)==-EINVAL);
}
''')

    def test_bpool_put_batch_mixed_and_reinit(self):
        if not shutil.which('clang'):
            self.skipTest('requires clang')
        src = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint16_t u16;
typedef uint32_t u32;
enum { ZX_BPOOL_UNINIT, ZX_BPOOL_ALLOCATING, ZX_BPOOL_READY, ZX_BPOOL_RELEASING };
#define ZX_BOUNCE_SLOT_SIZE 20480
#define ZX_BOUNCE_POOL_MAX_SLOTS 256U
#define ZX_BPOOL_OOM_RETRY_JIFFIES 500UL
#define MOCK_BPW (8U * (unsigned int)sizeof(unsigned long))
#define DECLARE_BITMAP(name, bits) \
    unsigned long name[((bits) + MOCK_BPW - 1U) / MOCK_BPW]
static inline void bitmap_zero(unsigned long *dst, unsigned int nbits) {
    memset(dst, 0, ((nbits + MOCK_BPW - 1U) / MOCK_BPW) * sizeof(unsigned long));
}
static inline void set_bit(unsigned int nr, unsigned long *addr) {
    addr[nr / MOCK_BPW] |= 1UL << (nr % MOCK_BPW);
}
static inline int test_and_clear_bit(unsigned int nr, unsigned long *addr) {
    unsigned long mask = 1UL << (nr % MOCK_BPW);
    unsigned long *p = addr + (nr / MOCK_BPW);
    int old = !!(*p & mask);
    *p &= ~mask;
    return old;
}
static unsigned long jiffies, pending;
static unsigned int bounce_slots = 128;
static unsigned int bpool_idle_timeout_ms = 120000;
static int warn_count, init_work_sched, force_fail_init;
static int mock_lock_check;
struct zx279133_ipsec_dev {
    pthread_mutex_t bpool_mutex;
    pthread_mutex_t bpool_lock;
    int bpool_state;
    bool bpool_removing;
    bool gcm_dual_dma_ok;
    unsigned long bpool_idle_since;
    unsigned long bpool_fail_jiffies;
    size_t bpool_src_bytes;
    u16 ring[128];
    u16 *bpool_free_ring;
    u32 bpool_free_head, bpool_free_tail, bpool_free_count;
    u32 bpool_in_use, bpool_total_slots;
    DECLARE_BITMAP(bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);
    int bpool_lazy_inits, bpool_releases;
};
#define READ_ONCE(a) (__atomic_load_n(&(a), __ATOMIC_RELAXED))
#define atomic_read(p) (__atomic_load_n((p), __ATOMIC_RELAXED))
#define atomic_read_acquire(p) (__atomic_load_n((p), __ATOMIC_ACQUIRE))
#define atomic_set(p,n) (__atomic_store_n((p), (n), __ATOMIC_RELAXED))
#define atomic_set_release(p,n) (__atomic_store_n((p), (n), __ATOMIC_RELEASE))
#define atomic64_inc(p) (__atomic_add_fetch((p), 1, __ATOMIC_RELAXED))
#define unlikely(x) (x)
#define in_task() 1
#define irqs_disabled() 0
#define in_atomic() 0
#define WARN_ON_ONCE(cond) ({ int __c = !!(cond); if (__c) warn_count++; __c; })
#define time_before(a,b) ((long)((a)-(b)) < 0)
#define time_after_eq(a,b) ((long)((a)-(b)) >= 0)
#define msecs_to_jiffies(n) (n)
#define delayed_work_pending(p) (pending != 0)
#define schedule_delayed_work(p,n) do { if (!pending) pending = (n); } while (0)
#define schedule_work(p) (++init_work_sched)
#define dev_info(dev, fmt, bytes) ((void)(bytes))
#define mutex_lock(p) do { pthread_mutex_lock(p); } while (0)
#define mutex_unlock(p) do { pthread_mutex_unlock(p); } while (0)
#define spin_lock_irqsave(p, f) do { f = 0; pthread_mutex_lock(p); } while (0)
#define spin_unlock_irqrestore(p, f) do { (void)f; pthread_mutex_unlock(p); } while (0)
#define lockdep_assert_held(p) do { if (mock_lock_check) assert(pthread_mutex_trylock(p) == EBUSY); } while (0)
static void zx_bpool_mark_idle_locked(struct zx279133_ipsec_dev *priv);
static int zx_bpool_init_locked(struct zx279133_ipsec_dev *priv) {
    unsigned long f;
    if (force_fail_init)
        return -ENOMEM;
    spin_lock_irqsave(&priv->bpool_lock, f);
    priv->bpool_free_ring = priv->ring;
    for (u32 i = 0; i < 128; i++) priv->bpool_free_ring[i] = (u16)i;
    priv->bpool_total_slots = 128;
    priv->bpool_free_count = 128;
    priv->bpool_free_head = 0;
    priv->bpool_free_tail = 0;
    priv->bpool_in_use = 0;
    bitmap_zero(priv->bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);
    priv->bpool_src_bytes = 128UL * ZX_BOUNCE_SLOT_SIZE;
    atomic_set_release(&priv->bpool_state, ZX_BPOOL_READY);
    zx_bpool_mark_idle_locked(priv);
    spin_unlock_irqrestore(&priv->bpool_lock, f);
    atomic64_inc(&priv->bpool_lazy_inits);
    return 0;
}
static void zx_bpool_destroy_locked(struct zx279133_ipsec_dev *priv) {
    unsigned long f;
    spin_lock_irqsave(&priv->bpool_lock, f);
    assert(priv->bpool_state == ZX_BPOOL_RELEASING);
    assert(!priv->bpool_in_use);
    priv->bpool_total_slots = 0;
    priv->bpool_free_count = 0;
    priv->bpool_free_head = 0;
    priv->bpool_free_tail = 0;
    priv->bpool_in_use = 0;
    bitmap_zero(priv->bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);
    spin_unlock_irqrestore(&priv->bpool_lock, f);
}
''' + region(self.sec, 'static void zx_bpool_mark_idle_locked', 'static int zx_bpool_set_timeout') + \
            region(self.sec, 'static int zx_bpool_ensure(', 'static void zx_bpool_init_work_fn') + \
            region(self.sec, 'static int zx_bpool_release_idle(', 'static void zx_bpool_idle_work_fn') + \
            region(self.sec, 'static int zx_bpool_alloc(', '/*\n * Stage key span') + r'''
struct worker_ctx {
    struct zx279133_ipsec_dev *priv;
    int id;
};
static void *bpool_worker(void *arg) {
    struct worker_ctx *ctx = arg;
    struct zx279133_ipsec_dev *p = ctx->priv;
    u16 held[8];
    for (int round = 0; round < 500; round++) {
        u32 n = 0;
        for (int k = 0; k < 4; k++) {
            int idx = zx_bpool_alloc(p, true);
            if (idx >= 0) held[n++] = (u16)idx;
        }
        if (n >= 2 && ((round + ctx->id) & 1)) {
            zx_bpool_free(p, held[0]);
            zx_bpool_free_batch(p, held + 1, n - 1);
        } else if (n > 0) {
            zx_bpool_free_batch(p, held, n);
        }
        if (round % 50 == 0) {
            unsigned long f;
            spin_lock_irqsave(&p->bpool_lock, f);
            if (atomic_read(&p->bpool_state) == ZX_BPOOL_READY)
                assert(p->bpool_free_count + p->bpool_in_use == p->bpool_total_slots);
            spin_unlock_irqrestore(&p->bpool_lock, f);
        }
    }
    return NULL;
}
int main(void) {
    struct zx279133_ipsec_dev p = {.gcm_dual_dma_ok = true};
    pthread_mutex_init(&p.bpool_mutex, NULL);
    pthread_mutex_init(&p.bpool_lock, NULL);
    mock_lock_check = 1;

    /* 1. Lazy init on first alloc, single return, timeout boundary & release */
    jiffies = 1000;
    int a = zx_bpool_alloc(&p, true);
    assert(a >= 0 && p.bpool_state == ZX_BPOOL_READY && p.bpool_lazy_inits == 1);
    assert(p.bpool_free_count == 127 && p.bpool_in_use == 1);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    pending = 0;
    zx_bpool_free(&p, (u16)a);
    assert(p.bpool_free_count == 128 && p.bpool_in_use == 0 && pending == 120000);
    pending = 0;
    jiffies = 1000 + 119999;
    assert(zx_bpool_release_idle(&p, true) == 0 && p.bpool_state == ZX_BPOOL_READY && !p.bpool_releases);
    jiffies = 1000 + 120000;
    assert(zx_bpool_release_idle(&p, true) == 0 && p.bpool_state == ZX_BPOOL_UNINIT && p.bpool_releases == 1);

    /* 2. Re-init after release + pure batch return (reproduces original 5 MiB leak) */
    int b0 = zx_bpool_alloc(&p, true);
    int b1 = zx_bpool_alloc(&p, true);
    assert(b0 >= 0 && b1 >= 0 && p.bpool_lazy_inits == 2);
    assert(p.bpool_free_count == 126 && p.bpool_in_use == 2);
    pending = 0;
    u16 empty_ids[1] = {0};
    zx_bpool_free_batch(&p, empty_ids, 0);
    assert(p.bpool_free_count == 126 && p.bpool_in_use == 2 && !pending);
    u16 pair[2] = {(u16)b0, (u16)b1};
    zx_bpool_free_batch(&p, pair, 2);
    assert(p.bpool_free_count == 128 && p.bpool_in_use == 0 && pending == 120000);
    jiffies += 120000;
    assert(zx_bpool_release_idle(&p, true) == 0 && p.bpool_state == ZX_BPOOL_UNINIT && p.bpool_releases == 2);

    /* 3. Mixed single + partial batch + invalid index + overflow return */
    assert(zx_bpool_ensure(&p, true) == 0 && p.bpool_lazy_inits == 3);
    int s0 = zx_bpool_alloc(&p, true);
    int s1 = zx_bpool_alloc(&p, true);
    int s2 = zx_bpool_alloc(&p, true);
    int s3 = zx_bpool_alloc(&p, true);
    assert(s0 >= 0 && s1 >= 0 && s2 >= 0 && s3 >= 0);
    assert(p.bpool_free_count == 124 && p.bpool_in_use == 4);
    pending = 0;
    zx_bpool_free(&p, (u16)s0);
    assert(p.bpool_free_count == 125 && p.bpool_in_use == 3 && !pending);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    u16 mixed_bad[3] = {(u16)s1, 999, (u16)s2};
    warn_count = 0;
    zx_bpool_free_batch(&p, mixed_bad, 3);
    assert(warn_count == 1 && p.bpool_free_count == 127 && p.bpool_in_use == 1 && !pending);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    u16 last_and_extra[2] = {(u16)s3, (u16)s0};
    warn_count = 0;
    zx_bpool_free_batch(&p, last_and_extra, 2);
    assert(warn_count == 1 && p.bpool_free_count == 128 && p.bpool_in_use == 0 && pending == 120000);
    /* Duplicate free of A while B is still held (single and batch) must not drop in_use to 0 */
    int d0 = zx_bpool_alloc(&p, true);
    int d1 = zx_bpool_alloc(&p, true);
    assert(d0 >= 0 && d1 >= 0 && p.bpool_free_count == 126 && p.bpool_in_use == 2);
    pending = 0;
    warn_count = 0;
    zx_bpool_free(&p, (u16)d0);
    assert(warn_count == 0 && p.bpool_free_count == 127 && p.bpool_in_use == 1 && !pending);
    u32 tail_before = p.bpool_free_tail;
    u16 ring_sentinel = 0x5555;
    p.bpool_free_ring[tail_before] = ring_sentinel;
    zx_bpool_free(&p, (u16)d0);
    assert(warn_count == 1 && p.bpool_free_count == 127 && p.bpool_in_use == 1 && !pending);
    assert(p.bpool_free_tail == tail_before && p.bpool_free_ring[tail_before] == ring_sentinel);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    u16 dup_batch[2] = {(u16)d0, (u16)d0};
    warn_count = 0;
    zx_bpool_free_batch(&p, dup_batch, 2);
    assert(warn_count == 2 && p.bpool_free_count == 127 && p.bpool_in_use == 1 && !pending);
    assert(p.bpool_free_tail == tail_before && p.bpool_free_ring[tail_before] == ring_sentinel);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    zx_bpool_free(&p, (u16)d1);
    assert(p.bpool_free_count == 128 && p.bpool_in_use == 0 && pending == 120000);
    /* Duplicate batch {e0, e0} immediately after borrowing e0 and e1 */
    int e0 = zx_bpool_alloc(&p, true);
    int e1 = zx_bpool_alloc(&p, true);
    assert(e0 >= 0 && e1 >= 0 && p.bpool_free_count == 126 && p.bpool_in_use == 2);
    pending = 0;
    warn_count = 0;
    u16 dup_pair[2] = {(u16)e0, (u16)e0};
    zx_bpool_free_batch(&p, dup_pair, 2);
    assert(warn_count == 1 && p.bpool_free_count == 127 && p.bpool_in_use == 1 && !pending);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    zx_bpool_free(&p, (u16)e1);
    assert(p.bpool_free_count == 128 && p.bpool_in_use == 0 && pending == 120000);
    /* Idle invalid free must not corrupt ring, counters, or trigger release */
    tail_before = p.bpool_free_tail;
    p.bpool_free_ring[tail_before] = ring_sentinel;
    warn_count = 0;
    zx_bpool_free(&p, 999);
    assert(warn_count == 1 && p.bpool_free_count == 128 && p.bpool_in_use == 0);
    assert(p.bpool_free_tail == tail_before && p.bpool_free_ring[tail_before] == ring_sentinel);
    /* Corrupt zero in_use with non-full ring and active bitmap bit must reject without mutating ring */
    pending = 0;
    p.bpool_free_count = 127;
    p.bpool_in_use = 0;
    set_bit(0, p.bpool_slot_in_use);
    tail_before = p.bpool_free_tail;
    p.bpool_free_ring[tail_before] = ring_sentinel;
    warn_count = 0;
    zx_bpool_free(&p, 0);
    assert(warn_count == 1 && p.bpool_free_count == 127 && p.bpool_in_use == 0 && !pending);
    assert(p.bpool_free_tail == tail_before && p.bpool_free_ring[tail_before] == ring_sentinel);
    assert(zx_bpool_release_idle(&p, true) == -EBUSY);
    p.bpool_free_count = 128;
    bitmap_zero(p.bpool_slot_in_use, ZX_BOUNCE_POOL_MAX_SLOTS);
    jiffies += 120000;
    assert(zx_bpool_release_idle(&p, true) == 0 && p.bpool_state == ZX_BPOOL_UNINIT && p.bpool_releases == 3);

    /* 4. Concurrent multi-thread alloc/free/batch stress preserving invariant */
    mock_lock_check = 0;
    warn_count = 0;
    assert(zx_bpool_ensure(&p, true) == 0 && p.bpool_lazy_inits == 4);
    pthread_t th[4];
    struct worker_ctx ctx[4];
    for (int i = 0; i < 4; i++) {
        ctx[i] = (struct worker_ctx){.priv = &p, .id = i};
        assert(pthread_create(&th[i], NULL, bpool_worker, &ctx[i]) == 0);
    }
    for (int i = 0; i < 4; i++)
        assert(pthread_join(th[i], NULL) == 0);
    assert(warn_count == 0 && p.bpool_free_count == 128 && p.bpool_in_use == 0);
    for (size_t i = 0; i < sizeof(p.bpool_slot_in_use) / sizeof(p.bpool_slot_in_use[0]); i++)
        assert(p.bpool_slot_in_use[i] == 0);
    jiffies = p.bpool_idle_since + 120000;
    assert(zx_bpool_release_idle(&p, true) == 0 && p.bpool_state == ZX_BPOOL_UNINIT && p.bpool_releases == 4);
    return 0;
}
'''
        binary = self.root / 'run_bpool'
        subprocess.run(['clang', '-std=gnu11', '-Wall', '-Werror', '-pthread', '-x', 'c',
                        '-o', binary, '-'], input=src, text=True, check=True)
        subprocess.run([binary], check=True)
