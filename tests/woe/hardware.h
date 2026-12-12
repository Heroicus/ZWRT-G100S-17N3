/* SPDX-License-Identifier: GPL-2.0-only */
/* Deterministic ownership and workqueue stubs. No hardware timing assumptions. */
struct zx279133_wifi_slot { u8 bss_idx, band_idx; };
struct zx279133_eth {
	struct zx279133_wifi_sta_entry wifi_stas[ZX279133_WIFI_MAX_WCIDS];
	struct zx279133_wifi_ba_entry wifi_bas[ZTE_WOE_REORDER_MAX_BAIDS];
	struct zx279133_wifi_slot wifi_slots[2];
	unsigned long wifi_sta_slot_used[1];
	unsigned int wifi_roam_stale_del_ignored;
};
struct zte_woe_dev { bool paired_ports, pair_ready; };
static struct zte_woe_dev woe_context, *g_zte_woe = &woe_context;
static struct zx279133_eth eth_context, *zx279133_wifi_primary_eth = &eth_context;
static int locked, reading, spinning, pending_work, flushes, fail_erase, individual_port;

static bool zte_woe_port_running(void) { return individual_port; }

static void flush_work_for_test(void)
{
	assert(locked && !reading && !spinning && pending_work);
	flushes++;
	pending_work = 0;
	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; ++i) {
		struct zx279133_wifi_sta_entry *s = &eth_context.wifi_stas[i];
		if (!s->dirty || fail_erase)
			continue;
		if (!s->valid && s->sta_slot < ZX279133_WIFI_MAX_STA_SLOTS) {
			eth_context.wifi_sta_slot_used[0] &= ~(1ul << s->sta_slot);
			s->sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
		}
		s->dirty = false;
		s->zcam_valid = s->hw_programmed = s->valid;
	}
}
static unsigned long find_first_zero_bit(unsigned long *value, unsigned long n)
{
	unsigned long i = 0;
	while (i < n && (*value & (1ul << i)))
		i++;
	return i;
}
#define set_bit(i, p) (*(p) |= 1ul << (i))
#define bitmap_empty(v, n) ((v)[0] == 0)
#define ether_addr_equal(a, b) (!memcmp(a, b, ETH_ALEN))
#define is_valid_ether_addr(mac) (!((mac)[0] & 1) && memcmp(mac, (u8[ETH_ALEN]){0}, ETH_ALEN))
#define ether_addr_copy(d, s) memcpy(d, s, ETH_ALEN)
#define eth_zero_addr(d) memset(d, 0, ETH_ALEN)
#define READ_ONCE(a) (a)
#define WRITE_ONCE(a, b) ((a) = (b))
#define smp_load_acquire(p) (*(p))
#define jiffies 1
#define atomic64_inc(p) (++*(p))
#define rcu_dereference(x) (assert(reading), (x))
#define rcu_read_lock() assert(!reading++)
#define rcu_read_unlock() assert(!--reading)
#define spin_lock_irqsave(x, f) do { (f) = 1; assert(!spinning++); } while (0)
#define spin_unlock_irqrestore(x, f) do { assert((f) && !--spinning); } while (0)
#define mutex_lock(p) assert(!reading && !spinning && !locked++)
#define mutex_unlock(p) assert(!reading && !spinning && !--locked)
#define mod_delayed_work(a, b, c) do { assert(!spinning); pending_work = 1; } while (0)
#define flush_delayed_work(a) flush_work_for_test()
