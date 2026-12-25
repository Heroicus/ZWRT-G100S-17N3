#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test: no GEM port of an earlier activation stays in the receive table.

    python3 target/linux/zte/tests/test_pon_stale_gem.py <patched kernel tree>

Takes the activation reset, the flow apply, the GEM table writers and the PLOAM
cases that touch the table out of the patched driver, builds them on a register
model with the host compiler ($CC, default cc) and runs ONU-ID changes on it.
The model can lose table writes while there is no downstream. A read of the GPON
table returns the entry that the read before it asked for, as measured on the
device; a write does not change what the next read returns.
"""
import os
import re
import subprocess
import sys
import tempfile

T = sys.argv[1]
D = os.path.join(T, "drivers/net/ethernet/zte")


def read(*p):
    with open(os.path.join(*p), encoding="utf-8") as f:
        return f.read()


src, hdr = read(D, "zx279133-pon.c"), read(D, "zx279133-pon.h")
uapi = next(t for d, _, fs in os.walk(os.path.join(T, "include/uapi")) for n in fs
            if n.endswith(".h") for t in [read(d, n)] if "struct zte_pon_datapath {" in t)


def func(name, required=True):
    m = re.search(r"^(?:static )?(?:inline )?(?:int|u16|u32|bool|void|unsigned int|struct \w+)\s%s"
                  r"\([^;{}]*\)\n\{.*?^\}\n" % name, hdr + src, re.M | re.S)
    if not m and required:
        sys.exit("%s() not found" % name)
    return m.group(0) if m else ""


def block(text, start):
    """The brace block that begins at or after start."""
    i = text.index("{", start)
    n = 0
    for k in range(i, len(text)):
        n += (text[k] == "{") - (text[k] == "}")
        if not n:
            return text[i:k + 1]
    sys.exit("unbalanced block")



gpon = func("zx279133_pon_poll_gpon_epon")
xg = src[src.index("case 0x03: /* Assign_ONU-ID */"):]
assign_x = xg[xg.index("\n"):xg.index("\n\t\tcase 0x04:")]
m = re.search(r"case 0x03: /\* Assign_ONU-ID \(OEM: O3 only\) \*/", gpon)
assign_g = gpon[m.end():gpon.index("\n\t\t\tcase 0x04:", m.end())]
m = re.search(r"case 0x06: (?=\{ /\* Disable_Serial_Number)", gpon)
dissn_g = block(gpon, m.end())
m = re.search(r"case 0x08: (?=\{ /\* Encrypted_Port-ID)", gpon)
encrypt_g = block(gpon, m.end())
m = re.search(r"case 0x0a: (?=\{ /\* Assign_Alloc-ID)", gpon)
alloc_g = block(gpon, m.end())
alloc_x = block(xg, xg.index("case 0x0a: /* Assign_Alloc-ID */"))
m = re.search(r"case 0x0e: (?=\{ /\* Configure_Port-ID)", gpon)
omcc_g = block(gpon, m.end())
m = re.search(r'seq_puts\(m, "gem_rx_table="\);\s*(for \([^{]*)', src)
dump_g = m.group(1) + block(src, m.end()) if m else ""

structs = "".join(re.search(r"^struct %s \{.*?^\};\n" % n, t, re.M | re.S).group(0)
                  for n, t in (("zte_pon_flow", uapi), ("zx279133_pon_flow_entry", hdr)))
enums = "".join(re.findall(r"^enum \w+ \{[^}]*ZTE_PON_(?:MODE|VLAN)_[^}]*\};\n", uapi, re.M))
enums += "".join(re.findall(r"^#define ZTE_PON_MAX_FLOWS.*\n", uapi, re.M))
enums += "".join(re.findall(r"^#define ZX279133_PON_CLEAR_BUDGET.*\n", src, re.M))
code = "".join(func(n, r) for n, r in (
    ("zx279133_pon_mode_is_epon", True),
    ("zx279133_pon_mode_is_lp", True),
    ("zx279133_pon_max_data_tconts", True),
    ("zx279133_pon_get_omcc_gem_id", True),
    ("zx279133_pon_mmio_ready", True),
    ("zx279133_pon_rx_table_live", False),
    ("zx279133_pon_gem_entry", False),
    ("zx279133_pon_cam_read", False),
    ("zx279133_pon_cam_write", True),
    ("zx279133_pon_ugem_write", True),
    ("zx279133_pon_write_tcont", True),
    ("zx279133_pon_gem_in_flows", True),
    ("zx279133_pon_has_stale_gems", False),
    ("zx279133_pon_schedule_gem_clear", False),
    ("zx279133_pon_clear_one_gem", False),
    ("zx279133_pon_clear_gems", False),
    ("zx279133_pon_reset_activation", True),
    ("zx279133_pon_reserve_tcont", True),
    ("zx279133_pon_flush_flows", True),
    ("zx279133_pon_commit_flows_locked", True),
    ("zx279133_pon_entry_to_flow", True),
    ("zx279133_pon_apply_flows_locked", True),
    ("zx279133_pon_rebind_flows_locked", True),
    ("zx279133_pon_xg_find_tcont", True),
    ("zx279133_pon_xg_bind_flows", True),
))

PRE = r"""
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef unsigned int uint;
typedef u8 __u8; typedef u16 __u16; typedef u32 __u32;
#define __iomem
#define BIT(n) (1U << (n))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define LB 64
#define DECLARE_BITMAP(n, b) unsigned long long n[(b) / LB]
#define __set_bit(n, p) ((p)[(n) / LB] |= 1ULL << ((n) % LB))
#define __clear_bit(n, p) ((p)[(n) / LB] &= ~(1ULL << ((n) % LB)))
#define test_bit(n, p) (!!((p)[(n) / LB] >> ((n) % LB) & 1))
#define bitmap_zero(p, b) memset(p, 0, (b) / 8)
#define for_each_set_bit(i, p, n) for ((i) = 0; (i) < (n); (i)++) if (test_bit(i, p))
#define spin_lock_bh(l) ((void)(l))
#define spin_unlock_bh(l) ((void)(l))
#define get_random_u32_below(n) ((n) / 2)
#define get_unaligned_be16(p) ((u16)((p)[0] << 8 | (p)[1]))
#define dev_info(...) ((void)0)
#define dev_info_ratelimited(...) ((void)0)
#define dev_warn(...) ((void)0)
#define dev_warn_ratelimited(...) ((void)0)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define lockdep_assert_held(l) ((void)0)
static unsigned long test_jiffies;
static unsigned long qwork_calls, mwork_calls;
static unsigned long qwork_last_delay, mwork_last_delay;
#define jiffies test_jiffies
#define msecs_to_jiffies(x) (x)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define queue_delayed_work(wq, w, d) (qwork_calls++, qwork_last_delay = (d), true)
#define mod_delayed_work(wq, w, d) (mwork_calls++, mwork_last_delay = (d), true)
#define ZX279133_PON_TX_IDLE 0U
"""
MID = r"""
struct zx279133_eth { bool hardware_prepared; };
struct zx279133_pon {
	u8 *pon_base, *topcrm_base, *pon_serdes_base;
	struct zx279133_eth *eth;
	void *dev;
	int path_lock, omci_fifo_lock;
	u8 pon_mode, pon_sn[16], pon_sn_bytes[8];
	u16 pon_onu_id, gpon_omcc_port, last_omcc_onu_id, omci_configured_onu_id;
	u16 ploam_alloc_ids[15], last_assigned_alloc_id, epon_assigned_llid;
	u32 pon_onu_state, last_ugem_c4, last_ugem_c8, pon_eqd, last_tx_ctrl;
	u32 disable_sn_cnt;
	u32 epon_eop_err_cnt, epon_last_reg_ack, epon_stall_last_rx;
	u32 epon_stall_last_reg_req, epon_stall_last_disgate, last_loid_auth_status;
	unsigned long ranging_deadline, epon_silence_until, epon_stall_since_jiffies;
	bool pon_initialized, tx_enabled, disabled, emergency_stop, reinit_in_progress;
	bool defer_tx_until_configured, service_ready, has_vlan_rewrite, keys_derived;
	bool omci_mic_verified, has_custom_msk, has_prev_omci_ik, o5_5949c_primed;
	bool epon_churning_active, epon_irq_offline, epon_last_reg_ack_valid;
	bool epon_recov_paused;
	int omci_ik_defer_pkts, omci_active_tx_path;
	bool uc_key_valid[4];
	DECLARE_BITMAP(gpon_aes_ports, 4096);
	DECLARE_BITMAP(gpon_gem_hw, 4096);
	DECLARE_BITMAP(xgem_hw, 65536);
	void *wq;
	int pon_work;
	bool gem_clear_pending, in_pon_work, stopping;
	u8 gem_clear_retries;
	unsigned long gem_clear_next_jiffies;
	unsigned int flow_count;
	struct zx279133_pon_flow_entry flows[ZTE_PON_MAX_FLOWS];
};

/* Register model */
#define PON_SZ 0x300000U
static u32 regs[PON_SZ / 4], xcam[65536], xaes[65536], cam_data, cam_addr;
static bool light = true, lossy = true, pll = true, delayed = true;
static bool cam_rd_to, cam_wr_to, ugem_wr_to, cam_is_rd;
static bool drop_on_wr_recover_after;
static unsigned long forbidden_mmio, n_cam_wr, n_gpon_wr;
static u32 fetched;	/* table entry of the last read */
static u8 xg_mode;
static unsigned long n_mmio;
static u16 guard[8]; static int n_guard, gaps;
static bool tx_pwr_state, tx_mac_state;
static unsigned int tx_pwr_calls, tx_mac_calls;

static bool gem_valid(unsigned int g)
{ return xg_mode ? (xcam[g] & 2) : (regs[(0x8c000 + 4 * g) / 4] & 1); }
static void gap_check(void)
{
	int i;

	for (i = 0; i < n_guard; i++)
		gaps += !gem_valid(guard[i]);
}
static uintptr_t base_pon, base_crm, base_sds;
static u32 readl(const void *p)
{
	uintptr_t a = (uintptr_t)p;
	u32 off;

	n_mmio++;
	if (a >= base_sds) {
		if (!pll)
			forbidden_mmio++;
		return a - base_sds == 0xe4 ? (light ? 2 : 1) : 0;
	}
	if (a >= base_crm)
		return a - base_crm == 0x48 ? (pll ? 4 : 0) : 0;
	if (!pll)
		forbidden_mmio++;
	off = a - base_pon;
	switch (off) {
	case 0x58818: return cam_is_rd ? !cam_rd_to : !cam_wr_to;
	case 0x5a018: return !ugem_wr_to;
	case 0x5881c: return cam_data;
	case 0x280098: return 0xaaa;
	case 0x84014: return light ? 0 : BIT(4);
	case 0x58414: return light ? 0 : BIT(4);
	}
	if (delayed && off >= 0x8c000 && off < 0x90000) {
		u32 v = fetched;

		fetched = regs[off / 4];
		return v;
	}
	return regs[off / 4];
}
static void writel(u32 v, void *p)
{
	uintptr_t a = (uintptr_t)p;
	u32 off = a - base_pon;
	bool lost = !pll || (lossy && !light);

	n_mmio++;
	if (a >= base_crm)
		return;
	if (!pll)
		forbidden_mmio++;
	if (off == 0x58814) {
		cam_addr = v & 0xffff;
		cam_is_rd = !!(v & BIT(27));
		if (cam_is_rd && !cam_rd_to && pll)
			cam_data = xcam[cam_addr];
	} else if (off == 0x5881c) {
		n_cam_wr++;
		if (drop_on_wr_recover_after) {
			/* Lost during transient downstream outage, recovered before post-check */
			drop_on_wr_recover_after = false;
			light = true;
		} else if (!lost && !cam_wr_to) {
			xcam[cam_addr] = v;
		}
	} else if (off == 0x5a01c) {
		if (!lost && !ugem_wr_to)
			xaes[regs[0x5a014 / 4] & 0xffff] = v;
	} else if (off >= 0x8c000 && off < 0x90000) {
		n_gpon_wr++;
		if (drop_on_wr_recover_after) {
			drop_on_wr_recover_after = false;
			light = true;
		} else if (!lost) {
			regs[off / 4] = v;
		}
	} else if (pll) {
		regs[off / 4] = v;
	}
	gap_check();
}
#define udelay(x) ((void)0)

static u32 zx279133_tx_pon_control, omci_tx_mode;
static u16 zx279133_omcc_gem_id;
static void *zx279133_pon_rx_fixup_hook;
#define zx279133_pon_rx_vlan_fixup ((void *)1)
static void zx279133_pon_set_state(struct zx279133_pon *pon, u32 st, u16 id)
{ pon->pon_onu_state = st; pon->pon_onu_id = id; }
static void zx279133_pon_set_tx_power(struct zx279133_pon *p, bool en)
{ p->tx_enabled = en; tx_pwr_state = en; tx_pwr_calls++; }
static void zx279133_pon_gpon_set_tx_enable(struct zx279133_pon *p, bool en)
{ (void)p; tx_mac_state = en; tx_mac_calls++; }
static void zx279133_pon_gpon_set_sn_alloc_en(struct zx279133_pon *p, bool e) { (void)p; (void)e; }
#define NOP(...) ((void)0)
#define zx279133_pon_activation_allowed(p) true
static int flushes;
#define zx279133_flow_offload_flush(e) (flushes++)
#define zx279133_pon_set_upstream NOP
#define zx279133_pon_set_sn_alloc_en NOP
#define zx279133_pon_read_ugem_tx_cnt NOP
#define zx279133_pon_gpon_reset_preamble_defaults NOP
#define zx279133_pon_flush_rx_ring NOP
#define zx279133_pon_epon_usch_quiesce NOP
#define zx279133_pon_epon_random_delay NOP
#define zx279133_pon_derive_keys NOP
#define zx279133_pon_bind_stat_monitors NOP
#define zx279133_pon_gpon_send_ack NOP
#define zx279133_pon_init_omci_fifo NOP
#define zx279133_pon_bump_state_seq NOP
#define zx279133_pon_update_reg_mic NOP
#define zx279133_pon_update_ack_mic NOP
#define zx279133_pon_send_ack NOP
#define zx279133_wan_port_schedule_sync NOP
"""
POST = r"""
static struct zx279133_eth e;
static struct zx279133_pon P, *pon = &P;
static int bad;

static void ploam_g(u8 msg_id, const u8 *content)
{
	u8 dst_id = 0xff;

	(void)dst_id;
	switch (msg_id) {
	case 0x03: @ASSIGN_G@
	case 0x06: @DISSN_G@
	case 0x08: @ENCRYPT_G@
	case 0x0a: @ALLOC_G@
	case 0x0e: @OMCC_G@
	}
}
static void ploam_x(const u8 *msg)
{
	u16 msg_onu_id = 0x3ff;

	switch (msg[2]) {
	case 0x03: @ASSIGN_X@
		break;
	case 0x0a:
		msg_onu_id = pon->pon_onu_id;
		@ALLOC_X@
	}
}
static void assign(u16 id)
{
	u8 g[10] = { (u8)id }, x[48] = { 0, 0, 3, 0, id >> 8, id };

	pon->pon_onu_state = 3;	/* O3: downstream sync, serial number sent */
	pon->tx_enabled = true;
	memcpy(g + 1, pon->pon_sn_bytes, 8);
	memcpy(x + 6, pon->pon_sn_bytes, 8);
	if (xg_mode)
		ploam_x(x);
	else
		ploam_g(3, g);
}
static void alloc_g(u16 id, u8 type)
{ ploam_g(0x0a, (const u8[10]){ id >> 4, (id & 0xf) << 4, type }); }
static void alloc_x(u16 id, u8 flag)
{ ploam_x((const u8[48]){ 0, 0, 0x0a, 0, id >> 8, id, flag }); }
static u32 tcont_g(unsigned int n)
{ return regs[(0x94080 + 4 * ((n - 1) >> 1)) / 4] >> (n & 1 ? 0 : 16) & 0xffff; }
static void range(void) { pon->pon_onu_state = 5; }
#define UC(g) { .alloc_id = (g), .gem_id = (g), .uni_vid = 0xffff, .ani_vid = 0xffff }
#define MC(g) { .gem_id = (g), .uni_vid = 0xffff, .ani_vid = 0xffff, .multicast = 1 }
#define BAD { .gem_id = 0x103, .vlan_act = ZTE_PON_VLAN_PUSH_ANI + 1 }
#define APPLY(...) do { static const struct zte_pon_flow f[] = { __VA_ARGS__ }; \
	zx279133_pon_apply_flows_locked(pon, f, sizeof(f) / sizeof(f[0])); } while (0)
static void apply_none(void) { zx279133_pon_apply_flows_locked(pon, NULL, 0); }
static void reset(void) { zx279133_pon_reset_activation(pon); }

static void init(u8 mode)
{
	static u8 space[PON_SZ + 0x2000];

	memset(regs, 0, sizeof(regs)); memset(xcam, 0, sizeof(xcam));
	memset(xaes, 0, sizeof(xaes)); memset(&P, 0, sizeof(P));
	base_pon = (uintptr_t)space; base_crm = base_pon + PON_SZ; base_sds = base_crm + 0x1000;
	P.pon_base = space; P.topcrm_base = space + PON_SZ; P.pon_serdes_base = P.topcrm_base + 0x1000;
	P.eth = &e; e.hardware_prepared = true;
	P.pon_initialized = true; P.pon_mode = mode;
	P.pon_onu_id = 0x3ff; P.gpon_omcc_port = 0xffff; P.pon_onu_state = 1;
	P.wq = (void *)1;
	memcpy(P.pon_sn, "TEST", 4); memcpy(P.pon_sn_bytes, "TEST\1\2\3\4", 8);
	xg_mode = mode != ZTE_PON_MODE_GPON;
	light = pll = lossy = true; fetched = 0; n_guard = gaps = 0;
	cam_rd_to = cam_wr_to = ugem_wr_to = cam_is_rd = false;
	drop_on_wr_recover_after = false;
	forbidden_mmio = n_cam_wr = n_gpon_wr = 0;
	test_jiffies = qwork_calls = mwork_calls = 0;
	qwork_last_delay = mwork_last_delay = 0;
	tx_pwr_state = tx_mac_state = false;
	tx_pwr_calls = tx_mac_calls = 0;
}
static void table(const char *what, const char *want)
{
	char got[512] = ""; unsigned int g, n = 0;

	for (g = 0; g < (xg_mode ? 65536U : 4096U) && n < sizeof(got) - 8; g++)
		if (gem_valid(g))
			n += snprintf(got + n, sizeof(got) - n, "%s%x", n ? " " : "", g);
	printf("%s %-62s [%s]", strcmp(got, want) ? "FAIL" : "ok  ", what, got);
	if (strcmp(got, want)) {
		printf(" want [%s]", want);
		bad++;
	}
	printf("\n");
}
static char dumped[512];
static void seq_printf(void *m, const char *fmt, unsigned int gem, unsigned int ent)
{ size_t n = strlen(dumped); (void)m; snprintf(dumped + n, sizeof(dumped) - n, fmt, gem, ent); }
static void dump(const char *what, const char *want)
{
	void *m = NULL; unsigned int gem = 0;

	(void)m; (void)gem;
	dumped[0] = 0;
	@DUMP_G@
	printf("%s %-62s [%s]", strcmp(dumped, want) ? "FAIL" : "ok  ", what, dumped);
	if (strcmp(dumped, want)) {
		printf(" want [%s]", want);
		bad++;
	}
	printf("\n");
}
static u32 entry(unsigned int g) { return regs[(0x8c000 + 4 * g) / 4]; }
static void ck(const char *what, long got, long want)
{
	printf("%s %-62s %ld\n", got == want ? "ok  " : "FAIL", what, got);
	bad += got != want;
}

#define F1 UC(0x101), MC(0xffd), MC(0xffe)
#define F0 UC(0x100), MC(0xffd), MC(0xffe)

static void up1(void) { light = true; assign(1); range(); APPLY(F1); }
static void up0(void) { light = true; assign(0); range(); APPLY(F0); }

static void both_modes(u8 mode, const char *n)
{
	struct zte_pon_flow full[16];
	unsigned int i, slots = mode == ZTE_PON_MODE_GPON ? 15 : 7;
	int l;

	for (l = 1; l >= 0; l--) {
		printf("-- %s, table writes without downstream are %s\n", n, l ? "lost" : "taken");
		init(mode); lossy = l; up1();
		table("ONU-ID 1", "1 101 ffd ffe");
		light = false; reset(); apply_none(); light = true;
		assign(0);
		table("light lost, driver reset first: at Assign_ONU-ID 0", "0");
		range(); APPLY(F0);
		table("  flows of ONU-ID 0", "0 100 ffd ffe");
		light = false; apply_none(); reset(); up1();
		table("back to 1, daemon first", "1 101 ffd ffe");
		light = false; reset(); reset(); light = true; reset(); up0();
		table("to 0, reset more than once", "0 100 ffd ffe");
		reset();
		table("Deactivate / isolate with light", "");
		up1();
		table("  1 again", "1 101 ffd ffe");

		init(mode); lossy = l; up1();
		pll = false; forbidden_mmio = 0; apply_none(); pll = true;
		ck("MMIO not ready at empty apply: 0 forbidden MMIO", forbidden_mmio, 0);
		light = false; reset(); up0();
		table("MMIO not ready at the empty apply", "0 100 ffd ffe");
		pll = false; forbidden_mmio = 0; APPLY(F1); pll = true;
		ck("MMIO not ready at mid apply: 0 forbidden MMIO", forbidden_mmio, 0);
		APPLY(F0);
		table("MMIO not ready at an apply in between", "0 100 ffd ffe");
		pll = false; forbidden_mmio = 0; apply_none(); pll = true;
		ck("MMIO not ready before new flow: 0 forbidden MMIO", forbidden_mmio, 0);
		APPLY(MC(0xffe), UC(0x222));
		table("MMIO not ready, then another flow table", "0 222 ffe");
		init(mode); lossy = l; up1();
		pll = false; forbidden_mmio = 0; apply_none(); reset();
		ck("MMIO not ready at reset: 0 forbidden MMIO", forbidden_mmio, 0);
		ck("  pending tracked bit survives reset while PLL=0",
		   xg_mode ? test_bit(0x101, pon->xgem_hw) : test_bit(0x101, pon->gpon_gem_hw), 1);
		pll = true; assign(0);
		table("MMIO not ready at reset: cleared immediately at assign(0)", "0");
		range(); APPLY(F0);
		table("  flows after PLL recovery", "0 100 ffd ffe");

		init(mode); lossy = l; up1(); light = false; reset(); light = true;
		APPLY(F1); assign(0);
		table("old flows re-pushed before assign(0): kept until replaced", "0 101 ffd ffe");
		range(); APPLY(F0);
		table("old flows pushed once more after the reset", "0 100 ffd ffe");
		apply_none();
		table("daemon stops: OMCC stays", "0");
	}
	printf("-- %s, rejected flow tables\n", n);
	init(mode); up1();
	flushes = 0; APPLY(UC(0x101), UC(0x102), BAD);
	table("only the old GEM ports still asked for stay", "1 101");
	ck("  offloaded connections are flushed", flushes, 1);
	APPLY(UC(0x102), BAD);
	table("  none of them", "1");
	init(mode); up1();
	flushes = 0;
	ck("count > ZTE_PON_MAX_FLOWS rejected safely",
	   zx279133_pon_apply_flows_locked(pon, NULL, ZTE_PON_MAX_FLOWS + 1), -EINVAL);
	table("  oversized/null table clears old flows", "1");
	ck("  offloaded connections are flushed", flushes, 1);
	init(mode); up1();
	for (i = 0; i <= slots; i++) {
		full[i] = (struct zte_pon_flow) UC(0x200 + i);
		if (i < slots)
			pon->ploam_alloc_ids[i] = 0x200 + i;
	}
	ck("one Alloc-ID more than T-CONTs: table accepted",
	   zx279133_pon_apply_flows_locked(pon, full, slots + 1), 0);
	ck("  last T-CONT in use", pon->flows[slots - 1].tcont_idx, slots);
	ck("  only the last flow has none", pon->flows[slots].tcont_idx, 0);
	printf("-- %s, flow changes on a live link\n", n);
	init(mode); up1(); APPLY(F1, UC(0x102), UC(0x101));
	guard[0] = 1; guard[1] = 0x101; guard[2] = 0xffe; n_guard = 3; gaps = 0;
	APPLY(UC(0x101), MC(0xffe), UC(0x103));
	table("a GEM port used by another flow stays", "1 101 103 ffe");
	ck("  register writes that saw a kept GEM port off", gaps, 0);
}

int main(void)
{
	static struct zte_pon_flow many[ZTE_PON_MAX_FLOWS];
	unsigned int i;

	both_modes(ZTE_PON_MODE_GPON, "GPON");
	delayed = false;
	both_modes(ZTE_PON_MODE_GPON, "GPON without delayed table reads");
	delayed = true;
	both_modes(ZTE_PON_MODE_XGPON, "XG-PON");
	ck("XG-PON broadcast ports 3fe, 3ff keep their mark", (xcam[0x3fe] & 1) + (xcam[0x3ff] & 1), 2);
	reset();
	ck("  after a reset too", (xcam[0x3fe] & 1) + (xcam[0x3ff] & 1), 2);
	both_modes(ZTE_PON_MODE_XGSPON, "XGS-PON");
	ck("XGS-PON broadcast ports 3fe, 3ff keep their mark", (xcam[0x3fe] & 1) + (xcam[0x3ff] & 1), 2);
	reset();
	ck("  after a reset too", (xcam[0x3fe] & 1) + (xcam[0x3ff] & 1), 2);

	printf("-- XGS-PON, T-CONTs of configured flows\n");
	init(ZTE_PON_MODE_XGSPON); up1();
	APPLY(UC(0x401), UC(0x402), UC(0x403), UC(0x404), UC(0x405), UC(0x406), UC(0x407));
	alloc_x(0x402, 1);
	ck("PLOAM names the Alloc-ID of a flow: same T-CONT", pon->flows[1].tcont_idx, 2);
	alloc_x(0x410, 1);
	ck("no free T-CONT for another Alloc-ID", pon->last_assigned_alloc_id, 0x402);
	flushes = 0; alloc_x(0x401, 0xff);
	ck("removed by PLOAM: its flow has no T-CONT", pon->flows[0].tcont_idx, 0);
	ck("  the next flow becomes the default", zx279133_tx_pon_control, 0x08000000 | 2 << 19 | 0x402);
	ck("  offloaded connections are flushed", flushes, 1);
	alloc_x(0x410, 1);
	ck("  a new Alloc-ID takes the T-CONT", pon->ploam_alloc_ids[0], 0x410);
	ck("  not the old flow", pon->flows[0].tcont_idx, 0);
	alloc_x(0x410, 0xff); alloc_x(0x401, 1);
	ck("  assigned again: bound again", pon->flows[0].tcont_idx, 1);

	printf("-- XG(S)-PON CAM/UGEM timeout handling and 16-bit GEM range\n");
	for (i = 0; i < 2; i++) {
		static const struct zte_pon_flow hi_gem = UC(0x1000);
		u8 xmode = i ? ZTE_PON_MODE_XGSPON : ZTE_PON_MODE_XGPON;
		const char *mn = i ? "XGS-PON" : "XG-PON";

		init(xmode); up1();
		ck(i ? "XGS-PON accepts GEM 0x1000" : "XG-PON accepts GEM 0x1000",
		   zx279133_pon_apply_flows_locked(pon, &hi_gem, 1), 0);
		table(mn, "1 1000");

		init(xmode); up1();
		cam_rd_to = true; n_cam_wr = 0; n_mmio = 0;
		ck("CAM read timeout returns -ETIMEDOUT",
		   zx279133_pon_cam_write(pon, 0x101, 0), -ETIMEDOUT);
		ck("  no CAM write issued after read timeout", n_cam_wr, 0);
		ck("  xgem_hw bit preserved on CAM read timeout",
		   test_bit(0x101, pon->xgem_hw), 1);
		n_mmio = 0; apply_none();
		ck("  clear_gems stops at first timeout (bounded MMIO)",
		   n_mmio < 150, 1);
		ck("  remaining xgem_hw bit stays set",
		   test_bit(0x101, pon->xgem_hw) && test_bit(0xffd, pon->xgem_hw), 1);
		cam_rd_to = false; assign(0);
		table("  retry after CAM read timeout clears stale GEMs", "0");

		init(xmode); up1();
		cam_wr_to = true;
		ck("CAM write timeout returns -ETIMEDOUT",
		   zx279133_pon_cam_write(pon, 0x101, 0), -ETIMEDOUT);
		ck("  xgem_hw bit preserved on CAM write timeout",
		   test_bit(0x101, pon->xgem_hw), 1);
		n_mmio = 0; apply_none();
		ck("  clear_gems stops at CAM write timeout (bounded MMIO)",
		   n_mmio < 150, 1);
		cam_wr_to = false; assign(0);
		table("  retry after CAM write timeout clears stale GEMs", "0");

		init(xmode); up1();
		ugem_wr_to = true;
		ck("UGEM write timeout returns -ETIMEDOUT",
		   zx279133_pon_ugem_write(pon, 0x101, false), -ETIMEDOUT);
		n_mmio = 0; apply_none();
		ck("  xgem_hw bit preserved when UGEM write times out",
		   test_bit(0x101, pon->xgem_hw), 1);
		ck("  clear_gems stops at UGEM timeout (bounded MMIO)",
		   n_mmio < 150, 1);
		ck("  timeout schedules pon_work retry",
		   pon->gem_clear_pending && qwork_calls > 0 && pon->gem_clear_retries == 1, 1);
		ugem_wr_to = false; assign(0);
		table("  retry after UGEM timeout clears stale GEMs", "0");
		ck("  UGEM AES entry cleared after retry", xaes[0x101], 0);

		/* P1-01: lost clear + immediate downstream recovery before post-check */
		init(xmode); up1();
		light = false; drop_on_wr_recover_after = false; n_cam_wr = 0;
		ck("P1-01 pre-check: clear_gems returns pending when !light",
		   zx279133_pon_clear_gems(pon, true), 1);
		ck("  no CAM write issued while !light", n_cam_wr, 0);
		ck("  stale bit remains tracked while !light",
		   test_bit(0x101, pon->xgem_hw), 1);
		light = true; drop_on_wr_recover_after = true;
		ck("P1-01 flicker: lost write recovered before post-check returns pending",
		   zx279133_pon_clear_gems(pon, true), 1);
		ck("  lost clear keeps tracking bit set",
		   test_bit(0x101, pon->xgem_hw), 1);
		ck("  lost clear leaves CAM valid (not falsely retired)",
		   gem_valid(0x101), 1);
		ck("  pon_work scheduled after lost clear",
		   pon->gem_clear_pending && qwork_calls > 0, 1);
		ck("  retry after flicker completes",
		   zx279133_pon_clear_gems(pon, true), 0);
		table("  retry after flicker clears stale GEM 0x101", "");
		ck("  stale tracking bit cleared after retry",
		   test_bit(0x101, pon->xgem_hw), 0);

		/* P1-01: reset_activation explicit OMCC clear flicker */
		init(xmode); up1();
		light = true; drop_on_wr_recover_after = true;
		reset();
		ck("P1-01 reset OMCC flicker keeps OMCC tracked",
		   test_bit(1, pon->xgem_hw), 1);
		ck("  reset OMCC flicker schedules retry",
		   pon->gem_clear_pending && qwork_calls > 0, 1);
		assign(0);
		table("  retry clears stale OMCC after reset flicker", "0");

		/* P1-02: CAM read timeout skips UGEM and propagates error */
		init(xmode); up1();
		{
			static const struct zte_pon_flow aes_f = {
				.alloc_id = 0x200, .gem_id = 0x200,
				.uni_vid = 0xffff, .ani_vid = 0xffff,
				.aes_enable = 1,
			};
			cam_rd_to = true;
			ck("P1-02 CAM read timeout propagates -ETIMEDOUT",
			   zx279133_pon_apply_flows_locked(pon, &aes_f, 1),
			   -ETIMEDOUT);
			ck("  CAM entry remains invalid", gem_valid(0x200), 0);
			ck("  UGEM write skipped on CAM failure", xaes[0x200], 0);
			ck("  conservative xgem_hw bit kept set",
			   test_bit(0x200, pon->xgem_hw), 1);
			cam_rd_to = false; apply_none();
			ck("  empty apply retires conservative bit",
			   test_bit(0x200, pon->xgem_hw), 0);
		}

		/* P1-03: timeout on 0x101 schedules retry and clears 101/ffd/ffe */
		init(xmode); up1();
		cam_wr_to = true; qwork_calls = 0;
		apply_none();
		ck("P1-03 timeout leaves pending flag and schedules pon_work",
		   pon->gem_clear_pending && qwork_calls == 1 &&
		   test_bit(0x101, pon->xgem_hw) &&
		   test_bit(0xffd, pon->xgem_hw) &&
		   test_bit(0xffe, pon->xgem_hw), 1);
		cam_wr_to = false;
		ck("  pon_work retry clears all stranded entries",
		   zx279133_pon_clear_gems(pon, false), 0);
		ck("  gem_clear_pending cleared after retry",
		   pon->gem_clear_pending, 0);
		table("  stranded 101/ffd/ffe all gone after retry", "1");

		/* P1-04: 1024 tracked entries capped at 64/call and finish across retries */
		init(xmode); light = true; assign(0);
		for (unsigned int g = 0x400; g < 0x800; g++) {
			xcam[g] = 2;
			__set_bit(g, pon->xgem_hw);
		}
		n_cam_wr = 0; mwork_calls = 0;
		ck("P1-04 first call returns more_pending",
		   zx279133_pon_clear_gems(pon, false), 1);
		ck("  first call bounded to 64 CAM writes", n_cam_wr, 64);
		ck("  budget continuation schedules mod_delayed_work",
		   pon->gem_clear_pending && mwork_calls == 1 &&
		   pon->gem_clear_retries == 0, 1);
		{
			unsigned int calls = 1;
			bool more = true;

			while (more && calls < 32) {
				more = zx279133_pon_clear_gems(pon, false);
				calls++;
			}
			ck("  1024 entries finish in 16 batches", calls, 16);
			ck("  pending cleared after 16th batch",
			   pon->gem_clear_pending, 0);
			table("  only OMCC 0 remains after batched cleanup", "0");
		}
	}

	printf("-- GPON P1-01 flicker and P1-04 budget cap\n");
	{
		init(ZTE_PON_MODE_GPON); up1();
		light = true; drop_on_wr_recover_after = true;
		ck("GPON P1-01 flicker returns pending",
		   zx279133_pon_clear_gems(pon, true), 1);
		ck("  GPON lost clear keeps tracking bit set",
		   test_bit(0x101, pon->gpon_gem_hw), 1);
		ck("  GPON lost clear leaves entry valid",
		   gem_valid(0x101), 1);
		ck("  GPON retry after flicker completes",
		   zx279133_pon_clear_gems(pon, true), 0);
		table("  GPON retry after flicker clears stale GEMs", "");

		init(ZTE_PON_MODE_GPON); light = true; assign(0);
		for (unsigned int g = 0x400; g < 0x800; g++) {
			regs[(0x8c000 + 4 * g) / 4] = 1;
			__set_bit(g, pon->gpon_gem_hw);
		}
		n_gpon_wr = 0; mwork_calls = 0;
		ck("GPON P1-04 first call returns more_pending",
		   zx279133_pon_clear_gems(pon, false), 1);
		ck("  GPON first call bounded to 64 writes", n_gpon_wr, 64);
		ck("  GPON budget continuation schedules mod_delayed_work",
		   pon->gem_clear_pending && mwork_calls == 1, 1);
		{
			unsigned int calls = 1;
			bool more = true;

			while (more && calls < 32) {
				more = zx279133_pon_clear_gems(pon, false);
				calls++;
			}
			ck("  GPON 1024 entries finish in 16 batches", calls, 16);
			ck("  GPON pending cleared after 16th batch",
			   pon->gem_clear_pending, 0);
			table("  GPON only OMCC 0 remains after batched cleanup", "0");
		}
	}

	printf("-- GPON Disable_Serial_Number (case 0x06) and 12-bit GEM range\n");
	{
		static const struct zte_pon_flow bad_gem = UC(4096);
		u8 m_off_other[10] = { 0xff, 'O', 'T', 'H', 'R', 1, 2, 3, 4 };
		u8 m_off_own[10] = { 0xff, 'T', 'E', 'S', 'T', 1, 2, 3, 4 };
		u8 m_on_other[10] = { 0x00, 'O', 'T', 'H', 'R', 1, 2, 3, 4 };
		u8 m_on_own[10] = { 0x00, 'T', 'E', 'S', 'T', 1, 2, 3, 4 };
		u8 m_on_all[10] = { 0x0f, 'O', 'T', 'H', 'R', 1, 2, 3, 4 };

		init(ZTE_PON_MODE_GPON); up1();
		ck("GPON rejects GEM >= 4096",
		   zx279133_pon_apply_flows_locked(pon, &bad_gem, 1), -EINVAL);
		ck("  unrequested old flows retired on rejected GPON GEM", pon->flow_count, 0);
		table("  only OMCC remains in hardware table after rejected GPON GEM", "1");

		init(ZTE_PON_MODE_GPON); up1();
		tx_mac_state = true; tx_pwr_state = true; tx_mac_calls = tx_pwr_calls = 0;
		ploam_g(0x06, m_off_other);
		ck("0x06 0xff foreign SN ignored", pon->emergency_stop, 0);
		ploam_g(0x06, m_on_own);
		ck("0x06 0x00 outside O7 ignored", pon->pon_onu_state, 5);
		ploam_g(0x06, m_on_all);
		ck("0x06 0x0f outside O7 ignored", pon->pon_onu_state, 5);
		ploam_g(0x06, m_off_own);
		ck("0x06 0xff own SN enters O7", pon->emergency_stop && pon->pon_onu_state == 7, 1);
		ck("  disables TX MAC and power", !tx_mac_state && !tx_pwr_state, 1);
		table("  clears GEM table on emergency stop", "");
		ploam_g(0x06, m_on_other);
		ck("0x06 0x00 foreign SN in O7 ignored", pon->emergency_stop && !tx_mac_state && !tx_pwr_state, 1);
		ploam_g(0x06, m_on_own);
		ck("0x06 0x00 own SN in O7 exits emergency stop", !pon->emergency_stop && pon->pon_onu_state == 1, 1);
		ck("  re-enables TX MAC and power", tx_mac_state && tx_pwr_state, 1);
		up1(); tx_mac_state = true; tx_pwr_state = true;
		ploam_g(0x06, m_off_own);
		ck("0x06 0xff own SN enters O7 again", pon->emergency_stop && !tx_mac_state && !tx_pwr_state, 1);
		ploam_g(0x06, m_on_all);
		ck("0x06 0x0f enable-all in O7 ignores SN", !pon->emergency_stop && pon->pon_onu_state == 1 && tx_mac_state && tx_pwr_state, 1);
	}

	printf("-- GPON only\n");
	init(ZTE_PON_MODE_GPON); up1();
	ploam_g(0x0e, (const u8[10]){ 1, 0x20, 0x00 });
	table("Configure_Port-ID 200", "101 200 ffd ffe");
	APPLY(F1, UC(1));
	APPLY(F1);
	table("  a flow on the GEM port numbered like the ONU-ID goes", "101 200 ffd ffe");
	APPLY(F1, UC(0x3ff), UC(0x3fe));
	APPLY(F1);
	table("  3fe and 3ff are plain GEM ports", "101 200 ffd ffe");
	light = false; reset(); up0();
	table("  ONU-ID 0: OMCC port back to the ONU-ID", "0 100 ffd ffe");
	ploam_g(0x08, (const u8[10]){ 3, 0x30, 0x00 });
	ck("Encrypted_Port-ID 300: entry", entry(0x300), 2);
	light = false; reset(); light = true; assign(1);
	ck("  gone with the next ONU-ID", entry(0x300), 0);
	range(); ploam_g(0x08, (const u8[10]){ 3, 0x30, 0x00 }); APPLY(F1); APPLY(F1, UC(0x300));
	ck("  encrypted port ID before its flow: AES on", entry(0x300), 3);

	init(ZTE_PON_MODE_GPON); up1();
	ck("no T-CONT for an Alloc-ID that PLOAM did not assign", pon->flows[0].tcont_idx, 0);
	ck("  and nothing to send on", zx279133_tx_pon_control, ZX279133_PON_TX_IDLE);
	alloc_g(0x101, 1);
	ck("  bound once it does", pon->flows[0].tcont_idx, 1);
	alloc_g(0x101, 0xff);
	ck("  and unbound when it takes the Alloc-ID back", pon->flows[0].tcont_idx, 0);

	init(ZTE_PON_MODE_GPON); up1();
	APPLY({ .alloc_id = 1, .gem_id = 0x201, .uni_vid = 0xffff, .ani_vid = 0xffff });
	ck("default Alloc-ID (the ONU-ID) gets a T-CONT without PLOAM", pon->flows[0].tcont_idx, 1);
	ck("  enabled in hardware", tcont_g(1), BIT(12) | 1);
	ck("  and used to send", zx279133_tx_pon_control, 0x08000000 | 1 << 19 | 0x201);
	alloc_g(1, 1);
	ck("  still there if the OLT assigns it anyway", pon->flows[0].tcont_idx, 1);
	alloc_g(0x101, 1);
	ck("  moves when PLOAM takes its T-CONT", pon->flows[0].tcont_idx, 2);
	ck("    first T-CONT", tcont_g(1), BIT(12) | 0x101);
	ck("    second T-CONT", tcont_g(2), BIT(12) | 1);
	APPLY({ .alloc_id = 2, .gem_id = 0x201, .uni_vid = 0xffff, .ani_vid = 0xffff });
	ck("  not the default Alloc-ID of another ONU", pon->flows[0].tcont_idx, 0);

	init(ZTE_PON_MODE_GPON); up1(); APPLY(MC(0xffe));
	table("removed flows do not come back", "1 ffe");
	APPLY(F1); reset(); up0();
	table("  nor the old ONU-ID", "0 100 ffd ffe");
	for (i = 0, n_mmio = 0; i < 4096; i++)
		n_mmio += test_bit(i, pon->gpon_gem_hw);
	ck("  no cleared port left in the tracked ports", n_mmio, 4);

	printf("-- GPON, delayed table reads\n");
	init(ZTE_PON_MODE_GPON); light = true; assign(0); range(); APPLY(F0, MC(0xfff));
	dump("debugfs", "0:1 0x100:1 0xffd:1 0xffe:1 0xfff:1 ");
	dump("  read again", "0:1 0x100:1 0xffd:1 0xffe:1 0xfff:1 ");
	init(ZTE_PON_MODE_GPON); up1();
	APPLY(F1, { .alloc_id = 0x101, .gem_id = 0x200, .uni_vid = 0xffff, .ani_vid = 0xffff,
		    .aes_enable = 1 });
	ck("new encrypted GEM port: valid and AES", entry(0x200), 3);
	(void)readl(pon->pon_base + 0x8c000 + 4 * 0x200);
	APPLY(F1, UC(0x201));
	ck("new clear GEM port after an encrypted one: no AES", entry(0x201), 1);
	APPLY(F1, UC(0x201), MC(0x202));
	ck("  multicast one too", entry(0x202), 1);
	(void)readl(pon->pon_base + 0x8c000 + 4 * 0x300);
	ploam_g(0x08, (const u8[10]){ 3, 0x20, 0x10 });
	ck("Encrypted_Port-ID keeps a valid port valid", entry(0x201), 3);
	ploam_g(0x08, (const u8[10]){ 3, 0x30, 0x00 });
	ck("  and does not make another one valid", entry(0x300), 2);
	(void)readl(pon->pon_base + 0x8c000 + 4 * 0x300);
	ploam_g(0x08, (const u8[10]){ 2, 0x20, 0x10 });
	ck("  AES off again: port stays valid", entry(0x201), 1);
	ploam_g(0x08, (const u8[10]){ 3, 0x00, 0x10 });
	APPLY(F1); APPLY(F1);
	ck("encrypted OMCC keeps its AES bit at a flow apply", entry(1), 3);
	reset(); assign(1);
	ck("  not in the next activation", entry(1), 1);

	printf("-- mode change without light\n");
	init(ZTE_PON_MODE_GPON); up1(); light = false; reset();
	pon->pon_mode = ZTE_PON_MODE_XGPON; xg_mode = 1; reset(); up1(); reset();
	pon->pon_mode = ZTE_PON_MODE_GPON; xg_mode = 0; up0();
	table("GPON 1 -> XG-PON -> GPON 0", "0 100 ffd ffe");

	for (i = 0; i < ZTE_PON_MAX_FLOWS; i++)
		many[i] = (struct zte_pon_flow){ .alloc_id = 0x400, .gem_id = 0x400 + i };
	for (i = 0; i < 2; i++) {
		unsigned long a;

		init(i ? ZTE_PON_MODE_XGSPON : ZTE_PON_MODE_GPON); up1();
		zx279133_pon_apply_flows_locked(pon, many, ZTE_PON_MAX_FLOWS);
		light = false; reset(); light = true; n_mmio = 0; assign(0); a = n_mmio;
		n_mmio = 0; assign(0);
		printf("     %s: %lu register accesses more at Assign_ONU-ID after %u flows\n",
		       i ? "XGS-PON" : "GPON", a - n_mmio, ZTE_PON_MAX_FLOWS);
		table("  all gone", "0");
	}
	printf("%s\n", bad ? "FAILED" : "PASSED");
	return !!bad;
}
"""
POST = (POST.replace("@ASSIGN_G@", assign_g).replace("@DISSN_G@", dissn_g + "\n\t\tbreak;")
        .replace("@ENCRYPT_G@", encrypt_g + "\n\t\tbreak;")
        .replace("@DUMP_G@", dump_g or 'strcpy(dumped, "no dump");')
        .replace("@OMCC_G@", omcc_g + "\n\t\tbreak;")
        .replace("@ALLOC_G@", alloc_g + "\n\t\tbreak;").replace("@ASSIGN_X@", assign_x)
        .replace("@ALLOC_X@", alloc_x + "\n\t\tbreak;"))
code = code.replace("unsigned long *map", "unsigned long long *map")

with tempfile.TemporaryDirectory() as tmp:
    c, exe = os.path.join(tmp, "t.c"), os.path.join(tmp, "t")
    with open(c, "w", encoding="utf-8") as f:
        f.write(PRE + enums + structs + MID + code + POST)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-unused-variable",
                    "-Wno-sign-compare", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-o", exe, c], check=True)
    sys.exit(subprocess.run([exe]).returncode)
