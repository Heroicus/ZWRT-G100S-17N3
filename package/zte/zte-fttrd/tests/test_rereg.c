/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host test for zte-fttrd slave reliability fixes:
 * - #558: MIB data sync == 0 probes ME 268 (data GEM port) before re-provisioning
 * - #564: lone slave wedged in O5 OMCI timeouts triggers bounded laser relock,
 *         while a second synced slave prevents laser disruption
 *
 * Build & run on host:
 *   cc -std=gnu11 -Wall -Wextra -I../src test_rereg.c -o test_rereg && ./test_rereg
 */
#include <arpa/inet.h>
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int sim_ioctl(int fd, unsigned long cmd, ...);
static int sim_usleep(unsigned int us);
static int sim_clock(clockid_t id, struct timespec *ts);
static ssize_t sim_send(int fd, const void *buf, size_t n, int flags);
static ssize_t sim_recv(int fd, void *buf, size_t n, int flags);
static int sim_glob(const char *pattern, int flags,
		    int (*errfunc)(const char *, int), glob_t *pglob);
static void sim_globfree(glob_t *pglob);
static int sim_open(const char *path, int oflag, ...);
static ssize_t sim_write(int fd, const void *buf, size_t count);
static int sim_close(int fd);

#define ioctl sim_ioctl
#define usleep sim_usleep
#define clock_gettime sim_clock
#define send sim_send
#define recv sim_recv
#define glob sim_glob
#define globfree sim_globfree
#define open sim_open
#define write sim_write
#define close sim_close
#include "../src/zx201_olt.c"
#include "../src/omci_olt.c"
#undef glob
#undef globfree
#undef open
#undef write
#undef close

static struct slave {
	bool here;
	uint8_t st;		/* 3, 4, 5: O3, O4, O5 */
	uint8_t id;
	uint8_t sn[8];
	uint16_t mute_me;	/* never answers requests for this ME */
	uint8_t sync;		/* MIB data sync it reports */
	uint8_t gem_res;	/* result of a Get on its GEM port (ME 268) */
	unsigned int resets;	/* MIB resets */
	unsigned int regs;
	int64_t said_us;	/* last PLOAMu */
} sl[2];

static struct fttr_ctx ctx;
static int64_t now_us;
static uint32_t regs[0x50000];
static uint32_t frames_us, sop, laser_restarts;
static struct zx201_omci_frame rxq[64];
static unsigned int rxn;
static bool cure_mute_on_relight;

static int sim_clock(clockid_t id, struct timespec *ts)
{
	(void)id;
	ts->tv_sec = (time_t)(now_us / 1000000);
	ts->tv_nsec = (long)((now_us % 1000000) * 1000);
	return 0;
}

static int sim_usleep(unsigned int us)
{
	now_us += us;
	frames_us += us;
	for (; frames_us >= 125U; frames_us -= 125U) {
		regs[ZX201_REG_DTX_SUPERCNT]++;
		for (int i = 0; i < 2; i++) {
			if (sl[i].st == 5U)
				sop++;
		}
	}
	return 0;
}

static void ploamd(void)
{
	const uint32_t d0 = regs[ZX201_REG_PLOAMD_DATA0];
	const uint32_t d1 = regs[ZX201_REG_PLOAMD_DATA1];
	const uint32_t d2 = regs[ZX201_REG_PLOAMD_DATA2];
	const uint8_t sn[8] = {
		(uint8_t)d0, (uint8_t)(d1 >> 24), (uint8_t)(d1 >> 16), (uint8_t)(d1 >> 8),
		(uint8_t)d1, (uint8_t)(d2 >> 24), (uint8_t)(d2 >> 16), (uint8_t)(d2 >> 8)
	};

	for (int i = 0; i < 2; i++) {
		struct slave *s = &sl[i];

		if (((d0 >> 16) & 0xffU) == 0x03U && s->st == 3U && !memcmp(sn, s->sn, 8)) {
			s->id = (uint8_t)(d0 >> 8);
			s->st = 4;
		} else if (((d0 >> 16) & 0xffU) == 0x05U && s->st > 3U && (d0 >> 24) == s->id) {
			s->st = 3;
			s->said_us = now_us + 3000000;
		}
	}
}

static uint32_t ploamu(void)
{
	for (int i = 0; i < 2; i++) {
		struct slave *s = &sl[i];
		const uint8_t *n = s->sn;

		if (!s->here || !ctx.laser_on || (s->st != 3U && s->st != 4U) ||
		    now_us < s->said_us + 100000)
			continue;
		s->said_us = now_us;
		regs[ZX201_REG_UPPPFDT0] = (s->st == 4U ? (uint32_t)s->id << 24 : 0xff000000U) |
					   0x010000U | ((uint32_t)n[0] << 8) | n[1];
		regs[ZX201_REG_UPPPFDT1] = ((uint32_t)n[2] << 24) | ((uint32_t)n[3] << 16) |
					   ((uint32_t)n[4] << 8) | n[5];
		regs[ZX201_REG_UPPPFDT2] = ((uint32_t)n[6] << 24) | ((uint32_t)n[7] << 16);
		regs[ZX201_REG_UPPPFDT3] = s->st == 4U ? 0x4110U : 0x4410U;
		regs[ZX201_REG_UPPPFDT4] = 0x377905c3U;
		if (s->st == 4U) {
			s->st = 5;
			s->regs++;
		}
		return 1U;
	}
	return 0U;
}

static int sim_ioctl(int fd, unsigned long cmd, ...)
{
	struct zx201_kreq *r;
	uint32_t reg, val;
	va_list ap;

	(void)fd;
	va_start(ap, cmd);
	r = va_arg(ap, struct zx201_kreq *);
	va_end(ap);
	if (cmd != ZX201_IOC_READ && cmd != ZX201_IOC_WRITE)
		return 0;
	reg = (((uint32_t)r->address[0] << 24) | ((uint32_t)r->address[1] << 16) |
	       ((uint32_t)r->address[2] << 8) | r->address[3]) >> 7;
	assert(reg < sizeof(regs) / sizeof(regs[0]));
	if (cmd == ZX201_IOC_WRITE) {
		val = ((uint32_t)r->data[0] << 24) | ((uint32_t)r->data[1] << 16) |
		      ((uint32_t)r->data[2] << 8) | r->data[3];
		if (reg == ZX201_REG_PLOAMD_CTRL)
			ploamd();
		else
			regs[reg] = val;
		return 0;
	}
	switch (reg) {
	case ZX201_REG_DTX_IND_STA:
	case ZX201_REG_URX_IND_STA:
	case ZX201_REG_URSM_IND_STA:
	case ZX201_REG_DBA_CHS:
	case ZX201_REG_DBA_BWMST:
		val = 1U;
		break;
	case ZX201_REG_DBA_CBAC:
		val = regs[reg] & ~(1U << 8);
		break;
	case ZX201_REG_UPPPFDTS:
		val = ploamu();
		break;
	case ZX201_REG_UGTC_BURST_CNT:
		val = sop << 16;
		break;
	case ZX201_REG_URX_BIP_ERR:
		val = 0U;
		break;
	default:
		val = regs[reg];
		break;
	}
	r->result_le = htole32(val);
	return 0;
}

static ssize_t sim_send(int fd, const void *buf, size_t n, int flags)
{
	struct zx201_omci_frame f;

	(void)fd;
	(void)flags;
	assert(n == sizeof(f));
	memcpy(&f, buf, n);
	for (int i = 0; i < 2; i++) {
		uint8_t act = f.msg_type & 0x1fU;
		uint16_t mc = ntohs(f.me_class_be);

		if (sl[i].st != 5U || ntohs(f.gem_be) != sl[i].id)
			continue;
		if (sl[i].mute_me && mc == sl[i].mute_me)
			break;
		assert(rxn < 64U);
		memset(f.content, 0, sizeof(f.content));
		if (act == 15U)
			sl[i].resets++;
		else if (act == 9U && mc == 2U)
			f.content[3] = sl[i].sync;
		else if (act == 9U && mc == 268U)
			f.content[0] = sl[i].gem_res;
		f.msg_type = 0x20U | act;
		rxq[rxn++] = f;
		break;
	}
	return (ssize_t)n;
}

static ssize_t sim_recv(int fd, void *buf, size_t n, int flags)
{
	(void)fd;
	(void)flags;
	if (!rxn) {
		errno = EAGAIN;
		return -1;
	}
	memcpy(buf, &rxq[0], n);
	memmove(&rxq[0], &rxq[1], --rxn * sizeof(rxq[0]));
	return (ssize_t)n;
}

static char *sim_ctrl_paths[] = { (char *)"/sim/fttr_ctrl", NULL };

static int sim_glob(const char *pattern, int flags,
		    int (*errfunc)(const char *, int), glob_t *pglob)
{
	(void)pattern;
	(void)flags;
	(void)errfunc;
	memset(pglob, 0, sizeof(*pglob));
	pglob->gl_pathc = 1;
	pglob->gl_pathv = sim_ctrl_paths;
	return 0;
}

static void sim_globfree(glob_t *pglob)
{
	(void)pglob;
}

static int sim_open(const char *path, int oflag, ...)
{
	(void)oflag;
	if (strcmp(path, "/sim/fttr_ctrl") == 0)
		return 99;
	errno = ENOENT;
	return -1;
}

static ssize_t sim_write(int fd, const void *buf, size_t count)
{
	(void)buf;
	if (fd == 99)
		return (ssize_t)count;
	return -1;
}

static int sim_close(int fd)
{
	(void)fd;
	return 0;
}

/* External stubs from zte_fttrd.c / ux3326.c */
void fttr_sync_datapath_sysfs(struct fttr_ctx *c, bool force) { (void)c; (void)force; }
void fttr_flush_onu_datapath(uint8_t onu_id) { (void)onu_id; }
void fttr_arm_prov_timer(void) {}
bool ux3326_sample_burst_rssi_dbm(struct fttr_ctx *c, double *out_dbm)
{
	(void)c;
	if (out_dbm)
		*out_dbm = -20.0;
	return true;
}

void fttr_schedule_relight(struct fttr_ctx *c, int ms)
{
	(void)c;
	(void)ms;
	laser_restarts++;
	if (cure_mute_on_relight) {
		cure_mute_on_relight = false;
		sl[0].mute_me = 0U;
		sl[0].sync = 1U;
	}
}

static void run(int sec)
{
	const int64_t end = now_us + (int64_t)sec * 1000000LL;
	int64_t poll = now_us, prov = now_us;

	while (now_us < end) {
		sim_usleep(10000);
		omci_olt_handle_rx(&ctx);
		if (now_us >= prov) {
			(void)omci_olt_provision_tick(&ctx);
			prov = now_us + 250000;
		}
		if (now_us >= poll) {
			bool ranging = false;

			if (ctx.relight_pending)
				zx201_olt_relight_complete(&ctx);
			(void)zx201_olt_poll_ploam_and_ranging(&ctx);
			for (int i = 0; i < FTTR_MAX_ONUS; i++)
				ranging |= ctx.onus[i].present &&
					   ctx.onus[i].state == ONU_STATE_O4_RANGING;
			poll = now_us + (ranging ? 150000 : 2000000);
		}
	}
}

static void start(bool two_slaves)
{
	omci_olt_cleanup(&ctx);
	memset(&ctx, 0, sizeof(ctx));
	memset(sl, 0, sizeof(sl));
	memset(regs, 0, sizeof(regs));
	rxn = 0;
	sop = 0;
	frames_us = 0;
	laser_restarts = 0;
	now_us = 1000000000LL;
	for (int i = 0; i < 2; i++) {
		sl[i].st = 3;
		memcpy(sl[i].sn, "TEST\0\0\0", 8);
		sl[i].sn[7] = (uint8_t)(i + 1);
		sl[i].sync = 1U;
	}
	ctx.periph_fd = 3;
	ctx.omci_sock = 4;
	ctx.bosa.i2c_fd = -1;
	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.bosa.calibrated = true;
	ctx.hw_ready = true;
	ctx.laser_on = true;
	ctx.urx_2x = true;
	sl[0].here = true;
	if (two_slaves) {
		run(60);
		assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
		sl[1].here = true;
	}
}

/* #558: A slave that never counts its MIB data sync is provisioned once,
 * unless its data GEM port (ME 268) is gone. If gone, it is provisioned again,
 * bounded by FTTR_OMCI_MAX_TRIES. A slave that does count is repaired at once.
 */
static void test_no_sync_count(void)
{
	start(true);
	sl[1].sync = 0;
	run(600);
	assert(ctx.onus[1].state == ONU_STATE_OMCI_SYNCED && sl[1].resets == 1U);
	assert(ctx.onus[1].mib_zero_logged && !ctx.onus[1].prov_tries);
	sl[1].gem_res = 2;		/* not supported: says nothing */
	run(600);
	assert(sl[1].resets == 1U);
	sl[1].gem_res = 5;		/* unknown instance */
	for (int i = 0; i < 600 && sl[1].resets == 1U; i++)
		run(1);
	assert(sl[1].resets == 2U);
	sl[1].gem_res = 0;
	run(600);
	assert(ctx.onus[1].state == ONU_STATE_OMCI_SYNCED && sl[1].resets == 2U);
	sl[1].gem_res = 5;
	run(3600);
	assert(sl[1].resets == 2U + FTTR_OMCI_MAX_TRIES);
	/* One that does count is still repaired at once */
	sl[1].gem_res = 0;
	sl[1].sync = 1;
	run(60);
	sl[1].sync = 0;
	run(20);
	assert(sl[1].resets == 3U + FTTR_OMCI_MAX_TRIES);
	assert(sl[1].regs == 1U && sl[0].regs == 1U && sl[0].resets == 1U && !laser_restarts);
	printf("no MIB data sync count (#558): passed\n");
}

/* #564: A lone slave whose OMCI stack wedges in O5: the laser is bounced and
 * it provisions again, resetting omci_relocks on OMCI_SYNCED.
 */
static void test_solo_omci_relock(void)
{
	start(false);
	sl[0].sync = 0U;
	sl[0].mute_me = 266U;
	cure_mute_on_relight = true;
	run(120);
	printf("solo OMCI wedge (#564): %u laser restart(s), state %u, timeouts %u\n",
	       laser_restarts, ctx.onus[0].state, ctx.onus[0].omci_timeouts);
	assert(laser_restarts == 1U);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
	assert(ctx.onus[0].omci_relocks == 0U);
	assert(ctx.onus[0].omci_timeouts == 0U);
}

/* #564: Permanently wedged lone slave must stop bouncing the laser after cap
 * (even after clean-BIP resets ctx.relocks), relock_reset clears the cap, and
 * a second synced slave must prevent laser relock altogether.
 */
static void test_solo_omci_relock_bounds(void)
{
	start(false);
	sl[0].sync = 0U;
	sl[0].mute_me = 266U;
	cure_mute_on_relight = false;
	run(3600);
	printf("solo OMCI permanent wedge (#564): %u laser restart(s), omci_relocks %u\n",
	       laser_restarts, ctx.onus[0].omci_relocks);
	assert(laser_restarts <= FTTR_MAX_RELOCKS);
	assert(ctx.onus[0].omci_relocks == FTTR_MAX_RELOCKS);

	/* Explicit relock reset clears per-ONU omci_relocks cap */
	zx201_olt_relock_reset(&ctx);
	assert(ctx.onus[0].omci_relocks == 0U && ctx.relocks == 0U);

	/* Second slave in service: wedged slave must not bounce the laser */
	start(true);
	sl[1].sync = 0U;
	sl[1].mute_me = 266U;
	cure_mute_on_relight = false;
	run(600);
	printf("dual ONU (one synced, one wedged) (#564): %u laser restart(s)\n",
	       laser_restarts);
	assert(laser_restarts == 0U);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
	assert(ctx.onus[1].omci_timeouts >= FTTR_REREG_TIMEOUTS);
}

int main(void)
{
	test_no_sync_count();
	test_solo_omci_relock();
	test_solo_omci_relock_bounds();
	omci_olt_cleanup(&ctx);
	printf("test_rereg: all passed\n");
	return 0;
}
