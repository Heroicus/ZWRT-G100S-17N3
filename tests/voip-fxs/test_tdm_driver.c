// SPDX-License-Identifier: GPL-2.0-only
/* Compile with cc -std=c11 -Wall -Wextra -Werror. No kernel headers needed. */
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include "../drivers/zx279133-tdm/zx279133_tdm.h"
#include "../drivers/zx279133-fxs-probe/zx279133_fxs_id.h"

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); \
} } while (0)
#define ARRAY_LEN(x) (sizeof(x) / sizeof((x)[0]))
#define BASE 0x18200000U

/* Independent oracle: entries in hardware offset order, not ZX_REGS. */
static const struct { u32 off, allowed; bool writable; } map[] = {
	{0x00,0,false}, {0x04,0x600f83,true}, {0x08,0x10001,true},
	{0x0c,31,true}, {0x10,31,true}, {0x14,0,false}, {0x18,0,false},
	{0x1c,0x1fc0,true}, {0x20,0x1fcc,true}, {0x28,0,false},
	{0x44,255,true}, {0x48,0,true}, {0x4c,0,true}, {0x50,0,true},
	{0x54,7,true}, {0x58,0xffffffffU,true}, {0x5c,159,true},
	{0x60,1,true}, {0x64,0xffffffffU,true}, {0x68,159,true},
	{0x6c,1,true}, {0x70,0,false}, {0x74,0,false}
};
static const u32 offsets[] = {
	ZX_VERSION, ZX_TIMING, ZX_OFFSET, ZX_TX_FIFO_CTRL, ZX_RX_FIFO_CTRL,
	ZX_TX_FIFO_STATUS, ZX_RX_FIFO_STATUS, ZX_INT_EN, ZX_INT_STATUS,
	ZX_F_COUNTER1, ZX_TS_MASK0, ZX_TS_MASK1, ZX_TS_MASK2, ZX_TS_MASK3,
	ZX_PROCESS_CTRL, ZX_TX_DMA_SADDR, ZX_TX_DMA_CNT, ZX_TX_DMA_STA,
	ZX_RX_DMA_DADDR, ZX_RX_DMA_CNT, ZX_RX_DMA_STA, ZX_DEBUG1, ZX_DEBUG2
};

struct model {
	u32 reg[0x78 / 4];
	unsigned int reads[0x78 / 4], writes, acks, resets, posted[2];
	u32 last_ack, last_addr[2];
	bool lose_loop, deny_reset;
	u8 prefix[32], area[0x1510], suffix[32];
	struct zx_engine e;
};

static int reg_index(u32 reg)
{
	size_t i;

	for (i = 0; i < ARRAY_LEN(map); i++)
		if (map[i].off == reg)
			return (int)i;
	return -1;
}

static u32 rd(void *ctx, u32 reg)
{
	struct model *m = ctx;

	CHECK(reg_index(reg) >= 0);
	m->reads[reg / 4]++;
	return m->reg[reg / 4];
}

static void wr(void *ctx, u32 reg, u32 v)
{
	struct model *m = ctx;
	int i = reg_index(reg);

	CHECK(i >= 0 && map[i].writable && !(v & ~map[i].allowed));
	m->writes++;
	if (reg == 0x20) {
		m->last_ack = v;
		m->acks++;
		m->reg[reg / 4] &= ~v;
		return;
	}
	if (reg == 0x04 && m->lose_loop)
		v &= ~0x400000U;
	if (reg == 0x54 && v) {
		CHECK(m->reg[1] & 0x400000);
		CHECK(m->posted[0] == 1 && m->posted[1] == 1);
		CHECK(m->reg[0x1c / 4] == 0x1fc0);
	}
	if (reg == 0x60 || reg == 0x6c) {
		unsigned int d = reg == 0x60;
		u32 a = m->reg[(reg - 8) / 4];
		u32 want = BASE + d * 0xa80 + (m->posted[d] % 4) * 672;

		CHECK(v == 1 && m->reg[(reg - 4) / 4] == 159);
		CHECK(a == want && a + 640 <= BASE + 0x1500);
		CHECK(!(m->reg[reg / 4] & 1));
		m->last_addr[d] = a;
		m->posted[d]++;
		return; /* Mock hardware accepts now; busy is injected separately. */
	}
	m->reg[reg / 4] = v;
}

static int hw_reset(void *ctx)
{
	struct model *m = ctx;

	CHECK(!m->reg[0x54 / 4] && !m->reg[0x1c / 4]);
	CHECK(!((m->reg[0x60 / 4] | m->reg[0x6c / 4]) & 5));
	m->resets++;
	if (m->deny_reset)
		return -EIO;
	memset(m->reg, 0, sizeof(m->reg));
	memset(m->posted, 0, sizeof(m->posted));
	return 0;
}

static void init(struct model *m)
{
	memset(m, 0, sizeof(*m));
	memset(m->prefix, 0x33, 32);
	memset(m->suffix, 0xcc, 32);
	m->e.io = (struct zx_io){rd, wr, hw_reset, m};
	m->e.area = m->area;
	m->e.bytes = sizeof(m->area);
	m->e.bus = BASE;
}

static void check_memory(const struct model *m)
{
	unsigned int i, j;

	for (i = 0; i < 32; i++) {
		CHECK(m->prefix[i] == 0x33 && m->suffix[i] == 0xcc);
		for (j = 0; j < 8; j++)
			CHECK(m->area[j * 672 + 640 + i] == 0xa5);
	}
	for (i = 0x1500; i < sizeof(m->area); i++)
		CHECK(m->area[i] == 0);
}

static int irq(struct model *m, u32 status)
{
	m->reg[0x20 / 4] |= status;
	return zx_irq(&m->e);
}

static void registers(void)
{
	unsigned int i, b;

	CHECK(ZX_REG_COUNT == 23 && ARRAY_LEN(map) == 23 && ARRAY_LEN(offsets) == 23);
	CHECK(ZX_MMIO_SIZE == 0x78);
	for (i = 0; i < 23; i++) {
		CHECK(offsets[i] == map[i].off && zx_regs[i].offset == map[i].off);
		CHECK(zx_regs[i].allowed == map[i].allowed);
		CHECK(zx_write_ok(map[i].off, 0) == map[i].writable);
		for (b = 0; b < 32; b++) {
			u32 bit = 1U << b;

			CHECK(zx_write_ok(map[i].off, bit) == !!(map[i].allowed & bit));
		}
	}
	for (i = 0; i <= 0x80; i++)
		if (reg_index(i) < 0)
			CHECK(!zx_write_ok(i, 0) && !zx_write_ok(i, 1));
	CHECK(ZX_IRQ_TX_FIFO == 4 && ZX_IRQ_RX_FIFO == 8 && ZX_IRQ_SYNC == 64);
	CHECK(ZX_IRQ_TX_ERR == 128 && ZX_IRQ_RX_ERR == 256);
	CHECK(ZX_IRQ_TX_DONE == 512 && ZX_IRQ_RX_DONE == 1024);
	CHECK(ZX_IRQ_TX_STARVE == 2048 && ZX_IRQ_RX_FULL == 4096);
	CHECK(ZX_IRQ_ERRORS == 0x19cc && ZX_IRQ_ENABLE == 0x1fc0);
	puts("PASS registers: 23 offsets, 736 mask bits, holes and exclusive end");
}

static void geometry(void)
{
	static const u32 want[] = {0,0x2a0,0x540,0x7e0,0xa80,0xd20,0xfc0,0x1260};
	struct model m;
	u32 off;
	unsigned int i;

	CHECK(ZX_DMA_BYTES == 5392 && ZX_STRIDE == 672 && ZX_DMA_COUNT == 159);
	CHECK(ZX_RATE == 8000 && ZX_LANES == 4 && ZX_FRAMES == 80);
	for (i = 0; i < 8; i++) {
		CHECK(!zx_period_offset(i / 4, i % 4, 5392, &off) && off == want[i]);
		CHECK(zx_period_offset(i / 4, i % 4, want[i] + 671, &off) == -ERANGE);
	}
	CHECK(zx_period_offset(2, 0, 5392, &off) == -EINVAL);
	CHECK(zx_period_offset(1, 4, 5392, &off) == -EINVAL);
	CHECK(zx_period_offset(0, UINT_MAX, 5392, &off) == -EINVAL);
	CHECK(zx_period_offset(0, 0, 5392, NULL) == -EINVAL);
	CHECK(zx_dma_valid(0xffffeae0ULL, 5392));
	CHECK(!zx_dma_valid(0xffffeb00ULL, 5392));
	CHECK(!zx_dma_valid(0x100000000ULL, 5392));
	CHECK(!zx_dma_valid(UINT64_MAX, 5392) && !zx_dma_valid(BASE + 1, 5392));
	init(&m);
	CHECK(zx_complete(&m.e, (enum zx_dir)2) == -EINVAL);
	CHECK(zx_complete(&m.e, (enum zx_dir)-1) == -EINVAL);
	m.e.bytes--;
	CHECK(zx_start(&m.e, ZX_ALAW) == -EINVAL && !m.writes);
	m.e.bytes++;
	m.e.bus = 0xffffeb00U;
	CHECK(zx_start(&m.e, ZX_ALAW) == -EINVAL && !m.writes);
	m.e.bus = BASE;
	CHECK(zx_start(&m.e, 3) == -EINVAL && !m.writes);
	puts("PASS geometry: 4 RX + 4 TX, 640+32 bytes, metadata, 32-bit end checks");
}

static void packing(void)
{
	u8 src[640], out[640], dma[672];
	unsigned int law, ch, n;

	for (law = 0; law <= 2; law++) {
		size_t len = law == 2 ? 640 : 320;

		memset(dma, 0x5a, sizeof(dma));
		memset(out, 0xff, sizeof(out));
		for (ch = 0; ch < 4; ch++)
			for (n = 0; n < 80; n++) {
				unsigned int k = 4 * n + ch;
				if (law == 2) {
					src[k * 2] = (u8)(n * 3 + ch);
					src[k * 2 + 1] = (u8)(255 - n - 17 * ch);
				} else {
					src[k] = (u8)(n + 59 * ch + 13 * law);
				}
			}
		CHECK(!zx_pack(law, dma, 640, src, len));
		for (n = 0; n < 80; n++)
			for (ch = 0; ch < 4; ch++) {
				unsigned int k = 8 * n + 2 * ch;
				CHECK(dma[k] == (law == 2 ? src[k+1] : src[k/2]));
				CHECK(dma[k+1] == (law == 2 ? src[k] : law ? 0xfe : 0xd5));
			}
		for (n = 640; n < 672; n++)
			CHECK(dma[n] == 0x5a);
		CHECK(!zx_unpack(law, out, len, dma, 640) && !memcmp(src, out, len));
		if (len == 320)
			CHECK(out[320] == 0xff && out[639] == 0xff);
		CHECK(zx_pack(law, dma, 639, src, len) == -EINVAL);
		CHECK(zx_pack(law, dma, 640, src, len - 1) == -EINVAL);
		CHECK(zx_unpack(law, out, len - 1, dma, 640) == -EINVAL);
		CHECK(zx_unpack(law, out, len, dma, 639) == -EINVAL);
	}
	CHECK(zx_pack(3, dma, 640, src, 0) == -EINVAL);
	CHECK(zx_unpack(3, out, 640, dma, 640) == -EINVAL);
	CHECK(zx_pack(0, NULL, 640, src, 320) == -EINVAL);
	CHECK(zx_unpack(1, NULL, 320, dma, 640) == -EINVAL);
	puts("PASS PCM: 4 lanes x 80 frames; A-law, mu-law, S16_LE byte order and bounds");
}

static void loopback(void)
{
	struct model m;
	unsigned int law, n;

	for (law = 0; law <= 2; law++) {
		init(&m);
		m.e.isi = law == 1;
		CHECK(!zx_start(&m.e, law) && m.e.running);
		CHECK(zx_start(&m.e, law) == -EBUSY);
		CHECK(m.reg[1] == (law == 1 ? 0x600783U : 0x600f83U));
		CHECK(m.reg[2] == 0x10001 && m.reg[3] == 30 && m.reg[4] == 30);
		CHECK(m.reg[0x44/4] == 255 && m.reg[0x54/4] == 7);
		CHECK(m.posted[0] == 2 && m.posted[1] == 2);
		CHECK(m.last_addr[0] == BASE + 0x2a0 && m.last_addr[1] == BASE + 0xd20);
		for (n = 0; n < 256; n++) {
			u32 pos = (n % 4) * 672;

			memcpy(m.area + pos, m.area + 0xa80 + pos, 640);
			if (n % 3 == 0) {
				CHECK(irq(&m, 0x600) == 1 && m.last_ack == 0x600);
			} else {
				u32 first = n % 3 == 1 ? 0x200 : 0x400;
				CHECK(irq(&m, first) == 1 && m.last_ack == first);
				CHECK(irq(&m, 0x600 ^ first) == 1);
			}
			CHECK(!m.reg[0x20/4]);
			CHECK(m.posted[0] == n + 3 && m.posted[1] == n + 3);
			CHECK(m.e.done[0] == n + 1 && m.e.done[1] == n + 1);
			check_memory(&m);
		}
		CHECK(!m.e.faults && !m.e.mismatch && !m.e.pad_errors);
		CHECK(!zx_stop(&m.e) && !m.e.running && !m.reg[0x54/4] && !m.reg[7]);
		CHECK(irq(&m, 0x600) == 0);
	}
	puts("PASS loopback: 768 synthetic periods, split/combined IRQs, all 8 guards intact");
}

static void recovery(void)
{
	struct model m;
	const u32 errors[] = {4,8,64,128,256,2048,4096};
	unsigned int i, before;

	for (i = 0; i < ARRAY_LEN(errors); i++) {
		init(&m);
		CHECK(!zx_start(&m.e, ZX_ULAW));
		CHECK(irq(&m, 0x200) == 1);
		CHECK(irq(&m, errors[i] | 0x600) == 1);
		CHECK(m.e.running && m.resets == 2 && m.e.recoveries == 1);
		CHECK(m.e.errors_seen == errors[i] && m.e.faults == 1);
		CHECK(m.e.done[0] == 0 && m.e.done[1] == 1);
		CHECK(!m.e.sequence[0] && !m.e.sequence[1]);
		CHECK(m.posted[0] == 2 && m.posted[1] == 2);
		memcpy(m.area, m.area + 0xa80, 640);
		CHECK(irq(&m, 0x600) == 1 && m.e.done[0] == 1);
	}
	init(&m);
	CHECK(!zx_start(&m.e, ZX_ALAW));
	before = m.acks;
	CHECK(irq(&m, 0x80000000U) == 0 && m.acks == before);
	CHECK(irq(&m, 0x200) == 1 && m.last_ack == 0x200);
	CHECK(m.reg[0x20/4] == 0x80000000U);
	for (i = 0; i < 3; i++)
		CHECK(irq(&m, 64) == 1);
	CHECK(irq(&m, 64) == -EIO && !m.e.running && m.resets == 4);
	init(&m);
	CHECK(!zx_start(&m.e, ZX_ALAW));
	m.deny_reset = true;
	CHECK(irq(&m, 0x400 | 64) == -EIO && !m.e.running);
	CHECK(!m.reg[0x54/4] && !m.reg[7]);
	puts("PASS IRQ: W1C, unknown bits, 7 errors, reset failure, 3-recovery ceiling");
}

static void faults(void)
{
	struct model m;
	unsigned int d, before, sta;

	for (d = 0; d < 2; d++) {
		sta = (d ? 0x60 : 0x6c) / 4;
		init(&m);
		CHECK(!zx_start(&m.e, ZX_S16_LE));
		m.reg[sta] = 4;
		before = m.reads[sta];
		CHECK(irq(&m, 0x40) == -ETIMEDOUT);
		CHECK(m.reads[sta] - before == 100 && m.resets == 1);
		CHECK(!m.e.running && m.e.unsafe_dma);
		m.reg[sta] = 0;
		CHECK(zx_start(&m.e, ZX_ALAW) == -ETIMEDOUT && m.resets == 1);
		init(&m);
		CHECK(!zx_start(&m.e, ZX_S16_LE));
		memcpy(m.area, m.area + 0xa80, 640);
		m.reg[sta] = 1;
		before = m.reads[sta];
		CHECK(irq(&m, d ? 0x200 : 0x400) == -ETIMEDOUT);
		CHECK(m.reads[sta] - before == 200); /* submit then quiesce */
		CHECK(m.posted[d] == 2 && !m.e.sequence[d] && !m.e.running);
		init(&m);
		CHECK(!zx_start(&m.e, ZX_ALAW));
		m.area[d * 0xa80 + 671] ^= 1;
		CHECK(irq(&m, d ? 0x200 : 0x400) == -EOVERFLOW);
		CHECK(m.e.pad_errors == 1 && !m.e.running);
	}
	init(&m);
	m.lose_loop = true;
	CHECK(zx_start(&m.e, ZX_S16_LE) == -EIO);
	CHECK(!m.reg[0x54/4] && !m.posted[1] && !m.posted[0]);
	init(&m);
	CHECK(!zx_start(&m.e, ZX_ALAW));
	memcpy(m.area, m.area + 0xa80, 640);
	m.area[638] ^= 1;
	CHECK(irq(&m, 0x400) == -EBADMSG && m.e.mismatch == 1);
	CHECK(!m.e.running && !m.reg[7] && !m.reg[0x54/4]);
	puts("PASS fault injection: busy/active timeouts, bad loop bit, corruption, both pads");
}

struct stream { unsigned int tx, rx, notify[2]; };

static int produce(void *ctx, u8 *p, size_t len)
{
	struct stream *s = ctx;

	CHECK(len == 640);
	memset(p, (int)++s->tx, len);
	return 0;
}

static int consume(void *ctx, const u8 *p, size_t len)
{
	struct stream *s = ctx;
	size_t i;

	CHECK(len == 640);
	s->rx++;
	for (i = 0; i < len; i++)
		CHECK(p[i] == s->rx);
	return 0;
}

static void elapsed(void *ctx, enum zx_dir d)
{
	struct stream *s = ctx;
	s->notify[d]++;
}

static void pcm_hooks(void)
{
	struct model m;
	struct stream stream = {0};
	struct zx_pcm_ops ops = {produce, consume, elapsed, &stream};

	init(&m);
	m.e.pcm = &ops;
	CHECK(!zx_start(&m.e, ZX_S16_LE) && stream.tx == 2);
	memcpy(m.area, m.area + 0xa80, 640);
	CHECK(irq(&m, 0x600) == 1);
	CHECK(stream.tx == 3 && stream.rx == 1);
	CHECK(stream.notify[0] == 1 && stream.notify[1] == 1);
	CHECK(irq(&m, 0x40) == -EIO && !m.e.running && m.resets == 1);
	puts("PASS PCM adapter: prime, consume, elapsed per direction, stop on XRUN");
}

struct id_bus { unsigned int calls; int fault; };

static int read_id(void *ctx, u8 cmd, u8 *out, unsigned int len)
{
	struct id_bus *b = ctx;

	CHECK((cmd == 0 && len == 1) || (cmd == 0x73 && len == 2));
	b->calls++;
	if (b->fault == 1)
		return -EIO;
	if (b->fault == 2)
		return 0;
	out[0] = len == 1 ? 0xc2 : 4;
	if (len == 2)
		out[1] = 0x75;
	if (b->fault == 3 && b->calls == 2)
		out[0] ^= 1;
	return (int)len;
}

static void slic(void)
{
	struct id_bus bus = {0};
	enum zx_fxs_family family;
	unsigned int a, b;
	u8 id[] = {0xaa, 0x75};

	for (a = 0; a < 2; a++)
		for (b = 0; b < 2; b++)
			CHECK(zx_fxs_authorize_boost(a, b) == (a && b ? -EOPNOTSUPP : -EPERM));
	CHECK(zx_fxs_identify(3, id, 1) == ZX_FXS_SI3219X);
	CHECK(zx_fxs_identify(4, id, 2) == ZX_FXS_LE9642);
	CHECK(zx_fxs_identify(0, id, 1) == ZX_FXS_UNKNOWN);
	CHECK(zx_fxs_identify(2, id, 1) == ZX_FXS_UNKNOWN);
	CHECK(zx_fxs_identify(1, NULL, 1) == ZX_FXS_UNKNOWN);
	for (a = 0; a < 256; a++) {
		id[0] = (u8)a;
		family = (a >= 168 && a <= 171) || (a >= 184 && a <= 187)
			? ZX_FXS_SI3219X : a >= 192 && a <= 195
			? ZX_FXS_SI3226X : ZX_FXS_UNKNOWN;
		CHECK(zx_fxs_identify(1, id, 1) == family);
		id[1] = (u8)a;
		CHECK(zx_fxs_identify(2, id, 2) == (a == 117 ? ZX_FXS_LE9642 : ZX_FXS_UNKNOWN));
	}
	CHECK(zx_fxs_probe_id(3, false, read_id, &bus, &family) == -EPERM);
	CHECK(zx_fxs_probe_id(5, true, read_id, &bus, &family) == -EINVAL);
	CHECK(bus.calls == 0 && family == ZX_FXS_UNKNOWN);
	for (a = 1; a <= 4; a++) {
		bus.calls = 0;
		CHECK(!zx_fxs_probe_id(a, true, read_id, &bus, &family));
		CHECK(bus.calls == 2 && family == (a % 2 ? ZX_FXS_SI3226X : ZX_FXS_LE9642));
	}
	for (a = 1; a <= 3; a++) {
		bus.calls = 0;
		bus.fault = (int)a;
		CHECK(zx_fxs_probe_id(4, true, read_id, &bus, &family) == -EIO);
		CHECK(family == ZX_FXS_UNKNOWN);
	}
	puts("PASS SLIC: 512 ID cases, read allowlist, short/unstable reads, boost denied 4/4");
}

int main(void)
{
	registers();
	geometry();
	packing();
	loopback();
	recovery();
	faults();
	pcm_hooks();
	slic();
	puts("PASS 8/8 host suites");
	return 0;
}
