/* SPDX-License-Identifier: GPL-2.0-only */
/* ZX279133 TDM1: shared by the Linux adapter and the host register model. */
#ifndef ZX279133_TDM_H
#define ZX279133_TDM_H

#ifdef __KERNEL__
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#define ZX_MMIO_SIZE       0x78U /* exclusive; do not probe holes */
#define ZX_LOOP            0x00400000U
#define ZX_TIMING_PCM      0x00200f83U
#define ZX_TIMING_ISI      0x00200783U
#define ZX_DMA_SUBMIT      1U
#define ZX_DMA_ACTIVE      4U
#define ZX_IRQ_TX_FIFO     0x0004U
#define ZX_IRQ_RX_FIFO     0x0008U
#define ZX_IRQ_SYNC        0x0040U
#define ZX_IRQ_TX_ERR      0x0080U
#define ZX_IRQ_RX_ERR      0x0100U
#define ZX_IRQ_TX_DONE     0x0200U
#define ZX_IRQ_RX_DONE     0x0400U
#define ZX_IRQ_TX_STARVE   0x0800U
#define ZX_IRQ_RX_FULL     0x1000U
#define ZX_IRQ_ERRORS      0x19ccU
#define ZX_IRQ_ENABLE      0x1fc0U
#define ZX_IRQ_KNOWN       (ZX_IRQ_ENABLE | ZX_IRQ_ERRORS)
#define ZX_POLL_LIMIT      100U
#define ZX_MAX_RECOVERIES  3U

/* Observed fields allowed for this driver, NOT vendor-wide writable masks.
 * Status W1C is inferred from tdm_irq_handler+0x70. No blind all-ones ACK.
 */
#define ZX_REGS(X) \
	X(VERSION,       0x00, 0) \
	X(TIMING,        0x04, ZX_TIMING_PCM | ZX_LOOP) \
	X(OFFSET,        0x08, 0x00010001) \
	X(TX_FIFO_CTRL,  0x0c, 0x1f) \
	X(RX_FIFO_CTRL,  0x10, 0x1f) \
	X(TX_FIFO_STATUS,0x14, 0) \
	X(RX_FIFO_STATUS,0x18, 0) \
	X(INT_EN,        0x1c, ZX_IRQ_ENABLE) \
	X(INT_STATUS,    0x20, ZX_IRQ_KNOWN) \
	X(F_COUNTER1,    0x28, 0) \
	X(TS_MASK0,      0x44, 0xff) \
	X(TS_MASK1,      0x48, 0) \
	X(TS_MASK2,      0x4c, 0) \
	X(TS_MASK3,      0x50, 0) \
	X(PROCESS_CTRL,  0x54, 7) \
	X(TX_DMA_SADDR,  0x58, 0xffffffffU) \
	X(TX_DMA_CNT,    0x5c, 0x9f) \
	X(TX_DMA_STA,    0x60, ZX_DMA_SUBMIT) \
	X(RX_DMA_DADDR,  0x64, 0xffffffffU) \
	X(RX_DMA_CNT,    0x68, 0x9f) \
	X(RX_DMA_STA,    0x6c, ZX_DMA_SUBMIT) \
	X(DEBUG1,        0x70, 0) \
	X(DEBUG2,        0x74, 0)

#define ZX_ENUM(n, off, bits) ZX_##n = off,
enum zx_reg { ZX_REGS(ZX_ENUM) };
#undef ZX_ENUM

struct zx_reg_desc {
	const char *name;
	u32 offset, allowed;
};

#define ZX_DESC(n, off, bits) { #n, off, bits },
static const struct zx_reg_desc zx_regs[] = { ZX_REGS(ZX_DESC) };
#undef ZX_DESC
#define ZX_REG_COUNT (sizeof(zx_regs) / sizeof(zx_regs[0]))

/* Zero-only mask registers are initialized explicitly, not read-only. */
static inline bool zx_write_ok(u32 off, u32 value)
{
	unsigned int i;

	for (i = 0; i < ZX_REG_COUNT; i++) {
		if (zx_regs[i].offset != off)
			continue;
		if (!zx_regs[i].allowed && (off < ZX_TS_MASK1 || off > ZX_TS_MASK3))
			return false;
		return !(value & ~zx_regs[i].allowed);
	}
	return false;
}

#define ZX_RATE        8000U
#define ZX_FRAMES      80U
#define ZX_LANES       4U
#define ZX_PERIODS     4U
#define ZX_PAYLOAD     (ZX_FRAMES * ZX_LANES * 2U)
#define ZX_PAD         32U
#define ZX_STRIDE      (ZX_PAYLOAD + ZX_PAD)
#define ZX_DMA_COUNT   (ZX_PAYLOAD / 4U - 1U)
#define ZX_TX_BASE     (ZX_PERIODS * ZX_STRIDE)
#define ZX_META        (2U * ZX_TX_BASE)
#define ZX_DMA_BYTES   (ZX_META + 16U)
#define ZX_CANARY      0xa5
enum zx_dir { ZX_RX, ZX_TX };
enum zx_law { ZX_ALAW, ZX_ULAW, ZX_S16_LE };

static inline bool zx_dma_valid(u64 addr, size_t bytes)
{
	return bytes >= ZX_DMA_BYTES && !(addr & 31U) &&
	       addr <= 0xffffffffULL - (ZX_DMA_BYTES - 1U);
}

static inline int zx_period_offset(unsigned int dir, unsigned int index,
				   size_t bytes, u32 *offset)
{
	u32 pos;

	if (dir > ZX_TX || index >= ZX_PERIODS || !offset)
		return -EINVAL;
	pos = (dir * ZX_PERIODS + index) * ZX_STRIDE;
	if (bytes < pos + ZX_STRIDE)
		return -ERANGE;
	*offset = pos;
	return 0;
}

static inline size_t zx_pcm_size(unsigned int law)
{
	if (law == ZX_ALAW || law == ZX_ULAW)
		return ZX_FRAMES * ZX_LANES;
	return law == ZX_S16_LE ? ZX_PAYLOAD : 0;
}

/* PCM side: interleaved native law octets or S16_LE. Bus: four 16-bit
 * lanes, high byte first. The stock mu-law idle octet is 0xfe, not 0xff.
 */
static inline int zx_pack(unsigned int law, u8 *dma, size_t cap,
			  const u8 *pcm, size_t len)
{
	unsigned int i;
	u8 idle = law == ZX_ALAW ? 0xd5 : 0xfe;

	if (!pcm || !dma || cap < ZX_PAYLOAD || !len || len != zx_pcm_size(law))
		return -EINVAL;
	for (i = 0; i < ZX_FRAMES * ZX_LANES; i++) {
		if (law == ZX_S16_LE) {
			dma[2 * i] = pcm[2 * i + 1];
			dma[2 * i + 1] = pcm[2 * i];
		} else {
			dma[2 * i] = pcm[i];
			dma[2 * i + 1] = idle;
		}
	}
	return 0;
}

static inline int zx_unpack(unsigned int law, u8 *pcm, size_t cap,
			    const u8 *dma, size_t len)
{
	unsigned int i;
	size_t need = zx_pcm_size(law);

	if (!pcm || !dma || !need || cap < need || len < ZX_PAYLOAD)
		return -EINVAL;
	for (i = 0; i < ZX_FRAMES * ZX_LANES; i++) {
		if (law == ZX_S16_LE) {
			pcm[2 * i] = dma[2 * i + 1];
			pcm[2 * i + 1] = dma[2 * i];
		} else {
			pcm[i] = dma[2 * i];
		}
	}
	return 0;
}

struct zx_io {
	u32 (*read)(void *ctx, u32 reg);
	void (*write)(void *ctx, u32 reg, u32 value);
	int (*reset)(void *ctx); /* sleeping, exclusive TDM reset only */
	void *ctx;
};

/* Optional PCM handoff, called under the adapter's lock in thread context.
 * Copy before returning; never retain scratch or recurse into this engine.
 */
struct zx_pcm_ops {
	int (*produce)(void *ctx, u8 *pcm, size_t bytes);
	int (*consume)(void *ctx, const u8 *pcm, size_t bytes);
	void (*elapsed)(void *ctx, enum zx_dir dir);
	void *ctx;
};

struct zx_engine {
	struct zx_io io;
	const struct zx_pcm_ops *pcm;
	u8 *area;
	u64 bus;
	size_t bytes;
	bool isi, running, unsafe_dma;
	unsigned int law, recoveries;
	u32 sequence[2], last_status, errors_seen;
	u64 done[2], irqs, faults, mismatch, pad_errors;
	int last_error;
	u8 scratch[ZX_PAYLOAD];
};

static inline u32 zx_read(struct zx_engine *e, enum zx_reg r)
{
	return e->io.read(e->io.ctx, r);
}

static inline void zx_write(struct zx_engine *e, enum zx_reg r, u32 v)
{
	if (zx_write_ok(r, v))
		e->io.write(e->io.ctx, r, v);
}

static inline int zx_stop(struct zx_engine *e)
{
	unsigned int n;
	u32 busy;

	e->running = false;
	zx_write(e, ZX_INT_EN, 0);
	zx_write(e, ZX_PROCESS_CTRL, 0);
	for (n = 0; n < ZX_POLL_LIMIT; n++) {
		busy = zx_read(e, ZX_TX_DMA_STA) | zx_read(e, ZX_RX_DMA_STA);
		if (!(busy & (ZX_DMA_ACTIVE | ZX_DMA_SUBMIT)))
			return 0;
	}
	/* Sticky: never recycle memory after an unconfirmed stop. */
	e->unsafe_dma = true;
	e->last_error = -ETIMEDOUT;
	return -ETIMEDOUT;
}

static inline u8 zx_pattern(u32 seq, unsigned int byte)
{
	return (u8)(seq * 53U + byte * 29U + (byte >> 3) * 7U + 0x35U);
}

static inline int zx_guard(struct zx_engine *e, u32 off)
{
	unsigned int i;

	for (i = 0; i < ZX_PAD; i++) {
		if (e->area[off + ZX_PAYLOAD + i] != ZX_CANARY) {
			e->pad_errors++;
			return -EOVERFLOW;
		}
	}
	return 0;
}

static inline int zx_queue(struct zx_engine *e, enum zx_dir dir, u32 seq)
{
	enum zx_reg sta = dir == ZX_TX ? ZX_TX_DMA_STA : ZX_RX_DMA_STA;
	enum zx_reg addr = dir == ZX_TX ? ZX_TX_DMA_SADDR : ZX_RX_DMA_DADDR;
	size_t len = zx_pcm_size(e->law);
	u32 off;
	unsigned int i;
	int ret;

	ret = zx_period_offset(dir, seq % ZX_PERIODS, e->bytes, &off);
	if (ret || !zx_dma_valid(e->bus, e->bytes))
		return -ERANGE;
	for (i = 0; i < ZX_POLL_LIMIT; i++)
		if (!(zx_read(e, sta) & ZX_DMA_SUBMIT))
			break;
	if (i == ZX_POLL_LIMIT)
		return -ETIMEDOUT;
	ret = zx_guard(e, off);
	if (ret)
		return ret;
	if (dir == ZX_TX) {
		if (e->pcm) {
			ret = e->pcm->produce(e->pcm->ctx, e->scratch, len);
			if (ret)
				return ret;
		} else {
			for (i = 0; i < len; i++)
				e->scratch[i] = zx_pattern(seq, i);
		}
		ret = zx_pack(e->law, e->area + off, ZX_PAYLOAD, e->scratch, len);
		if (ret)
			return ret;
	} else {
		memset(e->area + off, 0x69, ZX_PAYLOAD);
	}
#ifdef __KERNEL__
	dma_wmb();
#endif
	zx_write(e, addr, (u32)(e->bus + off));
	zx_write(e, sta, ZX_DMA_SUBMIT);
	return 0;
}

static inline int zx_complete(struct zx_engine *e, enum zx_dir dir)
{
	u32 seq, off;
	size_t len = zx_pcm_size(e->law);
	unsigned int i;
	int ret;

	if ((unsigned int)dir > ZX_TX)
		return -EINVAL;
	seq = e->sequence[dir];
	ret = zx_period_offset(dir, seq % ZX_PERIODS, e->bytes, &off);
	if (ret)
		return ret;
#ifdef __KERNEL__
	dma_rmb();
#endif
	ret = zx_guard(e, off);
	if (ret)
		return ret;
	if (dir == ZX_RX) {
		ret = zx_unpack(e->law, e->scratch, len, e->area + off, ZX_PAYLOAD);
		if (ret)
			return ret;
		if (e->pcm) {
			ret = e->pcm->consume(e->pcm->ctx, e->scratch, len);
			if (ret)
				return ret;
		} else {
			for (i = 0; i < len; i++) {
				if (e->scratch[i] != zx_pattern(seq, i)) {
					e->mismatch++;
					return -EBADMSG;
				}
			}
		}
	}
	/* Two descriptors were primed. Completed slot 0 => enqueue slot 2. */
	ret = zx_queue(e, dir, seq + 2U);
	if (ret)
		return ret;
	e->sequence[dir]++;
	e->done[dir]++;
	if (e->pcm && e->pcm->elapsed)
		e->pcm->elapsed(e->pcm->ctx, dir);
	return 0;
}

static inline int zx_setup(struct zx_engine *e)
{
	unsigned int i;
	int ret;

	memset(e->area, ZX_CANARY, ZX_META);
	/* Keep indices in CPU state. The stock metadata tail is not a descriptor. */
	memset(e->area + ZX_META, 0, ZX_DMA_BYTES - ZX_META);
	e->sequence[ZX_RX] = 0;
	e->sequence[ZX_TX] = 0;
	zx_write(e, ZX_PROCESS_CTRL, 0);
	zx_write(e, ZX_TIMING, 0);
	zx_write(e, ZX_TIMING, (e->isi ? ZX_TIMING_ISI : ZX_TIMING_PCM) | ZX_LOOP);
	if (!(zx_read(e, ZX_TIMING) & ZX_LOOP))
		return -EIO;
	zx_write(e, ZX_OFFSET, 0x10001);
	zx_write(e, ZX_TS_MASK0, 0xff);
	zx_write(e, ZX_TS_MASK1, 0);
	zx_write(e, ZX_TS_MASK2, 0);
	zx_write(e, ZX_TS_MASK3, 0);
	zx_write(e, ZX_TX_FIFO_CTRL, 1);
	zx_write(e, ZX_RX_FIFO_CTRL, 1);
	zx_write(e, ZX_TX_FIFO_CTRL, 0);
	zx_write(e, ZX_RX_FIFO_CTRL, 0);
	zx_write(e, ZX_TX_FIFO_CTRL, 0x1e);
	zx_write(e, ZX_RX_FIFO_CTRL, 0x1e);
	zx_write(e, ZX_TX_DMA_CNT, ZX_DMA_COUNT);
	zx_write(e, ZX_RX_DMA_CNT, ZX_DMA_COUNT);
	for (i = 0; i < 2; i++) {
		ret = zx_queue(e, ZX_TX, i);
		if (!ret)
			ret = zx_queue(e, ZX_RX, i);
		if (ret)
			return ret;
		if (!i) {
			zx_write(e, ZX_INT_EN, 0);
			zx_write(e, ZX_INT_STATUS, ZX_IRQ_KNOWN);
			zx_write(e, ZX_INT_EN, ZX_IRQ_ENABLE);
			zx_write(e, ZX_PROCESS_CTRL, 7);
		}
	}
	e->running = true;
	return 0;
}

/* Must serialize start/stop/IRQ. Caller supplies working clocks, isolated
 * pins and an exclusive TDM block; no external line or SPI path exists.
 */
static inline int zx_restart(struct zx_engine *e)
{
	int ret;

	ret = zx_stop(e);
	if (ret || e->unsafe_dma)
		return -ETIMEDOUT;
	ret = e->io.reset(e->io.ctx);
	if (ret)
		return ret;
	ret = zx_setup(e);
	if (ret && zx_stop(e))
		return -ETIMEDOUT;
	return ret;
}

static inline int zx_start(struct zx_engine *e, unsigned int law)
{
	if (e->running)
		return -EBUSY;
	if (!zx_pcm_size(law) || !e->area || !zx_dma_valid(e->bus, e->bytes) ||
	    !e->io.read || !e->io.write || !e->io.reset ||
	    (e->pcm && (!e->pcm->produce || !e->pcm->consume)))
		return -EINVAL;
	if (e->unsafe_dma)
		return -ETIMEDOUT;
	e->law = law;
	e->recoveries = 0;
	e->last_error = zx_restart(e);
	return e->last_error;
}

/* 0: not ours, 1: serviced, <0: serviced and stopped. */
static inline int zx_irq(struct zx_engine *e)
{
	u32 status;
	int ret = 0;

	if (!e->running)
		return 0;
	status = zx_read(e, ZX_INT_STATUS) & ZX_IRQ_KNOWN;
	if (!status)
		return 0;
	zx_write(e, ZX_INT_STATUS, status);
	e->last_status = status;
	e->irqs++;
	if (status & ZX_IRQ_ERRORS) {
		e->faults++;
		e->errors_seen |= status & ZX_IRQ_ERRORS;
		if (e->recoveries >= ZX_MAX_RECOVERIES || e->pcm) {
			ret = -EIO;
		} else {
			ret = zx_restart(e);
			if (!ret)
				e->recoveries++;
			else {
				e->last_error = ret;
				return ret;
			}
		}
	} else {
		if (status & ZX_IRQ_TX_DONE)
			ret = zx_complete(e, ZX_TX);
		if (!ret && (status & ZX_IRQ_RX_DONE))
			ret = zx_complete(e, ZX_RX);
	}
	if (!ret)
		return 1;
	if (zx_stop(e))
		ret = -ETIMEDOUT;
	e->last_error = ret;
	return ret;
}
#endif /* ZX279133_TDM_H */
