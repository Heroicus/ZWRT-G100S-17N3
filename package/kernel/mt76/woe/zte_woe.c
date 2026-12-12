// SPDX-License-Identifier: GPL-2.0-only
/* G100S/G100P MT7993 host TX and WOE direct TX. RX stays with mt76. */

#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/percpu.h>
#include <linux/skbuff.h>
#include <linux/zte_woe.h>

#include "mt7996.h"
#include "mac.h"
#include "../dma.h"
#include "zte_woe.h"

static bool zte_woe_en;   /* 默认关闭：由 /etc/modules.d/mt7996e 传 zte_woe_en=1 才启用 */
static atomic64_t zte_woe_tx_calls;
static atomic64_t zte_woe_tx_ok;
static atomic64_t zte_woe_tx_err;

module_param(zte_woe_en, bool, 0444);
MODULE_PARM_DESC(zte_woe_en,
		 "Enable ZTE WOE at probe time (default=0)");

#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN	128U
#define MT7996_ZTE_WOE_BATCH_MAX	128U
/* mt7996 WTBL 上限（MT7996_WTBL_STA 是依赖 dev 的宏，文件作用域不可用） */
#define MT7996_ZTE_WOE_WTBL_MAX			1024

#define MT7996_ZTE_WOE_SER_READY_LOOPS		500U /* 500 x 100 us = 50 ms */
#define MT7996_ZTE_WOE_STA_POLL_JIFFIES		(HZ / 4)
#define MT7996_ZTE_WOE_RX_RATE_JIFFIES		(HZ / 4)
#define MT7996_ZTE_WOE_BA_START_JIFFIES		HZ

struct mt7996_zte_woe_free_batch {
	u16 tokens[ZTE_WOE_MAX_PORTS][MT7996_ZTE_WOE_BATCH_MAX];
	u16 count[ZTE_WOE_MAX_PORTS];
	bool need_sync[ZTE_WOE_MAX_PORTS];
};

struct mt7996_woe_band {
	u32 woe_id;
	bool configured;
	bool reset_ready;
	bool enabled;
	struct mt76_queue *tx_q;
	u32 token_start;
	u32 token_end;
	atomic64_t hw_free;
	struct zte_woe_ring_info info;

	/* CPU-originated TX lockstep state */
	spinlock_t cpu_tx_lock;
	u32 pending_cpu_dmad_wr;
	bool cpu_dmad_pending;

	struct mt7996_zte_woe_ctx *parent;
};

struct mt7996_zte_woe_ctx {
	bool active;
	bool ser_in_progress;
	u16 native_token_size;
	u16 native_token_start;
	bool red_relaxed;
	phys_addr_t bar0_pa;
	struct mt7996_zte_woe_free_batch __percpu *pcpu_free;
	spinlock_t rx_rate_lock;
	unsigned long sta_poll_next[MT7996_ZTE_WOE_WTBL_MAX];
	unsigned long rx_rate_next[MT7996_ZTE_WOE_WTBL_MAX];
	struct rate_info rx_rate_cache[MT7996_ZTE_WOE_WTBL_MAX];
	unsigned long ba_start_next[MT7996_ZTE_WOE_WTBL_MAX];
	struct mt7996_woe_band bands[ZTE_WOE_MAX_PORTS];
};

static struct mt7996_woe_band *
mt7996_woe_band_by_txq(struct mt7996_zte_woe_ctx *ctx, struct mt76_queue *q)
{
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active))
		return NULL;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		if (ctx->bands[i].configured && ctx->bands[i].tx_q == q)
			return &ctx->bands[i];
	}
	return NULL;
}

/* Kernel 428 WOE wifi_ops callbacks */
static u32 mt7996_woe_cb_read_hw_didx(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (!b->tx_q || !b->tx_q->regs)
		return 0;
	return readl(&b->tx_q->regs->dma_idx);
}

static void mt7996_woe_cb_notify_tx_dmad_wr(void *priv, u32 woe_id, u32 wr_idx)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (b->tx_q && b->tx_q->regs)
		writel(wr_idx, &b->tx_q->regs->cpu_idx);
}

static void mt7996_woe_flush_pending_cpu_dmad(struct mt7996_woe_band *b)
{
	unsigned long flags;

	if (!b)
		return;

	/* Kick, NAPI and the NPU IRQ can race. ZX133 writes WR unconditionally,
	 * so serialize publication with allocation, not just the snapshot.
	 * The NPU drops p->tx_lock before invoking its completion callback.
	 */
	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	if (b->cpu_dmad_pending && READ_ONCE(b->parent->active) &&
	    !zte_woe_submit_cpu_dmad(b->woe_id, b->pending_cpu_dmad_wr))
		b->cpu_dmad_pending = false;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
}

static void mt7996_woe_cb_notify_cpu_dmad_done(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	mt7996_woe_flush_pending_cpu_dmad(b);
}

static const struct zte_woe_wifi_ops mt7996_zte_woe_hw_ops = {
	.read_hw_didx = mt7996_woe_cb_read_hw_didx,
	.notify_tx_dmad_wr = mt7996_woe_cb_notify_tx_dmad_wr,
	.notify_cpu_dmad_done = mt7996_woe_cb_notify_cpu_dmad_done,
};

/* mt76_zte_woe_ops implementations (invoked from mt76.ko dma.c) */
static bool mt7996_woe_op_tx_sync_idx(struct mt76_dev *mdev,
				      struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b || !b->info.tx_dmad_ring_pa || !q->regs)
		return false;

	writel(lower_32_bits(b->info.tx_dmad_ring_pa), &q->regs->desc_base);
	writel(b->info.tx_ring_depth ? b->info.tx_ring_depth : q->ndesc,
	       &q->regs->ring_size);
	writel(0, &q->regs->cpu_idx);
	q->head = 0;
	q->tail = 0;
	q->queued = 0;
	return true;
}

static bool mt7996_woe_op_tx_has_space(struct mt76_dev *mdev,
				       struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b)
		return false;
	return woe_get_num_of_ept_cpu_txd(b->woe_id) > 0U &&
	       woe_get_num_of_ept_cpu_dmad(b->woe_id) > 0U;
}

static void mt7996_woe_release_tx_token(struct mt76_dev *mdev, void *txwi)
{
	struct mt76_connac_fw_txp *txp =
		(struct mt76_connac_fw_txp *)((u8 *)txwi + MT_TXD_SIZE);
	bool wake = false;
	u16 tok = le16_to_cpu(txp->token);

	mt76_token_release(mdev, tok, &wake);
	if (wake)
		mt76_set_tx_blocked(mdev, false);
}

static void mt7996_woe_abort_txwi(struct mt76_dev *mdev, void *txwi,
				  struct mt76_txwi_cache *t,
				  struct mt76_tx_info *tx_info)
{
	if (txwi)
		mt7996_woe_release_tx_token(mdev, txwi);
	if (!t)
		return;

	mt76_connac_txp_skb_unmap(mdev, t);
	if (t->skb) {
		struct mt76_tx_cb *cb = mt76_tx_skb_cb(t->skb);
		u8 pktid = cb->pktid;

		if (pktid >= MT_PACKET_ID_FIRST) {
			struct mt76_wcid *wcid;

			rcu_read_lock();
			spin_lock_bh(&mdev->status_lock);
			if (cb->wcid < ARRAY_SIZE(mdev->wcid)) {
				wcid = rcu_dereference(mdev->wcid[cb->wcid]);
				if (wcid) {
					idr_remove(&wcid->pktid, pktid);
					if (idr_is_empty(&wcid->pktid))
						list_del_init(&wcid->list);
				}
			}
			cb->pktid = MT_PACKET_ID_NO_SKB;
			spin_unlock_bh(&mdev->status_lock);
			rcu_read_unlock();
		}
		if (tx_info)
			tx_info->skb = t->skb;
		t->skb = NULL;
	}
}

static int mt7996_woe_op_tx_add_buf(struct mt76_dev *mdev,
				    struct mt76_queue *q,
				    void *txwi,
				    struct mt76_txwi_cache *t,
				    struct mt76_tx_info *tx_info)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);
	void *cpu_txd;
	struct mt76_desc *cpu_dmad;
	dma_addr_t cpu_txd_pa = 0;
	u32 txd_idx = 0, next_dmad_wr = 0, len0, len1, ctrl;
	unsigned long flags;

	atomic64_inc(&zte_woe_tx_calls);

	if (!b || !txwi || !tx_info) {
		atomic64_inc(&zte_woe_tx_err);
		mt7996_woe_abort_txwi(mdev, txwi, t, tx_info);
		return -ENODEV;
	}

	len0 = min_t(u32, tx_info->buf[0].len, MT7996_ZTE_WOE_CPU_TXD_MAX_LEN);
	len1 = (tx_info->nbuf > 1) ? tx_info->buf[1].len : 0U;

	/*
	 * Hold b->cpu_tx_lock across CPU_TXD + CPU_DMAD allocation, descriptor
	 * write, and pending_cpu_dmad_wr update so concurrent callers or IRQ
	 * notify_cpu_dmad_done() can never observe or submit an unfilled slot.
	 * Lock hierarchy: b->cpu_tx_lock -> woe p->tx_lock (leaf).
	 */
	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	cpu_txd = zte_woe_alloc_cpu_txd(b->woe_id, &txd_idx, &cpu_txd_pa);
	if (!cpu_txd) {
		atomic64_inc(&zte_woe_tx_err);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, txwi, t, tx_info);
		return -ENOMEM;
	}

	cpu_dmad = zte_woe_alloc_cpu_dmad(b->woe_id, &next_dmad_wr, NULL);
	if (!cpu_dmad) {
		atomic64_inc(&zte_woe_tx_err);
		zte_woe_rollback_cpu_txd(b->woe_id, txd_idx);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, txwi, t, tx_info);
		return -ENOMEM;
	}

	memcpy(cpu_txd, txwi, len0);
	ctrl = FIELD_PREP(MT_DMA_CTL_SD_LEN0, len0);
	if (len1)
		ctrl |= FIELD_PREP(MT_DMA_CTL_SD_LEN1, len1) |
			MT_DMA_CTL_LAST_SEC1;
	else
		ctrl |= MT_DMA_CTL_LAST_SEC0;

	cpu_dmad->buf0 = cpu_to_le32(lower_32_bits(cpu_txd_pa));
	cpu_dmad->buf1 = cpu_to_le32(len1 ? lower_32_bits(tx_info->buf[1].addr) : 0U);
	cpu_dmad->ctrl = cpu_to_le32(ctrl);
	cpu_dmad->info = cpu_to_le32(tx_info->info);
	dma_wmb();

	b->pending_cpu_dmad_wr = next_dmad_wr;
	b->cpu_dmad_pending = true;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);

	atomic64_inc(&zte_woe_tx_ok);
	return (int)next_dmad_wr;
}

static void mt7996_woe_op_tx_kick(struct mt76_dev *mdev, struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	mt7996_woe_flush_pending_cpu_dmad(b);
}

static void mt7996_woe_op_tx_cleanup(struct mt76_dev *mdev,
				     struct mt76_queue *q, bool flush)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b || !q->regs)
		return;
	/*
	 * Defer routine WFDMA TX DMA_IDX MMIO reads to once per NAPI poll in
	 * mt7996_woe_op_rx_poll_complete(), which drains TX_FREE batches.
	 */
	if (flush || READ_ONCE(b->cpu_dmad_pending)) {
		zte_woe_sync_tx_done(b->woe_id);
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
}

/* Count WA-reported hardware tokens, separately from successful NPU batches.
 * TX_FREE signals buffer ownership, not an over-the-air ACK.
 */
static void mt7996_woe_drain_free(struct mt7996_woe_band *b,
				 struct mt7996_zte_woe_free_batch *batch,
				 bool defer_sync)
{
	u32 i = b->woe_id;
	u16 cnt = batch->count[i];

	atomic64_add(cnt, &b->hw_free);
	zte_woe_tx_free_batch(i, batch->tokens[i], cnt, defer_sync);
	batch->count[i] = 0;
	batch->need_sync[i] = defer_sync;
}

static void mt7996_woe_op_rx_poll_complete(struct mt76_dev *mdev,
					   enum mt76_rxq_id qid)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	(void)qid;
	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		if (!b->configured) {
			batch->count[i] = 0;
			batch->need_sync[i] = false;
			continue;
		}
		if (batch->count[i]) {
			mt7996_woe_drain_free(b, batch, false);
		} else if (batch->need_sync[i] ||
			   READ_ONCE(b->cpu_dmad_pending)) {
			batch->need_sync[i] = false;
			zte_woe_sync_tx_done(i);
		}
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
	local_bh_enable();
}

static const struct mt76_zte_woe_ops mt7996_mt76_woe_ops = {
	.tx_sync_idx = mt7996_woe_op_tx_sync_idx,
	.tx_has_space = mt7996_woe_op_tx_has_space,
	.tx_add_buf = mt7996_woe_op_tx_add_buf,
	.tx_kick = mt7996_woe_op_tx_kick,
	.tx_cleanup = mt7996_woe_op_tx_cleanup,
	.rx_poll_complete = mt7996_woe_op_rx_poll_complete,
};

static struct mt7996_dev *zte_woe_dev_ref;
static DEFINE_MUTEX(zte_woe_ref_lock);

static void mt7996_woe_clear_ref(void *data)
{
	mutex_lock(&zte_woe_ref_lock);
	if (zte_woe_dev_ref == data)
		zte_woe_dev_ref = NULL;
	mutex_unlock(&zte_woe_ref_lock);
}

/*
 * 读取 /sys/module/mt7996e/parameters/zte_qidx 时打印每条 band 的
 * Wi-Fi 芯片队列索引：cpu_idx（驱动写的）与 dma_idx（芯片读到的）。
 * hw_didx 停滞时两者会拉开差距。
 */
static int zte_qidx_read(char *buf)
{
	struct mt7996_dev *dev = READ_ONCE(zte_woe_dev_ref);
	struct mt7996_zte_woe_ctx *ctx;
	int n = 0, i;

	if (!dev)
		return scnprintf(buf, PAGE_SIZE, "dev not ready\n");
	ctx = dev->mt76.woe;
	if (!ctx)
		return scnprintf(buf, PAGE_SIZE, "woe ctx absent\n");

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		u32 c = 0xffffffffU, d = 0xffffffffU;

		if (!b->tx_q || !b->tx_q->regs)
			continue;
		c = readl(&b->tx_q->regs->cpu_idx);
		d = readl(&b->tx_q->regs->dma_idx);
		n += scnprintf(buf + n, PAGE_SIZE - n,
			       "woe%u: cpu_idx=%u dma_idx=%u %s tx_calls=%lld tx_ok=%lld tx_err=%lld hw_free=%lld\n",
			       i, c, d, (c == d) ? "CAUGHT_UP" : "LAG",
			       (long long)atomic64_read(&zte_woe_tx_calls),
			       (long long)atomic64_read(&zte_woe_tx_ok),
			       (long long)atomic64_read(&zte_woe_tx_err),
			       (long long)atomic64_read(&b->hw_free));
	}
	if (!n)
		n = scnprintf(buf, PAGE_SIZE, "no tx queue bound\n");
	return n;
}

static int zte_qidx_show(char *buf, const struct kernel_param *kp)
{
	int len;

	mutex_lock(&zte_woe_ref_lock);
	len = zte_qidx_read(buf);
	mutex_unlock(&zte_woe_ref_lock);
	return len;
}
module_param_call(zte_qidx, NULL, zte_qidx_show, NULL, 0444);


void mt7996_zte_woe_init(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx;
	u32 num_bands, i;

	if (devm_add_action_or_reset(mdev->dev, mt7996_woe_clear_ref, dev))
		return;
	mutex_lock(&zte_woe_ref_lock);
	zte_woe_dev_ref = dev;
	mutex_unlock(&zte_woe_ref_lock);

	/* A multi-profile APK can be installed on other ZX279133 boards. */
	if (!zte_woe_en || !is_mt7990(mdev) ||
	    !(of_machine_is_compatible("zte,g100s-17n3") ||
	      of_machine_is_compatible("zte,g100p-17n3-256m")) ||
	    !zte_woe_available() ||
	    mtk_wed_device_active(&mdev->mmio.wed) ||
	    mtk_wed_device_active(&mdev->mmio.wed_hif2) ||
	    mt76_npu_device_active(mdev))
		return;
	if (!dev_is_pci(mdev->dev))
		return;

	ctx = devm_kzalloc(mdev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;

	ctx->pcpu_free = devm_alloc_percpu(mdev->dev, struct mt7996_zte_woe_free_batch);
	if (!ctx->pcpu_free)
		return;

	spin_lock_init(&ctx->rx_rate_lock);
	ctx->bar0_pa = pci_resource_start(to_pci_dev(mdev->dev), 0);
	if (!ctx->bar0_pa || upper_32_bits(ctx->bar0_pa))
		return;
	ctx->native_token_start = mdev->token_start;
	ctx->native_token_size = mdev->token_size;

	num_bands = ZTE_WOE_MAX_PORTS;   /* mt7996 双频 */
	for (i = 0; i < num_bands; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		b->parent = ctx;
		b->woe_id = i;
		spin_lock_init(&b->cpu_tx_lock);

		if (!woe_init_all(i, mt76_chip(mdev), 0U) ||
		    zte_woe_get_ring_info(i, &b->info) ||
		    b->info.enabled || b->info.is_zx279132 ||
		    !b->info.tx_dmad_ring_pa || upper_32_bits(b->info.tx_dmad_ring_pa) ||
		    !b->info.tx_ring_depth || !b->info.token_count ||
		    b->info.token_start < 1024 ||
		    b->info.token_start >= MT_TXFREE_INFO_MSDU_ID ||
		    b->info.token_count > MT_TXFREE_INFO_MSDU_ID - b->info.token_start)
			goto fail;

		b->token_start = b->info.token_start;
		b->token_end = b->token_start + b->info.token_count - 1;
		if (i && b->token_start <= ctx->bands[0].token_end)
			goto fail;
		if (zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)) {
			/* The backend publishes wifi_priv before requesting IRQs. */
			zte_woe_unregister_wifi_ops(i);
			goto fail;
		}
		b->configured = true;
	}

	/* Reserve host tokens before queue allocation. Neither engine may
	 * submit until both physical queues exist and have been validated.
	 */
	mdev->token_start = 0;
	mdev->token_size = 1024;
	mdev->woe = ctx;
	mdev->woe_ops = &mt7996_mt76_woe_ops;
	return;

fail:
	while (i)
		zte_woe_unregister_wifi_ops(--i);
	dev_warn(mdev->dev, "WOE port setup failed, using native TX\n");
}

/* Called with no active TX worker or RX pollers during reset/removal.
 * Probe rollback has no registered AP yet. Keep the callbacks allocated
 * until PCI detach in case a poll already loaded the context pointer.
 */
void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	unsigned int i;

	if (!ctx || ctx->ser_in_progress)
		return;
	WRITE_ONCE(ctx->ser_in_progress, true);
	WRITE_ONCE(ctx->active, false);

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (b->enabled && !woe_set_ser_mode(i, 1))
			b->reset_ready = true;
	}
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		unsigned int n;

		if (b->reset_ready) {
			for (n = 0; n < MT7996_ZTE_WOE_SER_READY_LOOPS; n++) {
				if (woe_get_ser_tx_ready(i))
					break;
				usleep_range(100, 150);
			}
			b->reset_ready = n < MT7996_ZTE_WOE_SER_READY_LOOPS;
		}
		if (b->enabled && !b->reset_ready)
			dev_warn(dev->mt76.dev, "WOE%u not idle, leaving port fenced\n", i);
		if (b->tx_q && woe_enable(i, 0U))
			b->reset_ready = false;
		WRITE_ONCE(b->enabled, false);
		if (b->configured)
			zte_woe_unregister_wifi_ops(i);
		b->configured = false;
	}
}

/* WFDMA must be stopped before retiring a live ring. A failed SER or
 * unconfirmed idle port must never be re-seeded or re-enabled.
 */
static void mt7996_woe_detach(struct mt7996_dev *dev, bool probe_rollback)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	unsigned int i;

	if (!ctx || WARN_ON_ONCE(!ctx->ser_in_progress))
		return;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->tx_q)
			continue;
		if (zte_woe_set_tx_wr_ptr_addr(i, 0))
			b->reset_ready = false;
		if (woe_set_phyaddr_of_wifi_tx_ring_rd(i, 0))
			b->reset_ready = false;
		if (b->reset_ready && !probe_rollback &&
		    (woe_ser_reset_tx(i) || woe_set_ser_mode(i, 0)))
			dev_warn(mdev->dev, "WOE%u TX reset failed\n", i);
		b->tx_q->flags &= ~MT_QFLAG_ZTE_WOE_TX;
		/* SER's native queue reset runs later in mt7996_dma_reset().
		 * Only an aborted probe needs the original descriptors now.
		 */
		if (probe_rollback)
			mt76_queue_reset(dev, b->tx_q, true);
	}
	if (ctx->red_relaxed)
		zte_woe_tm_red_relax(false);
	mdev->token_start = ctx->native_token_start;
	mdev->token_size = ctx->native_token_size;
	WRITE_ONCE(mdev->woe, NULL);
}

/* Called once, after band 1 registration but before ieee80211_register_hw.
 * Both data queues are unused here. Never reinterpret page_pool RX rings.
 */
void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
				  struct mt7996_phy *phy2)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q[2] = {
		dev->mphy.q_tx[MT_TXQ_BE],
		phy2 ? phy2->mt76->q_tx[MT_TXQ_BE] : NULL,
	};
	u32 cidx[2], didx[2];
	unsigned int i;

	if (!ctx || ctx->active)
		return;
	if (!q[0] || !q[1] || q[0] == q[1] || mdev->token_count)
		goto fail;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		phys_addr_t base;

		if (!q[i]->regs || !q[i]->desc || q[i]->queued || !q[i]->ndesc)
			goto fail;
		base = ctx->bar0_pa + ((u8 __iomem *)q[i]->regs -
				       (u8 __iomem *)mdev->mmio.regs);
		if (upper_32_bits(base + sizeof(struct mt76_queue_regs) - 1))
			goto fail;
		cidx[i] = base + offsetof(struct mt76_queue_regs, cpu_idx);
		didx[i] = base + offsetof(struct mt76_queue_regs, dma_idx);
	}
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		ctx->bands[i].tx_q = q[i];
		if (zte_woe_set_tx_wr_ptr_addr(i, cidx[i]) ||
		    woe_set_phyaddr_of_wifi_tx_ring_rd(i, didx[i]))
			goto fail;
	}
	WRITE_ONCE(ctx->active, true);
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (!mt7996_woe_op_tx_sync_idx(mdev, q[i]))
			goto fail;
		q[i]->flags |= MT_QFLAG_ZTE_WOE_TX;
	}
	if (!zte_woe_tm_red_relax(true))
		ctx->red_relaxed = true;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (woe_enable(i, 1U))
			goto fail;
		WRITE_ONCE(ctx->bands[i].enabled, true);
	}
	return;

fail:
	mt7996_zte_woe_ser_enter(dev);
	mt7996_woe_detach(dev, true);
	dev_warn(mdev->dev, "WOE queue setup failed, using native TX\n");
}

/* Serialized by PCI probe/remove. Keep the queue hooks and storage alive
 * through mt76_dma_cleanup(), including its final TX cleanup callbacks.
 */
void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	int i;

	mt7996_woe_clear_ref(dev);
	if (!ctx || ctx->ser_in_progress)
		return;

	if (mdev->tx_napi.dev) {
		int irq = to_pci_dev(mdev->dev)->irq;

		dev->recovery.hw_init_done = false;
		clear_bit(MT76_STATE_INITIALIZED, &dev->mphy.state);
		mt7996_irq_disable(dev, ~0U);
		/* Failed probe releases its IRQs in pci.c. Normal remove would
		 * otherwise leave devm IRQ handlers alive past mt76_free_device.
		 */
		if (probe_failed) {
			synchronize_irq(irq);
			if (dev->hif2)
				synchronize_irq(dev->hif2->irq);
		} else {
			devm_free_irq(mdev->dev, irq, dev);
			if (dev->hif2)
				devm_free_irq(mdev->dev, dev->hif2->irq, dev);
		}
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->dump_work);
		cancel_work_sync(&dev->reset_work);
		mt76_for_each_q_rx(mdev, i) {
			/* RRO queues can be allocated but not started on failure. */
			if (mdev->napi[i].dev)
				napi_disable(&mdev->napi[i]);
		}
		napi_disable(&mdev->tx_napi);
		/* A poll may re-arm the IRQ tasklet after napi_complete(). */
		synchronize_net();
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->wed_rro.work);
		mt76_worker_teardown(&mdev->tx_worker);
	}

	mt7996_zte_woe_ser_enter(dev);
}

void mt7996_zte_woe_exit(struct mt7996_dev *dev)
{
	if (!dev->mt76.woe)
		return;
	mt7996_woe_detach(dev, false);
	dev->mt76.woe_ops = NULL;
}

bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return false;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->configured)
			continue;
		if (token_id >= b->token_start && token_id <= b->token_end) {
			batch->tokens[i][batch->count[i]++] = token_id;
			if (batch->count[i] == MT7996_ZTE_WOE_BATCH_MAX)
				mt7996_woe_drain_free(b, batch, true);
			local_bh_enable();
			return true;
		}
	}

	if (token_id < (u16)dev->mt76.token_size) {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			if (ctx->bands[i].configured)
				batch->need_sync[i] = true;
		}
	}
	local_bh_enable();
	return false;
}

void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct ieee80211_sta *sta;
	unsigned long now, next;
	u16 idx;

	if (!dev || !wcid || !wcid->sta || wcid->sta_disabled || tid >= 6U)
		return;
	ctx = dev->mt76.woe;
	idx = wcid->idx;
	if (!ctx || !READ_ONCE(ctx->active) || idx >= MT7996_ZTE_WOE_WTBL_MAX)
		return;
	if (test_bit(tid, &wcid->ampdu_state))
		return;

	sta = wcid_to_sta(wcid);
	if (!sta || !sta->wme || sta->mlo ||
	    !(sta->deflink.ht_cap.ht_supported || sta->deflink.he_cap.has_he))
		return;

	now = jiffies;
	next = READ_ONCE(ctx->ba_start_next[idx]);
	if (next && time_before(now, next))
		return;

	WRITE_ONCE(ctx->ba_start_next[idx],
		   (now + MT7996_ZTE_WOE_BA_START_JIFFIES) ?: 1UL);
	rcu_read_lock();
	if (!test_and_set_bit(tid, &wcid->ampdu_state)) {
		if (ieee80211_start_tx_ba_session(sta, tid, 0))
			clear_bit(tid, &wcid->ampdu_state);
	}
	rcu_read_unlock();
}

bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 wcid)
{
	struct mt7996_zte_woe_ctx *ctx;
	unsigned long now, next;

	if (!dev)
		return true;
	ctx = dev->mt76.woe;
	if (!ctx || !READ_ONCE(ctx->active) || wcid >= MT7996_ZTE_WOE_WTBL_MAX)
		return true;

	now = jiffies;
	next = READ_ONCE(ctx->sta_poll_next[wcid]);
	if (!next || time_after_eq(now, next)) {
		WRITE_ONCE(ctx->sta_poll_next[wcid],
			   (now + MT7996_ZTE_WOE_STA_POLL_JIFFIES) ?: 1UL);
		return true;
	}
	return false;
}

bool mt7996_zte_woe_rx_rate_cached(struct mt7996_dev *dev, u16 wcid,
				   struct rate_info *rate, bool store)
{
	struct mt7996_zte_woe_ctx *ctx;
	unsigned long flags, now, exp;
	bool hit = false;

	if (!dev || !rate || wcid >= MT7996_ZTE_WOE_WTBL_MAX)
		return false;
	ctx = dev->mt76.woe;
	if (!ctx || !READ_ONCE(ctx->active))
		return false;

	now = jiffies;
	spin_lock_irqsave(&ctx->rx_rate_lock, flags);
	if (store) {
		ctx->rx_rate_cache[wcid] = *rate;
		WRITE_ONCE(ctx->rx_rate_next[wcid],
			   (now + MT7996_ZTE_WOE_RX_RATE_JIFFIES) ?: 1UL);
		hit = true;
	} else {
		exp = READ_ONCE(ctx->rx_rate_next[wcid]);
		if (exp && time_before(now, exp)) {
			*rate = ctx->rx_rate_cache[wcid];
			hit = true;
		}
	}
	spin_unlock_irqrestore(&ctx->rx_rate_lock, flags);
	return hit;
}

/* mac80211 VIF / STA / BA control-plane hooks */
static struct net_device *mt7996_woe_vif_ndev(struct ieee80211_vif *vif)
{
	struct wireless_dev *wdev;

	if (!vif)
		return NULL;
	wdev = ieee80211_vif_to_wdev(vif);
	return wdev ? wdev->netdev : NULL;
}

void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       u8 bss_idx, u8 band_idx,
			       const u8 *bssid, bool valid)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	vport = zte_wifi_vport_register(ndev, bss_idx, band_idx);
	if (dev->mt76.woe && vport >= 16)
		zte_wltbl_bssid_update((u8)vport, bssid ? bssid : vif->addr,
				       band_idx, valid);
}

void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif, u8 band_idx)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	if (dev->mt76.woe) {
		vport = zte_wifi_get_vport(ndev);
		if (vport >= 16)
			zte_wltbl_bssid_update((u8)vport, vif->addr, band_idx,
					       false);
	}
	zte_wifi_vport_unregister(ndev);
}

/* Called only from mac80211 sta_state, outside the mt76 mutex.
 * The NPU validates MAC, WCID and the vport captured on authorization.
 * A down transition cannot fail, so retain a failed withdrawal for retry.
 */
void mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	u16 wcid = link->wcid.idx;
	int ret, vport = link->woe_vport;

	if (valid) {
		struct net_device *ndev = mt7996_woe_vif_ndev(vif);

		if (!ndev || link->wcid.sta_disabled || !link->wcid.sta)
			return;
		vport = zte_wifi_get_vport(ndev);
		if (vport < 16 || vport > 47)
			return;
	} else if (!vport) {
		return;
	}

	ret = zte_wltbl_sta_update(wcid, vport, sta->addr, valid);
	if (!valid && ret == -ESTALE) {
		link->woe_vport = 0;
		return;
	}
	if (ret) {
		dev_warn_ratelimited(dev->mt76.dev,
				     "WLTBL WCID %u %s failed: %d\n", wcid,
				     valid ? "publish" : "withdraw", ret);
		return;
	}
	link->woe_vport = valid ? vport : 0;
	if (ctx && wcid < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(ctx->sta_poll_next[wcid], 0UL);
		WRITE_ONCE(ctx->rx_rate_next[wcid], 0UL);
		WRITE_ONCE(ctx->ba_start_next[wcid], 0UL);
	}
}

void mt7996_zte_woe_ba_start(struct mt7996_dev *dev,
			     struct ieee80211_vif *vif,
			     u16 wcid, u8 tid, u16 buf_size, u16 ssn)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev->mt76.woe || !ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_alloc_and_setup(wcid, (u8)vport, tid, buf_size,
					   ssn, 0xb1U);
}

void mt7996_zte_woe_ba_stop(struct mt7996_dev *dev,
			    struct ieee80211_vif *vif,
			    u16 wcid, u8 tid)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev->mt76.woe || !ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_delete(wcid, (u8)vport, tid);
}

void mt7996_zte_woe_ba_bar(struct mt7996_dev *dev,
			   struct mt7996_sta *msta,
			   u16 wcid, u8 tid, u16 ssn)
{
	struct ieee80211_vif *vif;
	struct net_device *ndev;
	int vport;

	if (!dev->mt76.woe || !msta || !msta->vif)
		return;
	vif = container_of((void *)msta->vif, struct ieee80211_vif, drv_priv);
	ndev = mt7996_woe_vif_ndev(vif);
	if (!ndev)
		return;
	vport = zte_wifi_get_vport(ndev);
	if (vport >= 16)
		zte_woe_ba_bar_ssn_update(wcid, (u8)vport, tid, ssn);
}
