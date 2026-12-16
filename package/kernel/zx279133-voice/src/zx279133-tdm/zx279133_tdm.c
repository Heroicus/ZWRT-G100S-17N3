// SPDX-License-Identifier: GPL-2.0-only
/* ZX279133 TDM1 internal digital loopback. No SSP, SLIC, GPIO or mux writes. */
#include <linux/capability.h>
#include <linux/clk.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/reset.h>
#include <linux/seq_file.h>
#include <linux/slab.h>

#include "zx279133_tdm.h"

#if !defined(CONFIG_RESET_CONTROLLER) || !defined(CONFIG_COMMON_CLK)
#error "ZX279133 TDM needs a real reset controller and the common clock framework"
#endif

struct zx_tdm {
	struct zx_engine engine;
	struct mutex lock; /* serializes threaded IRQ, sysfs, debug and teardown */
	void __iomem *base;
	struct reset_control *rst;
	struct clk_bulk_data clks[2];
	int nclks;
	bool reset_held, closing;
	dma_addr_t dma;
	struct miscdevice misc;
	struct dentry *debug;
};

static u32 zx_mmio_read(void *ctx, u32 off)
{
	struct zx_tdm *t = ctx;

	return readl(t->base + off);
}

static void zx_mmio_write(void *ctx, u32 off, u32 value)
{
	struct zx_tdm *t = ctx;

	writel(value, t->base + off);
}

static int zx_hw_reset(void *ctx)
{
	struct zx_tdm *t = ctx;
	int ret;

	ret = reset_control_assert(t->rst);
	if (ret)
		return ret;
	t->reset_held = true;
	usleep_range(50, 100);
	ret = reset_control_deassert(t->rst);
	if (!ret)
		t->reset_held = false;
	return ret;
}

static irqreturn_t zx_irq_thread(int irq, void *data)
{
	struct zx_tdm *t = data;
	int ret;

	mutex_lock(&t->lock);
	ret = t->closing ? 0 : zx_irq(&t->engine);
	mutex_unlock(&t->lock);
	if (ret < 0)
		dev_err_ratelimited(t->misc.parent, "loopback stopped: %d\n", ret);
	return ret ? IRQ_HANDLED : IRQ_NONE;
}

static const char * const zx_laws[] = { "alaw", "ulaw", "s16_le" };

static ssize_t selftest_show(struct device *dev, struct device_attribute *attr,
			     char *buf)
{
	struct zx_tdm *t = dev_get_drvdata(dev);
	struct zx_engine *e = &t->engine;
	ssize_t n;

	mutex_lock(&t->lock);
	n = sysfs_emit(buf, "%s\n", e->unsafe_dma || t->reset_held ? "locked" :
		       e->running ? zx_laws[e->law] : "stopped");
	mutex_unlock(&t->lock);
	return n;
}

static ssize_t selftest_store(struct device *dev, struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct zx_tdm *t = dev_get_drvdata(dev);
	int ret, law;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	law = sysfs_match_string(zx_laws, buf);
	mutex_lock(&t->lock);
	if (t->closing || t->reset_held || t->engine.unsafe_dma)
		ret = -EIO;
	else if (sysfs_streq(buf, "stop"))
		ret = zx_stop(&t->engine);
	else if (law >= 0)
		ret = zx_start(&t->engine, law);
	else
		ret = -EINVAL;
	mutex_unlock(&t->lock);
	if (ret)
		return ret;
	return count;
}
static DEVICE_ATTR_RW(selftest);

/* Snapshot on open: a descriptor kept past hot-unbind holds only a string. */
static int zx_snapshot_open(struct inode *inode, struct file *file)
{
	struct zx_tdm *t = container_of(file->private_data, struct zx_tdm, misc);
	struct zx_engine *e = &t->engine;
	char *s;

	mutex_lock(&t->lock);
	s = kasprintf(GFP_KERNEL,
		      "running=%u locked=%u law=%s rate=%u frames=%u lanes=%u "
		      "irqs=%llu tx=%llu rx=%llu faults=%llu recoveries=%u "
		      "last_status=%#x errors_seen=%#x mismatch=%llu "
		      "pad_errors=%llu last_errno=%d\n",
		      (unsigned int)e->running, (unsigned int)(t->reset_held || e->unsafe_dma),
		      zx_laws[e->law],
		      ZX_RATE, ZX_FRAMES, ZX_LANES, e->irqs, e->done[ZX_TX],
		      e->done[ZX_RX], e->faults, e->recoveries, e->last_status,
		      e->errors_seen, e->mismatch, e->pad_errors, e->last_error);
	mutex_unlock(&t->lock);
	if (!s)
		return -ENOMEM;
	file->private_data = s;
	return nonseekable_open(inode, file);
}

static ssize_t zx_snapshot_read(struct file *file, char __user *buf,
				size_t len, loff_t *pos)
{
	const char *s = file->private_data;

	return simple_read_from_buffer(buf, len, pos, s, strlen(s));
}

static int zx_snapshot_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static const struct file_operations zx_snapshot_fops = {
	.owner = THIS_MODULE,
	.open = zx_snapshot_open,
	.read = zx_snapshot_read,
	.release = zx_snapshot_release,
};

static int zx_registers_show(struct seq_file *s, void *unused)
{
	struct zx_tdm *t = s->private;
	unsigned int i;

	mutex_lock(&t->lock);
	if (t->closing || t->reset_held || t->engine.unsafe_dma) {
		mutex_unlock(&t->lock);
		return -EIO;
	}
	for (i = 0; i < ZX_REG_COUNT; i++)
		seq_printf(s, "%02x %-16s %08x\n", zx_regs[i].offset,
			   zx_regs[i].name, zx_read(&t->engine, zx_regs[i].offset));
	mutex_unlock(&t->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(zx_registers);

static void zx_disable_clocks(void *data)
{
	struct zx_tdm *t = data;

	clk_bulk_disable_unprepare(t->nclks, t->clks);
}

static int zx_clocks(struct device *dev, struct zx_tdm *t)
{
	const char *mode;
	unsigned long rate;
	int ret;

	ret = device_property_read_string(dev, "zte,loopback-mode", &mode);
	if (ret)
		return ret;
	t->clks[0].id = "tdmclk";
	t->nclks = 1;
	if (!strcmp(mode, "isi")) {
		t->engine.isi = true;
		t->clks[t->nclks++].id = "isiclk";
	} else if (!strcmp(mode, "zsi")) {
		t->clks[t->nclks++].id = "zsiclk";
	} else if (strcmp(mode, "pcm")) {
		return -EINVAL;
	}
	ret = devm_clk_bulk_get(dev, t->nclks, t->clks);
	if (ret)
		return ret;
	rate = t->engine.isi ? 1023437 : 2046875;
	ret = clk_set_rate(t->clks[0].clk, rate);
	if (ret)
		return ret;
	if (t->engine.isi) {
		ret = clk_set_rate(t->clks[1].clk, 12281250);
		if (ret)
			return ret;
	}
	ret = clk_bulk_prepare_enable(t->nclks, t->clks);
	if (ret)
		return ret;
	ret = devm_add_action_or_reset(dev, zx_disable_clocks, t);
	if (ret)
		return ret;
	dev_info(dev, "internal %s: tdmclk requested=%lu actual=%lu Hz\n",
		 mode, rate, clk_get_rate(t->clks[0].clk));
	if (t->nclks > 1)
		dev_info(dev, "%s actual=%lu Hz\n", t->clks[1].id,
			 clk_get_rate(t->clks[1].clk));
	return 0;
}

/* Runs after IRQ release and before clock teardown, including probe unwind. */
static void zx_release_hw(void *data)
{
	struct zx_tdm *t = data;
	struct zx_engine *e = &t->engine;
	struct device *dev = t->misc.parent;

	if (!t->reset_held && !e->unsafe_dma && !zx_stop(e) &&
	    reset_control_assert(t->rst))
		dev_err(dev, "failed to reassert exclusive TDM reset\n");
	if (e->unsafe_dma) {
		dev_crit(dev, "DMA did not stop; quarantining allocation until power cycle\n");
		return;
	}
	if (e->area)
		dma_free_coherent(dev, e->bytes, e->area, t->dma);
}

static int zx_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct resource *res;
	struct zx_tdm *t;
	struct zx_engine *e;
	u32 isolated, version;
	int irq, ret;

	/* Deliberately absent from the shipping snippets. The board integrator
	 * attests physical SLIC inhibition, exclusive reset and isolated pins.
	 */
	if (device_property_count_u32(dev, "zte,digital-isolation-verified") != 1 ||
	    device_property_read_u32(dev, "zte,digital-isolation-verified", &isolated) ||
	    isolated != 1)
		return dev_err_probe(dev, -EPERM, "digital isolation not verified\n");
	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res || res->start != 0x14f08000 || resource_size(res) < ZX_MMIO_SIZE)
		return -EINVAL;
	irq = platform_get_irq(pdev, 0);
	if (irq < 0)
		return irq;
	t = devm_kzalloc(dev, sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	mutex_init(&t->lock);
	t->misc.parent = dev;
	t->misc.minor = MISC_DYNAMIC_MINOR;
	t->misc.name = "zx279133-tdm";
	t->misc.mode = 0400;
	t->misc.fops = &zx_snapshot_fops;
	platform_set_drvdata(pdev, t);
	e = &t->engine;
	e->io = (struct zx_io) {
		.read = zx_mmio_read, .write = zx_mmio_write,
		.reset = zx_hw_reset, .ctx = t,
	};
	t->base = devm_ioremap_resource(dev, res);
	if (IS_ERR(t->base))
		return PTR_ERR(t->base);
	t->rst = devm_reset_control_get_exclusive(dev, "tdm");
	if (IS_ERR(t->rst))
		return dev_err_probe(dev, PTR_ERR(t->rst), "exclusive TDM reset\n");
	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;
	ret = zx_clocks(dev, t);
	if (ret)
		return dev_err_probe(dev, ret, "loopback mode/clocks\n");
	ret = reset_control_deassert(t->rst);
	if (ret)
		return ret;
	ret = devm_add_action_or_reset(dev, zx_release_hw, t);
	if (ret)
		return ret;
	ret = zx_stop(e);
	if (ret)
		return ret;
	version = zx_read(e, ZX_VERSION);
	e->bytes = ZX_DMA_BYTES;
	e->area = dma_alloc_coherent(dev, e->bytes, &t->dma, GFP_KERNEL);
	if (!e->area)
		return -ENOMEM;
	e->bus = t->dma;
	if (!zx_dma_valid(e->bus, e->bytes))
		return -ERANGE;
	ret = devm_request_threaded_irq(dev, irq, NULL, zx_irq_thread,
					IRQF_ONESHOT, dev_name(dev), t);
	if (ret)
		return ret;
	ret = misc_register(&t->misc);
	if (ret)
		return ret;
	ret = device_create_file(dev, &dev_attr_selftest);
	if (ret) {
		misc_deregister(&t->misc);
		return ret;
	}
	t->debug = debugfs_create_dir(t->misc.name, NULL);
	if (!IS_ERR_OR_NULL(t->debug))
		debugfs_create_file("registers", 0400, t->debug, t, &zx_registers_fops);
	dev_info(dev, "TDM version %#x, internal loopback only\n", version);
	return 0;
}

static void zx_shutdown(struct platform_device *pdev)
{
	struct zx_tdm *t = platform_get_drvdata(pdev);

	mutex_lock(&t->lock);
	t->closing = true;
	if (!t->reset_held && !t->engine.unsafe_dma && zx_stop(&t->engine))
		dev_crit(&pdev->dev, "TDM DMA failed to quiesce\n");
	mutex_unlock(&t->lock);
}

static void zx_remove(struct platform_device *pdev)
{
	struct zx_tdm *t = platform_get_drvdata(pdev);

	device_remove_file(&pdev->dev, &dev_attr_selftest);
	debugfs_remove_recursive(t->debug);
	misc_deregister(&t->misc);
	zx_shutdown(pdev);
}

static const struct of_device_id zx_match[] = {
	{ .compatible = "zte,zx279133-tdm" },
	{}
};
MODULE_DEVICE_TABLE(of, zx_match);

static struct platform_driver zx_driver = {
	.driver = {
		.name = "zx279133-tdm",
		.of_match_table = zx_match,
	},
	.probe = zx_probe,
	.remove = zx_remove,
	.shutdown = zx_shutdown,
};
module_platform_driver(zx_driver);

MODULE_DESCRIPTION("ZX279133 isolated four-lane TDM1 digital loopback");
MODULE_LICENSE("GPL");
