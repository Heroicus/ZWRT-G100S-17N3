// SPDX-License-Identifier: GPL-2.0-only
/*
 * UX3326S backend for zte-fttrd.
 *
 * G100S-17N3 ships a 5744-byte bob_ux3326s.bin in the JFFS2 "parameter tags"
 * partition, not the 1344-byte bob_ux3326.bin understood by ux3326.c.  The
 * UX3326S also has a different register page layout and needs the 0x7B..0x7E
 * unlock sequence before its chip ID is visible.  This file ports the
 * verified calibration sequence from zte-pon-tools/src/ux3326s_fttr.c into
 * the daemon so zte-fttrd can initialise the BOSA and unlock the laser gate
 * without running zte-ponctl manually.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "zte_fttrd.h"

#define S_BLOB_SIZE		5744U
#define S_BLOB_CRC_LEN		5740U
#define S_ADDR			0x60U
#define S_REG_PASSWD0		0x7bU
#define S_REG_PAGE_SEL		0x7fU
#define S_REG_P80_LATCH		0x90U
#define S_REG_P80_CHIP_ID	0xc4U
#define S_REG_DDM		0x6dU
#define S_DDM_LEN		10U

#define S_OFF_LOWER_A2		0x0100U
#define S_LEN_LOWER_A2		108U
#define S_OFF_PAGE80		0x0200U
#define S_LEN_PAGE80		44U
#define S_OFF_PAGE81		0x0a00U
#define S_OFF_PAGE82		0x0b00U
#define S_OFF_PAGE83		0x0d00U
#define S_OFF_PAGE84		0x0c00U
#define S_OFF_PAGE85		0x0f00U
#define S_CNT_PAGE81		84U
#define S_CNT_PAGE82		84U
#define S_CNT_PAGE83		42U
#define S_CNT_PAGE84		42U
#define S_CNT_PAGE85		42U
#define S_LEN_PAGE81		105U
#define S_LEN_PAGE82		105U
#define S_LEN_PAGE83		53U
#define S_LEN_PAGE84		53U
#define S_LEN_PAGE85		32U

static const uint8_t s_unlock[4] = { 0x66, 0x99, 0x55, 0xaa };

static void s_sleep_ms(unsigned int ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000U,
		.tv_nsec = (long)(ms % 1000U) * 1000000L,
	};

	nanosleep(&ts, NULL);
}

/* Same zero-libm IEEE-754 conversion used by ux3326_raw01uw_to_dbm(). */
static double s_raw01uw_to_dbm(uint16_t raw)
{
	if (raw == 0U)
		return -40.0;

	int k = 31 - __builtin_clz((unsigned int)raw);
	double m = (double)raw / (double)(1U << k);
	double t = (m - 1.0) / (m + 1.0);
	double t2 = t * t;
	double ln_m = 2.0 * t * (1.0 + t2 * ((1.0 / 3.0) +
		      t2 * ((1.0 / 5.0) + t2 * (1.0 / 7.0))));

	return 10.0 * ((double)k * 0.3010299956639812 +
		       ln_m * 0.4342944819032518) - 40.0;
}

static uint32_t s_crc32_le(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;

	for (size_t i = 0; i < len; i++) {
		crc ^= buf[i];
		for (int b = 0; b < 8; b++)
			crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
	}
	return ~crc;
}

static size_t s_pack_10bit(const uint8_t *src, uint8_t *dst, size_t count)
{
	uint32_t acc = 0U;
	unsigned int bits = 0U;
	size_t out = 0U;

	for (size_t i = 0U; i < count; i++) {
		uint32_t v = (((uint32_t)src[2U * i] << 8) |
			      (uint32_t)src[2U * i + 1U]) & 0x3ffU;

		acc = (acc << 10) | v;
		bits += 10U;
		while (bits >= 8U) {
			bits -= 8U;
			dst[out++] = (uint8_t)((acc >> bits) & 0xffU);
			acc = (bits == 0U) ? 0U : (acc & ((1U << bits) - 1U));
		}
	}
	if (bits > 0U)
		dst[out++] = (uint8_t)((acc << (8U - bits)) & 0xffU);
	return out;
}

static size_t s_pack_6bit(const uint8_t *src, uint8_t *dst, size_t count)
{
	uint32_t acc = 0U;
	unsigned int bits = 0U;
	size_t out = 0U;

	for (size_t i = 0U; i < count; i++) {
		uint32_t v = (uint32_t)src[2U * i + 1U] & 0x3fU;

		acc = (acc << 6) | v;
		bits += 6U;
		while (bits >= 8U) {
			bits -= 8U;
			dst[out++] = (uint8_t)((acc >> bits) & 0xffU);
			acc = (bits == 0U) ? 0U : (acc & ((1U << bits) - 1U));
		}
	}
	if (bits > 0U)
		dst[out++] = (uint8_t)((acc << (8U - bits)) & 0xffU);
	return out;
}

static int s_i2c_read_reg(int fd, uint8_t reg, uint8_t *val)
{
	struct i2c_msg msgs[2] = {
		{ .addr = S_ADDR, .flags = 0, .len = 1, .buf = &reg },
		{ .addr = S_ADDR, .flags = I2C_M_RD, .len = 1, .buf = val },
	};
	struct i2c_rdwr_ioctl_data data = { .msgs = msgs, .nmsgs = 2 };

	return ioctl(fd, I2C_RDWR, &data) < 0 ? -errno : 0;
}

static int s_i2c_read_block(int fd, uint8_t reg, uint8_t *buf, size_t len)
{
	size_t off = 0U;

	/* ZX279133 I2C FIFO is 32 bytes; keep each transfer below it. */
	while (off < len) {
		uint8_t r = (uint8_t)(reg + off);
		size_t chunk = len - off;
		struct i2c_msg msgs[2];
		struct i2c_rdwr_ioctl_data data;

		if (chunk > 16U)
			chunk = 16U;
		msgs[0].addr = S_ADDR;
		msgs[0].flags = 0;
		msgs[0].len = 1;
		msgs[0].buf = &r;
		msgs[1].addr = S_ADDR;
		msgs[1].flags = I2C_M_RD;
		msgs[1].len = (uint16_t)chunk;
		msgs[1].buf = buf + off;
		data.msgs = msgs;
		data.nmsgs = 2U;
		if (ioctl(fd, I2C_RDWR, &data) < 0)
			return -errno;
		off += chunk;
	}
	return 0;
}

static int s_i2c_write_reg(int fd, uint8_t reg, uint8_t val, unsigned int ms)
{
	uint8_t frame[2] = { reg, val };
	struct i2c_msg msg = {
		.addr = S_ADDR, .flags = 0, .len = 2, .buf = frame,
	};
	struct i2c_rdwr_ioctl_data data = { .msgs = &msg, .nmsgs = 1 };

	if (ioctl(fd, I2C_RDWR, &data) < 0)
		return -errno;
	if (ms)
		s_sleep_ms(ms);
	return 0;
}

static int s_select_page(int fd, uint8_t page)
{
	return s_i2c_write_reg(fd, S_REG_PAGE_SEL, page, 5U);
}

static int s_write_seq(int fd, uint8_t start, const uint8_t *buf, size_t len)
{
	for (size_t i = 0U; i < len; i++) {
		int rc = s_i2c_write_reg(fd, (uint8_t)(start + i), buf[i], 1U);

		if (rc < 0)
			return rc;
	}
	return 0;
}

static bool s_blob_valid(const uint8_t *blob, uint32_t *crc_out)
{
	uint32_t stored = (uint32_t)blob[S_BLOB_CRC_LEN] |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 1U] << 8) |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 2U] << 16) |
			  ((uint32_t)blob[S_BLOB_CRC_LEN + 3U] << 24);

	if (s_crc32_le(blob, S_BLOB_CRC_LEN) != stored)
		return false;
	if (crc_out)
		*crc_out = stored;
	return true;
}

static int s_try_read_file(const char *path, uint8_t *blob)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = read(fd, blob, S_BLOB_SIZE);
	close(fd);
	if (n != (ssize_t)S_BLOB_SIZE || !s_blob_valid(blob, NULL))
		return -EINVAL;
	return 0;
}

static bool s_find_mtd(const char *want, char *dev, size_t dev_sz, int *idx_out)
{
	FILE *fp = fopen("/proc/mtd", "r");
	char line[256];

	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		char *colon = strchr(line, ':');
		char *q1 = colon ? strchr(colon, '"') : NULL;
		char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;

		if (!colon || strncmp(line, "mtd", 3) != 0 || !q2)
			continue;
		*q2 = '\0';
		*colon = '\0';
		if (strcasecmp(q1 + 1, want) == 0) {
			char *endp = NULL;
			long idx = strtol(line + 3, &endp, 10);

			if (endp && *endp == '\0' && idx >= 0 && idx <= 255) {
				snprintf(dev, dev_sz, "/dev/mtdblock%ld", idx);
				if (idx_out)
					*idx_out = (int)idx;
				fclose(fp);
				return true;
			}
		}
	}
	fclose(fp);
	return false;
}

static int s_load_blob(uint8_t *blob)
{
	static const char * const direct[] = {
		"/tmp/bob_ux3326s.bin",
		"/etc/zte/bob_ux3326s.bin",
		"/lib/firmware/zte/bob_ux3326s.bin",
		"/tagparam/bob_ux3326s.bin",
		"/tagparam/BOB_UX3326S.bin",
		"/tagparam/bob/bob_ux3326s.bin",
		NULL
	};
	static const char * const rel[] = {
		"bob_ux3326s.bin",
		"BOB_UX3326S.bin",
		"bob/bob_ux3326s.bin",
		"bob/BOB_UX3326S.bin",
		NULL
	};
	char blk[64], mnt[96];
	int idx = -1;

	for (int i = 0; direct[i]; i++) {
		if (s_try_read_file(direct[i], blob) == 0)
			return 0;
	}
	if (!s_find_mtd("parameter tags", blk, sizeof(blk), &idx)) {
		/* Try the common alternate MTD label too. */
		if (!s_find_mtd("parameter_tags", blk, sizeof(blk), &idx))
			return -ENOENT;
	}

	snprintf(mnt, sizeof(mnt), "/tmp/.zte-fttrd-s-%d", (int)getpid());
	if (mkdir(mnt, 0700) != 0 && errno != EEXIST)
		return -errno;
	/* /dev/mtdblockN may not exist until requested by a userspace mount. */
	struct stat st;
	if (stat(blk, &st) != 0) {
		char raw[32];
		snprintf(raw, sizeof(raw), "/dev/mtd%d", idx);
		if (mknod(blk, S_IFBLK | 0600, makedev(31, (unsigned int)idx)) != 0 &&
		    errno != EEXIST) {
			rmdir(mnt);
			return -errno;
		}
		(void)raw;
	}
	if (mount(blk, mnt, "jffs2", MS_RDONLY, NULL) != 0) {
		char src[96];
		snprintf(src, sizeof(src), "mtd:parameter tags");
		if (mount(src, mnt, "jffs2", MS_RDONLY, NULL) != 0) {
			(void)rmdir(mnt);
			return -errno;
		}
	}
	for (int i = 0; rel[i]; i++) {
		char fp[256];

		snprintf(fp, sizeof(fp), "%s/%s", mnt, rel[i]);
		if (s_try_read_file(fp, blob) == 0) {
			(void)umount(mnt);
			(void)rmdir(mnt);
			return 0;
		}
	}
	(void)umount(mnt);
	(void)rmdir(mnt);
	return -ENOENT;
}

static int s_program_blob(struct fttr_ctx *ctx, int fd, const uint8_t *blob)
{
	uint8_t p81[S_LEN_PAGE81], p82[S_LEN_PAGE82], p83[S_LEN_PAGE83];
	uint8_t p84[S_LEN_PAGE84], p85[S_LEN_PAGE85];
	uint8_t reg90;
	int rc;

	if (s_pack_10bit(blob + S_OFF_PAGE81, p81, S_CNT_PAGE81) != sizeof(p81) ||
	    s_pack_10bit(blob + S_OFF_PAGE82, p82, S_CNT_PAGE82) != sizeof(p82) ||
	    s_pack_10bit(blob + S_OFF_PAGE83, p83, S_CNT_PAGE83) != sizeof(p83) ||
	    s_pack_10bit(blob + S_OFF_PAGE84, p84, S_CNT_PAGE84) != sizeof(p84) ||
	    s_pack_6bit(blob + S_OFF_PAGE85, p85, S_CNT_PAGE85) != sizeof(p85))
		return -EINVAL;

	/* Never upload LUTs while the 1490nm laser can still be on. */
	if (zx201_olt_set_laser(ctx, false) < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s laser-off guard failed\n");
		return -EIO;
	}

	rc = s_select_page(fd, 0x81U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, p81, sizeof(p81));
	if (rc == 0)
		rc = s_select_page(fd, 0x82U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, p82, sizeof(p82));
	if (rc == 0)
		rc = s_select_page(fd, 0x83U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, p83, sizeof(p83));
	if (rc == 0)
		rc = s_select_page(fd, 0x84U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, p84, sizeof(p84));
	if (rc == 0)
		rc = s_select_page(fd, 0x85U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, p85, sizeof(p85));
	if (rc == 0)
		rc = s_select_page(fd, 0x80U);
	if (rc == 0)
		rc = s_write_seq(fd, 0x80U, blob + S_OFF_PAGE80, S_LEN_PAGE80);
	if (rc == 0)
		rc = s_write_seq(fd, 0x00U, blob + S_OFF_LOWER_A2,
				 S_LEN_LOWER_A2);
	if (rc < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s LUT upload failed (%d)\n", rc);
		return rc;
	}

	if (s_select_page(fd, 0x80U) < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s latch page select failed\n");
		return -EIO;
	}
	if (s_i2c_read_reg(fd, S_REG_P80_LATCH, &reg90) < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s latch read failed\n");
		return -EIO;
	}
	if (s_i2c_write_reg(fd, S_REG_P80_LATCH, (uint8_t)(reg90 | 0x08U), 5U) < 0 ||
	    s_i2c_write_reg(fd, S_REG_P80_LATCH, (uint8_t)(reg90 & 0xf7U), 5U) < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s latch write failed\n");
		return -EIO;
	}
	return 0;
}

static void s_sample_ddm(struct fttr_ctx *ctx)
{
	struct ux3326_ctx *b = &ctx->bosa;
	uint8_t raw[S_DDM_LEN];
	uint16_t vcc_raw, bias_raw, tx_raw, rx_raw;
	int16_t temp_raw;

	if (b->i2c_fd < 0)
		return;
	if (s_i2c_read_block(b->i2c_fd, S_REG_DDM, raw, sizeof(raw)) < 0)
		return;
	temp_raw = (int16_t)(((uint16_t)raw[0] << 8) | raw[1]);
	vcc_raw = (uint16_t)(((uint16_t)raw[2] << 8) | raw[3]);
	bias_raw = (uint16_t)(((uint16_t)raw[4] << 8) | raw[5]);
	tx_raw = (uint16_t)(((uint16_t)raw[6] << 8) | raw[7]);
	rx_raw = (uint16_t)(((uint16_t)raw[8] << 8) | raw[9]);

	b->temp_c = (double)temp_raw / 256.0;
	b->vcc_v = (double)vcc_raw * 0.0001;
	b->bias_ma = (double)bias_raw / 500.0;
	b->tx_power_dbm = s_raw01uw_to_dbm(tx_raw);
	(void)rx_raw;
}

void ux3326s_poll_ddm(struct fttr_ctx *ctx)
{
	s_sample_ddm(ctx);
}

/*
 * Return 1 when the UX3326S backend handled init, 0 when no 5744-byte stock
 * blob was found (fall back to the existing UX3326 path), <0 on a hard error
 * after the UX3326S blob/chip was identified.
 */
int ux3326s_try_init(struct fttr_ctx *ctx)
{
	struct ux3326_ctx *b = &ctx->bosa;
	uint8_t blob[S_BLOB_SIZE];
	uint8_t chip[7];
	uint32_t crc = 0U;
	char dev[32];
	int fd, rc;

	if (b->i2c_bus < 0)
		return 0;
	if (s_load_blob(blob) != 0) {
		fprintf(stderr, "zte-fttrd: ux3326s stock 5744B blob not found\n");
		return 0;
	}
	s_blob_valid(blob, &crc);
	fprintf(stderr, "zte-fttrd: ux3326s blob loaded, crc32=0x%08x\n", crc);

	/*
	 * UX3326S RST_N is ZX279201 GPIO6 (active low).  The MFD driver clears
	 * this bit on cold boot, so release it before the first I2C write just
	 * like the legacy UX3326 path does.
	 */
	if (ctx->periph_fd >= 0) {
		uint32_t gpio = 0;

		if (zx201_reg_read(ctx, ZX201_REG_GPIO_OUT, &gpio) == 0 &&
		    !(gpio & ZX201_UX3326_RST_N_BIT)) {
			(void)zx201_reg_write(ctx, ZX201_REG_GPIO_OUT,
					     ZX201_UX3326_RST_N_BIT);
			s_sleep_ms(5U);
		}
	}

	snprintf(dev, sizeof(dev), "/dev/i2c-%d", b->i2c_bus);
	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "zte-fttrd: ux3326s open %s failed: %s\n",
			dev, strerror(errno));
		return -errno;
	}

	for (size_t i = 0U; i < sizeof(s_unlock); i++) {
		if (s_i2c_write_reg(fd, (uint8_t)(S_REG_PASSWD0 + i),
				    s_unlock[i], 1U) < 0) {
			fprintf(stderr,
				"zte-fttrd: ux3326s unlock write %u failed: %s\n",
				(unsigned int)i, strerror(errno));
			close(fd);
			return -EIO;
		}
	}
	if (s_select_page(fd, 0x80U) < 0 ||
	    s_i2c_read_block(fd, S_REG_P80_CHIP_ID, chip, sizeof(chip)) < 0 ||
	    memcmp(chip, "UX3326S", sizeof(chip)) != 0) {
		fprintf(stderr, "zte-fttrd: ux3326s chip probe mismatch\n");
		close(fd);
		return 0;	/* not an S part: let the legacy path try */
	}

	rc = s_program_blob(ctx, fd, blob);
	if (rc < 0) {
		close(fd);
		return rc;
	}
	b->i2c_fd = fd;
	b->is_ux3326s = true;
	b->cal_loaded = true;
	b->calibrated = true;
	b->cal_crc32 = crc;
	b->last_lut_idx = -1;
	b->tx_power_dbm = -40.0;
	s_sample_ddm(ctx);
	fprintf(stderr,
		"zte-fttrd: ux3326s calibrated from 5744B stock blob on %s (crc32=0x%08x)\n",
		dev, b->cal_crc32);
	return 1;
}
