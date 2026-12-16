/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZX279133_FXS_ID_H
#define ZX279133_FXS_ID_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#endif

/* A later bench driver requires a separate, reviewed build. */
#if defined(CONFIG_ZX279133_FXS_ENERGIZE) || defined(CONFIG_ZX279133_FXS_ENERGIZE_MODULE)
#error "Stage 0 cannot be built with an energized SLIC path"
#endif

static inline int zx_fxs_authorize_boost(bool bench_verified, bool runtime_request)
{
	if (!bench_verified || !runtime_request)
		return -EPERM;
	/* Neither DT nor an operator request can add missing power hardware support. */
	return -EOPNOTSUPP;
}

enum zx_fxs_family {
	ZX_FXS_UNKNOWN,
	ZX_FXS_SI3219X,
	ZX_FXS_SI3226X,
	ZX_FXS_LE9642,
};

/* Dossier §§3.2–3.3: mode 0 is a fallback, not positive bus evidence. */
static inline unsigned int zx_fxs_id_length(unsigned int mode)
{
	switch (mode) {
	case 1: /* PCM/SPI */
	case 3: /* ISI */
		return 1;
	case 2: /* MPI */
	case 4: /* ZSI */
		return 2;
	default:
		return 0;
	}
}

static inline enum zx_fxs_family
zx_fxs_identify(unsigned int mode, const unsigned char *id, unsigned int len)
{
	if (!id || !len || len != zx_fxs_id_length(mode))
		return ZX_FXS_UNKNOWN;
	if (len == 2) /* MPI returns RCN followed by PCN. */
		return id[1] == 0x75 ? ZX_FXS_LE9642 : ZX_FXS_UNKNOWN;

	switch (id[0] & 0xfc) {
	case 0xa8:
	case 0xb8:
		return ZX_FXS_SI3219X;
	case 0xc0:
		return ZX_FXS_SI3226X;
	default:
		return ZX_FXS_UNKNOWN;
	}
}

/*
 * The future, independently qualified transport owns routing and framing.
 * This typed callback may return only ID bytes (count or negative errno);
 * there is no arbitrary-register or write API. No live backend is bound.
 */
typedef int (*zx_fxs_id_reader)(void *ctx, unsigned char command,
			       unsigned char *data, unsigned int length);

static inline int zx_fxs_probe_id(unsigned int mode, bool inhibited,
				  zx_fxs_id_reader reader, void *ctx,
				  enum zx_fxs_family *family)
{
	unsigned int len = zx_fxs_id_length(mode);
	unsigned char sample[2][2] = { { 0 } };
	unsigned int i;
	int ret;

	if (!family)
		return -EINVAL;
	*family = ZX_FXS_UNKNOWN;
	if (!inhibited)
		return -EPERM;
	if (!len || !reader)
		return -EINVAL;
	for (i = 0; i < 2; i++) {
		ret = reader(ctx, len == 1 ? 0x00 : 0x73, sample[i], len);
		if (ret < 0)
			return ret;
		if ((unsigned int)ret != len)
			return -EIO;
	}
	if (sample[0][0] != sample[1][0] || sample[0][1] != sample[1][1])
		return -EIO;
	*family = zx_fxs_identify(mode, sample[0], len);
	return *family == ZX_FXS_UNKNOWN ? -ENODEV : 0;
}
#endif
