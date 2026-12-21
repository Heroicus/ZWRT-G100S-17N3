/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RPC_WAN_PROC_DEV
#define RPC_WAN_PROC_DEV "/proc/net/dev"
#endif
#ifndef RPC_WAN_PROC_ROUTE
#define RPC_WAN_PROC_ROUTE "/proc/net/route"
#endif
#ifndef RPC_WAN_SYS_NET
#define RPC_WAN_SYS_NET "/sys/class/net"
#endif

/* Authoritative PON registration verdict for the home status pill. */
static bool rpc_pon_is_online(bool has_shm, const struct zte_pon_shm *snap)
{
	if (!has_shm || snap == NULL || snap->drv_present == 0U)
		return false;
	if (snap->onu_state_num == 5 || snap->service_ready != 0U)
		return true;
	return strncmp(snap->onu_state_str, "O5", 2) == 0 ||
	       strncmp(snap->onu_state_str, "o5", 2) == 0 ||
	       strcmp(snap->onu_state_str, "EPON_LINK_UP") == 0;
}

static bool rpc_netdev_is_up_at(const char *net_root, const char *ifname)
{
	char path[192];
	char buf[32];

	if (!net_root || !ifname || ifname[0] == '\0')
		return false;
	if (snprintf(path, sizeof(path), "%s/%.32s/operstate", net_root, ifname) >= (int)sizeof(path))
		return false;
	if (rpc_read_line(path, buf, sizeof(buf))) {
		if (strcmp(buf, "up") == 0)
			return true;
		if (strcmp(buf, "down") == 0 ||
		    strcmp(buf, "lowerlayerdown") == 0 ||
		    strcmp(buf, "notpresent") == 0)
			return false;
	}
	if (snprintf(path, sizeof(path), "%s/%.32s/carrier", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_i32(path, -1) == 1)
		return true;
	if (snprintf(path, sizeof(path), "%s/%.32s/flags", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_line(path, buf, sizeof(buf))) {
		unsigned long fl = strtoul(buf, NULL, 0);

		/* IFF_UP (0x1) | IFF_RUNNING (0x40) */
		return (fl & 0x41UL) == 0x41UL;
	}
	return false;
}

static bool rpc_netdev_is_up(const char *ifname)
{
	return rpc_netdev_is_up_at(RPC_WAN_SYS_NET, ifname);
}

/*
 * Wi-Fi radio state discovery.
 *
 * MT7993 single-wiphy builds expose either one Wi-Fi 7 MLD netdev (e.g.
 * zte-mld0, covering both bands) or per-band VAPs (phy0.0-ap0 / phy0.1-ap0).
 * Never assume fixed interface names: walk /sys/class/net, identify wireless
 * netdevs through sysfs (phy80211 / wireless / uevent DEVTYPE=wlan, with a
 * name fallback) and combine operstate, carrier and IFF_UP flags.
 */
#define RPC_WIFI_BAND_24	0x01U
#define RPC_WIFI_BAND_5		0x02U
#define RPC_WIFI_BAND_BOTH	(RPC_WIFI_BAND_24 | RPC_WIFI_BAND_5)

/* Match MLD/MLO device names such as zte-mld0, mld0 or phy0-mld0. */
static bool rpc_wifi_name_is_mld(const char *ifname)
{
	static const char *const tags[] = { "mld", "mlo" };
	size_t n;

	if (!ifname || ifname[0] == '\0')
		return false;
	n = strlen(ifname);
	for (size_t t = 0U; t < sizeof(tags) / sizeof(tags[0]); t++) {
		size_t tl = strlen(tags[t]);

		for (size_t i = 0U; i + tl < n; i++) {
			if ((i == 0U || !isalnum((unsigned char)ifname[i - 1U])) &&
			    strncmp(ifname + i, tags[t], tl) == 0 &&
			    isdigit((unsigned char)ifname[i + tl]))
				return true;
		}
	}
	return false;
}

/*
 * Map a wireless netdev name to its band mask.
 *   - MLD/MLO netdevs span both radios on this platform.
 *   - Single-band MT7993 VAPs follow phy<N>.<band>-ap<M> / -sta<M>, where
 *     band 0 is 2.4 GHz and band 1 is 5 GHz (matches zwrt-wifid naming).
 * Returns 0 when the name carries no usable band hint.
 */
static unsigned int rpc_wifi_ifname_bands(const char *ifname)
{
	const char *p;
	char *endp = NULL;
	unsigned long idx;

	if (!ifname || ifname[0] == '\0')
		return 0U;
	if (rpc_wifi_name_is_mld(ifname))
		return RPC_WIFI_BAND_BOTH;
	if (strncmp(ifname, "phy", 3) != 0 || !isdigit((unsigned char)ifname[3]))
		return 0U;
	p = ifname + 3;
	while (isdigit((unsigned char)*p))
		p++;
	if (*p != '.')
		return 0U;
	p++;
	if (!isdigit((unsigned char)*p))
		return 0U;
	idx = strtoul(p, &endp, 10);
	if (!endp || *endp != '-')
		return 0U;
	if (idx == 0UL)
		return RPC_WIFI_BAND_24;
	if (idx == 1UL)
		return RPC_WIFI_BAND_5;
	return 0U;
}

static bool rpc_wifi_netdev_is_wireless(const char *net_root, const char *ifname)
{
	char path[192];
	struct stat sb;
	char uevent[256];

	if (!net_root || !ifname || ifname[0] == '\0')
		return false;
	if (snprintf(path, sizeof(path), "%s/%.63s/phy80211", net_root, ifname) < (int)sizeof(path) &&
	    stat(path, &sb) == 0)
		return true;
	if (snprintf(path, sizeof(path), "%s/%.63s/wireless", net_root, ifname) < (int)sizeof(path) &&
	    stat(path, &sb) == 0)
		return true;
	if (rpc_wifi_name_is_mld(ifname) ||
	    strncmp(ifname, "wlan", 4) == 0 ||
	    strncmp(ifname, "wl", 2) == 0 ||
	    strncmp(ifname, "phy", 3) == 0 ||
	    strncmp(ifname, "rax", 3) == 0 ||
	    strncmp(ifname, "ra", 2) == 0 ||
	    strncmp(ifname, "ath", 3) == 0)
		return true;
	/* Any other driver-assigned name still carries DEVTYPE=wlan in uevent. */
	if (snprintf(path, sizeof(path), "%s/%.63s/uevent", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_file_raw(path, uevent, sizeof(uevent)) > 0) {
		char *p = strstr(uevent, "DEVTYPE=wlan");

		if (p) {
			char c = p[12];

			if (c == '\0' || c == '\n' || c == '\r')
				return true;
		}
	}
	return false;
}

static bool rpc_wifi_netdev_is_up(const char *net_root, const char *ifname)
{
	char path[192];
	char buf[32];

	if (snprintf(path, sizeof(path), "%s/%.63s/operstate", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_line(path, buf, sizeof(buf))) {
		if (strcmp(buf, "up") == 0)
			return true;
		if (strcmp(buf, "down") == 0 ||
		    strcmp(buf, "lowerlayerdown") == 0 ||
		    strcmp(buf, "notpresent") == 0)
			return false;
	}
	if (snprintf(path, sizeof(path), "%s/%.63s/carrier", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_i32(path, -1) == 1)
		return true;
	if (snprintf(path, sizeof(path), "%s/%.63s/flags", net_root, ifname) < (int)sizeof(path) &&
	    rpc_read_line(path, buf, sizeof(buf))) {
		unsigned long fl = strtoul(buf, NULL, 0);

		/*
		 * IFF_UP: interface administratively up. A Wi-Fi AP may be
		 * started without carrier yet, so IFF_RUNNING is not required.
		 */
		return (fl & 0x1UL) != 0UL;
	}
	return false;
}

static unsigned int rpc_wifi_scan_up(const char *net_root)
{
	DIR *dir;
	struct dirent *ent;
	unsigned int bands = 0U;
	bool unknown_band_up = false;

	if (!net_root)
		return 0U;
	dir = opendir(net_root);
	if (!dir)
		return 0U;
	while ((ent = readdir(dir)) != NULL) {
		unsigned int dev_bands;

		if (ent->d_name[0] == '\0' ||
		    strcmp(ent->d_name, ".") == 0 ||
		    strcmp(ent->d_name, "..") == 0)
			continue;
		if (!rpc_wifi_netdev_is_wireless(net_root, ent->d_name))
			continue;
		if (!rpc_wifi_netdev_is_up(net_root, ent->d_name))
			continue;
		dev_bands = rpc_wifi_ifname_bands(ent->d_name);
		if (dev_bands != 0U)
			bands |= dev_bands;
		else
			unknown_band_up = true;
	}
	closedir(dir);

	/*
	 * A single-band wireless interface whose name carries no band hint:
	 * report Wi-Fi as up rather than claiming both radios are off. Only
	 * used when no band-classified interface is up.
	 */
	if (unknown_band_up && bands == 0U)
		bands = RPC_WIFI_BAND_BOTH;
	return bands;
}

static void rpc_read_wifi(struct rpc_wifi_info *wifi)
{
	unsigned int bands;

	memset(wifi, 0, sizeof(*wifi));

	if (rpc_read_file_raw("/sys/kernel/debug/zx279133_wifi",
			      g_home_scratch, sizeof(g_home_scratch)) > 0) {
		char *nl = strchr(g_home_scratch, '\n');
		char *p = g_home_scratch;

		if (nl)
			*nl = '\0';
		while (*p != '\0') {
			char *tok;

			while (*p != '\0' && isspace((unsigned char)*p))
				p++;
			if (*p == '\0')
				break;
			tok = p;
			while (*p != '\0' && !isspace((unsigned char)*p))
				p++;
			if (*p != '\0')
				*p++ = '\0';

			if (strncmp(tok, "woe_enabled=", 12) == 0) {
				wifi->woe_enabled = (tok[12] == '1');
			} else if (strncmp(tok, "mode=", 5) == 0) {
				rpc_copy_str(wifi->mode, sizeof(wifi->mode), tok + 5);
			} else if (strncmp(tok, "stas=", 5) == 0) {
				wifi->stas = (uint32_t)strtoul(tok + 5, NULL, 10);
			}
		}
	}

	bands = rpc_wifi_scan_up("/sys/class/net");
	wifi->ap5_up = (bands & RPC_WIFI_BAND_5) != 0U;
	wifi->ap24_up = (bands & RPC_WIFI_BAND_24) != 0U;
}

static bool rpc_read_autorate_rtt(double *out_rtt_ms)
{
	struct stat sb;
	time_t now_wall;
	char buf[512];
	char *p;
	bool seen_running = false;
	bool running = true;
	bool got_rtt = false;
	double rtt = 0.0;

	if (stat("/var/run/sqm-npu-autorate.state", &sb) != 0)
		return false;
	now_wall = time(NULL);
	if (now_wall == (time_t)-1)
		return false;
	if (now_wall > sb.st_mtime + 30 || sb.st_mtime > now_wall + 5)
		return false;
	if (rpc_read_file_raw("/var/run/sqm-npu-autorate.state", buf, sizeof(buf)) <= 0)
		return false;

	p = buf;
	while (*p != '\0') {
		char *tok;
		char *eq;

		while (*p != '\0' && isspace((unsigned char)*p))
			p++;
		if (*p == '\0')
			break;
		tok = p;
		while (*p != '\0' && !isspace((unsigned char)*p))
			p++;
		if (*p != '\0')
			*p++ = '\0';
		eq = strchr(tok, '=');
		if (!eq)
			continue;
		*eq++ = '\0';
		if (strcmp(tok, "running") == 0) {
			seen_running = true;
			running = (atoi(eq) != 0);
		} else if (strcmp(tok, "rtt_ms") == 0) {
			char *endp = NULL;
			double v;

			errno = 0;
			v = strtod(eq, &endp);
			if (errno == 0 && endp != eq && *endp == '\0' &&
			    v > 0.0 && v < 60000.0) {
				rtt = v;
				got_rtt = true;
			}
		}
	}

	if ((seen_running && !running) || !got_rtt)
		return false;
	*out_rtt_ms = (double)((uint64_t)(rtt * 10.0 + 0.5)) / 10.0;
	return true;
}

#define RPC_WAN_MAX_CANDIDATES	24U

struct rpc_wan_candidate {
	char     name[32];
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint32_t route_metric;
	uint32_t dial_idx;
	uint8_t  kind;		/* 0 = lower layer, 1 = pppoe-wan, 2 = mdial, 3 = pppoe-mdial */
	uint8_t  legacy_rank;
	bool     up;
	bool     has_default;
};

static struct rpc_wan_candidate g_wan_cands[RPC_WAN_MAX_CANDIDATES];

/* Mark candidates that hold an IPv4 default route in /proc/net/route. */
static void rpc_wan_mark_default_routes(char *buf, size_t count)
{
	char *p = buf;

	while (p && *p != '\0') {
		char *eol = strchr(p, '\n');
		char *line = p;
		char iface[32], dest[16], mask[16], flags_s[16];
		unsigned long dest_v, mask_v, flags_v, metric_v;
		size_t i;

		if (eol) {
			*eol = '\0';
			p = eol + 1;
		} else {
			p += strlen(p);
		}
		if (sscanf(line, "%31s %15s %*s %15s %*s %*s %lu %15s",
			   iface, dest, flags_s, &metric_v, mask) != 5)
			continue;
		if (strcmp(iface, "Iface") == 0)
			continue;
		dest_v = strtoul(dest, NULL, 16);
		mask_v = strtoul(mask, NULL, 16);
		flags_v = strtoul(flags_s, NULL, 16);
		/* IPv4 default route: destination 0.0.0.0/0 and RTF_UP. */
		if (dest_v != 0UL || mask_v != 0UL || (flags_v & 0x1UL) == 0UL)
			continue;
		for (i = 0U; i < count; i++) {
			struct rpc_wan_candidate *c = &g_wan_cands[i];

			if (strcmp(c->name, iface) != 0)
				continue;
			if (!c->has_default || metric_v < (unsigned long)c->route_metric) {
				c->has_default = true;
				c->route_metric = metric_v > 0xffffffffUL ?
						  0xffffffffU : (uint32_t)metric_v;
			}
			break;
		}
	}
}

/*
 * Primary-exit ordering:
 *   - Logical WAN devices (PPPoE/L3) always beat lower layers (pon/eth0).
 *   - Among logical WAN devices: up beats down, default-route carrier beats
 *     non-default, lower route metric beats higher, then newer mdial kind
 *     (pppoe-mdial > mdial > pppoe-wan) and lower dial index break ties.
 *   - Lower layers keep the legacy pon.* > pon > eth0 ranking.
 */
static bool rpc_wan_candidate_better(const struct rpc_wan_candidate *a,
				     const struct rpc_wan_candidate *b)
{
	if (a->kind == 0U && b->kind == 0U)
		return a->legacy_rank > b->legacy_rank;
	if (a->kind != 0U && b->kind != 0U) {
		if (a->up != b->up)
			return a->up;
		if (a->has_default != b->has_default)
			return a->has_default;
		if (a->has_default && a->route_metric != b->route_metric)
			return a->route_metric < b->route_metric;
		if (a->kind != b->kind)
			return a->kind > b->kind;
		if (a->dial_idx != b->dial_idx)
			return a->dial_idx < b->dial_idx;
	}
	return strcmp(a->name, b->name) < 0;
}

static uint64_t rpc_bytes_to_bps(uint64_t bytes, uint64_t dt_ms)
{
	if (dt_ms == 0ULL || bytes == 0ULL)
		return 0ULL;
	if (bytes <= UINT64_MAX / 8000ULL)
		return (bytes * 8000ULL + dt_ms / 2ULL) / dt_ms;
	return (bytes / dt_ms) * 8000ULL + ((bytes % dt_ms) * 8000ULL) / dt_ms;
}

static uint64_t rpc_interp_u64(uint64_t v0, uint64_t v1,
			       uint64_t num, uint64_t den)
{
	uint64_t dv;

	if (den == 0ULL || num == 0ULL || v1 <= v0)
		return v0;
	if (num >= den)
		return v1;
	dv = v1 - v0;
	if (dv <= UINT64_MAX / num)
		return v0 + (dv * num + den / 2ULL) / den;
	return v0 + (dv / den) * num + ((dv % den) * num) / den;
}

static uint64_t rpc_median3_u64(uint64_t a, uint64_t b, uint64_t c)
{
	if (a > b) {
		uint64_t t = a;
		a = b;
		b = t;
	}
	if (b > c) {
		uint64_t t = b;
		b = c;
		c = t;
	}
	if (a > b) {
		uint64_t t = a;
		a = b;
		b = t;
	}
	return b;
}

static void rpc_wan_rate_reset(struct rpc_wan_rate_state *st,
			       const char *ifname,
			       uint64_t rx_bytes, uint64_t tx_bytes,
			       uint64_t now_ms,
			       uint64_t seed_rx_bps, uint64_t seed_tx_bps)
{
	memset(st, 0, sizeof(*st));
	rpc_copy_str(st->ifname, sizeof(st->ifname), ifname);
	st->hist[0].ts_ms = now_ms;
	st->hist[0].rx_bytes = rx_bytes;
	st->hist[0].tx_bytes = tx_bytes;
	st->count = 1U;
	st->rx_bps = seed_rx_bps;
	st->tx_bps = seed_tx_bps;
	st->valid = true;
}

/*
 * Sliding-window interpolated integrator with 3-sample median filtering.
 * Using W = 6000 ms (exact LCM of 1s/2s/3s hardware writeback and poll cadences)
 * plus >=1000 ms dedup eliminates staircase aliasing spikes and zero-troughs
 * under both 1 Hz and 3 Hz NPU/DSA batch counters as well as multi-tab jitter.
 */
static void rpc_wan_rate_sample(struct rpc_wan_rate_state *st,
				const char *ifname,
				uint64_t rx_bytes, uint64_t tx_bytes,
				uint64_t now_ms,
				uint64_t seed_rx_bps, uint64_t seed_tx_bps,
				uint64_t *out_rx_bps, uint64_t *out_tx_bps)
{
	const struct rpc_wan_sample *last;
	uint64_t target, w_rx = 0ULL, w_tx = 0ULL;
	bool full_win = false;

	if (!st->valid || st->count == 0U || strcmp(st->ifname, ifname) != 0) {
		rpc_wan_rate_reset(st, ifname, rx_bytes, tx_bytes, now_ms,
				   seed_rx_bps, seed_tx_bps);
		*out_rx_bps = st->rx_bps;
		*out_tx_bps = st->tx_bps;
		return;
	}

	last = &st->hist[st->count - 1U];
	if (now_ms < last->ts_ms ||
	    (now_ms - last->ts_ms) > RPC_WAN_RATE_STALE_MS ||
	    rx_bytes < last->rx_bytes ||
	    tx_bytes < last->tx_bytes) {
		rpc_wan_rate_reset(st, ifname, rx_bytes, tx_bytes, now_ms, 0ULL, 0ULL);
		*out_rx_bps = 0ULL;
		*out_tx_bps = 0ULL;
		return;
	}

	if ((now_ms - last->ts_ms) < RPC_WAN_RATE_MIN_DT_MS) {
		*out_rx_bps = st->rx_bps;
		*out_tx_bps = st->tx_bps;
		return;
	}

	if (st->count >= RPC_WAN_RATE_HIST_CAP) {
		memmove(&st->hist[0], &st->hist[1],
			(RPC_WAN_RATE_HIST_CAP - 1U) * sizeof(st->hist[0]));
		st->count = RPC_WAN_RATE_HIST_CAP - 1U;
	}
	st->hist[st->count].ts_ms = now_ms;
	st->hist[st->count].rx_bytes = rx_bytes;
	st->hist[st->count].tx_bytes = tx_bytes;
	st->count++;

	/* Prune entries older than 20s while retaining a left bracket <= now_ms - W */
	while (st->count > 2U &&
	       (now_ms - st->hist[1].ts_ms) >= RPC_WAN_RATE_WIN_MS &&
	       (now_ms - st->hist[0].ts_ms) > RPC_WAN_RATE_PRUNE_MS) {
		memmove(&st->hist[0], &st->hist[1],
			(st->count - 1U) * sizeof(st->hist[0]));
		st->count--;
	}

	target = (now_ms > RPC_WAN_RATE_WIN_MS) ? (now_ms - RPC_WAN_RATE_WIN_MS) : 0ULL;
	if (st->hist[0].ts_ms >= target) {
		uint64_t dt_ms = now_ms - st->hist[0].ts_ms;
		uint64_t drx = rx_bytes - st->hist[0].rx_bytes;
		uint64_t dtx = tx_bytes - st->hist[0].tx_bytes;

		w_rx = rpc_bytes_to_bps(drx, dt_ms);
		w_tx = rpc_bytes_to_bps(dtx, dt_ms);
	} else {
		full_win = true;
		for (uint32_t j = st->count - 1U; j > 0U; j--) {
			const struct rpc_wan_sample *s0 = &st->hist[j - 1U];
			const struct rpc_wan_sample *s1 = &st->hist[j];

			if (s0->ts_ms <= target) {
				uint64_t span = s1->ts_ms - s0->ts_ms;
				uint64_t off = target - s0->ts_ms;
				uint64_t rx_a = rpc_interp_u64(s0->rx_bytes, s1->rx_bytes, off, span);
				uint64_t tx_a = rpc_interp_u64(s0->tx_bytes, s1->tx_bytes, off, span);
				uint64_t drx = (rx_bytes >= rx_a) ? (rx_bytes - rx_a) : 0ULL;
				uint64_t dtx = (tx_bytes >= tx_a) ? (tx_bytes - tx_a) : 0ULL;

				w_rx = rpc_bytes_to_bps(drx, RPC_WAN_RATE_WIN_MS);
				w_tx = rpc_bytes_to_bps(dtx, RPC_WAN_RATE_WIN_MS);
				break;
			}
		}
	}

	if (st->w_count == 0U || (now_ms - st->w_last_ms) >= RPC_WAN_RATE_MED_STEP_MS) {
		if (st->w_count < 3U) {
			st->w_rx_bps[st->w_count] = w_rx;
			st->w_tx_bps[st->w_count] = w_tx;
			st->w_count++;
		} else {
			st->w_rx_bps[0] = st->w_rx_bps[1];
			st->w_rx_bps[1] = st->w_rx_bps[2];
			st->w_rx_bps[2] = w_rx;
			st->w_tx_bps[0] = st->w_tx_bps[1];
			st->w_tx_bps[1] = st->w_tx_bps[2];
			st->w_tx_bps[2] = w_tx;
		}
		st->w_last_ms = now_ms;
	} else {
		st->w_rx_bps[st->w_count - 1U] = w_rx;
		st->w_tx_bps[st->w_count - 1U] = w_tx;
	}

	if (full_win && w_rx == 0ULL) {
		st->rx_bps = 0ULL;
	} else if (st->w_count == 1U) {
		st->rx_bps = st->w_rx_bps[0];
	} else if (st->w_count == 2U) {
		st->rx_bps = st->w_rx_bps[0] / 2ULL + st->w_rx_bps[1] / 2ULL;
	} else {
		st->rx_bps = rpc_median3_u64(st->w_rx_bps[0], st->w_rx_bps[1], st->w_rx_bps[2]);
	}

	if (full_win && w_tx == 0ULL) {
		st->tx_bps = 0ULL;
	} else if (st->w_count == 1U) {
		st->tx_bps = st->w_tx_bps[0];
	} else if (st->w_count == 2U) {
		st->tx_bps = st->w_tx_bps[0] / 2ULL + st->w_tx_bps[1] / 2ULL;
	} else {
		st->tx_bps = rpc_median3_u64(st->w_tx_bps[0], st->w_tx_bps[1], st->w_tx_bps[2]);
	}

	*out_rx_bps = st->rx_bps;
	*out_tx_bps = st->tx_bps;
}

static void rpc_read_wan(const struct zte_pon_shm *snap, bool has_shm,
			 uint64_t now_ms, struct rpc_wan_info *wan)
{
	size_t cand_count = 0U;
	int best = -1;
	bool has_logical = false;
	char *p;

	memset(wan, 0, sizeof(*wan));

	if (rpc_read_file_raw(RPC_WAN_PROC_DEV, g_home_scratch, sizeof(g_home_scratch)) > 0) {
		p = g_home_scratch;
		while (*p != '\0') {
			char *eol = strchr(p, '\n');
			char *line = p;
			char *colon;
			char *name;
			size_t nlen;
			struct rpc_wan_candidate *c;
			uint8_t kind;
			uint8_t legacy_rank = 0U;
			uint32_t dial_idx = 0U;
			unsigned long long rx_b = 0ULL, tx_b = 0ULL;

			if (eol) {
				*eol = '\0';
				p = eol + 1;
			} else {
				p += strlen(p);
			}
			colon = strchr(line, ':');
			if (!colon)
				continue;
			*colon = '\0';
			name = line;
			while (*name != '\0' && isspace((unsigned char)*name))
				name++;
			nlen = strlen(name);
			while (nlen > 0U && isspace((unsigned char)name[nlen - 1U]))
				name[--nlen] = '\0';
			if (nlen == 0U || cand_count >= RPC_WAN_MAX_CANDIDATES)
				continue;

			if (strcmp(name, "pppoe-wan") == 0) {
				kind = 1U;
			} else if (strncmp(name, "pppoe-mdial", 11) == 0 &&
				   isdigit((unsigned char)name[11])) {
				char *endp = NULL;

				dial_idx = (uint32_t)strtoul(name + 11, &endp, 10);
				if (!endp || *endp != '\0')
					continue;
				kind = 3U;
			} else if (strncmp(name, "mdial", 5) == 0 &&
				   isdigit((unsigned char)name[5])) {
				char *endp = NULL;

				dial_idx = (uint32_t)strtoul(name + 5, &endp, 10);
				if (!endp || *endp != '\0')
					continue;
				kind = 2U;
			} else if (strncmp(name, "pon.", 4) == 0 && name[4] != '\0') {
				kind = 0U;
			} else if (strcmp(name, "pon") == 0) {
				kind = 0U;
			} else if (strcmp(name, "eth0") == 0) {
				kind = 0U;
			} else {
				continue;
			}

			if (sscanf(colon + 1,
				   "%llu %*u %*u %*u %*u %*u %*u %*u %llu",
				   &rx_b, &tx_b) != 2)
				continue;

			c = &g_wan_cands[cand_count];
			memset(c, 0, sizeof(*c));
			rpc_copy_str(c->name, sizeof(c->name), name);
			c->kind = kind;
			c->dial_idx = dial_idx;
			c->rx_bytes = (uint64_t)rx_b;
			c->tx_bytes = (uint64_t)tx_b;
			c->up = rpc_netdev_is_up(name);
			if (kind == 0U) {
				if (strncmp(name, "pon.", 4) == 0)
					legacy_rank = c->up ? 6U : 2U;
				else if (strcmp(name, "pon") == 0)
					legacy_rank = c->up ? 5U : 1U;
				else
					legacy_rank = c->up ? 4U : 0U;
				c->legacy_rank = legacy_rank;
			} else {
				has_logical = true;
			}
			cand_count++;
		}
	}

	if (cand_count > 0U &&
	    rpc_read_file_raw(RPC_WAN_PROC_ROUTE, g_home_scratch, sizeof(g_home_scratch)) > 0)
		rpc_wan_mark_default_routes(g_home_scratch, cand_count);

	for (size_t i = 0U; i < cand_count; i++) {
		if (has_logical && g_wan_cands[i].kind == 0U)
			continue;
		if (best < 0 ||
		    rpc_wan_candidate_better(&g_wan_cands[i], &g_wan_cands[best]))
			best = (int)i;
	}

	if (best >= 0) {
		const struct rpc_wan_candidate *c = &g_wan_cands[best];

		rpc_copy_str(wan->ifname, sizeof(wan->ifname), c->name);
		wan->up = c->up;
		wan->has_default = c->has_default;
		wan->rx_bytes = c->rx_bytes;
		wan->tx_bytes = c->tx_bytes;
	}

	if (wan->ifname[0] != '\0') {
		uint64_t seed_rx = 0ULL, seed_tx = 0ULL;

		if (has_shm && snap->ports[0].present &&
		    strcmp(wan->ifname, snap->ports[0].name) == 0) {
			seed_rx = snap->ports[0].rx_bps;
			seed_tx = snap->ports[0].tx_bps;
		}
		rpc_wan_rate_sample(&g_wan_prev, wan->ifname,
				    wan->rx_bytes, wan->tx_bytes, now_ms,
				    seed_rx, seed_tx,
				    &wan->rx_bps, &wan->tx_bps);
	}

	wan->has_rtt = rpc_read_autorate_rtt(&wan->rtt_ms);
}
