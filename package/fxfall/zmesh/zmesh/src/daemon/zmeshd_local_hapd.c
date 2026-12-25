/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmeshd_local_hapd.c — Zero-libubus Native AF_UNIX hostapd Control Adapter
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmeshd_local_hapd.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define ZMESH_NOINLINE __attribute__((noinline))
#else
#define ZMESH_NOINLINE
#endif

#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif

void zmesh_ssid_to_hex(const char *ssid, char *hex_out, size_t hex_cap)
{
	static const char lut[] = "0123456789abcdef";
	size_t i, n;

	if (!hex_out || hex_cap == 0U)
		return;
	hex_out[0] = '\0';
	if (!ssid)
		return;
	n = strnlen(ssid, 32U);
	if (n * 2U + 1U > hex_cap)
		n = (hex_cap - 1U) / 2U;
	for (i = 0U; i < n; ++i) {
		uint8_t b = (uint8_t)ssid[i];
		hex_out[i * 2U]      = lut[(b >> 4) & 0x0FU];
		hex_out[i * 2U + 1U] = lut[b & 0x0FU];
	}
	hex_out[n * 2U] = '\0';
}

static bool has_link_suffix(const char *name, size_t *prefix_len_out)
{
	const char *p, *last = NULL;
	size_t len, i;

	if (!name || !name[0])
		return false;
	len = strlen(name);
	p = name;
	while ((p = strstr(p, "_link")) != NULL) {
		last = p;
		p += 5;
	}
	if (!last || last == name)
		return false;
	i = (size_t)(last - name) + 5U;
	if (i >= len)
		return false;
	for (; i < len; ++i) {
		if (!isdigit((unsigned char)name[i]))
			return false;
	}
	if (prefix_len_out)
		*prefix_len_out = (size_t)(last - name);
	return true;
}

static void derive_netdev_ifname(const char *sock_name, char *ifname_out, size_t cap)
{
	size_t pfx = 0U;

	if (!ifname_out || cap == 0U)
		return;
	ifname_out[0] = '\0';
	if (!sock_name || !sock_name[0])
		return;
	if (has_link_suffix(sock_name, &pfx) && pfx > 0U) {
		if (pfx >= cap)
			pfx = cap - 1U;
		memcpy(ifname_out, sock_name, pfx);
		ifname_out[pfx] = '\0';
		return;
	}
	(void)snprintf(ifname_out, cap, "%.*s", (int)(cap - 1U), sock_name);
}

static void reset_vap_slot(struct zmeshd_local_hapd *lh, size_t slot)
{
	struct zmeshd_hapd_vap *v;
	struct zmesh_radio_ir *r;

	if (!lh || slot >= ZMESHD_LOCAL_MAX_VAPS)
		return;
	v = &lh->vaps[slot];
	r = &lh->radios[slot];
	memset(v, 0, sizeof(*v));
	v->cmd_fd = -1;
	v->ev_fd  = -1;
	memset(r, 0, sizeof(*r));
	r->mld_link_id = -1;
}

static void close_vap_slot(struct zmeshd_hapd_vap *v)
{
	if (!v)
		return;
	if (v->ev_fd >= 0) {
		if (v->attached)
			(void)send(v->ev_fd, "DETACH", 6U, 0);
		(void)close(v->ev_fd);
		v->ev_fd = -1;
	}
	if (v->cmd_fd >= 0) {
		(void)close(v->cmd_fd);
		v->cmd_fd = -1;
	}
	if (v->cmd_sock_path[0]) {
		(void)unlink(v->cmd_sock_path);
		v->cmd_sock_path[0] = '\0';
	}
	if (v->ev_sock_path[0]) {
		(void)unlink(v->ev_sock_path);
		v->ev_sock_path[0] = '\0';
	}
	v->active = false;
	v->attached = false;
	v->is_twin = false;
	v->ifname[0] = '\0';
	v->sock_name[0] = '\0';
	v->pushed_count = 0U;
	v->last_nr_hash = 0U;
}

void zmeshd_local_hapd_init(struct zmeshd_local_hapd *lh,
			    const char *ctrl_dir,
			    const char *client_dir)
{
	size_t i;

	if (!lh)
		return;
	memset(lh, 0, sizeof(*lh));
	(void)snprintf(lh->ctrl_dir, sizeof(lh->ctrl_dir), "%s",
		       (ctrl_dir && ctrl_dir[0]) ? ctrl_dir : "/var/run/hostapd");
	(void)snprintf(lh->client_dir, sizeof(lh->client_dir), "%s",
		       (client_dir && client_dir[0]) ? client_dir : "/var/run/zmesh");
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		lh->vaps[i].cmd_fd = -1;
		lh->vaps[i].ev_fd  = -1;
		lh->radios[i].mld_link_id = -1;
	}
}

void zmeshd_local_hapd_close(struct zmeshd_local_hapd *lh)
{
	size_t i;

	if (!lh)
		return;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		close_vap_slot(&lh->vaps[i]);
		lh->radios[i].present = false;
		memset(lh->radios[i].mld_addr, 0, sizeof(lh->radios[i].mld_addr));
		lh->radios[i].mld_link_id = -1;
	}
	lh->radio_count = 0U;
	lh->client_count = 0U;
	lh->suppressed_count = 0U;
	memset(lh->suppressed_aliases, 0, sizeof(lh->suppressed_aliases));
}

static bool is_alias_suppressed(const struct zmeshd_local_hapd *lh, const char *sock_name)
{
	uint8_t i;

	if (!lh || !sock_name || !sock_name[0])
		return false;
	for (i = 0U; i < lh->suppressed_count; ++i) {
		if (strcmp(lh->suppressed_aliases[i].sock_name, sock_name) == 0)
			return true;
	}
	return false;
}

static void suppress_alias(struct zmeshd_local_hapd *lh, const char *sock_name,
			   const uint8_t bssid[6])
{
	struct zmeshd_suppressed_alias *s;
	char path[160];
	struct stat st_buf;
	int n;

	if (!lh || !sock_name || !sock_name[0] ||
	    strlen(sock_name) >= ZMESHD_LOCAL_SOCK_NAME ||
	    is_alias_suppressed(lh, sock_name))
		return;
	if (lh->suppressed_count >= ZMESHD_LOCAL_MAX_VAPS)
		return;
	n = snprintf(path, sizeof(path), "%s/%s", lh->ctrl_dir, sock_name);
	if (n <= 0 || (size_t)n >= sizeof(path) ||
	    stat(path, &st_buf) != 0 || !S_ISSOCK(st_buf.st_mode))
		return;
	s = &lh->suppressed_aliases[lh->suppressed_count++];
	memset(s, 0, sizeof(*s));
	(void)snprintf(s->sock_name, sizeof(s->sock_name), "%s", sock_name);
	s->dev = st_buf.st_dev;
	s->ino = st_buf.st_ino;
	s->mtime_sec = st_buf.st_mtime;
	if (bssid)
		memcpy(s->canonical_bssid, bssid, 6U);
}

static void clear_suppressed_for_bssid(struct zmeshd_local_hapd *lh,
				       const uint8_t bssid[6])
{
	uint8_t i = 0U;

	if (!lh || !bssid || zmesh_mac_is_zero(bssid))
		return;
	while (i < lh->suppressed_count) {
		if (memcmp(lh->suppressed_aliases[i].canonical_bssid, bssid, 6U) == 0) {
			if (i + 1U < lh->suppressed_count) {
				memmove(&lh->suppressed_aliases[i],
					&lh->suppressed_aliases[i + 1U],
					(size_t)(lh->suppressed_count - i - 1U) *
					sizeof(lh->suppressed_aliases[0]));
			}
			lh->suppressed_count--;
		} else {
			i++;
		}
	}
}

static bool has_active_winner_for_bssid(const struct zmeshd_local_hapd *lh,
					const uint8_t bssid[6])
{
	size_t k;

	if (!bssid || zmesh_mac_is_zero(bssid))
		return false;
	for (k = 0U; k < ZMESHD_LOCAL_MAX_VAPS; ++k) {
		if (lh->vaps[k].active && !lh->vaps[k].is_twin &&
		    lh->vaps[k].ev_fd >= 0 &&
		    lh->radios[k].present && lh->radios[k].bssid_verified &&
		    memcmp(lh->radios[k].bssid, bssid, 6U) == 0)
			return true;
	}
	return false;
}

static void prune_missing_suppressed_aliases(struct zmeshd_local_hapd *lh)
{
	uint8_t i = 0U;
	char path[160];
	struct stat st_buf;

	if (!lh)
		return;
	while (i < lh->suppressed_count) {
		const struct zmeshd_suppressed_alias *s = &lh->suppressed_aliases[i];
		int n = snprintf(path, sizeof(path), "%s/%s", lh->ctrl_dir, s->sock_name);
		bool valid = (n > 0 && (size_t)n < sizeof(path) &&
			      stat(path, &st_buf) == 0 && S_ISSOCK(st_buf.st_mode) &&
			      st_buf.st_dev == s->dev &&
			      st_buf.st_ino == s->ino &&
			      st_buf.st_mtime == s->mtime_sec &&
			      has_active_winner_for_bssid(lh, s->canonical_bssid));
		if (!valid) {
			if (i + 1U < lh->suppressed_count) {
				memmove(&lh->suppressed_aliases[i],
					&lh->suppressed_aliases[i + 1U],
					(size_t)(lh->suppressed_count - i - 1U) *
					sizeof(lh->suppressed_aliases[0]));
			}
			lh->suppressed_count--;
		} else {
			i++;
		}
	}
}

static void close_vap_slot_disconnected(struct zmeshd_local_hapd *lh,
					struct zmeshd_hapd_vap *v)
{
	uint8_t prev_bssid[6] = { 0, 0, 0, 0, 0, 0 };
	size_t slot;

	if (!lh || !v)
		return;
	slot = (size_t)(v - lh->vaps);
	close_vap_slot(v);
	if (slot < ZMESHD_LOCAL_MAX_VAPS) {
		memcpy(prev_bssid, lh->radios[slot].bssid, 6U);
		reset_vap_slot(lh, slot);
	}
	clear_suppressed_for_bssid(lh, prev_bssid);
	lh->reconnects++;
}

bool zmeshd_local_hapd_same_mld_bssid(const struct zmeshd_local_hapd *lh,
				      const uint8_t bssid_a[6],
				      const uint8_t bssid_b[6])
{
	size_t i;
	const struct zmesh_radio_ir *ra = NULL, *rb = NULL;

	if (!lh || !bssid_a || !bssid_b ||
	    zmesh_mac_is_zero(bssid_a) || zmesh_mac_is_zero(bssid_b) ||
	    memcmp(bssid_a, bssid_b, 6U) == 0)
		return false;

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		const struct zmesh_radio_ir *r = &lh->radios[i];
		if (!lh->vaps[i].active || !r->present || !r->bssid_verified)
			continue;
		if (memcmp(r->bssid, bssid_a, 6U) == 0)
			ra = r;
		else if (memcmp(r->bssid, bssid_b, 6U) == 0)
			rb = r;
	}
	if (!ra || !rb)
		return false;
	if (zmesh_mac_is_zero(ra->mld_addr) ||
	    !zmesh_is_verified_unicast_bssid(ra->mld_addr))
		return false;
	return memcmp(ra->mld_addr, rb->mld_addr, 6U) == 0;
}

static void set_nonblock_cloexec(int fd)
{
	int fl;

	if (fd < 0)
		return;
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		(void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	fl = fcntl(fd, F_GETFD, 0);
	if (fl >= 0)
		(void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

int zmeshd_local_hapd_inject_twin_vap(struct zmeshd_local_hapd *lh,
				      const char *ifname,
				      int cmd_fd, int ev_fd,
				      const char *opt_cmd_sock_path,
				      const char *opt_ev_sock_path)
{
	size_t i, slot = ZMESHD_LOCAL_MAX_VAPS;
	struct zmeshd_hapd_vap *v;

	if (!lh || !ifname || !ifname[0] || cmd_fd < 0)
		return -1;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (lh->vaps[i].active && strcmp(lh->vaps[i].sock_name, ifname) == 0) {
			close_vap_slot(&lh->vaps[i]);
			slot = i;
			break;
		}
		if (!lh->vaps[i].active && slot == ZMESHD_LOCAL_MAX_VAPS)
			slot = i;
	}
	if (slot >= ZMESHD_LOCAL_MAX_VAPS)
		return -1;

	reset_vap_slot(lh, slot);
	v = &lh->vaps[slot];
	v->active = true;
	v->is_twin = true;
	(void)snprintf(v->sock_name, sizeof(v->sock_name), "%.*s",
		       (int)(sizeof(v->sock_name) - 1U), ifname);
	derive_netdev_ifname(ifname, v->ifname, sizeof(v->ifname));
	v->cmd_fd = cmd_fd;
	v->ev_fd  = ev_fd;
	set_nonblock_cloexec(cmd_fd);
	if (ev_fd >= 0)
		set_nonblock_cloexec(ev_fd);
	if (opt_cmd_sock_path && opt_cmd_sock_path[0])
		(void)snprintf(v->cmd_sock_path, sizeof(v->cmd_sock_path), "%.107s",
			       opt_cmd_sock_path);
	if (opt_ev_sock_path && opt_ev_sock_path[0])
		(void)snprintf(v->ev_sock_path, sizeof(v->ev_sock_path), "%.107s",
			       opt_ev_sock_path);
	if (slot + 1U > lh->radio_count)
		lh->radio_count = (uint8_t)(slot + 1U);
	return (int)slot;
}

static bool is_valid_hapd_ap_name(const char *name)
{
	if (!name || !name[0] || name[0] == '.')
		return false;
	if (strcmp(name, "global") == 0)
		return false;
	if (strncmp(name, "apcli", 5U) == 0 ||
	    strncmp(name, "wds", 3U) == 0 ||
	    strstr(name, ".sta") != NULL ||
	    strstr(name, "-sta") != NULL)
		return false;
	return true;
}

static int open_bound_unix_dgram(const char *client_dir, const char *tag,
				 unsigned slot, const char *dst_path,
				 char *bound_out, size_t bound_cap)
{
	struct sockaddr_un local_su, peer_su;
	int fd, n;

	if (!client_dir || !dst_path || !bound_out || bound_cap == 0U)
		return -1;
	if (strlen(dst_path) >= sizeof(peer_su.sun_path))
		return -1;
	(void)mkdir(client_dir, 0755);
	(void)chmod(client_dir, 0755);
	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	set_nonblock_cloexec(fd);

	memset(&local_su, 0, sizeof(local_su));
	local_su.sun_family = AF_UNIX;
	n = snprintf(local_su.sun_path, sizeof(local_su.sun_path),
		     "%s/hapd_%s_%d_%u.sock",
		     client_dir, tag, (int)getpid(), slot);
	if (n <= 0 || (size_t)n >= sizeof(local_su.sun_path)) {
		(void)close(fd);
		return -1;
	}
	(void)unlink(local_su.sun_path);
	if (bind(fd, (struct sockaddr *)&local_su, (socklen_t)sizeof(local_su)) < 0) {
		(void)close(fd);
		return -1;
	}
	/* OpenWrt 25.12 runs hostapd under user/group 'network'; allow replies */
	{
		struct group *gr = getgrnam("network");
		if (gr && chown(local_su.sun_path, (uid_t)-1, gr->gr_gid) == 0)
			(void)chmod(local_su.sun_path, 0660);
		else
			(void)chmod(local_su.sun_path, 0666);
	}

	memset(&peer_su, 0, sizeof(peer_su));
	peer_su.sun_family = AF_UNIX;
	(void)snprintf(peer_su.sun_path, sizeof(peer_su.sun_path), "%s", dst_path);
	if (connect(fd, (struct sockaddr *)&peer_su, (socklen_t)sizeof(peer_su)) < 0) {
		(void)unlink(local_su.sun_path);
		(void)close(fd);
		return -1;
	}
	(void)snprintf(bound_out, bound_cap, "%s", local_su.sun_path);
	return fd;
}

/* A child that ends (SIGCHLD) interrupts poll(): that is no missing answer */
static int poll_answer(struct pollfd *pfd, int tmo_ms)
{
	int rc;

	do {
		rc = poll(pfd, 1U, tmo_ms);
	} while (rc < 0 && errno == EINTR);
	return rc;
}

static ssize_t hapd_cmd_request(struct zmeshd_local_hapd *lh,
				struct zmeshd_hapd_vap *v,
				const char *cmd,
				char *out_buf, size_t out_cap)
{
	struct pollfd pfd;
	ssize_t n;
	size_t clen;

	if (!lh || !v || !v->active || v->cmd_fd < 0 || !cmd || !out_buf || out_cap < 2U)
		return -1;

	/* Drain any stale unread datagrams on cmd_fd first */
	while (recv(v->cmd_fd, out_buf, out_cap - 1U, MSG_DONTWAIT) > 0) {
	}

	clen = strlen(cmd);
	if (send(v->cmd_fd, cmd, clen, 0) < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			close_vap_slot_disconnected(lh, v);
		return -1;
	}

	pfd.fd = v->cmd_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll_answer(&pfd, 30) <= 0)
		return -1;
	if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
	    (pfd.revents & POLLIN) == 0) {
		close_vap_slot_disconnected(lh, v);
		return -1;
	}
	n = recv(v->cmd_fd, out_buf, out_cap - 1U, MSG_DONTWAIT);
	if (n < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			close_vap_slot_disconnected(lh, v);
		return -1;
	}
	/* SOCK_DGRAM n == 0 is a valid empty reply (e.g., STA-FIRST/STA-NEXT end-of-list) */
	out_buf[n] = '\0';
	return n;
}

static int vap_slot_rank(const struct zmeshd_hapd_vap *v,
			 const struct zmesh_radio_ir *r);
static void poll_one_vap_status(struct zmeshd_local_hapd *lh, size_t slot);

static bool probe_sock_bssid(struct zmeshd_local_hapd *lh, const char *dst_path,
			     uint8_t bssid_out[6])
{
	char tmp_path[108] = "";
	int fd;
	struct pollfd pfd;
	ssize_t n;
	char *line, *savep = NULL;
	bool ok = false;

	fd = open_bound_unix_dgram(lh->client_dir, "prb", ZMESHD_LOCAL_MAX_VAPS,
				   dst_path, tmp_path, sizeof(tmp_path));
	if (fd < 0)
		return false;
	if (send(fd, "STATUS", 6U, 0) == 6) {
		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		if (poll(&pfd, 1U, 30) > 0 && (pfd.revents & POLLIN) != 0) {
			n = recv(fd, lh->rx_buf, sizeof(lh->rx_buf) - 1U, MSG_DONTWAIT);
			if (n > 0) {
				lh->rx_buf[n] = '\0';
				for (line = strtok_r(lh->rx_buf, "\n", &savep);
				     line != NULL;
				     line = strtok_r(NULL, "\n", &savep)) {
					if (strncmp(line, "bssid[0]=", 9U) == 0 ||
					    strncmp(line, "bssid=", 6U) == 0) {
						uint8_t mac[6];
						if (zmesh_parse_mac(strchr(line, '=') + 1, mac) &&
						    zmesh_is_verified_unicast_bssid(mac)) {
							memcpy(bssid_out, mac, 6U);
							ok = true;
							break;
						}
					}
				}
			}
		}
	}
	(void)close(fd);
	if (tmp_path[0])
		(void)unlink(tmp_path);
	return ok;
}

ZMESH_NOINLINE
static void scan_ctrl_dir(struct zmeshd_local_hapd *lh)
{
	DIR *d;
	struct dirent *de;
	int pass;

	d = opendir(lh->ctrl_dir);
	if (!d)
		return;
	prune_missing_suppressed_aliases(lh);

	/* Pass 0 opens _link[0-9]+ sockets ahead of plain base alias sockets */
	for (pass = 0; pass < 2; ++pass) {
		if (pass == 1)
			rewinddir(d);
		while ((de = readdir(d)) != NULL) {
			char dst_path[160];
			struct stat st_buf;
			struct sockaddr_un tmp_su;
			size_t i, free_slot = ZMESHD_LOCAL_MAX_VAPS, target_slot;
			int evict_slot = -1, tmp_cmd_fd = -1, tmp_ev_fd = -1;
			char tmp_cmd_path[108] = "", tmp_ev_path[108] = "";
			const char *cmd_tag = "cmd", *ev_tag = "ev";
			bool already = false, is_link;
			int plen;
			struct zmeshd_hapd_vap *v;

			if (!is_valid_hapd_ap_name(de->d_name) ||
			    strlen(de->d_name) >= ZMESHD_LOCAL_SOCK_NAME)
				continue;
			is_link = has_link_suffix(de->d_name, NULL);
			if ((pass == 0) != is_link)
				continue;
			if (is_alias_suppressed(lh, de->d_name))
				continue;
			plen = snprintf(dst_path, sizeof(dst_path), "%s/%s",
					lh->ctrl_dir, de->d_name);
			if (plen <= 0 || (size_t)plen >= sizeof(dst_path) ||
			    (size_t)plen >= sizeof(tmp_su.sun_path))
				continue;
			if (stat(dst_path, &st_buf) != 0 || !S_ISSOCK(st_buf.st_mode))
				continue;

			for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
				if (lh->vaps[i].active &&
				    strcmp(lh->vaps[i].sock_name, de->d_name) == 0) {
					already = true;
					break;
				}
				if (!lh->vaps[i].active && free_slot == ZMESHD_LOCAL_MAX_VAPS)
					free_slot = i;
			}
			if (already)
				continue;
			if (free_slot >= ZMESHD_LOCAL_MAX_VAPS) {
				uint8_t pbss[6];
				if (!is_link || !probe_sock_bssid(lh, dst_path, pbss))
					continue;
				for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
					if (lh->vaps[i].active && !lh->vaps[i].is_twin &&
					    lh->radios[i].present && lh->radios[i].bssid_verified &&
					    memcmp(lh->radios[i].bssid, pbss, 6U) == 0 &&
					    vap_slot_rank(&lh->vaps[i], &lh->radios[i]) < 2) {
						evict_slot = (int)i;
						break;
					}
				}
				if (evict_slot < 0)
					continue;
				target_slot = (size_t)evict_slot;
				if (strstr(lh->vaps[evict_slot].cmd_sock_path, "/hapd_cmd_") != NULL)
					cmd_tag = "cmdr";
				if (strstr(lh->vaps[evict_slot].ev_sock_path, "/hapd_ev_") != NULL)
					ev_tag = "evr";
			} else {
				target_slot = free_slot;
			}

			/* Stage and verify both replacement sockets before evicting an active base slot */
			tmp_cmd_fd = open_bound_unix_dgram(lh->client_dir, cmd_tag,
							   (unsigned)target_slot, dst_path,
							   tmp_cmd_path, sizeof(tmp_cmd_path));
			if (tmp_cmd_fd < 0)
				continue;
			tmp_ev_fd = open_bound_unix_dgram(lh->client_dir, ev_tag,
							  (unsigned)target_slot, dst_path,
							  tmp_ev_path, sizeof(tmp_ev_path));
			if (tmp_ev_fd < 0) {
				(void)close(tmp_cmd_fd);
				if (tmp_cmd_path[0])
					(void)unlink(tmp_cmd_path);
				continue;
			}
			if (evict_slot >= 0) {
				suppress_alias(lh, lh->vaps[evict_slot].sock_name,
					       lh->radios[evict_slot].bssid);
				close_vap_slot(&lh->vaps[evict_slot]);
			}
			free_slot = target_slot;
			reset_vap_slot(lh, free_slot);
			v = &lh->vaps[free_slot];
			v->cmd_fd = tmp_cmd_fd;
			v->ev_fd = tmp_ev_fd;
			(void)snprintf(v->cmd_sock_path, sizeof(v->cmd_sock_path), "%s", tmp_cmd_path);
			(void)snprintf(v->ev_sock_path, sizeof(v->ev_sock_path), "%s", tmp_ev_path);
			v->active = true;
			(void)snprintf(v->sock_name, sizeof(v->sock_name), "%s", de->d_name);
			derive_netdev_ifname(de->d_name, v->ifname, sizeof(v->ifname));
			if (free_slot + 1U > lh->radio_count)
				lh->radio_count = (uint8_t)(free_slot + 1U);

			/* Probe STATUS and dedup immediately so alias sockets free their slot */
			poll_one_vap_status(lh, free_slot);
			if (v->active && lh->radios[free_slot].present &&
			    lh->radios[free_slot].bssid_verified) {
				for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
					size_t loser;
					if (i == free_slot || !lh->vaps[i].active ||
					    lh->vaps[i].is_twin || lh->vaps[i].ev_fd < 0 ||
					    !lh->radios[i].present ||
					    !lh->radios[i].bssid_verified)
						continue;
					if (memcmp(lh->radios[i].bssid,
						   lh->radios[free_slot].bssid, 6U) != 0)
						continue;
					loser = (vap_slot_rank(&lh->vaps[free_slot],
							       &lh->radios[free_slot]) >
						 vap_slot_rank(&lh->vaps[i],
							       &lh->radios[i])) ?
						i : free_slot;
					suppress_alias(lh, lh->vaps[loser].sock_name,
						       lh->radios[loser].bssid);
					close_vap_slot(&lh->vaps[loser]);
					reset_vap_slot(lh, loser);
					if (loser == free_slot)
						break;
				}
			}
		}
	}
	(void)closedir(d);
}

static void unescape_hapd_ssid(const char *src, char *dst, size_t dst_cap)
{
	size_t si = 0U, di = 0U;

	if (!dst || dst_cap == 0U)
		return;
	dst[0] = '\0';
	if (!src)
		return;
	while (src[si] && src[si] != '\r' && src[si] != '\n' && di + 1U < dst_cap) {
		if (src[si] == '\\' && src[si + 1U] == 'x' &&
		    isxdigit((unsigned char)src[si + 2U]) &&
		    isxdigit((unsigned char)src[si + 3U])) {
			char hx[3] = { src[si + 2U], src[si + 3U], '\0' };
			dst[di++] = (char)strtoul(hx, NULL, 16);
			si += 4U;
		} else if (src[si] == '\\' && src[si + 1U]) {
			si++;
			dst[di++] = src[si++];
		} else {
			dst[di++] = src[si++];
		}
	}
	dst[di] = '\0';
}

/*
 * hostapd lists all BSSs of a radio in its STATUS, whichever socket is asked.
 * Index of @ifname there ("bss[1]=ra1"), 0 when it is not in it.
 */
static unsigned int status_bss_index(const char *status, const char *ifname)
{
	const char *p = status;
	size_t n = strlen(ifname);

	while ((p = strstr(p, "bss[")) != NULL) {
		char *end;
		unsigned long i = strtoul(p + 4, &end, 10);

		if ((p == status || p[-1] == '\n') && strncmp(end, "]=", 2U) == 0 &&
		    strncmp(end + 2, ifname, n) == 0 &&
		    (end[2U + n] == '\n' || end[2U + n] == '\0'))
			return (unsigned int)i;
		p += 4;
	}
	return 0U;
}

ZMESH_NOINLINE
static void poll_one_vap_status(struct zmeshd_local_hapd *lh, size_t slot)
{
	struct zmeshd_hapd_vap *v = &lh->vaps[slot];
	struct zmesh_radio_ir *r = &lh->radios[slot];
	uint8_t prev_bssid[6] = { 0, 0, 0, 0, 0, 0 };
	char *line, *savep = NULL;
	int freq = 0, ch = 0, chwidth = -1, sec_ch = 0;
	int ieee80211be = 0, ieee80211ax = 0, ieee80211ac = 0;
	char k_bssid[24], k_ssid[24], k_num[24], k_mld[24], k_lid[24];
	unsigned int bi;
	bool enabled = true;

	if (!v->active) {
		memset(r, 0, sizeof(*r));
		r->mld_link_id = -1;
		return;
	}
	if (r->present && r->bssid_verified)
		memcpy(prev_bssid, r->bssid, 6U);

	if (hapd_cmd_request(lh, v, "STATUS", lh->rx_buf, sizeof(lh->rx_buf)) <= 0) {
		r->present = false;
		r->bssid_verified = false;
		memset(r->mld_addr, 0, sizeof(r->mld_addr));
		r->mld_link_id = -1;
		clear_suppressed_for_bssid(lh, prev_bssid);
		return;
	}

	memset(r, 0, sizeof(*r));
	r->present = true;
	r->nr_hash = v->last_nr_hash;
	r->mld_link_id = -1;
	memcpy(r->ifname, v->ifname, sizeof(r->ifname));
	r->ifname[sizeof(r->ifname) - 1U] = '\0';
	r->valid = ZMESH_RV_CHANNEL | ZMESH_RV_BW | ZMESH_RV_STA | ZMESH_RV_STATE;
	r->chan_util_pct = 0U;
	bi = status_bss_index(lh->rx_buf, r->ifname);
	(void)snprintf(k_bssid, sizeof(k_bssid), "bssid[%u]=", bi);
	(void)snprintf(k_ssid, sizeof(k_ssid), "ssid[%u]=", bi);
	(void)snprintf(k_num, sizeof(k_num), "num_sta[%u]=", bi);
	(void)snprintf(k_mld, sizeof(k_mld), "mld_addr[%u]=", bi);
	(void)snprintf(k_lid, sizeof(k_lid), "mld_link_id[%u]=", bi);

	for (line = strtok_r(lh->rx_buf, "\n", &savep);
	     line != NULL;
	     line = strtok_r(NULL, "\n", &savep)) {
		if (strncmp(line, "state=", 6U) == 0) {
			if (strncmp(line + 6U, "DISABLED", 8U) == 0 ||
			    strncmp(line + 6U, "UNINITIALIZED", 13U) == 0)
				enabled = false;
		} else if (strncmp(line, k_bssid, strlen(k_bssid)) == 0 ||
			   strncmp(line, "bssid=", 6U) == 0) {
			const char *val = strchr(line, '=') + 1;
			uint8_t mac[6];
			if (zmesh_parse_mac(val, mac)) {
				memcpy(r->bssid, mac, 6U);
				memcpy(r->ruid, mac, 6U);
				r->bssid_verified = zmesh_is_verified_unicast_bssid(mac);
			}
		} else if (strncmp(line, k_mld, strlen(k_mld)) == 0 ||
			   strncmp(line, "mld_addr=", 9U) == 0) {
			const char *val = strchr(line, '=') + 1;
			uint8_t mac[6];
			if (zmesh_parse_mac(val, mac) && zmesh_is_verified_unicast_bssid(mac))
				memcpy(r->mld_addr, mac, 6U);
		} else if (strncmp(line, k_lid, strlen(k_lid)) == 0 ||
			   strncmp(line, "mld_link_id=", 12U) == 0) {
			int lid = atoi(strchr(line, '=') + 1);
			if (lid >= 0 && lid <= 15)
				r->mld_link_id = (int8_t)lid;
		} else if (strncmp(line, k_ssid, strlen(k_ssid)) == 0 ||
			   strncmp(line, "ssid=", 5U) == 0) {
			const char *val = strchr(line, '=') + 1;
			unescape_hapd_ssid(val, r->ssid, sizeof(r->ssid));
		} else if (strncmp(line, "freq=", 5U) == 0) {
			freq = atoi(line + 5U);
		} else if (strncmp(line, "channel=", 8U) == 0) {
			ch = atoi(line + 8U);
		} else if (strncmp(line, "eht_oper_chwidth=", 17U) == 0 ||
			   strncmp(line, "he_oper_chwidth=", 16U) == 0 ||
			   strncmp(line, "vht_oper_chwidth=", 17U) == 0) {
			int w = atoi(strchr(line, '=') + 1);
			if (w > chwidth)
				chwidth = w;
		} else if (strncmp(line, "secondary_channel=", 18U) == 0) {
			sec_ch = atoi(line + 18U);
		} else if (strncmp(line, "ieee80211ax=", 12U) == 0) {
			ieee80211ax = atoi(line + 12U);
		} else if (strncmp(line, "ieee80211ac=", 12U) == 0) {
			ieee80211ac = atoi(line + 12U);
		} else if (strncmp(line, "ieee80211be=", 12U) == 0) {
			ieee80211be = atoi(line + 12U);
		} else if (strncmp(line, "chan_util_avg=", 14U) == 0) {
			int u = atoi(line + 14U);	/* 0..255 as in the BSS Load element */

			if (u >= 0 && u <= 255) {
				r->chan_util_pct = (uint8_t)((u * 100 + 127) / 255);
				r->valid |= ZMESH_RV_UTIL;
			}
		} else if (strncmp(line, k_num, strlen(k_num)) == 0) {
			int ns = atoi(strchr(line, '=') + 1);
			if (ns >= 0)
				r->sta_count = (uint16_t)ns;
		}
	}

	r->disabled = !enabled;
	r->up = enabled;
	if (ch > 0 && ch <= 255)
		r->channel = (uint8_t)ch;
	if (freq >= 5925)
		r->band = 2U;
	else if (freq >= 5000 || r->channel > 14U)
		r->band = 1U;
	else
		r->band = 0U;

	/* enum oper_chan_width: 8 is 40 MHz in the 6 GHz band, 9 is 320 MHz */
	if (chwidth == 9)
		r->bw_mhz = 320U;
	else if (chwidth == 2 || chwidth == 3)
		r->bw_mhz = 160U;
	else if (chwidth == 1)
		r->bw_mhz = 80U;
	else if (sec_ch != 0 || chwidth == 8)
		r->bw_mhz = 40U;
	else
		r->bw_mhz = 20U;

	(void)snprintf(r->htmode, sizeof(r->htmode), "%s%u",
		       ieee80211be ? "EHT" : ieee80211ax ? "HE" : (ieee80211ac ? "VHT" : "HT"),
		       (unsigned)r->bw_mhz);
	if (!zmesh_mac_is_zero(prev_bssid) &&
	    (!r->bssid_verified || memcmp(prev_bssid, r->bssid, 6U) != 0)) {
		clear_suppressed_for_bssid(lh, prev_bssid);
	}
}

static bool parse_ext_capab_btm(const char *hex)
{
	/* IEEE 802.11 Extended Capabilities octet 3 (0-indexed byte 2) bit 3 (0x08) = BSS Transition */
	char b2[3];
	unsigned val;

	if (!hex || strlen(hex) < 6U)
		return false;
	if (!isxdigit((unsigned char)hex[4]) || !isxdigit((unsigned char)hex[5]))
		return false;
	b2[0] = hex[4];
	b2[1] = hex[5];
	b2[2] = '\0';
	val = (unsigned)strtoul(b2, NULL, 16);
	return (val & 0x08U) != 0U;
}

ZMESH_NOINLINE
static bool parse_one_sta_block(const struct zmesh_radio_ir *r,
				char *blk,
				struct zmesh_client_ir *cli_out,
				char *mac_str_out, bool *authorized)
{
	char *line, *savep = NULL;
	uint8_t mac[6];

	line = strtok_r(blk, "\n", &savep);
	if (!line || strncmp(line, "FAIL", 4U) == 0 || !zmesh_parse_mac(line, mac))
		return false;

	*authorized = false;
	memset(cli_out, 0, sizeof(*cli_out));
	memcpy(cli_out->mac, mac, 6U);
	memcpy(cli_out->bssid, r->bssid, 6U);
	zmesh_format_mac(mac, mac_str_out);
	(void)snprintf(cli_out->conn_type, sizeof(cli_out->conn_type), "wifi");
	(void)snprintf(cli_out->band, sizeof(cli_out->band), "%s",
		       (r->band == 0U) ? "2.4G" : ((r->band == 2U) ? "6G" : "5G"));
	(void)snprintf(cli_out->vap_role, sizeof(cli_out->vap_role), "main");
	cli_out->source_bit = ZMESH_CLI_SRC_LOCAL_HAPD;

	while ((line = strtok_r(NULL, "\n", &savep)) != NULL) {
		if (strncmp(line, "signal=", 7U) == 0) {
			int sig = atoi(line + 7U);
			if (sig < 0 && sig >= -120)
				cli_out->signal_dbm = (int8_t)sig;
		} else if (strncmp(line, "tx_rate_info=", 13U) == 0) {
			int mbps = atoi(line + 13U) / 10;
			if (mbps > 0 && mbps <= 65535)
				cli_out->tx_mbps = (uint16_t)mbps;
		} else if (strncmp(line, "rx_rate_info=", 13U) == 0) {
			int mbps = atoi(line + 13U) / 10;
			if (mbps > 0 && mbps <= 65535)
				cli_out->rx_mbps = (uint16_t)mbps;
		} else if (strncmp(line, "connected_time=", 15U) == 0) {
			long ct = atol(line + 15U);
			if (ct >= 0L)
				cli_out->online_sec = (uint32_t)ct;
		} else if (strncmp(line, "flags=", 6U) == 0) {
			*authorized = strstr(line, "[AUTHORIZED]") != NULL;
			(void)snprintf(cli_out->phy_mode, sizeof(cli_out->phy_mode), "%s",
				       strstr(line, "[EHT]") ? "11be" :
				       strstr(line, "[HE]") ? "11ax" :
				       strstr(line, "[VHT]") ? "11ac" :
				       strstr(line, "[HT]") ? "11n" : "");
		} else if (strncmp(line, "ext_capab=", 10U) == 0) {
			cli_out->btm_capable = parse_ext_capab_btm(line + 10U);
		} else if (strncmp(line, "rrm_caps=", 9U) == 0) {
			cli_out->rrm_capable = true;
		} else if (strncmp(line, "mld_addr=", 9U) == 0) {
			uint8_t mmac[6];
			if (zmesh_parse_mac(line + 9U, mmac) && !zmesh_mac_is_zero(mmac))
				memcpy(cli_out->mld_addr, mmac, 6U);
		}
	}
	return true;
}

static uint16_t preserve_vap_clients(struct zmeshd_local_hapd *lh,
				     const uint8_t bssid[6],
				     uint8_t *next_cnt)
{
	uint8_t i;
	uint16_t kept = 0U;

	if (!lh || !bssid || zmesh_mac_is_zero(bssid) || !next_cnt)
		return 0U;
	for (i = 0U; i < lh->client_count; ++i) {
		if (memcmp(lh->clients[i].bssid, bssid, 6U) != 0)
			continue;
		if (*next_cnt < ZMESHD_LOCAL_MAX_STAS)
			lh->sta_scratch[(*next_cnt)++] = lh->clients[i];
		kept++;
	}
	return kept;
}

ZMESH_NOINLINE
static bool poll_one_vap_stas(struct zmeshd_local_hapd *lh, size_t slot,
			      uint8_t *next_cnt)
{
	struct zmeshd_hapd_vap *v = &lh->vaps[slot];
	struct zmesh_radio_ir *r = &lh->radios[slot];
	char cur_mac[18] = "";
	unsigned guard = 0U;
	uint16_t vap_stas = 0U;

	if (!v->active || !r->present || r->disabled)
		return true;

	for (guard = 0U; guard < ZMESHD_LOCAL_MAX_STAS; ++guard) {
		struct zmesh_client_ir cli;
		bool authorized;
		ssize_t rn;
		if (guard == 0U)
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf), "STA-FIRST");
		else
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf), "STA-NEXT %s", cur_mac);

		rn = hapd_cmd_request(lh, v, lh->cmd_buf,
				      lh->sta_buf, sizeof(lh->sta_buf));
		if (rn < 0)
			return false;
		if (rn == 0)
			break;
		if (!parse_one_sta_block(r, lh->sta_buf, &cli, cur_mac, &authorized))
			break;
		/* Listed too: who only tried to connect, or failed the handshake */
		if (!authorized)
			continue;
		vap_stas++;
		if (*next_cnt < ZMESHD_LOCAL_MAX_STAS)
			lh->sta_scratch[(*next_cnt)++] = cli;
	}
	r->sta_count = vap_stas;
	return true;
}

static int vap_slot_rank(const struct zmeshd_hapd_vap *v,
			 const struct zmesh_radio_ir *r)
{
	int rank = 0;

	if (has_link_suffix(v->sock_name, NULL))
		rank += 2;
	if (r->mld_link_id >= 0)
		rank += 1;
	return rank;
}

static void dedup_alias_vaps(struct zmeshd_local_hapd *lh)
{
	size_t i, j;

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active || lh->vaps[i].is_twin || lh->vaps[i].ev_fd < 0 ||
		    !lh->radios[i].present || !lh->radios[i].bssid_verified)
			continue;
		for (j = i + 1U; j < ZMESHD_LOCAL_MAX_VAPS; ++j) {
			size_t loser;
			if (!lh->vaps[j].active || lh->vaps[j].is_twin || lh->vaps[j].ev_fd < 0 ||
			    !lh->radios[j].present || !lh->radios[j].bssid_verified)
				continue;
			if (memcmp(lh->radios[i].bssid, lh->radios[j].bssid, 6U) != 0)
				continue;
			loser = (vap_slot_rank(&lh->vaps[j], &lh->radios[j]) >
				 vap_slot_rank(&lh->vaps[i], &lh->radios[i])) ? i : j;
			suppress_alias(lh, lh->vaps[loser].sock_name, lh->radios[loser].bssid);
			close_vap_slot(&lh->vaps[loser]);
			reset_vap_slot(lh, loser);
			if (loser == i)
				break;
		}
	}
}

static void attach_one_vap(struct zmeshd_local_hapd *lh, size_t slot)
{
	struct zmeshd_hapd_vap *v = &lh->vaps[slot];

	if (!v->active || v->ev_fd < 0 || v->attached)
		return;
	{
		struct pollfd pfd = { .fd = v->ev_fd, .events = POLLIN, .revents = 0 };
		if (send(v->ev_fd, "ATTACH", 6U, 0) == 6 && poll_answer(&pfd, 20) > 0) {
			char ack[32];
			ssize_t an = recv(v->ev_fd, ack, sizeof(ack) - 1U, MSG_DONTWAIT);
			if (an >= 2 && strncmp(ack, "OK", 2U) == 0)
				v->attached = true;
		}
	}
}

void zmeshd_local_hapd_poll(struct zmeshd_local_hapd *lh, uint64_t now_ms)
{
	uint8_t prev_bssid[ZMESHD_LOCAL_MAX_VAPS][6];
	bool was_present[ZMESHD_LOCAL_MAX_VAPS];
	bool transient_fail[ZMESHD_LOCAL_MAX_VAPS];
	uint8_t next_cnt = 0U;
	size_t i;

	if (!lh)
		return;
	if (lh->last_scan_ms == 0ULL || now_ms < lh->last_scan_ms ||
	    now_ms - lh->last_scan_ms >= 5000ULL) {
		scan_ctrl_dir(lh);
		lh->last_scan_ms = now_ms;
	}

	memset(prev_bssid, 0, sizeof(prev_bssid));
	memset(was_present, 0, sizeof(was_present));
	memset(transient_fail, 0, sizeof(transient_fail));

	/* Pass 1: Poll STATUS before ATTACH so alias sockets close without subscribing */
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active) {
			lh->radios[i].present = false;
			memset(lh->radios[i].mld_addr, 0, sizeof(lh->radios[i].mld_addr));
			lh->radios[i].mld_link_id = -1;
			continue;
		}
		if (lh->radios[i].present && lh->radios[i].bssid_verified &&
		    !zmesh_mac_is_zero(lh->radios[i].bssid)) {
			was_present[i] = true;
			memcpy(prev_bssid[i], lh->radios[i].bssid, 6U);
		}
		poll_one_vap_status(lh, i);
		if (was_present[i] && lh->vaps[i].active && !lh->radios[i].present)
			transient_fail[i] = true;
	}
	/* Pass 2: Deduplicate non-twin alias sockets sharing the same verified BSSID */
	dedup_alias_vaps(lh);
	/* Pass 3: ATTACH and poll STAs, preserving cache across transient STATUS/STA timeouts */
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active)
			continue;
		if (transient_fail[i]) {
			lh->radios[i].sta_count = preserve_vap_clients(lh, prev_bssid[i], &next_cnt);
			continue;
		}
		if (lh->radios[i].present) {
			uint8_t start_cnt = next_cnt;
			attach_one_vap(lh, i);
			if (!poll_one_vap_stas(lh, i, &next_cnt)) {
				next_cnt = start_cnt;
				if (lh->vaps[i].active && was_present[i] &&
				    memcmp(prev_bssid[i], lh->radios[i].bssid, 6U) == 0) {
					lh->radios[i].sta_count =
						preserve_vap_clients(lh, prev_bssid[i], &next_cnt);
				}
			}
		}
	}
	lh->client_count = next_cnt;
	if (next_cnt > 0U)
		memcpy(lh->clients, lh->sta_scratch, (size_t)next_cnt * sizeof(lh->clients[0]));
	lh->last_poll_ms = now_ms;
}

size_t zmeshd_local_hapd_fill_pfds(const struct zmeshd_local_hapd *lh,
				   int *fds_out, size_t max_slots)
{
	size_t i, n = 0U;

	if (!lh || !fds_out)
		return 0U;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS && n < max_slots; ++i) {
		if (lh->vaps[i].active && lh->vaps[i].ev_fd >= 0)
			fds_out[n++] = lh->vaps[i].ev_fd;
	}
	return n;
}

static bool parse_mac_prefix(const char *s, uint8_t out[6])
{
	char tmp[18];
	size_t i;

	if (!s || !out)
		return false;
	for (i = 0U; i < 17U; ++i) {
		if (s[i] == '\0')
			return false;
		tmp[i] = s[i];
	}
	if (s[17] != '\0' && s[17] != ' ' && s[17] != '\t' &&
	    s[17] != '\r' && s[17] != '\n')
		return false;
	tmp[17] = '\0';
	return zmesh_parse_mac(tmp, out);
}

ZMESH_NOINLINE
static void dispatch_hapd_event_line(struct zmeshd_local_hapd *lh,
				     size_t slot, const char *ev)
{
	const char *p = ev;
	uint8_t sta_mac[6];

	/* Defer event callbacks until STATUS verifies the radio identity again */
	if (!lh->radios[slot].present || !lh->radios[slot].bssid_verified)
		return;
	if (*p == '<') {
		const char *gt = strchr(p, '>');
		if (gt)
			p = gt + 1;
	}

	if (strncmp(p, "AP-STA-CONNECTED ", 17U) == 0) {
		if (parse_mac_prefix(p + 17U, sta_mac) && lh->on_sta_ev)
			lh->on_sta_ev(sta_mac, lh->radios[slot].bssid,
				      lh->vaps[slot].ifname, true, lh->cb_ctx);
	} else if (strncmp(p, "AP-STA-DISCONNECTED ", 20U) == 0) {
		if (parse_mac_prefix(p + 20U, sta_mac) && lh->on_sta_ev)
			lh->on_sta_ev(sta_mac, lh->radios[slot].bssid,
				      lh->vaps[slot].ifname, false, lh->cb_ctx);
	} else if (strncmp(p, "BSS-TM-RESP ", 12U) == 0) {
		if (parse_mac_prefix(p + 12U, sta_mac) && lh->on_btm_resp) {
			const char *sc = strstr(p + 12U, "status_code=");
			const char *tb = strstr(p + 12U, "target_bssid=");
			uint8_t status_code = sc ? (uint8_t)atoi(sc + 12U) : 1U;
			uint8_t target_bss[6] = { 0, 0, 0, 0, 0, 0 };
			if (tb)
				(void)parse_mac_prefix(tb + 13U, target_bss);
			lh->on_btm_resp(sta_mac, lh->radios[slot].bssid,
					status_code, target_bss, lh->cb_ctx);
		}
	}
}

void zmeshd_local_hapd_pump_events(struct zmeshd_local_hapd *lh)
{
	size_t i;

	if (!lh)
		return;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		struct zmeshd_hapd_vap *v = &lh->vaps[i];
		if (!v->active || v->ev_fd < 0)
			continue;
		for (;;) {
			ssize_t n = recv(v->ev_fd, lh->rx_buf, sizeof(lh->rx_buf) - 1U,
					 MSG_DONTWAIT);
			if (n < 0) {
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				close_vap_slot_disconnected(lh, v);
				break;
			}
			if (n == 0)
				continue;
			lh->rx_buf[n] = '\0';
			dispatch_hapd_event_line(lh, i, lh->rx_buf);
		}
	}
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_sync_neighbors(struct zmeshd_local_hapd *lh,
					     uint8_t radio_idx,
					     const struct zmesh_nr_entry_ir *entries,
					     size_t count)
{
	struct zmeshd_hapd_vap *v;
	uint8_t next_pushed[ZMESH_MAX_NR_ENTRIES][6];
	uint8_t next_count = 0U;
	bool all_ok = true;
	size_t i, j;
	char bmac[18], hex_ssid[68];

	if (!lh || radio_idx >= ZMESHD_LOCAL_MAX_VAPS)
		return ZMESH_ERR_INVAL;
	v = &lh->vaps[radio_idx];
	if (!v->active || v->cmd_fd < 0)
		return ZMESH_ERR_IO;

	/* 1. Differential REMOVE_NEIGHBOR for stale / offline BSSIDs (M2-R3) */
	for (i = 0U; i < v->pushed_count; ++i) {
		bool still_present = false;
		for (j = 0U; entries && j < count && j < ZMESH_MAX_NR_ENTRIES; ++j) {
			if (memcmp(v->pushed_bssids[i], entries[j].bssid, 6U) == 0) {
				still_present = true;
				break;
			}
		}
		if (!still_present) {
			zmesh_format_mac(v->pushed_bssids[i], bmac);
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
				       "REMOVE_NEIGHBOR %s", bmac);
			if (hapd_cmd_request(lh, v, lh->cmd_buf,
					     lh->rx_buf, sizeof(lh->rx_buf)) > 0 &&
			    strncmp(lh->rx_buf, "OK", 2U) == 0) {
				lh->nr_remove_calls++;
			} else {
				all_ok = false;
				if (!v->active)
					return ZMESH_ERR_IO;
				if (next_count < ZMESH_MAX_NR_ENTRIES)
					memcpy(next_pushed[next_count++], v->pushed_bssids[i], 6U);
			}
		}
	}

	/* 2. SET_NEIGHBOR <bssid> ssid=<hex_ssid> nr=<nr_hex26> (immune to quotes/spaces/UTF-8) */
	for (j = 0U; entries && j < count && j < ZMESH_MAX_NR_ENTRIES; ++j) {
		const struct zmesh_nr_entry_ir *e = &entries[j];
		if (!e->nr_hex26[0] || !e->ssid[0])
			continue;
		zmesh_format_mac(e->bssid, bmac);
		zmesh_ssid_to_hex(e->ssid, hex_ssid, sizeof(hex_ssid));
		(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
			       "SET_NEIGHBOR %s ssid=%s nr=%s",
			       bmac, hex_ssid, e->nr_hex26);
		if (hapd_cmd_request(lh, v, lh->cmd_buf,
				     lh->rx_buf, sizeof(lh->rx_buf)) > 0 &&
		    strncmp(lh->rx_buf, "OK", 2U) == 0) {
			bool dup = false;
			lh->nr_set_calls++;
			for (i = 0U; i < next_count; ++i) {
				if (memcmp(next_pushed[i], e->bssid, 6U) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup && next_count < ZMESH_MAX_NR_ENTRIES)
				memcpy(next_pushed[next_count++], e->bssid, 6U);
		} else {
			all_ok = false;
			if (!v->active)
				return ZMESH_ERR_IO;
			/* Retain previously pushed BSSID until REMOVE_NEIGHBOR succeeds */
			for (i = 0U; i < v->pushed_count; ++i) {
				if (memcmp(v->pushed_bssids[i], e->bssid, 6U) == 0) {
					bool dup = false;
					size_t k;
					for (k = 0U; k < next_count; ++k) {
						if (memcmp(next_pushed[k], e->bssid, 6U) == 0) {
							dup = true;
							break;
						}
					}
					if (!dup && next_count < ZMESH_MAX_NR_ENTRIES)
						memcpy(next_pushed[next_count++], e->bssid, 6U);
					break;
				}
			}
		}
	}
	v->pushed_count = next_count;
	if (next_count > 0U)
		memcpy(v->pushed_bssids, next_pushed, (size_t)next_count * 6U);
	if (!all_ok)
		v->last_nr_hash = 0U;
	return all_ok ? ZMESH_OK : ZMESH_ERR_IO;
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_send_btm(struct zmeshd_local_hapd *lh,
				       const struct zmesh_roam_req_ir *req)
{
	size_t i, pos;
	int slot = -1;
	char smac[18];
	bool is_soft;
	int n;

	if (!lh || !req || zmesh_mac_is_zero(req->sta_mac))
		return ZMESH_ERR_INVAL;

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active || !lh->radios[i].present)
			continue;
		if (!zmesh_mac_is_zero(req->src_bssid) &&
		    memcmp(lh->radios[i].bssid, req->src_bssid, 6U) == 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		for (i = 0U; i < lh->client_count; ++i) {
			if (memcmp(lh->clients[i].mac, req->sta_mac, 6U) == 0) {
				size_t k;
				for (k = 0U; k < ZMESHD_LOCAL_MAX_VAPS; ++k) {
					if (lh->vaps[k].active &&
					    memcmp(lh->radios[k].bssid, lh->clients[i].bssid, 6U) == 0) {
						slot = (int)k;
						break;
					}
				}
				break;
			}
		}
	}
	if (slot < 0)
		return ZMESH_ERR_NOENT;

	is_soft = ((req->steer_flags & ZMESH_STEER_F_SOFT) != 0U) &&
		  ((req->steer_flags & ZMESH_STEER_F_HARD) == 0U);
	zmesh_format_mac(req->sta_mac, smac);
	n = snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
		     "BSS_TM_REQ %s disassoc_imminent=%u disassoc_timer=%u abridged=1 pref=1",
		     smac, is_soft ? 0U : 1U,
		     is_soft ? 0U : (unsigned)(req->disassoc_timer ? req->disassoc_timer : 100U));
	if (n <= 0 || (size_t)n >= sizeof(lh->cmd_buf))
		return ZMESH_ERR_NOSPC;
	pos = (size_t)n;

	if (req->cand_count > 0U) {
		for (i = 0U; i < req->cand_count && i < ZMESH_MAX_BTM_CANDS; ++i) {
			const char *hx = req->cand_nr_hex[i];
			if (strlen(hx) >= 26U) {
				/* Decode 13B/16B NR hex into hostapd neighbor=<bssid>,0x<info>,<op>,<ch>,<phy> */
				char bss_s[18];
				char b0[3] = { hx[12], hx[13], 0 }, b1[3] = { hx[14], hx[15], 0 };
				char b2[3] = { hx[16], hx[17], 0 }, b3[3] = { hx[18], hx[19], 0 };
				char oc_s[3] = { hx[20], hx[21], 0 };
				char ch_s[3] = { hx[22], hx[23], 0 };
				char ph_s[3] = { hx[24], hx[25], 0 };
				uint32_t info_le = (uint32_t)strtoul(b0, NULL, 16) |
						   ((uint32_t)strtoul(b1, NULL, 16) << 8) |
						   ((uint32_t)strtoul(b2, NULL, 16) << 16) |
						   ((uint32_t)strtoul(b3, NULL, 16) << 24);
				(void)snprintf(bss_s, sizeof(bss_s),
					       "%c%c:%c%c:%c%c:%c%c:%c%c:%c%c",
					       hx[0], hx[1], hx[2], hx[3], hx[4], hx[5],
					       hx[6], hx[7], hx[8], hx[9], hx[10], hx[11]);
				n = snprintf(lh->cmd_buf + pos, sizeof(lh->cmd_buf) - pos,
					     " neighbor=%s,0x%08x,%lu,%lu,%lu",
					     bss_s, (unsigned)info_le,
					     strtoul(oc_s, NULL, 16),
					     strtoul(ch_s, NULL, 16),
					     strtoul(ph_s, NULL, 16));
				if (n > 0 && pos + (size_t)n < sizeof(lh->cmd_buf))
					pos += (size_t)n;
			}
		}
	} else if (!zmesh_mac_is_zero(req->dst_bssid)) {
		char dbss[18];
		uint8_t band = (req->dst_channel <= 14U) ? 0U : 1U;
		uint8_t opc = req->dst_op_class ? req->dst_op_class :
			      zmesh_calc_global_opclass(band, req->dst_channel ? req->dst_channel : 36U, 80U);
		zmesh_format_mac(req->dst_bssid, dbss);
		(void)snprintf(lh->cmd_buf + pos, sizeof(lh->cmd_buf) - pos,
			       " neighbor=%s,0x00260806,%u,%u,14",
			       dbss, (unsigned)opc,
			       (unsigned)(req->dst_channel ? req->dst_channel : 36U));
	}

	if (hapd_cmd_request(lh, &lh->vaps[slot], lh->cmd_buf,
			     lh->rx_buf, sizeof(lh->rx_buf)) <= 0)
		return ZMESH_ERR_IO;
	if (strncmp(lh->rx_buf, "OK", 2U) != 0)
		return ZMESH_ERR_IO;
	lh->btm_sent++;
	return ZMESH_OK;
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_del_client(struct zmeshd_local_hapd *lh,
					 const char *opt_ifname,
					 const uint8_t opt_bssid[6],
					 const uint8_t sta_mac[6])
{
	char smac[18];
	uint8_t match_bssids[ZMESHD_LOCAL_MAX_VAPS][6];
	uint8_t match_cnt = 0U;
	size_t i;
	uint8_t c = 0U;
	bool has_if, has_bss, kicked = false;

	if (!lh || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return ZMESH_ERR_INVAL;

	has_if  = (opt_ifname != NULL && opt_ifname[0] != '\0');
	has_bss = (opt_bssid != NULL && !zmesh_mac_is_zero(opt_bssid));
	zmesh_format_mac(sta_mac, smac);

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active)
			continue;
		if (has_if && strcmp(lh->vaps[i].ifname, opt_ifname) != 0)
			continue;
		if (!has_if && has_bss &&
		    memcmp(lh->radios[i].bssid, opt_bssid, 6U) != 0)
			continue;
		if (has_if && !has_bss && lh->radios[i].present &&
		    !zmesh_mac_is_zero(lh->radios[i].bssid) &&
		    match_cnt < ZMESHD_LOCAL_MAX_VAPS) {
			memcpy(match_bssids[match_cnt++], lh->radios[i].bssid, 6U);
		}
		(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
			       "DEAUTHENTICATE %s reason=3", smac);
		if (hapd_cmd_request(lh, &lh->vaps[i], lh->cmd_buf,
				     lh->rx_buf, sizeof(lh->rx_buf)) > 0 &&
		    strncmp(lh->rx_buf, "OK", 2U) == 0) {
			kicked = true;
		}
	}

	while (c < lh->client_count) {
		bool drop = false;
		if (memcmp(lh->clients[c].mac, sta_mac, 6U) == 0) {
			if (has_bss) {
				drop = (memcmp(lh->clients[c].bssid, opt_bssid, 6U) == 0);
			} else if (has_if) {
				for (i = 0U; i < match_cnt; ++i) {
					if (memcmp(lh->clients[c].bssid, match_bssids[i], 6U) == 0) {
						drop = true;
						break;
					}
				}
			} else {
				drop = true;
			}
		}
		if (drop) {
			if (c + 1U < lh->client_count) {
				memmove(&lh->clients[c], &lh->clients[c + 1U],
					(size_t)(lh->client_count - c - 1U) *
					sizeof(lh->clients[0]));
			}
			lh->client_count--;
		} else {
			c++;
		}
	}
	return kicked ? ZMESH_OK : ZMESH_ERR_NOENT;
}
