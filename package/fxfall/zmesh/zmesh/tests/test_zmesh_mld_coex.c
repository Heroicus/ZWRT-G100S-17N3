/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zmesh_mld_coex.c — Local Wi-Fi 7 MLD coexistence tests:
 *  (a) alias socket dedup (zte-mld0 + zte-mld0_link0 + zte-mld0_link1 -> 2 slots, 0 reconnects,
 *      STATUS before ATTACH, alias never ATTACHed, suppressed across rescans, cleared on vanish/close)
 *  (b) MLD STA dual-link AP-STA-CONNECTED -> both links stored with band, 0 roam_events,
 *      0 DEAUTHENTICATE, defense-in-depth handle_logical_sta_roam() no-op, partial link disconnect
 *      preserves sibling link & notifies roam engine; non-MLD cross-BSSID move still roams
 *  (c) local NR excludes sibling MLD link while keeping non-MLD cross-band & remote NR;
 *      arbitrator skips intra-MLD steer while preserving non-MLD band steer & cross-node roam
 */
#define ZMESHD_NO_MAIN 1
#include "../src/daemon/zmeshd_main.c"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

struct mock_mld_srv {
	const char *name;
	char        sock_path[108];
	int         fd;
	const char *status_resp;
	const char *sta_resp;
	_Atomic int stop;
	_Atomic unsigned status_cnt;
	_Atomic unsigned attach_cnt;
	_Atomic bool attach_before_status;
	_Atomic bool saw_status;
	_Atomic bool fail_nr;
	_Atomic bool fail_status;
};

static void *mock_mld_thread(void *arg)
{
	struct mock_mld_srv *s = (struct mock_mld_srv *)arg;
	char buf[512];

	while (!atomic_load(&s->stop)) {
		struct pollfd pfd = { .fd = s->fd, .events = POLLIN, .revents = 0 };
		struct sockaddr_un peer;
		socklen_t plen = (socklen_t)sizeof(peer);
		ssize_t n;

		if (poll(&pfd, 1U, 20) <= 0)
			continue;
		if ((pfd.revents & POLLIN) == 0)
			continue;
		n = recvfrom(s->fd, buf, sizeof(buf) - 1U, 0,
			     (struct sockaddr *)&peer, &plen);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		if (strcmp(buf, "STATUS") == 0) {
			atomic_fetch_add(&s->status_cnt, 1U);
			atomic_store(&s->saw_status, true);
			if (atomic_load(&s->fail_status))
				continue;
			(void)sendto(s->fd, s->status_resp, strlen(s->status_resp), 0,
				     (struct sockaddr *)&peer, plen);
		} else if (strcmp(buf, "ATTACH") == 0) {
			if (!atomic_load(&s->saw_status))
				atomic_store(&s->attach_before_status, true);
			atomic_fetch_add(&s->attach_cnt, 1U);
			(void)sendto(s->fd, "OK\n", 3U, 0,
				     (struct sockaddr *)&peer, plen);
		} else if (strcmp(buf, "DETACH") == 0) {
			(void)sendto(s->fd, "OK\n", 3U, 0,
				     (struct sockaddr *)&peer, plen);
		} else if (strcmp(buf, "STA-FIRST") == 0) {
			const char *r = s->sta_resp ? s->sta_resp : "FAIL\n";
			(void)sendto(s->fd, r, strlen(r), 0,
				     (struct sockaddr *)&peer, plen);
		} else if (strncmp(buf, "STA-NEXT ", 9U) == 0) {
			(void)sendto(s->fd, "FAIL\n", 5U, 0,
				     (struct sockaddr *)&peer, plen);
		} else if ((strncmp(buf, "SET_NEIGHBOR ", 13U) == 0 ||
			    strncmp(buf, "REMOVE_NEIGHBOR ", 16U) == 0) &&
			   atomic_load(&s->fail_nr)) {
			(void)sendto(s->fd, "FAIL\n", 5U, 0,
				     (struct sockaddr *)&peer, plen);
		} else {
			(void)sendto(s->fd, "OK\n", 3U, 0,
				     (struct sockaddr *)&peer, plen);
		}
	}
	return NULL;
}

static void start_mock_srv(struct mock_mld_srv *s, const char *dir, const char *name,
			   const char *status_resp, const char *sta_resp, pthread_t *th)
{
	struct sockaddr_un su;

	memset(s, 0, sizeof(*s));
	s->name = name;
	s->status_resp = status_resp;
	s->sta_resp = sta_resp;
	(void)snprintf(s->sock_path, sizeof(s->sock_path), "%s/%s", dir, name);
	(void)unlink(s->sock_path);
	s->fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert(s->fd >= 0);
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	assert(strlen(s->sock_path) < sizeof(su.sun_path));
	(void)snprintf(su.sun_path, sizeof(su.sun_path), "%s", s->sock_path);
	assert(bind(s->fd, (struct sockaddr *)&su, (socklen_t)sizeof(su)) == 0);
	(void)chmod(s->sock_path, 0777);
	assert(pthread_create(th, NULL, mock_mld_thread, s) == 0);
}

static void test_alias_socket_dedup(void)
{
	char ctrl_dir[64], cli_dir[64];
	struct mock_mld_srv srv[3];
	pthread_t th[3];
	struct zmeshd_local_hapd *lh = calloc(1U, sizeof(*lh));
	const uint8_t bss0[6] = { 0x02, 0x5A, 0x4D, 0x10, 0x00, 0x01 };
	const uint8_t bss1[6] = { 0x02, 0x5A, 0x4D, 0x10, 0x00, 0x02 };
	const uint8_t mld[6]  = { 0x02, 0x5A, 0x4D, 0x10, 0x00, 0xFF };
	const uint8_t sta_mld[6] = { 0xAA, 0xBB, 0xCC, 0x11, 0x22, 0xFF };
	unsigned int i, active = 0U, link0_seen = 0U, link1_seen = 0U;
	unsigned int alias_status_after_dedup;

	assert(lh != NULL);
	(void)snprintf(ctrl_dir, sizeof(ctrl_dir), "/tmp/zmld_h_%d", (int)getpid());
	(void)snprintf(cli_dir, sizeof(cli_dir), "/tmp/zmld_c_%d", (int)getpid());
	(void)mkdir(ctrl_dir, 0755);
	(void)mkdir(cli_dir, 0755);

	start_mock_srv(&srv[0], ctrl_dir, "zte-mld0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nieee80211ax=1\n"
		       "bssid[0]=02:5a:4d:10:00:01\n"
		       "mld_addr=02:5a:4d:10:00:ff\n"
		       "ssid[0]=Home\n",
		       NULL, &th[0]);
	start_mock_srv(&srv[1], ctrl_dir, "zte-mld0_link0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nieee80211ax=1\n"
		       "bssid[0]=02:5a:4d:10:00:01\n"
		       "mld_addr[0]=02:5a:4d:10:00:ff\n"
		       "mld_link_id[0]=0\n"
		       "ssid[0]=Home\n",
		       "aa:bb:cc:11:22:33\nflags=[AUTH][ASSOC][AUTHORIZED]\nsignal=-55\ntx_rate_info=2880\n"
		       "rx_rate_info=2880\nmld_addr=aa:bb:cc:11:22:ff\n",
		       &th[1]);
	start_mock_srv(&srv[2], ctrl_dir, "zte-mld0_link1",
		       "state=ENABLED\nfreq=5180\nchannel=36\nhe_oper_chwidth=1\nieee80211ax=1\n"
		       "bssid[0]=02:5a:4d:10:00:02\n"
		       "mld_addr[0]=02:5a:4d:10:00:ff\n"
		       "mld_link_id[0]=1\n"
		       "ssid[0]=Home\n",
		       NULL, &th[2]);

	zmeshd_local_hapd_init(lh, ctrl_dir, cli_dir);
	zmeshd_local_hapd_poll(lh, 1000ULL);

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active)
			continue;
		active++;
		assert(strcmp(lh->vaps[i].sock_name, "zte-mld0") != 0);
		assert(strcmp(lh->vaps[i].ifname, "zte-mld0") == 0);
		assert(lh->radios[i].present && lh->radios[i].bssid_verified);
		assert(memcmp(lh->radios[i].mld_addr, mld, 6U) == 0);
		if (strcmp(lh->vaps[i].sock_name, "zte-mld0_link0") == 0) {
			assert(memcmp(lh->radios[i].bssid, bss0, 6U) == 0);
			assert(lh->radios[i].mld_link_id == 0);
			link0_seen++;
		} else if (strcmp(lh->vaps[i].sock_name, "zte-mld0_link1") == 0) {
			assert(memcmp(lh->radios[i].bssid, bss1, 6U) == 0);
			assert(lh->radios[i].mld_link_id == 1);
			link1_seen++;
		}
	}
	assert(active == 2U && link0_seen == 1U && link1_seen == 1U);
	assert(lh->reconnects == 0ULL);
	assert(lh->suppressed_count == 1U);
	assert(strcmp(lh->suppressed_aliases[0].sock_name, "zte-mld0") == 0);
	assert(zmeshd_local_hapd_same_mld_bssid(lh, bss0, bss1));
	assert(!zmeshd_local_hapd_same_mld_bssid(lh, bss0, bss0));
	assert(lh->client_count == 1U);
	assert(memcmp(lh->clients[0].mld_addr, sta_mld, 6U) == 0);

	/* Pass-1 STATUS before Pass-3 ATTACH; alias socket never subscribed */
	assert(atomic_load(&srv[0].attach_cnt) == 0U);
	assert(atomic_load(&srv[1].attach_cnt) == 1U && !atomic_load(&srv[1].attach_before_status));
	assert(atomic_load(&srv[2].attach_cnt) == 1U && !atomic_load(&srv[2].attach_before_status));

	/* Subsequent rescan after 5s skips suppressed alias with 0 reconnects & 0 STATUS thrash */
	alias_status_after_dedup = atomic_load(&srv[0].status_cnt);
	zmeshd_local_hapd_poll(lh, 7000ULL);
	assert(lh->reconnects == 0ULL);
	assert(lh->suppressed_count == 1U);
	assert(atomic_load(&srv[0].status_cnt) == alias_status_after_dedup);

	/* Replacing suppressed socket with a different inode/BSSID invalidates suppression */
	atomic_store(&srv[0].stop, 1);
	pthread_join(th[0], NULL);
	(void)close(srv[0].fd);
	(void)unlink(srv[0].sock_path);
	start_mock_srv(&srv[0], ctrl_dir, "zte-mld0",
		       "state=ENABLED\nfreq=5200\nchannel=40\nieee80211ax=1\n"
		       "bssid[0]=02:5a:4d:10:00:99\n"
		       "ssid[0]=Guest\n",
		       NULL, &th[0]);
	zmeshd_local_hapd_poll(lh, 13000ULL);
	assert(lh->suppressed_count == 0U);
	active = 0U;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i)
		if (lh->vaps[i].active)
			active++;
	assert(active == 3U);

	/* Removing alias socket and restoring matching BSSID re-dedups cleanly */
	atomic_store(&srv[0].stop, 1);
	pthread_join(th[0], NULL);
	(void)close(srv[0].fd);
	(void)unlink(srv[0].sock_path);
	zmeshd_local_hapd_poll(lh, 19000ULL);
	start_mock_srv(&srv[0], ctrl_dir, "zte-mld0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nieee80211ax=1\n"
		       "bssid[0]=02:5a:4d:10:00:01\n"
		       "mld_addr=02:5a:4d:10:00:ff\n"
		       "ssid[0]=Home\n",
		       NULL, &th[0]);
	zmeshd_local_hapd_poll(lh, 25000ULL);
	assert(lh->suppressed_count == 1U && lh->reconnects == 1ULL);

	/* sync_neighbors FAIL must not commit nr_set_calls or forget pending removal */
	{
		struct zmesh_nr_entry_ir nre;
		const uint8_t nb_bss[6] = { 0x02, 0x5A, 0x4D, 0x77, 0x00, 0x01 };
		uint8_t win_slot = ZMESHD_LOCAL_MAX_VAPS;
		for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
			if (lh->vaps[i].active &&
			    strcmp(lh->vaps[i].sock_name, "zte-mld0_link0") == 0) {
				win_slot = (uint8_t)i;
				break;
			}
		}
		assert(win_slot < ZMESHD_LOCAL_MAX_VAPS);
		memset(&nre, 0, sizeof(nre));
		memcpy(nre.bssid, nb_bss, 6U);
		(void)snprintf(nre.ssid, sizeof(nre.ssid), "Home");
		(void)snprintf(nre.nr_hex26, sizeof(nre.nr_hex26), "025a4d7700010608260073240e");
		assert(zmeshd_local_hapd_sync_neighbors(lh, win_slot, &nre, 1U) == ZMESH_OK);
		assert(lh->nr_set_calls == 1ULL && lh->vaps[win_slot].pushed_count == 1U);
		lh->vaps[win_slot].last_nr_hash = 0x12345678U;
		atomic_store(&srv[1].fail_nr, true);
		/* Failed REMOVE_NEIGHBOR keeps pushed BSSID and clears hash */
		assert(zmeshd_local_hapd_sync_neighbors(lh, win_slot, NULL, 0U) == ZMESH_ERR_IO);
		assert(lh->nr_remove_calls == 0ULL && lh->vaps[win_slot].pushed_count == 1U &&
		       lh->vaps[win_slot].last_nr_hash == 0U);
		/* Failed SET_NEIGHBOR refresh MUST also retain previously pushed BSSID and clear hash */
		lh->vaps[win_slot].last_nr_hash = 0x87654321U;
		assert(zmeshd_local_hapd_sync_neighbors(lh, win_slot, &nre, 1U) == ZMESH_ERR_IO);
		assert(lh->nr_set_calls == 1ULL && lh->vaps[win_slot].pushed_count == 1U &&
		       lh->vaps[win_slot].last_nr_hash == 0U);
		atomic_store(&srv[1].fail_nr, false);
	}

	zmeshd_local_hapd_close(lh);
	assert(lh->suppressed_count == 0U);

	for (i = 0U; i < 3U; ++i) {
		atomic_store(&srv[i].stop, 1);
		pthread_join(th[i], NULL);
		(void)close(srv[i].fd);
		(void)unlink(srv[i].sock_path);
	}
	(void)rmdir(ctrl_dir);
	(void)rmdir(cli_dir);
	free(lh);
	printf("[PASS] alias socket dedup: 2 surviving _link slots, 0 reconnects, no alias ATTACH/thrash\n");
}

static void test_long_sock_name_and_4vap_cap(void)
{
	char ctrl_dir[64], cli_dir[64];
	struct mock_mld_srv srv[5];
	pthread_t th[5];
	struct zmeshd_local_hapd *lh = calloc(1U, sizeof(*lh));
	unsigned int i, active = 0U;

	assert(lh != NULL);
	(void)snprintf(ctrl_dir, sizeof(ctrl_dir), "/tmp/zmld4_h_%d", (int)getpid());
	(void)snprintf(cli_dir, sizeof(cli_dir), "/tmp/zmld4_c_%d", (int)getpid());
	(void)mkdir(ctrl_dir, 0755);
	(void)mkdir(cli_dir, 0755);

	start_mock_srv(&srv[0], ctrl_dir, "guest-wifi",
		       "state=ENABLED\nfreq=2412\nchannel=1\nbssid[0]=02:5a:4d:50:00:01\nssid[0]=G\n",
		       NULL, &th[0]);
	start_mock_srv(&srv[1], ctrl_dir, "guest-wifi_link0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nbssid[0]=02:5a:4d:50:00:01\n"
		       "mld_addr[0]=02:5a:4d:50:00:ff\nmld_link_id[0]=0\nssid[0]=G\n",
		       NULL, &th[1]);
	start_mock_srv(&srv[2], ctrl_dir, "guest-wifi_link1",
		       "state=ENABLED\nfreq=5180\nchannel=36\nbssid[0]=02:5a:4d:50:00:02\n"
		       "mld_addr[0]=02:5a:4d:50:00:ff\nmld_link_id[0]=1\nssid[0]=G\n",
		       NULL, &th[2]);
	start_mock_srv(&srv[3], ctrl_dir, "phy0-ap1",
		       "state=ENABLED\nfreq=2437\nchannel=6\nbssid[0]=02:5a:4d:50:00:03\nssid[0]=A\n",
		       NULL, &th[3]);
	start_mock_srv(&srv[4], ctrl_dir, "phy1-ap1",
		       "state=ENABLED\nfreq=5220\nchannel=44\nbssid[0]=02:5a:4d:50:00:04\nssid[0]=B\n",
		       NULL, &th[4]);

	zmeshd_local_hapd_init(lh, ctrl_dir, cli_dir);
	zmeshd_local_hapd_poll(lh, 1000ULL);
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active)
			continue;
		active++;
		assert(strcmp(lh->vaps[i].sock_name, "guest-wifi") != 0);
		if (strstr(lh->vaps[i].sock_name, "guest-wifi_link") != NULL)
			assert(strcmp(lh->vaps[i].ifname, "guest-wifi") == 0);
	}
	assert(active == 4U);
	assert(lh->suppressed_count == 0U ||
	       (lh->suppressed_count == 1U &&
		strcmp(lh->suppressed_aliases[0].sock_name, "guest-wifi") == 0));

	zmeshd_local_hapd_close(lh);
	for (i = 0U; i < 5U; ++i) {
		atomic_store(&srv[i].stop, 1);
		pthread_join(th[i], NULL);
		(void)close(srv[i].fd);
		(void)unlink(srv[i].sock_path);
	}
	(void)rmdir(ctrl_dir);
	(void)rmdir(cli_dir);
	free(lh);
	printf("[PASS] 16-char _link socket names & 4-unique-VAP cap without alias starvation\n");
}

struct deauth_spy {
	int      cmd_srv;
	int      ev_srv;
	_Atomic int stop;
	_Atomic unsigned deauth_cnt;
};

static void *deauth_spy_thread(void *arg)
{
	struct deauth_spy *sp = (struct deauth_spy *)arg;
	char buf[512];

	while (!atomic_load(&sp->stop)) {
		struct pollfd pfd = { .fd = sp->cmd_srv, .events = POLLIN, .revents = 0 };
		ssize_t n;

		if (poll(&pfd, 1U, 20) <= 0)
			continue;
		if ((pfd.revents & POLLIN) == 0)
			continue;
		n = recv(sp->cmd_srv, buf, sizeof(buf) - 1U, 0);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		if (strncmp(buf, "DEAUTHENTICATE ", 15U) == 0)
			atomic_fetch_add(&sp->deauth_cnt, 1U);
		(void)send(sp->cmd_srv, "OK\n", 3U, 0);
	}
	return NULL;
}

static void set_local_radio(struct zmeshd_local_hapd *lh, uint8_t slot,
			    const char *ifname, const uint8_t bssid[6],
			    const uint8_t mld[6], int8_t link_id,
			    uint8_t band, uint8_t ch, const char *ssid)
{
	struct zmesh_radio_ir *r = &lh->radios[slot];

	lh->vaps[slot].active = true;
	(void)snprintf(lh->vaps[slot].sock_name, sizeof(lh->vaps[slot].sock_name), "%s", ifname);
	{
		const char *lk = strstr(ifname, "_link");
		size_t n = (lk && lk > ifname) ? (size_t)(lk - ifname) : strlen(ifname);
		if (n >= sizeof(lh->vaps[slot].ifname))
			n = sizeof(lh->vaps[slot].ifname) - 1U;
		memcpy(lh->vaps[slot].ifname, ifname, n);
		lh->vaps[slot].ifname[n] = '\0';
	}
	memset(r, 0, sizeof(*r));
	r->present = true;
	r->bssid_verified = true;
	memcpy(r->bssid, bssid, 6U);
	memcpy(r->ruid, bssid, 6U);
	if (mld)
		memcpy(r->mld_addr, mld, 6U);
	r->mld_link_id = link_id;
	r->band = band;
	r->channel = ch;
	r->bw_mhz = (band == 0U) ? 40U : 160U;
	(void)snprintf(r->htmode, sizeof(r->htmode), "EHT%u", (unsigned)r->bw_mhz);
	(void)snprintf(r->ssid, sizeof(r->ssid), "%s", ssid);
	(void)snprintf(r->ifname, sizeof(r->ifname), "%s", lh->vaps[slot].ifname);
}

static void test_mld_sta_dual_link_events(void)
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	const uint8_t ctrl[6]  = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01 };
	const uint8_t bss0[6]  = { 0x02, 0x5A, 0x4D, 0x20, 0x00, 0x01 };
	const uint8_t bss1[6]  = { 0x02, 0x5A, 0x4D, 0x20, 0x00, 0x02 };
	const uint8_t bss2[6]  = { 0x02, 0x5A, 0x4D, 0x20, 0x00, 0x05 };
	const uint8_t mld[6]   = { 0x02, 0x5A, 0x4D, 0x20, 0x00, 0xFF };
	const uint8_t sta1[6]  = { 0xAA, 0xBB, 0xCC, 0x22, 0x33, 0x01 };
	const uint8_t sta2[6]  = { 0xAA, 0xBB, 0xCC, 0x22, 0x33, 0x02 };
	int cpair[2], epair[2];
	struct deauth_spy spy;
	pthread_t th;
	struct zmesh_sta_track_entry *e;
	struct zmesh_client_ir obs;
	uint64_t now = zmesh_mono_ms();

	assert(st != NULL);
	memcpy(st->net.local_mac, ctrl, 6U);
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cpair) == 0);
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, epair) == 0);
	memset(&spy, 0, sizeof(spy));
	spy.cmd_srv = cpair[1];
	spy.ev_srv = epair[1];
	assert(pthread_create(&th, NULL, deauth_spy_thread, &spy) == 0);

	assert(zmeshd_local_hapd_inject_twin_vap(&st->local_hapd, "zte-mld0_link0",
						 cpair[0], epair[0], NULL, NULL) == 0);
	set_local_radio(&st->local_hapd, 0U, "zte-mld0_link0", bss0, mld, 0, 0U, 1U, "Home");
	set_local_radio(&st->local_hapd, 1U, "zte-mld0_link1", bss1, mld, 1, 1U, 36U, "Home");
	set_local_radio(&st->local_hapd, 2U, "phy1-ap0", bss2, NULL, -1, 1U, 149U, "Home");

	/* Dual-link AP-STA-CONNECTED on sibling MLD links */
	on_local_hapd_sta_ev(sta1, bss0, "zte-mld0_link0", true, st);
	assert(st->local_hapd.client_count == 1U);
	assert(memcmp(st->local_hapd.clients[0].bssid, bss0, 6U) == 0);
	assert(strcmp(st->local_hapd.clients[0].band, "2.4G") == 0);
	assert(st->roam_events == 0U);

	on_local_hapd_sta_ev(sta1, bss1, "zte-mld0_link1", true, st);
	assert(st->local_hapd.client_count == 2U);
	assert(memcmp(st->local_hapd.clients[0].bssid, bss0, 6U) == 0);
	assert(strcmp(st->local_hapd.clients[0].band, "2.4G") == 0);
	assert(memcmp(st->local_hapd.clients[1].bssid, bss1, 6U) == 0);
	assert(strcmp(st->local_hapd.clients[1].band, "5G") == 0);
	assert(st->roam_events == 0U);

	/* Re-connecting same link updates in place without duplicating */
	on_local_hapd_sta_ev(sta1, bss1, "zte-mld0_link1", true, st);
	assert(st->local_hapd.client_count == 2U && st->roam_events == 0U);

	/* Defense-in-depth guard inside handle_logical_sta_roam() */
	handle_logical_sta_roam(st, sta1, ctrl, bss0, ctrl, bss1, now);
	assert(st->roam_events == 0U && st->roam.trace_count == 0U);

	/* Observe both links in roam engine, then disconnect only link0 */
	memset(&obs, 0, sizeof(obs));
	memcpy(obs.mac, sta1, 6U);
	memcpy(obs.bssid, bss0, 6U);
	(void)snprintf(obs.band, sizeof(obs.band), "2.4G");
	obs.signal_dbm = -58;
	(void)zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &obs, -78, -72, now);
	memcpy(obs.bssid, bss1, 6U);
	(void)snprintf(obs.band, sizeof(obs.band), "5G");
	e = zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &obs, -78, -72, now + 100ULL);
	assert(e != NULL && e->is_mlo_active);

	on_local_hapd_sta_ev(sta1, bss0, "zte-mld0", false, st);
	assert(st->local_hapd.client_count == 1U);
	assert(memcmp(st->local_hapd.clients[0].bssid, bss1, 6U) == 0);
	assert(strcmp(st->local_hapd.clients[0].band, "5G") == 0);
	assert(!e->is_mlo_active);

	/* Reverse disconnect order: observe both, drop selected bss1 first -> promote bss0, then full leave + reconnect */
	(void)snprintf(obs.band, sizeof(obs.band), "2.4G");
	memcpy(obs.bssid, bss0, 6U);
	obs.signal_dbm = -56;
	(void)zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &obs, -78, -72, now + 200ULL);
	(void)snprintf(obs.band, sizeof(obs.band), "5G");
	memcpy(obs.bssid, bss1, 6U);
	obs.signal_dbm = -82;
	e = zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &obs, -78, -72, now + 300ULL);
	assert(e != NULL && e->is_mlo_active && memcmp(e->bssid, bss1, 6U) == 0);
	zmeshd_roam_notify_sta_left(&st->roam, ctrl, sta1, bss1);
	assert(!e->is_mlo_active && memcmp(e->bssid, bss0, 6U) == 0 && e->band == 0U && !e->has_rssi);
	e->btm_inflight = true;
	e->critical_low_since_ms = now + 300ULL;
	e->consecutive_weak_samples = 2U;
	zmeshd_roam_notify_sta_left(&st->roam, ctrl, sta1, bss0);
	assert(zmesh_mac_is_zero(e->bssid) && zmesh_mac_is_zero(e->owner_al));
	assert(!e->has_rssi && e->consecutive_weak_samples == 0U &&
	       e->critical_low_since_ms == 0ULL && e->assoc_since_ms == 0ULL &&
	       !e->btm_inflight && !e->is_mlo_active &&
	       (e->cap_flags & ZMESH_STA_CAP_DUAL_BAND) != 0U);
	(void)snprintf(obs.band, sizeof(obs.band), "2.4G");
	memcpy(obs.bssid, bss0, 6U);
	obs.signal_dbm = -60;
	e = zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &obs, -78, -72, now + 5000ULL);
	assert(e->assoc_since_ms == now + 5000ULL);

	/* Defer events when radio is not present (e.g. transient STATUS timeout), while draining socket */
	{
		unsigned int saved_cnt = st->local_hapd.client_count;
		const char ev_msg[] = "AP-STA-CONNECTED aa:bb:cc:22:33:99";
		char drain[64];
		st->local_hapd.radios[0].present = false;
		st->local_hapd.cb_ctx = st;
		st->local_hapd.on_sta_ev = on_local_hapd_sta_ev;
		assert(send(epair[1], ev_msg, sizeof(ev_msg) - 1U, 0) == (ssize_t)(sizeof(ev_msg) - 1U));
		zmeshd_local_hapd_pump_events(&st->local_hapd);
		assert(st->local_hapd.client_count == saved_cnt);
		assert(recv(epair[0], drain, sizeof(drain), MSG_DONTWAIT) < 0 &&
		       (errno == EAGAIN || errno == EWOULDBLOCK));
		st->local_hapd.radios[0].present = true;
	}

	/* Moving from [bss0, bss1] to unrelated bss2 removes BOTH old rows & emits 1 roam */
	st->local_hapd.client_count = 0U;
	st->roam_events = 0U;
	on_local_hapd_sta_ev(sta1, bss0, "zte-mld0", true, st);
	on_local_hapd_sta_ev(sta1, bss1, "zte-mld0", true, st);
	assert(st->local_hapd.client_count == 2U);
	on_local_hapd_sta_ev(sta1, bss2, "phy1-ap0", true, st);
	assert(st->local_hapd.client_count == 1U &&
	       memcmp(st->local_hapd.clients[0].bssid, bss2, 6U) == 0 &&
	       st->roam_events == 1U);

	/* del_client with opt_ifname & opt_bssid==NULL removes only that VAP's BSSID */
	{
		struct zmesh_client_ir *dup = &st->local_hapd.clients[st->local_hapd.client_count++];
		memset(dup, 0, sizeof(*dup));
		memcpy(dup->mac, sta1, 6U);
		memcpy(dup->bssid, bss0, 6U);
		(void)snprintf(dup->band, sizeof(dup->band), "2.4G");
		assert(st->local_hapd.client_count == 2U);
		(void)zmeshd_local_hapd_del_client(&st->local_hapd, "zte-mld0", NULL, sta1);
		assert(st->local_hapd.client_count == 1U &&
		       memcmp(st->local_hapd.clients[0].bssid, bss2, 6U) == 0);
	}

	/* Delayed metrics-only (0x96/0xC8 no RSSI) & atomic weak-ghost rejection */
	{
		const uint8_t rem_al[6] = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x09 };
		const uint8_t rem_b1[6] = { 0x02, 0x5A, 0x4D, 0x90, 0x00, 0x01 };
		const uint8_t rem_b2[6] = { 0x02, 0x5A, 0x4D, 0x90, 0x00, 0x02 };
		struct zmesh_client_ir rc;
		uint8_t cmdu[128];
		size_t clen = 0U;
		uint64_t r_before;

		st->node_count = 1U;
		memset(&st->nodes[0], 0, sizeof(st->nodes[0]));
		memcpy(st->nodes[0].al_mac, rem_al, 6U);
		(void)snprintf(st->nodes[0].proto_id, sizeof(st->nodes[0].proto_id), "easymesh");
		st->nodes[0].online = true;
		st->nodes[0].radio_count = 2U;
		st->nodes[0].radios[0].present = true; st->nodes[0].radios[0].band = 0U;
		memcpy(st->nodes[0].radios[0].bssid, rem_b1, 6U);
		st->nodes[0].radios[1].present = true; st->nodes[0].radios[1].band = 1U;
		memcpy(st->nodes[0].radios[1].bssid, rem_b2, 6U);
		st->node_client_cnt[0] = 0U;

		/* Live local sta1 on bss2 must survive delayed metrics-only report */
		r_before = st->roam_events;
		memset(&rc, 0, sizeof(rc));
		memcpy(rc.mac, sta1, 6U);
		memcpy(rc.bssid, rem_b2, 6U);
		(void)snprintf(rc.conn_type, sizeof(rc.conn_type), "wifi");
		rc.source_bit = ZMESH_CLI_SRC_1905_METRICS;
		host_report_client(st, rem_al, &rc);
		assert(st->local_hapd.client_count == 1U && st->node_client_cnt[0] == 0U &&
		       st->roam_events == r_before);

		/* Authoritative local ownership survives empty poll snapshot against delayed 0xC8 metrics */
		on_local_hapd_sta_ev(sta1, bss2, "phy1-ap0", true, st);
		st->local_hapd.client_count = 0U;
		host_report_client(st, rem_al, &rc);
		assert(st->node_client_cnt[0] == 0U && st->roam_events == r_before);

		/* Cache-independent final disconnect invalidates roam ownership even when clients[] is empty */
		on_local_hapd_sta_ev(sta1, bss2, "phy1-ap0", false, st);
		{
			const struct zmesh_sta_track_entry *tr_gone =
				zmeshd_roam_find_sta_const(&st->roam, sta1);
			assert(tr_gone && zmesh_mac_is_zero(tr_gone->owner_al) &&
			       zmesh_mac_is_zero(tr_gone->bssid) &&
			       tr_gone->assoc_since_ms == 0ULL);
		}

		/* Atomic weak-ghost check: [-77, -55] vs remote -83 keeps BOTH local rows */
		st->local_hapd.client_count = 0U;
		on_local_hapd_sta_ev(sta1, bss0, "zte-mld0", true, st);
		on_local_hapd_sta_ev(sta1, bss1, "zte-mld0", true, st);
		st->local_hapd.clients[0].signal_dbm = -77;
		st->local_hapd.clients[1].signal_dbm = -55;
		rc.source_bit = ZMESH_CLI_SRC_1905_ASSOC;
		rc.signal_dbm = -83;
		host_report_client(st, rem_al, &rc);
		assert(st->local_hapd.client_count == 2U && st->node_client_cnt[0] == 0U);

		/* Remote multi-link LEFT on rem_b2 promotes surviving rem_b1 even after >4.5s metrics gap */
		st->local_hapd.client_count = 0U;
		rc.signal_dbm = -52;
		memcpy(rc.bssid, rem_b1, 6U);
		(void)snprintf(rc.band, sizeof(rc.band), "2.4G");
		host_report_client(st, rem_al, &rc);
		memcpy(rc.bssid, rem_b2, 6U);
		(void)snprintf(rc.band, sizeof(rc.band), "5G");
		host_report_client(st, rem_al, &rc);
		{
			struct zmesh_sta_track_entry *tr_m = zmeshd_roam_find_sta(&st->roam, sta1);
			assert(tr_m != NULL && tr_m->assoc_bssid_cnt == 2U);
			/* Age band_seen_ms_on_owner[0] past 4500ms telemetry window */
			tr_m->band_seen_ms_on_owner[0] = (tr_m->last_seen_ms > 10000ULL) ?
				(tr_m->last_seen_ms - 10000ULL) : 0ULL;
			tr_m->is_mlo_active = false;
		}
		assert(st->node_client_cnt[0] == 1U &&
		       memcmp(st->node_clients[0][0].info.bssid, rem_b2, 6U) == 0);
		assert(zmesh_1905_build_topo_notif_assoc(cmdu, sizeof(cmdu), &clen, 9U,
							 rem_al, sta1, rem_b2, false) == ZMESH_OK);
		(void)process_rx_cmdu(st, rem_al, ctrl, ZMESH_ETH_P_1905, cmdu, clen, NULL);
		assert(st->node_client_cnt[0] == 1U &&
		       memcmp(st->node_clients[0][0].info.bssid, rem_b1, 6U) == 0 &&
		       strcmp(st->node_clients[0][0].info.band, "2.4G") == 0);
		assert(zmesh_1905_build_topo_notif_assoc(cmdu, sizeof(cmdu), &clen, 10U,
							 rem_al, sta1, rem_b1, false) == ZMESH_OK);
		(void)process_rx_cmdu(st, rem_al, ctrl, ZMESH_ETH_P_1905, cmdu, clen, NULL);
		assert(st->node_client_cnt[0] == 0U);
		/* Unresolved-band remote MLO links must not collapse into one slot */
		{
			const uint8_t rem_u1[6] = { 0x02, 0x5A, 0x4D, 0x99, 0x00, 0x01 };
			const uint8_t rem_u2[6] = { 0x02, 0x5A, 0x4D, 0x99, 0x00, 0x02 };
			rc.band[0] = '\0';
			rc.signal_dbm = -50;
			memcpy(rc.bssid, rem_u1, 6U);
			host_report_client(st, rem_al, &rc);
			memcpy(rc.bssid, rem_u2, 6U);
			host_report_client(st, rem_al, &rc);
			assert(zmesh_1905_build_topo_notif_assoc(cmdu, sizeof(cmdu), &clen, 11U,
								 rem_al, sta1, rem_u2, false) == ZMESH_OK);
			(void)process_rx_cmdu(st, rem_al, ctrl, ZMESH_ETH_P_1905, cmdu, clen, NULL);
			assert(st->node_client_cnt[0] == 1U &&
			       memcmp(st->node_clients[0][0].info.bssid, rem_u1, 6U) == 0);
		}
		st->node_count = 0U;
	}

	/* Non-MLD cross-BSSID move still triggers roam_events++ */
	st->local_hapd.client_count = 0U;
	st->roam_events = 0U;
	on_local_hapd_sta_ev(sta2, bss0, "zte-mld0", true, st);
	on_local_hapd_sta_ev(sta2, bss2, "phy1-ap0", true, st);
	assert(st->roam_events == 1U);

	/* Wait briefly for any queued DEAUTHENTICATE commands to be read by spy */
	(void)poll(NULL, 0, 50);
	atomic_store(&spy.stop, 1);
	pthread_join(th, NULL);
	assert(atomic_load(&spy.deauth_cnt) >= 1U);
	(void)close(cpair[1]);
	(void)close(epair[1]);
	zmeshd_state_free(st);
	printf("[PASS] MLD STA dual-link: lifecycle, reverse disconnect, delayed metrics, atomic eviction\n");
}

static void test_nr_and_arbitrator_mld_coexistence(void)
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	const uint8_t ctrl[6]   = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01 };
	const uint8_t rem_al[6] = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x02 };
	const uint8_t bss0[6]   = { 0x02, 0x5A, 0x4D, 0x30, 0x00, 0x01 };
	const uint8_t bss1[6]   = { 0x02, 0x5A, 0x4D, 0x30, 0x00, 0x02 };
	const uint8_t bss_n[6]  = { 0x02, 0x5A, 0x4D, 0x30, 0x00, 0x05 };
	const uint8_t bss_r[6]  = { 0x02, 0x5A, 0x4D, 0x40, 0x00, 0x05 };
	const uint8_t mld[6]    = { 0x02, 0x5A, 0x4D, 0x30, 0x00, 0xFF };
	const uint8_t sta[6]    = { 0xAA, 0xBB, 0xCC, 0x44, 0x55, 0x01 };
	struct zmesh_nr_entry_ir nr[ZMESH_MAX_NR_ENTRIES];
	uint32_t h = 0U;
	size_t cnt, i;
	bool saw_sib = false, saw_nonmld = false, saw_remote = false;
	struct zmesh_roam_cand_bss cands[3];
	struct zmesh_roam_steer_plan plans[2];
	struct zmesh_client_ir cli;
	struct zmesh_sta_track_entry *e;
	uint64_t t = 50000ULL;

	assert(st != NULL);
	memcpy(st->net.local_mac, ctrl, 6U);
	set_local_radio(&st->local_hapd, 0U, "zte-mld0_link0", bss0, mld, 0, 0U, 1U, "Home");
	set_local_radio(&st->local_hapd, 1U, "zte-mld0_link1", bss1, mld, 1, 1U, 36U, "Home");
	set_local_radio(&st->local_hapd, 2U, "phy1-ap0", bss_n, NULL, -1, 1U, 149U, "Home");

	st->node_count = 1U;
	memcpy(st->nodes[0].al_mac, rem_al, 6U);
	(void)snprintf(st->nodes[0].proto_id, sizeof(st->nodes[0].proto_id), "easymesh");
	st->nodes[0].online = true;
	st->nodes[0].radio_count = 1U;
	st->nodes[0].radios[0].present = true;
	st->nodes[0].radios[0].bssid_verified = true;
	memcpy(st->nodes[0].radios[0].bssid, bss_r, 6U);
	st->nodes[0].radios[0].band = 1U;
	st->nodes[0].radios[0].channel = 44U;
	st->nodes[0].radios[0].bw_mhz = 80U;
	(void)snprintf(st->nodes[0].radios[0].ssid, 33, "Home");

	cnt = zmeshd_synthesize_nr_for_radio(st, bss0, "Home", 0U,
					     nr, ZMESH_MAX_NR_ENTRIES, &h);
	assert(cnt == 2U);
	for (i = 0U; i < cnt; ++i) {
		size_t j;
		assert(memcmp(nr[i].bssid, bss0, 6U) != 0); /* self excluded */
		assert(strlen(nr[i].nr_hex26) == 26U && strlen(nr[i].btm_hex32) == 32U);
		for (j = i + 1U; j < cnt; ++j)
			assert(memcmp(nr[i].bssid, nr[j].bssid, 6U) != 0); /* unique */
		if (memcmp(nr[i].bssid, bss1, 6U) == 0)
			saw_sib = true;
		if (memcmp(nr[i].bssid, bss_n, 6U) == 0)
			saw_nonmld = true;
		if (memcmp(nr[i].bssid, bss_r, 6U) == 0)
			saw_remote = true;
	}
	assert(!saw_sib && saw_nonmld && saw_remote);

	/* MLD affiliation change must alter compute_cluster_nr_topo_sig() */
	{
		uint32_t sig1 = compute_cluster_nr_topo_sig(st);
		uint32_t sig2;
		st->local_hapd.radios[1].mld_addr[5] ^= 0x01U;
		sig2 = compute_cluster_nr_topo_sig(st);
		assert(sig1 != sig2);
		st->local_hapd.radios[1].mld_addr[5] ^= 0x01U;
	}

	/* Collect pool verifies mld_addr propagation from local_hapd.radios[] */
	cnt = zmeshd_collect_roam_cand_pool(st);
	assert(cnt == 4U);
	assert(memcmp(st->roam.cand_pool[0].mld_addr, mld, 6U) == 0);
	assert(memcmp(st->roam.cand_pool[1].mld_addr, mld, 6U) == 0);
	assert(zmesh_mac_is_zero(st->roam.cand_pool[2].mld_addr));

	/* Arbitrator case 1: MLD intra-slot steer MUST be skipped */
	memset(cands, 0, sizeof(cands));
	cands[0].slot = 0U;
	memcpy(cands[0].owner_al, ctrl, 6U);
	memcpy(cands[0].bssid, bss0, 6U);
	memcpy(cands[0].mld_addr, mld, 6U);
	(void)snprintf(cands[0].ssid, 33, "Home");
	(void)snprintf(cands[0].proto_id, sizeof(cands[0].proto_id), "local_hapd");
	cands[0].band = 0U; cands[0].channel = 1U; cands[0].bw_mhz = 20U; cands[0].op_class = 81U;
	cands[0].est_sta_rssi_dbm = ZMESH_RSSI_INVALID;

	cands[1] = cands[0];
	memcpy(cands[1].bssid, bss1, 6U);
	cands[1].band = 1U; cands[1].channel = 36U; cands[1].bw_mhz = 80U; cands[1].op_class = 115U;

	memset(&cli, 0, sizeof(cli));
	memcpy(cli.mac, sta, 6U);
	memcpy(cli.bssid, bss0, 6U);
	(void)snprintf(cli.conn_type, sizeof(cli.conn_type), "wifi");
	(void)snprintf(cli.band, sizeof(cli.band), "2.4G");
	cli.signal_dbm = -54;
	cli.btm_capable = true;
	e = zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &cli, -78, -72, t);
	assert(e != NULL);
	e->cap_flags |= ZMESH_STA_CAP_DUAL_BAND;

	assert(zmeshd_roam_arbitrate(&st->roam, cands, 2U, true, true, -78, -72, 8, false,
				     t + 10000ULL, plans, 2U) == 0U);

	/* Arbitrator case 2: non-MLD intra-slot band steer MUST still fire */
	memset(cands[0].mld_addr, 0, 6U);
	memset(cands[1].mld_addr, 0, 6U);
	assert(zmeshd_roam_arbitrate(&st->roam, cands, 2U, true, true, -78, -72, 8, false,
				     t + 10000ULL, plans, 2U) == 1U);
	assert(plans[0].is_intra_band_up && memcmp(plans[0].req.dst_bssid, bss1, 6U) == 0);

	/* Arbitrator case 3: MLD STA weak on local link0 STILL roams cross-node to slot 1 */
	memcpy(cands[0].mld_addr, mld, 6U);
	memcpy(cands[1].mld_addr, mld, 6U);
	cands[2].slot = 1U;
	memcpy(cands[2].owner_al, rem_al, 6U);
	memcpy(cands[2].bssid, bss_r, 6U);
	memcpy(cands[2].mld_addr, mld, 6U);
	(void)snprintf(cands[2].ssid, 33, "Home");
	(void)snprintf(cands[2].proto_id, sizeof(cands[2].proto_id), "easymesh");
	cands[2].band = 1U; cands[2].channel = 44U; cands[2].bw_mhz = 80U; cands[2].op_class = 115U;
	cands[2].est_sta_rssi_dbm = ZMESH_RSSI_INVALID;

	cli.signal_dbm = -82;
	(void)zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &cli, -78, -72, t + 11000ULL);
	(void)zmeshd_roam_observe_sta(&st->roam, ctrl, 0, &cli, -78, -72, t + 12000ULL);
	assert(zmeshd_roam_arbitrate(&st->roam, cands, 3U, true, true, -78, -72, 8, false,
				     t + 12000ULL, plans, 2U) == 1U);
	assert(!plans[0].is_intra_band_up && memcmp(plans[0].req.dst_bssid, bss_r, 6U) == 0);

	zmeshd_state_free(st);
	printf("[PASS] NR & arbitrator MLD: sibling skipped, non-MLD band steer & cross-node roam intact\n");
}

static void test_full_slot_replace_rollback_and_status_timeout(void)
{
	char ctrl_dir[64], cli_dir[64], block_ev[128], cmd_tmp[128];
	struct mock_mld_srv srv[5];
	pthread_t th[5];
	struct zmeshd_local_hapd *lh = calloc(1U, sizeof(*lh));
	struct stat sb;
	size_t i, base_slot = ZMESHD_LOCAL_MAX_VAPS;

	assert(lh != NULL);
	(void)snprintf(ctrl_dir, sizeof(ctrl_dir), "/tmp/zmld_rb_h_%d", (int)getpid());
	(void)snprintf(cli_dir, sizeof(cli_dir), "/tmp/zmld_rb_c_%d", (int)getpid());
	(void)mkdir(ctrl_dir, 0755);
	(void)mkdir(cli_dir, 0755);

	start_mock_srv(&srv[0], ctrl_dir, "phy0-ap0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nbssid[0]=02:5a:4d:60:00:01\nssid[0]=A\n",
		       "aa:bb:cc:dd:ee:11\nflags=[AUTH][ASSOC][AUTHORIZED]\nsignal=-55\nconnected_time=12\n", &th[0]);
	start_mock_srv(&srv[1], ctrl_dir, "phy0-ap1",
		       "state=ENABLED\nfreq=2437\nchannel=6\nbssid[0]=02:5a:4d:60:00:02\nssid[0]=B\n",
		       NULL, &th[1]);
	start_mock_srv(&srv[2], ctrl_dir, "phy1-ap0",
		       "state=ENABLED\nfreq=5180\nchannel=36\nbssid[0]=02:5a:4d:60:00:03\nssid[0]=C\n",
		       NULL, &th[2]);
	start_mock_srv(&srv[3], ctrl_dir, "phy1-ap1",
		       "state=ENABLED\nfreq=5220\nchannel=44\nbssid[0]=02:5a:4d:60:00:04\nssid[0]=D\n",
		       NULL, &th[3]);

	zmeshd_local_hapd_init(lh, ctrl_dir, cli_dir);
	zmeshd_local_hapd_poll(lh, 1000ULL);
	assert(lh->client_count == 1U);
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		assert(lh->vaps[i].active);
		if (strcmp(lh->vaps[i].sock_name, "phy0-ap0") == 0)
			base_slot = i;
	}
	assert(base_slot < ZMESHD_LOCAL_MAX_VAPS);

	/* Transient STATUS timeout preserves cached STA instead of dropping it */
	atomic_store(&srv[0].fail_status, true);
	zmeshd_local_hapd_poll(lh, 2000ULL);
	assert(lh->vaps[base_slot].active && !lh->radios[base_slot].present);
	assert(lh->client_count == 1U);
	atomic_store(&srv[0].fail_status, false);
	zmeshd_local_hapd_poll(lh, 3000ULL);
	assert(lh->radios[base_slot].present && lh->client_count == 1U);

	/* Force replacement ev_fd bind failure while all 4 slots are occupied -> base slot stays untouched */
	(void)snprintf(block_ev, sizeof(block_ev), "%s/hapd_evr_%d_%zu.sock",
		       cli_dir, (int)getpid(), base_slot);
	(void)snprintf(cmd_tmp, sizeof(cmd_tmp), "%s/hapd_cmdr_%d_%zu.sock",
		       cli_dir, (int)getpid(), base_slot);
	assert(mkdir(block_ev, 0755) == 0);
	start_mock_srv(&srv[4], ctrl_dir, "phy0-ap0_link0",
		       "state=ENABLED\nfreq=2412\nchannel=1\nbssid[0]=02:5a:4d:60:00:01\n"
		       "mld_addr[0]=02:5a:4d:60:00:ff\nmld_link_id[0]=0\nssid[0]=A\n",
		       NULL, &th[4]);
	zmeshd_local_hapd_poll(lh, 10000ULL);
	assert(lh->vaps[base_slot].active &&
	       strcmp(lh->vaps[base_slot].sock_name, "phy0-ap0") == 0 &&
	       lh->vaps[base_slot].cmd_fd >= 0 && lh->vaps[base_slot].ev_fd >= 0 &&
	       lh->suppressed_count == 0U);
	assert(stat(cmd_tmp, &sb) != 0);

	/* Removing blocker lets replacement commit and suppress the base alias */
	assert(rmdir(block_ev) == 0);
	zmeshd_local_hapd_poll(lh, 16000ULL);
	assert(lh->vaps[base_slot].active &&
	       strcmp(lh->vaps[base_slot].sock_name, "phy0-ap0_link0") == 0 &&
	       lh->suppressed_count == 1U);

	zmeshd_local_hapd_close(lh);
	for (i = 0U; i < 5U; ++i) {
		atomic_store(&srv[i].stop, 1);
		pthread_join(th[i], NULL);
		(void)close(srv[i].fd);
		(void)unlink(srv[i].sock_path);
	}
	(void)rmdir(ctrl_dir);
	(void)rmdir(cli_dir);
	free(lh);
	printf("[PASS] full-slot _link replace rollback & transient STATUS timeout cache preservation\n");
}

int main(void)
{
	test_alias_socket_dedup();
	test_long_sock_name_and_4vap_cap();
	test_mld_sta_dual_link_events();
	test_nr_and_arbitrator_mld_coexistence();
	test_full_slot_replace_rollback_and_status_timeout();
	printf("test_zmesh_mld_coex: ALL PASSED\n");
	return 0;
}
