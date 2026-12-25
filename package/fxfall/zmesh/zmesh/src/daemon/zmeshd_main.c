/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmeshd_main.c — ZMesh Controller Resident Daemon (Pure POSIX C11)
 *
 * Strict architectural boundary:
 *  - Zero vendor protocol code or OUI hardcoding (delegated strictly to zmeshd-ir)
 *  - Zero external shared library dependencies (libubus / libjson-c / libopenssl)
 *  - Linux AF_PACKET + BPF L2 1905.1 I/O + L0 NETLINK_ROUTE reactive roam datapath
 *  - Automatic 1905.1 Topology Discovery / AP-Autoconfig / WSC M1->M2 Registrar
 *  - Platform-neutral Unix Domain Socket JSON-RPC 2.0 + non-blocking roam.d hooks
 *  - All functions strictly <= 1536 B stack frame on AArch64 GCC 14.3.0 -Os
 */
#include "zmesh_1905.h"
#include "zmeshd_datapath.h"
#include "zmeshd_ipc.h"
#include "zmeshd_ir.h"
#include "zmeshd_local_hapd.h"
#include "zmeshd_net.h"
#include "zmeshd_roam.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define ZMESH_NOINLINE __attribute__((noinline))
#else
#define ZMESH_NOINLINE
#endif

/* Standard EasyMesh TLV 0x96 helper provided by zmesh_1905.c */
extern bool zmesh_1905_parse_sta_link_metrics(const uint8_t *val, size_t len,
					      struct zmesh_client_ir *out);

#define ZMESH_BEACON_INTERVAL_MS     10000ULL
#define ZMESH_TOPO_QUERY_INTERVAL_MS 30000ULL
#define ZMESH_NODE_TIMEOUT_MS        60000ULL
#define ZMESH_TICK_INTERVAL_MS       500ULL
#define ZMESH_MAX_REMOTE_CLIENTS     64U
#define ZMESH_REASM_SLOTS            8U
#define ZMESH_REASM_BUF_SZ           16384U
#define ZMESH_REASM_TIMEOUT_MS       4000ULL
#define ZMESH_1905_FRAG_MAX          1470U
#define ZMESH_UNBIND_HOLD_MS         3600000ULL
#define ZMESHD_CONF_MAX              262144U
#define ZMESH_MAX_HOOK_PROCS         4U
#define ZMESH_NR_DEBOUNCE_MS         3000ULL
/* Unicast Renews to a node that has not fetched the Wi-Fi profile (renew_tick) */
#define ZMESH_RENEW_TRIES_EXT        10U  /* zmesh-agent */
#define ZMESH_RENEW_TRIES_STD        3U   /* any other 1905 agent */
#define ZMESH_RENEW_WAIT_MS          10000U
#define ZMESH_RENEW_HEARD_MS         (ZMESH_TOPO_QUERY_INTERVAL_MS + 5000ULL)
#define ZMESH_RENEW_2G               0x01U  /* as WSC RF Bands */
#define ZMESH_RENEW_5G               0x02U
#define ZMESH_RENEW_BANDS            (ZMESH_RENEW_2G | ZMESH_RENEW_5G)
#define ZMESH_DBG_FRAMES_MAX         32U
#define ZMESH_DBG_FRAME_CAP          192U

typedef enum {
	ZMESH_11R_OFF  = 0,
	ZMESH_11R_ON   = 1,
	ZMESH_11R_AUTO = 2
} zmesh_11r_mode_t;

static inline bool zmesh_role_is_controller(zmesh_role_t role)
{
	return role != ZMESH_ROLE_AGENT;
}

struct zmeshd_roam_cfg {
	bool             smart_connect;
	bool             mlo_enable;
	bool             band_steering;
	bool             roam_11k;
	bool             roam_11v;
	zmesh_11r_mode_t roam_11r_mode;
	uint16_t         mobility_domain;
	bool             ft_over_ds;
	int8_t           roam_rssi_2g;
	int8_t           roam_rssi_5g;
	int8_t           roam_rssi_threshold;
	int8_t           roam_hysteresis;
	uint16_t         roam_cooldown_sec;
	bool             roam_auto_steer;
	bool             roam_force;
	bool             fast_roam_offload;
};

#define ZMESH_SIGNAL_STALE_MS   15000U
#define ZMESH_CLIENT_TIMEOUT_MS 90000U
#define ZMESH_METRICS_KEEP_MS   15000U

struct zmesh_remote_sta {
	struct zmesh_client_ir info;
	uint64_t               last_seen_ms;
	uint64_t               signal_ms;    /* when info.signal_dbm was measured */
	uint64_t               metrics_ms;   /* last 1905 metrics report, 0 = none */
	int64_t                assoc_ms;     /* when it associated, 0 = not known */
	uint8_t                source_mask;
	uint8_t                pend_bssid[6]; /* unlisted BSSID of the last metrics report */
	uint32_t               pend_bssid_seq;
	uint8_t                pend_src_mac[6];
	uint16_t               pend_msg_type;
	uint16_t               pend_mid;
	bool                   pend_has_id;
};

struct zmesh_m2_bss_cap {
	bool    used;
	uint8_t mac[6];
	uint8_t bss_cnt[2]; /* 0 = not recorded/uncapped, 1..ZMESH_HOST_BSS_MAX */
};

struct zmesh_enroll_alias {
	bool    used;
	uint8_t src_mac[6];
	uint8_t enrollee_mac[6];
};

struct zmesh_cmdu_reasm {
	bool     active;
	uint8_t  src_mac[6];
	uint16_t msg_type;
	uint16_t mid;
	uint8_t  next_fid;
	uint64_t ts_ms;
	size_t   len;
	size_t   mid_tlv_rem;
	uint8_t  buf[ZMESH_REASM_BUF_SZ];
};

struct zmesh_cred_entry {
	bool                   used;
	uint8_t                al_mac[6];
	struct zmesh_node_cred cred;
};

struct zmesh_unbind_entry {
	bool     active;
	uint8_t  al_mac[6];
	uint64_t until_ms;
};

/* Has the node fetched the current Wi-Fi profile? See renew_tick(). */
struct zmesh_node_renew {
	uint8_t  bands;     /* ZMESH_RENEW_BANDS it got an M2 for since the profile was loaded */
	bool     assumed_all; /* non-ZTE single-band M1 before topology reveals 2nd band */
	bool     all_bss;   /* stock ZTE: with zte_acd its M2s carry Guest and IoT too */
	bool     bh;        /* its M2s carry the wireless backhaul settings */
	bool     rcfg;      /* its M2s carry the radio settings and 11k/11v */
	bool     online;    /* as of the last tick */
	uint8_t  tries;     /* unicast Renews since the profile was loaded */
	uint64_t next_ms;
};

/* Radio settings of a node (zmeshd.json, zmesh.node.action), by AL-MAC */
struct zmesh_node_rcfg {
	uint8_t                   al_mac[6];
	uint8_t                   count;
	struct zmesh_radio_cfg_ir r[ZMESH_MAX_RADIO_CFG];
};

/* More about a node than struct zmesh_node_ir has */
struct zmesh_node_ext {
	uint32_t caps;         /* ZMESH_EXT_CAP_* it announced */
	uint32_t policy;       /* intent_policy() of the last INTENT_DELTA, 0 = none */
	bool     radio_state;  /* sends RADIO_STATE: no other frame describes its radios */
	bool     down;         /* age_nodes() has seen it offline */
};

struct zmesh_dbg_frame {
	uint64_t ts_ms;
	uint8_t  src_mac[6];
	uint16_t msg_type;
	uint16_t raw_len;
	uint16_t cap_len;
	uint8_t  bytes[ZMESH_DBG_FRAME_CAP];
	char     summary[64];
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

struct zmeshd_state {
	struct zmeshd_ir_ctx       ir;
	struct zmeshd_net          net;
	struct zmeshd_datapath     dp;
	struct zmeshd_local_hapd   local_hapd;
	struct zmeshd_roam_engine  roam;
	struct zmeshd_roam_cfg     roam_cfg;
	struct zmesh_wsc_session   wsc_sess;
	char                       sock_path[160];
	char                       conf_path[160];
	char                       mod_dir[160];
	char                       profile_dir[160];
	char                       hook_dir[160];
	char                       bridge[32];
	char                       local_ip[46];
	char                       default_user[32];
	char                       default_pass[65];
	bool                       cli_psk_set;
	bool                       cli_ubus_pass_set;
	bool                       wps_gate;
	char                       trusted_ports[8][16];
	size_t                     trusted_port_count;
	uint8_t                    enrolled[ZMESH_MAX_NODES][6];
	size_t                     enrolled_count;
	struct zmesh_enroll_alias  enroll_aliases[ZMESH_MAX_NODES];
	char                       enroll_path[160];
	uint8_t                    wsc_deny_macs[4][6];
	uint64_t                   wsc_deny_ts[4];
	struct zmesh_cred_entry    creds[ZMESH_MAX_NODES];
	struct zmesh_unbind_entry  unbound[ZMESH_MAX_NODES];
	uint64_t                   last_ip_refresh_ms;
	uint16_t                   udp_port;
	zmesh_role_t               role;
	uint64_t                   boot_ms;
	uint64_t                   last_beacon_ms;
	uint64_t                   last_topo_query_ms;
	uint64_t                   last_tick_ms;
	uint64_t                   pair_until_ms;
	uint16_t                   mid_seq;
	uint32_t                   rx_cmdu_seq;
	uint8_t                    rx_cmdu_src[6];
	uint16_t                   rx_cmdu_msg_type;
	uint16_t                   rx_cmdu_mid;
	struct zmesh_cmdu_reasm    reasm[ZMESH_REASM_SLOTS];
	uint8_t                    tx_frag_buf[4096];
	uint8_t                    topo_resp_tlvs[4096];
	struct zmesh_nr_entry_ir   nr_scratch[ZMESH_MAX_NR_ENTRIES];
	uint32_t                   last_topo_nr_sig;
	uint64_t                   nr_dirty_since_ms;
	bool                       nr_sync_pending;
	bool                       effective_11r;
	bool                       has_hetero_11r;
	bool                       boot_had_hetero;
	bool                       ft_state_inited;
	bool                       allow_local_wifi_exec;
	bool                       ft_files_persisted;
	bool                       last_persisted_11r;
	bool                       last_persisted_hetero;
	uint16_t                   last_persisted_mdid;
	char                       ft_block_reason[64];
	char                       last_persisted_reason[64];
	char                       ft_runtime_path[160];
	char                       cluster_state_path[160];
	int8_t                     node_ft_pushed[ZMESH_MAX_NODES];
	uint16_t                   node_ft_mdid[ZMESH_MAX_NODES];
	struct zmesh_node_renew    node_renew[ZMESH_MAX_NODES]; /* parallel to nodes[] */
	bool                       node_wsc_m2_sent[ZMESH_MAX_NODES]; /* parallel to nodes[] */
	uint32_t                   profile_crc; /* names and keys node_renew[] is about */
	uint32_t                   profile_crc_all; /* the same with what zte_acd adds */
	uint32_t                   profile_crc_bh; /* wireless backhaul settings */
	uint32_t                   profile_policy; /* 11k, 11v and mobility domain */
	struct zmesh_node_ext      node_ext[ZMESH_MAX_NODES]; /* parallel to nodes[] */
	struct zmesh_node_rcfg     node_rcfg[ZMESH_MAX_NODES];
	size_t                     node_rcfg_count;
	uint8_t                    bands_off;	/* bit per band: off on every node */
	struct zmesh_wsc_backhaul  bh;	/* for the slaves, present: not wired only */
	uint64_t                   ft_transitions;
	uint64_t                   last_hapd_poll_ms;
	uint64_t                   nr_sync_pushes;
	struct zmesh_node_ir       nodes[ZMESH_MAX_NODES];
	struct zmesh_remote_sta    node_clients[ZMESH_MAX_NODES][ZMESH_MAX_REMOTE_CLIENTS];
	uint8_t                    node_client_cnt[ZMESH_MAX_NODES];
	/* BSSs of the node's last AP Operational BSS TLV; count 0 = not known */
	uint8_t                    node_bss[ZMESH_MAX_NODES][ZMESH_MAX_VAPS][6];
	uint8_t                    node_bss_radio[ZMESH_MAX_NODES][ZMESH_MAX_VAPS];
	uint8_t                    node_bss_cnt[ZMESH_MAX_NODES];
	uint8_t                    node_if_macs[ZMESH_MAX_NODES][8][6];
	uint8_t                    node_if_mac_cnt[ZMESH_MAX_NODES];
	uint64_t                   node_cap_query_ms[ZMESH_MAX_NODES];
	uint8_t                    node_cap_retries[ZMESH_MAX_NODES];
	bool                       node_backhaul_inferred[ZMESH_MAX_NODES];
	size_t                     node_count;
	struct zmesh_intent_ir     intent;

	/*
	 * Fronthaul handed to agents: per-band BSS list in M2 TLV order and
	 * the primary BSS policy, read by OEM modules through the host API.
	 * fh.band[] is rebuilt from intent + fh_cfg by fronthaul_rebuild().
	 */
	struct zmesh_host_fronthaul fh;
	struct zmesh_host_fronthaul acd_fh_scratch;
	struct zmesh_m2_bss_cap    m2_bss_caps[ZMESH_MAX_NODES];
	struct {
		char                   essid_suffix[17]; /* split-band 5G default suffix */
		struct zmesh_host_bss  guest;    /* ssid[0] == 0: off */
		struct zmesh_host_bss  iot;      /* ssid[0] == 0: off */
		bool                   hidden;
		uint8_t                acl_policy;
		/*
		 * zte_acd (default off): stock ZTE agents get the multi-BSS M2
		 * with their own M1 Manufacturer, which starts their ACD
		 * vendor queries, and answers to those. Off: neither, every
		 * agent gets the single-TLV M2 and ACD queries are ignored.
		 */
		bool                   zte_acd;
	} fh_cfg;
	uint8_t                    m2_tlv_buf[2560];
	struct zmesh_intent_ir     m2_intents[ZMESH_HOST_BSS_MAX];

	/* Async roam.d child PID slots (WNOHANG reaped, capped at 4) */
	pid_t                      hook_pids[ZMESH_MAX_HOOK_PROCS];
	uint64_t                   hook_drops;

	/* Off-stack scratch buffers keeping all functions <= 1536 B stack frame */
	uint8_t                    rx_pkt_buf[1600];
	struct zmesh_tlv_index     rx_tlvs;
	struct zmesh_ir_event      rx_ev;
	struct zmesh_node_ir       rx_wnode;
	struct zmesh_tx_frame      rpc_tx;
	char                       rpc_hex_buf[3200];

	/* Lightweight ring buffer of last 32 interesting RX CMDUs (zmesh.debug.frames) */
	struct zmesh_dbg_frame     dbg_frames[ZMESH_DBG_FRAMES_MAX];
	uint32_t                   dbg_frame_head;
	uint32_t                   dbg_frame_count;

	uint64_t                   rpc_count;
	uint64_t                   roam_events;
	uint64_t                   roam_hooks_ran;
	char                       last_roam_mac[20];
	uint64_t                   last_roam_ms;
	uint64_t                   wsc_handshakes;
	uint64_t                   sync_count;
};

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		g_reload = 1;
	else
		g_stop = 1;
}

static void ensure_parent_dir(const char *path)
{
	char tmp[160];
	char *slash;

	if (!path || strlen(path) >= sizeof(tmp))
		return;
	(void)snprintf(tmp, sizeof(tmp), "%s", path);
	slash = strrchr(tmp, '/');
	if (slash && slash != tmp) {
		*slash = '\0';
		(void)mkdir(tmp, 0755);
	}
}

static const char *json_find_key_val(const char *json, const char *key)
{
	char pat[64];
	const char *cur, *p;
	size_t pat_len;

	if (!json || !key || !key[0])
		return NULL;
	(void)snprintf(pat, sizeof(pat), "\"%s\"", key);
	pat_len = strlen(pat);
	cur = json;
	while ((p = strstr(cur, pat)) != NULL) {
		const char *after = p + pat_len;
		while (*after == ' ' || *after == '\t')
			after++;
		if (*after == ':') {
			after++;
			while (*after == ' ' || *after == '\t')
				after++;
			return after;
		}
		cur = p + pat_len;
	}
	return NULL;
}

static bool json_get_str(const char *json, const char *key, char *out, size_t out_sz)
{
	const char *p, *q;
	size_t n = 0U;

	if (!out || out_sz == 0U)
		return false;
	p = json_find_key_val(json, key);
	if (!p || *p != '"')
		return false;
	p++;
	for (q = p; *q && *q != '"'; ++q) {
		if (*q == '\\' && q[1])
			++q;
		if (n + 1U < out_sz)
			out[n++] = *q;
	}
	out[n] = '\0';
	return (*q == '"');
}

static bool json_get_int(const char *json, const char *key, int *out)
{
	const char *p;
	char *end = NULL;
	long v;

	if (!out)
		return false;
	p = json_find_key_val(json, key);
	if (!p)
		return false;
	if (*p == '"')
		p++;
	v = strtol(p, &end, 10);
	if (end == p)
		return false;
	*out = (int)v;
	return true;
}

static bool json_get_bool(const char *json, const char *key, bool *out)
{
	const char *p;

	if (!out)
		return false;
	p = json_find_key_val(json, key);
	if (!p)
		return false;
	if (*p == '"')
		p++;
	if (strncmp(p, "true", 4U) == 0 || *p == '1') {
		*out = true;
		return true;
	}
	if (strncmp(p, "false", 5U) == 0 || *p == '0') {
		*out = false;
		return true;
	}
	return false;
}

static uint8_t parse_encryption_akm(const char *enc)
{
	if (!enc || !enc[0] || strcasecmp(enc, "sae-mixed") == 0 ||
	    strcasecmp(enc, "psk2+sae") == 0 || strcasecmp(enc, "wpa2+wpa3") == 0)
		return ZMESH_AKM_PSK2_SAE;
	if (strcasecmp(enc, "sae-compat") == 0)
		return ZMESH_AKM_SAE_COMPAT;
	if (strcasecmp(enc, "sae") == 0 || strcasecmp(enc, "wpa3") == 0)
		return ZMESH_AKM_SAE;
	if (strcasecmp(enc, "none") == 0 || strcasecmp(enc, "open") == 0)
		return ZMESH_AKM_OPEN;
	if (strcasecmp(enc, "psk2") == 0 || strncasecmp(enc, "psk2+", 5U) == 0 ||
	    strcasecmp(enc, "psk-mixed") == 0 || strcasecmp(enc, "wpa2") == 0)
		return ZMESH_AKM_PSK2;
	return ZMESH_AKM_PSK2_SAE;
}

static void init_default_roam_cfg(struct zmeshd_roam_cfg *rc)
{
	memset(rc, 0, sizeof(*rc));
	rc->smart_connect       = true;
	rc->mlo_enable          = true;
	rc->band_steering       = true;
	rc->roam_11k            = true;
	rc->roam_11v            = true;
	rc->roam_11r_mode       = ZMESH_11R_AUTO;
	rc->mobility_domain     = 0x5A4DU;
	rc->ft_over_ds          = false;
	rc->roam_rssi_2g        = -78;
	rc->roam_rssi_5g        = -72;
	rc->roam_rssi_threshold = -72;
	rc->roam_hysteresis     = 8;
	rc->roam_cooldown_sec   = 45U;
	rc->roam_auto_steer     = true;
	rc->roam_force          = false;
	rc->fast_roam_offload   = true;
}

static void fh_bss_set(struct zmesh_host_bss *b, const char *ssid,
		       const char *pass, uint8_t akm, uint8_t kind)
{
	memset(b, 0, sizeof(*b));
	(void)snprintf(b->ssid, sizeof(b->ssid), "%.32s", ssid ? ssid : "");
	/* An open BSS holds no key: split-band 5G could inherit the 2.4G one */
	if (pass && (akm & ZMESH_AKM_OPEN) == 0U)
		(void)snprintf(b->passphrase, sizeof(b->passphrase), "%.64s", pass);
	b->akm_mask = akm;
	b->kind = kind;
}

/*
 * Rebuild the per-band BSS lists from the intent and the fronthaul config,
 * in the layout sync-local-wifi.uc gives the local radios: primary on every
 * band; with dual-band unification off (intent.split_band) 5G takes
 * ssid_5g / passphrase_5g / encryption_5g, falling back to ssid + suffix,
 * the 2.4G key and encryption, and 6G takes the 5gh values, falling back
 * to the 5G ones and ssid + "-6G". Guest on 2.4G and 5G, IoT on 2.4G only.
 * Hidden and the MAC ACL apply to the primary BSS only.
 */
static void fh_primary_set(const struct zmeshd_state *st, unsigned int b,
			   struct zmesh_host_bss *p)
{
	const struct zmesh_intent_ir *in = &st->intent;
	const char *ssid = in->ssid, *pass = in->passphrase;
	uint8_t akm = in->akm_mask;
	char dflt[33];

	if (in->split_band && b >= 1U) {
		if (b == 2U && in->ssid_5gh[0])
			ssid = in->ssid_5gh;
		else if (in->ssid_5g[0])
			ssid = in->ssid_5g;
		else {
			const char *sfx = (b == 2U) ? "-6G" : st->fh_cfg.essid_suffix;

			(void)snprintf(dflt, sizeof(dflt), "%.*s%s",
				       (int)(32U - strlen(sfx)), in->ssid, sfx);
			ssid = dflt;
		}
		if (b == 2U && in->passphrase_5gh[0])
			pass = in->passphrase_5gh;
		else if (in->passphrase_5g[0])
			pass = in->passphrase_5g;
		if (b == 2U && in->akm_mask_5gh != 0U)
			akm = in->akm_mask_5gh;
		else if (in->akm_mask_5g != 0U)
			akm = in->akm_mask_5g;
	}
	fh_bss_set(p, ssid, pass, akm, ZMESH_HOST_BSS_PRIMARY);
}

static void fronthaul_rebuild(struct zmeshd_state *st)
{
	unsigned int b;

	for (b = 0U; b < ZMESH_HOST_BANDS; ++b) {
		struct zmesh_host_band *hb = &st->fh.band[b];
		struct zmesh_host_bss *p = &hb->bss[0];

		memset(hb, 0, sizeof(*hb));
		fh_primary_set(st, b, p);
		p->hidden = st->fh_cfg.hidden;
		p->acl_policy = (st->fh.acl_cnt > 0U) ? st->fh_cfg.acl_policy :
							 ZMESH_HOST_ACL_OFF;
		hb->bss_count = 1U;
		if (b <= 1U && st->fh_cfg.guest.ssid[0] != '\0')
			hb->bss[hb->bss_count++] = st->fh_cfg.guest;
		if (b == 0U && st->fh_cfg.iot.ssid[0] != '\0')
			hb->bss[hb->bss_count++] = st->fh_cfg.iot;
	}
}

static uint8_t extra_bss_akm(const char *key)
{
	/* sync-local-wifi.uc: psk2 with a key of 8+ chars, else open */
	return (key && strlen(key) >= 8U) ? ZMESH_AKM_PSK2 : ZMESH_AKM_OPEN;
}

/*
 * Fronthaul keys of zmeshd.json. zmeshd.init always writes them, so a
 * reload clears what was removed from UCI.
 */
static void load_fronthaul_config(struct zmeshd_state *st, const char *buf)
{
	char s[80], k[80];
	int iv = 0;
	bool bv = false;
	const char *am;

	memset(&st->fh_cfg, 0, sizeof(st->fh_cfg));
	if (!json_get_str(buf, "essid_suffix", s, sizeof(s)))
		s[0] = '\0';
	(void)snprintf(st->fh_cfg.essid_suffix, sizeof(st->fh_cfg.essid_suffix), "%.16s",
		       s[0] ? s : "-5G");
	if (json_get_str(buf, "guest_ssid", s, sizeof(s)) && s[0]) {
		if (!json_get_str(buf, "guest_key", k, sizeof(k)))
			k[0] = '\0';
		fh_bss_set(&st->fh_cfg.guest, s, k, extra_bss_akm(k), ZMESH_HOST_BSS_GUEST);
	}
	if (json_get_str(buf, "iot_ssid", s, sizeof(s)) && s[0]) {
		if (!json_get_str(buf, "iot_key", k, sizeof(k)))
			k[0] = '\0';
		fh_bss_set(&st->fh_cfg.iot, s, k, extra_bss_akm(k), ZMESH_HOST_BSS_IOT);
	}
	if (json_get_bool(buf, "hidden", &bv))
		st->fh_cfg.hidden = bv;
	st->fh.wifi5_compat = (json_get_bool(buf, "wifi5_compat", &bv) && bv);
	st->fh_cfg.zte_acd = (json_get_bool(buf, "zte_acd", &bv) && bv);
	st->fh.beacon_int_ms = 100U;
	if (json_get_int(buf, "beacon_interval", &iv) && iv >= 20 && iv <= 1000)
		st->fh.beacon_int_ms = (uint16_t)iv;
	memset(st->fh.txpower_pct, 0, sizeof(st->fh.txpower_pct));
	if (json_get_int(buf, "txpower_2g", &iv) && iv >= 1 && iv <= 100)
		st->fh.txpower_pct[0] = (uint8_t)iv;
	if (json_get_int(buf, "txpower_5g", &iv) && iv >= 1 && iv <= 100)
		st->fh.txpower_pct[1] = (uint8_t)iv;
	if (json_get_int(buf, "txpower_6g", &iv) && iv >= 1 && iv <= 100)
		st->fh.txpower_pct[2] = (uint8_t)iv;
	st->fh.max_hop = 4U;
	if (json_get_int(buf, "max_hop", &iv) && iv >= 1)
		st->fh.max_hop = (iv > 8) ? 8U : (uint8_t)iv;
	st->fh_cfg.acl_policy = ZMESH_HOST_ACL_OFF;
	if (json_get_str(buf, "acl_mode", s, sizeof(s))) {
		if (strcmp(s, "allow") == 0)
			st->fh_cfg.acl_policy = ZMESH_HOST_ACL_ALLOW;
		else if (strcmp(s, "deny") == 0)
			st->fh_cfg.acl_policy = ZMESH_HOST_ACL_DENY;
	}

	st->fh.acl_cnt = 0U;
	st->fh.acl_cfg_cnt = 0U;
	am = json_find_key_val(buf, "acl_macs");
	if (am && *am == '[') {
		const char *q = am + 1;
		unsigned int bad = 0U;

		for (;;) {
			const char *qs, *qe;
			uint8_t mac[6];
			char ms[24];
			size_t len;

			while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r' || *q == ',')
				q++;
			if (*q != '"')
				break;
			qs = q + 1;
			qe = strchr(qs, '"');
			if (!qe)
				break;
			len = (size_t)(qe - qs);
			q = qe + 1;
			if (len >= sizeof(ms)) {
				bad++;
				continue;
			}
			memcpy(ms, qs, len);
			ms[len] = '\0';
			if (!zmesh_parse_mac(ms, mac)) {
				bad++;
				continue;
			}
			if (st->fh.acl_cfg_cnt < 0xFFFFU)
				st->fh.acl_cfg_cnt++;
			if (st->fh.acl_cnt < ZMESH_HOST_ACL_MAX)
				memcpy(st->fh.acl_macs[st->fh.acl_cnt++], mac, 6U);
		}
		if (bad)
			fprintf(stderr, "zmeshd: acl_macs: %u entries are not MAC addresses, ignored\n",
				bad);
		if (st->fh.acl_cfg_cnt > st->fh.acl_cnt)
			fprintf(stderr,
				"zmeshd: acl_macs: %u entries configured, only the first %u are "
				"mirrored to agents (limit %u)\n",
				(unsigned)st->fh.acl_cfg_cnt, (unsigned)st->fh.acl_cnt,
				(unsigned)ZMESH_HOST_ACL_MAX);
	}
	zmesh_wipe_secret(k, sizeof(k));
	fronthaul_rebuild(st);
}

static const struct zmesh_node_rcfg *rcfg_find(const struct zmesh_node_rcfg *tab, size_t cnt,
					       const uint8_t al_mac[6])
{
	size_t i;

	for (i = 0U; i < cnt; ++i)
		if (memcmp(tab[i].al_mac, al_mac, 6U) == 0)
			return &tab[i];
	return NULL;
}

static const struct zmesh_radio_cfg_ir *rcfg_band(const struct zmesh_node_rcfg *n,
						  uint8_t band, uint8_t subband)
{
	uint8_t i;

	for (i = 0U; n && i < n->count; ++i)
		if (n->r[i].band == band && n->r[i].subband == subband)
			return &n->r[i];
	return NULL;
}

/* Replace the settings of one band of a node; set == 0: no longer managed */
static bool rcfg_put(struct zmesh_node_rcfg *tab, size_t *cnt, const uint8_t al_mac[6],
		     const struct zmesh_radio_cfg_ir *rc)
{
	struct zmesh_node_rcfg *n = NULL;
	size_t i;
	uint8_t b;

	for (i = 0U; !n && i < *cnt; ++i)
		if (memcmp(tab[i].al_mac, al_mac, 6U) == 0)
			n = &tab[i];
	if (!n) {
		if (rc->set == 0U)
			return true;
		if (*cnt >= ZMESH_MAX_NODES)
			return false;
		n = &tab[(*cnt)++];
		memset(n, 0, sizeof(*n));
		memcpy(n->al_mac, al_mac, 6U);
	}
	for (b = 0U; b < n->count; ++b)
		if (n->r[b].band == rc->band && n->r[b].subband == rc->subband)
			break;
	if (rc->set != 0U) {
		if (b == n->count) {
			if (b >= ZMESH_MAX_RADIO_CFG)
				return false;
			n->count++;
		}
		n->r[b] = *rc;
	} else if (b < n->count) {
		n->r[b] = n->r[--n->count];
		if (n->count == 0U)
			*n = tab[--(*cnt)];
	}
	return true;
}

static bool rcfg_same(const struct zmesh_node_rcfg *a, const struct zmesh_node_rcfg *b)
{
	uint8_t i;

	if ((a ? a->count : 0U) != (b ? b->count : 0U))
		return false;
	for (i = 0U; a && i < a->count; ++i) {
		const struct zmesh_radio_cfg_ir *x = &a->r[i];
		const struct zmesh_radio_cfg_ir *y = rcfg_band(b, x->band, x->subband);

		if (!y || x->set != y->set || x->channel != y->channel ||
		    x->txpower_dbm != y->txpower_dbm || x->power_level != y->power_level ||
		    x->disabled != y->disabled || strcmp(x->htmode, y->htmode) != 0)
			return false;
	}
	return true;
}

/* The settings of a node together with the bands that are off on every node */
static void rcfg_effective(const struct zmeshd_state *st, const uint8_t al_mac[6],
			   struct zmesh_node_rcfg *out)
{
	static const uint8_t slot[ZMESH_MAX_RADIO_CFG][2] = { { 0U, 0U }, { 1U, 0U }, { 1U, 1U }, { 2U, 0U } };
	const struct zmesh_node_rcfg *n = rcfg_find(st->node_rcfg, st->node_rcfg_count, al_mac);
	uint8_t b, i;

	memset(out, 0, sizeof(*out));
	if (n)
		*out = *n;
	for (b = 0U; b < ZMESH_MAX_RADIO_CFG; ++b) {
		if ((st->bands_off & (1U << slot[b][0])) == 0U)
			continue;
		for (i = 0U; i < out->count; ++i)
			if (out->r[i].band == slot[b][0] && out->r[i].subband == slot[b][1])
				break;
		if (i == ZMESH_MAX_RADIO_CFG)
			continue;
		if (i == out->count) {
			memset(&out->r[i], 0, sizeof(out->r[i]));
			out->r[i].band    = slot[b][0];
			out->r[i].subband = slot[b][1];
			out->count++;
		}
		out->r[i].disabled = true;
		out->r[i].set |= ZMESH_SET_DISABLED;
	}
}

/* "2g", "5g", "5gh" (second 5G radio), "6g" and the names LuCI shows */
static bool parse_band_str(const char *s, uint8_t *band, uint8_t *subband)
{
	*subband = 0U;
	if (!s || !s[0])
		return false;
	if (strcasecmp(s, "2g") == 0 || strcasecmp(s, "2.4g") == 0 ||
	    strcasecmp(s, "24g") == 0 || strcmp(s, "0") == 0)
		*band = 0U;
	else if (strcasecmp(s, "5g") == 0 || strcmp(s, "1") == 0)
		*band = 1U;
	else if (strcasecmp(s, "5gh") == 0)
		*band = *subband = 1U;
	else if (strcasecmp(s, "6g") == 0 || strcmp(s, "2") == 0)
		*band = 2U;
	else
		return false;
	return true;
}

/*
 * Band and radio settings of a JSON object into act: act->set has a bit for
 * every key that is there. Returns "" or what is wrong.
 */
static const char *parse_radio_keys(const char *json, struct zmesh_action_ir *act)
{
	char s[16];
	int iv = 0;
	bool bv = false;

	if (!json_get_str(json, "band", s, sizeof(s)) ||
	    !parse_band_str(s, &act->band, &act->subband))
		return "missing or unknown band";
	if (json_find_key_val(json, "channel")) {
		if (json_get_str(json, "channel", s, sizeof(s)) && strcasecmp(s, "auto") == 0)
			iv = 0;
		else if (!json_get_int(json, "channel", &iv) || iv < 0 || iv > 255 ||
			 (iv != 0 && zmesh_chan_bit(act->band, (uint8_t)iv) < 0))
			return "invalid channel";
		act->channel = (uint8_t)iv;
		act->set |= ZMESH_SET_CHANNEL;
	}
	if (json_get_str(json, "htmode", act->htmode, sizeof(act->htmode)) && act->htmode[0])
		act->set |= ZMESH_SET_HTMODE;
	if (json_get_int(json, "txpower", &iv)) {
		if (iv < -128 || iv > 127)
			return "invalid txpower";
		act->txpower_dbm = (int8_t)iv;
		act->set |= ZMESH_SET_TXPOWER;
	}
	if (json_get_str(json, "power_level", act->power_level, sizeof(act->power_level)) &&
	    act->power_level[0])
		act->set |= ZMESH_SET_POWER_LEVEL;
	if (json_get_bool(json, "disabled", &bv)) {
		act->disabled = bv;
		act->set |= ZMESH_SET_DISABLED;
	}
	return "";
}

/*
 * The same as settings to keep for a zmesh-agent. A width "auto", power 0 and
 * "not disabled" are what a radio has without settings of ours.
 */
static const char *radio_keys_to_cfg(const struct zmesh_action_ir *act,
				     struct zmesh_radio_cfg_ir *rc)
{
	uint16_t width = 0U;
	uint8_t gen = 0U;

	memset(rc, 0, sizeof(*rc));
	rc->band    = act->band;
	rc->subband = act->subband;
	rc->channel = act->channel;
	rc->set     = act->set & ZMESH_SET_CHANNEL;
	if ((act->set & ZMESH_SET_HTMODE) != 0U && strcasecmp(act->htmode, "auto") != 0) {
		if (!zmesh_htmode_parse(act->htmode, &gen, &width))
			return "invalid htmode";
		zmesh_htmode_format(rc->htmode, gen, width);
		rc->set |= ZMESH_SET_HTMODE;
	}
	if ((act->set & ZMESH_SET_TXPOWER) != 0U && act->txpower_dbm != 0) {
		if (act->txpower_dbm < 1 || act->txpower_dbm > 30)
			return "invalid txpower";
		rc->txpower_dbm = act->txpower_dbm;
		rc->set |= ZMESH_SET_TXPOWER;
	}
	if ((act->set & ZMESH_SET_POWER_LEVEL) != 0U) {
		if (strcasecmp(act->power_level, "high") == 0)
			rc->power_level = 1U;
		else if (strcasecmp(act->power_level, "middle") == 0)
			rc->power_level = 2U;
		else if (strcasecmp(act->power_level, "low") == 0)
			rc->power_level = 3U;
		else
			return "invalid power_level";
		rc->set |= ZMESH_SET_POWER_LEVEL;
	}
	if (act->disabled) {
		rc->disabled = true;
		rc->set |= ZMESH_SET_DISABLED;
	}
	return "";
}

/*
 * node_radio_cfg: [{"al_mac": .., "band": .., ...}, ...]. Without the key the
 * settings stay. A node whose settings changed has to fetch an M2. The al_mac
 * "*" is every node and takes "disabled" only.
 */
ZMESH_NOINLINE
static void load_node_radio_cfg(struct zmeshd_state *st, const char *json)
{
	const char *p = json_find_key_val(json, "node_radio_cfg"), *e;
	struct zmesh_node_rcfg *tab;
	size_t cnt = 0U, i;
	uint8_t bands_off = 0U;

	if (!p || *p != '[')
		return;
	tab = calloc(ZMESH_MAX_NODES, sizeof(*tab));
	if (!tab)
		return;
	for (++p; ; p = e + 1) {
		struct zmesh_radio_cfg_ir rc;
		struct zmesh_action_ir act;
		char obj[256], ms[24] = "";
		const char *err = "invalid al_mac";
		uint8_t mac[6];
		size_t olen;

		while (*p == ',' || isspace((unsigned char)*p))
			p++;
		e = *p == '{' ? strchr(p, '}') : NULL;
		if (!e)
			break;
		olen = (size_t)(e - p + 1);
		if (olen >= sizeof(obj))
			olen = sizeof(obj) - 1U;
		memcpy(obj, p, olen);
		obj[olen] = '\0';
		memset(&act, 0, sizeof(act));
		if (json_get_str(obj, "al_mac", ms, sizeof(ms)) && strcmp(ms, "*") == 0) {
			err = parse_radio_keys(obj, &act);
			if (!err[0] && act.disabled)
				bands_off |= (uint8_t)(1U << act.band);
		} else if (zmesh_parse_mac(ms, mac)) {
			err = parse_radio_keys(obj, &act);
			if (!err[0])
				err = radio_keys_to_cfg(&act, &rc);
			if (!err[0] && !rcfg_put(tab, &cnt, mac, &rc))
				err = "too many nodes";
		}
		if (err[0])
			fprintf(stderr, "zmeshd: node_radio_cfg: %s: %s, ignored\n", ms, err);
	}
	for (i = 0U; i < st->node_count; ++i) {
		const uint8_t *al = st->nodes[i].al_mac;

		if ((st->node_ext[i].caps & ZMESH_EXT_CAP_RADIO_CFG) != 0U &&
		    (bands_off != st->bands_off ||
		     !rcfg_same(rcfg_find(st->node_rcfg, st->node_rcfg_count, al),
				rcfg_find(tab, cnt, al))))
			memset(&st->node_renew[i], 0, sizeof(st->node_renew[i]));
	}
	memcpy(st->node_rcfg, tab, sizeof(st->node_rcfg));
	st->node_rcfg_count = cnt;
	st->bands_off = bands_off;
	free(tab);
}

static uint32_t nr_crc32_step(uint32_t crc, const void *data, size_t len);

static void parse_trusted_ports_json(const char *buf, char out[8][16], size_t *cnt_out)
{
	const char *tp = buf ? strstr(buf, "\"trusted_ports\"") : NULL;

	if (!tp)
		return;
	const char *lb = strchr(tp + 15, '[');
	const char *rb = lb ? strchr(lb, ']') : NULL;
	*cnt_out = 0U;
	if (lb && rb) {
		const char *q = lb + 1;
		while (q < rb && *cnt_out < 8U) {
			const char *qs = strchr(q, '"');
			const char *qe;
			size_t len;
			if (!qs || qs >= rb)
				break;
			qs++;
			qe = strchr(qs, '"');
			if (!qe || qe >= rb)
				break;
			len = (size_t)(qe - qs);
			if (len > 0U && len < sizeof(out[0])) {
				memcpy(out[*cnt_out], qs, len);
				out[*cnt_out][len] = '\0';
				(*cnt_out)++;
			}
			q = qe + 1;
		}
	}
}

static uint32_t compute_non_tp_cfg_sig(const struct zmeshd_state *st)
{
	uint32_t crc = 0xFFFFFFFFU;
	uint16_t i;

	crc = nr_crc32_step(crc, &st->role, sizeof(st->role));
	crc = nr_crc32_step(crc, st->bridge, strlen(st->bridge));
	crc = nr_crc32_step(crc, st->default_pass, strlen(st->default_pass));
	crc = nr_crc32_step(crc, st->mod_dir, strlen(st->mod_dir));
	crc = nr_crc32_step(crc, st->profile_dir, strlen(st->profile_dir));
	crc = nr_crc32_step(crc, st->hook_dir, strlen(st->hook_dir));
	crc = nr_crc32_step(crc, &st->wps_gate, sizeof(st->wps_gate));
	crc = nr_crc32_step(crc, st->intent.ssid, strlen(st->intent.ssid));
	crc = nr_crc32_step(crc, st->intent.passphrase, strlen(st->intent.passphrase));
	crc = nr_crc32_step(crc, &st->intent.akm_mask, sizeof(st->intent.akm_mask));
	crc = nr_crc32_step(crc, &st->intent.split_band, sizeof(st->intent.split_band));
	crc = nr_crc32_step(crc, st->intent.ssid_5g, strlen(st->intent.ssid_5g));
	crc = nr_crc32_step(crc, st->intent.passphrase_5g, strlen(st->intent.passphrase_5g));
	crc = nr_crc32_step(crc, &st->intent.akm_mask_5g, sizeof(st->intent.akm_mask_5g));
	crc = nr_crc32_step(crc, st->intent.ssid_5gh, strlen(st->intent.ssid_5gh));
	crc = nr_crc32_step(crc, st->intent.passphrase_5gh, strlen(st->intent.passphrase_5gh));
	crc = nr_crc32_step(crc, &st->intent.akm_mask_5gh, sizeof(st->intent.akm_mask_5gh));
	crc = nr_crc32_step(crc, &st->intent.band_steering, sizeof(st->intent.band_steering));
	crc = nr_crc32_step(crc, &st->intent.roam_11k, sizeof(st->intent.roam_11k));
	crc = nr_crc32_step(crc, &st->intent.roam_11v, sizeof(st->intent.roam_11v));
	crc = nr_crc32_step(crc, &st->intent.roam_11r, sizeof(st->intent.roam_11r));
	crc = nr_crc32_step(crc, &st->roam_cfg.smart_connect, sizeof(st->roam_cfg.smart_connect));
	crc = nr_crc32_step(crc, &st->roam_cfg.mlo_enable, sizeof(st->roam_cfg.mlo_enable));
	crc = nr_crc32_step(crc, &st->roam_cfg.band_steering, sizeof(st->roam_cfg.band_steering));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_11k, sizeof(st->roam_cfg.roam_11k));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_11v, sizeof(st->roam_cfg.roam_11v));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_11r_mode, sizeof(st->roam_cfg.roam_11r_mode));
	crc = nr_crc32_step(crc, &st->roam_cfg.mobility_domain, sizeof(st->roam_cfg.mobility_domain));
	crc = nr_crc32_step(crc, &st->roam_cfg.ft_over_ds, sizeof(st->roam_cfg.ft_over_ds));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_rssi_2g, sizeof(st->roam_cfg.roam_rssi_2g));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_rssi_5g, sizeof(st->roam_cfg.roam_rssi_5g));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_rssi_threshold, sizeof(st->roam_cfg.roam_rssi_threshold));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_hysteresis, sizeof(st->roam_cfg.roam_hysteresis));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_cooldown_sec, sizeof(st->roam_cfg.roam_cooldown_sec));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_auto_steer, sizeof(st->roam_cfg.roam_auto_steer));
	crc = nr_crc32_step(crc, &st->roam_cfg.roam_force, sizeof(st->roam_cfg.roam_force));
	crc = nr_crc32_step(crc, &st->roam_cfg.fast_roam_offload, sizeof(st->roam_cfg.fast_roam_offload));
	crc = nr_crc32_step(crc, st->fh_cfg.essid_suffix, strlen(st->fh_cfg.essid_suffix));
	crc = nr_crc32_step(crc, st->fh_cfg.guest.ssid, strlen(st->fh_cfg.guest.ssid));
	crc = nr_crc32_step(crc, st->fh_cfg.guest.passphrase, strlen(st->fh_cfg.guest.passphrase));
	crc = nr_crc32_step(crc, &st->fh_cfg.guest.akm_mask, sizeof(st->fh_cfg.guest.akm_mask));
	crc = nr_crc32_step(crc, st->fh_cfg.iot.ssid, strlen(st->fh_cfg.iot.ssid));
	crc = nr_crc32_step(crc, st->fh_cfg.iot.passphrase, strlen(st->fh_cfg.iot.passphrase));
	crc = nr_crc32_step(crc, &st->fh_cfg.iot.akm_mask, sizeof(st->fh_cfg.iot.akm_mask));
	crc = nr_crc32_step(crc, &st->fh_cfg.hidden, sizeof(st->fh_cfg.hidden));
	crc = nr_crc32_step(crc, &st->fh_cfg.acl_policy, sizeof(st->fh_cfg.acl_policy));
	crc = nr_crc32_step(crc, &st->fh_cfg.zte_acd, sizeof(st->fh_cfg.zte_acd));
	crc = nr_crc32_step(crc, &st->fh.wifi5_compat, sizeof(st->fh.wifi5_compat));
	crc = nr_crc32_step(crc, &st->fh.beacon_int_ms, sizeof(st->fh.beacon_int_ms));
	crc = nr_crc32_step(crc, st->fh.txpower_pct, sizeof(st->fh.txpower_pct));
	crc = nr_crc32_step(crc, &st->fh.max_hop, sizeof(st->fh.max_hop));
	crc = nr_crc32_step(crc, &st->fh.acl_cnt, sizeof(st->fh.acl_cnt));
	crc = nr_crc32_step(crc, &st->fh.acl_cfg_cnt, sizeof(st->fh.acl_cfg_cnt));
	for (i = 0U; i < st->fh.acl_cnt && i < ZMESH_HOST_ACL_MAX; ++i)
		crc = nr_crc32_step(crc, st->fh.acl_macs[i], 6U);
	crc = nr_crc32_step(crc, &st->bands_off, sizeof(st->bands_off));
	crc = nr_crc32_step(crc, &st->node_rcfg_count, sizeof(st->node_rcfg_count));
	for (i = 0U; i < st->node_rcfg_count && i < ZMESH_MAX_NODES; ++i)
		crc = nr_crc32_step(crc, &st->node_rcfg[i], sizeof(st->node_rcfg[i]));
	return crc ^ 0xFFFFFFFFU;
}

static char *read_conf_file(const char *conf_path, size_t *sz_out)
{
	FILE *fp;
	char *buf;
	size_t n, buf_sz;
	long fsz;

	if (!conf_path || !conf_path[0])
		return NULL;
	fp = fopen(conf_path, "rb");
	if (!fp)
		return NULL;
	/*
	 * Read the whole file: a fixed window would silently drop every key
	 * past it once a long ACL list is in the file.
	 */
	if (fseek(fp, 0L, SEEK_END) != 0 || (fsz = ftell(fp)) < 0L ||
	    fseek(fp, 0L, SEEK_SET) != 0) {
		(void)fclose(fp);
		return NULL;
	}
	if ((unsigned long)fsz > ZMESHD_CONF_MAX) {
		fprintf(stderr, "zmeshd: %s is %ld bytes, over the %u byte limit; not loaded\n",
			conf_path, fsz, (unsigned)ZMESHD_CONF_MAX);
		(void)fclose(fp);
		return NULL;
	}
	buf_sz = (size_t)fsz + 1U;
	buf = (char *)malloc(buf_sz);
	if (!buf) {
		(void)fclose(fp);
		return NULL;
	}
	n = fread(buf, 1U, buf_sz - 1U, fp);
	(void)fclose(fp);
	buf[n] = '\0';
	*sz_out = buf_sz;
	return buf;
}

ZMESH_NOINLINE
static __attribute__((unused)) bool load_json_trusted_ports_only(struct zmeshd_state *st,
								 const char *conf_path)
{
	char *buf;
	size_t buf_sz = 0U;

	if (!st)
		return false;
	buf = read_conf_file(conf_path, &buf_sz);
	if (!buf)
		return false;
	parse_trusted_ports_json(buf, st->trusted_ports, &st->trusted_port_count);
	zmesh_wipe_secret(buf, buf_sz);
	free(buf);
	return true;
}

ZMESH_NOINLINE
static bool load_json_config_ex(struct zmeshd_state *st, const char *conf_path,
				bool *cfg_changed_out)
{
	char *buf;
	size_t buf_sz = 0U;
	char s[160];
	int iv = 0;
	bool bv = false;
	uint32_t sig_before;

	if (!st)
		return false;
	buf = read_conf_file(conf_path, &buf_sz);
	if (!buf)
		return false;
	sig_before = compute_non_tp_cfg_sig(st);

	if (json_get_str(buf, "role", s, sizeof(s)) && s[0]) {
		if (strcmp(s, "agent") == 0)
			st->role = ZMESH_ROLE_AGENT;
		else if (strcmp(s, "auto") == 0)
			st->role = ZMESH_ROLE_AUTO;
		else
			st->role = ZMESH_ROLE_CONTROLLER;
	}
	if (json_get_str(buf, "bridge", s, sizeof(s)) && s[0])
		(void)snprintf(st->bridge, sizeof(st->bridge), "%.31s", s);
	if (json_get_str(buf, "ssid", s, sizeof(s)) && s[0])
		(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "%.32s", s);
	if (!st->cli_psk_set && json_get_str(buf, "passphrase", s, sizeof(s)))
		(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "%.64s", s);
	if (json_get_str(buf, "encryption", s, sizeof(s)) && s[0])
		st->intent.akm_mask = parse_encryption_akm(s);
	if (json_get_str(buf, "ssid_5g", s, sizeof(s)))
		(void)snprintf(st->intent.ssid_5g, sizeof(st->intent.ssid_5g), "%.32s", s);
	if (json_get_str(buf, "passphrase_5g", s, sizeof(s)))
		(void)snprintf(st->intent.passphrase_5g, sizeof(st->intent.passphrase_5g), "%.64s", s);
	if (json_get_str(buf, "encryption_5g", s, sizeof(s)))
		st->intent.akm_mask_5g = s[0] ? parse_encryption_akm(s) : 0U;
	if (json_get_str(buf, "ssid_5gh", s, sizeof(s)))
		(void)snprintf(st->intent.ssid_5gh, sizeof(st->intent.ssid_5gh), "%.32s", s);
	if (json_get_str(buf, "passphrase_5gh", s, sizeof(s)))
		(void)snprintf(st->intent.passphrase_5gh, sizeof(st->intent.passphrase_5gh), "%.64s", s);
	if (json_get_str(buf, "encryption_5gh", s, sizeof(s)))
		st->intent.akm_mask_5gh = s[0] ? parse_encryption_akm(s) : 0U;
	if (!st->cli_ubus_pass_set && json_get_str(buf, "ubus_pass", s, sizeof(s)))
		(void)snprintf(st->default_pass, sizeof(st->default_pass), "%.64s", s);
	if (json_get_str(buf, "mod_dir", s, sizeof(s)) && s[0])
		(void)snprintf(st->mod_dir, sizeof(st->mod_dir), "%.159s", s);
	if (json_get_str(buf, "profile_dir", s, sizeof(s)) && s[0])
		(void)snprintf(st->profile_dir, sizeof(st->profile_dir), "%.159s", s);
	if (json_get_str(buf, "hook_dir", s, sizeof(s)) && s[0])
		(void)snprintf(st->hook_dir, sizeof(st->hook_dir), "%.159s", s);

	if (json_get_bool(buf, "smart_connect", &bv)) {
		st->roam_cfg.smart_connect = bv;
		st->intent.split_band = !bv;
	}
	if (json_get_bool(buf, "mlo_enable", &bv))
		st->roam_cfg.mlo_enable = bv;
	if (json_get_bool(buf, "band_steering", &bv)) {
		st->roam_cfg.band_steering = bv;
		st->intent.band_steering = bv;
	}
	if (json_get_bool(buf, "roam_11k", &bv)) {
		st->roam_cfg.roam_11k = bv;
		st->intent.roam_11k = bv;
	}
	if (json_get_bool(buf, "roam_11v", &bv)) {
		st->roam_cfg.roam_11v = bv;
		st->intent.roam_11v = bv;
	}
	if (json_get_str(buf, "roam_11r", s, sizeof(s)) && s[0]) {
		if (strcasecmp(s, "auto") == 0)
			st->roam_cfg.roam_11r_mode = ZMESH_11R_AUTO;
		else if (strcmp(s, "1") == 0 || strcasecmp(s, "true") == 0 || strcasecmp(s, "on") == 0)
			st->roam_cfg.roam_11r_mode = ZMESH_11R_ON;
		else
			st->roam_cfg.roam_11r_mode = ZMESH_11R_OFF;
	} else if (json_get_bool(buf, "roam_11r", &bv)) {
		st->roam_cfg.roam_11r_mode = bv ? ZMESH_11R_ON : ZMESH_11R_OFF;
	}
	st->intent.roam_11r = (st->roam_cfg.roam_11r_mode == ZMESH_11R_ON);

	if (json_get_str(buf, "mobility_domain", s, sizeof(s)) && s[0]) {
		unsigned long md = strtoul(s, NULL, 16);
		if (md > 0UL && md <= 0xFFFFUL)
			st->roam_cfg.mobility_domain = (uint16_t)md;
	}
	if (json_get_bool(buf, "ft_over_ds", &bv))
		st->roam_cfg.ft_over_ds = bv;
	if (json_get_int(buf, "roam_rssi_2g", &iv) && iv >= -100 && iv <= -30)
		st->roam_cfg.roam_rssi_2g = (int8_t)iv;
	if (json_get_int(buf, "roam_rssi_5g", &iv) && iv >= -100 && iv <= -30)
		st->roam_cfg.roam_rssi_5g = (int8_t)iv;
	if (json_get_int(buf, "roam_rssi_threshold", &iv) && iv >= -100 && iv <= -30)
		st->roam_cfg.roam_rssi_threshold = (int8_t)iv;
	if (json_get_int(buf, "roam_hysteresis", &iv) && iv >= 2 && iv <= 25)
		st->roam_cfg.roam_hysteresis = (int8_t)iv;
	if (json_get_int(buf, "roam_cooldown", &iv) && iv >= 5 && iv <= 3600)
		st->roam_cfg.roam_cooldown_sec = (uint16_t)iv;
	if (json_get_bool(buf, "roam_auto_steer", &bv))
		st->roam_cfg.roam_auto_steer = bv;
	if (json_get_bool(buf, "roam_force", &bv))
		st->roam_cfg.roam_force = bv;
	if (json_get_bool(buf, "fast_roam_offload", &bv))
		st->roam_cfg.fast_roam_offload = bv;
	if (json_get_bool(buf, "wps_gate_1905", &bv))
		st->wps_gate = bv;
	parse_trusted_ports_json(buf, st->trusted_ports, &st->trusted_port_count);

	memset(&st->bh, 0, sizeof(st->bh));
	if (json_get_str(buf, "backhaul_policy", s, sizeof(s)))
		st->bh.mode = strcmp(s, "auto") == 0 ? ZMESH_BH_MODE_AUTO :
			      strcmp(s, "wireless") == 0 ? ZMESH_BH_MODE_WIRELESS :
			      ZMESH_BH_MODE_WIRED;
	if (json_get_int(buf, "backhaul_channel", &iv) && iv > 0 && iv <= 255)
		st->bh.channel = (uint8_t)iv;
	if (json_get_str(buf, "mesh_id", s, sizeof(s)))
		(void)snprintf(st->bh.mesh_id, sizeof(st->bh.mesh_id), "%.32s", s);
	if (json_get_str(buf, "mesh_key", s, sizeof(s)))
		(void)snprintf(st->bh.key, sizeof(st->bh.key), "%.63s", s);
	st->bh.present = st->bh.mode != ZMESH_BH_MODE_WIRED &&
			 zmesh_bh_channel_ok(st->bh.channel) && st->bh.mesh_id[0] &&
			 strlen(st->bh.key) >= 8U;
	if (st->bh.mode != ZMESH_BH_MODE_WIRED && !st->bh.present)
		fprintf(stderr, "zmeshd: wireless backhaul not usable: channel %u has to be 36-48 or 149-165, the key 8 characters or longer\n",
			(unsigned)st->bh.channel);
	if (!st->bh.present)
		zmesh_wipe_secret(&st->bh, sizeof(st->bh));

	load_fronthaul_config(st, buf);
	load_node_radio_cfg(st, buf);
	/* The thresholds in the metric policy may be other ones now */
	{
		size_t ni;
		for (ni = 0U; ni < ZMESH_MAX_NODES; ++ni)
			st->roam.node_sched[ni].policy_pushed = false;
	}

	st->dp.fast_offload = st->roam_cfg.fast_roam_offload;
	if (cfg_changed_out)
		*cfg_changed_out = (compute_non_tp_cfg_sig(st) != sig_before);
	zmesh_wipe_secret(s, sizeof(s));
	zmesh_wipe_secret(buf, buf_sz);
	free(buf);
	return true;
}

static bool load_json_config(struct zmeshd_state *st, const char *conf_path)
{
	return load_json_config_ex(st, conf_path, NULL);
}

static const char *band_name(uint8_t b)
{
	if (b == 0U) return "2.4G";
	if (b == 2U) return "6G";
	return "5G";
}

static void get_bridge_ipv4(const char *ifname, char out[46])
{
	int fd;
	struct ifreq ifr;
	struct sockaddr_in *sin;

	out[0] = '\0';
	if (!ifname || !ifname[0])
		return;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return;
	memset(&ifr, 0, sizeof(ifr));
	(void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.15s", ifname);
	if (ioctl(fd, SIOCGIFADDR, &ifr) == 0 && ifr.ifr_addr.sa_family == AF_INET) {
		sin = (struct sockaddr_in *)(void *)&ifr.ifr_addr;
		(void)inet_ntop(AF_INET, &sin->sin_addr, out, 46U);
	}
	(void)close(fd);
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static size_t decode_hex(const char *hex, uint8_t *out, size_t out_cap)
{
	size_t i = 0U, n = 0U;

	if (!hex || !out)
		return 0U;
	while (hex[i] && hex[i + 1U] && n < out_cap) {
		int hi = hex_nibble(hex[i]);
		int lo = hex_nibble(hex[i + 1U]);
		if (hi < 0 || lo < 0)
			return 0U;
		out[n++] = (uint8_t)((hi << 4) | lo);
		i += 2U;
	}
	return n;
}

static void send_topo_query_to(struct zmeshd_state *st, const uint8_t dst_mac[6])
{
	uint8_t buf[128];
	size_t len = 0U;

	if (!st || !st->net.l2_active || !dst_mac)
		return;
	if (zmesh_1905_build_topo_query(buf, sizeof(buf), &len, ++st->mid_seq) == ZMESH_OK) {
		(void)zmeshd_net_send_l2(&st->net, dst_mac, ZMESH_ETH_P_1905, buf, len);
	}
}

static void send_radio_queries_to(struct zmeshd_state *st, const uint8_t dst_mac[6])
{
	uint8_t buf[128];
	size_t len = 0U;

	if (!st || !st->net.l2_active || !dst_mac)
		return;
	if (zmesh_1905_build_ap_cap_query(buf, sizeof(buf), &len, ++st->mid_seq) == ZMESH_OK)
		(void)zmeshd_net_send_l2(&st->net, dst_mac, ZMESH_ETH_P_1905, buf, len);
	len = 0U;
	if (zmesh_1905_build_chan_pref_query(buf, sizeof(buf), &len, ++st->mid_seq) == ZMESH_OK)
		(void)zmeshd_net_send_l2(&st->net, dst_mac, ZMESH_ETH_P_1905, buf, len);
}

static bool is_generic_vendor_name(const char *v)
{
	if (!v || !v[0])
		return true;
	return strcmp(v, "WFA EasyMesh") == 0 ||
	       strcmp(v, "WFA") == 0 ||
	       strcmp(v, "Generic") == 0 ||
	       strcmp(v, "Unknown") == 0 ||
	       strcmp(v, "EasyMesh") == 0 ||
	       strcmp(v, "ZMesh") == 0 ||
	       strcmp(v, "ZMesh-Agent") == 0 ||
	       strcmp(v, "OpenWrt") == 0;
}

static int model_specificity_tier(const char *m)
{
	size_t len;

	if (!m || !m[0])
		return 0;
	if (strncmp(m, "EasyMesh-", 9U) == 0 ||
	    strcmp(m, "ZML2-Peer") == 0 ||
	    strcmp(m, "ZMesh-Ext-v1") == 0 ||
	    strncmp(m, "agent:", 6U) == 0)
		return 1;
	len = strlen(m);
	if (strncmp(m, "ZTE-OEM-", 8U) == 0 ||
	    (len >= 6U && strcmp(m + len - 6U, "-Agent") == 0))
		return 2;
	return 3;
}

static bool is_local_host_mac(const struct zmeshd_state *st, const uint8_t mac[6])
{
	size_t i;
	uint8_t r;

	if (!st || !mac || zmesh_mac_is_zero(mac))
		return false;
	if (!zmesh_mac_is_zero(st->net.local_mac) &&
	    memcmp(mac, st->net.local_mac, 6U) == 0)
		return true;
	for (i = 0U; i < st->net.slave_count && i < ZMESHD_NET_MAX_SLAVES; ++i) {
		if (!zmesh_mac_is_zero(st->net.slave_macs[i]) &&
		    memcmp(mac, st->net.slave_macs[i], 6U) == 0)
			return true;
	}
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
		const struct zmesh_radio_ir *rd = &st->local_hapd.radios[r];
		if (!rd->present)
			continue;
		if (!zmesh_mac_is_zero(rd->bssid) && memcmp(mac, rd->bssid, 6U) == 0)
			return true;
		if (!zmesh_mac_is_zero(rd->mld_addr) && memcmp(mac, rd->mld_addr, 6U) == 0)
			return true;
	}
	return false;
}

static int find_node_idx(const struct zmeshd_state *st, const uint8_t al_mac[6])
{
	size_t i;

	if (!st || !al_mac || zmesh_mac_is_zero(al_mac))
		return -1;
	for (i = 0U; i < st->node_count; ++i) {
		if (memcmp(st->nodes[i].al_mac, al_mac, 6U) == 0)
			return (int)i;
	}
	return -1;
}

static int find_node_idx_by_any_mac(const struct zmeshd_state *st, const uint8_t mac[6])
{
	int exact;
	size_t i;
	uint8_t k;

	if (!st || !mac || zmesh_mac_is_zero(mac))
		return -1;
	exact = find_node_idx(st, mac);
	if (exact >= 0)
		return exact;
	for (i = 0U; i < st->node_count; ++i) {
		for (k = 0U; k < st->node_if_mac_cnt[i] && k < 8U; ++k) {
			if (memcmp(st->node_if_macs[i][k], mac, 6U) == 0)
				return (int)i;
		}
		for (k = 0U; k < st->node_bss_cnt[i] && k < ZMESH_MAX_VAPS; ++k) {
			if (memcmp(st->node_bss[i][k], mac, 6U) == 0)
				return (int)i;
		}
		for (k = 0U; k < st->nodes[i].radio_count && k < ZMESH_MAX_RADIOS; ++k) {
			if (!zmesh_mac_is_zero(st->nodes[i].radios[k].bssid) &&
			    memcmp(st->nodes[i].radios[k].bssid, mac, 6U) == 0)
				return (int)i;
		}
	}
	return -1;
}

/*
 * Forget what FT state node idx was last sent. zmeshd_reconcile_ft_state()
 * only sends FT_CONFIG when the wanted state differs from this cache, so it
 * must be cleared whenever the node may have lost the FT settings: a WSC M2
 * (an agent that reboots or re-enrols applies the M2 with 11r off, as M2 has
 * no 11r attribute), an agent dropping offline, or a fresh slot.
 */
static void ft_push_forget(struct zmeshd_state *st, size_t idx)
{
	if (!st || idx >= ZMESH_MAX_NODES)
		return;
	st->node_ft_pushed[idx] = -1;
	st->node_ft_mdid[idx]   = 0U;
}

/* Slot idx gets a new node: nothing of the one before may stay */
static void node_slot_init(struct zmeshd_state *st, size_t idx)
{
	size_t k;

	if (!st || idx >= ZMESH_MAX_NODES)
		return;
	st->node_client_cnt[idx] = 0U;
	st->node_bss_cnt[idx] = 0U;
	memset(st->node_bss_radio[idx], 0xFF, sizeof(st->node_bss_radio[0]));
	st->node_if_mac_cnt[idx] = 0U;
	st->node_cap_query_ms[idx] = 0ULL;
	st->node_cap_retries[idx] = 0U;
	st->node_backhaul_inferred[idx] = false;
	st->node_wsc_m2_sent[idx] = false;
	memset(&st->node_renew[idx], 0, sizeof(st->node_renew[idx]));
	memset(&st->node_ext[idx], 0, sizeof(st->node_ext[idx]));
	memset(&st->roam.node_sched[idx], 0, sizeof(st->roam.node_sched[idx]));
	for (k = 0U; k < ZMESH_ROAM_ADJ_SLOTS; ++k) {
		st->roam.adj_roam_weight[idx + 1U][k] = 0;
		st->roam.adj_roam_weight[k][idx + 1U] = 0;
	}
	ft_push_forget(st, idx);
}

/* The node may have lost its 11k neighbours: push them again */
static void nr_push_forget(struct zmeshd_state *st, size_t idx)
{
	if (!st || idx >= ZMESH_MAX_NODES)
		return;
	st->nodes[idx].nr_pushed_hash = 0U;
	st->nr_sync_pending = true;
	st->nr_dirty_since_ms = zmesh_mono_ms();
}

/* Another module has the node now: what the last one said does not count */
static void node_set_proto(struct zmeshd_state *st, size_t idx, const char *proto_id)
{
	struct zmesh_node_ir *nd = &st->nodes[idx];

	if (!proto_id || strcmp(nd->proto_id, proto_id) == 0)
		return;
	if (nd->proto_id[0]) {
		nd->caps_mask = 0U;
		memset(&st->node_ext[idx], 0, sizeof(st->node_ext[idx]));
	}
	(void)snprintf(nd->proto_id, sizeof(nd->proto_id), "%s", proto_id);
}

static void remove_node_at(struct zmeshd_state *st, size_t i)
{
	if (!st || i >= st->node_count)
		return;
	if (i + 1U < st->node_count) {
		size_t rem = st->node_count - i - 1U, k;
		memmove(&st->nodes[i], &st->nodes[i + 1U], rem * sizeof(st->nodes[0]));
		memmove(&st->node_clients[i], &st->node_clients[i + 1U],
			rem * sizeof(st->node_clients[0]));
		memmove(&st->node_client_cnt[i], &st->node_client_cnt[i + 1U],
			rem * sizeof(st->node_client_cnt[0]));
		memmove(&st->node_bss[i], &st->node_bss[i + 1U],
			rem * sizeof(st->node_bss[0]));
		memmove(&st->node_bss_radio[i], &st->node_bss_radio[i + 1U],
			rem * sizeof(st->node_bss_radio[0]));
		memmove(&st->node_bss_cnt[i], &st->node_bss_cnt[i + 1U],
			rem * sizeof(st->node_bss_cnt[0]));
		memmove(&st->node_if_macs[i], &st->node_if_macs[i + 1U],
			rem * sizeof(st->node_if_macs[0]));
		memmove(&st->node_if_mac_cnt[i], &st->node_if_mac_cnt[i + 1U],
			rem * sizeof(st->node_if_mac_cnt[0]));
		memmove(&st->node_cap_query_ms[i], &st->node_cap_query_ms[i + 1U],
			rem * sizeof(st->node_cap_query_ms[0]));
		memmove(&st->node_cap_retries[i], &st->node_cap_retries[i + 1U],
			rem * sizeof(st->node_cap_retries[0]));
		memmove(&st->node_backhaul_inferred[i], &st->node_backhaul_inferred[i + 1U],
			rem * sizeof(st->node_backhaul_inferred[0]));
		memmove(&st->node_ft_pushed[i], &st->node_ft_pushed[i + 1U],
			rem * sizeof(st->node_ft_pushed[0]));
		memmove(&st->node_ft_mdid[i], &st->node_ft_mdid[i + 1U],
			rem * sizeof(st->node_ft_mdid[0]));
		memmove(&st->node_renew[i], &st->node_renew[i + 1U],
			rem * sizeof(st->node_renew[0]));
		memmove(&st->node_ext[i], &st->node_ext[i + 1U],
			rem * sizeof(st->node_ext[0]));
		memmove(&st->node_wsc_m2_sent[i], &st->node_wsc_m2_sent[i + 1U],
			rem * sizeof(st->node_wsc_m2_sent[0]));
		memmove(&st->roam.node_sched[i], &st->roam.node_sched[i + 1U],
			rem * sizeof(st->roam.node_sched[0]));
		/* Row and column 0 are this unit */
		memmove(&st->roam.adj_roam_weight[i + 1U], &st->roam.adj_roam_weight[i + 2U],
			rem * sizeof(st->roam.adj_roam_weight[0]));
		for (k = 0U; k < ZMESH_ROAM_ADJ_SLOTS; ++k)
			memmove(&st->roam.adj_roam_weight[k][i + 1U],
				&st->roam.adj_roam_weight[k][i + 2U],
				rem * sizeof(st->roam.adj_roam_weight[0][0]));
	}
	st->node_count--;
	node_slot_init(st, st->node_count);
}

ZMESH_NOINLINE
static bool zmesh_bridge_port_of_mac(const char *bridge, const uint8_t mac[6],
				     char *port_out, size_t port_sz)
{
	const char *sys_root = getenv("ZMESH_SYSFS_ROOT");
	char path[256], buf[32];
	unsigned long max_age_cs = 30000UL;
	uint16_t found_port = 0U;
	bool found = false;
	FILE *fp;
	DIR *dir;
	struct dirent *de;

	if (!bridge || !bridge[0] || !mac || !port_out || port_sz < 2U)
		return false;
	if (!sys_root)
		sys_root = "";
	port_out[0] = '\0';

	(void)snprintf(path, sizeof(path), "%.96s/sys/class/net/%.31s/bridge/ageing_time",
		       sys_root, bridge);
	fp = fopen(path, "r");
	if (fp) {
		if (fgets(buf, sizeof(buf), fp)) {
			unsigned long v = strtoul(buf, NULL, 10);
			if (v > 0UL)
				max_age_cs = v;
		}
		fclose(fp);
	}

	(void)snprintf(path, sizeof(path), "%.96s/sys/class/net/%.31s/brforward",
		       sys_root, bridge);
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	for (;;) {
		uint8_t rec[16];
		uint32_t age_cs = 0U;
		if (fread(rec, 1U, sizeof(rec), fp) != sizeof(rec))
			break;
		if (memcmp(rec, mac, 6U) != 0)
			continue;
		if (rec[7] != 0U) /* is_local */
			continue;
		memcpy(&age_cs, rec + 8, sizeof(age_cs));
		if ((unsigned long)age_cs >= max_age_cs)
			continue;
		found_port = (uint16_t)rec[6] | (uint16_t)((uint16_t)rec[12] << 8);
		found = (found_port > 0U);
		if (found)
			break;
	}
	fclose(fp);
	if (!found)
		return false;

	(void)snprintf(path, sizeof(path), "%.96s/sys/class/net/%.31s/brif",
		       sys_root, bridge);
	dir = opendir(path);
	if (!dir)
		return false;
	while ((de = readdir(dir)) != NULL) {
		char ppath[320];
		FILE *pfp;
		unsigned long pno;

		if (de->d_name[0] == '.')
			continue;
		(void)snprintf(ppath, sizeof(ppath), "%.240s/%.48s/port_no", path, de->d_name);
		pfp = fopen(ppath, "r");
		if (!pfp)
			continue;
		if (fgets(buf, sizeof(buf), pfp)) {
			pno = strtoul(buf, NULL, 0);
			if (pno == (unsigned long)found_port) {
				size_t nl = strnlen(de->d_name, port_sz - 1U);

				memcpy(port_out, de->d_name, nl);
				port_out[nl] = '\0';
				fclose(pfp);
				closedir(dir);
				return true;
			}
		}
		fclose(pfp);
	}
	closedir(dir);
	return false;
}

static bool port_is_wireless_if(const char *port)
{
	const char *sys_root = getenv("ZMESH_SYSFS_ROOT");
	char path[256];

	if (!port || !port[0])
		return false;
	if (!sys_root)
		sys_root = "";
	(void)snprintf(path, sizeof(path), "%.96s/sys/class/net/%.31s/wireless",
		       sys_root, port);
	if (access(path, F_OK) == 0)
		return true;
	return strncmp(port, "phy", 3U) == 0 ||
	       strncmp(port, "zte-mld", 7U) == 0 ||
	       strncmp(port, "mld", 3U) == 0 ||
	       strncmp(port, "wlan", 4U) == 0 ||
	       strncmp(port, "wl", 2U) == 0 ||
	       strncmp(port, "ath", 3U) == 0 ||
	       strncmp(port, "ra", 2U) == 0 ||
	       strncmp(port, "ap", 2U) == 0;
}

static bool port_is_wired_if(const char *port)
{
	if (!port || !port[0])
		return false;
	return strncmp(port, "eth", 3U) == 0 ||
	       strncmp(port, "lan", 3U) == 0 ||
	       strncmp(port, "fttr", 4U) == 0 ||
	       strncmp(port, "pon", 3U) == 0 ||
	       strncmp(port, "wan", 3U) == 0 ||
	       strncmp(port, "sfp", 3U) == 0;
}

static bool mac_is_laa_sibling(const uint8_t a[6], const uint8_t b[6])
{
	int diff;

	if (!a || !b || zmesh_mac_is_zero(a) || zmesh_mac_is_zero(b))
		return false;
	if (memcmp(a, b, 6U) == 0)
		return false;
	if ((a[0] & 0xF0U) != (b[0] & 0xF0U))
		return false;
	if (((a[0] ^ b[0]) & 0x02U) == 0U)
		return false;
	if (memcmp(a + 1, b + 1, 5U) == 0)
		return true;
	if (memcmp(a + 1, b + 1, 4U) != 0)
		return false;
	diff = (int)a[5] - (int)b[5];
	if (diff < 0)
		diff = -diff;
	return diff <= 16;
}

static bool node_matches_mac_exact(const struct zmeshd_state *st, size_t idx,
				   const uint8_t rx_src_mac[6], const uint8_t cand[6])
{
	uint8_t k;

	if (!st || idx >= st->node_count || !cand || zmesh_mac_is_zero(cand))
		return false;
	if (memcmp(st->nodes[idx].al_mac, cand, 6U) == 0)
		return true;
	if (rx_src_mac && !zmesh_mac_is_zero(rx_src_mac) &&
	    memcmp(rx_src_mac, cand, 6U) == 0)
		return true;
	for (k = 0U; k < st->node_if_mac_cnt[idx] && k < 8U; ++k) {
		if (memcmp(st->node_if_macs[idx][k], cand, 6U) == 0)
			return true;
	}
	return false;
}

static void reconcile_node_backhaul(struct zmeshd_state *st, int idx,
				    const uint8_t rx_src_mac[6])
{
	struct zmesh_node_ir *nd;
	const struct zmesh_client_ir *matched_cli = NULL;
	const uint8_t *parent_al = NULL;
	uint8_t parent_hops = 0U;
	size_t match_count = 0U;
	size_t p;
	uint8_t c;

	if (!st || idx < 0 || (size_t)idx >= st->node_count)
		return;
	nd = &st->nodes[idx];

	/* Tier 2A: exact match in local AP or peer node wireless client tables */
	for (c = 0U; c < st->local_hapd.client_count; ++c) {
		const struct zmesh_client_ir *cl = &st->local_hapd.clients[c];
		if (strcmp(cl->conn_type, "wired") == 0)
			continue;
		if (node_matches_mac_exact(st, (size_t)idx, rx_src_mac, cl->mac)) {
			matched_cli = cl;
			parent_al = st->net.local_mac;
			parent_hops = 0U;
			match_count = 1U;
			break;
		}
	}
	if (!matched_cli) {
		for (p = 0U; p < st->node_count; ++p) {
			if ((int)p == idx || !st->nodes[p].online)
				continue;
			for (c = 0U; c < st->node_client_cnt[p]; ++c) {
				const struct zmesh_client_ir *cl = &st->node_clients[p][c].info;
				if (strcmp(cl->conn_type, "wired") == 0)
					continue;
				if (node_matches_mac_exact(st, (size_t)idx, rx_src_mac, cl->mac)) {
					matched_cli = cl;
					parent_al = st->nodes[p].al_mac;
					parent_hops = st->nodes[p].hops ? st->nodes[p].hops : 1U;
					match_count = 1U;
					break;
				}
			}
			if (matched_cli)
				break;
		}
	}

	/* Tier 2B: unique LAA / multi-BSSID sibling MAC match (e.g. c0:51:5c <-> c6:51:5c) */
	if (!matched_cli) {
		for (c = 0U; c < st->local_hapd.client_count; ++c) {
			const struct zmesh_client_ir *cl = &st->local_hapd.clients[c];
			if (strcmp(cl->conn_type, "wired") == 0)
				continue;
			if (mac_is_laa_sibling(nd->al_mac, cl->mac) ||
			    (rx_src_mac && mac_is_laa_sibling(rx_src_mac, cl->mac))) {
				matched_cli = cl;
				parent_al = st->net.local_mac;
				parent_hops = 0U;
				match_count++;
			}
		}
		for (p = 0U; p < st->node_count; ++p) {
			if ((int)p == idx || !st->nodes[p].online)
				continue;
			for (c = 0U; c < st->node_client_cnt[p]; ++c) {
				const struct zmesh_client_ir *cl = &st->node_clients[p][c].info;
				if (strcmp(cl->conn_type, "wired") == 0)
					continue;
				if (mac_is_laa_sibling(nd->al_mac, cl->mac) ||
				    (rx_src_mac && mac_is_laa_sibling(rx_src_mac, cl->mac))) {
					matched_cli = cl;
					parent_al = st->nodes[p].al_mac;
					parent_hops = st->nodes[p].hops ? st->nodes[p].hops : 1U;
					match_count++;
				}
			}
		}
		if (match_count != 1U)
			matched_cli = NULL;
	}

	if (matched_cli) {
		if (nd->backhaul != ZMESH_LINK_WIFI_4ADDR)
			st->node_backhaul_inferred[idx] = true;
		nd->backhaul = ZMESH_LINK_WIFI_4ADDR;
		nd->backhaul_port[0] = '\0';
		if (parent_al && !zmesh_mac_is_zero(parent_al))
			memcpy(nd->parent_mac, parent_al, 6U);
		nd->hops = (uint8_t)(parent_hops + 1U);
		if (matched_cli->signal_dbm < 0)
			nd->link_rssi_dbm = matched_cli->signal_dbm;
		if (matched_cli->tx_mbps > 0U)
			nd->link_tx_mbps = matched_cli->tx_mbps;
		if (matched_cli->rx_mbps > 0U)
			nd->link_rx_mbps = matched_cli->rx_mbps;
		return;
	}

	/* If backhaul was only inferred (not wire-protocol locked), allow re-probing when STA link disappears */
	if (st->node_backhaul_inferred[idx])
		nd->backhaul = ZMESH_LINK_UNKNOWN;

	/* Tier 3: bridge FDB port medium probe when backhaul is still unknown */
	if (nd->backhaul == ZMESH_LINK_UNKNOWN) {
		char port[32];
		bool got_port = false;

		if (rx_src_mac && !zmesh_mac_is_zero(rx_src_mac))
			got_port = zmesh_bridge_port_of_mac(st->net.bridge, rx_src_mac,
							    port, sizeof(port));
		if (!got_port)
			got_port = zmesh_bridge_port_of_mac(st->net.bridge, nd->al_mac,
							    port, sizeof(port));
		if (got_port) {
			if (port_is_wireless_if(port)) {
				nd->backhaul = ZMESH_LINK_WIFI_4ADDR;
				st->node_backhaul_inferred[idx] = true;
				memset(nd->parent_mac, 0, sizeof(nd->parent_mac));
				nd->link_rssi_dbm = 0;
				nd->link_tx_mbps = 0U;
				nd->link_rx_mbps = 0U;
				nd->hops = 1U;
				(void)snprintf(nd->backhaul_port, sizeof(nd->backhaul_port),
					       "%.15s", port);
			} else if (port_is_wired_if(port)) {
				nd->backhaul = ZMESH_LINK_WIRED;
				st->node_backhaul_inferred[idx] = true;
				memset(nd->parent_mac, 0, sizeof(nd->parent_mac));
				nd->link_rssi_dbm = 0;
				nd->link_tx_mbps = 0U;
				nd->link_rx_mbps = 0U;
				nd->hops = 1U;
				(void)snprintf(nd->backhaul_port, sizeof(nd->backhaul_port),
					       "%.15s", port);
			}
		}
	}

	if (nd->backhaul == ZMESH_LINK_UNKNOWN && st->node_backhaul_inferred[idx]) {
		memset(nd->parent_mac, 0, sizeof(nd->parent_mac));
		nd->backhaul_port[0] = '\0';
		nd->link_rssi_dbm = 0;
		nd->link_tx_mbps = 0U;
		nd->link_rx_mbps = 0U;
		nd->hops = 0U;
		st->node_backhaul_inferred[idx] = false;
	}
}

static bool cmdu_has_node_identity(const struct zmesh_tlv_index *tlvs, const char *proto_id)
{
	if (proto_id && proto_id[0] && strcmp(proto_id, "easymesh") != 0)
		return true;
	if (!tlvs)
		return false;
	return zmesh_tlv_find(tlvs, ZMESH_TLV_AL_MAC) != NULL ||
	       zmesh_tlv_find(tlvs, ZMESH_TLV_DEVICE_INFO) != NULL ||
	       zmesh_tlv_find(tlvs, 0x09U) != NULL ||
	       zmesh_tlv_find(tlvs, 0x0AU) != NULL ||
	       zmesh_tlv_find(tlvs, ZMESH_TLV_WSC) != NULL;
}

static void refresh_node_client_bands(struct zmeshd_state *st, int idx);

static int find_node_idx_by_host(const struct zmeshd_state *st, const char *host_str)
{
	size_t i;

	if (!st || !host_str || !host_str[0])
		return -1;
	for (i = 0U; i < st->node_count; ++i) {
		if (st->nodes[i].mgmt_ip[0] && strcmp(st->nodes[i].mgmt_ip, host_str) == 0)
			return (int)i;
	}
	return -1;
}

static bool host_is_node_unbound(void *host_ctx, const uint8_t al_mac[6])
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	uint64_t now_ms;
	size_t i;

	if (!st || !al_mac || zmesh_mac_is_zero(al_mac))
		return false;
	now_ms = zmesh_mono_ms();
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->unbound[i].active)
			continue;
		if (now_ms >= st->unbound[i].until_ms) {
			st->unbound[i].active = false;
			continue;
		}
		if (memcmp(st->unbound[i].al_mac, al_mac, 6U) == 0)
			return true;
	}
	return false;
}

static void clear_node_unbound(struct zmeshd_state *st, const uint8_t al_mac[6])
{
	size_t i;

	if (!st || !al_mac)
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (st->unbound[i].active &&
		    memcmp(st->unbound[i].al_mac, al_mac, 6U) == 0)
			st->unbound[i].active = false;
	}
}

static void mark_node_unbound(struct zmeshd_state *st, const uint8_t al_mac[6])
{
	size_t i, slot = 0U;
	uint64_t now_ms = zmesh_mono_ms();

	if (!st || !al_mac || zmesh_mac_is_zero(al_mac))
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (st->unbound[i].active &&
		    memcmp(st->unbound[i].al_mac, al_mac, 6U) == 0) {
			st->unbound[i].until_ms = now_ms + ZMESH_UNBIND_HOLD_MS;
			return;
		}
	}
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->unbound[i].active || now_ms >= st->unbound[i].until_ms) {
			slot = i;
			break;
		}
	}
	st->unbound[slot].active = true;
	memcpy(st->unbound[slot].al_mac, al_mac, 6U);
	st->unbound[slot].until_ms = now_ms + ZMESH_UNBIND_HOLD_MS;
}

static void set_node_cred(struct zmeshd_state *st,
			  const uint8_t al_mac[6],
			  const char *host_str,
			  uint16_t port,
			  const char *user,
			  const char *pass)
{
	size_t i, free_idx = ZMESH_MAX_NODES;

	if (!st)
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->creds[i].used) {
			if (free_idx == ZMESH_MAX_NODES)
				free_idx = i;
			continue;
		}
		if ((al_mac && !zmesh_mac_is_zero(al_mac) &&
		     memcmp(st->creds[i].al_mac, al_mac, 6U) == 0) ||
		    (host_str && host_str[0] && st->creds[i].cred.host[0] &&
		     strcmp(st->creds[i].cred.host, host_str) == 0)) {
			free_idx = i;
			break;
		}
	}
	if (free_idx == ZMESH_MAX_NODES)
		free_idx = 0U;

	zmesh_wipe_secret(&st->creds[free_idx], sizeof(st->creds[free_idx]));
	st->creds[free_idx].used = true;
	if (al_mac)
		memcpy(st->creds[free_idx].al_mac, al_mac, 6U);
	if (host_str && host_str[0])
		(void)snprintf(st->creds[free_idx].cred.host,
			       sizeof(st->creds[free_idx].cred.host), "%s", host_str);
	st->creds[free_idx].cred.port = port ? port : 80U;
	(void)snprintf(st->creds[free_idx].cred.username,
		       sizeof(st->creds[free_idx].cred.username),
		       "%s", (user && user[0]) ? user : st->default_user);
	(void)snprintf(st->creds[free_idx].cred.password,
		       sizeof(st->creds[free_idx].cred.password),
		       "%s", pass ? pass : st->default_pass);
	st->creds[free_idx].cred.has_explicit = true;
}

static void wipe_node_cred(struct zmeshd_state *st,
			   const uint8_t al_mac[6],
			   const char *host_str)
{
	size_t i;

	if (!st)
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->creds[i].used)
			continue;
		if ((al_mac && !zmesh_mac_is_zero(al_mac) &&
		     memcmp(st->creds[i].al_mac, al_mac, 6U) == 0) ||
		    (host_str && host_str[0] && st->creds[i].cred.host[0] &&
		     strcmp(st->creds[i].cred.host, host_str) == 0)) {
			zmesh_wipe_secret(&st->creds[i], sizeof(st->creds[i]));
		}
	}
}

static bool host_get_node_cred(void *host_ctx,
			       const uint8_t al_mac[6],
			       const char *mgmt_ip,
			       struct zmesh_node_cred *out)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	size_t i;

	if (!st || !out)
		return false;
	memset(out, 0, sizeof(*out));
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->creds[i].used)
			continue;
		if ((al_mac && !zmesh_mac_is_zero(al_mac) &&
		     memcmp(st->creds[i].al_mac, al_mac, 6U) == 0) ||
		    (mgmt_ip && mgmt_ip[0] && st->creds[i].cred.host[0] &&
		     strcmp(st->creds[i].cred.host, mgmt_ip) == 0)) {
			*out = st->creds[i].cred;
			if (!out->host[0] && mgmt_ip && mgmt_ip[0])
				(void)snprintf(out->host, sizeof(out->host), "%s", mgmt_ip);
			return true;
		}
	}
	if (mgmt_ip && mgmt_ip[0]) {
		(void)snprintf(out->host, sizeof(out->host), "%s", mgmt_ip);
		out->port = 80U;
		(void)snprintf(out->username, sizeof(out->username), "%s",
			       st->default_user[0] ? st->default_user : "root");
		(void)snprintf(out->password, sizeof(out->password), "%s", st->default_pass);
		/* Global fallback must never trigger unsolicited passive-LLDP ubus logins. */
		out->has_explicit = false;
		return true;
	}
	return false;
}

static int proto_specificity_tier(const struct zmeshd_ir_ctx *ir, const char *proto_id)
{
	const struct zmeshd_ir_mod_entry *m;
	uint32_t caps;

	if (!ir || !proto_id || !proto_id[0])
		return -1;
	m = zmeshd_ir_find_module(ir, proto_id);
	if (!m || !m->desc)
		return 1;
	caps = m->desc->caps;
	if ((caps & ZMESH_MOD_CAP_ZMESH_EXT) != 0U)
		return 4;
	if ((caps & ZMESH_MOD_CAP_OEM_VENDOR) != 0U)
		return 3;
	if ((caps & ZMESH_MOD_CAP_OTA) != 0U)
		return 2;
	if ((caps & ZMESH_MOD_CAP_EASYMESH) != 0U)
		return 1;
	return 0;
}

static bool can_override_node_proto(const struct zmeshd_state *st,
				    const struct zmesh_node_ir *dst,
				    const char *new_proto)
{
	if (!new_proto || !new_proto[0])
		return false;
	if (!dst->proto_id[0] || strcmp(dst->proto_id, new_proto) == 0)
		return true;
	if (dst->encrypted_ready)
		return false;
	return proto_specificity_tier(&st->ir, new_proto) >=
	       proto_specificity_tier(&st->ir, dst->proto_id);
}

static int upsert_node_idx(struct zmeshd_state *st,
			   const struct zmesh_node_ir *in,
			   bool *is_new_out)
{
	int idx;

	if (is_new_out)
		*is_new_out = false;
	if (!st || !in || zmesh_mac_is_zero(in->al_mac) ||
	    is_local_host_mac(st, in->al_mac))
		return -1;
	if (host_is_node_unbound(st, in->al_mac)) {
		if (zmesh_mono_ms() < st->pair_until_ms)
			clear_node_unbound(st, in->al_mac);
		else
			return -1;
	}
	idx = find_node_idx(st, in->al_mac);
	if (idx >= 0) {
		struct zmesh_node_ir *dst = &st->nodes[idx];
		bool band_changed = false;
		/* Remote peers in st->nodes[] must never masquerade as local controller */
		zmesh_role_t eff_role = (st->role != ZMESH_ROLE_AGENT) ?
					ZMESH_ROLE_AGENT : in->role;
		if (in->name[0])
			(void)snprintf(dst->name, sizeof(dst->name), "%s", in->name);
		if (in->vendor[0] &&
		    (!dst->vendor[0] || !is_generic_vendor_name(in->vendor) ||
		     is_generic_vendor_name(dst->vendor)))
			(void)snprintf(dst->vendor, sizeof(dst->vendor), "%s", in->vendor);
		if (in->model[0] &&
		    model_specificity_tier(in->model) >= model_specificity_tier(dst->model))
			(void)snprintf(dst->model, sizeof(dst->model), "%s", in->model);
		if (in->serial_number[0])
			(void)snprintf(dst->serial_number, sizeof(dst->serial_number), "%s",
				       in->serial_number);
		if (can_override_node_proto(st, dst, in->proto_id))
			node_set_proto(st, (size_t)idx, in->proto_id);
		if (in->profile_id[0])
			(void)snprintf(dst->profile_id, sizeof(dst->profile_id), "%s", in->profile_id);
		if (in->rssi_offset_db != 0)
			dst->rssi_offset_db = in->rssi_offset_db;
		else if (dst->profile_id[0] && dst->rssi_offset_db == 0) {
			const struct zmesh_device_profile *pf =
				zmeshd_ir_find_profile(&st->ir, dst->profile_id);
			if (pf)
				dst->rssi_offset_db = pf->rssi_offset_db;
		}
		if (in->mgmt_ip[0] &&
		    (!dst->mgmt_ip[0] ||
		     (strncmp(dst->mgmt_ip, "unix:", 5U) != 0 &&
		      !(dst->encrypted_ready && strcmp(dst->proto_id, "owrt_ubus") == 0 &&
			strchr(dst->mgmt_ip, ':') == NULL))))
			(void)snprintf(dst->mgmt_ip, sizeof(dst->mgmt_ip), "%s", in->mgmt_ip);
		if (in->fw_ver[0])
			(void)snprintf(dst->fw_ver, sizeof(dst->fw_ver), "%s", in->fw_ver);
		if (in->hw_ver[0])
			(void)snprintf(dst->hw_ver, sizeof(dst->hw_ver), "%s", in->hw_ver);
		if (in->eth_layout[0])
			(void)snprintf(dst->eth_layout, sizeof(dst->eth_layout), "%s", in->eth_layout);
		if (in->tx_status[0])
			(void)snprintf(dst->tx_status, sizeof(dst->tx_status), "%s", in->tx_status);
		dst->role = eff_role;
		/* Only the node itself knows; other frames say wired or unknown */
		if (in->link_tier != 0U) {
			dst->link_tier = in->link_tier;
			dst->backhaul = (zmesh_backhaul_tier_t)(dst->link_tier - 1U);
			st->node_backhaul_inferred[idx] = false;
		} else if (in->backhaul != ZMESH_LINK_UNKNOWN && dst->link_tier == 0U) {
			dst->backhaul = in->backhaul;
			st->node_backhaul_inferred[idx] = false;
		}
		if (in->hops > 0U)
			dst->hops = in->hops;
		if (in->link_rssi_dbm < 0)
			dst->link_rssi_dbm = in->link_rssi_dbm;
		if (in->link_tx_mbps > 0U)
			dst->link_tx_mbps = in->link_tx_mbps;
		if (in->link_rx_mbps > 0U)
			dst->link_rx_mbps = in->link_rx_mbps;
		dst->caps_mask |= in->caps_mask;
		if (in->light_state >= 0)
			dst->light_state = in->light_state;
		dst->ssh_managed = dst->ssh_managed || in->ssh_managed;
		dst->encrypted_ready = dst->encrypted_ready || in->encrypted_ready;
		dst->online = true;
		dst->rx_packets++;
		dst->last_seen_ms = zmesh_mono_ms();
		if (in->radio_count > 0U && !st->node_ext[idx].radio_state) {
			uint8_t r;
			for (r = 0U; r < in->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
				const struct zmesh_radio_ir *sr = &in->radios[r];
				struct zmesh_radio_ir *dr = NULL;
				uint8_t k;
				for (k = 0U; k < dst->radio_count && k < ZMESH_MAX_RADIOS; ++k) {
					bool ruid_match = !zmesh_mac_is_zero(sr->ruid) &&
						(memcmp(dst->radios[k].ruid, sr->ruid, 6U) == 0 ||
						 memcmp(dst->radios[k].bssid, sr->ruid, 6U) == 0);
					bool bssid_match = !zmesh_mac_is_zero(sr->bssid) &&
						(memcmp(dst->radios[k].bssid, sr->bssid, 6U) == 0 ||
						 memcmp(dst->radios[k].ruid, sr->bssid, 6U) == 0);
					bool zero_ruid_match = zmesh_mac_is_zero(sr->ruid) &&
						zmesh_mac_is_zero(sr->bssid) &&
						dst->radios[k].band == sr->band &&
						dst->radios[k].subband == sr->subband;
					if (ruid_match || bssid_match || zero_ruid_match) {
						dr = &dst->radios[k];
						break;
					}
				}
				if (!dr && dst->radio_count < ZMESH_MAX_RADIOS) {
					uint8_t rb = 0U;
					dr = &dst->radios[dst->radio_count++];
					*dr = *sr;
					if (zmesh_1905_infer_band_from_ruid(dr->ruid, &rb))
						dr->band = rb;
					else if (dr->band == 0U && dr->channel > 14U)
						dr->band = 1U;
					if (dr->band == 0U && dr->bw_mhz > 40U) {
						dr->bw_mhz = 0U;
						dr->htmode[0] = '\0';
					}
					band_changed = true;
					continue;
				}
				if (dr) {
					uint8_t old_band = dr->band;
					uint8_t srb = 0U, drb = 0U;
					bool sr_has_ruid_band = zmesh_1905_infer_band_from_ruid(sr->ruid, &srb);
					bool dr_has_ruid_band = zmesh_1905_infer_band_from_ruid(dr->ruid, &drb);

					dr->present = true;
					if (sr->channel > 0U) {
						dr->band = (sr->band == 2U) ? 2U :
							   ((sr->channel <= 14U) ? 0U : 1U);
					} else if (sr_has_ruid_band) {
						dr->band = srb;
					} else if (sr->band == 2U) {
						dr->band = 2U;
					} else if (sr->band == 1U &&
						   !(dr_has_ruid_band && drb == 0U) &&
						   (dr->channel == 0U || dr->channel > 14U)) {
						dr->band = 1U;
					}
					if (!zmesh_mac_is_zero(sr->ruid)) {
						if (zmesh_mac_is_zero(dr->ruid)) {
							memcpy(dr->ruid, sr->ruid, 6U);
							dr->ruid_inferred = sr->ruid_inferred;
						} else if (!sr->ruid_inferred) {
							memcpy(dr->ruid, sr->ruid, 6U);
							dr->ruid_inferred = false;
						}
					}
					if (!zmesh_mac_is_zero(sr->bssid)) {
						memcpy(dr->bssid, sr->bssid, 6U);
						if (sr->bssid_verified)
							dr->bssid_verified = true;
					}
					/* A measured value also when it is 0, see zmesh_radio_ir.valid */
					if (sr->channel > 0U || (sr->valid & ZMESH_RV_CHANNEL) != 0U)
						dr->channel = sr->channel;
					if (dr->band == 0U && dr->channel > 14U)
						dr->band = 1U;
					if (dr->band == 0U && dr->bw_mhz > 40U) {
						dr->bw_mhz = 0U;
						dr->htmode[0] = '\0';
					}
					if ((sr->bw_mhz > 0U || (sr->valid & ZMESH_RV_BW) != 0U) &&
					    !(dr->band == 0U && sr->bw_mhz > 40U)) {
						uint16_t w = 0U;
						uint8_t gen = 0U;

						/* A frame without the generation leaves it as it is */
						if (!sr->htmode[0] && sr->bw_mhz != dr->bw_mhz &&
						    zmesh_htmode_parse(dr->htmode, &gen, &w))
							zmesh_htmode_format(dr->htmode, gen, sr->bw_mhz);
						dr->bw_mhz = sr->bw_mhz;
					}
					if (sr->htmode[0] && !(dr->band == 0U && sr->bw_mhz > 40U)) {
						if (strncmp(dr->htmode, "EHT", 3U) == 0 &&
						    strncmp(sr->htmode, "HE", 2U) == 0 &&
						    dr->bw_mhz > 0U)
							(void)snprintf(dr->htmode, sizeof(dr->htmode),
								       "EHT%u", (unsigned)dr->bw_mhz);
						else
							(void)snprintf(dr->htmode, sizeof(dr->htmode),
								       "%s", sr->htmode);
					}
					if (sr->chan_pref_summary[0])
						(void)snprintf(dr->chan_pref_summary,
							       sizeof(dr->chan_pref_summary), "%s",
							       sr->chan_pref_summary);
					if (sr->max_nss > dr->max_nss)
						dr->max_nss = sr->max_nss;
					if (sr->sta_count > 0U || (sr->valid & ZMESH_RV_STA) != 0U)
						dr->sta_count = sr->sta_count;
					if (sr->txpower != 0 || (sr->valid & ZMESH_RV_TXPOWER) != 0U)
						dr->txpower = sr->txpower;
					if ((sr->valid & ZMESH_RV_STATE) != 0U) {
						dr->up = sr->up;
						dr->disabled = sr->disabled;
					}
					dr->valid |= sr->valid;
					if (sr->subband != 0U)
						dr->subband = sr->subband;
					if (sr->modes != 0U)
						dr->modes = sr->modes;
					if (sr->chans != 0U)
						dr->chans = sr->chans;
					if (sr->cfg_known) {
						dr->cfg_known = true;
						dr->cfg_channel = sr->cfg_channel;
						memcpy(dr->cfg_htmode, sr->cfg_htmode, sizeof(dr->cfg_htmode));
						dr->cfg_txpower = sr->cfg_txpower;
						dr->cfg_err = sr->cfg_err;
					}
					if (sr->power_level[0])
						(void)snprintf(dr->power_level, sizeof(dr->power_level), "%s", sr->power_level);
					if (sr->txpower_label[0])
						(void)snprintf(dr->txpower_label, sizeof(dr->txpower_label), "%s", sr->txpower_label);
					if (sr->ssid[0])
						(void)snprintf(dr->ssid, sizeof(dr->ssid), "%s", sr->ssid);
					if (sr->chan_util_pct > 0U || (sr->valid & ZMESH_RV_UTIL) != 0U)
						dr->chan_util_pct = sr->chan_util_pct;
					if (dr->band != old_band)
						band_changed = true;
				}
			}
			if (band_changed)
				refresh_node_client_bands(st, idx);
		}
		if (in->port_count > 0U) {
			uint8_t p;
			dst->port_count = in->port_count;
			for (p = 0U; p < in->port_count && p < ZMESH_MAX_PORTS; ++p)
				dst->ports[p] = in->ports[p];
		}
		return idx;
	}
	if (st->node_count >= ZMESH_MAX_NODES)
		return -1;
	st->nodes[st->node_count] = *in;
	if (st->role != ZMESH_ROLE_AGENT)
		st->nodes[st->node_count].role = ZMESH_ROLE_AGENT;
	st->nodes[st->node_count].online = true;
	st->nodes[st->node_count].rx_packets = 1U;
	st->nodes[st->node_count].last_seen_ms = zmesh_mono_ms();
	node_slot_init(st, st->node_count);
	if (is_new_out)
		*is_new_out = true;
	return (int)(st->node_count++);
}

/* ---- Non-blocking roam.d Hook Engine (FG-ZRM-01) ---- */

static void reap_roam_hooks(struct zmeshd_state *st)
{
	size_t i;
	int status = 0;

	if (!st)
		return;
	for (i = 0U; i < ZMESH_MAX_HOOK_PROCS; ++i) {
		pid_t p = st->hook_pids[i];
		pid_t r;
		if (p <= 0)
			continue;
		r = waitpid(p, &status, WNOHANG);
		if (r == p || (r < 0 && errno == ECHILD))
			st->hook_pids[i] = 0;
	}
}

ZMESH_NOINLINE
static int run_roam_hooks(struct zmeshd_state *st,
			  const char *sta_mac, const char *dst_bssid,
			  const char *old_ifname, const char *new_ifname)
{
	DIR *dir;
	struct dirent *de;
	int executed = 0;
	const char *dst_s = dst_bssid ? dst_bssid : "";
	const char *old_s = old_ifname ? old_ifname : "";
	const char *new_s = new_ifname ? new_ifname : "";

	if (!st || !st->hook_dir[0] || !sta_mac || !sta_mac[0])
		return 0;

	reap_roam_hooks(st);
	dir = opendir(st->hook_dir);
	if (!dir)
		return 0;

	while ((de = readdir(dir)) != NULL) {
		char full[320];
		struct stat sb;
		size_t slot = ZMESH_MAX_HOOK_PROCS, k;
		pid_t pid;

		if (de->d_name[0] == '.')
			continue;
		if (snprintf(full, sizeof(full), "%s/%s", st->hook_dir, de->d_name) >=
		    (int)sizeof(full))
			continue;
		if (stat(full, &sb) != 0 || !S_ISREG(sb.st_mode) || (sb.st_mode & 0111) == 0)
			continue;

		reap_roam_hooks(st);
		for (k = 0U; k < ZMESH_MAX_HOOK_PROCS; ++k) {
			if (st->hook_pids[k] <= 0) {
				slot = k;
				break;
			}
		}
		if (slot == ZMESH_MAX_HOOK_PROCS) {
			st->hook_drops++;
			break;
		}

		pid = fork();
		if (pid == 0) {
			char *argv[5];
			(void)signal(SIGINT, SIG_DFL);
			(void)signal(SIGTERM, SIG_DFL);
			(void)signal(SIGPIPE, SIG_DFL);
			(void)setenv("ZMESH_STA_MAC", sta_mac, 1);
			(void)setenv("ZMESH_DST_BSSID", dst_s, 1);
			(void)setenv("ZMESH_OLD_IFNAME", old_s, 1);
			(void)setenv("ZMESH_NEW_IFNAME", new_s, 1);
			(void)setenv("ZMESH_BRIDGE", st->bridge, 1);
			(void)setenv("ZMESH_IFNAME", old_s, 1);
			argv[0] = full;
			argv[1] = (char *)sta_mac;
			argv[2] = (char *)dst_s;
			argv[3] = st->bridge;
			argv[4] = NULL;
			execv(full, argv);
			_exit(127);
		} else if (pid > 0) {
			int st_code = 0;
			if (waitpid(pid, &st_code, WNOHANG) == 0)
				st->hook_pids[slot] = pid;
			executed++;
		}
	}
	(void)closedir(dir);
	return executed;
}

/* ---- Vendor-agnostic zmesh_mod_host_api callbacks ---- */

static void build_host_api(struct zmeshd_state *st, struct zmesh_mod_host_api *host);
#ifndef ZMESH_NO_WSC
static bool host_peer_admitted(void *host_ctx, const uint8_t src_mac[6]);
#endif

static int host_send_l2(void *host_ctx, const uint8_t dst_mac[6], uint16_t ethertype,
			const uint8_t *payload, size_t len)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;

	if (!st)
		return (int)ZMESH_ERR_INVAL;
	return (int)zmeshd_net_send_l2(&st->net, dst_mac, ethertype, payload, len);
}

static int host_send_cmdu_frag(void *host_ctx, const uint8_t dst_mac[6],
			       uint16_t msg_type, uint16_t mid, uint8_t flags,
			       const uint8_t *tlv_buf, size_t tlv_len)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	size_t effective_len = tlv_len;
	size_t off = 0U, tlv_rem = 0U;
	uint8_t fid = 0U;

	if (!st || !dst_mac || (!tlv_buf && tlv_len > 0U))
		return (int)ZMESH_ERR_INVAL;

	if (tlv_buf && tlv_len >= 3U) {
		size_t p = 0U;
		while (p + 3U <= tlv_len) {
			uint8_t t = tlv_buf[p];
			uint16_t tl = (uint16_t)(((uint16_t)tlv_buf[p + 1U] << 8) |
						 (uint16_t)tlv_buf[p + 2U]);
			if (t == ZMESH_TLV_EOM && tl == 0U) {
				effective_len = p;
				break;
			}
			if (p + 3U + (size_t)tl > tlv_len)
				break;
			p += 3U + (size_t)tl;
		}
	}

	do {
		size_t rem = effective_len - off;
		size_t chunk = rem;
		bool is_last;
		uint8_t fflags;
		uint8_t *frame = st->tx_frag_buf;
		zmesh_err_t rc;

		if (rem > ZMESH_1905_FRAG_MAX) {
			if (tlv_rem >= ZMESH_1905_FRAG_MAX) {
				chunk = ZMESH_1905_FRAG_MAX;
				tlv_rem -= chunk;
			} else {
				size_t scan = tlv_rem;
				size_t last_tlv_end = tlv_rem;
				tlv_rem = 0U;

				while (scan + 3U <= rem && scan <= ZMESH_1905_FRAG_MAX) {
					uint16_t tl = (uint16_t)(
						((uint16_t)tlv_buf[off + scan + 1U] << 8) |
						(uint16_t)tlv_buf[off + scan + 2U]);
					size_t next = scan + 3U + (size_t)tl;
					if (next <= ZMESH_1905_FRAG_MAX && next <= rem) {
						last_tlv_end = next;
						scan = next;
					} else {
						break;
					}
				}
				if (last_tlv_end > 0U) {
					chunk = last_tlv_end;
				} else {
					uint16_t tl = (uint16_t)(
						((uint16_t)tlv_buf[off + 1U] << 8) |
						(uint16_t)tlv_buf[off + 2U]);
					size_t tlv_total = 3U + (size_t)tl;
					chunk = ZMESH_1905_FRAG_MAX;
					if (tlv_total > chunk && tlv_total <= rem)
						tlv_rem = tlv_total - chunk;
					else
						tlv_rem = rem - chunk;
				}
			}
		} else {
			tlv_rem = 0U;
		}

		is_last = (off + chunk >= effective_len);
		if (!is_last && fid == 255U)
			return (int)ZMESH_ERR_NOSPC;
		fflags = is_last ? (uint8_t)(flags | ZMESH_1905_FLAG_LAST_FRAG)
				 : (uint8_t)(flags & (uint8_t)(~ZMESH_1905_FLAG_LAST_FRAG));

		frame[0] = 0x00U;
		frame[1] = 0x00U;
		frame[2] = (uint8_t)((msg_type >> 8) & 0xFFU);
		frame[3] = (uint8_t)(msg_type & 0xFFU);
		frame[4] = (uint8_t)((mid >> 8) & 0xFFU);
		frame[5] = (uint8_t)(mid & 0xFFU);
		frame[6] = fid;
		frame[7] = fflags;
		if (chunk > 0U)
			memcpy(frame + ZMESH_1905_HDR_LEN, tlv_buf + off, chunk);
		frame[ZMESH_1905_HDR_LEN + chunk] = ZMESH_TLV_EOM;
		frame[ZMESH_1905_HDR_LEN + chunk + 1U] = 0x00U;
		frame[ZMESH_1905_HDR_LEN + chunk + 2U] = 0x00U;

		rc = zmeshd_net_send_l2(&st->net, dst_mac, ZMESH_ETH_P_1905,
					frame, ZMESH_1905_HDR_LEN + chunk + 3U);
		if (rc != ZMESH_OK)
			return (int)rc;

		off += chunk;
		fid++;
	} while (off < effective_len);

	return (int)ZMESH_OK;
}

static struct zmesh_node_ir *host_find_node(void *host_ctx, const uint8_t al_mac[6])
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	int idx = find_node_idx(st, al_mac);

	return (idx >= 0) ? &st->nodes[idx] : NULL;
}

static struct zmesh_node_ir *host_find_or_add_node(void *host_ctx,
						   const uint8_t al_mac[6],
						   const char *proto_id)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	struct zmesh_node_ir *nd;
	int idx;

	if (!st || !al_mac || zmesh_mac_is_zero(al_mac))
		return NULL;
	if (host_is_node_unbound(st, al_mac)) {
		if (zmesh_mono_ms() < st->pair_until_ms)
			clear_node_unbound(st, al_mac);
		else
			return NULL;
	}
	if (is_local_host_mac(st, al_mac))
		return NULL;
	idx = find_node_idx_by_any_mac(st, al_mac);
	if (idx >= 0) {
		nd = &st->nodes[idx];
		if (can_override_node_proto(st, nd, proto_id))
			node_set_proto(st, (size_t)idx, proto_id);
		nd->online = true;
		nd->rx_packets++;
		nd->last_seen_ms = zmesh_mono_ms();
		return nd;
	}
	if (st->node_count >= ZMESH_MAX_NODES)
		return NULL;
	nd = &st->nodes[st->node_count];
	memset(nd, 0, sizeof(*nd));
	memcpy(nd->al_mac, al_mac, 6U);
	if (proto_id && proto_id[0])
		(void)snprintf(nd->proto_id, sizeof(nd->proto_id), "%s", proto_id);
	nd->role = ZMESH_ROLE_AGENT;
	nd->backhaul = ZMESH_LINK_UNKNOWN;
	nd->light_state = -1;
	nd->online = true;
	nd->rx_packets = 1U;
	nd->last_seen_ms = zmesh_mono_ms();
	node_slot_init(st, st->node_count);
	st->node_count++;
	return nd;
}

ZMESH_NOINLINE
static void handle_logical_sta_roam(struct zmeshd_state *st,
				    const uint8_t sta_mac[6],
				    const uint8_t old_owner_al[6],
				    const uint8_t old_bssid[6],
				    const uint8_t new_owner_al[6],
				    const uint8_t new_bssid[6],
				    uint64_t now_ms)
{
	uint32_t old_ifidx = 0U, new_ifidx = 0U;
	char old_ifn[16] = "", new_ifn[16] = "";
	char sta_s[18], bss_s[18] = "";
	int old_idx, hooks;

	if (!st || !sta_mac)
		return;
	if (old_owner_al && new_owner_al && old_bssid && new_bssid &&
	    memcmp(old_owner_al, st->net.local_mac, 6U) == 0 &&
	    memcmp(new_owner_al, st->net.local_mac, 6U) == 0 &&
	    zmeshd_local_hapd_same_mld_bssid(&st->local_hapd, old_bssid, new_bssid))
		return;

	if (!zmeshd_datapath_get_sta_port(&st->dp, sta_mac, &old_ifidx,
					  old_ifn, sizeof(old_ifn)) &&
	    old_owner_al && !zmesh_mac_is_zero(old_owner_al)) {
		(void)zmeshd_datapath_lookup_fdb_port(&st->dp, &st->net, old_owner_al,
						      &old_ifidx, old_ifn, sizeof(old_ifn));
	}
	if (new_owner_al && !zmesh_mac_is_zero(new_owner_al)) {
		(void)zmeshd_datapath_lookup_fdb_port(&st->dp, &st->net, new_owner_al,
						      &new_ifidx, new_ifn, sizeof(new_ifn));
	}

	/* Execute L0 flush (respects 250ms idempotency; flushes NPU 0x0b even if old_ifidx == new_ifidx) */
	(void)zmeshd_datapath_exec_roam_flush(&st->dp, &st->net, sta_mac, new_bssid,
					      old_ifidx, old_ifn, new_ifidx, new_ifn, now_ms);

	/* Dispatch remote 0x09 ROAM_FLUSH or local DEAUTHENTICATE to evict ghost STA on old owner */
	if (old_owner_al && memcmp(old_owner_al, st->net.local_mac, 6U) == 0) {
		bool same_owner = (new_owner_al &&
				   memcmp(new_owner_al, st->net.local_mac, 6U) == 0);
		if (!same_owner ||
		    (old_bssid && new_bssid && !zmesh_mac_is_zero(old_bssid) &&
		     memcmp(old_bssid, new_bssid, 6U) != 0)) {
			(void)zmeshd_local_hapd_del_client(&st->local_hapd, NULL,
							   old_bssid, sta_mac);
		}
	}
	old_idx = old_owner_al ? find_node_idx(st, old_owner_al) : -1;
	if (old_idx >= 0 && st->nodes[old_idx].online) {
		struct zmesh_mod_host_api hapi;
		struct zmesh_action_ir ract;

		build_host_api(st, &hapi);
		memset(&ract, 0, sizeof(ract));
		ract.kind = ZMESH_ACT_ROAM_FLUSH;
		memcpy(ract.sta_mac, sta_mac, 6U);
		if (new_owner_al)
			memcpy(ract.new_owner_al, new_owner_al, 6U);
		if (new_bssid)
			memcpy(ract.target_bssid, new_bssid, 6U);
		(void)zmeshd_ir_exec_action(&st->ir, &hapi, &st->nodes[old_idx], &ract);
	}

	{
		int new_idx = new_owner_al ? find_node_idx(st, new_owner_al) : -1;
		int src_slot = (old_owner_al && memcmp(old_owner_al, st->net.local_mac, 6U) == 0) ?
			       0 : ((old_idx >= 0) ? (old_idx + 1) : -1);
		int dst_slot = (new_owner_al && memcmp(new_owner_al, st->net.local_mac, 6U) == 0) ?
			       0 : ((new_idx >= 0) ? (new_idx + 1) : -1);
		zmeshd_roam_record_transition(&st->roam, src_slot, dst_slot, sta_mac,
					      old_owner_al, old_bssid,
					      new_owner_al, new_bssid, now_ms);
	}

	zmesh_format_mac(sta_mac, sta_s);
	if (new_bssid && !zmesh_mac_is_zero(new_bssid))
		zmesh_format_mac(new_bssid, bss_s);
	st->roam_events++;
	(void)snprintf(st->last_roam_mac, sizeof(st->last_roam_mac), "%.17s", sta_s);
	st->last_roam_ms = now_ms;
	hooks = run_roam_hooks(st, sta_s, bss_s, old_ifn, new_ifn);
	if (hooks > 0)
		st->roam_hooks_ran += (uint64_t)hooks;
}

/*
 * Copy a string field of a client record. The compiler knows the size of the
 * local copy in host_report_client() and rejects snprintf("%s") from it
 * (-Wformat-truncation).
 */
static void copy_field(char *dst, size_t cap, const char *src)
{
	size_t n = strnlen(src, cap - 1U);

	memcpy(dst, src, n);
	dst[n] = '\0';
}

/*
 * A client that left without a word stays in the station table of its old AP
 * for minutes. When this unit or another node has an association of it that is
 * younger than the one node idx reports, the reported one is a leftover: tell
 * the node to drop it, and leave the client where it is.
 */
ZMESH_NOINLINE
static bool assoc_is_leftover(struct zmeshd_state *st, int idx,
			      const struct zmesh_client_ir *cli, uint64_t now_ms)
{
	const int64_t since = (int64_t)now_ms - (int64_t)cli->online_sec * 1000 + 2000;
	const uint8_t *owner = NULL, *bssid = NULL;
	struct zmesh_mod_host_api hapi;
	struct zmesh_action_ir ract;
	size_t k;
	uint8_t c;

	/* online_sec 0 here: it has just connected, only authorized ones are in the list */
	for (c = 0U; c < st->local_hapd.client_count; ++c) {
		const struct zmesh_client_ir *lc = &st->local_hapd.clients[c];

		if (memcmp(lc->mac, cli->mac, 6U) == 0 &&
		    (int64_t)now_ms - (int64_t)lc->online_sec * 1000 > since) {
			owner = st->net.local_mac;
			bssid = lc->bssid;
		}
	}
	for (k = 0U; !owner && k < st->node_count; ++k) {
		if ((int)k == idx || !st->nodes[k].online)
			continue;
		for (c = 0U; c < st->node_client_cnt[k]; ++c) {
			const struct zmesh_remote_sta *rs = &st->node_clients[k][c];

			if (memcmp(rs->info.mac, cli->mac, 6U) == 0 &&
			    rs->assoc_ms != 0 && rs->assoc_ms > since) {
				owner = st->nodes[k].al_mac;
				bssid = rs->info.bssid;
			}
		}
	}
	if (!owner)
		return false;
	build_host_api(st, &hapi);
	memset(&ract, 0, sizeof(ract));
	ract.kind = ZMESH_ACT_ROAM_FLUSH;
	memcpy(ract.sta_mac, cli->mac, 6U);
	memcpy(ract.new_owner_al, owner, 6U);
	memcpy(ract.target_bssid, bssid, 6U);
	(void)zmeshd_ir_exec_action(&st->ir, &hapi, &st->nodes[idx], &ract);
	return true;
}

/*
 * When the client associated, as far as the report tells it; called before the
 * age goes into the slot. An age that does not grow (some agents always send
 * the same) must not make the association younger, only a smaller one does.
 */
static void note_assoc_ms(struct zmesh_remote_sta *slot, const struct zmesh_client_ir *cli,
			  uint64_t now_ms)
{
	const int64_t t = (int64_t)now_ms - (int64_t)cli->online_sec * 1000;

	if (slot->assoc_ms == 0) {
		if (cli->online_sec > 0U || cli->source_bit == ZMESH_CLI_SRC_1905_ASSOC)
			slot->assoc_ms = t;
	} else if (cli->online_sec > 0U &&
		   (cli->online_sec < slot->info.online_sec || t < slot->assoc_ms)) {
		slot->assoc_ms = t;
	}
}

ZMESH_NOINLINE
static void host_report_client(void *host_ctx, const uint8_t node_al[6],
			       const struct zmesh_client_ir *cli)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	int idx;
	size_t k;
	uint8_t c, cnt;
	uint64_t now_ms;
	bool is_oem, is_wired;
	struct zmesh_remote_sta *slot = NULL;
	char prev_hostname[64] = "";
	char prev_ip[46] = "";
	uint16_t prev_roam_cnt = 0U;
	uint8_t prev_owner_al[6] = { 0, 0, 0, 0, 0, 0 };
	uint8_t prev_bssid[6] = { 0, 0, 0, 0, 0, 0 };
	bool roamed_cross_node = false;

	if (!st || !node_al || !cli || zmesh_mac_is_zero(cli->mac))
		return;
	idx = find_node_idx(st, node_al);
	if (idx < 0)
		return;

	now_ms = zmesh_mono_ms();
	is_oem = (cli->source_bit & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) != 0U;
	is_wired = ((cli->source_bit & ZMESH_CLI_SRC_OEM_WIRED) != 0U) ||
		   (strcmp(cli->conn_type, "wired") == 0);

	/* An association the node has not aged out yet, the client is elsewhere */
	if (cli->source_bit == ZMESH_CLI_SRC_1905_ASSOC && !is_wired && cli->signal_dbm == 0 &&
	    cli->online_sec > 0U && assoc_is_leftover(st, idx, cli, now_ms))
		return;

	/* Cross-node ghost STA preemption (FG-ZRM-02, M1-T5) */
	if (!is_wired) {
		bool is_metrics_only =
			((cli->source_bit & ZMESH_CLI_SRC_1905_METRICS) != 0U) &&
			((cli->source_bit & (ZMESH_CLI_SRC_1905_ASSOC |
					     ZMESH_CLI_SRC_OEM_WIFI |
					     ZMESH_CLI_SRC_OEM_WIRED |
					     ZMESH_CLI_SRC_LOCAL_HAPD)) == 0U);
		int8_t rem_sig = zmesh_sanitize_rssi_dbm(
			(int)cli->signal_dbm,
			(int)st->nodes[idx].rssi_offset_db);
		uint8_t lc = 0U;
		const uint8_t *keep_local_bssid = NULL;
		bool reject_remote = false;

		/* Metrics-only (0x96/0xC8) must never preempt authoritative local ownership or emit ROAM_FLUSH */
		if (is_metrics_only) {
			const struct zmesh_sta_track_entry *ltr;
			for (lc = 0U; lc < st->local_hapd.client_count; ++lc) {
				if (memcmp(st->local_hapd.clients[lc].mac, cli->mac, 6U) == 0)
					return;
			}
			ltr = zmeshd_roam_find_sta_const(&st->roam, cli->mac);
			if (ltr && !zmesh_mac_is_zero(ltr->owner_al) &&
			    !zmesh_mac_is_zero(st->net.local_mac) &&
			    memcmp(ltr->owner_al, st->net.local_mac, 6U) == 0)
				return;
		}

		/* Inspect ALL matching local entries atomically before mutating any table */
		for (lc = 0U; lc < st->local_hapd.client_count; ++lc) {
			if (memcmp(st->local_hapd.clients[lc].mac, cli->mac, 6U) != 0)
				continue;
			int8_t loc_sig = st->local_hapd.clients[lc].signal_dbm;
			if (!keep_local_bssid)
				keep_local_bssid = st->local_hapd.clients[lc].bssid;
			if (loc_sig != 0 && rem_sig != ZMESH_RSSI_INVALID &&
			    ((rem_sig <= -80 && (int)loc_sig >= (int)rem_sig + 10) ||
			     (rem_sig <= -70 && (int)loc_sig >= (int)rem_sig + 15))) {
				keep_local_bssid = st->local_hapd.clients[lc].bssid;
				reject_remote = true;
				break;
			}
		}
		if (reject_remote) {
			if (st->nodes[idx].online && keep_local_bssid) {
				struct zmesh_mod_host_api hapi;
				struct zmesh_action_ir ract;
				build_host_api(st, &hapi);
				memset(&ract, 0, sizeof(ract));
				ract.kind = ZMESH_ACT_ROAM_FLUSH;
				memcpy(ract.sta_mac, cli->mac, 6U);
				memcpy(ract.new_owner_al, st->net.local_mac, 6U);
				memcpy(ract.target_bssid, keep_local_bssid, 6U);
				(void)zmeshd_ir_exec_action(&st->ir, &hapi,
							    &st->nodes[idx], &ract);
			}
			return;
		}

		for (k = 0U; k < st->node_count; ++k) {
			uint8_t j = 0U;
			if ((int)k == idx)
				continue;
			while (j < st->node_client_cnt[k]) {
				struct zmesh_remote_sta *old_s = &st->node_clients[k][j];
				if (memcmp(old_s->info.mac, cli->mac, 6U) == 0) {
					if (old_s->info.hostname[0] && !prev_hostname[0])
						(void)snprintf(prev_hostname, sizeof(prev_hostname),
							       "%s", old_s->info.hostname);
					if (old_s->info.ip[0] && !prev_ip[0])
						(void)snprintf(prev_ip, sizeof(prev_ip),
							       "%s", old_s->info.ip);
					if (old_s->info.roam_count > prev_roam_cnt)
						prev_roam_cnt = old_s->info.roam_count;
					memcpy(prev_owner_al, st->nodes[k].al_mac, 6U);
					memcpy(prev_bssid, old_s->info.bssid, 6U);
					roamed_cross_node = true;

					if (j + 1U < st->node_client_cnt[k]) {
						memmove(&st->node_clients[k][j],
							&st->node_clients[k][j + 1U],
							(size_t)(st->node_client_cnt[k] - j - 1U) *
							sizeof(st->node_clients[k][0]));
					}
					st->node_client_cnt[k]--;
				} else {
					j++;
				}
			}
		}
		lc = 0U;
		while (lc < st->local_hapd.client_count) {
			if (memcmp(st->local_hapd.clients[lc].mac, cli->mac, 6U) == 0) {
				if (!roamed_cross_node) {
					memcpy(prev_owner_al, st->net.local_mac, 6U);
					memcpy(prev_bssid, st->local_hapd.clients[lc].bssid, 6U);
					roamed_cross_node = true;
				}
				if (lc + 1U < st->local_hapd.client_count) {
					memmove(&st->local_hapd.clients[lc],
						&st->local_hapd.clients[lc + 1U],
						(size_t)(st->local_hapd.client_count - lc - 1U) *
						sizeof(st->local_hapd.clients[0]));
				}
				st->local_hapd.client_count--;
			} else {
				lc++;
			}
		}
	}

	cnt = st->node_client_cnt[idx];
	for (c = 0U; c < cnt && c < ZMESH_MAX_REMOTE_CLIENTS; ++c) {
		if (memcmp(st->node_clients[idx][c].info.mac, cli->mac, 6U) == 0) {
			slot = &st->node_clients[idx][c];
			break;
		}
	}

	if (slot) {
		struct zmesh_client_ir *dst = &slot->info;
		struct zmesh_sta_track_entry *tr =
			zmeshd_roam_observe_sta(&st->roam, node_al,
						st->nodes[idx].rssi_offset_db, cli,
						st->roam_cfg.roam_rssi_2g,
						st->roam_cfg.roam_rssi_5g, now_ms);
		bool same_node_band_roam = (!is_wired &&
					    !(tr && tr->is_mlo_active) &&
					    !zmesh_mac_is_zero(dst->bssid) &&
					    !zmesh_mac_is_zero(cli->bssid) &&
					    memcmp(dst->bssid, cli->bssid, 6U) != 0);
		uint8_t old_bss_local[6];

		if (same_node_band_roam)
			memcpy(old_bss_local, dst->bssid, 6U);

		slot->last_seen_ms = now_ms;
		if ((cli->source_bit & ZMESH_CLI_SRC_1905_METRICS) != 0U)
			slot->metrics_ms = now_ms;
		slot->source_mask |= cli->source_bit;
		dst->source_bit |= cli->source_bit;
		if ((cli->source_bit & (ZMESH_CLI_SRC_1905_ASSOC | ZMESH_CLI_SRC_OEM_WIFI)) != 0U) {
			memset(slot->pend_bssid, 0, sizeof(slot->pend_bssid));
			slot->pend_bssid_seq = 0U;
			memset(slot->pend_src_mac, 0, sizeof(slot->pend_src_mac));
			slot->pend_msg_type = 0U;
			slot->pend_mid = 0U;
			slot->pend_has_id = false;
		}

		if (is_oem) {
			if (cli->conn_type[0])
				(void)snprintf(dst->conn_type, sizeof(dst->conn_type), "%s",
					       cli->conn_type);
			if (cli->band[0])
				(void)snprintf(dst->band, sizeof(dst->band), "%s", cli->band);
			(void)snprintf(dst->port_label, sizeof(dst->port_label), "%s",
				       cli->port_label);
			if (cli->source_bit & ZMESH_CLI_SRC_OEM_WIRED) {
				memcpy(dst->bssid, cli->bssid, 6U);
				(void)snprintf(dst->vap_role, sizeof(dst->vap_role), "%s",
					       cli->vap_role);
			} else {
				if (!zmesh_mac_is_zero(cli->bssid))
					memcpy(dst->bssid, cli->bssid, 6U);
				if (cli->vap_role[0])
					(void)snprintf(dst->vap_role, sizeof(dst->vap_role),
						       "%s", cli->vap_role);
			}
		} else {
			if (!zmesh_mac_is_zero(cli->bssid))
				memcpy(dst->bssid, cli->bssid, 6U);
			if (cli->conn_type[0] && !dst->conn_type[0])
				(void)snprintf(dst->conn_type, sizeof(dst->conn_type), "%s",
					       cli->conn_type);
			if (cli->band[0] &&
			    (same_node_band_roam || !dst->band[0] ||
			     (slot->source_mask &
			      (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) == 0U))
				(void)snprintf(dst->band, sizeof(dst->band), "%s", cli->band);
			if (cli->vap_role[0] && !dst->vap_role[0])
				(void)snprintf(dst->vap_role, sizeof(dst->vap_role), "%s",
					       cli->vap_role);
			if (cli->port_label[0] && !dst->port_label[0])
				(void)snprintf(dst->port_label, sizeof(dst->port_label), "%s",
					       cli->port_label);
		}

		if (cli->ip[0])
			(void)snprintf(dst->ip, sizeof(dst->ip), "%s", cli->ip);
		else if (prev_ip[0] && !dst->ip[0])
			(void)snprintf(dst->ip, sizeof(dst->ip), "%s", prev_ip);
		if (cli->hostname[0])
			(void)snprintf(dst->hostname, sizeof(dst->hostname), "%s", cli->hostname);
		else if (prev_hostname[0] && !dst->hostname[0])
			(void)snprintf(dst->hostname, sizeof(dst->hostname), "%s", prev_hostname);
		if (cli->phy_mode[0])
			(void)snprintf(dst->phy_mode, sizeof(dst->phy_mode), "%s", cli->phy_mode);
		{
			int8_t san = zmesh_sanitize_rssi_dbm((int)cli->signal_dbm,
							     (int)st->nodes[idx].rssi_offset_db);
			if (san != ZMESH_RSSI_INVALID) {
				dst->signal_dbm = san;
				slot->signal_ms = now_ms;
			} else if (same_node_band_roam) {
				/* Those were of the other radio */
				dst->signal_dbm = 0;
				dst->tx_mbps = 0U;
				dst->rx_mbps = 0U;
			}
		}
		if (cli->tx_mbps > 0U)
			dst->tx_mbps = cli->tx_mbps;
		if (cli->rx_mbps > 0U)
			dst->rx_mbps = cli->rx_mbps;
		if (cli->raw_dl_rate > 0U)
			dst->raw_dl_rate = cli->raw_dl_rate;
		if (cli->raw_ul_rate > 0U)
			dst->raw_ul_rate = cli->raw_ul_rate;
		note_assoc_ms(slot, cli, now_ms);
		if (cli->online_sec > 0U)
			dst->online_sec = cli->online_sec;

		if (roamed_cross_node) {
			dst->roam_count = (uint16_t)(prev_roam_cnt + 1U);
			handle_logical_sta_roam(st, cli->mac, prev_owner_al, prev_bssid,
						node_al, dst->bssid, now_ms);
		} else if (same_node_band_roam) {
			dst->roam_count++;
			handle_logical_sta_roam(st, cli->mac, node_al, old_bss_local,
						node_al, dst->bssid, now_ms);
		}
		return;
	}

	if (cnt < ZMESH_MAX_REMOTE_CLIENTS) {
		slot = &st->node_clients[idx][cnt];
		st->node_client_cnt[idx] = (uint8_t)(cnt + 1U);
	} else {
		uint8_t oldest = 0U;
		for (c = 1U; c < ZMESH_MAX_REMOTE_CLIENTS; ++c) {
			if (st->node_clients[idx][c].last_seen_ms <
			    st->node_clients[idx][oldest].last_seen_ms)
				oldest = c;
		}
		slot = &st->node_clients[idx][oldest];
	}

	memset(slot, 0, sizeof(*slot));
	slot->info = *cli;
	{
		int8_t san = zmesh_sanitize_rssi_dbm((int)cli->signal_dbm,
						     (int)st->nodes[idx].rssi_offset_db);
		slot->info.signal_dbm = (san != ZMESH_RSSI_INVALID) ? san : 0;
	}
	if (!slot->info.conn_type[0])
		(void)snprintf(slot->info.conn_type, sizeof(slot->info.conn_type), "wifi");
	if (prev_hostname[0] && !slot->info.hostname[0])
		(void)snprintf(slot->info.hostname, sizeof(slot->info.hostname), "%s", prev_hostname);
	if (prev_ip[0] && !slot->info.ip[0])
		(void)snprintf(slot->info.ip, sizeof(slot->info.ip), "%s", prev_ip);
	slot->last_seen_ms = now_ms;
	slot->signal_ms = now_ms;
	if ((cli->source_bit & ZMESH_CLI_SRC_1905_METRICS) != 0U)
		slot->metrics_ms = now_ms;
	slot->source_mask = cli->source_bit;
	note_assoc_ms(slot, cli, now_ms);
	(void)zmeshd_roam_observe_sta(&st->roam, node_al,
				      st->nodes[idx].rssi_offset_db, cli,
				      st->roam_cfg.roam_rssi_2g,
				      st->roam_cfg.roam_rssi_5g, now_ms);

	if (roamed_cross_node) {
		slot->info.roam_count = (uint16_t)(prev_roam_cnt + 1U);
		handle_logical_sta_roam(st, cli->mac, prev_owner_al, prev_bssid,
					node_al, slot->info.bssid, now_ms);
	}
}

/*
 * Fresh signal, rates and band of a station. Not a roam: only refreshed on the
 * node that has it, or added there when nobody has it.
 */
ZMESH_NOINLINE
static void host_update_client(void *host_ctx, const uint8_t node_al[6],
			       const struct zmesh_client_ir *cli)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	struct zmesh_client_ir upd;
	size_t k;
	uint8_t c;
	int idx;

	if (!st || !node_al || !cli || zmesh_mac_is_zero(cli->mac))
		return;
	idx = find_node_idx(st, node_al);
	if (idx < 0)
		return;
	for (c = 0U; c < st->local_hapd.client_count; ++c)
		if (memcmp(st->local_hapd.clients[c].mac, cli->mac, 6U) == 0)
			return;
	for (k = 0U; k < st->node_count; ++k)
		for (c = 0U; (int)k != idx && c < st->node_client_cnt[k]; ++c)
			if (memcmp(st->node_clients[k][c].info.mac, cli->mac, 6U) == 0)
				return;
	upd = *cli;
	if (!zmesh_is_verified_unicast_bssid(upd.bssid))
		memset(upd.bssid, 0, sizeof(upd.bssid));
	for (c = 0U; c < st->node_client_cnt[idx]; ++c) {
		struct zmesh_client_ir *dst = &st->node_clients[idx][c].info;

		if (memcmp(dst->mac, upd.mac, 6U) != 0)
			continue;
		/* On another radio of the node now: signal and rates start again */
		if ((!zmesh_mac_is_zero(upd.bssid) && memcmp(dst->bssid, upd.bssid, 6U) != 0) ||
		    (upd.band[0] && dst->band[0] && strcmp(dst->band, upd.band) != 0)) {
			dst->signal_dbm = 0;
			dst->tx_mbps = 0U;
			dst->rx_mbps = 0U;
		}
		if (!zmesh_mac_is_zero(upd.bssid))
			memcpy(dst->bssid, upd.bssid, 6U);
		if (upd.band[0])
			copy_field(dst->band, sizeof(dst->band), upd.band);
		/* What the caller does not say stays */
		if (!upd.port_label[0])
			copy_field(upd.port_label, sizeof(upd.port_label), dst->port_label);
		break;
	}
	host_report_client(st, node_al, &upd);
}

static void host_prune_node_clients(void *host_ctx, const uint8_t node_al[6],
				    uint8_t source_mask, uint64_t min_seen_ms)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	int idx;
	uint8_t c = 0U;

	if (!st || !node_al)
		return;
	idx = find_node_idx(st, node_al);
	if (idx < 0)
		return;

	while (c < st->node_client_cnt[idx]) {
		struct zmesh_remote_sta *sta = &st->node_clients[idx][c];
		bool match = (source_mask == 0U) || ((sta->source_mask & source_mask) != 0U);

		if (match && sta->last_seen_ms < min_seen_ms) {
			uint8_t rem = (uint8_t)(st->node_client_cnt[idx] - c - 1U);
			if (rem > 0U) {
				memmove(&st->node_clients[idx][c],
					&st->node_clients[idx][c + 1U],
					(size_t)rem * sizeof(st->node_clients[idx][0]));
			}
			st->node_client_cnt[idx]--;
		} else {
			c++;
		}
	}
}

static void host_drop_client(void *host_ctx, const uint8_t node_al[6],
			     const uint8_t sta_mac[6], uint8_t source_mask)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;
	int idx;
	uint8_t c;

	if (!st || !node_al || !sta_mac)
		return;
	idx = find_node_idx(st, node_al);
	if (idx < 0)
		return;
	for (c = 0U; c < st->node_client_cnt[idx]; ++c) {
		struct zmesh_remote_sta *sta = &st->node_clients[idx][c];

		if (memcmp(sta->info.mac, sta_mac, 6U) != 0)
			continue;
		if ((sta->source_mask & source_mask) == 0U)
			return;
		sta->source_mask &= (uint8_t)~source_mask;
		if (sta->source_mask != 0U)
			return;
		st->node_client_cnt[idx]--;
		memmove(sta, sta + 1,
			(size_t)(st->node_client_cnt[idx] - c) * sizeof(*sta));
		return;
	}
}

static uint16_t host_next_mid(void *host_ctx)
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;

	if (!st)
		return 1U;
	if (++st->mid_seq == 0U)
		st->mid_seq = 1U;
	return st->mid_seq;
}

static void build_host_api(struct zmeshd_state *st, struct zmesh_mod_host_api *host)
{
	uint64_t now_ms = zmesh_mono_ms();

	memset(host, 0, sizeof(*host));
	memcpy(host->local_al_mac, st->net.local_mac, 6U);
	(void)snprintf(host->ssid, sizeof(host->ssid), "%s", st->intent.ssid);
	(void)snprintf(host->passphrase, sizeof(host->passphrase), "%s", st->intent.passphrase);
	host->akm_mask = st->intent.akm_mask;

	if (!st->local_ip[0] || now_ms < st->last_ip_refresh_ms ||
	    now_ms - st->last_ip_refresh_ms >= 2000ULL) {
		get_bridge_ipv4(st->bridge, st->local_ip);
		st->last_ip_refresh_ms = now_ms;
	}
	(void)snprintf(host->local_ip, sizeof(host->local_ip), "%s", st->local_ip);

	host->now_ms = now_ms;
	host->pairing_open = (now_ms < st->pair_until_ms);
	host->host_ctx = st;

	host->send_l2 = host_send_l2;
	host->send_cmdu_frag = host_send_cmdu_frag;
	host->find_or_add_node = host_find_or_add_node;
	host->find_node = host_find_node;
	host->report_client = host_report_client;
	host->prune_node_clients = host_prune_node_clients;
	host->drop_client = host_drop_client;
	host->update_client = host_update_client;
	host->next_mid = host_next_mid;
	host->get_node_cred = host_get_node_cred;
	host->is_node_unbound = host_is_node_unbound;

	(void)snprintf(host->bridge_if, sizeof(host->bridge_if), "%.31s", st->bridge);
	host->is_agent_role = (st->role == ZMESH_ROLE_AGENT);
	host->split_band = st->intent.split_band;
	(void)snprintf(host->ssid_5g, sizeof(host->ssid_5g), "%s", st->intent.ssid_5g);
	(void)snprintf(host->passphrase_5g, sizeof(host->passphrase_5g), "%s", st->intent.passphrase_5g);
	host->akm_mask_5g = st->intent.akm_mask_5g;
	(void)snprintf(host->ssid_5gh, sizeof(host->ssid_5gh), "%s", st->intent.ssid_5gh);
	(void)snprintf(host->passphrase_5gh, sizeof(host->passphrase_5gh), "%s", st->intent.passphrase_5gh);
	host->akm_mask_5gh = st->intent.akm_mask_5gh;
	fronthaul_rebuild(st);
	host->is_controller = zmesh_role_is_controller(st->role);
	/* No table, no ACD answers: with zte_acd off the queries are ignored */
	host->fronthaul = st->fh_cfg.zte_acd ? &st->fh : NULL;
#ifndef ZMESH_NO_WSC
	host->peer_admitted = host_peer_admitted;
#endif
}

/* ---- L0 Datapath Callbacks ---- */

static bool dp_should_ignore_mac(const uint8_t mac[6], void *ctx)
{
	const struct zmeshd_state *st = (const struct zmeshd_state *)ctx;
	size_t i;
	uint8_t r;

	if (!st || !mac)
		return false;
	if (is_local_host_mac(st, mac))
		return true;
	for (i = 0U; i < st->node_count; ++i) {
		if (memcmp(mac, st->nodes[i].al_mac, 6U) == 0)
			return true;
		for (r = 0U; r < st->nodes[i].radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			if ((!zmesh_mac_is_zero(st->nodes[i].radios[r].bssid) &&
			     memcmp(mac, st->nodes[i].radios[r].bssid, 6U) == 0) ||
			    (!zmesh_mac_is_zero(st->nodes[i].radios[r].ruid) &&
			     memcmp(mac, st->nodes[i].radios[r].ruid, 6U) == 0))
				return true;
		}
	}
	return false;
}

static void broadcast_remote_roam_flush(struct zmeshd_state *st,
					const uint8_t sta_mac[6],
					const uint8_t new_bssid[6])
{
	struct zmesh_mod_host_api hapi;
	struct zmesh_action_ir ract;
	size_t i;

	if (!st || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return;
	build_host_api(st, &hapi);
	memset(&ract, 0, sizeof(ract));
	ract.kind = ZMESH_ACT_ROAM_FLUSH;
	memcpy(ract.sta_mac, sta_mac, 6U);
	memcpy(ract.new_owner_al, st->net.local_mac, 6U);
	if (new_bssid && !zmesh_mac_is_zero(new_bssid))
		memcpy(ract.target_bssid, new_bssid, 6U);
	for (i = 0U; i < st->node_count && i < ZMESH_MAX_NODES; ++i) {
		if (!st->nodes[i].online)
			continue;
		if (strcmp(st->nodes[i].proto_id, "zmesh_ext") != 0)
			continue;
		(void)zmeshd_ir_exec_action(&st->ir, &hapi, &st->nodes[i], &ract);
	}
}

static void dp_on_port_roam(const uint8_t sta_mac[6],
			    uint32_t old_ifindex, const char *old_ifname,
			    uint32_t new_ifindex, const char *new_ifname,
			    void *ctx)
{
	struct zmeshd_state *st = (struct zmeshd_state *)ctx;
	char sta_s[18];
	int hooks;

	(void)old_ifindex;
	(void)new_ifindex;
	if (!st || !sta_mac)
		return;
	zmesh_format_mac(sta_mac, sta_s);
	st->roam_events++;
	(void)snprintf(st->last_roam_mac, sizeof(st->last_roam_mac), "%.17s", sta_s);
	st->last_roam_ms = zmesh_mono_ms();
	if (old_ifname && new_ifname && old_ifname[0] && new_ifname[0] &&
	    strcmp(old_ifname, new_ifname) != 0)
		zmeshd_roam_on_datapath_roam(&st->roam, sta_mac, st->last_roam_ms);
	if (old_ifname && old_ifname[0] &&
	    (!new_ifname || strcmp(old_ifname, new_ifname) != 0)) {
		size_t vi;
		for (vi = 0U; vi < ZMESHD_LOCAL_MAX_VAPS; ++vi) {
			if (st->local_hapd.vaps[vi].active &&
			    strcmp(st->local_hapd.vaps[vi].ifname, old_ifname) == 0) {
				(void)zmeshd_local_hapd_del_client(&st->local_hapd,
								   old_ifname, NULL, sta_mac);
				break;
			}
		}
	}
	if (new_ifname && new_ifname[0] &&
	    (!old_ifname || strcmp(old_ifname, new_ifname) != 0)) {
		size_t vi;
		for (vi = 0U; vi < ZMESHD_LOCAL_MAX_VAPS; ++vi) {
			if (st->local_hapd.vaps[vi].active &&
			    strcmp(st->local_hapd.vaps[vi].ifname, new_ifname) == 0) {
				broadcast_remote_roam_flush(st, sta_mac, NULL);
				break;
			}
		}
	}
	hooks = run_roam_hooks(st, sta_s, "", old_ifname, new_ifname);
	if (hooks > 0)
		st->roam_hooks_ran += (uint64_t)hooks;
}

static void populate_local_client_band(const struct zmeshd_local_hapd *lh,
				       const uint8_t bssid[6],
				       struct zmesh_client_ir *nc)
{
	uint8_t r;

	if (!lh || !bssid || !nc || zmesh_mac_is_zero(bssid))
		return;
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
		if (!lh->radios[r].present)
			continue;
		if (memcmp(lh->radios[r].bssid, bssid, 6U) == 0) {
			(void)snprintf(nc->band, sizeof(nc->band), "%s",
				       (lh->radios[r].band == 0U) ? "2.4G" :
				       ((lh->radios[r].band == 2U) ? "6G" : "5G"));
			return;
		}
	}
}

ZMESH_NOINLINE
static void on_local_hapd_sta_ev(const uint8_t sta_mac[6],
				 const uint8_t bssid[6],
				 const char *ifname,
				 bool connected,
				 void *ctx)
{
	struct zmeshd_state *st = (struct zmeshd_state *)ctx;
	size_t k;
	uint8_t c;

	if (!st || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return;

	if (connected) {
		uint8_t prev_owner_al[6] = { 0, 0, 0, 0, 0, 0 };
		uint8_t prev_bssid[6]    = { 0, 0, 0, 0, 0, 0 };
		bool roamed = false;
		bool exact_found = false, mld_sibling_found = false;

		for (k = 0U; k < st->node_count; ++k) {
			uint8_t j = 0U;
			while (j < st->node_client_cnt[k]) {
				if (memcmp(st->node_clients[k][j].info.mac, sta_mac, 6U) == 0) {
					memcpy(prev_owner_al, st->nodes[k].al_mac, 6U);
					memcpy(prev_bssid, st->node_clients[k][j].info.bssid, 6U);
					roamed = true;
					if (j + 1U < st->node_client_cnt[k]) {
						memmove(&st->node_clients[k][j],
							&st->node_clients[k][j + 1U],
							(size_t)(st->node_client_cnt[k] - j - 1U) *
							sizeof(st->node_clients[k][0]));
					}
					st->node_client_cnt[k]--;
				} else {
					j++;
				}
			}
		}
		uint8_t removed_bssids[ZMESHD_LOCAL_MAX_VAPS][6];
		uint8_t removed_cnt = 0U, ri;
		c = 0U;
		while (c < st->local_hapd.client_count) {
			if (memcmp(st->local_hapd.clients[c].mac, sta_mac, 6U) != 0) {
				c++;
				continue;
			}
			if (!zmesh_mac_is_zero(st->local_hapd.clients[c].bssid) &&
			    memcmp(st->local_hapd.clients[c].bssid, bssid, 6U) == 0) {
				populate_local_client_band(&st->local_hapd, bssid,
							   &st->local_hapd.clients[c]);
				exact_found = true;
				c++;
				continue;
			}
			if (zmeshd_local_hapd_same_mld_bssid(&st->local_hapd,
							     st->local_hapd.clients[c].bssid,
							     bssid)) {
				mld_sibling_found = true;
				c++;
				continue;
			}
			if (!zmesh_mac_is_zero(st->local_hapd.clients[c].bssid)) {
				if (!roamed) {
					memcpy(prev_owner_al, st->net.local_mac, 6U);
					memcpy(prev_bssid, st->local_hapd.clients[c].bssid, 6U);
					roamed = true;
				}
				if (removed_cnt < ZMESHD_LOCAL_MAX_VAPS)
					memcpy(removed_bssids[removed_cnt++],
					       st->local_hapd.clients[c].bssid, 6U);
			}
			if (c + 1U < st->local_hapd.client_count) {
				memmove(&st->local_hapd.clients[c],
					&st->local_hapd.clients[c + 1U],
					(size_t)(st->local_hapd.client_count - c - 1U) *
					sizeof(st->local_hapd.clients[0]));
			}
			st->local_hapd.client_count--;
		}
		if (!exact_found &&
		    st->local_hapd.client_count < ZMESHD_LOCAL_MAX_STAS) {
			struct zmesh_client_ir *nc = &st->local_hapd.clients[st->local_hapd.client_count++];
			memset(nc, 0, sizeof(*nc));
			memcpy(nc->mac, sta_mac, 6U);
			memcpy(nc->bssid, bssid, 6U);
			(void)snprintf(nc->conn_type, sizeof(nc->conn_type), "wifi");
			populate_local_client_band(&st->local_hapd, bssid, nc);
			nc->source_bit = ZMESH_CLI_SRC_LOCAL_HAPD;
		}
		if (roamed) {
			uint32_t new_idx = (ifname && ifname[0]) ? if_nametoindex(ifname) : 0U;
			if (new_idx > 0U)
				zmeshd_datapath_record_sta_port(&st->dp, sta_mac, new_idx, ifname,
								zmesh_mono_ms());
			handle_logical_sta_roam(st, sta_mac, prev_owner_al, prev_bssid,
						st->net.local_mac, bssid, zmesh_mono_ms());
			for (ri = 0U; ri < removed_cnt; ++ri)
				zmeshd_roam_notify_sta_left(&st->roam, st->net.local_mac,
							    sta_mac, removed_bssids[ri]);
		} else if (!mld_sibling_found) {
			/* Always evict remote ghost STA even if node_clients missed fast roam */
			broadcast_remote_roam_flush(st, sta_mac, bssid);
		}
		if (bssid && !zmesh_mac_is_zero(bssid)) {
			struct zmesh_client_ir ev_cli;
			memset(&ev_cli, 0, sizeof(ev_cli));
			memcpy(ev_cli.mac, sta_mac, 6U);
			memcpy(ev_cli.bssid, bssid, 6U);
			(void)snprintf(ev_cli.conn_type, sizeof(ev_cli.conn_type), "wifi");
			populate_local_client_band(&st->local_hapd, bssid, &ev_cli);
			ev_cli.source_bit = ZMESH_CLI_SRC_LOCAL_HAPD;
			(void)zmeshd_roam_observe_sta(&st->roam, st->net.local_mac, 0,
						      &ev_cli,
						      st->roam_cfg.roam_rssi_2g,
						      st->roam_cfg.roam_rssi_5g,
						      zmesh_mono_ms());
		}
	} else {
		bool notified = false;
		c = 0U;
		while (c < st->local_hapd.client_count) {
			if (memcmp(st->local_hapd.clients[c].mac, sta_mac, 6U) == 0 &&
			    (!bssid || zmesh_mac_is_zero(bssid) ||
			     memcmp(st->local_hapd.clients[c].bssid, bssid, 6U) == 0)) {
				uint8_t left_bssid[6];
				memcpy(left_bssid, st->local_hapd.clients[c].bssid, 6U);
				if (c + 1U < st->local_hapd.client_count) {
					memmove(&st->local_hapd.clients[c],
						&st->local_hapd.clients[c + 1U],
						(size_t)(st->local_hapd.client_count - c - 1U) *
						sizeof(st->local_hapd.clients[0]));
				}
				st->local_hapd.client_count--;
				zmeshd_roam_notify_sta_left(&st->roam, st->net.local_mac,
							    sta_mac, left_bssid);
				notified = true;
			} else {
				c++;
			}
		}
		if (!notified && bssid && !zmesh_mac_is_zero(bssid)) {
			zmeshd_roam_notify_sta_left(&st->roam, st->net.local_mac,
						    sta_mac, bssid);
		}
	}
}

static void on_local_hapd_btm_resp(const uint8_t sta_mac[6],
				   const uint8_t src_bssid[6],
				   uint8_t status_code,
				   const uint8_t target_bssid[6],
				   void *ctx)
{
	struct zmeshd_state *st = (struct zmeshd_state *)ctx;

	(void)src_bssid;
	if (!st || !sta_mac)
		return;
	zmeshd_roam_on_btm_report(&st->roam, sta_mac, status_code,
				  target_bssid, zmesh_mono_ms());
}

/* ---- M2: Global 802.11k Neighbor Report Synthesis & 3s Debounced Push ---- */

static uint32_t nr_crc32_step(uint32_t crc, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	size_t i;
	int b;

	for (i = 0U; i < len; ++i) {
		crc ^= (uint32_t)p[i];
		for (b = 0; b < 8; ++b)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
	}
	return crc;
}

static const char *effective_radio_ssid(const struct zmeshd_state *st,
					const struct zmesh_radio_ir *r)
{
	if (r->ssid[0])
		return r->ssid;
	if (st->roam_cfg.smart_connect && st->intent.ssid[0])
		return st->intent.ssid;
	return "";
}

static bool nr_cand_already_listed(const struct zmesh_nr_entry_ir *list,
				   size_t cnt, const uint8_t bssid[6])
{
	size_t i;
	for (i = 0U; i < cnt; ++i) {
		if (memcmp(list[i].bssid, bssid, 6U) == 0)
			return true;
	}
	return false;
}

static void nr_try_append_radio(const struct zmeshd_state *st,
				const struct zmesh_radio_ir *r,
				bool node_has_11r,
				const uint8_t *exclude_bssid,
				const char *require_ssid,
				uint8_t want_high_band,
				struct zmesh_nr_entry_ir *out,
				size_t max_out,
				size_t *cnt_io)
{
	const char *cssid;
	bool is_high, is_he, md_11r;
	struct zmesh_nr_entry_ir *dst;

	if (*cnt_io >= max_out || !r->present || r->disabled || r->channel == 0U)
		return;
	if (!r->bssid_verified || !zmesh_is_verified_unicast_bssid(r->bssid))
		return;
	if (exclude_bssid && memcmp(r->bssid, exclude_bssid, 6U) == 0)
		return;
	cssid = effective_radio_ssid(st, r);
	if (!cssid[0])
		return;
	if (require_ssid && strcmp(cssid, require_ssid) != 0)
		return;
	is_high = (r->band >= 1U);
	if ((want_high_band != 0U) != is_high)
		return;
	if (nr_cand_already_listed(out, *cnt_io, r->bssid))
		return;

	dst = &out[*cnt_io];
	memset(dst, 0, sizeof(*dst));
	memcpy(dst->bssid, r->bssid, 6U);
	(void)snprintf(dst->ssid, sizeof(dst->ssid), "%s", cssid);
	dst->band     = r->band;
	dst->channel  = r->channel;
	dst->bw_mhz   = r->bw_mhz;
	dst->op_class = zmesh_calc_global_opclass(r->band, r->channel, r->bw_mhz);
	is_he  = (!r->htmode[0] || strncmp(r->htmode, "HE", 2U) == 0 ||
		  strncmp(r->htmode, "EHT", 3U) == 0);
	md_11r = (st->effective_11r && node_has_11r);
	if (zmesh_build_11k_nr_body(r->bssid, r->band, r->channel, r->bw_mhz,
				    is_he, md_11r, false, 0U,
				    NULL, 0U, dst->nr_hex26, sizeof(dst->nr_hex26)) != 13U)
		return;
	(void)zmesh_build_11k_nr_body(r->bssid, r->band, r->channel, r->bw_mhz,
				      is_he, md_11r, true, 0xFFU,
				      NULL, 0U, dst->btm_hex32, sizeof(dst->btm_hex32));
	(*cnt_io)++;
}

ZMESH_NOINLINE
static size_t zmeshd_synthesize_nr_for_radio(const struct zmeshd_state *st,
					     const uint8_t self_bssid[6],
					     const char *self_ssid,
					     uint8_t self_band,
					     struct zmesh_nr_entry_ir *out,
					     size_t max_out,
					     uint32_t *hash_out)
{
	size_t cnt = 0U, i;
	uint8_t pass, r;
	uint32_t crc = 0xFFFFFFFFU;

	(void)self_band;
	if (!st || !out || max_out == 0U || !self_ssid || !self_ssid[0]) {
		if (hash_out)
			*hash_out = 1U;
		return 0U;
	}

	/* Pass 0: 5G/6G same-SSID candidates first (R-RM030); Pass 1: 2.4G fallback */
	for (pass = 0U; pass < 2U; ++pass) {
		uint8_t want_high = (pass == 0U) ? 1U : 0U;
		for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
			if (self_bssid &&
			    zmeshd_local_hapd_same_mld_bssid(&st->local_hapd, self_bssid,
							     st->local_hapd.radios[r].bssid))
				continue;
			nr_try_append_radio(st, &st->local_hapd.radios[r], true,
					    self_bssid, self_ssid, want_high,
					    out, max_out, &cnt);
		}
		for (i = 0U; i < st->node_count; ++i) {
			const struct zmesh_node_ir *nd = &st->nodes[i];
			bool nd_11r;
			if (!nd->online)
				continue;
			nd_11r = ((nd->caps_mask & ZMESH_CAP_11R_FT) != 0U) ||
				 (strcmp(nd->proto_id, "owrt_ubus") == 0);
			for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
				nr_try_append_radio(st, &nd->radios[r], nd_11r,
						    self_bssid, self_ssid, want_high,
						    out, max_out, &cnt);
			}
		}
	}

	for (i = 0U; i < cnt; ++i) {
		crc = nr_crc32_step(crc, out[i].nr_hex26, 26U);
		crc = nr_crc32_step(crc, out[i].ssid, strlen(out[i].ssid));
	}
	crc ^= 0xFFFFFFFFU;
	if (hash_out)
		*hash_out = crc ? crc : 1U;
	return cnt;
}

ZMESH_NOINLINE
static size_t zmeshd_synthesize_nr_for_node(const struct zmeshd_state *st,
					    const struct zmesh_node_ir *target_nd,
					    struct zmesh_nr_entry_ir *out,
					    size_t max_out,
					    uint32_t *hash_out)
{
	size_t cnt = 0U, i;
	uint8_t tr, pass, r;
	uint32_t crc = 0xFFFFFFFFU;

	for (pass = 0U; pass < 2U; ++pass) {
		uint8_t want_high = (pass == 0U) ? 1U : 0U;
		uint8_t nslots = target_nd->radio_count ? target_nd->radio_count : 1U;
		for (tr = 0U; tr < nslots && tr < ZMESH_MAX_RADIOS; ++tr) {
			const char *req_ssid = (tr < target_nd->radio_count) ?
				effective_radio_ssid(st, &target_nd->radios[tr]) : st->intent.ssid;
			if (!req_ssid[0])
				continue;
			for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r)
				nr_try_append_radio(st, &st->local_hapd.radios[r], true,
						    NULL, req_ssid, want_high, out, max_out, &cnt);
			for (i = 0U; i < st->node_count; ++i) {
				const struct zmesh_node_ir *nd = &st->nodes[i];
				bool nd_11r;
				if (!nd->online)
					continue;
				nd_11r = ((nd->caps_mask & ZMESH_CAP_11R_FT) != 0U) ||
					 (strcmp(nd->proto_id, "owrt_ubus") == 0);
				for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
					/* Same-node cross-band same-SSID candidates included; module excludes self VAP BSSID */
					nr_try_append_radio(st, &nd->radios[r], nd_11r,
							    NULL, req_ssid, want_high, out, max_out, &cnt);
				}
			}
		}
	}
	for (i = 0U; i < cnt; ++i) {
		crc = nr_crc32_step(crc, out[i].nr_hex26, 26U);
		crc = nr_crc32_step(crc, out[i].ssid, strlen(out[i].ssid));
	}
	crc ^= 0xFFFFFFFFU;
	if (hash_out)
		*hash_out = crc ? crc : 1U;
	return cnt;
}

static uint32_t compute_cluster_nr_topo_sig(const struct zmeshd_state *st)
{
	uint32_t crc = 0xFFFFFFFFU;
	size_t i;
	uint8_t r, flags;

	flags = (uint8_t)((st->roam_cfg.roam_11k ? 1U : 0U) |
			  (st->effective_11r ? 2U : 0U) |
			  (st->roam_cfg.smart_connect ? 4U : 0U));
	crc = nr_crc32_step(crc, &flags, 1U);
	crc = nr_crc32_step(crc, st->intent.ssid, strlen(st->intent.ssid));
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
		const struct zmesh_radio_ir *rad = &st->local_hapd.radios[r];
		if (!rad->present || rad->disabled || !rad->bssid_verified)
			continue;
		crc = nr_crc32_step(crc, rad->bssid, 6U);
		crc = nr_crc32_step(crc, &rad->channel, 1U);
		crc = nr_crc32_step(crc, &rad->band, 1U);
		crc = nr_crc32_step(crc, &rad->bw_mhz, sizeof(rad->bw_mhz));
		crc = nr_crc32_step(crc, rad->htmode, strlen(rad->htmode));
		crc = nr_crc32_step(crc, rad->mld_addr, 6U);
		crc = nr_crc32_step(crc, rad->ssid, strlen(rad->ssid));
	}
	for (i = 0U; i < st->node_count; ++i) {
		const struct zmesh_node_ir *nd = &st->nodes[i];
		uint8_t on = nd->online ? 1U : 0U;
		crc = nr_crc32_step(crc, nd->al_mac, 6U);
		crc = nr_crc32_step(crc, &on, 1U);
		if (!nd->online)
			continue;
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			const struct zmesh_radio_ir *rad = &nd->radios[r];
			if (!rad->present || rad->disabled || !rad->bssid_verified)
				continue;
			crc = nr_crc32_step(crc, rad->bssid, 6U);
			crc = nr_crc32_step(crc, &rad->channel, 1U);
			crc = nr_crc32_step(crc, &rad->band, 1U);
			crc = nr_crc32_step(crc, &rad->bw_mhz, sizeof(rad->bw_mhz));
			crc = nr_crc32_step(crc, rad->htmode, strlen(rad->htmode));
			crc = nr_crc32_step(crc, rad->mld_addr, 6U);
			crc = nr_crc32_step(crc, rad->ssid, strlen(rad->ssid));
		}
	}
	crc ^= 0xFFFFFFFFU;
	return crc ? crc : 1U;
}

ZMESH_NOINLINE
static void zmeshd_reconcile_11k_neighbors(struct zmeshd_state *st,
					   uint64_t now_ms, bool force_now)
{
	uint32_t sig;
	uint8_t r;
	size_t i;
	struct zmesh_mod_host_api hapi;

	if (!st || st->role == ZMESH_ROLE_AGENT || !st->roam_cfg.roam_11k)
		return;
	sig = compute_cluster_nr_topo_sig(st);
	if (sig != st->last_topo_nr_sig) {
		st->last_topo_nr_sig = sig;
		st->nr_dirty_since_ms = now_ms;
		st->nr_sync_pending = true;
	}
	if (!force_now) {
		if (!st->nr_sync_pending)
			return;
		if (now_ms >= st->nr_dirty_since_ms &&
		    now_ms - st->nr_dirty_since_ms < ZMESH_NR_DEBOUNCE_MS)
			return;
	}
	st->nr_sync_pending = false;

	/* 1. Push to controller's local hostapd VAPs */
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
		struct zmesh_radio_ir *rad = &st->local_hapd.radios[r];
		const char *essid;
		uint32_t h = 0U;
		size_t cnt;
		if (!st->local_hapd.vaps[r].active || !rad->present || rad->disabled)
			continue;
		essid = effective_radio_ssid(st, rad);
		cnt = zmeshd_synthesize_nr_for_radio(st, rad->bssid, essid, rad->band,
						     st->nr_scratch, ZMESH_MAX_NR_ENTRIES, &h);
		if (st->local_hapd.vaps[r].last_nr_hash != h) {
			if (zmeshd_local_hapd_sync_neighbors(&st->local_hapd, r,
							     st->nr_scratch, cnt) == ZMESH_OK) {
				st->local_hapd.vaps[r].last_nr_hash = h;
				rad->nr_hash = h;
				st->nr_sync_pushes++;
			} else {
				st->local_hapd.vaps[r].last_nr_hash = 0U;
				rad->nr_hash = 0U;
				st->nr_sync_pending = true;
			}
		}
	}

	/* 2. Push to whitebox / agentless remote nodes supporting ZMESH_ACT_SYNC_NR */
	build_host_api(st, &hapi);
	for (i = 0U; i < st->node_count; ++i) {
		struct zmesh_node_ir *nd = &st->nodes[i];
		uint32_t nh = 0U;
		size_t cnt;
		struct zmesh_action_ir act;
		if (!nd->online)
			continue;
		if (strcmp(nd->proto_id, "owrt_ubus") != 0 &&
		    strcmp(nd->proto_id, "zmesh_ext") != 0)
			continue;
		cnt = zmeshd_synthesize_nr_for_node(st, nd, st->nr_scratch,
						    ZMESH_MAX_NR_ENTRIES, &nh);
		if (nd->nr_pushed_hash != nh) {
			memset(&act, 0, sizeof(act));
			act.kind = ZMESH_ACT_SYNC_NR;
			act.nr_entries = st->nr_scratch;
			act.nr_count   = (uint8_t)cnt;
			if (zmeshd_ir_exec_action(&st->ir, &hapi, nd, &act) == ZMESH_OK) {
				nd->nr_pushed_hash = nh;
				st->nr_sync_pushes++;
			}
		}
	}
}

/* ---- M5: Dynamic roam_11r='auto' Gating, 60s Boot Convergence & FT State Persistence ---- */

#define ZMESH_FT_BOOT_GRACE_MS 60000ULL

static const char *roam_11r_mode_str(zmesh_11r_mode_t m)
{
	if (m == ZMESH_11R_AUTO)
		return "auto";
	return (m == ZMESH_11R_ON) ? "1" : "0";
}

static bool zmeshd_node_is_closed_mtwifi(const struct zmeshd_state *st,
					 const struct zmesh_node_ir *nd)
{
	uint8_t r;
	size_t pi;

	if (!nd)
		return false;
	for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		if (nd->radios[r].dialect == ZMESH_DIALECT_MTWIFI_JEDI ||
		    nd->radios[r].dialect == ZMESH_DIALECT_MTWIFI_LOGAN)
			return true;
	}
	if (nd->profile_id[0]) {
		if (strncasecmp(nd->profile_id, "mtwifi", 6U) == 0)
			return true;
		if (st) {
			for (pi = 0U; pi < st->ir.profile_count; ++pi) {
				const struct zmesh_device_profile *pf = &st->ir.profiles[pi];
				if (strcmp(pf->id, nd->profile_id) == 0 &&
				    (pf->dialect == ZMESH_DIALECT_MTWIFI_JEDI ||
				     pf->dialect == ZMESH_DIALECT_MTWIFI_LOGAN))
					return true;
			}
		}
	}
	return false;
}

static bool zmeshd_eval_node_11r_cap(const struct zmeshd_state *st,
				     struct zmesh_node_ir *nd,
				     char *reason_out, size_t reason_sz)
{
	bool is_whitebox = (strcmp(nd->proto_id, "zmesh_ext") == 0 ||
			    strcmp(nd->proto_id, "owrt_ubus") == 0);
	bool has_sae = ((st->intent.akm_mask & ZMESH_AKM_SAE) != 0U);

	if (!is_whitebox) {
		nd->caps_mask &= (uint16_t)~ZMESH_CAP_11R_FT;
		if (reason_out && reason_sz > 0U)
			(void)snprintf(reason_out, reason_sz, "hetero_proto:%.31s",
				       nd->proto_id[0] ? nd->proto_id : "unknown");
		return false;
	}
	if (zmeshd_node_is_closed_mtwifi(st, nd) && has_sae) {
		/* FG-ZRM-20 / M5-T1: Closed-source .dat mtwifi lacks hostapd wildcard R0KH FT-SAE */
		nd->caps_mask &= (uint16_t)~ZMESH_CAP_11R_FT;
		if (reason_out && reason_sz > 0U)
			(void)snprintf(reason_out, reason_sz, "mtwifi_sae_unsupported");
		return false;
	}
	nd->caps_mask |= ZMESH_CAP_11R_FT;
	return true;
}

ZMESH_NOINLINE
static void zmeshd_load_cluster_ft_state(struct zmeshd_state *st)
{
	FILE *fp;
	char buf[512];
	size_t n;
	bool had_h = false;

	if (!st || !st->cluster_state_path[0])
		return;
	fp = fopen(st->cluster_state_path, "rb");
	if (!fp)
		return;
	n = fread(buf, 1U, sizeof(buf) - 1U, fp);
	(void)fclose(fp);
	buf[n] = '\0';
	if (json_get_bool(buf, "had_hetero_nodes", &had_h))
		st->boot_had_hetero = had_h;
}

ZMESH_NOINLINE
static void zmeshd_write_ft_json_files(struct zmeshd_state *st)
{
	uint16_t mdid = st->roam_cfg.mobility_domain ? st->roam_cfg.mobility_domain : 0x5A4DU;
	char ereason[96], tmp[192];
	FILE *fp;

	if (st->ft_files_persisted &&
	    st->last_persisted_11r == st->effective_11r &&
	    st->last_persisted_hetero == st->has_hetero_11r &&
	    st->last_persisted_mdid == mdid &&
	    strcmp(st->last_persisted_reason, st->ft_block_reason) == 0)
		return;

	zmesh_json_escape(ereason, sizeof(ereason), st->ft_block_reason);
	if (st->ft_runtime_path[0]) {
		ensure_parent_dir(st->ft_runtime_path);
		(void)snprintf(tmp, sizeof(tmp), "%.159s.tmp", st->ft_runtime_path);
		fp = fopen(tmp, "wb");
		if (fp) {
			fprintf(fp,
				"{\n"
				"  \"effective_11r\": %s,\n"
				"  \"roam_11r_mode\": \"%s\",\n"
				"  \"mdid\": \"%04x\",\n"
				"  \"has_hetero_nodes\": %s,\n"
				"  \"ft_block_reason\": \"%s\"\n"
				"}\n",
				st->effective_11r ? "true" : "false",
				roam_11r_mode_str(st->roam_cfg.roam_11r_mode),
				(unsigned)mdid,
				st->has_hetero_11r ? "true" : "false",
				ereason);
			(void)fclose(fp);
			(void)rename(tmp, st->ft_runtime_path);
		}
	}
	if (st->cluster_state_path[0]) {
		bool persist_hetero = st->has_hetero_11r ||
			(strcmp(st->ft_block_reason, "boot_grace_hetero") == 0);
		ensure_parent_dir(st->cluster_state_path);
		(void)snprintf(tmp, sizeof(tmp), "%.159s.tmp", st->cluster_state_path);
		fp = fopen(tmp, "wb");
		if (fp) {
			fprintf(fp,
				"{\n"
				"  \"had_hetero_nodes\": %s,\n"
				"  \"last_effective_11r\": %s,\n"
				"  \"ft_block_reason\": \"%s\"\n"
				"}\n",
				persist_hetero ? "true" : "false",
				st->effective_11r ? "true" : "false",
				ereason);
			(void)fclose(fp);
			(void)rename(tmp, st->cluster_state_path);
		}
	}
	st->ft_files_persisted = true;
	st->last_persisted_11r = st->effective_11r;
	st->last_persisted_hetero = st->has_hetero_11r;
	st->last_persisted_mdid = mdid;
	(void)snprintf(st->last_persisted_reason, sizeof(st->last_persisted_reason),
		       "%s", st->ft_block_reason);
}

static bool zmesh_is_placeholder_ssid(const char *s)
{
	const char *p, *end;
	size_t len;

	if (!s)
		return true;
	p = s;
	while (*p != '\0' && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' ||
			      *p == '\f' || *p == '\v'))
		p++;
	end = p + strlen(p);
	while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' ||
			   end[-1] == '\n' || end[-1] == '\f' || end[-1] == '\v'))
		end--;
	len = (size_t)(end - p);
	if (len == 0U)
		return true;
	if (len == 5U && strncasecmp(p, "zmesh", 5U) == 0)
		return true;
	if (len == 4U && strncasecmp(p, "zwrt", 4U) == 0)
		return true;
	return false;
}

static bool zmesh_has_placeholder_local_sync_ssid(const struct zmeshd_state *st)
{
	if (!st)
		return true;
	if (zmesh_is_placeholder_ssid(st->intent.ssid))
		return true;
	if (st->intent.ssid_5g[0] != '\0' && zmesh_is_placeholder_ssid(st->intent.ssid_5g))
		return true;
	return false;
}

static void spawn_local_wifi_sync_nonblocking(const struct zmeshd_state *st)
{
	pid_t pid;
	const char *skip_env;

	if (!st || !st->allow_local_wifi_exec)
		return;
	skip_env = getenv("ZMESH_SKIP_LOCAL_SYNC");
	if (skip_env && strcmp(skip_env, "1") == 0)
		return;
	if (access("/var/run/zmesh/skip_local_sync", F_OK) == 0)
		return;
	if (zmesh_has_placeholder_local_sync_ssid(st))
		return;
	if (access("/usr/libexec/zmesh/sync-local-wifi", X_OK) != 0)
		return;
	pid = fork();
	if (pid == 0) {
		char *av[2] = { "/usr/libexec/zmesh/sync-local-wifi", NULL };
		char *ev[2] = { "PATH=/usr/sbin:/sbin:/usr/bin:/bin", NULL };
		(void)setsid();
		execve(av[0], av, ev);
		_exit(127);
	}
}

ZMESH_NOINLINE
static void zmeshd_reconcile_ft_state_ex(struct zmeshd_state *st,
					 uint64_t now_ms,
					 bool allow_local_sync)
{
	bool enc_allows_ft, has_hetero = false, want_11r = false, flipped = false;
	char blocker[48] = "none";
	uint16_t mdid;
	size_t i;
	struct zmesh_mod_host_api hapi;

	if (!st || st->role == ZMESH_ROLE_AGENT)
		return;

	mdid = st->roam_cfg.mobility_domain ? st->roam_cfg.mobility_domain : 0x5A4DU;
	enc_allows_ft = ((st->intent.akm_mask & (ZMESH_AKM_OPEN | ZMESH_AKM_OWE)) == 0U);

	for (i = 0U; i < st->node_count && i < ZMESH_MAX_NODES; ++i) {
		struct zmesh_node_ir *nd = &st->nodes[i];
		char rbuf[48] = "";
		if (host_is_node_unbound(st, nd->al_mac))
			continue;
		/*
		 * M5-T1 / M5-R3: Keep bound hetero child nodes counted even during brief
		 * transient offline flaps so effective_11r never oscillates 0->1->0!
		 */
		if (!zmeshd_eval_node_11r_cap(st, nd, rbuf, sizeof(rbuf))) {
			if (!has_hetero) {
				has_hetero = true;
				(void)snprintf(blocker, sizeof(blocker), "%s", rbuf);
			}
		}
	}
	if (has_hetero)
		st->boot_had_hetero = true;

	if (st->roam_cfg.roam_11r_mode == ZMESH_11R_OFF) {
		want_11r = false;
		(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
			       "disabled_by_config");
	} else if (!enc_allows_ft) {
		want_11r = false;
		(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
			       "encryption_open");
	} else if (st->roam_cfg.roam_11r_mode == ZMESH_11R_ON) {
		want_11r = true;
		if (has_hetero)
			(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
				       "forced_on_with_hetero:%.36s", blocker);
		else
			(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
				       "forced_on");
	} else {
		/* ZMESH_11R_AUTO */
		if (has_hetero) {
			want_11r = false;
			(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
				       "%s", blocker);
		} else if (st->boot_had_hetero && now_ms >= st->boot_ms &&
			   (now_ms - st->boot_ms) < ZMESH_FT_BOOT_GRACE_MS) {
			want_11r = false;
			(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason),
				       "boot_grace_hetero");
		} else {
			want_11r = true;
			(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason), "none");
		}
	}

	flipped = (!st->ft_state_inited || st->effective_11r != want_11r ||
		   st->intent.mdid != mdid);
	if (st->ft_state_inited && st->effective_11r != want_11r)
		st->ft_transitions++;

	st->ft_state_inited = true;
	st->has_hetero_11r = has_hetero;
	st->effective_11r = want_11r;
	st->intent.roam_11r = want_11r;
	st->intent.mdid = mdid;

	zmeshd_write_ft_json_files(st);

	if (flipped) {
		st->nr_sync_pending = true;
		st->nr_dirty_since_ms = now_ms;
		if (allow_local_sync && !zmesh_has_placeholder_local_sync_ssid(st))
			spawn_local_wifi_sync_nonblocking(st);
	}

	build_host_api(st, &hapi);
	for (i = 0U; i < st->node_count && i < ZMESH_MAX_NODES; ++i) {
		struct zmesh_node_ir *nd = &st->nodes[i];
		struct zmesh_action_ir act;
		int8_t want_i8 = want_11r ? 1 : 0;
		if (!nd->online)
			continue;
		if (strcmp(nd->proto_id, "zmesh_ext") != 0 &&
		    strcmp(nd->proto_id, "owrt_ubus") != 0)
			continue;
		/* For closed-source mtwifi under SAE, force child FT=0 even if forced_on */
		if ((nd->caps_mask & ZMESH_CAP_11R_FT) == 0U)
			want_i8 = 0;
		if (st->node_ft_pushed[i] == want_i8 && st->node_ft_mdid[i] == mdid)
			continue;
		memset(&act, 0, sizeof(act));
		act.kind      = ZMESH_ACT_SYNC_FT;
		act.ft_enable = (want_i8 != 0);
		act.mdid      = mdid;
		if (zmeshd_ir_exec_action(&st->ir, &hapi, nd, &act) == ZMESH_OK) {
			st->node_ft_pushed[i] = want_i8;
			st->node_ft_mdid[i]   = mdid;
		}
	}
}

ZMESH_NOINLINE
static void zmeshd_reconcile_ft_state(struct zmeshd_state *st, uint64_t now_ms)
{
	zmeshd_reconcile_ft_state_ex(st, now_ms, true);
}

/* ---- M4: Unicast 7-Protocol Steering Dispatch & Multi-Factor Arbitrator ---- */

static bool is_verified_local_radio_bssid(const struct zmeshd_state *st,
					  const uint8_t mac[6])
{
	uint8_t r;

	if (!st || !mac)
		return false;
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
		const struct zmesh_radio_ir *rad = &st->local_hapd.radios[r];
		if (rad->present && !rad->disabled && rad->bssid_verified &&
		    memcmp(rad->bssid, mac, 6U) == 0)
			return true;
	}
	return false;
}

static bool is_valid_wireless_steer_target(const struct zmeshd_state *st,
					   const uint8_t dst_bssid[6])
{
	if (!st || !zmesh_is_verified_unicast_bssid(dst_bssid))
		return false;
	/* FG-ZRM-17 / M4-R1: Reject controller br-lan MAC unless explicitly a verified VAP BSSID */
	if (!zmesh_mac_is_zero(st->net.local_mac) &&
	    memcmp(dst_bssid, st->net.local_mac, 6U) == 0 &&
	    !is_verified_local_radio_bssid(st, dst_bssid))
		return false;
	return true;
}

static size_t zmeshd_collect_roam_cand_pool(struct zmeshd_state *st)
{
	size_t cnt = 0U, ni;
	uint8_t r;

	if (!st)
		return 0U;
	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS && cnt < ZMESH_ROAM_MAX_CAND_POOL; ++r) {
		const struct zmesh_radio_ir *rad = &st->local_hapd.radios[r];
		const char *essid;
		struct zmesh_roam_cand_bss *cb;
		if (!rad->present || rad->disabled || rad->channel == 0U ||
		    !rad->bssid_verified || !zmesh_is_verified_unicast_bssid(rad->bssid))
			continue;
		essid = effective_radio_ssid(st, rad);
		if (!essid[0])
			continue;
		cb = &st->roam.cand_pool[cnt++];
		memset(cb, 0, sizeof(*cb));
		cb->slot = 0U;
		memcpy(cb->owner_al, st->net.local_mac, 6U);
		memcpy(cb->bssid, rad->bssid, 6U);
		memcpy(cb->mld_addr, rad->mld_addr, 6U);
		(void)snprintf(cb->ssid, sizeof(cb->ssid), "%s", essid);
		(void)snprintf(cb->proto_id, sizeof(cb->proto_id), "local_hapd");
		cb->band = rad->band;
		cb->channel = rad->channel;
		cb->bw_mhz = rad->bw_mhz ? rad->bw_mhz : ((rad->band == 0U) ? 20U : 80U);
		cb->op_class = zmesh_calc_global_opclass(rad->band, rad->channel, cb->bw_mhz);
		cb->chan_util_pct = rad->chan_util_pct;
		cb->backhaul = ZMESH_LINK_WIRED;
		cb->hops = 0U;
		cb->is_he = (!rad->htmode[0] || strncmp(rad->htmode, "HE", 2U) == 0 ||
			     strncmp(rad->htmode, "EHT", 3U) == 0);
		cb->has_11r = true;
		cb->est_sta_rssi_dbm = ZMESH_RSSI_INVALID;
	}

	for (ni = 0U; ni < st->node_count && ni < ZMESH_MAX_NODES; ++ni) {
		const struct zmesh_node_ir *nd = &st->nodes[ni];
		bool nd_11r;
		if (!nd->online)
			continue;
		nd_11r = ((nd->caps_mask & ZMESH_CAP_11R_FT) != 0U) ||
			 (strcmp(nd->proto_id, "owrt_ubus") == 0);
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS &&
		     cnt < ZMESH_ROAM_MAX_CAND_POOL; ++r) {
			const struct zmesh_radio_ir *rad = &nd->radios[r];
			const char *essid;
			struct zmesh_roam_cand_bss *cb;
			if (!rad->present || rad->disabled || rad->channel == 0U ||
			    ((rad->valid & ZMESH_RV_STATE) != 0U && !rad->up) ||
			    !rad->bssid_verified || !zmesh_is_verified_unicast_bssid(rad->bssid))
				continue;
			essid = effective_radio_ssid(st, rad);
			if (!essid[0])
				continue;
			cb = &st->roam.cand_pool[cnt++];
			memset(cb, 0, sizeof(*cb));
			cb->slot = (uint8_t)(ni + 1U);
			memcpy(cb->owner_al, nd->al_mac, 6U);
			memcpy(cb->bssid, rad->bssid, 6U);
			(void)snprintf(cb->ssid, sizeof(cb->ssid), "%s", essid);
			(void)snprintf(cb->proto_id, sizeof(cb->proto_id), "%.19s", nd->proto_id);
			cb->band = rad->band;
			cb->channel = rad->channel;
			cb->bw_mhz = rad->bw_mhz ? rad->bw_mhz : ((rad->band == 0U) ? 20U : 80U);
			cb->op_class = zmesh_calc_global_opclass(rad->band, rad->channel, cb->bw_mhz);
			cb->chan_util_pct = rad->chan_util_pct;
			cb->backhaul = nd->backhaul;
			cb->hops = nd->hops ? nd->hops : ((nd->backhaul == ZMESH_LINK_WIRED) ? 0U : 1U);
			cb->is_he = (!rad->htmode[0] || strncmp(rad->htmode, "HE", 2U) == 0 ||
				     strncmp(rad->htmode, "EHT", 3U) == 0);
			cb->has_11r = nd_11r;
			cb->est_sta_rssi_dbm = ZMESH_RSSI_INVALID;
		}
	}
	return cnt;
}

static void resolve_verified_node_src_bssid(const struct zmesh_node_ir *nd,
					    const uint8_t hint_bssid[6],
					    uint8_t hint_band,
					    uint8_t out_bssid[6])
{
	uint8_t r;

	if (hint_bssid && zmesh_is_verified_unicast_bssid(hint_bssid)) {
		memcpy(out_bssid, hint_bssid, 6U);
		return;
	}
	if (nd) {
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			if (nd->radios[r].band == hint_band && nd->radios[r].bssid_verified &&
			    zmesh_is_verified_unicast_bssid(nd->radios[r].bssid)) {
				memcpy(out_bssid, nd->radios[r].bssid, 6U);
				return;
			}
		}
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			if (nd->radios[r].bssid_verified &&
			    zmesh_is_verified_unicast_bssid(nd->radios[r].bssid)) {
				memcpy(out_bssid, nd->radios[r].bssid, 6U);
				return;
			}
		}
	}
	memset(out_bssid, 0, 6U);
}

/* Channel of an AP of the mesh, 0 = not known */
static uint8_t bssid_channel(const struct zmeshd_state *st, const uint8_t bssid[6])
{
	size_t i;
	uint8_t r;

	for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r)
		if (st->local_hapd.radios[r].present &&
		    memcmp(st->local_hapd.radios[r].bssid, bssid, 6U) == 0)
			return st->local_hapd.radios[r].channel;
	for (i = 0U; i < st->node_count; ++i)
		for (r = 0U; r < st->nodes[i].radio_count && r < ZMESH_MAX_RADIOS; ++r)
			if (memcmp(st->nodes[i].radios[r].bssid, bssid, 6U) == 0)
				return st->nodes[i].radios[r].channel;
	return 0U;
}

static bool zmeshd_locate_sta_owner(const struct zmeshd_state *st,
				    const uint8_t sta_mac[6],
				    uint8_t *slot_out,
				    uint8_t src_bssid_out[6],
				    uint8_t *band_out)
{
	uint8_t lc, c;
	size_t ni;
	int best_node = -1;
	uint64_t best_seen = 0ULL;
	uint8_t best_bssid[6] = { 0 };
	uint8_t best_band = 1U;
	const struct zmesh_sta_track_entry *tr;

	if (!st || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return false;

	for (lc = 0U; lc < st->local_hapd.client_count; ++lc) {
		const struct zmesh_client_ir *cl = &st->local_hapd.clients[lc];
		if (memcmp(cl->mac, sta_mac, 6U) == 0 &&
		    strcmp(cl->conn_type, "wired") != 0) {
			*slot_out = 0U;
			memcpy(src_bssid_out, cl->bssid, 6U);
			*band_out = (strcmp(cl->band, "2.4G") == 0) ? 0U :
				    ((strcmp(cl->band, "6G") == 0) ? 2U : 1U);
			return true;
		}
	}

	for (ni = 0U; ni < st->node_count && ni < ZMESH_MAX_NODES; ++ni) {
		const struct zmesh_node_ir *nd = &st->nodes[ni];
		if (!nd->online)
			continue;
		for (c = 0U; c < st->node_client_cnt[ni] && c < ZMESH_MAX_REMOTE_CLIENTS; ++c) {
			const struct zmesh_remote_sta *rs = &st->node_clients[ni][c];
			if (memcmp(rs->info.mac, sta_mac, 6U) == 0 &&
			    strcmp(rs->info.conn_type, "wired") != 0) {
				if (best_node < 0 || rs->last_seen_ms >= best_seen) {
					uint8_t b = (strcmp(rs->info.band, "2.4G") == 0) ? 0U :
						    ((strcmp(rs->info.band, "6G") == 0) ? 2U : 1U);
					best_node = (int)ni;
					best_seen = rs->last_seen_ms;
					best_band = b;
					resolve_verified_node_src_bssid(nd, rs->info.bssid, b, best_bssid);
				}
			}
		}
	}
	if (best_node >= 0) {
		*slot_out = (uint8_t)(best_node + 1);
		memcpy(src_bssid_out, best_bssid, 6U);
		*band_out = best_band;
		return true;
	}

	tr = zmeshd_roam_find_sta_const(&st->roam, sta_mac);
	if (tr && !tr->is_wired && !zmesh_mac_is_zero(tr->owner_al)) {
		if (!zmesh_mac_is_zero(st->net.local_mac) &&
		    memcmp(tr->owner_al, st->net.local_mac, 6U) == 0) {
			*slot_out = 0U;
			memcpy(src_bssid_out, tr->bssid, 6U);
			*band_out = tr->band;
			return true;
		}
		for (ni = 0U; ni < st->node_count && ni < ZMESH_MAX_NODES; ++ni) {
			if (st->nodes[ni].online &&
			    memcmp(st->nodes[ni].al_mac, tr->owner_al, 6U) == 0) {
				*slot_out = (uint8_t)(ni + 1U);
				resolve_verified_node_src_bssid(&st->nodes[ni], tr->bssid,
								tr->band, src_bssid_out);
				*band_out = tr->band;
				return true;
			}
		}
	}
	return false;
}

ZMESH_NOINLINE
static zmesh_err_t zmeshd_dispatch_unicast_steer(struct zmeshd_state *st,
						 uint8_t src_slot,
						 uint8_t src_band,
						 const uint8_t dst_owner_al[6],
						 const struct zmesh_roam_req_ir *rreq,
						 uint64_t now_ms)
{
	struct zmesh_mod_host_api hapi;
	struct zmesh_action_ir act;
	struct zmesh_node_ir *nd;
	const uint8_t *src_al;
	bool is_hard;
	uint8_t ci;
	zmesh_err_t rc;

	if (!st || !rreq)
		return ZMESH_ERR_INVAL;
	if (!is_valid_wireless_steer_target(st, rreq->dst_bssid))
		return ZMESH_ERR_INVAL;

	is_hard = ((rreq->steer_flags & ZMESH_STEER_F_HARD) != 0U);
	if (src_slot == 0U) {
		rc = zmeshd_local_hapd_send_btm(&st->local_hapd, rreq);
		src_al = st->net.local_mac;
	} else {
		size_t idx = (size_t)(src_slot - 1U);
		if (idx >= st->node_count || !st->nodes[idx].online)
			return ZMESH_ERR_NOENT;
		nd = &st->nodes[idx];
		src_al = nd->al_mac;

		memset(&act, 0, sizeof(act));
		act.kind           = ZMESH_ACT_STEER;
		act.band           = src_band;
		act.channel        = rreq->dst_channel;
		memcpy(act.sta_mac, rreq->sta_mac, 6U);
		memcpy(act.src_bssid, rreq->src_bssid, 6U);
		memcpy(act.target_bssid, rreq->dst_bssid, 6U);
		act.disassoc_timer = rreq->disassoc_timer;
		act.steer_flags    = rreq->steer_flags;
		act.cand_count     = (rreq->cand_count > ZMESH_MAX_BTM_CANDS) ?
				     ZMESH_MAX_BTM_CANDS : rreq->cand_count;
		for (ci = 0U; ci < act.cand_count; ++ci) {
			(void)snprintf(act.cand_nr_hex[ci], sizeof(act.cand_nr_hex[ci]),
				       "%s", rreq->cand_nr_hex[ci]);
		}

		build_host_api(st, &hapi);
		rc = zmeshd_ir_exec_action(&st->ir, &hapi, nd, &act);
		if (rc == ZMESH_ERR_UNSUPPORTED) {
			rc = zmeshd_ir_lower_roam(&st->ir, nd, rreq, &st->rpc_tx);
			if (rc == ZMESH_OK) {
				rc = zmeshd_net_send_l2(&st->net, st->rpc_tx.dst_mac,
							st->rpc_tx.ethertype,
							st->rpc_tx.buf, st->rpc_tx.len);
			}
		}
	}

	if (rc == ZMESH_OK) {
		zmeshd_roam_mark_btm_sent(&st->roam, rreq->sta_mac,
					  src_al, rreq->src_bssid,
					  dst_owner_al ? dst_owner_al : src_al,
					  rreq->dst_bssid, is_hard, now_ms);
	}
	return rc;
}

ZMESH_NOINLINE
static void zmeshd_run_roam_arbitrator_tick(struct zmeshd_state *st, uint64_t now_ms)
{
	size_t ccnt, pcnt, p;

	if (!st || !zmesh_role_is_controller(st->role) || !st->roam_cfg.roam_11v)
		return;
	ccnt = zmeshd_collect_roam_cand_pool(st);
	pcnt = zmeshd_roam_arbitrate(&st->roam, st->roam.cand_pool, ccnt,
				     st->roam_cfg.roam_auto_steer,
				     st->roam_cfg.band_steering,
				     st->roam_cfg.roam_rssi_2g,
				     st->roam_cfg.roam_rssi_5g,
				     st->roam_cfg.roam_hysteresis,
				     st->effective_11r, now_ms,
				     st->roam.plan_scratch,
				     ZMESH_ROAM_MAX_PLANS_TICK);
	for (p = 0U; p < pcnt; ++p) {
		const struct zmesh_roam_steer_plan *pl = &st->roam.plan_scratch[p];
		(void)zmeshd_dispatch_unicast_steer(st, pl->src_slot, pl->src_band,
						    pl->dst_owner_al, &pl->req, now_ms);
	}
}

/* ---- IEEE 1905.1a Multi-Fragment Reassembly ---- */

static size_t strip_nonlast_frag_eom(const uint8_t *frag, size_t frag_len,
				     size_t *mid_tlv_rem_io)
{
	size_t p = 0U;

	if (*mid_tlv_rem_io > 0U) {
		size_t data_len = frag_len;
		if (data_len >= 3U && frag[data_len - 3U] == 0U &&
		    frag[data_len - 2U] == 0U && frag[data_len - 1U] == 0U)
			data_len -= 3U;
		if (*mid_tlv_rem_io > data_len) {
			*mid_tlv_rem_io -= data_len;
			return data_len;
		}
		p = *mid_tlv_rem_io;
		*mid_tlv_rem_io = 0U;
	}

	while (p + 3U <= frag_len) {
		uint8_t t = frag[p];
		uint16_t tl = (uint16_t)(((uint16_t)frag[p + 1U] << 8) |
					 (uint16_t)frag[p + 2U]);
		if (t == ZMESH_TLV_EOM && tl == 0U)
			return p;
		if (p + 3U + (size_t)tl > frag_len) {
			size_t data_len = frag_len;
			if (data_len >= 3U && frag[data_len - 3U] == 0U &&
			    frag[data_len - 2U] == 0U && frag[data_len - 1U] == 0U)
				data_len -= 3U;
			if (p + 3U + (size_t)tl > data_len)
				*mid_tlv_rem_io = (p + 3U + (size_t)tl) - data_len;
			return data_len;
		}
		p += 3U + (size_t)tl;
	}

	if (frag_len >= 3U && frag[frag_len - 3U] == 0U &&
	    frag[frag_len - 2U] == 0U && frag[frag_len - 1U] == 0U)
		return frag_len - 3U;
	return frag_len;
}

static int cmdu_reassemble(struct zmeshd_state *st, const uint8_t src_mac[6],
			   const struct zmesh_cmdu_hdr *hdr,
			   const uint8_t *frag, size_t frag_len,
			   const uint8_t **out_buf, size_t *out_len)
{
	uint64_t now_ms = zmesh_mono_ms();
	struct zmesh_cmdu_reasm *slot = NULL;
	struct zmesh_cmdu_reasm *free_slot = NULL;
	struct zmesh_cmdu_reasm *oldest_slot = &st->reasm[0];
	size_t i, add_len;
	bool is_last = (hdr->flags & ZMESH_1905_FLAG_LAST_FRAG) != 0U;

	for (i = 0U; i < ZMESH_REASM_SLOTS; ++i) {
		struct zmesh_cmdu_reasm *s = &st->reasm[i];
		if (s->active && now_ms > s->ts_ms &&
		    now_ms - s->ts_ms > ZMESH_REASM_TIMEOUT_MS)
			s->active = false;
		if (s->active &&
		    memcmp(s->src_mac, src_mac, 6U) == 0 &&
		    s->msg_type == hdr->msg_type &&
		    s->mid == hdr->mid) {
			slot = s;
		}
		if (!s->active && !free_slot)
			free_slot = s;
		if (s->ts_ms < oldest_slot->ts_ms)
			oldest_slot = s;
	}

	if (hdr->fid == 0U) {
		if (!slot)
			slot = free_slot ? free_slot : oldest_slot;
		slot->active = false;
		slot->mid_tlv_rem = 0U;
		add_len = strip_nonlast_frag_eom(frag, frag_len, &slot->mid_tlv_rem);
		if (add_len > ZMESH_REASM_BUF_SZ)
			return -1;
		memcpy(slot->src_mac, src_mac, 6U);
		slot->msg_type = hdr->msg_type;
		slot->mid = hdr->mid;
		slot->next_fid = 1U;
		slot->ts_ms = now_ms;
		slot->len = add_len;
		if (add_len > 0U)
			memcpy(slot->buf, frag, add_len);
		slot->active = true;
		return 0;
	}

	if (!slot)
		return -1;
	if (hdr->fid < slot->next_fid)
		return 0;
	if (hdr->fid != slot->next_fid) {
		slot->active = false;
		return -1;
	}

	add_len = is_last ? frag_len : strip_nonlast_frag_eom(frag, frag_len, &slot->mid_tlv_rem);
	if (slot->len + add_len > ZMESH_REASM_BUF_SZ) {
		slot->active = false;
		return -1;
	}
	if (add_len > 0U)
		memcpy(slot->buf + slot->len, frag, add_len);
	slot->len += add_len;
	slot->next_fid++;
	slot->ts_ms = now_ms;

	if (!is_last)
		return 0;

	slot->active = false;
	*out_buf = slot->buf;
	*out_len = slot->len;
	return 1;
}

static int resolve_radio_idx_for_bssid(const struct zmeshd_state *st, int idx,
				       const uint8_t bssid[6])
{
	const struct zmesh_node_ir *nd;
	uint8_t r, i;

	if (!st || idx < 0 || (size_t)idx >= st->node_count ||
	    !bssid || zmesh_mac_is_zero(bssid))
		return -1;
	nd = &st->nodes[idx];
	for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		const struct zmesh_radio_ir *rd = &nd->radios[r];
		if ((!zmesh_mac_is_zero(rd->bssid) && memcmp(rd->bssid, bssid, 6U) == 0) ||
		    (!zmesh_mac_is_zero(rd->ruid) && memcmp(rd->ruid, bssid, 6U) == 0))
			return (int)r;
	}
	for (i = 0U; i < st->node_bss_cnt[idx] && i < ZMESH_MAX_VAPS; ++i) {
		if (memcmp(st->node_bss[idx][i], bssid, 6U) == 0) {
			uint8_t ri = st->node_bss_radio[idx][i];
			if (ri < nd->radio_count && ri < ZMESH_MAX_RADIOS)
				return (int)ri;
			break;
		}
	}
	return -1;
}

static const char *resolve_band_for_bssid_idx(const struct zmeshd_state *st, int idx,
					      const uint8_t bssid[6])
{
	int ri = resolve_radio_idx_for_bssid(st, idx, bssid);

	if (ri >= 0)
		return band_name(st->nodes[idx].radios[ri].band);
	return "";
}

static const char *resolve_band_for_bssid(const struct zmesh_node_ir *nd,
					  const uint8_t bssid[6])
{
	uint8_t r;

	if (!nd || !bssid || zmesh_mac_is_zero(bssid))
		return "";
	for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		const struct zmesh_radio_ir *rd = &nd->radios[r];
		if ((!zmesh_mac_is_zero(rd->bssid) && memcmp(rd->bssid, bssid, 6U) == 0) ||
		    (!zmesh_mac_is_zero(rd->ruid) && memcmp(rd->ruid, bssid, 6U) == 0))
			return band_name(rd->band);
	}
	return "";
}

static void refresh_node_client_bands(struct zmeshd_state *st, int idx)
{
	uint8_t c;

	if (!st || idx < 0 || (size_t)idx >= st->node_count)
		return;
	for (c = 0U; c < st->node_client_cnt[idx]; ++c) {
		struct zmesh_remote_sta *sta = &st->node_clients[idx][c];
		const char *bname;
		if ((sta->source_mask & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) != 0U)
			continue;
		bname = resolve_band_for_bssid_idx(st, idx, sta->info.bssid);
		if (bname[0])
			(void)snprintf(sta->info.band, sizeof(sta->info.band), "%s", bname);
	}
}

/*
 * Drop the clients of node idx that only 1905 told about and that were last
 * seen before min_seen_ms, and in a metrics report before min_metrics_ms.
 */
static void sweep_1905_clients(struct zmeshd_state *st, size_t idx, uint64_t min_seen_ms,
			       uint64_t min_metrics_ms)
{
	uint8_t c = 0U;

	while (c < st->node_client_cnt[idx]) {
		struct zmesh_remote_sta *sta = &st->node_clients[idx][c];

		if ((sta->source_mask & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) != 0U ||
		    (sta->source_mask & (ZMESH_CLI_SRC_1905_ASSOC | ZMESH_CLI_SRC_1905_METRICS)) == 0U ||
		    sta->last_seen_ms >= min_seen_ms || sta->metrics_ms >= min_metrics_ms) {
			c++;
			continue;
		}
		/* No fast polling and no steering for one that is gone */
		zmeshd_roam_notify_sta_left(&st->roam, st->nodes[idx].al_mac, sta->info.mac, NULL);
		st->node_client_cnt[idx]--;
		memmove(sta, sta + 1, (size_t)(st->node_client_cnt[idx] - c) * sizeof(*sta));
	}
}

/*
 * The Associated Clients of a frame are all clients of the node, but an agent
 * with many of them leaves out what does not fit into it: one with a recent
 * metrics report stays.
 */
ZMESH_NOINLINE
static void parse_assoc_clients_tlv(struct zmeshd_state *st, int idx,
				    const struct zmesh_tlv_index *tlvs, uint16_t msg_type)
{
	struct zmesh_node_ir *nd;
	uint16_t ti;
	bool saw_assoc = false;
	uint16_t radio_stas[ZMESH_MAX_RADIOS];
	uint64_t sweep_ts;

	if (!st || idx < 0 || (size_t)idx >= st->node_count || !tlvs)
		return;
	memset(radio_stas, 0, sizeof(radio_stas));
	nd = &st->nodes[idx];
	sweep_ts = zmesh_mono_ms();

	for (ti = 0U; ti < tlvs->count; ++ti) {
		const struct zmesh_tlv_span *t = &tlvs->items[ti];
		size_t pos;
		uint8_t nbss, bi;

		if (t->type != ZMESH_TLV_ASSOC_CLIENTS || t->len < 1U)
			continue;
		saw_assoc = true;
		nbss = t->val[0];
		pos = 1U;
		for (bi = 0U; bi < nbss && pos + 8U <= t->len; ++bi) {
			const uint8_t *bssid = t->val + pos;
			uint16_t nsta = (uint16_t)(((uint16_t)t->val[pos + 6U] << 8) | t->val[pos + 7U]);
			uint16_t si;
			int ri = resolve_radio_idx_for_bssid(st, idx, bssid);
			const char *bname = (ri >= 0) ? band_name(nd->radios[ri].band) : "";

			if (ri >= 0 && ri < (int)ZMESH_MAX_RADIOS) {
				uint32_t sum = (uint32_t)radio_stas[ri] + (uint32_t)nsta;
				radio_stas[ri] = (sum > 0xFFFFU) ? 0xFFFFU : (uint16_t)sum;
			}
			pos += 8U;
			for (si = 0U; si < nsta && pos + 8U <= t->len; ++si) {
				struct zmesh_client_ir cli;
				memset(&cli, 0, sizeof(cli));
				memcpy(cli.mac, t->val + pos, 6U);
				memcpy(cli.bssid, bssid, 6U);
				(void)snprintf(cli.conn_type, sizeof(cli.conn_type), "wifi");
				if (bname[0])
					(void)snprintf(cli.band, sizeof(cli.band), "%s", bname);
				cli.online_sec = (uint32_t)(
					((uint16_t)t->val[pos + 6U] << 8) | t->val[pos + 7U]);
				cli.source_bit = ZMESH_CLI_SRC_1905_ASSOC;
				host_report_client(st, nd->al_mac, &cli);
				pos += 8U;
			}
		}
	}
	/* A zmesh-agent without clients leaves the TLV out */
	if (!saw_assoc && !(msg_type == ZMESH_CMDU_TOPO_RESPONSE &&
			    strcmp(nd->proto_id, "zmesh_ext") == 0))
		return;

	if (saw_assoc && !st->node_ext[idx].radio_state) {
		uint8_t r;
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			nd->radios[r].sta_count = radio_stas[r];
			nd->radios[r].valid |= ZMESH_RV_STA;
		}
	}

	sweep_1905_clients(st, (size_t)idx, sweep_ts,
			   sweep_ts > ZMESH_METRICS_KEEP_MS ?
			   sweep_ts - ZMESH_METRICS_KEEP_MS : 1U);

	{
		size_t k;
		for (k = 0U; k < st->node_count; ++k) {
			if ((int)k != idx)
				reconcile_node_backhaul(st, (int)k, NULL);
		}
	}
}

/* Keep every BSS (guest and backhaul too) the node lists in TLV 0x83 */
static void note_node_bss(struct zmeshd_state *st, int idx,
			  const struct zmesh_tlv_index *tlvs)
{
	const struct zmesh_node_ir *nd;
	bool seen = false, whole = true;
	uint8_t n = 0U;
	uint16_t ti;

	if (!st || idx < 0 || (size_t)idx >= st->node_count || !tlvs)
		return;
	nd = &st->nodes[idx];
	for (ti = 0U; ti < tlvs->count; ++ti) {
		const struct zmesh_tlv_span *t = &tlvs->items[ti];
		size_t pos = 1U;
		uint8_t ri, bi, nbss;

		if (t->type != ZMESH_TLV_AP_OPER_BSS || t->len < 1U)
			continue;
		seen = true;
		for (ri = 0U; ri < t->val[0] && pos + 7U <= t->len; ++ri) {
			const uint8_t *ruid = t->val + pos;
			uint8_t mapped_radio = 0xFFU;
			uint8_t r;

			for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
				if ((!zmesh_mac_is_zero(nd->radios[r].ruid) &&
				     memcmp(nd->radios[r].ruid, ruid, 6U) == 0) ||
				    (!zmesh_mac_is_zero(nd->radios[r].bssid) &&
				     memcmp(nd->radios[r].bssid, ruid, 6U) == 0)) {
					mapped_radio = r;
					break;
				}
			}
			nbss = t->val[pos + 6U];
			pos += 7U;
			for (bi = 0U; bi < nbss && pos + 7U <= t->len; ++bi) {
				if (n < ZMESH_MAX_VAPS) {
					memcpy(st->node_bss[idx][n], t->val + pos, 6U);
					st->node_bss_radio[idx][n] = mapped_radio;
					n++;
				} else {
					whole = false;
				}
				pos += 7U + (size_t)t->val[pos + 6U];
			}
		}
	}
	if (seen)
		st->node_bss_cnt[idx] = whole ? n : 0U;
}

static bool node_has_bss(const struct zmeshd_state *st, int idx, const uint8_t bssid[6])
{
	uint8_t i;

	for (i = 0U; i < st->node_bss_cnt[idx]; ++i) {
		if (memcmp(st->node_bss[idx][i], bssid, 6U) == 0)
			return true;
	}
	return st->node_bss_cnt[idx] == 0U ||
	       resolve_band_for_bssid(&st->nodes[idx], bssid)[0] != '\0';
}

/*
 * A change of BSSID counts as a roam and flushes the client's FDB entry and
 * hardware flows. A measurement (0x96, 0xC8) that names a BSS its node does not
 * list moves a client of that node only when the next one names it again. The
 * association reports (0x84, 0x92) always move it at once.
 */
static void hold_unlisted_bssid(struct zmeshd_state *st, int idx,
				struct zmesh_client_ir *cli)
{
	struct zmesh_remote_sta *sta = NULL;
	uint8_t c;

	for (c = 0U; c < st->node_client_cnt[idx] && !sta; ++c) {
		if (memcmp(st->node_clients[idx][c].info.mac, cli->mac, 6U) == 0)
			sta = &st->node_clients[idx][c];
	}
	if (!sta || zmesh_mac_is_zero(sta->info.bssid) || zmesh_mac_is_zero(cli->bssid))
		return;
	if (memcmp(sta->info.bssid, cli->bssid, 6U) == 0 ||
	    node_has_bss(st, idx, cli->bssid)) {
		memset(sta->pend_bssid, 0, sizeof(sta->pend_bssid));
		sta->pend_bssid_seq = 0U;
		memset(sta->pend_src_mac, 0, sizeof(sta->pend_src_mac));
		sta->pend_msg_type = 0U;
		sta->pend_mid = 0U;
		sta->pend_has_id = false;
		return;
	}
	if (memcmp(sta->pend_bssid, cli->bssid, 6U) == 0) {
		bool same_cmdu = (sta->pend_bssid_seq == st->rx_cmdu_seq) ||
				 (sta->pend_has_id &&
				  sta->pend_msg_type == st->rx_cmdu_msg_type &&
				  sta->pend_mid == st->rx_cmdu_mid &&
				  memcmp(sta->pend_src_mac, st->rx_cmdu_src, 6U) == 0);
		/* Require a second independent CMDU (distinct sender/type/MID) before confirming */
		if (!same_cmdu) {
			memset(sta->pend_bssid, 0, sizeof(sta->pend_bssid));
			sta->pend_bssid_seq = 0U;
			memset(sta->pend_src_mac, 0, sizeof(sta->pend_src_mac));
			sta->pend_msg_type = 0U;
			sta->pend_mid = 0U;
			sta->pend_has_id = false;
			return;
		}
		memcpy(cli->bssid, sta->info.bssid, 6U);
		return;
	}
	memcpy(sta->pend_bssid, cli->bssid, 6U);
	sta->pend_bssid_seq = st->rx_cmdu_seq;
	memcpy(sta->pend_src_mac, st->rx_cmdu_src, 6U);
	sta->pend_msg_type = st->rx_cmdu_msg_type;
	sta->pend_mid = st->rx_cmdu_mid;
	sta->pend_has_id = true;
	memcpy(cli->bssid, sta->info.bssid, 6U);
}

ZMESH_NOINLINE
static void parse_sta_link_metrics_tlvs(struct zmeshd_state *st, int idx,
					const struct zmesh_tlv_index *tlvs)
{
	uint16_t ti;

	if (!st || idx < 0 || (size_t)idx >= st->node_count || !tlvs)
		return;
	for (ti = 0U; ti < tlvs->count; ++ti) {
		const struct zmesh_tlv_span *t = &tlvs->items[ti];
		struct zmesh_client_ir cli;
		const char *bname;

		if (t->type == ZMESH_TLV_ASSOC_STA_LINK_METRIC) {
			if (!zmesh_1905_parse_sta_link_metrics(t->val, t->len, &cli))
				continue;
			hold_unlisted_bssid(st, idx, &cli);
			bname = resolve_band_for_bssid_idx(st, idx, cli.bssid);
			if (bname[0])
				(void)snprintf(cli.band, sizeof(cli.band), "%s", bname);
			host_report_client(st, st->nodes[idx].al_mac, &cli);
		} else if (t->type == ZMESH_TLV_EXT_ASSOC_STA_METRIC) {
			uint8_t smac[6], bmac[6];
			uint16_t dlm = 0U, ulm = 0U;
			if (!zmesh_1905_parse_ext_sta_link_metrics(t->val, t->len,
								   smac, bmac, &dlm, &ulm))
				continue;
			memset(&cli, 0, sizeof(cli));
			memcpy(cli.mac, smac, 6U);
			memcpy(cli.bssid, bmac, 6U);
			(void)snprintf(cli.conn_type, sizeof(cli.conn_type), "wifi");
			cli.tx_mbps = dlm;
			cli.rx_mbps = ulm;
			cli.source_bit = ZMESH_CLI_SRC_1905_METRICS;
			hold_unlisted_bssid(st, idx, &cli);
			bname = resolve_band_for_bssid_idx(st, idx, cli.bssid);
			if (bname[0])
				(void)snprintf(cli.band, sizeof(cli.band), "%s", bname);
			host_report_client(st, st->nodes[idx].al_mac, &cli);
		}
	}
}

/*
 * Handle IEEE 1905.1 0x0001 Topology Notification + WFA Multi-AP TLV 0x92
 * Client Association Event with out-of-order Left guard (M1-T5, M1-R4).
 */
ZMESH_NOINLINE
static void handle_rx_topo_notification(struct zmeshd_state *st,
					const uint8_t src_mac[6],
					const struct zmesh_tlv_index *tlvs)
{
	struct zmesh_client_assoc_ev cev;
	struct zmesh_node_ir *nd;

	if (zmesh_1905_parse_client_assoc_event(tlvs, src_mac, &cev) != ZMESH_OK)
		return;
	if (zmesh_mac_is_zero(cev.al_mac) || zmesh_mac_is_zero(cev.sta_mac))
		return;

	nd = host_find_node(st, cev.al_mac);
	if (!nd && cev.joined)
		nd = host_find_or_add_node(st, cev.al_mac, "easymesh");
	if (!nd)
		return;

	if (cev.joined) {
		struct zmesh_client_ir cli;
		int nidx = find_node_idx(st, nd->al_mac);
		const char *bname = (nidx >= 0) ?
				    resolve_band_for_bssid_idx(st, nidx, cev.bssid) :
				    resolve_band_for_bssid(nd, cev.bssid);

		memset(&cli, 0, sizeof(cli));
		memcpy(cli.mac, cev.sta_mac, 6U);
		memcpy(cli.bssid, cev.bssid, 6U);
		(void)snprintf(cli.conn_type, sizeof(cli.conn_type), "wifi");
		if (bname[0])
			(void)snprintf(cli.band, sizeof(cli.band), "%s", bname);
		cli.source_bit = ZMESH_CLI_SRC_1905_ASSOC;
		host_report_client(st, nd->al_mac, &cli);
	} else {
		/*
		 * Out-of-order Left guard (R-RM003, M1-R4):
		 * ONLY inspect the reporting node (cev.al_mac), and ONLY remove if
		 * the recorded BSSID on that node still matches cev.bssid!
		 * Never touch a STA that already joined another node or band.
		 */
		int idx = find_node_idx(st, cev.al_mac);
		const struct zmesh_sta_track_entry *tr;
		bool has_survivor;
		uint8_t c = 0U;

		if (idx < 0)
			return;
		zmeshd_roam_notify_sta_left(&st->roam, cev.al_mac, cev.sta_mac, cev.bssid);
		tr = zmeshd_roam_find_sta_const(&st->roam, cev.sta_mac);
		has_survivor = (tr && !zmesh_mac_is_zero(cev.bssid) &&
				!zmesh_mac_is_zero(tr->owner_al) &&
				memcmp(tr->owner_al, cev.al_mac, 6U) == 0 &&
				!zmesh_mac_is_zero(tr->bssid) &&
				memcmp(tr->bssid, cev.bssid, 6U) != 0);
		while (c < st->node_client_cnt[idx]) {
			struct zmesh_remote_sta *sta = &st->node_clients[idx][c];
			if (memcmp(sta->info.mac, cev.sta_mac, 6U) == 0 &&
			    (zmesh_mac_is_zero(cev.bssid) ||
			     zmesh_mac_is_zero(sta->info.bssid) ||
			     memcmp(sta->info.bssid, cev.bssid, 6U) == 0)) {
				if (has_survivor) {
					const char *sb = resolve_band_for_bssid_idx(st, idx, tr->bssid);
					uint8_t ak;
					memcpy(sta->info.bssid, tr->bssid, 6U);
					if (!sb[0]) {
						for (ak = 0U; ak < tr->assoc_bssid_cnt &&
							      ak < ZMESH_STA_MAX_ASSOC_BSSIDS; ++ak) {
							if (memcmp(tr->assoc_bssids[ak], tr->bssid, 6U) == 0) {
								if (tr->assoc_bands[ak] <= 2U)
									sb = band_name(tr->assoc_bands[ak]);
								break;
							}
						}
						if (!sb[0] && tr->assoc_bssid_cnt == 0U)
							sb = band_name(tr->band);
					}
					(void)snprintf(sta->info.band, sizeof(sta->info.band), "%s", sb);
					sta->info.signal_dbm = 0;
					memset(sta->pend_bssid, 0, sizeof(sta->pend_bssid));
					sta->pend_bssid_seq = 0U;
					memset(sta->pend_src_mac, 0, sizeof(sta->pend_src_mac));
					sta->pend_msg_type = 0U;
					sta->pend_mid = 0U;
					sta->pend_has_id = false;
					c++;
				} else {
					uint8_t rem = (uint8_t)(st->node_client_cnt[idx] - c - 1U);
					if (rem > 0U) {
						memmove(&st->node_clients[idx][c],
							&st->node_clients[idx][c + 1U],
							(size_t)rem * sizeof(st->node_clients[idx][0]));
					}
					st->node_client_cnt[idx]--;
				}
			} else {
				c++;
			}
		}
	}
}

/* Nothing measured on a node that is away counts any longer */
static void node_went_offline(struct zmeshd_state *st, size_t idx)
{
	struct zmesh_node_ir *nd = &st->nodes[idx];
	uint8_t r, c;

	for (c = 0U; c < st->node_client_cnt[idx]; ++c)
		zmeshd_roam_notify_sta_left(&st->roam, nd->al_mac,
					    st->node_clients[idx][c].info.mac, NULL);
	st->node_client_cnt[idx] = 0U;
	for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		nd->radios[r].valid = 0U;
		nd->radios[r].up = false;
		nd->radios[r].sta_count = 0U;
		nd->radios[r].chan_util_pct = 0U;
	}
	/*
	 * An OpenWrt node keeps its settings in UCI. Sending FT
	 * again would write the whole Wi-Fi profile there and
	 * restart its Wi-Fi.
	 */
	if (strcmp(nd->proto_id, "owrt_ubus") != 0)
		ft_push_forget(st, idx);
}

static void age_nodes(struct zmeshd_state *st, uint64_t now_ms)
{
	size_t i;
	bool any_offline = false;

	for (i = 0U; i < st->node_count; ++i) {
		if (st->nodes[i].online &&
		    now_ms > st->nodes[i].last_seen_ms &&
		    now_ms - st->nodes[i].last_seen_ms > ZMESH_NODE_TIMEOUT_MS) {
			st->nodes[i].online = false;
			st->node_cap_query_ms[i] = 0ULL;
			st->node_cap_retries[i] = 0U;
			any_offline = true;
		}
		if (!st->nodes[i].online) {
			/* Modules set it too */
			if (!st->node_ext[i].down) {
				node_went_offline(st, i);
				any_offline = true;
			}
			st->node_ext[i].down = true;
			continue;
		}
		if (st->node_ext[i].down) {
			/* It may have rebooted: neighbours and metric policy are gone */
			st->node_ext[i].down = false;
			st->roam.node_sched[i].policy_pushed = false;
			nr_push_forget(st, i);
		}
		/* Three topology queries without the client */
		if (now_ms > ZMESH_CLIENT_TIMEOUT_MS)
			sweep_1905_clients(st, i, now_ms - ZMESH_CLIENT_TIMEOUT_MS,
					   now_ms - ZMESH_CLIENT_TIMEOUT_MS);
	}
	if (any_offline) {
		for (i = 0U; i < st->node_count; ++i) {
			if (st->nodes[i].online)
				reconcile_node_backhaul(st, (int)i, NULL);
		}
	}
}

static void fill_ctrl_ext_caps(const struct zmeshd_state *st,
			       struct zmesh_ext_caps_msg *caps,
			       bool *has_ext)
{
	*has_ext = zmeshd_ir_has_capability(&st->ir, ZMESH_MOD_CAP_ZMESH_EXT);
	if (!*has_ext)
		return;
	memset(caps, 0, sizeof(*caps));
	caps->caps_bitmap = ZMESH_EXT_CAP_EASYMESH_R2 |
			    ZMESH_EXT_CAP_WSC_M1M2 |
			    ZMESH_EXT_CAP_IR_DELTA |
			    ZMESH_EXT_CAP_2PC_ROLLBACK |
			    ZMESH_EXT_CAP_ROAM_STEER |
			    ZMESH_EXT_CAP_CONTROLLER_READY;
	if (st->net.udp_active)
		caps->caps_bitmap |= ZMESH_EXT_CAP_UDP_FALLBACK;
	caps->role = (uint8_t)st->role;
	caps->proto_mode = ZMESH_PROTO_MODE_ZMESH_EXT;
	(void)snprintf(caps->backend_id, sizeof(caps->backend_id), "zmeshd");
}

static void send_periodic_discovery(struct zmeshd_state *st)
{
	uint8_t buf[512];
	size_t len = 0U;
	struct zmesh_ext_caps_msg ext;
	bool has_ext = false;

	fill_ctrl_ext_caps(st, &ext, &has_ext);
	if (zmesh_1905_build_discovery(buf, sizeof(buf), &len, ++st->mid_seq,
				       st->net.local_mac, st->net.local_mac,
				       has_ext ? &ext : NULL) == ZMESH_OK) {
		(void)zmeshd_net_send_l2(&st->net, ZMESH_1905_MCAST_MAC,
					 ZMESH_ETH_P_1905, buf, len);
	}
}

/* Is there a Wi-Fi profile to hand out? Not on a unit nobody has set up. */
static bool profile_is_set(const struct zmeshd_state *st)
{
	return st->intent.passphrase[0] != '\0' || strcmp(st->intent.ssid, "ZMesh") != 0;
}

#ifndef ZMESH_NO_WSC
static bool enrolled_has(const struct zmeshd_state *st, const uint8_t mac[6])
{
	size_t i;

	if (!st || !mac || zmesh_mac_is_zero(mac))
		return false;
	for (i = 0U; i < st->enrolled_count; ++i) {
		if (memcmp(st->enrolled[i], mac, 6U) == 0)
			return true;
	}
	return false;
}

static void m2_bss_cap_clear(struct zmeshd_state *st, const uint8_t mac[6]);

ZMESH_NOINLINE
static void enrolled_save(const struct zmeshd_state *st)
{
	char dir[160], tmp[180], line[48];
	char *slash;
	int fd;
	size_t i;

	if (!st || !st->enroll_path[0])
		return;
	(void)snprintf(dir, sizeof(dir), "%s", st->enroll_path);
	slash = strrchr(dir, '/');
	if (slash && slash != dir) {
		*slash = '\0';
		(void)mkdir(dir, 0700);
	}
	(void)snprintf(tmp, sizeof(tmp), "%.168s.tmp", st->enroll_path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return;
	for (i = 0U; i < st->enrolled_count; ++i) {
		int n = snprintf(line, sizeof(line), "%02x:%02x:%02x:%02x:%02x:%02x\n",
				 st->enrolled[i][0], st->enrolled[i][1], st->enrolled[i][2],
				 st->enrolled[i][3], st->enrolled[i][4], st->enrolled[i][5]);
		if (n > 0 && write(fd, line, (size_t)n) != (ssize_t)n) {
			(void)close(fd);
			(void)unlink(tmp);
			return;
		}
	}
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		const struct zmesh_enroll_alias *a = &st->enroll_aliases[i];
		int n;
		if (!a->used || (!enrolled_has(st, a->enrollee_mac) && !enrolled_has(st, a->src_mac)))
			continue;
		n = snprintf(line, sizeof(line),
			     "%02x:%02x:%02x:%02x:%02x:%02x %02x:%02x:%02x:%02x:%02x:%02x\n",
			     a->enrollee_mac[0], a->enrollee_mac[1], a->enrollee_mac[2],
			     a->enrollee_mac[3], a->enrollee_mac[4], a->enrollee_mac[5],
			     a->src_mac[0], a->src_mac[1], a->src_mac[2],
			     a->src_mac[3], a->src_mac[4], a->src_mac[5]);
		if (n > 0 && write(fd, line, (size_t)n) != (ssize_t)n) {
			(void)close(fd);
			(void)unlink(tmp);
			return;
		}
	}
	if (close(fd) != 0) {
		(void)unlink(tmp);
		return;
	}
	(void)rename(tmp, st->enroll_path);
}

static bool enroll_alias_record_mem(struct zmeshd_state *st,
				    const uint8_t src_mac[6],
				    const uint8_t enrollee_mac[6])
{
	size_t i, free_i = ZMESH_MAX_NODES;

	if (!st || !src_mac || !enrollee_mac ||
	    zmesh_mac_is_zero(src_mac) || zmesh_mac_is_zero(enrollee_mac) ||
	    memcmp(src_mac, enrollee_mac, 6U) == 0)
		return false;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->enroll_aliases[i].used) {
			if (free_i == ZMESH_MAX_NODES)
				free_i = i;
			continue;
		}
		if (memcmp(st->enroll_aliases[i].src_mac, src_mac, 6U) == 0 &&
		    memcmp(st->enroll_aliases[i].enrollee_mac, enrollee_mac, 6U) == 0)
			return false;
	}
	if (free_i < ZMESH_MAX_NODES) {
		st->enroll_aliases[free_i].used = true;
		memcpy(st->enroll_aliases[free_i].src_mac, src_mac, 6U);
		memcpy(st->enroll_aliases[free_i].enrollee_mac, enrollee_mac, 6U);
		return true;
	}
	return false;
}

ZMESH_NOINLINE
static __attribute__((unused)) void enrolled_load(struct zmeshd_state *st)
{
	FILE *fp;
	char line[96];

	if (!st || !st->enroll_path[0])
		return;
	fp = fopen(st->enroll_path, "r");
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		uint8_t m1[6], m2[6];
		char *nl = strpbrk(line, "\r\n");
		char *tok1 = line, *sep;
		if (nl)
			*nl = '\0';
		while (*tok1 == ' ' || *tok1 == '\t')
			tok1++;
		sep = strpbrk(tok1, " \t");
		if (sep) {
			char *tok2;
			*sep++ = '\0';
			while (*sep == ' ' || *sep == '\t')
				sep++;
			tok2 = sep;
			sep = strpbrk(tok2, " \t");
			if (sep)
				*sep = '\0';
			if (zmesh_parse_mac(tok1, m1) && !zmesh_mac_is_zero(m1) &&
			    zmesh_parse_mac(tok2, m2) && !zmesh_mac_is_zero(m2)) {
				if (!enrolled_has(st, m1) && st->enrolled_count < ZMESH_MAX_NODES)
					memcpy(st->enrolled[st->enrolled_count++], m1, 6U);
				(void)enroll_alias_record_mem(st, m2, m1);
			}
		} else if (zmesh_parse_mac(tok1, m1) && !zmesh_mac_is_zero(m1) &&
			   !enrolled_has(st, m1) && st->enrolled_count < ZMESH_MAX_NODES) {
			memcpy(st->enrolled[st->enrolled_count++], m1, 6U);
		}
	}
	fclose(fp);
}

ZMESH_NOINLINE
static void enrolled_add(struct zmeshd_state *st, const uint8_t mac[6])
{
	if (!st || !mac || zmesh_mac_is_zero(mac) || enrolled_has(st, mac))
		return;
	if (st->enrolled_count >= ZMESH_MAX_NODES)
		return;
	memcpy(st->enrolled[st->enrolled_count++], mac, 6U);
	enrolled_save(st);
}

static void enroll_alias_record(struct zmeshd_state *st,
				const uint8_t src_mac[6],
				const uint8_t enrollee_mac[6])
{
	if (enroll_alias_record_mem(st, src_mac, enrollee_mac) &&
	    (enrolled_has(st, enrollee_mac) || enrolled_has(st, src_mac)))
		enrolled_save(st);
}

static bool enrolled_or_alias_has(const struct zmeshd_state *st, const uint8_t mac[6])
{
	size_t i;

	if (enrolled_has(st, mac))
		return true;
	if (!st || !mac || zmesh_mac_is_zero(mac))
		return false;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		const struct zmesh_enroll_alias *a = &st->enroll_aliases[i];
		if (!a->used)
			continue;
		if ((memcmp(a->src_mac, mac, 6U) == 0 &&
		     enrolled_has(st, a->enrollee_mac)) ||
		    (memcmp(a->enrollee_mac, mac, 6U) == 0 &&
		     enrolled_has(st, a->src_mac)))
			return true;
	}
	return false;
}

ZMESH_NOINLINE
static void enrolled_remove(struct zmeshd_state *st, const uint8_t mac[6])
{
	uint8_t targets[ZMESH_MAX_NODES + 1U][6];
	size_t tcnt = 0U, i, t;
	bool dirty = false;

	if (!st || !mac)
		return;
	memcpy(targets[tcnt++], mac, 6U);
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		struct zmesh_enroll_alias *a = &st->enroll_aliases[i];
		if (!a->used)
			continue;
		if (memcmp(a->src_mac, mac, 6U) == 0) {
			if (tcnt < ZMESH_MAX_NODES + 1U)
				memcpy(targets[tcnt++], a->enrollee_mac, 6U);
			memset(a, 0, sizeof(*a));
			dirty = true;
		} else if (memcmp(a->enrollee_mac, mac, 6U) == 0) {
			if (tcnt < ZMESH_MAX_NODES + 1U)
				memcpy(targets[tcnt++], a->src_mac, 6U);
			memset(a, 0, sizeof(*a));
			dirty = true;
		}
	}
	for (t = 0U; t < tcnt; ++t) {
		m2_bss_cap_clear(st, targets[t]);
		for (i = 0U; i < st->enrolled_count; ) {
			if (memcmp(st->enrolled[i], targets[t], 6U) == 0) {
				if (i + 1U < st->enrolled_count) {
					memmove(st->enrolled[i], st->enrolled[i + 1U],
						(st->enrolled_count - i - 1U) * 6U);
				}
				st->enrolled_count--;
				dirty = true;
			} else {
				++i;
			}
		}
	}
	if (dirty)
		enrolled_save(st);
}

static bool wsc_is_trusted_port(const struct zmeshd_state *st, const char *ifname)
{
	size_t i;

	if (!st || !ifname || !ifname[0])
		return false;
	for (i = 0U; i < st->trusted_port_count; ++i) {
		if (strcmp(st->trusted_ports[i], ifname) == 0)
			return true;
	}
	return false;
}

static bool wsc_bridge_port_of_mac(const char *bridge, const uint8_t mac[6],
				   char *port_out, size_t port_sz)
{
	return zmesh_bridge_port_of_mac(bridge, mac, port_out, port_sz);
}

/* Ours without a pairing window: gate off, enrolled, or on a trusted bridge port */
static bool wsc_peer_is_ours(const struct zmeshd_state *st, const uint8_t src_mac[6])
{
	char port[32];

	if (!st->wps_gate || enrolled_or_alias_has(st, src_mac))
		return true;
	return st->trusted_port_count > 0U &&
	       wsc_bridge_port_of_mac(st->bridge, src_mac, port, sizeof(port)) &&
	       wsc_is_trusted_port(st, port);
}

/*
 * Would the WSC gate admit src_mac right now? Same rules as wsc_m1_admit()
 * without its side effects (no enrolment, no logging): gate off, pairing
 * window open, enrolled, or seen on a trusted bridge port.
 */
static bool host_peer_admitted(void *host_ctx, const uint8_t src_mac[6])
{
	struct zmeshd_state *st = (struct zmeshd_state *)host_ctx;

	if (!st || !src_mac)
		return false;
	if (st->pair_until_ms > 0ULL && zmesh_mono_ms() < st->pair_until_ms)
		return true;
	return wsc_peer_is_ours(st, src_mac);
}

ZMESH_NOINLINE
static bool wsc_m1_admit(struct zmeshd_state *st, const uint8_t src_mac[6],
			 const uint8_t enrollee_mac[6], const char **reason_out)
{
	const uint8_t *target = (enrollee_mac && !zmesh_mac_is_zero(enrollee_mac)) ?
				enrollee_mac : src_mac;
	uint64_t now = zmesh_mono_ms();
	bool pairing_open = (st->pair_until_ms > 0ULL && now < st->pair_until_ms);
	char port[32];
	size_t i, slot = 0U;
	uint64_t oldest_ts = UINT64_MAX;
	bool should_log = true;

	if (!st->wps_gate) {
		if (reason_out)
			*reason_out = "gate_off";
		return true;
	}
	if (pairing_open) {
		enrolled_add(st, target);
		enroll_alias_record(st, src_mac, target);
		if (reason_out)
			*reason_out = "pairing";
		return true;
	}
	if (enrolled_or_alias_has(st, target) || enrolled_or_alias_has(st, src_mac)) {
		enroll_alias_record(st, src_mac, target);
		if (reason_out)
			*reason_out = "enrolled";
		return true;
	}
	if (st->trusted_port_count > 0U &&
	    wsc_bridge_port_of_mac(st->bridge, src_mac, port, sizeof(port)) &&
	    wsc_is_trusted_port(st, port)) {
		enrolled_add(st, target);
		enroll_alias_record(st, src_mac, target);
		if (reason_out)
			*reason_out = "trusted_port";
		return true;
	}

	/* 4-slot per-MAC rate limiter (10s window) to avoid log flood */
	for (i = 0U; i < 4U; ++i) {
		if (st->wsc_deny_ts[i] != 0ULL &&
		    memcmp(st->wsc_deny_macs[i], src_mac, 6U) == 0) {
			if (now < st->wsc_deny_ts[i] + 10000ULL)
				should_log = false;
			else
				st->wsc_deny_ts[i] = now;
			slot = 4U;
			break;
		}
		if (st->wsc_deny_ts[i] < oldest_ts) {
			oldest_ts = st->wsc_deny_ts[i];
			slot = i;
		}
	}
	if (slot < 4U) {
		memcpy(st->wsc_deny_macs[slot], src_mac, 6U);
		st->wsc_deny_ts[slot] = now;
	}
	if (should_log) {
		fprintf(stdout,
			"zmeshd: WSC M1 rejected (wps_gate_1905=1, pairing closed) src=%02x:%02x:%02x:%02x:%02x:%02x\n",
			src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
		fflush(stdout);
	}
	if (reason_out)
		*reason_out = "denied";
	return false;
}

/*
 * Stock ZTE agents (G1615 multiapd) send one M1 per radio band and learn
 * one fronthaul BSS per WSC TLV of the M2, in TLV order; that order is the
 * "SSID index" of their ACD vendor queries (proto_zte_oem.c). Answer such
 * an M1 with every BSS of that band from st->fh, so the M2 and the ACD
 * replies come from the same table. A peer counts as ZTE by its M1
 * manufacturer, a ZTE OUI TLV in the M1, or an earlier ZTE OUI frame.
 * Other agents, and M1s naming several bands (zmesh-agent sends 0x03),
 * keep the single-TLV M2, and so does everyone with zte_acd off. Returns
 * true when sent.
 */
static bool wsc_peer_is_zte(const struct zmeshd_state *st, const uint8_t src_mac[6],
			    const struct zmesh_tlv_index *tlvs)
{
	static const uint8_t zte_oui[3] = { 0x00, 0x19, 0xC6 };
	const struct zmesh_tlv_span *vt;
	int idx;

	if (strncasecmp(st->wsc_sess.peer_vendor, "ZTE", 3U) == 0)
		return true;
	/* ZTE OUI vendor TLV in the M1 CMDU (not a ZWRT "ZML2" one) */
	vt = tlvs ? zmesh_tlv_find_vendor(tlvs, zte_oui) : NULL;
	if (vt && !(vt->len >= 7U && memcmp(vt->val + 3, "ZML2", 4U) == 0))
		return true;
	/* Node already seen through ZTE OUI frames (zte_oem sets vendor "ZTE") */
	idx = find_node_idx(st, src_mac);
	return idx >= 0 && strcmp(st->nodes[idx].vendor, "ZTE") == 0;
}

/*
 * M2 Manufacturer for a stock ZTE agent. multiapd (acd_client.c) enters
 * its ACD vendor phase after the M2 only when the M2 Manufacturer equals
 * (strcmp) an entry of its ZTE manufacturer list, which holds its own
 * manufacturer; with any other value it skips the vendor phase and
 * enables its SSIDs by default. So echo the agent's own M1 Manufacturer;
 * when the M1 carried none, keep "ZWRT" (NULL).
 */
static const char *wsc_m2_manufacturer(const struct zmeshd_state *st)
{
	return st->wsc_sess.peer_vendor[0] ? st->wsc_sess.peer_vendor : NULL;
}

/*
 * One intent per BSS of fronthaul band @band, in table order. Each already
 * holds that band's credentials, so split_band is cleared: otherwise
 * wsc_build_m2_attrs() would swap every BSS (Guest, IoT) for the primary
 * 5G SSID on a 5G M1. Returns the BSS count, 0 when there is none.
 */
static unsigned int wsc_band_intents(struct zmeshd_state *st, unsigned int band,
				     struct zmesh_intent_ir *in)
{
	const struct zmesh_host_band *hb;
	unsigned int i;

	fronthaul_rebuild(st);
	hb = &st->fh.band[band];
	if (hb->bss_count == 0U || hb->bss_count > ZMESH_HOST_BSS_MAX)
		return 0U;
	for (i = 0U; i < hb->bss_count; ++i) {
		in[i] = st->intent;
		(void)snprintf(in[i].ssid, sizeof(in[i].ssid), "%s", hb->bss[i].ssid);
		(void)snprintf(in[i].passphrase, sizeof(in[i].passphrase), "%s",
			       hb->bss[i].passphrase);
		in[i].akm_mask = hb->bss[i].akm_mask;
		in[i].split_band = false;
	}
	return hb->bss_count;
}

static bool zte_acd_responder_ready(const struct zmeshd_state *st)
{
	const struct zmeshd_ir_mod_entry *m = zmeshd_ir_find_module(&st->ir, "zte_oem");

	return m && m->enabled && m->desc && m->desc->proto_ops &&
	       m->desc->proto_ops->on_rx_cmdu != NULL;
}

static void m2_bss_cap_clear(struct zmeshd_state *st, const uint8_t mac[6])
{
	size_t i;

	if (!st || !mac || zmesh_mac_is_zero(mac))
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (st->m2_bss_caps[i].used &&
		    memcmp(st->m2_bss_caps[i].mac, mac, 6U) == 0)
			memset(&st->m2_bss_caps[i], 0, sizeof(st->m2_bss_caps[i]));
	}
}

static void m2_bss_cap_record(struct zmeshd_state *st, const uint8_t mac[6],
			      unsigned int band, uint8_t cnt)
{
	size_t i, free_i = ZMESH_MAX_NODES;

	if (!st || !mac || zmesh_mac_is_zero(mac) || band >= 2U ||
	    cnt == 0U || cnt > ZMESH_HOST_BSS_MAX)
		return;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (!st->m2_bss_caps[i].used) {
			if (free_i == ZMESH_MAX_NODES)
				free_i = i;
			continue;
		}
		if (memcmp(st->m2_bss_caps[i].mac, mac, 6U) == 0) {
			st->m2_bss_caps[i].bss_cnt[band] = cnt;
			return;
		}
	}
	if (free_i == ZMESH_MAX_NODES)
		free_i = 0U;
	memset(&st->m2_bss_caps[free_i], 0, sizeof(st->m2_bss_caps[free_i]));
	st->m2_bss_caps[free_i].used = true;
	memcpy(st->m2_bss_caps[free_i].mac, mac, 6U);
	st->m2_bss_caps[free_i].bss_cnt[band] = cnt;
}

static uint8_t m2_bss_cap_get_direct(const struct zmeshd_state *st,
				     const uint8_t mac[6], unsigned int band)
{
	size_t i;

	if (!st || !mac || zmesh_mac_is_zero(mac) || band >= 2U)
		return 0U;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (st->m2_bss_caps[i].used &&
		    memcmp(st->m2_bss_caps[i].mac, mac, 6U) == 0)
			return st->m2_bss_caps[i].bss_cnt[band];
	}
	return 0U;
}

static uint8_t m2_bss_cap_get(const struct zmeshd_state *st,
			      const uint8_t mac[6], unsigned int band)
{
	uint8_t cap = m2_bss_cap_get_direct(st, mac, band);
	size_t i;

	if (cap > 0U || !st || !mac || zmesh_mac_is_zero(mac))
		return cap;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		const struct zmesh_enroll_alias *a = &st->enroll_aliases[i];
		if (!a->used)
			continue;
		if (memcmp(a->src_mac, mac, 6U) == 0)
			cap = m2_bss_cap_get_direct(st, a->enrollee_mac, band);
		else if (memcmp(a->enrollee_mac, mac, 6U) == 0)
			cap = m2_bss_cap_get_direct(st, a->src_mac, band);
		if (cap > 0U)
			return cap;
	}
	return 0U;
}

/* Returns: 0 = not applicable, 1 = multi-BSS M2 sent OK, -1 = build/tx failed */
static int wsc_m2_per_band(struct zmeshd_state *st, const uint8_t src_mac[6],
			   const uint8_t ruid[6], uint16_t mid,
			   const struct zmesh_tlv_index *tlvs)
{
	struct zmesh_intent_ir *in = st->m2_intents;
	const struct zmesh_tlv_span *rbc;
	uint8_t rf = st->wsc_sess.peer_rf_bands;
	unsigned int band, n, max_bss = ZMESH_HOST_BSS_MAX;
	size_t len = 0U;
	int rc;

	if (!st->fh_cfg.zte_acd || !zte_acd_responder_ready(st) ||
	    !wsc_peer_is_zte(st, src_mac, tlvs))
		return 0;
	/* WSC RF Bands: 0x01 2.4G, 0x02 5G (stock ACD knows only these two) */
	if (rf == 0x01U)
		band = 0U;
	else if (rf == 0x02U)
		band = 1U;
	else
		return 0;
	n = wsc_band_intents(st, band, in);
	rbc = tlvs ? zmesh_tlv_find(tlvs, ZMESH_TLV_AP_RADIO_BASIC_CAPS) : NULL;
	if (rbc && rbc->len >= 7U && rbc->val[6] > 0U)
		max_bss = (unsigned int)rbc->val[6];
	if (n > max_bss)
		n = max_bss;
	if (n == 0U)
		return 0;
	if (zmesh_wsc_build_m2_tlvs(&st->wsc_sess, ruid, in, n, rf, wsc_m2_manufacturer(st),
				    st->m2_tlv_buf, sizeof(st->m2_tlv_buf), &len) != ZMESH_OK) {
		zmesh_wipe_secret(in, sizeof(st->m2_intents));
		return -1;
	}
	zmesh_wipe_secret(in, sizeof(st->m2_intents));
	rc = host_send_cmdu_frag(st, src_mac, ZMESH_CMDU_AP_AUTOCFG_WSC, mid, 0U,
				 st->m2_tlv_buf, len);
	zmesh_wipe_secret(st->m2_tlv_buf, len);
	if (rc == (int)ZMESH_OK) {
		m2_bss_cap_record(st, src_mac, band, (uint8_t)n);
		if (!zmesh_mac_is_zero(st->wsc_sess.enrollee_mac) &&
		    memcmp(st->wsc_sess.enrollee_mac, src_mac, 6U) != 0)
			m2_bss_cap_record(st, st->wsc_sess.enrollee_mac, band, (uint8_t)n);
	}
	fprintf(stderr, "zmeshd: WSC M2 tx band=%s bss=%u len=%zu acd=%d rc=%d\n",
		band_name((uint8_t)band), n, len, wsc_m2_manufacturer(st) != NULL, rc);
	return (rc == (int)ZMESH_OK) ? 1 : -1;
}

static uint8_t node_known_rf_bands(const struct zmeshd_state *st, int idx)
{
	uint8_t mask = 0U, r;

	if (!st || idx < 0 || (size_t)idx >= st->node_count)
		return 0U;
	for (r = 0U; r < st->nodes[idx].radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		if (!st->nodes[idx].radios[r].present)
			continue;
		if (st->nodes[idx].radios[r].band == 0U)
			mask |= ZMESH_RENEW_2G;
		else if (st->nodes[idx].radios[r].band == 1U)
			mask |= ZMESH_RENEW_5G;
	}
	return mask;
}

/* Node idx got an M2 for @bands: no more Renews for these (renew_tick) */
static void renew_note_m2(struct zmeshd_state *st, int idx, uint8_t bands,
			  bool assumed_single)
{
	uint64_t next = zmesh_mono_ms() + ZMESH_RENEW_WAIT_MS;
	struct zmesh_node_renew *r;

	if (idx < 0)
		return;
	r = &st->node_renew[idx];
	r->bands |= bands;
	if (r->bands == ZMESH_RENEW_BANDS)
		r->assumed_all = false;
	else if (assumed_single)
		r->assumed_all = true;
	r->all_bss = (bands != ZMESH_RENEW_BANDS) && !assumed_single;
	/* The M1 of the other band may be on its way */
	if (r->next_ms < next)
		r->next_ms = next;
}

/*
 * An M2 for @bands went out to node widx: count it, send FT again (the agent
 * applies the M2 with 11r off) and ask for the topology. Whether the M2
 * arrived is not known: asking again after a lost one is up to the agent.
 */
static void wsc_m2_sent(struct zmeshd_state *st, const uint8_t src_mac[6], int widx,
			uint8_t bands, bool assumed_single)
{
	uint8_t *txbuf = st->tx_frag_buf;
	size_t txlen = 0U;
	int sidx = find_node_idx(st, src_mac);

	st->wsc_handshakes++;
	/* An M1 may name another MAC than its sender: that one is done as well */
	if (widx >= 0 && (size_t)widx < st->node_count)
		st->node_wsc_m2_sent[widx] = true;
	if (sidx >= 0 && (size_t)sidx < st->node_count)
		st->node_wsc_m2_sent[sidx] = true;
	if (sidx >= 0 && widx != sidx)
		renew_note_m2(st, widx, bands, assumed_single);
	renew_note_m2(st, sidx >= 0 ? sidx : widx, bands, assumed_single);
	if (widx >= 0) {
		ft_push_forget(st, (size_t)widx);
		/* Its hostapd starts again: neighbours and metric policy are gone */
		nr_push_forget(st, (size_t)widx);
		st->roam.node_sched[widx].policy_pushed = false;
	}
	if (sidx >= 0 && sidx != widx) {
		ft_push_forget(st, (size_t)sidx);
		nr_push_forget(st, (size_t)sidx);
		st->roam.node_sched[sidx].policy_pushed = false;
	}
	if (zmesh_1905_build_topo_query(txbuf, sizeof(st->tx_frag_buf),
					&txlen, ++st->mid_seq) == ZMESH_OK)
		(void)zmeshd_net_send_l2(&st->net, src_mac, ZMESH_ETH_P_1905,
					 txbuf, txlen);
	send_radio_queries_to(st, src_mac);
}

static bool wsc_m1_has_cap(const struct zmesh_tlv_index *tlvs, uint32_t cap)
{
	struct zmesh_ext_caps_msg caps;
	size_t plen = 0U;
	const uint8_t *p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_CAPS, NULL, &plen);

	return p && zmesh_ext_parse_caps(p, plen, &caps) == ZMESH_OK &&
	       (caps.caps_bitmap & cap) != 0U;
}

/*
 * zmesh-agent sends one M1 for all its radios. With different names or keys
 * for 2.4G and 5G a single WSC TLV would put the 2.4G ones on every radio, so
 * an agent that says it takes one TLV per band gets two: 2.4G, and 5G with 6G
 * (a third one does not fit the frame). Fills in[] and rf[], returns false
 * when one TLV is right.
 */
static bool wsc_m2_split(const struct zmeshd_state *st, const struct zmesh_tlv_index *tlvs,
			 struct zmesh_intent_ir in[2], uint8_t rf[2])
{
	const struct zmesh_intent_ir *cfg = &st->intent;
	uint8_t bands = st->wsc_sess.peer_rf_bands;

	if (bands == 0U)
		bands = 0x03U;
	if (!cfg->split_band || !cfg->ssid_5g[0] ||
	    (bands & 0x01U) == 0U || (bands & 0x06U) == 0U)
		return false;
	if (!wsc_m1_has_cap(tlvs, ZMESH_EXT_CAP_WSC_PER_BAND))
		return false;

	in[0] = *cfg;
	in[0].split_band = false;
	in[1] = in[0];
	(void)snprintf(in[1].ssid, sizeof(in[1].ssid), "%s", cfg->ssid_5g);
	if (cfg->passphrase_5g[0])
		(void)snprintf(in[1].passphrase, sizeof(in[1].passphrase), "%s",
			       cfg->passphrase_5g);
	if (cfg->akm_mask_5g != 0U)
		in[1].akm_mask = cfg->akm_mask_5g;
	if ((in[1].akm_mask & ZMESH_AKM_OPEN) != 0U)
		in[1].passphrase[0] = '\0';
	rf[0] = 0x01U;
	rf[1] = bands & 0x06U;
	return true;
}

/* Everything this unit manages on the radios of the node, for its M2 */
static void fill_wsc_radio_cfg(struct zmeshd_state *st, const uint8_t al_mac[6])
{
	struct zmesh_wsc_radio_cfg *rc = &st->wsc_sess.rcfg;
	struct zmesh_node_rcfg n;

	memset(rc, 0, sizeof(*rc));
	rc->present = true;
	rc->policy  = ZMESH_WSC_POLICY_VALID;
	if (st->roam_cfg.roam_11k)
		rc->policy |= ZMESH_WSC_POLICY_11K;
	if (st->roam_cfg.roam_11v)
		rc->policy |= ZMESH_WSC_POLICY_11V;
	if (st->effective_11r)
		rc->policy |= ZMESH_WSC_POLICY_11R;
	rc->mdid = st->roam_cfg.mobility_domain ? st->roam_cfg.mobility_domain : 0x5A4DU;
	rcfg_effective(st, al_mac, &n);
	rc->count = n.count;
	memcpy(rc->r, n.r, sizeof(rc->r));
}

ZMESH_NOINLINE
static void handle_rx_wsc_m1(struct zmeshd_state *st, const uint8_t src_mac[6],
			     uint16_t mid, const struct zmesh_tlv_index *tlvs)
{
	const struct zmesh_tlv_span *wsc = zmesh_tlv_find(tlvs, ZMESH_TLV_WSC);
	const struct zmesh_tlv_span *rbc = zmesh_tlv_find(tlvs, ZMESH_TLV_AP_RADIO_BASIC_CAPS);
	const struct zmesh_tlv_span *rid = zmesh_tlv_find(tlvs, ZMESH_TLV_AP_RADIO_ID);
	const uint8_t *ruid = (rbc && rbc->len >= 6U) ? rbc->val :
			      ((rid && rid->len >= 6U) ? rid->val : st->net.local_mac);
	uint8_t *txbuf = st->tx_frag_buf;
	size_t txlen = 0U;
	int widx;
	uint8_t bands = ZMESH_RENEW_BANDS;
	bool assumed_single = false;
	const char *admit_reason = NULL;
	uint8_t rf[2];

	if (!wsc || zmesh_wsc_parse_m1_tlv(wsc->val, wsc->len, &st->wsc_sess) != ZMESH_OK)
		return;

	if (!wsc_m1_admit(st, src_mac, st->wsc_sess.enrollee_mac, &admit_reason)) {
		zmesh_wsc_session_clear(&st->wsc_sess);
		return;
	}

	memset(&st->rx_wnode, 0, sizeof(st->rx_wnode));
	memcpy(st->rx_wnode.al_mac,
	       !zmesh_mac_is_zero(st->wsc_sess.enrollee_mac) ?
	       st->wsc_sess.enrollee_mac : src_mac, 6U);
	st->rx_wnode.role = ZMESH_ROLE_AGENT;
	st->rx_wnode.backhaul = ZMESH_LINK_UNKNOWN;
	st->rx_wnode.light_state = -1;
	if (st->wsc_sess.peer_vendor[0])
		(void)snprintf(st->rx_wnode.vendor, sizeof(st->rx_wnode.vendor), "%s",
			       st->wsc_sess.peer_vendor);
	if (st->wsc_sess.peer_model[0])
		(void)snprintf(st->rx_wnode.model, sizeof(st->rx_wnode.model), "%s",
			       st->wsc_sess.peer_model);
	if (st->wsc_sess.peer_serial[0])
		(void)snprintf(st->rx_wnode.serial_number, sizeof(st->rx_wnode.serial_number),
			       "%s", st->wsc_sess.peer_serial);
	widx = upsert_node_idx(st, &st->rx_wnode, NULL);
	if (widx >= 0)
		reconcile_node_backhaul(st, widx, src_mac);
	/*
	 * An M2 with the untouched profile would open a network "ZMesh" on the
	 * agent, bridged into this LAN. Once a profile is set, renew_tick() asks
	 * the node for a new M1.
	 */
	if (!profile_is_set(st)) {
		fprintf(stderr, "zmeshd: WSC M1 from %02x:%02x:%02x:%02x:%02x:%02x not answered, no Wi-Fi profile set\n",
			src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
		zmesh_wsc_session_clear(&st->wsc_sess);
		return;
	}
	/* Track only the received RF band; non-ZTE unknown-radio peers defer missing band until topology arrives */
	if (st->wsc_sess.peer_rf_bands == ZMESH_RENEW_2G ||
	    st->wsc_sess.peer_rf_bands == ZMESH_RENEW_5G) {
		uint8_t known = node_known_rf_bands(st, widx) |
				node_known_rf_bands(st, find_node_idx(st, src_mac));
		bands = st->wsc_sess.peer_rf_bands;
		if (!wsc_peer_is_zte(st, src_mac, tlvs) && known != ZMESH_RENEW_BANDS)
			assumed_single = true;
	}

	fprintf(stdout,
		"zmeshd: WSC M1 rx src=%02x:%02x:%02x:%02x:%02x:%02x ruid=%02x:%02x:%02x:%02x:%02x:%02x(%s) auth=0x%04x rf=0x%02x m1=%zu\n",
		src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5],
		ruid[0], ruid[1], ruid[2], ruid[3], ruid[4], ruid[5],
		(rbc && rbc->len >= 6U) ? "0x85" : ((rid && rid->len >= 6U) ? "0x82" : "fallback"),
		(unsigned)st->wsc_sess.peer_auth_flags,
		(unsigned)st->wsc_sess.peer_rf_bands,
		st->wsc_sess.m1_len);
	fflush(stdout);

	/* With the gate off nobody has admitted this node: no key for it */
	if (st->wps_gate && wsc_m1_has_cap(tlvs, ZMESH_EXT_CAP_BACKHAUL)) {
		int sidx = find_node_idx(st, src_mac);

		st->wsc_sess.bh = st->bh;
		if (sidx >= 0 || widx >= 0)
			st->node_renew[sidx >= 0 ? sidx : widx].bh = true;
	}

	if (wsc_m1_has_cap(tlvs, ZMESH_EXT_CAP_RADIO_CFG)) {
		int nidx = find_node_idx(st, src_mac);

		if (nidx < 0)
			nidx = widx;
		fill_wsc_radio_cfg(st, nidx >= 0 ? st->nodes[nidx].al_mac : src_mac);
		if (nidx >= 0)
			st->node_renew[nidx].rcfg = true;
	}

	{
		int per_band_rc = wsc_m2_per_band(st, src_mac, ruid, mid, tlvs);
		if (per_band_rc > 0) {
			wsc_m2_sent(st, src_mac, widx, bands, assumed_single);
		} else if (per_band_rc == 0 && wsc_m2_split(st, tlvs, st->m2_intents, rf)) {
			if (zmesh_wsc_build_m2_multi_cmdu(&st->wsc_sess, ruid, st->m2_intents, rf, 2U,
							  mid, NULL, txbuf, sizeof(st->tx_frag_buf),
							  &txlen) == ZMESH_OK) {
				fprintf(stdout, "zmeshd: WSC M2 tx len=%zu ssid=%s, rf=0x%02x ssid=%s\n",
					txlen, st->m2_intents[0].ssid, (unsigned)rf[1],
					st->m2_intents[1].ssid);
				fflush(stdout);
				if (zmeshd_net_send_l2(&st->net, src_mac, ZMESH_ETH_P_1905,
						       txbuf, txlen) == ZMESH_OK)
					wsc_m2_sent(st, src_mac, widx, ZMESH_RENEW_BANDS, false);
			}
			zmesh_wipe_secret(st->m2_intents, sizeof(st->m2_intents));
		} else if (per_band_rc == 0 &&
			   zmesh_wsc_build_m2_cmdu(&st->wsc_sess, ruid, &st->intent, mid, NULL,
						   txbuf, sizeof(st->tx_frag_buf), &txlen) == ZMESH_OK) {
			const char *log_ssid = st->intent.ssid;
			uint8_t log_akm = st->intent.akm_mask;

			if (st->intent.split_band) {
				if (st->wsc_sess.peer_rf_bands == 0x04U && st->intent.ssid_5gh[0]) {
					log_ssid = st->intent.ssid_5gh;
					if (st->intent.akm_mask_5gh != 0U)
						log_akm = st->intent.akm_mask_5gh;
				} else if ((st->wsc_sess.peer_rf_bands == 0x02U ||
					    st->wsc_sess.peer_rf_bands == 0x04U) &&
					   st->intent.ssid_5g[0]) {
					log_ssid = st->intent.ssid_5g;
					if (st->intent.akm_mask_5g != 0U)
						log_akm = st->intent.akm_mask_5g;
				}
			}
			fprintf(stdout, "zmeshd: WSC M2 tx len=%zu ssid=%s akm=0x%x\n",
				txlen, log_ssid, (unsigned)log_akm);
			fflush(stdout);
			if (zmeshd_net_send_l2(&st->net, src_mac, ZMESH_ETH_P_1905,
					       txbuf, txlen) == ZMESH_OK)
				wsc_m2_sent(st, src_mac, widx, bands, assumed_single);
		}
	}
	zmesh_wsc_session_clear(&st->wsc_sess);
}
#endif

static void add_node_if_mac_one(struct zmeshd_state *st, int *idx_io,
				const uint8_t mac[6])
{
	int idx;
	uint8_t k;
	size_t j;

	if (!st || !idx_io || *idx_io < 0 || (size_t)*idx_io >= st->node_count || !mac)
		return;
	idx = *idx_io;
	if (zmesh_mac_is_zero(mac) || (mac[0] & 0x01U) != 0U ||
	    memcmp(mac, st->nodes[idx].al_mac, 6U) == 0 ||
	    is_local_host_mac(st, mac))
		return;
	for (k = 0U; k < st->node_if_mac_cnt[idx] && k < 8U; ++k) {
		if (memcmp(st->node_if_macs[idx][k], mac, 6U) == 0)
			return;
	}
	if (st->node_if_mac_cnt[idx] < 8U) {
		memcpy(st->node_if_macs[idx][st->node_if_mac_cnt[idx]++], mac, 6U);
	}
	/* Reclaim any unmanaged radio-less ghost node previously created from this interface MAC */
	for (j = 0U; j < st->node_count; ) {
		if ((int)j != idx && memcmp(st->nodes[j].al_mac, mac, 6U) == 0) {
			bool is_ghost = !st->nodes[j].encrypted_ready &&
					!st->nodes[j].ssh_managed &&
					!st->node_wsc_m2_sent[j] &&
					st->nodes[j].radio_count == 0U &&
					st->node_client_cnt[j] == 0U;
#ifndef ZMESH_NO_WSC
			if (is_ghost && enrolled_or_alias_has(st, st->nodes[j].al_mac))
				is_ghost = false;
#endif
			if (is_ghost) {
				st->nodes[idx].rx_packets += st->nodes[j].rx_packets;
				remove_node_at(st, j);
				if ((int)j < idx) {
					idx--;
					*idx_io = idx;
				}
				continue;
			}
		}
		++j;
	}
}

static int record_node_if_macs(struct zmeshd_state *st, int idx,
			       const struct zmesh_tlv_index *tlvs)
{
	uint16_t ti;

	if (!st || idx < 0 || (size_t)idx >= st->node_count || !tlvs)
		return idx;
	for (ti = 0U; ti < tlvs->count; ++ti) {
		const struct zmesh_tlv_span *t = &tlvs->items[ti];
		if (t->type == ZMESH_TLV_MAC_ADDR && t->len >= 6U) {
			add_node_if_mac_one(st, &idx, t->val);
		} else if (t->type == ZMESH_TLV_DEVICE_INFO && t->len >= 7U) {
			size_t pos = 7U;
			uint8_t nif = t->val[6];
			uint8_t k;
			for (k = 0U; k < nif && pos + 9U <= t->len; ++k) {
				uint8_t mlen = t->val[pos + 8U];
				add_node_if_mac_one(st, &idx, t->val + pos);
				pos += 9U;
				if (pos + mlen > t->len)
					break;
				pos += mlen;
			}
		} else if (t->type == ZMESH_TLV_AP_OPER_BSS && t->len >= 1U) {
			size_t pos = 1U;
			uint8_t ri, bi, nbss;
			for (ri = 0U; ri < t->val[0] && pos + 7U <= t->len; ++ri) {
				nbss = t->val[pos + 6U];
				pos += 7U;
				for (bi = 0U; bi < nbss && pos + 7U <= t->len; ++bi) {
					add_node_if_mac_one(st, &idx, t->val + pos);
					pos += 7U + (size_t)t->val[pos + 6U];
				}
			}
		}
	}
	return idx;
}

static bool dbg_frame_is_interesting(uint16_t msg_type)
{
	switch (msg_type) {
	case ZMESH_CMDU_VENDOR_SPECIFIC:
	case ZMESH_CMDU_AP_CAP_REPORT:
	case ZMESH_CMDU_CHAN_PREF_REPORT:
	case ZMESH_CMDU_CHAN_SEL_RESP:
	case ZMESH_CMDU_ASSOC_STA_METRICS_R:
		return true;
	default:
		return false;
	}
}

static void dbg_frame_summarize(uint16_t msg_type, const uint8_t *tlv_buf, size_t tlv_len,
				char *out, size_t out_sz)
{
	size_t p = 0U;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	if (msg_type == ZMESH_CMDU_VENDOR_SPECIFIC) {
		while (tlv_buf && p + 3U <= tlv_len) {
			uint8_t t = tlv_buf[p];
			uint16_t l = (uint16_t)(((uint16_t)tlv_buf[p + 1U] << 8) | tlv_buf[p + 2U]);
			if (t == ZMESH_TLV_EOM || p + 3U + (size_t)l > tlv_len)
				break;
			if (t == ZMESH_TLV_VENDOR_SPECIFIC && l >= 3U) {
				const uint8_t *v = tlv_buf + p + 3U;
				if (v[0] == 0x00U && v[1] == 0x19U && v[2] == 0xC6U && l >= 6U) {
					(void)snprintf(out, out_sz,
						       "vendor 00:19:c6 v%u b=%u t=%u len=%u",
						       (unsigned)v[3], (unsigned)v[4],
						       (unsigned)v[5], (unsigned)l);
				} else {
					(void)snprintf(out, out_sz,
						       "vendor %02x:%02x:%02x len=%u",
						       (unsigned)v[0], (unsigned)v[1],
						       (unsigned)v[2], (unsigned)l);
				}
				return;
			}
			p += 3U + (size_t)l;
		}
		(void)snprintf(out, out_sz, "vendor len=%zu", tlv_len);
	} else if (msg_type == ZMESH_CMDU_AP_CAP_REPORT) {
		(void)snprintf(out, out_sz, "ap_cap_report tlv_len=%zu", tlv_len);
	} else if (msg_type == ZMESH_CMDU_CHAN_PREF_REPORT) {
		(void)snprintf(out, out_sz, "chan_pref_report tlv_len=%zu", tlv_len);
	} else if (msg_type == ZMESH_CMDU_CHAN_SEL_RESP) {
		while (tlv_buf && p + 3U <= tlv_len) {
			uint8_t t = tlv_buf[p];
			uint16_t l = (uint16_t)(((uint16_t)tlv_buf[p + 1U] << 8) | tlv_buf[p + 2U]);
			if (t == ZMESH_TLV_EOM || p + 3U + (size_t)l > tlv_len)
				break;
			if (t == ZMESH_TLV_CHAN_SEL_RESP && l >= 7U) {
				(void)snprintf(out, out_sz, "chan_sel_resp status=%u",
					       (unsigned)tlv_buf[p + 3U + 6U]);
				return;
			}
			p += 3U + (size_t)l;
		}
		(void)snprintf(out, out_sz, "chan_sel_resp tlv_len=%zu", tlv_len);
	} else if (msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_R) {
		while (tlv_buf && p + 3U <= tlv_len) {
			uint8_t t = tlv_buf[p];
			uint16_t l = (uint16_t)(((uint16_t)tlv_buf[p + 1U] << 8) | tlv_buf[p + 2U]);
			if (t == ZMESH_TLV_EOM || p + 3U + (size_t)l > tlv_len)
				break;
			if (t == ZMESH_TLV_ASSOC_STA_LINK_METRIC && l >= 26U) {
				const uint8_t *v = tlv_buf + p + 3U;
				uint32_t dl = ((uint32_t)v[17] << 24) | ((uint32_t)v[18] << 16) |
					      ((uint32_t)v[19] << 8) | (uint32_t)v[20];
				uint32_t ul = ((uint32_t)v[21] << 24) | ((uint32_t)v[22] << 16) |
					      ((uint32_t)v[23] << 8) | (uint32_t)v[24];
				(void)snprintf(out, out_sz,
					       "assoc_sta_metrics dl=%u ul=%u rcpi=%u",
					       (unsigned)dl, (unsigned)ul, (unsigned)v[25]);
				return;
			}
			p += 3U + (size_t)l;
		}
		(void)snprintf(out, out_sz, "assoc_sta_metrics tlv_len=%zu", tlv_len);
	} else {
		(void)snprintf(out, out_sz, "cmdu 0x%04x len=%zu", (unsigned)msg_type, tlv_len);
	}
}

ZMESH_NOINLINE
static void dbg_frame_record(struct zmeshd_state *st, const uint8_t src_mac[6],
			     const struct zmesh_cmdu_hdr *hdr,
			     const uint8_t *tlv_buf, size_t tlv_len,
			     const char *summary)
{
	struct zmesh_dbg_frame *f;
	uint64_t now_ms;
	size_t total_len, copy_tlv;

	if (!st || !src_mac || !hdr)
		return;
	now_ms = zmesh_mono_ms();
	/*
	 * Periodic Associated STA Link Metrics responses (0x800e) arrive every ~2s
	 * and would otherwise evict rarer 0x0004/0x8002/0x8005/0x8007 frames from
	 * the 32-slot ring buffer; sample at most once per 30s per peer MAC.
	 */
	if (hdr->msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_R) {
		uint32_t k;
		for (k = 0U; k < st->dbg_frame_count; ++k) {
			const struct zmesh_dbg_frame *prev = &st->dbg_frames[k];
			if (prev->msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_R &&
			    memcmp(prev->src_mac, src_mac, 6U) == 0 &&
			    now_ms >= prev->ts_ms &&
			    (now_ms - prev->ts_ms) < 30000ULL)
				return;
		}
	}
	f = &st->dbg_frames[st->dbg_frame_head];
	memset(f, 0, sizeof(*f));
	f->ts_ms = now_ms;
	memcpy(f->src_mac, src_mac, 6U);
	f->msg_type = hdr->msg_type;
	total_len = ZMESH_1905_HDR_LEN + tlv_len;
	f->raw_len = (total_len > 65535U) ? 65535U : (uint16_t)total_len;

	f->bytes[0] = hdr->version;
	f->bytes[1] = 0x00U;
	f->bytes[2] = (uint8_t)((hdr->msg_type >> 8) & 0xFFU);
	f->bytes[3] = (uint8_t)(hdr->msg_type & 0xFFU);
	f->bytes[4] = (uint8_t)((hdr->mid >> 8) & 0xFFU);
	f->bytes[5] = (uint8_t)(hdr->mid & 0xFFU);
	f->bytes[6] = hdr->fid;
	f->bytes[7] = hdr->flags;
	copy_tlv = tlv_len;
	if (copy_tlv > ZMESH_DBG_FRAME_CAP - ZMESH_1905_HDR_LEN)
		copy_tlv = ZMESH_DBG_FRAME_CAP - ZMESH_1905_HDR_LEN;
	if (copy_tlv > 0U && tlv_buf)
		memcpy(f->bytes + ZMESH_1905_HDR_LEN, tlv_buf, copy_tlv);
	f->cap_len = (uint16_t)(ZMESH_1905_HDR_LEN + copy_tlv);
	if (summary && summary[0])
		(void)snprintf(f->summary, sizeof(f->summary), "%s", summary);
	else
		dbg_frame_summarize(hdr->msg_type, tlv_buf, tlv_len,
				    f->summary, sizeof(f->summary));

	st->dbg_frame_head = (st->dbg_frame_head + 1U) % ZMESH_DBG_FRAMES_MAX;
	if (st->dbg_frame_count < ZMESH_DBG_FRAMES_MAX)
		st->dbg_frame_count++;
}

/*
 * What a frame of node idx says beyond struct zmesh_node_ir, after its event
 * (NULL: the frame made none) was merged.
 */
ZMESH_NOINLINE
static void rx_node_ext(struct zmeshd_state *st, size_t idx, uint16_t msg_type,
			const struct zmesh_tlv_index *tlvs, const struct zmesh_node_ir *in)
{
	struct zmesh_node_ir *nd = &st->nodes[idx];
	struct zmesh_node_ext *ext = &st->node_ext[idx];
	const bool is_ext = strcmp(nd->proto_id, "zmesh_ext") == 0;
	struct zmesh_ext_caps_msg caps;
	uint8_t was_up[ZMESH_MAX_RADIOS][6], n = 0U, r, k;
	const uint8_t *p;
	size_t len = 0U;

	if (!is_ext && strcmp(nd->proto_id, "easymesh") != 0)
		return;
	p = is_ext ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_CAPS, NULL, &len) : NULL;
	/*
	 * A slave may run a zmeshd beside its agent, with the same AL MAC. Only
	 * the agent sets the radios, so its word stands.
	 */
	if (p && in && zmesh_ext_parse_caps(p, len, &caps) == ZMESH_OK &&
	    ((caps.caps_bitmap & ZMESH_EXT_CAP_CONTROLLER_READY) == 0U || ext->caps == 0U ||
	     (ext->caps & ZMESH_EXT_CAP_CONTROLLER_READY) != 0U)) {
		ext->caps = caps.caps_bitmap;
		/* The port list is in other frames */
		nd->caps_mask = in->caps_mask | (nd->caps_mask & ZMESH_CAP_PORTS);
	}

	p = is_ext ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_RADIO_STATE, NULL, &len) : NULL;
	if (p) {
		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r)
			if (nd->radios[r].up)
				memcpy(was_up[n++], nd->radios[r].ruid, 6U);
		if (zmesh_ext_parse_radio_state(p, len, nd) != ZMESH_OK)
			return;
		ext->radio_state = true;
		for (r = 0U; r < nd->radio_count; ++r) {
			struct zmesh_radio_ir *rd = &nd->radios[r];

			for (k = 0U; in && k < in->radio_count && k < ZMESH_MAX_RADIOS; ++k)
				if (in->radios[k].ssid[0] &&
				    memcmp(in->radios[k].ruid, rd->ruid, 6U) == 0)
					memcpy(rd->ssid, in->radios[k].ssid, sizeof(rd->ssid));
			for (k = 0U; k < n && memcmp(was_up[k], rd->ruid, 6U) != 0; ++k)
				;
			if (rd->up && k == n)
				nr_push_forget(st, idx);
		}
		return;
	}
	if (!in || msg_type != ZMESH_CMDU_TOPO_RESPONSE)
		return;
	/* An older agent took over */
	ext->radio_state = false;
	if (!zmesh_tlv_find(tlvs, ZMESH_TLV_AP_OPER_BSS))
		return;
	/* The list of a Topology Response is complete */
	for (r = 0U, n = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		for (k = 0U; k < in->radio_count && k < ZMESH_MAX_RADIOS; ++k)
			if (memcmp(in->radios[k].ruid, nd->radios[r].ruid, 6U) == 0)
				break;
		if (k == in->radio_count || k == ZMESH_MAX_RADIOS)
			continue;
		if (n != r)
			nd->radios[n] = nd->radios[r];
		n++;
	}
	nd->radio_count = n;
}

ZMESH_NOINLINE
static zmesh_err_t process_rx_cmdu(struct zmeshd_state *st,
				   const uint8_t src_mac[6], const uint8_t dst_mac[6],
				   uint16_t ethertype,
				   const uint8_t *payload, size_t payload_len,
				   struct zmesh_ir_event *ev_out)
{
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_rx_frame rx;
	const struct zmesh_tlv_span *vt = NULL;
	const uint8_t *tlv_buf = NULL;
	size_t tlv_len = 0U;
	zmesh_err_t rc;
	uint16_t i;

	if (!st || !payload || payload_len < ZMESH_1905_HDR_LEN)
		return ZMESH_ERR_PARSE;
	if (is_local_host_mac(st, src_mac))
		return ZMESH_OK;

	if (++st->rx_cmdu_seq == 0U)
		st->rx_cmdu_seq = 1U;
	memset(st->rx_cmdu_src, 0, sizeof(st->rx_cmdu_src));
	st->rx_cmdu_msg_type = 0U;
	st->rx_cmdu_mid = 0U;
	memset(&hdr, 0, sizeof(hdr));
	memset(&rx, 0, sizeof(rx));
	rx.ethertype   = ethertype;
	rx.payload     = payload;
	rx.payload_len = payload_len;
	memcpy(rx.src_mac, src_mac, 6U);
	memcpy(rx.dst_mac, dst_mac, 6U);

	if (ethertype == ZMESH_ETH_P_1905) {
		struct zmesh_mod_host_api host;

		hdr.version  = payload[0];
		hdr.msg_type = (uint16_t)(((uint16_t)payload[2] << 8) | (uint16_t)payload[3]);
		hdr.mid      = (uint16_t)(((uint16_t)payload[4] << 8) | (uint16_t)payload[5]);
		hdr.fid      = payload[6];
		hdr.flags    = payload[7];
		memcpy(st->rx_cmdu_src, src_mac, 6U);
		st->rx_cmdu_msg_type = hdr.msg_type;
		st->rx_cmdu_mid = hdr.mid;

		if (hdr.fid == 0U && (hdr.flags & ZMESH_1905_FLAG_LAST_FRAG) != 0U) {
			tlv_buf = payload + ZMESH_1905_HDR_LEN;
			tlv_len = payload_len - ZMESH_1905_HDR_LEN;
		} else {
			int rrc = cmdu_reassemble(st, src_mac, &hdr,
						  payload + ZMESH_1905_HDR_LEN,
						  payload_len - ZMESH_1905_HDR_LEN,
						  &tlv_buf, &tlv_len);
			if (rrc == 0) {
				if (ev_out)
					(void)snprintf(ev_out->summary, sizeof(ev_out->summary),
						       "fragment buffered");
				return ZMESH_OK;
			}
			if (rrc < 0)
				return ZMESH_ERR_PARSE;
		}

		if (dbg_frame_is_interesting(hdr.msg_type))
			dbg_frame_record(st, src_mac, &hdr, tlv_buf, tlv_len, NULL);

		build_host_api(st, &host);
#ifndef ZMESH_NO_WSC
		if (hdr.msg_type == ZMESH_CMDU_VENDOR_SPECIFIC && host.fronthaul != NULL) {
			unsigned int b;
			st->acd_fh_scratch = st->fh;
			for (b = 0U; b < 2U; ++b) {
				uint8_t cap = m2_bss_cap_get(st, src_mac, b);
				if (cap > 0U && cap < st->acd_fh_scratch.band[b].bss_count)
					st->acd_fh_scratch.band[b].bss_count = cap;
			}
			host.fronthaul = &st->acd_fh_scratch;
		}
#endif
		if (zmeshd_ir_dispatch_rx_cmdu(&st->ir, &host, src_mac, hdr.msg_type,
					       hdr.mid, hdr.flags, tlv_buf, tlv_len) > 0) {
			if (ev_out) {
				ev_out->kind = ZMESH_IR_EV_OEM_TELEMETRY;
				(void)snprintf(ev_out->summary, sizeof(ev_out->summary),
					       "handled by module");
			}
			return ZMESH_OK;
		}

		rc = zmesh_tlv_scan(tlv_buf, tlv_len, &st->rx_tlvs);
		if (rc != ZMESH_OK)
			return rc;
		rx.msg_type = hdr.msg_type;
		rx.tlvs     = &st->rx_tlvs;

		for (i = 0U; i < st->rx_tlvs.count; ++i) {
			if (st->rx_tlvs.items[i].type == ZMESH_TLV_VENDOR_SPECIFIC &&
			    st->rx_tlvs.items[i].len >= 3U) {
				vt = &st->rx_tlvs.items[i];
				memcpy(rx.oui, vt->val, 3U);
				rx.has_oui = true;
				break;
			}
		}

		if (hdr.msg_type == ZMESH_CMDU_TOPO_NOTIFICATION)
			handle_rx_topo_notification(st, src_mac, &st->rx_tlvs);
		else if (hdr.msg_type == ZMESH_CMDU_CLIENT_STEER_BTM) {
			struct zmesh_btm_report_ev bev;
			if (zmesh_1905_parse_btm_report(&st->rx_tlvs, &bev) == ZMESH_OK) {
				zmeshd_roam_on_btm_report(
					&st->roam, bev.sta_mac, bev.status_code,
					bev.has_target_bssid ? bev.target_bssid : NULL,
					zmesh_mono_ms());
			}
			return ZMESH_OK;
		} else if (hdr.msg_type == ZMESH_CMDU_AP_METRICS_RESP ||
			   hdr.msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_R) {
			int midx = find_node_idx_by_any_mac(st, src_mac);
			if (midx >= 0) {
				st->nodes[midx].last_seen_ms = zmesh_mono_ms();
				rx_node_ext(st, (size_t)midx, hdr.msg_type, &st->rx_tlvs, NULL);
				if (hdr.msg_type == ZMESH_CMDU_AP_METRICS_RESP &&
				    !st->node_ext[midx].radio_state) {
					(void)zmesh_1905_apply_ap_metrics_mapped(
						&st->rx_tlvs, &st->nodes[midx],
						st->node_bss[midx],
						st->node_bss_radio[midx],
						st->node_bss_cnt[midx]);
					if (zmesh_tlv_find(&st->rx_tlvs, ZMESH_TLV_OPER_CHAN_REPORT) != NULL) {
						zmesh_1905_extract_topo_tlvs(&st->rx_tlvs, &st->nodes[midx]);
						refresh_node_client_bands(st, midx);
					}
				}
				parse_sta_link_metrics_tlvs(st, midx, &st->rx_tlvs);
			}
			return ZMESH_OK;
		} else if (hdr.msg_type == ZMESH_CMDU_AP_CAP_REPORT ||
			   hdr.msg_type == ZMESH_CMDU_CHAN_PREF_REPORT ||
			   hdr.msg_type == ZMESH_CMDU_CHAN_SEL_RESP ||
			   hdr.msg_type == ZMESH_CMDU_OPER_CHAN_REPORT) {
			int midx = find_node_idx_by_any_mac(st, src_mac);
			if (hdr.msg_type == ZMESH_CMDU_OPER_CHAN_REPORT && st->net.l2_active) {
				size_t ack_len = 0U;
				if (zmesh_1905_build_ack(st->tx_frag_buf, sizeof(st->tx_frag_buf),
							 &ack_len, hdr.mid) == ZMESH_OK)
					(void)zmeshd_net_send_l2(&st->net, src_mac, ZMESH_ETH_P_1905,
								 st->tx_frag_buf, ack_len);
			}
			if (midx >= 0) {
				if (hdr.msg_type == ZMESH_CMDU_CHAN_SEL_RESP) {
					struct zmesh_chan_sel_resp_item items[ZMESH_MAX_RADIOS];
					(void)zmesh_1905_parse_chan_sel_resp(&st->rx_tlvs, items,
									     ZMESH_MAX_RADIOS);
				} else {
					zmesh_1905_extract_topo_tlvs(&st->rx_tlvs, &st->nodes[midx]);
					refresh_node_client_bands(st, midx);
				}
				st->nodes[midx].last_seen_ms = zmesh_mono_ms();
			}
			return ZMESH_OK;
		}
	}

	rc = zmeshd_ir_translate_rx(&st->ir, &rx, &st->rx_ev);
	if (rc == ZMESH_OK) {
		bool is_new = false;
		bool allow_upsert = true;
		int existing = find_node_idx_by_any_mac(st, st->rx_ev.node.al_mac);

		if (existing >= 0) {
			memcpy(st->rx_ev.node.al_mac, st->nodes[existing].al_mac, 6U);
		} else if (ethertype == ZMESH_ETH_P_1905 &&
			   !cmdu_has_node_identity(&st->rx_tlvs, st->rx_ev.node.proto_id)) {
			allow_upsert = false;
		}
		if (allow_upsert) {
			int idx = upsert_node_idx(st, &st->rx_ev.node, &is_new);
			if (idx >= 0) {
				const uint8_t *bh_src = src_mac;
				if (ethertype == ZMESH_ETH_P_1905) {
					bool is_relayed = (hdr.flags & ZMESH_1905_FLAG_RELAY) != 0U;
					idx = record_node_if_macs(st, idx, &st->rx_tlvs);
					note_node_bss(st, idx, &st->rx_tlvs);
					rx_node_ext(st, (size_t)idx, hdr.msg_type, &st->rx_tlvs, &st->rx_ev.node);
					parse_assoc_clients_tlv(st, idx, &st->rx_tlvs, hdr.msg_type);
					if (is_new && zmesh_role_is_controller(st->role) &&
					    strcmp(st->nodes[idx].proto_id, "tplink_tpds") != 0)
						send_topo_query_to(st, src_mac);
					if (is_relayed &&
					    !node_matches_mac_exact(st, (size_t)idx, NULL, src_mac))
						bh_src = NULL;
				}
				reconcile_node_backhaul(st, idx, bh_src);
			}
		}
		if (ev_out)
			*ev_out = st->rx_ev;
	}

	if (ethertype == ZMESH_ETH_P_1905 && zmesh_role_is_controller(st->role)) {
		uint8_t *txbuf = st->tx_frag_buf;
		size_t txlen = 0U;
		struct zmesh_ext_caps_msg ext;
		bool has_ext = false;

		fill_ctrl_ext_caps(st, &ext, &has_ext);

		if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_SEARCH) {
			const struct zmesh_tlv_span *fb =
				zmesh_tlv_find(&st->rx_tlvs, ZMESH_TLV_AUTOCFG_FREQ_BAND);
			uint8_t band = (fb && fb->len >= 1U) ? fb->val[0] : ZMESH_1905_BAND_5G;
			if (zmesh_1905_build_autocfg_resp(txbuf, sizeof(st->tx_frag_buf), &txlen,
							  hdr.mid, band,
							  has_ext ? &ext : NULL) == ZMESH_OK) {
				(void)zmeshd_net_send_l2(&st->net, src_mac, ZMESH_ETH_P_1905,
							 txbuf, txlen);
			}
		} else if (hdr.msg_type == ZMESH_CMDU_TOPO_QUERY) {
			/* host_send_cmdu_frag() uses st->tx_frag_buf as its frame
			 * buffer, so build the TLV template in st->topo_resp_tlvs
			 * (kept in zmeshd_state rather than stack to stay under
			 * -Wframe-larger-than=1536) to avoid memcpy() overlap. */
			if (zmesh_1905_build_ctrl_topo_resp_tlvs(
					st->topo_resp_tlvs, sizeof(st->topo_resp_tlvs), &txlen,
					st->net.local_mac,
					st->local_hapd.radios, st->local_hapd.radio_count,
					st->local_hapd.clients, st->local_hapd.client_count,
					has_ext ? &ext : NULL) == ZMESH_OK) {
				(void)host_send_cmdu_frag(st, src_mac, ZMESH_CMDU_TOPO_RESPONSE,
							  hdr.mid, 0U, st->topo_resp_tlvs, txlen);
			}
			rc = ZMESH_OK;
		}
#ifndef ZMESH_NO_WSC
		else if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_WSC) {
			handle_rx_wsc_m1(st, src_mac, hdr.mid, &st->rx_tlvs);
		}
#endif
	}
	return rc;
}

static const char *backhaul_name(zmesh_backhaul_tier_t b)
{
	switch (b) {
	case ZMESH_LINK_WIRED:      return "ethernet";
	case ZMESH_LINK_WIFI_4ADDR: return "wifi_4addr";
	case ZMESH_LINK_WIFI_MTK_IE:return "wifi_ie";
	case ZMESH_LINK_L2TUN:      return "l2tun";
	case ZMESH_LINK_80211S:     return "80211s";
	case ZMESH_LINK_UNKNOWN:
	default:                    return "";
	}
}

/* Clients that still fit; false when some had to be left out */
ZMESH_NOINLINE
static bool append_node_clients_json(const struct zmesh_remote_sta *clients,
				     uint8_t cnt, uint64_t now_ms,
				     char *out, size_t out_sz,
				     size_t *pos_io)
{
	size_t pos = *pos_io;
	uint8_t c;

	for (c = 0U; c < cnt && c < ZMESH_MAX_REMOTE_CLIENTS; ++c) {
		const struct zmesh_client_ir *ci = &clients[c].info;
		uint64_t seen_ms = clients[c].last_seen_ms;
		uint64_t age_ms = (seen_ms > 0U && now_ms >= seen_ms) ? (now_ms - seen_ms) : 0U;
		char smac[18], sbss[18], cip[64], chost[128], ctype[24];
		char cband[24], cvap[32], cport[32], cphy[32];
		int sig = ci->signal_dbm;
		int n;

		/* The 1905 polls are seconds apart, a module polls as it likes */
		if ((clients[c].source_mask & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) == 0U &&
		    now_ms > clients[c].signal_ms + ZMESH_SIGNAL_STALE_MS)
			sig = 0;
		zmesh_format_mac(ci->mac, smac);
		zmesh_format_mac(ci->bssid, sbss);
		zmesh_json_escape(cip, sizeof(cip), ci->ip);
		zmesh_json_escape(chost, sizeof(chost), ci->hostname);
		zmesh_json_escape(ctype, sizeof(ctype),
				  ci->conn_type[0] ? ci->conn_type : "wifi");
		zmesh_json_escape(cband, sizeof(cband), ci->band);
		zmesh_json_escape(cvap, sizeof(cvap), ci->vap_role);
		zmesh_json_escape(cport, sizeof(cport), ci->port_label);
		zmesh_json_escape(cphy, sizeof(cphy), ci->phy_mode);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"mac\":\"%s\",\"bssid\":\"%s\",\"ip\":\"%s\","
			     "\"hostname\":\"%s\",\"conn_type\":\"%s\",\"band\":\"%s\","
			     "\"vap_role\":\"%s\",\"port_label\":\"%s\",\"phy_mode\":\"%s\","
			     "\"signal\":%d,\"tx_mbps\":%u,\"rx_mbps\":%u,"
			     "\"online_sec\":%u,\"roam_count\":%u,"
			     "\"last_seen_ms\":%llu,\"age_ms\":%llu}",
			     (c > 0U) ? "," : "", smac, sbss, cip,
			     chost, ctype, cband, cvap, cport, cphy,
			     sig, (unsigned)ci->tx_mbps,
			     (unsigned)ci->rx_mbps, (unsigned)ci->online_sec,
			     (unsigned)ci->roam_count,
			     (unsigned long long)seen_ms,
			     (unsigned long long)age_ms);
		if (n < 0 || pos + 8U >= out_sz || (size_t)n >= out_sz - pos - 8U) {
			out[pos] = '\0';
			break;
		}
		pos += (size_t)n;
	}
	*pos_io = pos;
	return c == cnt;
}

/* rd->power_level as the modules fill it; stock ZTE slaves report per cent */
static bool power_level_is(const char *s, uint8_t level)
{
	static const char *const name[3][2] = {
		{ "high", "100" }, { "middle", "60" }, { "low", "20" }
	};

	return level >= 1U && level <= 3U && (strcmp(s, name[level - 1U][0]) == 0 ||
					      strcmp(s, name[level - 1U][1]) == 0);
}

/*
 * What became of the settings made for a radio: "" none, "applied" the node
 * has them configured, "rejected" it refused some, "pending" not there yet or
 * held back by the node (ZMESH_RCFG_WAIT).
 * renew: of a node that fetches them with its M2, else NULL.
 */
static const char *radio_cfg_state(const struct zmesh_node_renew *renew,
				   const struct zmesh_radio_cfg_ir *rc,
				   const struct zmesh_radio_ir *rd)
{
	bool same;

	if (!rc || rc->set == 0U)
		return "";
	if (!rd->cfg_known)
		return "pending";
	same = ((rc->set & ZMESH_SET_CHANNEL) == 0U || rc->channel == rd->cfg_channel) &&
	       ((rc->set & ZMESH_SET_HTMODE) == 0U || strcmp(rc->htmode, rd->cfg_htmode) == 0) &&
	       ((rc->set & ZMESH_SET_DISABLED) == 0U || rd->disabled == rc->disabled);
	if ((rc->set & ZMESH_SET_TXPOWER) != 0U)
		same = same && rc->txpower_dbm == rd->cfg_txpower;
	else if ((rc->set & ZMESH_SET_POWER_LEVEL) != 0U)
		same = same && (rd->power_level[0] ? power_level_is(rd->power_level, rc->power_level) :
				(rc->power_level == 1U) == (rd->cfg_txpower == 0));
	if (same)
		return "applied";
	return (!renew || renew->bands == ZMESH_RENEW_BANDS) && rd->cfg_err != ZMESH_RCFG_OK &&
	       rd->cfg_err != ZMESH_RCFG_WAIT ? "rejected" : "pending";
}

/* A number, or null when it is not known */
static const char *json_num(char out[8], int v, bool known)
{
	if (known || v != 0)
		(void)snprintf(out, 8U, "%d", v);
	else
		(void)snprintf(out, 8U, "null");
	return out;
}

ZMESH_NOINLINE
static bool append_radio_json(const struct zmeshd_state *st, size_t idx, uint8_t r,
			      char *out, size_t out_sz, size_t *pos_io)
{
	static const char *const err_name[] = {
		"", "channel", "mode", "backhaul", "write", "noradio", "caps"
	};
	const struct zmesh_radio_ir *rd = &st->nodes[idx].radios[r];
	const char *sub = rd->band == 2U ? "6g" : rd->band == 0U ? "2g" :
			  rd->subband ? "5gh" : "5g";
	const uint16_t v = st->nodes[idx].online ? rd->valid : 0U;
	char ruid_s[18], bssid_s[18], essid[72], eht[24], epwr[32], etxlbl[32], ecpref[128], ecfght[24];
	char ch[8], bw[8], txp[8], util[8], sta[8], ht[28];
	struct zmesh_node_rcfg eff;
	const char *cst;
	size_t pos = *pos_io;
	unsigned int k, g, w, cnt;
	int n;

#define RADIO_PUT(...) do { \
	n = pos + 8U < out_sz ? snprintf(out + pos, out_sz - pos, __VA_ARGS__) : -1; \
	if (n < 0 || (size_t)n >= out_sz - pos - 8U) \
		return false; \
	pos += (size_t)n; \
} while (0)
	zmesh_format_mac(rd->ruid, ruid_s);
	zmesh_format_mac(rd->bssid, bssid_s);
	zmesh_json_escape(essid, sizeof(essid), rd->ssid);
	zmesh_json_escape(eht, sizeof(eht), rd->htmode);
	zmesh_json_escape(epwr, sizeof(epwr), rd->power_level);
	zmesh_json_escape(etxlbl, sizeof(etxlbl), rd->txpower_label);
	zmesh_json_escape(ecpref, sizeof(ecpref), rd->chan_pref_summary);
	zmesh_json_escape(ecfght, sizeof(ecfght), rd->cfg_htmode);
	(void)snprintf(ht, sizeof(ht), eht[0] ? "\"%s\"" : "null", eht);
	RADIO_PUT("%s{\"ruid\":\"%s\",\"bssid\":\"%s\",\"band\":\"%s\",\"subband\":\"%s\","
		  "\"live\":%s,\"up\":%s,"
		  "\"channel\":%s,\"bw_mhz\":%s,\"htmode\":%s,"
		  "\"txpower\":%s,\"power_level\":\"%s\","
		  "\"txpower_label\":\"%s\",\"chan_util_pct\":%s,"
		  "\"sta_count\":%s,\"disabled\":%s,\"ssid\":\"%s\","
		  "\"chan_pref_summary\":\"%s\"",
		  r > 0U ? "," : "", ruid_s, bssid_s, band_name(rd->band), sub,
		  v != 0U ? "true" : "false",
		  ((v & ZMESH_RV_STATE) != 0U ? rd->up : !rd->disabled) ? "true" : "false",
		  json_num(ch, rd->channel, (v & ZMESH_RV_CHANNEL) != 0U),
		  json_num(bw, rd->bw_mhz, (v & ZMESH_RV_BW) != 0U), ht,
		  json_num(txp, rd->txpower, (v & ZMESH_RV_TXPOWER) != 0U), epwr, etxlbl,
		  json_num(util, rd->chan_util_pct, (v & ZMESH_RV_UTIL) != 0U),
		  json_num(sta, rd->sta_count, (v & ZMESH_RV_STA) != 0U),
		  rd->disabled ? "true" : "false", essid, ecpref);
	if (rd->cfg_known)
		RADIO_PUT(",\"cfg_channel\":%u,\"cfg_htmode\":\"%s\",\"cfg_txpower\":%d",
			  (unsigned)rd->cfg_channel, ecfght, (int)rd->cfg_txpower);
	if (strcmp(st->nodes[idx].proto_id, "zmesh_ext") == 0 &&
	    (st->node_ext[idx].caps & ZMESH_EXT_CAP_RADIO_CFG) != 0U) {
		rcfg_effective(st, st->nodes[idx].al_mac, &eff);
		cst = radio_cfg_state(&st->node_renew[idx],
				      rcfg_band(&eff, rd->band, rd->subband), rd);
	} else {
		cst = radio_cfg_state(NULL, rcfg_band(rcfg_find(st->node_rcfg, st->node_rcfg_count,
								st->nodes[idx].al_mac),
						      rd->band, rd->subband), rd);
	}
	RADIO_PUT(",\"cfg_state\":\"%s\",\"cfg_error\":\"%s\"", cst,
		  rd->cfg_err < sizeof(err_name) / sizeof(err_name[0]) &&
		  strcmp(cst, rd->cfg_err == ZMESH_RCFG_WAIT ? "pending" : "rejected") == 0 ?
		  err_name[rd->cfg_err] : "");
	if (rd->chans != 0U) {
		RADIO_PUT(",\"supported_channels\":[\"auto\"");
		for (k = 1U; k < 234U; ++k) {
			int b = zmesh_chan_bit(rd->band, (uint8_t)k);

			if (b >= 0 && ((rd->chans >> b) & 1U) != 0U)
				RADIO_PUT(",\"%u\"", k);
		}
		RADIO_PUT("]");
	}
	if (rd->modes != 0U) {
		RADIO_PUT(",\"supported_htmodes\":[");
		for (g = 0U, cnt = 0U; g < 4U; ++g) {
			for (w = 0U; w < 5U; ++w) {
				if ((rd->modes & ZMESH_MODE_BIT(g, w)) == 0U)
					continue;
				zmesh_htmode_format(ht, (uint8_t)g, (uint16_t)(20U << w));
				RADIO_PUT("%s\"%s\"", cnt++ ? "," : "", ht);
			}
		}
		RADIO_PUT("]");
	}
	RADIO_PUT("}");
#undef RADIO_PUT
	*pos_io = pos;
	return true;
}

ZMESH_NOINLINE
static bool append_node_ports_radios_json(const struct zmeshd_state *st, size_t idx,
					  char *out, size_t out_sz,
					  size_t *pos_io)
{
	const struct zmesh_node_ir *nd = &st->nodes[idx];
	size_t pos = *pos_io;
	uint8_t p, r;
	int n;

	for (p = 0U; p < nd->port_count && p < ZMESH_MAX_PORTS; ++p) {
		const struct zmesh_port_ir *pt = &nd->ports[p];
		char eif[32], elbl[32], erole[24], edup[16];
		zmesh_json_escape(eif, sizeof(eif), pt->ifname);
		zmesh_json_escape(elbl, sizeof(elbl), pt->label);
		zmesh_json_escape(erole, sizeof(erole), pt->role);
		zmesh_json_escape(edup, sizeof(edup), pt->duplex);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"slot\":%u,\"ifname\":\"%s\",\"label\":\"%s\","
			     "\"role\":\"%s\",\"up\":%s,\"is_uplink\":%s,"
			     "\"speed_mbps\":%u,\"max_speed_mbps\":%u,\"duplex\":\"%s\"}",
			     (p > 0U) ? "," : "", (unsigned)pt->slot, eif, elbl,
			     erole, pt->up ? "true" : "false",
			     pt->is_uplink ? "true" : "false",
			     (unsigned)pt->speed_mbps, (unsigned)pt->max_speed_mbps, edup);
		if (n < 0 || (size_t)n >= out_sz - pos - 8U)
			return false;
		pos += (size_t)n;
	}

	n = snprintf(out + pos, out_sz - pos, "],\"radios\":[");
	if (n < 0 || (size_t)n >= out_sz - pos - 8U)
		return false;
	pos += (size_t)n;

	for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
		if (!append_radio_json(st, idx, r, out, out_sz, &pos))
			return false;
	}
	*pos_io = pos;
	return true;
}

/* Upper limit for a node without its clients, to keep room for the later ones */
static size_t node_json_max(const struct zmesh_node_ir *nd)
{
	return 1536U + nd->port_count * 256U + nd->radio_count * 1024U;
}

ZMESH_NOINLINE
static size_t format_nodes_json(const struct zmeshd_state *st, char *out, size_t out_sz)
{
	size_t pos = 0U, i, rest = 0U;
	int n;

	uint64_t now_ms = zmesh_mono_ms();

	if (!st || !out || out_sz < 16U)
		return 0U;
	for (i = 0U; i < st->node_count; ++i)
		rest += node_json_max(&st->nodes[i]);
	n = snprintf(out, out_sz, "{\"count\":%zu,\"nodes\":[", st->node_count);
	if (n < 0 || (size_t)n >= out_sz - 4U)
		return 0U;
	pos = (size_t)n;

	for (i = 0U; i < st->node_count; ++i) {
		const struct zmesh_node_ir *nd = &st->nodes[i];
		size_t node_start = pos;
		bool trunc = false;
		char mac[18], pmac[18], ename[96], evend[64], emod[96], eproto[64], eprof[96];
		char efw[64], ehw[48], eip[64], elay[48], etxst[32], esn[64], ebport[32];

		bool is_m2 = st->node_wsc_m2_sent[i];
#ifndef ZMESH_NO_WSC
		bool is_enr = enrolled_or_alias_has(st, nd->al_mac);
#else
		bool is_enr = false;
#endif
		bool is_mgd = nd->encrypted_ready || nd->ssh_managed || is_m2 || is_enr;

		zmesh_format_mac(nd->al_mac, mac);
		if (!zmesh_mac_is_zero(nd->parent_mac)) {
			zmesh_format_mac(nd->parent_mac, pmac);
		} else if (is_mgd && nd->online &&
			   zmesh_role_is_controller(st->role) &&
			   nd->hops <= 1U &&
			   !zmesh_mac_is_zero(st->net.local_mac)) {
			zmesh_format_mac(st->net.local_mac, pmac);
		} else {
			pmac[0] = '\0';
		}
		zmesh_json_escape(ename, sizeof(ename), nd->name);
		zmesh_json_escape(evend, sizeof(evend), nd->vendor);
		zmesh_json_escape(emod, sizeof(emod), nd->model);
		zmesh_json_escape(esn, sizeof(esn), nd->serial_number);
		zmesh_json_escape(eproto, sizeof(eproto), nd->proto_id);
		zmesh_json_escape(eprof, sizeof(eprof), nd->profile_id);
		zmesh_json_escape(efw, sizeof(efw), nd->fw_ver);
		zmesh_json_escape(ehw, sizeof(ehw), nd->hw_ver);
		zmesh_json_escape(eip, sizeof(eip), nd->mgmt_ip);
		zmesh_json_escape(elay, sizeof(elay), nd->eth_layout);
		zmesh_json_escape(etxst, sizeof(etxst), nd->tx_status);
		zmesh_json_escape(ebport, sizeof(ebport), nd->backhaul_port);

		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"node_id\":\"%s\",\"al_mac\":\"%s\",\"parent_mac\":\"%s\",\"name\":\"%s\","
			     "\"vendor\":\"%s\",\"model\":\"%s\",\"serial_number\":\"%s\",\"gpon_sn\":\"%s\",\"proto_id\":\"%s\","
			     "\"profile_id\":\"%s\",\"ip\":\"%s\",\"fw_ver\":\"%s\","
			     "\"hw_ver\":\"%s\",\"eth_layout\":\"%s\",\"role\":\"%s\","
			     "\"backhaul_type\":\"%s\",\"backhaul_port\":\"%s\",\"hops\":%u,\"link_rssi_dbm\":%d,"
			     "\"link_tx_mbps\":%u,\"link_rx_mbps\":%u,\"light_state\":%d,"
			     "\"encrypted_ready\":%s,\"wsc_m2_sent\":%s,\"enrolled\":%s,"
			     "\"need_re_pair\":%s,\"tx_status\":\"%s\","
			     "\"ssh_managed\":%s,\"managed\":%s,\"online\":%s,\"rx_packets\":%u,"
			     "\"last_seen_ms\":%llu,"
			     "\"capabilities\":{\"led\":%s,\"locate\":%s,\"reboot\":%s,"
			     "\"radio_cfg\":%s,\"radio_override\":%s,\"upgrade\":%s,"
			     "\"firmware_upgrade\":%s,\"ports\":%s,\"steer\":%s,\"kick\":%s},"
			     "\"ports\":[",
			     (i > 0U) ? "," : "", mac, mac, pmac, ename,
			     evend, emod, esn, esn, eproto,
			     eprof, eip, efw,
			     ehw, elay,
			     zmesh_role_name((st->role != ZMESH_ROLE_AGENT) ? ZMESH_ROLE_AGENT : nd->role),
			     backhaul_name(nd->backhaul),
			     ebport,
			     (unsigned)(nd->hops ? nd->hops : 1U),
			     (int)nd->link_rssi_dbm,
			     (unsigned)nd->link_tx_mbps, (unsigned)nd->link_rx_mbps,
			     (int)nd->light_state,
			     nd->encrypted_ready ? "true" : "false",
			     is_m2 ? "true" : "false",
			     is_enr ? "true" : "false",
			     nd->need_re_pair ? "true" : "false",
			     etxst,
			     nd->ssh_managed ? "true" : "false",
			     is_mgd ? "true" : "false",
			     nd->online ? "true" : "false",
			     (unsigned)nd->rx_packets,
			     (unsigned long long)nd->last_seen_ms,
			     (nd->caps_mask & ZMESH_CAP_LED) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_LOCATE) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_REBOOT) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_RADIO_OVERRIDE) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_RADIO_OVERRIDE) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_UPGRADE) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_UPGRADE) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_PORTS) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_STEER) ? "true" : "false",
			     (nd->caps_mask & ZMESH_CAP_KICK) ? "true" : "false");
		if (n < 0 || (size_t)n >= out_sz - pos - 8U) {
			pos = node_start;
			out[pos] = '\0';
			break;
		}
		pos += (size_t)n;

		if (!append_node_ports_radios_json(st, i, out, out_sz, &pos))
			trunc = true;
		if (trunc) {
			pos = node_start;
			out[pos] = '\0';
			break;
		}

		n = snprintf(out + pos, out_sz - pos, "],\"clients\":[");
		if (n < 0 || (size_t)n >= out_sz - pos - 8U) {
			pos = node_start;
			out[pos] = '\0';
			break;
		}
		pos += (size_t)n;

		rest -= node_json_max(nd);
		trunc = !append_node_clients_json(st->node_clients[i],
						  nd->online ? st->node_client_cnt[i] : 0U,
						  now_ms, out,
						  out_sz > pos + rest + 64U ? out_sz - rest - 64U : pos,
						  &pos);

		n = snprintf(out + pos, out_sz - pos, "]%s}",
			     trunc ? ",\"clients_truncated\":true" : "");
		if (n < 0 || (size_t)n >= out_sz - pos - 4U) {
			pos = node_start;
			out[pos] = '\0';
			break;
		}
		pos += (size_t)n;
	}
	if (pos + 3U <= out_sz) {
		memcpy(out + pos, "]}", 3U);
		pos += 2U;
	}
	return pos;
}

static zmesh_action_kind_t parse_action_kind(const char *act)
{
	if (!act)
		return ZMESH_ACT_NONE;
	if (strcmp(act, "led_on") == 0)        return ZMESH_ACT_LED_ON;
	if (strcmp(act, "led_off") == 0)       return ZMESH_ACT_LED_OFF;
	if (strcmp(act, "reboot") == 0)        return ZMESH_ACT_REBOOT;
	if (strcmp(act, "locate") == 0)        return ZMESH_ACT_LOCATE;
	if (strcmp(act, "txpower") == 0)       return ZMESH_ACT_TXPOWER;
	if (strcmp(act, "radio_cfg") == 0)     return ZMESH_ACT_RADIO_CFG;
	if (strcmp(act, "wireless_sync") == 0) return ZMESH_ACT_WIRELESS_SYNC;
	if (strcmp(act, "kick") == 0)          return ZMESH_ACT_KICK;
	if (strcmp(act, "block") == 0)         return ZMESH_ACT_BLOCK;
	if (strcmp(act, "unblock") == 0)       return ZMESH_ACT_UNBLOCK;
	if (strcmp(act, "steer") == 0)         return ZMESH_ACT_STEER;
	return ZMESH_ACT_NONE;
}

static const char *err_to_str(zmesh_err_t rc)
{
	switch (rc) {
	case ZMESH_OK:              return "";
	case ZMESH_ERR_UNSUPPORTED: return "unsupported";
	case ZMESH_ERR_INVAL:       return "invalid argument";
	case ZMESH_ERR_NOENT:       return "not found";
	case ZMESH_ERR_AUTH:        return "not authenticated";
	case ZMESH_ERR_IO:          return "io error";
	case ZMESH_ERR_NOSPC:       return "no space";
	case ZMESH_ERR_CHANNEL:     return "channel not supported";
	case ZMESH_ERR_MODE:        return "mode not supported";
	case ZMESH_ERR_NOT_READY:   return "radio capabilities not known yet";
	default:                    return "action failed";
	}
}

static bool send_autocfg_renew(struct zmeshd_state *st, const uint8_t dst_mac[6], uint8_t rf)
{
	static const uint8_t bands[2] = { ZMESH_1905_BAND_24G, ZMESH_1905_BAND_5G };
	static const uint8_t rf_bit[2] = { ZMESH_RENEW_2G, ZMESH_RENEW_5G };
	uint8_t txbuf[256];
	size_t txlen = 0U;
	size_t i;
	bool ok = false;

	if (!st || st->role == ZMESH_ROLE_AGENT || st->net.l2_fd < 0)
		return false;
	for (i = 0U; i < 2U; ++i) {
		if ((rf & rf_bit[i]) == 0U)
			continue;
		if (zmesh_1905_build_autocfg_renew(txbuf, sizeof(txbuf), &txlen,
						   ++st->mid_seq, st->net.local_mac,
						   bands[i]) == ZMESH_OK) {
			/* A unicast CMDU is not relayed */
			if ((dst_mac[0] & 0x01U) == 0U)
				txbuf[7] &= (uint8_t)~ZMESH_1905_FLAG_RELAY;
			if (zmeshd_net_send_l2(&st->net, dst_mac, ZMESH_ETH_P_1905,
					       txbuf, txlen) == ZMESH_OK)
				ok = true;
		}
	}
	return ok;
}

static bool broadcast_autocfg_renew(struct zmeshd_state *st)
{
	return send_autocfg_renew(st, ZMESH_1905_MCAST_MAC, ZMESH_RENEW_BANDS);
}

#ifndef ZMESH_NO_WSC
/*
 * The Wi-Fi profile was loaded or synced: when the names, keys or encryption
 * are not the ones from before, every node has to fetch them again. Guest,
 * IoT, hidden and the ACL only reach stock ZTE nodes (all_bss), and only with
 * zte_acd on.
 */
static void renew_profile_loaded(struct zmeshd_state *st)
{
	uint32_t crc = 0xFFFFFFFFU, crc_all, crc_bh, pol;
	bool changed;
	size_t i;

	fronthaul_rebuild(st);
	for (i = 0U; i < ZMESH_HOST_BANDS; ++i) {
		const struct zmesh_host_bss *p = &st->fh.band[i].bss[0];

		crc = nr_crc32_step(crc, p->ssid, sizeof(p->ssid));
		crc = nr_crc32_step(crc, p->passphrase, sizeof(p->passphrase));
		crc = nr_crc32_step(crc, &p->akm_mask, sizeof(p->akm_mask));
	}
	crc_all = !st->fh_cfg.zte_acd ? crc :
		  nr_crc32_step(0xFFFFFFFFU, &st->fh, sizeof(st->fh));
	crc_bh = nr_crc32_step(0xFFFFFFFFU, &st->bh, sizeof(st->bh));
	/* 11r is not in it: FT_CONFIG changes that without a new M2 */
	pol = ((uint32_t)st->roam_cfg.mobility_domain << 8) |
	      (st->roam_cfg.roam_11k ? 1U : 0U) | (st->roam_cfg.roam_11v ? 2U : 0U);
	changed = crc != st->profile_crc;
	for (i = 0U; i < ZMESH_MAX_NODES; ++i) {
		if (changed || (crc_all != st->profile_crc_all && st->node_renew[i].all_bss) ||
		    (crc_bh != st->profile_crc_bh && st->node_renew[i].bh) ||
		    (pol != st->profile_policy && st->node_renew[i].rcfg)) {
			bool keep_all = !changed && st->node_renew[i].all_bss;
			memset(&st->node_renew[i], 0, sizeof(st->node_renew[i]));
			st->node_renew[i].all_bss = keep_all;
		}
	}
	st->profile_crc     = crc;
	st->profile_crc_all = crc_all;
	st->profile_crc_bh  = crc_bh;
	st->profile_policy  = pol;
}

/* A 1905 agent whose M1 comes to handle_rx_wsc_m1() */
static bool node_is_wsc_agent(const struct zmesh_node_ir *nd)
{
	/* tplink_tpds pairs on its own; owrt_ubus and aimesh are no 1905 agents */
	return nd->role != ZMESH_ROLE_CONTROLLER &&
	       (strcmp(nd->proto_id, "easymesh") == 0 ||
		strcmp(nd->proto_id, "zte_oem") == 0 ||
		strcmp(nd->proto_id, "zmesh_ext") == 0);
}

/* ... and would be answered */
static bool renew_node_ok(struct zmeshd_state *st, const struct zmesh_node_ir *nd)
{
	return node_is_wsc_agent(nd) && !host_is_node_unbound(st, nd->al_mac) &&
	       wsc_peer_is_ours(st, nd->al_mac);
}

/*
 * The multicast Renew at start and on a sync goes out once. A node that was
 * away or lost it would keep the old Wi-Fi until the next one, so ask every
 * online node that has got no M2 since the profile was loaded again, by
 * unicast: nodes that are up to date must not see it, a Renew makes any agent
 * redo WSC. A stock ZTE agent that has fetched one band is asked for the other
 * one only. Stock ZTE controllers do the same (up to three times, 5 s apart),
 * prplMesh sends unicast Renews too, and agents of both, and zmesh-agent, do
 * not look at the destination.
 *
 * Waits 10 s, 30 s, 60 s, then 5 min; 10 s at least after coming online. An
 * agent that never answers, or whose M1 matches no node, gets ZMESH_RENEW_TRIES_*
 * of them per profile. Coming online does not start the count again: a node
 * heard about once a minute goes offline and online all the time. None goes to
 * a node that was silent for a while, so an absence does not use them up. One
 * node per tick, so several do not run WSC at the same moment.
 */
static void renew_tick(struct zmeshd_state *st, uint64_t now_ms)
{
	static const uint32_t wait_ms[4] = { ZMESH_RENEW_WAIT_MS, 30000U, 60000U, 300000U };
	bool sent = false;
	char mac_s[18];
	size_t i;

	if (!zmesh_role_is_controller(st->role) || !st->net.l2_active || !profile_is_set(st))
		return;
	for (i = 0U; i < st->node_count; ++i) {
		const struct zmesh_node_ir *nd = &st->nodes[i];
		struct zmesh_node_renew *r = &st->node_renew[i];
		unsigned int max;

		if (!nd->online) {
			r->online = false;
			continue;
		}
		if (!r->online) {
			r->online = true;
			if (r->next_ms < now_ms + wait_ms[0])
				r->next_ms = now_ms + wait_ms[0];
		}
		max = (strcmp(nd->proto_id, "zmesh_ext") == 0) ?
		      ZMESH_RENEW_TRIES_EXT : ZMESH_RENEW_TRIES_STD;
		if (r->assumed_all) {
			uint8_t known = node_known_rf_bands(st, (int)i);
			if (known == ZMESH_RENEW_BANDS && (r->bands & known) != known)
				r->assumed_all = false;
			else
				continue;
		}
		if (sent || r->bands == ZMESH_RENEW_BANDS || r->tries >= max ||
		    now_ms < r->next_ms || now_ms > nd->last_seen_ms + ZMESH_RENEW_HEARD_MS)
			continue;
		if (!renew_node_ok(st, nd)) {
			r->next_ms = now_ms + wait_ms[0];
			continue;
		}
		r->tries++;
		r->next_ms = now_ms + wait_ms[r->tries < 3U ? r->tries : 3U];
		zmesh_format_mac(nd->al_mac, mac_s);
		fprintf(stderr, "zmeshd: %s has not fetched the current Wi-Fi profile (bands 0x%02x), Renew %u/%u\n",
			mac_s, (unsigned)r->bands, (unsigned)r->tries, max);
		(void)send_autocfg_renew(st, nd->al_mac, ZMESH_RENEW_BANDS & (uint8_t)~r->bands);
		sent = true;
	}
}
#endif

/* ---- Stack-Isolated JSON-RPC Method Handlers (FG-ZRM-37) ---- */

ZMESH_NOINLINE
static void rpc_handle_status(struct zmeshd_state *st, char *resp, size_t resp_sz)
{
	char al_mac_s[18], essid[72];
	size_t i, managed_total = 0U, managed_online = 0U, discovered_cnt = 0U;
	bool ext_avail = zmeshd_ir_has_capability(&st->ir, ZMESH_MOD_CAP_ZMESH_EXT);
	uint64_t now_ms = zmesh_mono_ms();
	uint64_t up_ms = now_ms - st->boot_ms;
	unsigned pair_rem = (st->pair_until_ms > now_ms) ?
		(unsigned)((st->pair_until_ms - now_ms) / 1000ULL) : 0U;

	zmesh_format_mac(st->net.local_mac, al_mac_s);
	for (i = 0U; i < st->node_count; ++i) {
		bool is_enr = false;
#ifndef ZMESH_NO_WSC
		is_enr = enrolled_or_alias_has(st, st->nodes[i].al_mac);
#endif
		if (st->nodes[i].encrypted_ready || st->nodes[i].ssh_managed ||
		    st->node_wsc_m2_sent[i] || is_enr) {
			managed_total++;
			if (st->nodes[i].online)
				managed_online++;
		} else {
			discovered_cnt++;
		}
	}
	zmesh_json_escape(essid, sizeof(essid), st->intent.ssid);
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{"
		       "\"version\":\"%s\",\"role\":\"%s\",\"bridge\":\"%.31s\","
		       "\"al_mac\":\"%s\",\"l2_active\":%s,\"udp_active\":%s,"
		       "\"uptime_ms\":%llu,\"nodes_total\":%zu,\"nodes_online\":%zu,"
		       "\"discovered_count\":%zu,"
		       "\"modules_loaded\":%zu,\"profiles_loaded\":%zu,"
		       "\"zmesh_ext_loaded\":%s,\"zmesh_agent_status\":\"wip\","
		       "\"pair_mode\":\"%s\",\"pair_remaining\":%u,"
		       "\"ssid\":\"%s\",\"roam_events\":%llu,"
		       "\"roam_stats\":{\"total\":%llu,\"hooks_executed\":%llu,"
		       "\"reactive_migrations\":%llu,\"npu_roam_flushes\":%llu,"
		       "\"fdb_flushes\":%llu,\"rarp_sent\":%llu,"
		       "\"last_mac\":\"%s\",\"last_ts_ms\":%llu},"
		       "\"rx_frames\":%llu,\"tx_frames\":%llu,"
		       "\"wsc_handshakes\":%llu,\"rpc_count\":%llu}}\n",
		       ZMESH_VERSION_STR, zmesh_role_name(st->role), st->bridge,
		       al_mac_s,
		       st->net.l2_active ? "true" : "false",
		       st->net.udp_active ? "true" : "false",
		       (unsigned long long)up_ms, managed_total, managed_online,
		       discovered_cnt,
		       st->ir.module_count, st->ir.profile_count,
		       ext_avail ? "true" : "false",
		       pair_rem > 0U ? "wps" : "idle", pair_rem,
		       essid, (unsigned long long)st->roam_events,
		       (unsigned long long)st->roam_events,
		       (unsigned long long)st->roam_hooks_ran,
		       (unsigned long long)st->dp.reactive_migrations,
		       (unsigned long long)st->dp.npu_roam_flushes,
		       (unsigned long long)st->dp.fdb_flushes,
		       (unsigned long long)st->dp.rarp_sent,
		       st->last_roam_mac,
		       (unsigned long long)st->last_roam_ms,
		       (unsigned long long)st->net.rx_frames,
		       (unsigned long long)st->net.tx_frames,
		       (unsigned long long)st->wsc_handshakes,
		       (unsigned long long)st->rpc_count);
}

ZMESH_NOINLINE
static void rpc_handle_reload(struct zmeshd_state *st, char *resp, size_t resp_sz)
{
	bool ok = load_json_config(st, st->conf_path);
	int loaded_mods = zmeshd_ir_scan_module_dir(&st->ir, st->mod_dir);
	int loaded_profs = zmeshd_ir_scan_profile_dir(&st->ir, st->profile_dir);
	const char *m11r;

#ifndef ZMESH_NO_WSC
	renew_profile_loaded(st);
#endif
	zmeshd_reconcile_ft_state(st, zmesh_mono_ms());
	m11r = roam_11r_mode_str(st->roam_cfg.roam_11r_mode);

	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":%s,\"roam_11r\":\"%s\","
		       "\"effective_11r\":%s,\"ft_block_reason\":\"%s\","
		       "\"roam_hysteresis\":%d,\"roam_auto_steer\":%s,\"fast_roam_offload\":%s,"
		       "\"new_modules\":%d,\"new_profiles\":%d}}\n",
		       ok ? "true" : "false", m11r,
		       st->effective_11r ? "true" : "false", st->ft_block_reason,
		       (int)st->roam_cfg.roam_hysteresis,
		       st->roam_cfg.roam_auto_steer ? "true" : "false",
		       st->roam_cfg.fast_roam_offload ? "true" : "false",
		       loaded_mods, loaded_profs);
}

/*
 * May Wi-Fi names and keys be pushed to this node? Not while the user has
 * unbound it, and a 1905 agent only once the WSC gate admits it, the same as
 * for its M1. tplink_tpds, owrt_ubus and aimesh nodes are adopted on their own.
 */
static bool node_may_get_profile(struct zmeshd_state *st, const struct zmesh_node_ir *nd)
{
	if (host_is_node_unbound(st, nd->al_mac))
		return false;
	if (strcmp(nd->proto_id, "tplink_tpds") == 0 ||
	    strcmp(nd->proto_id, "owrt_ubus") == 0 ||
	    strcmp(nd->proto_id, "aimesh") == 0 ||
	    strcmp(nd->proto_id, "zml2") == 0)
		return true;
#ifndef ZMESH_NO_WSC
	return host_peer_admitted(st, nd->al_mac);
#else
	return true;
#endif
}

/* Would this node fetch new settings with an M1 when it gets a Renew? */
static bool node_fetches_m2(const struct zmeshd_state *st, size_t idx)
{
#ifndef ZMESH_NO_WSC
	return strcmp(st->nodes[idx].proto_id, "zmesh_ext") == 0 &&
	       (st->node_ext[idx].caps & ZMESH_EXT_CAP_WSC_M1M2) != 0U;
#else
	(void)st;
	(void)idx;
	return false;
#endif
}

/* Ask one node to fetch its settings again; renew_tick() repeats it */
static bool renew_one_node(struct zmeshd_state *st, size_t idx)
{
	struct zmesh_node_renew *r = &st->node_renew[idx];

	memset(r, 0, sizeof(*r));
	if (!st->nodes[idx].online || !profile_is_set(st))
		return false;
	/* The next one has to wait for the answer to this one */
	r->online = true;
	r->next_ms = zmesh_mono_ms() + ZMESH_RENEW_WAIT_MS;
	return send_autocfg_renew(st, st->nodes[idx].al_mac, ZMESH_RENEW_BANDS);
}

/* What of an intent an M2 without the radio settings does not carry, never 0 */
static uint32_t intent_policy(const struct zmesh_intent_ir *in)
{
	return (1U << 31) | ((uint32_t)in->mdid << 8) | (in->roam_11k ? 1U : 0U) |
	       (in->roam_11v ? 2U : 0U) | (in->roam_11r ? 4U : 0U);
}

static bool send_intent(struct zmeshd_state *st, const struct zmesh_node_ir *nd)
{
	if (!profile_is_set(st) ||
	    zmeshd_ir_lower_intent(&st->ir, nd, &st->intent, &st->rpc_tx) != ZMESH_OK)
		return false;
	if (st->rpc_tx.ethertype == ZMESH_ETH_P_1905 &&
	    st->rpc_tx.len >= 17U &&
	    st->rpc_tx.buf[2] == 0x00U &&
	    st->rpc_tx.buf[3] == (uint8_t)ZMESH_CMDU_AP_AUTOCFG_RENEW &&
	    st->rpc_tx.buf[8] == ZMESH_TLV_AL_MAC &&
	    st->rpc_tx.buf[9] == 0x00U && st->rpc_tx.buf[10] == 0x06U &&
	    !zmesh_mac_is_zero(st->net.local_mac)) {
		memcpy(st->rpc_tx.buf + 11U, st->net.local_mac, 6U);
	}
	return zmeshd_net_send_l2(&st->net, st->rpc_tx.dst_mac, st->rpc_tx.ethertype,
				  st->rpc_tx.buf, st->rpc_tx.len) == ZMESH_OK;
}

ZMESH_NOINLINE
static void rpc_handle_sync(struct zmeshd_state *st, const char *req, char *resp, size_t resp_sz)
{
	char ssid[33] = "", psk[65] = "", enc[32] = "";
	char ssid5[33] = "", psk5[65] = "", enc5[32] = "";
	bool sc = true, remote_only = false, sync_local = true, allow_local;
	struct zmesh_mod_host_api host;
	struct zmesh_action_ir sync_act;
	size_t i, sent = 0U, skipped = 0U, failed = 0U, queued = 0U, renew = 0U;
	char mac[24] = "";
	uint8_t only[6];
	int one = -1;

	if (!st || st->role == ZMESH_ROLE_AGENT) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,"
			       "\"message\":\"zmesh.sync registrar RPC rejected in agent role\"}}\n");
		return;
	}

	/* With al_mac only that node is brought up to date */
	if (json_get_str(req, "al_mac", mac, sizeof(mac)) && mac[0]) {
		const char *err = "node not found";

		if (zmesh_parse_mac(mac, only))
			one = find_node_idx(st, only);
		if (one >= 0)
			err = !node_may_get_profile(st, &st->nodes[one]) ? "node is not admitted" :
			      !st->nodes[one].online && !node_fetches_m2(st, (size_t)one) ?
			      "node offline" : "";
		if (err[0]) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,"
				       "\"error\":\"%s\"}}\n", err);
			return;
		}
	}

	(void)json_get_bool(req, "remote_only", &remote_only);
	(void)json_get_bool(req, "sync_local", &sync_local);
	allow_local = (!remote_only && sync_local);

	if (json_get_str(req, "ssid", ssid, sizeof(ssid)) && ssid[0])
		(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "%s", ssid);
	if (json_get_str(req, "encryption", enc, sizeof(enc)) && enc[0])
		st->intent.akm_mask = parse_encryption_akm(enc);
	if (json_get_str(req, "passphrase", psk, sizeof(psk)) &&
	    (psk[0] || (st->intent.akm_mask & ZMESH_AKM_OPEN) != 0U))
		(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "%s", psk);
	if (json_get_bool(req, "smart_connect", &sc)) {
		st->roam_cfg.smart_connect = sc;
		st->intent.split_band = !sc;
	}
	if (json_get_str(req, "ssid_5g", ssid5, sizeof(ssid5)))
		(void)snprintf(st->intent.ssid_5g, sizeof(st->intent.ssid_5g), "%s", ssid5);
	if (json_get_str(req, "encryption_5g", enc5, sizeof(enc5)))
		st->intent.akm_mask_5g = enc5[0] ? parse_encryption_akm(enc5) : 0U;
	if (json_get_str(req, "passphrase_5g", psk5, sizeof(psk5)) &&
	    (psk5[0] || (st->intent.akm_mask_5g & ZMESH_AKM_OPEN) != 0U))
		(void)snprintf(st->intent.passphrase_5g, sizeof(st->intent.passphrase_5g), "%s", psk5);
	zmeshd_reconcile_ft_state_ex(st, zmesh_mono_ms(), allow_local);
	st->intent.tx_id++;
	st->sync_count++;

	build_host_api(st, &host);
	memset(&sync_act, 0, sizeof(sync_act));
	sync_act.kind = ZMESH_ACT_WIRELESS_SYNC;

#ifndef ZMESH_NO_WSC
	renew_profile_loaded(st);
#endif
	for (i = 0U; i < st->node_count; ++i) {
		struct zmesh_node_ir *nd = &st->nodes[i];
		bool node_sent = false;

		if (one >= 0 && i != (size_t)one)
			continue;
		if (one < 0 && !nd->online)
			continue;
		if (!node_may_get_profile(st, nd)) {
			skipped++;
			continue;
		}
		/*
		 * Such a node gets everything with its M2. An INTENT_DELTA has the
		 * key in clear text, and may be rolled back after 45 s: only for
		 * 11k/11v/11r that an agent without RADIO_CFG has not got yet.
		 */
		if (node_fetches_m2(st, i)) {
			const uint32_t pol = intent_policy(&st->intent);

			if (nd->online && st->node_ext[i].policy != pol &&
			    (st->node_ext[i].caps & (ZMESH_EXT_CAP_RADIO_CFG |
						     ZMESH_EXT_CAP_CONTROLLER_READY)) == 0U &&
			    send_intent(st, nd))
				st->node_ext[i].policy = pol;
			/* renew_tick() asks it when the multicast one gets lost */
			if (one < 0) {
				memset(&st->node_renew[i], 0, sizeof(st->node_renew[i]));
				renew++;
			} else if (renew_one_node(st, i))
				sent++;
			else
				queued++;
			continue;
		}
		if (zmeshd_ir_exec_action(&st->ir, &host, nd, &sync_act) == ZMESH_OK)
			node_sent = true;
		if (one >= 0 && node_is_wsc_agent(nd) && strcmp(nd->proto_id, "zmesh_ext") != 0) {
			if (renew_one_node(st, i))
				node_sent = true;
		} else if (send_intent(st, nd)) {
			node_sent = true;
		}
		if (node_sent)
			sent++;
		else
			failed++;
	}
	/* LuCI syncs also when it binds a node or changes the ACL */
	if (one < 0 && (sent > 0U || renew > 0U || skipped == 0U)) {
		if (broadcast_autocfg_renew(st))
			sent = sent + renew > 0U ? sent + renew : 1U;
		else
			queued += renew;
	}
	/* ok: taken over. Whether a node has it is in its cfg_state */
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"tx_id\":%u,\"dispatched\":%zu,"
		       "\"queued\":%zu,\"failed\":%zu,\"not_admitted\":%zu}}\n",
		       (unsigned)st->intent.tx_id, sent, queued, failed, skipped);
}

ZMESH_NOINLINE
static void rpc_handle_nodes_adopt(struct zmeshd_state *st, const char *req,
				   char *resp, size_t resp_sz)
{
	char host_s[128] = "", prof[48] = "", proto[32] = "";
	char user[32] = "", pass[65] = "", mac_s[24] = "";
	int port_iv = 0;
	bool has_l3 = zmeshd_ir_has_capability(&st->ir, ZMESH_MOD_CAP_AGENTLESS_L3);
	bool has_ext = zmeshd_ir_has_capability(&st->ir, ZMESH_MOD_CAP_ZMESH_EXT);

	(void)json_get_str(req, "host", host_s, sizeof(host_s));
	(void)json_get_str(req, "profile", prof, sizeof(prof));
	(void)json_get_str(req, "proto", proto, sizeof(proto));
	(void)json_get_str(req, "username", user, sizeof(user));
	(void)json_get_str(req, "password", pass, sizeof(pass));
	(void)json_get_str(req, "al_mac", mac_s, sizeof(mac_s));
	(void)json_get_int(req, "port", &port_iv);

	/*
	 * L2 IEEE 1905.1 nodes (ZTE FTTR / EasyMesh) onboard via WSC M1/M2 rather
	 * than agentless HTTP/ubus L3 probes. Enroll the AL-MAC, open a 120s WSC
	 * admission window, reset per-node Renew budget, and send AP-Autoconfig Renew
	 * immediately so clicking "纳管" on a discovered FTTR/EasyMesh node works.
	 */
	if ((strcmp(proto, "zte_oem") == 0 || strcmp(proto, "easymesh") == 0 || !host_s[0]) &&
	    mac_s[0]) {
		uint8_t adopt_mac[6];
		if (!zmesh_parse_mac(mac_s, adopt_mac) || zmesh_mac_is_zero(adopt_mac)) {
			zmesh_wipe_secret(pass, sizeof(pass));
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid al_mac\"}}\n");
			return;
		}
		zmesh_wipe_secret(pass, sizeof(pass));
		if (!zmesh_role_is_controller(st->role) || !st->net.l2_active) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32002,\"message\":\"controller L2 1905 transport not active\"}}\n");
			return;
		}
		clear_node_unbound(st, adopt_mac);
#ifndef ZMESH_NO_WSC
		enrolled_add(st, adopt_mac);
#endif
		{
			uint64_t now_ms = zmesh_mono_ms();
			int idx = find_node_idx(st, adopt_mac);
			char fmt_mac[18], eproto[64];
			const char *eff_proto = proto[0] ? proto :
				((idx >= 0 && st->nodes[idx].proto_id[0]) ?
				 st->nodes[idx].proto_id : "easymesh");
			if (st->pair_until_ms < now_ms + 120000ULL)
				st->pair_until_ms = now_ms + 120000ULL;
			if (idx >= 0) {
				st->nodes[idx].need_re_pair = false;
				(void)snprintf(st->nodes[idx].tx_status,
					       sizeof(st->nodes[idx].tx_status), "enrolling");
#ifndef ZMESH_NO_WSC
				memset(&st->node_renew[idx], 0, sizeof(st->node_renew[idx]));
#endif
			}
			send_periodic_discovery(st);
			(void)send_autocfg_renew(st, adopt_mac, ZMESH_RENEW_BANDS);
			send_topo_query_to(st, adopt_mac);
			zmesh_format_mac(adopt_mac, fmt_mac);
			zmesh_json_escape(eproto, sizeof(eproto), eff_proto);
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"status\":\"enrolling\","
				       "\"al_mac\":\"%s\",\"proto_id\":\"%s\"}}\n",
				       fmt_mac, eproto);
			return;
		}
	}

	if (has_l3 && strcmp(proto, "zmesh_ext") != 0 && host_s[0]) {
		uint8_t adopt_mac[6];
		const char *chosen_proto = proto[0] ? proto : NULL;
		struct zmesh_node_ir *nd;
		struct zmesh_mod_host_api hapi;
		struct zmesh_action_ir act_ir;
		char fmt_mac[18], ehost[160], eproto[64];
		int ex_idx;
		size_t mi;

		if (!chosen_proto) {
			for (mi = 0U; mi < st->ir.module_count; ++mi) {
				const struct zmesh_mod_desc *d = st->ir.modules[mi].desc;
				if (st->ir.modules[mi].enabled && d &&
				    (d->caps & ZMESH_MOD_CAP_AGENTLESS_L3) != 0U) {
					chosen_proto = d->id;
					break;
				}
			}
		}
		if (!chosen_proto || !zmeshd_ir_find_module(&st->ir, chosen_proto)) {
			zmesh_wipe_secret(pass, sizeof(pass));
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"requested agentless protocol module not loaded\"}}\n");
			return;
		}

		ex_idx = find_node_idx_by_host(st, host_s);
		if (mac_s[0] && zmesh_parse_mac(mac_s, adopt_mac)) {
			/* Caller-specified AL-MAC */
		} else if (ex_idx >= 0) {
			memcpy(adopt_mac, st->nodes[ex_idx].al_mac, 6U);
		} else {
			uint8_t hdig[ZMESH_HASH256_BYTES];
			zmesh_hash256_oneshot(host_s, strlen(host_s), hdig);
			adopt_mac[0] = 0x02U;
			adopt_mac[1] = 0x5AU;
			adopt_mac[2] = 0x4FU;
			adopt_mac[3] = hdig[0];
			adopt_mac[4] = hdig[1];
			adopt_mac[5] = hdig[2];
		}

		clear_node_unbound(st, adopt_mac);
		set_node_cred(st, adopt_mac, host_s,
			      (port_iv > 0 && port_iv <= 65535) ? (uint16_t)port_iv : 80U,
			      user[0] ? user : st->default_user,
			      pass[0] ? pass : st->default_pass);
		zmesh_wipe_secret(pass, sizeof(pass));

		nd = host_find_or_add_node(st, adopt_mac, chosen_proto);
		if (!nd) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"node table full\"}}\n");
			return;
		}
		(void)snprintf(nd->proto_id, sizeof(nd->proto_id), "%s", chosen_proto);
		(void)snprintf(nd->mgmt_ip, sizeof(nd->mgmt_ip), "%.45s", host_s);
		if (prof[0])
			(void)snprintf(nd->profile_id, sizeof(nd->profile_id), "%s", prof);
		nd->need_re_pair = false;
		(void)snprintf(nd->tx_status, sizeof(nd->tx_status), "adopting");

		build_host_api(st, &hapi);
		memset(&act_ir, 0, sizeof(act_ir));
		act_ir.kind = ZMESH_ACT_ADOPT;
		(void)zmeshd_ir_exec_action(&st->ir, &hapi, nd, &act_ir);

		zmesh_format_mac(nd->al_mac, fmt_mac);
		zmesh_json_escape(ehost, sizeof(ehost), host_s);
		zmesh_json_escape(eproto, sizeof(eproto), nd->proto_id);
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"status\":\"adopting\","
			       "\"al_mac\":\"%s\",\"host\":\"%s\",\"proto_id\":\"%s\"}}\n",
			       fmt_mac, ehost, eproto);
		return;
	}
	zmesh_wipe_secret(pass, sizeof(pass));
	if (!has_ext) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,"
			       "\"message\":\"no agentless L3 or zmesh_ext module loaded\"}}\n");
		return;
	}
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"status\":\"wip\","
		       "\"host\":\"%s\",\"profile\":\"%s\","
		       "\"message\":\"zmesh-agent SSH onboarding & ZMesh-Ext v1 integration is under active development\"}}\n",
		       host_s, prof[0] ? prof : "none");
}

ZMESH_NOINLINE
static void rpc_handle_roam_trigger(struct zmeshd_state *st, const char *req,
				    char *resp, size_t resp_sz)
{
	static const uint8_t prefs[3] = { 0xFFU, 0xC8U, 0x96U };
	char sta[24] = "", bssid[24] = "", mode_s[16] = "", esta[48];
	struct zmesh_roam_req_ir rreq;
	uint8_t src_slot = 0U, src_band = 1U, dst_owner_al[6] = { 0 };
	bool force_hard = false;
	const char *dst_ssid;
	size_t ccnt, ci;
	int tmr_iv = 0, hooks;
	uint64_t now_ms = zmesh_mono_ms();
	zmesh_err_t rc;

	if (!json_get_str(req, "sta_mac", sta, sizeof(sta)) ||
	    memset(&rreq, 0, sizeof(rreq)) == NULL ||
	    !zmesh_parse_mac(sta, rreq.sta_mac) ||
	    zmesh_mac_is_zero(rreq.sta_mac)) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid sta_mac\"}}\n");
		return;
	}
	zmesh_json_escape(esta, sizeof(esta), sta);

	if ((!json_get_str(req, "dst_bssid", bssid, sizeof(bssid)) &&
	     !json_get_str(req, "target_bssid", bssid, sizeof(bssid))) ||
	    !zmesh_parse_mac(bssid, rreq.dst_bssid) ||
	    !is_valid_wireless_steer_target(st, rreq.dst_bssid)) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"sta_mac\":\"%s\","
			       "\"error\":\"invalid_target_bssid\",\"frames_sent\":0}}\n", esta);
		return;
	}

	/* FG-ZRM-06 / M4-R1: Locate unique owning AP; NEVER blind-broadcast across cluster! */
	if (!zmeshd_locate_sta_owner(st, rreq.sta_mac, &src_slot, rreq.src_bssid, &src_band)) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"sta_mac\":\"%s\","
			       "\"error\":\"sta_not_associated\",\"frames_sent\":0}}\n", esta);
		return;
	}

	if (json_get_str(req, "mode", mode_s, sizeof(mode_s)) && strcasecmp(mode_s, "hard") == 0)
		force_hard = true;
	else if (json_get_bool(req, "force", &force_hard) && force_hard)
		;
	else
		force_hard = st->roam_cfg.roam_force;

	rreq.steer_flags = force_hard ? ZMESH_STEER_F_HARD : ZMESH_STEER_F_SOFT;
	if (json_get_int(req, "disassoc_timer", &tmr_iv) && tmr_iv >= 0 && tmr_iv <= 65535)
		rreq.disassoc_timer = (uint16_t)tmr_iv;
	else
		rreq.disassoc_timer = force_hard ? 100U : 0U;

	rreq.dst_channel = bssid_channel(st, rreq.dst_bssid);
	dst_ssid = st->intent.ssid;
	ccnt = zmeshd_collect_roam_cand_pool(st);
	for (ci = 0U; ci < ccnt; ++ci) {
		const struct zmesh_roam_cand_bss *cb = &st->roam.cand_pool[ci];
		if (memcmp(cb->bssid, rreq.dst_bssid, 6U) == 0) {
			rreq.dst_channel = cb->channel;
			rreq.dst_op_class = cb->op_class;
			memcpy(dst_owner_al, cb->owner_al, 6U);
			dst_ssid = cb->ssid;
			if (zmesh_build_11k_nr_body(cb->bssid, cb->band, cb->channel,
						    cb->bw_mhz, cb->is_he,
						    st->effective_11r && cb->has_11r,
						    true, prefs[0], NULL, 0U,
						    rreq.cand_nr_hex[0],
						    sizeof(rreq.cand_nr_hex[0])) == 16U) {
				rreq.cand_count = 1U;
			}
			break;
		}
	}
	if (rreq.dst_channel == 0U) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"sta_mac\":\"%s\","
			       "\"error\":\"target_channel_unknown\",\"frames_sent\":0}}\n", esta);
		return;
	}
	if (rreq.dst_op_class == 0U)
		rreq.dst_op_class = zmesh_calc_global_opclass(
			(rreq.dst_channel <= 14U) ? 0U : 1U, rreq.dst_channel, 80U);
	if (rreq.cand_count == 0U) {
		if (zmesh_build_11k_nr_body(rreq.dst_bssid,
					    (rreq.dst_channel <= 14U) ? 0U : 1U,
					    rreq.dst_channel, 80U, true, false,
					    true, prefs[0], NULL, 0U,
					    rreq.cand_nr_hex[0],
					    sizeof(rreq.cand_nr_hex[0])) == 16U)
			rreq.cand_count = 1U;
	}
	for (ci = 0U; ci < ccnt && rreq.cand_count < ZMESH_MAX_BTM_CANDS; ++ci) {
		const struct zmesh_roam_cand_bss *cb = &st->roam.cand_pool[ci];
		if (memcmp(cb->bssid, rreq.dst_bssid, 6U) == 0 ||
		    memcmp(cb->bssid, rreq.src_bssid, 6U) == 0)
			continue;
		if (cb->band < 1U)
			continue;
		if (dst_ssid[0] && strcmp(cb->ssid, dst_ssid) != 0)
			continue;
		if (zmesh_build_11k_nr_body(cb->bssid, cb->band, cb->channel,
					    cb->bw_mhz, cb->is_he,
					    st->effective_11r && cb->has_11r,
					    true, prefs[rreq.cand_count], NULL, 0U,
					    rreq.cand_nr_hex[rreq.cand_count],
					    sizeof(rreq.cand_nr_hex[0])) == 16U) {
			rreq.cand_count++;
		}
	}

	rc = zmeshd_dispatch_unicast_steer(st, src_slot, src_band, dst_owner_al, &rreq, now_ms);
	if (rc != ZMESH_OK) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"sta_mac\":\"%s\","
			       "\"error\":\"%s\",\"frames_sent\":0}}\n",
			       esta, err_to_str(rc));
		return;
	}

	st->roam_events++;
	hooks = run_roam_hooks(st, sta, bssid, "", "");
	st->roam_hooks_ran += (uint64_t)(hooks > 0 ? hooks : 0);
	(void)snprintf(st->last_roam_mac, sizeof(st->last_roam_mac), "%.17s", sta);
	st->last_roam_ms = now_ms;
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"sta_mac\":\"%s\","
		       "\"src_slot\":%u,\"mode\":\"%s\",\"frames_sent\":1,\"hooks_executed\":%d}}\n",
		       esta, (unsigned)src_slot, force_hard ? "hard" : "soft", hooks);
}

ZMESH_NOINLINE
static void format_roam_status_json(struct zmeshd_state *st, char *out, size_t out_sz)
{
	size_t off = 0U, ccnt, i, tracked = 0U;
	uint16_t mdid;
	uint8_t r;
	char ereason[96], mac1[18], mac2[18], mac3[18], mac4[18], mac5[18];

	if (!st || !out || out_sz < 256U)
		return;
	zmeshd_reconcile_ft_state(st, zmesh_mono_ms());
	mdid = st->roam_cfg.mobility_domain ? st->roam_cfg.mobility_domain : 0x5A4DU;
	zmesh_json_escape(ereason, sizeof(ereason), st->ft_block_reason);
	for (i = 0U; i < ZMESH_STA_CACHE_SLOTS; ++i) {
		if (st->roam.sta_cache[i].used)
			tracked++;
	}

	off += (size_t)snprintf(
		out + off, out_sz - off,
		"{\"effective_11r\":%s,\"roam_11r_mode\":\"%s\",\"mdid\":\"%04x\","
		"\"has_hetero_nodes\":%s,\"ft_block_reason\":\"%s\",\"ft_transitions\":%llu,"
		"\"roam_11k\":%s,\"roam_11v\":%s,\"band_steering\":%s,"
		"\"roam_auto_steer\":%s,\"roam_hysteresis\":%d,"
		"\"roam_rssi_2g\":%d,\"roam_rssi_5g\":%d,\"fast_roam_offload\":%s,"
		"\"local_radios\":[",
		st->effective_11r ? "true" : "false",
		roam_11r_mode_str(st->roam_cfg.roam_11r_mode),
		(unsigned)mdid,
		st->has_hetero_11r ? "true" : "false",
		ereason,
		(unsigned long long)st->ft_transitions,
		st->roam_cfg.roam_11k ? "true" : "false",
		st->roam_cfg.roam_11v ? "true" : "false",
		st->roam_cfg.band_steering ? "true" : "false",
		st->roam_cfg.roam_auto_steer ? "true" : "false",
		(int)st->roam_cfg.roam_hysteresis,
		(int)st->roam_cfg.roam_rssi_2g,
		(int)st->roam_cfg.roam_rssi_5g,
		st->roam_cfg.fast_roam_offload ? "true" : "false");

	{
		bool first = true;
		for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS && off + 256U < out_sz; ++r) {
			const struct zmesh_radio_ir *rad = &st->local_hapd.radios[r];
			char essid[68];
			if (!rad->present || rad->disabled)
				continue;
			zmesh_format_mac(rad->bssid, mac1);
			zmesh_json_escape(essid, sizeof(essid), effective_radio_ssid(st, rad));
			off += (size_t)snprintf(
				out + off, out_sz - off,
				"%s{\"ifname\":\"%s\",\"bssid\":\"%s\",\"ssid\":\"%s\","
				"\"band\":%u,\"channel\":%u,\"bw_mhz\":%u,"
				"\"chan_util_pct\":%u,\"nr_hash\":%u}",
				first ? "" : ",", rad->ifname, mac1, essid,
				(unsigned)rad->band, (unsigned)rad->channel,
				(unsigned)rad->bw_mhz, (unsigned)rad->chan_util_pct,
				(unsigned)rad->nr_hash);
			first = false;
		}
	}

	off += (size_t)snprintf(out + off, out_sz - off, "],\"nr_candidates\":[");
	ccnt = zmeshd_collect_roam_cand_pool(st);
	for (i = 0U; i < ccnt && off + 320U < out_sz; ++i) {
		const struct zmesh_roam_cand_bss *cb = &st->roam.cand_pool[i];
		char essid[68], nr26[28] = "", btm32[34] = "";
		zmesh_format_mac(cb->owner_al, mac1);
		zmesh_format_mac(cb->bssid, mac2);
		zmesh_json_escape(essid, sizeof(essid), cb->ssid);
		(void)zmesh_build_11k_nr_body(cb->bssid, cb->band, cb->channel, cb->bw_mhz,
					      cb->is_he, st->effective_11r && cb->has_11r,
					      false, 0U, NULL, 0U, nr26, sizeof(nr26));
		(void)zmesh_build_11k_nr_body(cb->bssid, cb->band, cb->channel, cb->bw_mhz,
					      cb->is_he, st->effective_11r && cb->has_11r,
					      true, 0xFFU, NULL, 0U, btm32, sizeof(btm32));
		off += (size_t)snprintf(
			out + off, out_sz - off,
			"%s{\"slot\":%u,\"owner_al\":\"%s\",\"proto_id\":\"%s\","
			"\"bssid\":\"%s\",\"ssid\":\"%s\",\"band\":%u,\"channel\":%u,"
			"\"op_class\":%u,\"has_11r\":%s,\"nr_hex26\":\"%s\",\"btm_hex32\":\"%s\"}",
			(i == 0U) ? "" : ",", (unsigned)cb->slot, mac1, cb->proto_id,
			mac2, essid, (unsigned)cb->band, (unsigned)cb->channel,
			(unsigned)cb->op_class, cb->has_11r ? "true" : "false",
			nr26, btm32);
	}

	off += (size_t)snprintf(
		out + off, out_sz - off,
		"],\"datapath\":{\"reactive_migrations\":%llu,\"roam_events\":%llu,"
		"\"npu_available\":%s,\"npu_roam_flushes\":%llu,"
		"\"npu_flushed_fdb\":%llu,\"npu_flushed_flows\":%llu,"
		"\"fdb_flushes\":%llu,\"rarp_sent\":%llu,\"idem_suppressed\":%llu},"
		"\"steering\":{\"soft_btm_sent\":%llu,\"hard_btm_sent\":%llu,"
		"\"btm_accepted\":%llu,\"btm_rejected\":%llu,"
		"\"nr_sync_pushes\":%llu,\"telemetry_queries_sent\":%llu,"
		"\"tracked_stas\":%zu,\"invalid_rssi_dropped\":%llu},"
		"\"recent_events\":[",
		(unsigned long long)st->dp.reactive_migrations,
		(unsigned long long)st->roam_events,
		(st->dp.npu_fd >= 0 || st->dp.npu_hook != NULL) ? "true" : "false",
		(unsigned long long)st->dp.npu_roam_flushes,
		(unsigned long long)st->dp.npu_flushed_fdb,
		(unsigned long long)st->dp.npu_flushed_flows,
		(unsigned long long)st->dp.fdb_flushes,
		(unsigned long long)st->dp.rarp_sent,
		(unsigned long long)st->dp.idem_suppressed,
		(unsigned long long)st->roam.soft_btm_sent,
		(unsigned long long)st->roam.hard_btm_sent,
		(unsigned long long)st->roam.btm_accepted,
		(unsigned long long)st->roam.btm_rejected,
		(unsigned long long)st->nr_sync_pushes,
		(unsigned long long)st->roam.telemetry_queries_sent,
		tracked,
		(unsigned long long)st->roam.invalid_rssi_dropped);

	{
		uint8_t k, cnt = st->roam.trace_count;
		bool first = true;
		if (cnt > ZMESH_ROAM_TRACE_RING_SZ)
			cnt = ZMESH_ROAM_TRACE_RING_SZ;
		for (k = 0U; k < cnt && off + 280U < out_sz; ++k) {
			uint8_t idx = (uint8_t)((st->roam.trace_head + ZMESH_ROAM_TRACE_RING_SZ - 1U - k) %
						ZMESH_ROAM_TRACE_RING_SZ);
			const struct zmesh_roam_trace_item *ev = &st->roam.recent_events[idx];
			zmesh_format_mac(ev->sta_mac, mac1);
			zmesh_format_mac(ev->src_al, mac2);
			zmesh_format_mac(ev->src_bssid, mac3);
			zmesh_format_mac(ev->dst_al, mac4);
			zmesh_format_mac(ev->dst_bssid, mac5);
			off += (size_t)snprintf(
				out + off, out_sz - off,
				"%s{\"ts_ms\":%llu,\"action\":\"%s\",\"sta_mac\":\"%s\","
				"\"src_al\":\"%s\",\"src_bssid\":\"%s\","
				"\"dst_al\":\"%s\",\"dst_bssid\":\"%s\",\"rssi_dbm\":%d}",
				first ? "" : ",",
				(unsigned long long)ev->ts_ms, ev->action,
				mac1, mac2, mac3, mac4, mac5, (int)ev->rssi_dbm);
			first = false;
		}
	}
	(void)snprintf(out + off, out_sz - off, "]}");
}

ZMESH_NOINLINE
static void rpc_handle_pair(struct zmeshd_state *st, const char *req, char *resp, size_t resp_sz)
{
	char act[16] = "start";
	uint64_t now_ms = zmesh_mono_ms();

	(void)json_get_str(req, "action", act, sizeof(act));
	if (strcmp(act, "stop") == 0) {
		st->pair_until_ms = 0ULL;
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"pair_mode\":\"idle\",\"pair_remaining\":0}}\n");
	} else {
		struct zmesh_mod_host_api hapi;
		size_t i;

		st->pair_until_ms = now_ms + 120000ULL;
		send_periodic_discovery(st);
		for (i = 0U; i < st->node_count; ++i)
			send_topo_query_to(st, st->nodes[i].al_mac);
		build_host_api(st, &hapi);
		zmeshd_ir_dispatch_tick(&st->ir, &hapi, st->nodes, st->node_count);
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"pair_mode\":\"wps\",\"pair_remaining\":120}}\n");
	}
}

static bool node_is_1905_easymesh(const struct zmesh_node_ir *nd)
{
	if (!nd)
		return false;
	return strcmp(nd->proto_id, "zte_oem") == 0 ||
	       strcmp(nd->proto_id, "easymesh") == 0 ||
	       strcmp(nd->proto_id, "zmesh_ext") == 0;
}

static uint16_t parse_htmode_bw(const char *htmode)
{
	if (!htmode || !htmode[0])
		return 0U;
	if (strstr(htmode, "320") != NULL) return 320U;
	if (strstr(htmode, "160") != NULL) return 160U;
	if (strstr(htmode, "80") != NULL)  return 80U;
	if (strstr(htmode, "40") != NULL)  return 40U;
	if (strstr(htmode, "20") != NULL)  return 20U;
	return 0U;
}

ZMESH_NOINLINE
static zmesh_err_t exec_1905_node_action(struct zmeshd_state *st, size_t node_idx,
					 const char *act, const char *req)
{
	struct zmesh_node_ir *nd;
	size_t txlen = 0U;

	if (!st || node_idx >= st->node_count || !act || !req)
		return ZMESH_ERR_INVAL;
	nd = &st->nodes[node_idx];
	if (!node_is_1905_easymesh(nd))
		return ZMESH_ERR_UNSUPPORTED;

	if (strcmp(act, "wireless_sync") == 0) {
		static const uint8_t bands[2] = { ZMESH_1905_BAND_24G, ZMESH_1905_BAND_5G };
		size_t bi;
		bool any_ok = false;

		if (st->role == ZMESH_ROLE_AGENT)
			return ZMESH_ERR_UNSUPPORTED;
		for (bi = 0U; bi < 2U; ++bi) {
			txlen = 0U;
			if (zmesh_1905_build_autocfg_renew(st->tx_frag_buf, sizeof(st->tx_frag_buf),
							   &txlen, host_next_mid(st),
							   st->net.local_mac, bands[bi]) == ZMESH_OK) {
				st->tx_frag_buf[7] &= (uint8_t)~ZMESH_1905_FLAG_RELAY;
				if (zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
						       st->tx_frag_buf, txlen) == ZMESH_OK)
					any_ok = true;
			}
		}
		if (strcmp(nd->proto_id, "zte_oem") == 0) {
			if (zmeshd_ir_lower_intent(&st->ir, nd, &st->intent, &st->rpc_tx) == ZMESH_OK) {
				if (zmeshd_net_send_l2(&st->net, st->rpc_tx.dst_mac,
						       st->rpc_tx.ethertype,
						       st->rpc_tx.buf, st->rpc_tx.len) == ZMESH_OK)
					any_ok = true;
			}
		}
#ifndef ZMESH_NO_WSC
		if (any_ok) {
			st->node_renew[node_idx].bands = 0U;
			st->node_renew[node_idx].tries = 0U;
			st->node_renew[node_idx].assumed_all = false;
		}
#endif
		return any_ok ? ZMESH_OK : ZMESH_ERR_IO;
	}

	if (strcmp(act, "channel_pref_query") == 0) {
		if (zmesh_1905_build_chan_pref_query(st->tx_frag_buf, sizeof(st->tx_frag_buf),
						     &txlen, host_next_mid(st)) != ZMESH_OK)
			return ZMESH_ERR_NOSPC;
		return zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
					  st->tx_frag_buf, txlen);
	}

	if (strcmp(act, "set_radio") == 0 || strcmp(act, "radio_cfg") == 0 ||
	    strcmp(act, "txpower") == 0) {
		char sbuf[32] = "";
		uint8_t band = 1U, subband = 0U, channel = 0U, txpower = 0U, op_class = 0U;
		uint16_t bw_mhz = 0U;
		const uint8_t *ruid = NULL;
		const struct zmesh_radio_ir *match_rad = NULL;
		int iv = 0;
		uint8_t r;

		if (json_get_str(req, "band", sbuf, sizeof(sbuf)))
			(void)parse_band_str(sbuf, &band, &subband);
		if (json_get_int(req, "channel", &iv) && iv >= 0 && iv <= 255)
			channel = (uint8_t)iv;
		if (json_get_int(req, "bw_mhz", &iv) && iv > 0 && iv <= 320)
			bw_mhz = (uint16_t)iv;
		else if (json_get_str(req, "htmode", sbuf, sizeof(sbuf)))
			bw_mhz = parse_htmode_bw(sbuf);
		if (json_get_int(req, "txpower", &iv) && iv > 0 && iv <= 63)
			txpower = (uint8_t)iv;

		for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
			if (!nd->radios[r].present || nd->radios[r].band != band ||
			    (subband != 0U && nd->radios[r].subband != subband))
				continue;
			if (!zmesh_mac_is_zero(nd->radios[r].ruid)) {
				ruid = nd->radios[r].ruid;
				match_rad = &nd->radios[r];
				break;
			}
			if (!zmesh_mac_is_zero(nd->radios[r].bssid)) {
				ruid = nd->radios[r].bssid;
				match_rad = &nd->radios[r];
				break;
			}
		}
		if (!ruid)
			return ZMESH_ERR_NOENT;
		if (bw_mhz == 0U && channel > 0U) {
			if (match_rad && match_rad->bw_mhz > 0U)
				bw_mhz = match_rad->bw_mhz;
			else
				bw_mhz = (band == 0U) ? 20U : 80U;
		}
		if (channel > 0U || bw_mhz > 0U)
			op_class = zmesh_1905_calc_chan_opclass(band, channel, bw_mhz ? bw_mhz : 20U);

		if (zmesh_1905_build_chan_sel_req(st->tx_frag_buf, sizeof(st->tx_frag_buf),
						  &txlen, host_next_mid(st), ruid,
						  op_class, channel, txpower) != ZMESH_OK)
			return ZMESH_ERR_NOSPC;
		return zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
					  st->tx_frag_buf, txlen);
	}

	if (strcmp(act, "map_policy") == 0) {
		struct zmesh_map_policy_cfg cfg;
		int iv = 0;
		zmesh_err_t rc;

		memset(&cfg, 0, sizeof(cfg));
		cfg.rpt_interval_sec = 10U;
		cfg.rssi_thr_2g_dbm  = st->roam_cfg.roam_rssi_2g;
		cfg.rssi_thr_5g_dbm  = st->roam_cfg.roam_rssi_5g;
		cfg.rcpi_hyst_db     = (uint8_t)st->roam_cfg.roam_hysteresis;
		cfg.chan_util_thresh = 80U;
		cfg.steer_policy     = 0U;

		if (json_get_int(req, "rssi_2g", &iv) && iv >= -100 && iv <= -20)
			cfg.rssi_thr_2g_dbm = (int8_t)iv;
		if (json_get_int(req, "rssi_5g", &iv) && iv >= -100 && iv <= -20)
			cfg.rssi_thr_5g_dbm = (int8_t)iv;
		if (json_get_int(req, "report_interval_s", &iv) && iv >= 0 && iv <= 255)
			cfg.rpt_interval_sec = (uint8_t)iv;
		if (json_get_int(req, "chan_util_thresh", &iv) && iv >= 0 && iv <= 255)
			cfg.chan_util_thresh = (uint8_t)iv;
		if (json_get_int(req, "hysteresis", &iv) && iv >= 0 && iv <= 30)
			cfg.rcpi_hyst_db = (uint8_t)iv;
		if (json_get_int(req, "steer_policy", &iv) && iv >= 0 && iv <= 2)
			cfg.steer_policy = (uint8_t)iv;

		rc = zmesh_1905_build_map_policy_cfg(st->tx_frag_buf, sizeof(st->tx_frag_buf),
						     &txlen, host_next_mid(st),
						     nd->radios, nd->radio_count, &cfg);
		if (rc != ZMESH_OK)
			return rc;
		rc = zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
					st->tx_frag_buf, txlen);
		if (rc == ZMESH_OK) {
			st->roam.node_sched[node_idx].policy_pushed = true;
			st->roam.node_sched[node_idx].last_policy_ms = zmesh_mono_ms();
		}
		return rc;
	}

	if (strcmp(act, "assoc_ctrl") == 0 || strcmp(act, "block") == 0 ||
	    strcmp(act, "unblock") == 0 || strcmp(act, "kick") == 0) {
		char sbuf[32] = "";
		uint8_t sta_mac[6], bssid[6];
		bool has_bssid = false;
		bool do_block = (strcmp(act, "unblock") != 0);
		uint16_t validity_sec = (strcmp(act, "kick") == 0) ? 5U : 60U;
		int iv = 0;

		memset(sta_mac, 0, sizeof(sta_mac));
		memset(bssid, 0, sizeof(bssid));
		if (!json_get_str(req, "sta_mac", sbuf, sizeof(sbuf)) ||
		    !zmesh_parse_mac(sbuf, sta_mac) || zmesh_mac_is_zero(sta_mac))
			return ZMESH_ERR_INVAL;
		if (json_get_str(req, "bssid", sbuf, sizeof(sbuf)) && sbuf[0]) {
			if (!zmesh_parse_mac(sbuf, bssid) || zmesh_mac_is_zero(bssid))
				return ZMESH_ERR_INVAL;
			has_bssid = true;
		}
		if (strcmp(act, "assoc_ctrl") == 0)
			(void)json_get_bool(req, "block", &do_block);
		if (json_get_int(req, "validity_sec", &iv) && iv >= 0 && iv <= 65535)
			validity_sec = (uint16_t)iv;
		if (!do_block)
			validity_sec = 0U;

		if (has_bssid) {
			if (zmesh_1905_build_client_assoc_ctrl(st->tx_frag_buf, sizeof(st->tx_frag_buf),
							       &txlen, host_next_mid(st),
							       bssid, do_block, validity_sec,
							       sta_mac) != ZMESH_OK)
				return ZMESH_ERR_INVAL;
			return zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
						  st->tx_frag_buf, txlen);
		}
		{
			uint8_t sent_bssid[ZMESH_MAX_RADIOS][6];
			size_t sent_cnt = 0U, si;
			uint8_t r;

			for (r = 0U; r < nd->radio_count && r < ZMESH_MAX_RADIOS; ++r) {
				const uint8_t *rb = nd->radios[r].bssid;
				bool dup = false;
				if (!nd->radios[r].present || zmesh_mac_is_zero(rb))
					continue;
				for (si = 0U; si < sent_cnt; ++si) {
					if (memcmp(sent_bssid[si], rb, 6U) == 0) {
						dup = true;
						break;
					}
				}
				if (dup)
					continue;
				txlen = 0U;
				if (zmesh_1905_build_client_assoc_ctrl(st->tx_frag_buf,
								       sizeof(st->tx_frag_buf),
								       &txlen, host_next_mid(st),
								       rb, do_block, validity_sec,
								       sta_mac) == ZMESH_OK &&
				    zmeshd_net_send_l2(&st->net, nd->al_mac, ZMESH_ETH_P_1905,
						       st->tx_frag_buf, txlen) == ZMESH_OK) {
					memcpy(sent_bssid[sent_cnt++], rb, 6U);
				}
			}
			return (sent_cnt > 0U) ? ZMESH_OK : ZMESH_ERR_NOENT;
		}
	}

	return ZMESH_ERR_UNSUPPORTED;
}

/*
 * Radio settings for a zmesh-agent that takes them with its M2: keep them and
 * have the node fetch them, now or when it is back. With "replace" the keys
 * given are all settings of the band, else the others stay as they were.
 */
ZMESH_NOINLINE
static const char *node_store_radio_cfg(struct zmeshd_state *st, size_t idx,
					const struct zmesh_action_ir *act, bool replace)
{
	const uint8_t *al = st->nodes[idx].al_mac;
	const struct zmesh_radio_cfg_ir *old;
	struct zmesh_radio_cfg_ir rc, m;
	const char *err;
	zmesh_err_t e;
	uint8_t i;

	if (!node_may_get_profile(st, &st->nodes[idx]))
		return "node is not admitted";
	err = radio_keys_to_cfg(act, &rc);
	if (err[0])
		return err;
	old = rcfg_band(rcfg_find(st->node_rcfg, st->node_rcfg_count, al),
			act->band, act->subband);
	if (!replace && old) {
		m = *old;
		m.set &= (uint8_t)~act->set;
		/* Both say how strong it sends */
		if ((act->set & (ZMESH_SET_TXPOWER | ZMESH_SET_POWER_LEVEL)) != 0U)
			m.set &= (uint8_t)~(ZMESH_SET_TXPOWER | ZMESH_SET_POWER_LEVEL);
		if ((m.set & ZMESH_SET_CHANNEL) != 0U)
			rc.channel = m.channel;
		if ((m.set & ZMESH_SET_HTMODE) != 0U)
			memcpy(rc.htmode, m.htmode, sizeof(rc.htmode));
		if ((m.set & ZMESH_SET_TXPOWER) != 0U)
			rc.txpower_dbm = m.txpower_dbm;
		if ((m.set & ZMESH_SET_POWER_LEVEL) != 0U)
			rc.power_level = m.power_level;
		if ((m.set & ZMESH_SET_DISABLED) != 0U)
			rc.disabled = m.disabled;
		rc.set |= m.set;
	}
	for (i = 0U; i < st->nodes[idx].radio_count && i < ZMESH_MAX_RADIOS; ++i) {
		const struct zmesh_radio_ir *rd = &st->nodes[idx].radios[i];

		if (rd->band != rc.band || rd->subband != rc.subband)
			continue;
		/* What is not set here only the node knows. Without its tables it holds them */
		e = zmesh_radio_cfg_check(rd, rc.set, (rc.set & ZMESH_SET_CHANNEL) != 0U ? rc.channel : 0U,
					  (rc.set & ZMESH_SET_HTMODE) != 0U ? rc.htmode : "");
		if (e != ZMESH_OK && e != ZMESH_ERR_NOT_READY)
			return err_to_str(e);
	}
	if (!rcfg_put(st->node_rcfg, &st->node_rcfg_count, al, &rc))
		return "too many settings";
	(void)renew_one_node(st, idx);
	return "";
}

ZMESH_NOINLINE
static void rpc_handle_node_action(struct zmeshd_state *st, const char *req,
				   char *resp, size_t resp_sz)
{
	char mac_s[24] = "", act[32] = "", emac[48], eact[64], eerr[64];
	const char *err_str = "";
	uint8_t mac[6];
	size_t i;
	bool found = false, ok = false, queued = false, online = false;

	if (!json_get_str(req, "al_mac", mac_s, sizeof(mac_s)) ||
	    !json_get_str(req, "action", act, sizeof(act)) ||
	    !zmesh_parse_mac(mac_s, mac)) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid al_mac or action\"}}\n");
		return;
	}
	for (i = 0U; i < st->node_count; ++i) {
		if (memcmp(st->nodes[i].al_mac, mac, 6U) == 0) {
			found = true;
			if (strcmp(act, "unbind") == 0) {
				struct zmesh_mod_host_api host;
				struct zmesh_action_ir uact;
				memset(&uact, 0, sizeof(uact));
				uact.kind = ZMESH_ACT_UNBIND;
				build_host_api(st, &host);
				(void)zmeshd_ir_exec_action(&st->ir, &host,
							    &st->nodes[i], &uact);
				wipe_node_cred(st, mac, st->nodes[i].mgmt_ip);
				mark_node_unbound(st, mac);
#ifndef ZMESH_NO_WSC
				enrolled_remove(st, mac);
#endif
				{
					const struct zmesh_radio_cfg_ir none[ZMESH_MAX_RADIO_CFG] = {
						{ .band = 0U }, { .band = 1U },
						{ .band = 1U, .subband = 1U }, { .band = 2U }
					};
					size_t b;

					for (b = 0U; b < ZMESH_MAX_RADIO_CFG; ++b)
						(void)rcfg_put(st->node_rcfg, &st->node_rcfg_count,
							       mac, &none[b]);
				}
				remove_node_at(st, i);
				/* Explicit user unbind clears boot hetero latch so 11r can recover immediately */
				st->boot_had_hetero = false;
				zmeshd_reconcile_ft_state(st, zmesh_mono_ms());
				ok = true;
			} else if (strcmp(act, "query") == 0) {
				send_topo_query_to(st, mac);
				ok = true;
			} else if (strcmp(act, "channel_pref_query") == 0 ||
				   strcmp(act, "set_radio") == 0 ||
				   strcmp(act, "map_policy") == 0 ||
				   strcmp(act, "assoc_ctrl") == 0) {
				zmesh_err_t rc = exec_1905_node_action(st, i, act, req);
				ok = (rc == ZMESH_OK);
				err_str = err_to_str(rc);
			} else {
				zmesh_action_kind_t kind = parse_action_kind(act);
				if (kind == ZMESH_ACT_NONE) {
					err_str = "unknown action";
				} else if (kind == ZMESH_ACT_WIRELESS_SYNC &&
					   !node_may_get_profile(st, &st->nodes[i])) {
					err_str = "node is not admitted";
				} else {
					const bool radio = kind == ZMESH_ACT_TXPOWER ||
							   kind == ZMESH_ACT_RADIO_CFG;
					const bool is_ext =
						strcmp(st->nodes[i].proto_id, "zmesh_ext") == 0;
					struct zmesh_action_ir act_ir;
					struct zmesh_mod_host_api host;
					char sbuf[32] = "";
					int iv = 0;
					bool bv = false;
					zmesh_err_t rc;

					memset(&act_ir, 0, sizeof(act_ir));
					online = st->nodes[i].online;
					(void)json_get_bool(req, "replace", &bv);
					if (radio) {
						err_str = parse_radio_keys(req, &act_ir);
						if (err_str[0])
							break;
						if (is_ext && (st->node_ext[i].caps &
							       ZMESH_EXT_CAP_RADIO_CFG) != 0U) {
							err_str = node_store_radio_cfg(st, i, &act_ir, bv);
							ok = queued = err_str[0] == '\0';
							break;
						}
						if (is_ext || bv) {
							err_str = "unsupported";
							break;
						}
					} else {
						act_ir.band = 1U;
						if (json_get_str(req, "band", sbuf, sizeof(sbuf)) &&
						    !parse_band_str(sbuf, &act_ir.band,
								    &act_ir.subband)) {
							err_str = "missing or unknown band";
							break;
						}
						if (json_get_int(req, "channel", &iv) &&
						    iv >= 0 && iv <= 255)
							act_ir.channel = (uint8_t)iv;
					}
					act_ir.kind = kind;
					if (!online && (radio || kind == ZMESH_ACT_REBOOT ||
							kind == ZMESH_ACT_KICK ||
							kind == ZMESH_ACT_STEER)) {
						err_str = "node offline";
						break;
					}
					if (json_get_str(req, "sta_mac", sbuf, sizeof(sbuf)))
						(void)zmesh_parse_mac(sbuf, act_ir.sta_mac);
					if (json_get_str(req, "src_bssid", sbuf, sizeof(sbuf)))
						(void)zmesh_parse_mac(sbuf, act_ir.src_bssid);
					if (json_get_str(req, "target_bssid", sbuf, sizeof(sbuf)) ||
					    json_get_str(req, "dst_bssid", sbuf, sizeof(sbuf)))
						(void)zmesh_parse_mac(sbuf, act_ir.target_bssid);
					if (json_get_int(req, "disassoc_timer", &iv) &&
					    iv >= 0 && iv <= 65535)
						act_ir.disassoc_timer = (uint16_t)iv;
					if (kind == ZMESH_ACT_STEER) {
						if (json_get_bool(req, "disassoc_imminent", &bv))
							act_ir.steer_flags = bv ?
								ZMESH_STEER_F_HARD : ZMESH_STEER_F_SOFT;
						else if (act_ir.steer_flags == 0U)
							act_ir.steer_flags = st->roam_cfg.roam_force ?
								ZMESH_STEER_F_HARD : ZMESH_STEER_F_SOFT;
						if (act_ir.channel == 0U)
							act_ir.channel = bssid_channel(st, act_ir.target_bssid);
					}

					build_host_api(st, &host);
					rc = zmeshd_ir_exec_action(&st->ir, &host,
								   &st->nodes[i], &act_ir);
					if (rc == ZMESH_ERR_UNSUPPORTED &&
					    kind == ZMESH_ACT_STEER && act_ir.channel == 0U)
						rc = ZMESH_ERR_INVAL;
					if (rc == ZMESH_ERR_UNSUPPORTED &&
					    kind == ZMESH_ACT_STEER) {
						struct zmesh_roam_req_ir rreq;
						uint8_t c, r;
						size_t ni;

						if (zmesh_mac_is_zero(act_ir.sta_mac) ||
						    zmesh_mac_is_zero(act_ir.target_bssid)) {
							rc = ZMESH_ERR_INVAL;
						} else {
							memset(&rreq, 0, sizeof(rreq));
							memcpy(rreq.sta_mac, act_ir.sta_mac, 6U);
							if (zmesh_mac_is_zero(act_ir.src_bssid)) {
								for (c = 0U; c < st->node_client_cnt[i] &&
									     c < ZMESH_MAX_REMOTE_CLIENTS; ++c) {
									if (memcmp(st->node_clients[i][c].info.mac,
										   act_ir.sta_mac, 6U) == 0 &&
									    zmesh_is_verified_unicast_bssid(
										    st->node_clients[i][c].info.bssid)) {
										memcpy(act_ir.src_bssid,
										       st->node_clients[i][c].info.bssid, 6U);
										break;
									}
								}
							}
							resolve_verified_node_src_bssid(
								&st->nodes[i], act_ir.src_bssid,
								act_ir.band, rreq.src_bssid);
							memcpy(rreq.dst_bssid, act_ir.target_bssid, 6U);
							rreq.dst_channel = act_ir.channel;
							for (r = 0U; r < ZMESHD_LOCAL_MAX_VAPS; ++r) {
								if (st->local_hapd.radios[r].present &&
								    memcmp(st->local_hapd.radios[r].bssid,
									   rreq.dst_bssid, 6U) == 0 &&
								    st->local_hapd.radios[r].channel > 0U) {
									rreq.dst_op_class = zmesh_calc_global_opclass(
										st->local_hapd.radios[r].band,
										rreq.dst_channel,
										st->local_hapd.radios[r].bw_mhz);
									break;
								}
							}
							for (ni = 0U; rreq.dst_op_class == 0U && ni < st->node_count; ++ni) {
								for (r = 0U; r < st->nodes[ni].radio_count &&
									     r < ZMESH_MAX_RADIOS; ++r) {
									if (st->nodes[ni].radios[r].present &&
									    memcmp(st->nodes[ni].radios[r].bssid,
										   rreq.dst_bssid, 6U) == 0 &&
									    st->nodes[ni].radios[r].channel > 0U) {
										rreq.dst_op_class = zmesh_calc_global_opclass(
											st->nodes[ni].radios[r].band,
											rreq.dst_channel,
											st->nodes[ni].radios[r].bw_mhz);
										break;
									}
								}
							}
							rreq.disassoc_timer = act_ir.disassoc_timer;
							rreq.steer_flags = act_ir.steer_flags;
							if (zmeshd_ir_lower_roam(&st->ir, &st->nodes[i],
										 &rreq, &st->rpc_tx) == ZMESH_OK) {
								rc = zmeshd_net_send_l2(&st->net, st->rpc_tx.dst_mac,
											st->rpc_tx.ethertype,
											st->rpc_tx.buf, st->rpc_tx.len);
							}
						}
					} else if (rc == ZMESH_ERR_UNSUPPORTED &&
						   node_is_1905_easymesh(&st->nodes[i])) {
						rc = exec_1905_node_action(st, i, act, req);
					}
					ok = (rc == ZMESH_OK);
					err_str = err_to_str(rc);
				}
			}
			break;
		}
	}
	if (!found)
		err_str = "node not found";
	zmesh_json_escape(emac, sizeof(emac), mac_s);
	zmesh_json_escape(eact, sizeof(eact), act);
	zmesh_json_escape(eerr, sizeof(eerr), err_str);
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":%s,\"al_mac\":\"%s\","
		       "\"action\":\"%s\",\"error\":\"%s\"%s}}\n",
		       ok ? "true" : "false", emac, eact, eerr,
		       !queued ? "" : online ? ",\"queued\":true,\"online\":true" :
		       ",\"queued\":true,\"online\":false");
}

static bool dbg_frame_matches_filter(const struct zmeshd_state *st,
				     const struct zmesh_dbg_frame *f,
				     const uint8_t filter_mac[6])
{
	int nidx;

	if (memcmp(f->src_mac, filter_mac, 6U) == 0)
		return true;
	nidx = find_node_idx(st, filter_mac);
	if (nidx >= 0 && node_matches_mac_exact(st, (size_t)nidx, NULL, f->src_mac))
		return true;
	return false;
}

ZMESH_NOINLINE
static size_t format_dbg_frames_json(const struct zmeshd_state *st,
				     const uint8_t *opt_filter_mac,
				     char *out, size_t out_sz)
{
	static const char hex_lut[] = "0123456789abcdef";
	size_t pos = 0U;
	uint32_t cnt, k, start, emitted = 0U;
	int n;

	if (!st || !out || out_sz < 32U)
		return 0U;
	cnt = st->dbg_frame_count;
	if (cnt > ZMESH_DBG_FRAMES_MAX)
		cnt = ZMESH_DBG_FRAMES_MAX;
	start = (st->dbg_frame_head + ZMESH_DBG_FRAMES_MAX - cnt) % ZMESH_DBG_FRAMES_MAX;

	for (k = 0U; k < cnt; ++k) {
		const struct zmesh_dbg_frame *f =
			&st->dbg_frames[(start + k) % ZMESH_DBG_FRAMES_MAX];
		if (!opt_filter_mac || dbg_frame_matches_filter(st, f, opt_filter_mac))
			emitted++;
	}

	n = snprintf(out, out_sz, "{\"count\":%u,\"frames\":[", (unsigned)emitted);
	if (n < 0 || (size_t)n >= out_sz - 4U)
		return 0U;
	pos = (size_t)n;

	{
		bool first = true;
		for (k = 0U; k < cnt; ++k) {
			const struct zmesh_dbg_frame *f =
				&st->dbg_frames[(start + k) % ZMESH_DBG_FRAMES_MAX];
			char smac[18], esum[160], hex[ZMESH_DBG_FRAME_CAP * 2U + 1U];
			uint16_t b, clen;

			if (opt_filter_mac && !dbg_frame_matches_filter(st, f, opt_filter_mac))
				continue;
			zmesh_format_mac(f->src_mac, smac);
			zmesh_json_escape(esum, sizeof(esum), f->summary);
			clen = f->cap_len;
			if (clen > ZMESH_DBG_FRAME_CAP)
				clen = ZMESH_DBG_FRAME_CAP;
			for (b = 0U; b < clen; ++b) {
				hex[b * 2U]      = hex_lut[(f->bytes[b] >> 4) & 0x0FU];
				hex[b * 2U + 1U] = hex_lut[f->bytes[b] & 0x0FU];
			}
			hex[clen * 2U] = '\0';
			n = snprintf(out + pos, out_sz - pos,
				     "%s{\"ts_ms\":%llu,\"src_mac\":\"%s\","
				     "\"msg_type\":\"0x%04x\",\"len\":%u,"
				     "\"hex\":\"%s\",\"summary\":\"%s\"}",
				     first ? "" : ",",
				     (unsigned long long)f->ts_ms, smac,
				     (unsigned)f->msg_type, (unsigned)f->raw_len,
				     hex, esum);
			if (n < 0 || (size_t)n >= out_sz - pos - 4U)
				break;
			pos += (size_t)n;
			first = false;
		}
	}
	if (pos + 3U <= out_sz) {
		memcpy(out + pos, "]}", 3U);
		pos += 2U;
	}
	return pos;
}

ZMESH_NOINLINE
static void rpc_handle_debug_frames(struct zmeshd_state *st, const char *req,
				    char *resp, size_t resp_sz)
{
	char mac_s[24] = "";
	uint8_t filter_mac[6];
	const uint8_t *opt_filter = NULL;
	size_t bsz = ZMESH_IPC_MAX_RESP - 64U;
	char *body;

	if (req && json_get_str(req, "al_mac", mac_s, sizeof(mac_s)) && mac_s[0]) {
		if (!zmesh_parse_mac(mac_s, filter_mac) || zmesh_mac_is_zero(filter_mac)) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid al_mac\"}}\n");
			return;
		}
		opt_filter = filter_mac;
	}
	body = (char *)malloc(bsz);
	if (!body) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"oom\"}}\n");
		return;
	}
	(void)format_dbg_frames_json(st, opt_filter, body, bsz);
	(void)snprintf(resp, resp_sz, "{\"jsonrpc\":\"2.0\",\"result\":%s}\n", body);
	free(body);
}

ZMESH_NOINLINE
static void rpc_handle_inject_frame(struct zmeshd_state *st, const char *req,
				    char *resp, size_t resp_sz)
{
	char src_s[24] = "", et_s[16] = "", esum[192];
	uint8_t src[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint16_t ethertype = ZMESH_ETH_P_1905;
	int et_iv = 0;
	size_t rlen;
	zmesh_err_t rc;

	if (!json_get_str(req, "hex", st->rpc_hex_buf, sizeof(st->rpc_hex_buf))) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"missing hex\"}}\n");
		return;
	}
	if (json_get_str(req, "src_mac", src_s, sizeof(src_s)))
		(void)zmesh_parse_mac(src_s, src);
	if (json_get_str(req, "ethertype", et_s, sizeof(et_s)) && et_s[0]) {
		unsigned long v = strtoul(et_s, NULL, 0);
		if (v > 0UL && v <= 65535UL)
			ethertype = (uint16_t)v;
	} else if (json_get_int(req, "ethertype", &et_iv) && et_iv > 0 && et_iv <= 65535) {
		ethertype = (uint16_t)et_iv;
	}
	rlen = decode_hex(st->rpc_hex_buf, st->rx_pkt_buf, 1536U);
	if (rlen < ZMESH_1905_HDR_LEN) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid frame hex\"}}\n");
		return;
	}
	memset(&st->rx_ev, 0, sizeof(st->rx_ev));
	rc = process_rx_cmdu(st, src, st->net.local_mac, ethertype,
			     st->rx_pkt_buf, rlen, NULL);
	zmesh_json_escape(esum, sizeof(esum), st->rx_ev.summary);
	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":%s,\"proto\":\"%s\",\"summary\":\"%s\"}}\n",
		       (rc == ZMESH_OK) ? "true" : "false", st->rx_ev.source_proto, esum);
}

ZMESH_NOINLINE
static void handle_rpc(struct zmeshd_state *st, const char *req, char *resp, size_t resp_sz)
{
	char method[64] = "";

	st->rpc_count++;
	if (!json_get_str(req, "method", method, sizeof(method))) {
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"missing method\"}}\n");
		return;
	}

	if (strcmp(method, "zmesh.status") == 0 || strcmp(method, "zmesh.dashboard") == 0) {
		rpc_handle_status(st, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.reload") == 0) {
		rpc_handle_reload(st, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.modules.list") == 0) {
		size_t bsz = ZMESH_IPC_MAX_RESP - 64U;
		char *body = (char *)malloc(bsz);
		if (!body) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"oom\"}}\n");
			return;
		}
		(void)zmeshd_ir_dump_json(&st->ir, body, bsz);
		(void)snprintf(resp, resp_sz, "{\"jsonrpc\":\"2.0\",\"result\":%s}\n", body);
		free(body);
		return;
	}
	if (strcmp(method, "zmesh.modules.reload") == 0) {
		int loaded_mods = zmeshd_ir_scan_module_dir(&st->ir, st->mod_dir);
		int loaded_profs = zmeshd_ir_scan_profile_dir(&st->ir, st->profile_dir);
		(void)snprintf(resp, resp_sz,
			       "{\"jsonrpc\":\"2.0\",\"result\":{\"new_modules\":%d,\"new_profiles\":%d,"
			       "\"modules_total\":%zu,\"profiles_total\":%zu}}\n",
			       loaded_mods, loaded_profs, st->ir.module_count, st->ir.profile_count);
		return;
	}
	if (strcmp(method, "zmesh.nodes.list") == 0) {
		size_t bsz = ZMESH_IPC_MAX_RESP - 64U;
		char *body = (char *)malloc(bsz);
		if (!body) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"oom\"}}\n");
			return;
		}
		(void)format_nodes_json(st, body, bsz);
		(void)snprintf(resp, resp_sz, "{\"jsonrpc\":\"2.0\",\"result\":%s}\n", body);
		free(body);
		return;
	}
	if (strcmp(method, "zmesh.sync") == 0) {
		rpc_handle_sync(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.nodes.adopt") == 0) {
		rpc_handle_nodes_adopt(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.roam.trigger") == 0) {
		rpc_handle_roam_trigger(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.roam.status") == 0) {
		size_t bsz = ZMESH_IPC_MAX_RESP - 64U;
		char *body = (char *)malloc(bsz);
		if (!body) {
			(void)snprintf(resp, resp_sz,
				       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"oom\"}}\n");
			return;
		}
		format_roam_status_json(st, body, bsz);
		(void)snprintf(resp, resp_sz, "{\"jsonrpc\":\"2.0\",\"result\":%s}\n", body);
		free(body);
		return;
	}
	if (strcmp(method, "zmesh.pair") == 0) {
		rpc_handle_pair(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.node.action") == 0) {
		rpc_handle_node_action(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.debug.inject_frame") == 0) {
		rpc_handle_inject_frame(st, req, resp, resp_sz);
		return;
	}
	if (strcmp(method, "zmesh.debug.frames") == 0) {
		rpc_handle_debug_frames(st, req, resp, resp_sz);
		return;
	}

	(void)snprintf(resp, resp_sz,
		       "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"unknown method\"}}\n");
}

static int open_ipc_socket(const char *sock_path)
{
	int fd;
	struct sockaddr_un addr;
	size_t plen;

	ensure_parent_dir(sock_path);
	(void)unlink(sock_path);

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	plen = strlen(sock_path);
	if (plen >= sizeof(addr.sun_path)) {
		(void)close(fd);
		return -1;
	}
	memcpy(addr.sun_path, sock_path, plen + 1U);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
		(void)close(fd);
		return -1;
	}
	(void)chmod(sock_path, 0660);
	return fd;
}

static void write_all(int fd, const char *buf, size_t len)
{
	size_t off = 0U;

	while (off < len) {
		ssize_t w = send(fd, buf + off, len - off, 0);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (w == 0)
			break;
		off += (size_t)w;
	}
}

static void serve_client(struct zmeshd_state *st, int cfd)
{
	char *req = (char *)malloc(ZMESH_IPC_MAX_REQ);
	char *resp = (char *)malloc(ZMESH_IPC_MAX_RESP);
	ssize_t n;

	if (!req || !resp) {
		free(req);
		free(resp);
		return;
	}
	do {
		n = recv(cfd, req, ZMESH_IPC_MAX_REQ - 1U, 0);
	} while (n < 0 && errno == EINTR);
	if (n > 0) {
		req[n] = '\0';
		resp[0] = '\0';
		handle_rpc(st, req, resp, ZMESH_IPC_MAX_RESP);
		write_all(cfd, resp, strlen(resp));
	}
	free(req);
	free(resp);
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --sock <path>         Unix JSON-RPC socket (default %s)\n"
		"  --config <path>       JSON runtime config (default %s)\n"
		"  --mod-dir <dir>       Dynamic .so modules dir (default %s)\n"
		"  --profile-dir <dir>   JSON device profiles dir (default %s)\n"
		"  --hook-dir <dir>      Roam hooks dir (default %s)\n"
		"  --bridge <ifname>     LAN bridge interface (default br-lan)\n"
		"  --role <role>         controller | agent | auto\n"
		"  --ssid <ssid>         Cluster Wi-Fi SSID (default ZMesh)\n"
		"  --psk <passphrase>    Cluster Wi-Fi WPA2/WPA3 passphrase\n"
		"  --encryption <mode>   sae-mixed | psk2 | sae | none (default sae-mixed)\n"
		"  --ubus-user <user>    Default OpenWrt/QWRT ubus username (default root)\n"
		"  --ubus-pass <pass>    Default OpenWrt/QWRT ubus password\n"
		"  --udp-port <port>     Optional UDP fallback port (0=disabled, e.g. 19051)\n"
		"  --dump-modules        Print loaded modules & profiles JSON and exit\n",
		prog, ZMESH_DEFAULT_SOCK_PATH, ZMESH_DEFAULT_CONF_PATH,
		ZMESH_DEFAULT_MOD_DIR, ZMESH_DEFAULT_PROFILE_DIR, ZMESH_DEFAULT_HOOK_DIR);
}

static struct zmeshd_state *zmeshd_state_alloc(void)
{
	struct zmeshd_state *st = (struct zmeshd_state *)calloc(1U, sizeof(*st));

	if (!st)
		return NULL;
	zmeshd_ir_init(&st->ir);
	init_default_roam_cfg(&st->roam_cfg);
	(void)snprintf(st->sock_path, sizeof(st->sock_path), "%s", ZMESH_DEFAULT_SOCK_PATH);
	(void)snprintf(st->conf_path, sizeof(st->conf_path), "%s", ZMESH_DEFAULT_CONF_PATH);
	(void)snprintf(st->mod_dir, sizeof(st->mod_dir), "%s", ZMESH_DEFAULT_MOD_DIR);
	(void)snprintf(st->profile_dir, sizeof(st->profile_dir), "%s", ZMESH_DEFAULT_PROFILE_DIR);
	(void)snprintf(st->hook_dir, sizeof(st->hook_dir), "%s", ZMESH_DEFAULT_HOOK_DIR);
	(void)snprintf(st->bridge, sizeof(st->bridge), "br-lan");
	(void)snprintf(st->default_user, sizeof(st->default_user), "root");
	(void)snprintf(st->ft_block_reason, sizeof(st->ft_block_reason), "none");
	st->wps_gate = true;
	{
		const char *sdir = getenv("ZMESH_STATE_DIR");
		(void)snprintf(st->enroll_path, sizeof(st->enroll_path), "%s/enrolled",
			       (sdir && sdir[0]) ? sdir : "/etc/zmesh");
	}
	memset(st->node_ft_pushed, -1, sizeof(st->node_ft_pushed));
#ifndef ZMESHD_NO_MAIN
	(void)snprintf(st->ft_runtime_path, sizeof(st->ft_runtime_path),
		       "/var/run/zmesh/ft_runtime.json");
	(void)snprintf(st->cluster_state_path, sizeof(st->cluster_state_path),
		       "/etc/zmesh/roam_cluster_state.json");
	st->allow_local_wifi_exec = true;
#endif
	st->role = ZMESH_ROLE_CONTROLLER;
	st->boot_ms = zmesh_mono_ms();
	(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "ZMesh");
	st->intent.akm_mask = parse_encryption_akm("sae-mixed");
	st->intent.band_steering = true;
	st->intent.roam_11k = true;
	st->intent.roam_11v = true;
	st->intent.mdid = 0x5A4DU;
	st->fh.beacon_int_ms = 100U;
	st->fh.max_hop = 4U;

	zmeshd_datapath_init(&st->dp, st->bridge, st->roam_cfg.fast_roam_offload);
	st->dp.ignore_mac_cb = dp_should_ignore_mac;
	st->dp.ignore_mac_ctx = st;
	st->dp.on_port_roam_cb = dp_on_port_roam;
	st->dp.on_port_roam_ctx = st;
	zmeshd_local_hapd_init(&st->local_hapd, "/var/run/hostapd", "/var/run/zmesh");
	st->local_hapd.on_sta_ev = on_local_hapd_sta_ev;
	st->local_hapd.on_btm_resp = on_local_hapd_btm_resp;
	st->local_hapd.cb_ctx = st;
	zmeshd_roam_init(&st->roam);
	return st;
}

static void zmeshd_state_free(struct zmeshd_state *st)
{
	if (!st)
		return;
	reap_roam_hooks(st);
	zmeshd_local_hapd_close(&st->local_hapd);
	zmeshd_datapath_close(&st->dp);
	zmeshd_net_close(&st->net);
#ifndef ZMESH_NO_WSC
	zmesh_wsc_session_clear(&st->wsc_sess);
#endif
	zmesh_wipe_secret(st->default_pass, sizeof(st->default_pass));
	zmesh_wipe_secret(st->creds, sizeof(st->creds));
	zmeshd_ir_destroy(&st->ir);
	free(st);
}

#ifndef ZMESHD_NO_MAIN
int main(int argc, char **argv)
{
	struct zmeshd_state *st;
	int i, lfd;
	bool dump_only = false;
	uint16_t extra_ets[16];
	size_t extra_cnt;

	(void)setvbuf(stdout, NULL, _IOLBF, 0);
	st = zmeshd_state_alloc();
	if (!st)
		return 1;

	/* Pass 1: Locate --config early so explicit CLI flags override JSON defaults */
	for (i = 1; i + 1 < argc; ++i) {
		if (strcmp(argv[i], "--config") == 0)
			(void)snprintf(st->conf_path, sizeof(st->conf_path), "%s", argv[++i]);
	}
	(void)load_json_config(st, st->conf_path);
#ifndef ZMESH_NO_WSC
	enrolled_load(st);
#endif

	/* Pass 2: Apply CLI arguments */
	for (i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc)
			(void)snprintf(st->sock_path, sizeof(st->sock_path), "%s", argv[++i]);
		else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc)
			++i;
		else if (strcmp(argv[i], "--mod-dir") == 0 && i + 1 < argc)
			(void)snprintf(st->mod_dir, sizeof(st->mod_dir), "%s", argv[++i]);
		else if (strcmp(argv[i], "--profile-dir") == 0 && i + 1 < argc)
			(void)snprintf(st->profile_dir, sizeof(st->profile_dir), "%s", argv[++i]);
		else if (strcmp(argv[i], "--hook-dir") == 0 && i + 1 < argc)
			(void)snprintf(st->hook_dir, sizeof(st->hook_dir), "%s", argv[++i]);
		else if (strcmp(argv[i], "--bridge") == 0 && i + 1 < argc)
			(void)snprintf(st->bridge, sizeof(st->bridge), "%s", argv[++i]);
		else if (strcmp(argv[i], "--ssid") == 0 && i + 1 < argc)
			(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "%s", argv[++i]);
		else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) {
			(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "%s", argv[++i]);
			st->cli_psk_set = true;
		} else if (strcmp(argv[i], "--encryption") == 0 && i + 1 < argc)
			st->intent.akm_mask = parse_encryption_akm(argv[++i]);
		else if (strcmp(argv[i], "--ubus-user") == 0 && i + 1 < argc)
			(void)snprintf(st->default_user, sizeof(st->default_user), "%s", argv[++i]);
		else if (strcmp(argv[i], "--ubus-pass") == 0 && i + 1 < argc) {
			(void)snprintf(st->default_pass, sizeof(st->default_pass), "%s", argv[++i]);
			st->cli_ubus_pass_set = true;
		} else if (strcmp(argv[i], "--udp-port") == 0 && i + 1 < argc)
			st->udp_port = (uint16_t)atoi(argv[++i]);
		else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
			const char *r = argv[++i];
			if (strcmp(r, "agent") == 0)
				st->role = ZMESH_ROLE_AGENT;
			else if (strcmp(r, "auto") == 0)
				st->role = ZMESH_ROLE_AUTO;
			else
				st->role = ZMESH_ROLE_CONTROLLER;
		} else if (strcmp(argv[i], "--dump-modules") == 0)
			dump_only = true;
		else {
			print_usage(argv[0]);
			zmeshd_state_free(st);
			return 2;
		}
	}

	zmeshd_ir_register_builtins(&st->ir);
	(void)zmeshd_ir_scan_module_dir(&st->ir, st->mod_dir);
	(void)zmeshd_ir_scan_profile_dir(&st->ir, st->profile_dir);

	if (dump_only) {
		char *buf = (char *)malloc(32768U);
		if (buf) {
			(void)zmeshd_ir_dump_json(&st->ir, buf, 32768U);
			printf("%s\n", buf);
			free(buf);
		}
		zmeshd_state_free(st);
		return 0;
	}

	zmeshd_load_cluster_ft_state(st);
	zmeshd_reconcile_ft_state(st, st->boot_ms);
	(void)snprintf(st->dp.bridge, sizeof(st->dp.bridge), "%s", st->bridge);
	extra_cnt = zmeshd_ir_collect_ethertypes(&st->ir, extra_ets, 16U);
	zmeshd_net_init(&st->net, st->bridge, st->udp_port);
	(void)zmeshd_net_open(&st->net, extra_ets, extra_cnt);
	(void)zmeshd_datapath_open(&st->dp, &st->net);

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, SIG_IGN);

	lfd = open_ipc_socket(st->sock_path);
	if (lfd < 0) {
		fprintf(stderr, "zmeshd: failed to bind %s: %s\n", st->sock_path, strerror(errno));
		zmeshd_state_free(st);
		return 1;
	}

	if (st->role != ZMESH_ROLE_AGENT &&
	    (st->intent.passphrase[0] != '\0' || strcmp(st->intent.ssid, "ZMesh") != 0))
		(void)broadcast_autocfg_renew(st);
#ifndef ZMESH_NO_WSC
	renew_profile_loaded(st);
#endif
	{
		char tp_flag[180];
		(void)snprintf(tp_flag, sizeof(tp_flag), "%.165s.trusted_only", st->conf_path);
		(void)unlink(tp_flag);
	}

	while (!g_stop) {
		struct pollfd pfds[4U + ZMESHD_LOCAL_MAX_VAPS];
		int hapd_fds[ZMESHD_LOCAL_MAX_VAPS];
		size_t hapd_fd_cnt = 0U, hi;
		nfds_t nfds = 0U, hapd_pfd_base = 0U;
		int idx_ipc = -1, idx_l2 = -1, idx_udp = -1, idx_nl = -1;
		uint64_t now;

		if (g_reload) {
			char tp_flag[180];
			bool cfg_changed = false;
			g_reload = 0;
			(void)snprintf(tp_flag, sizeof(tp_flag), "%.165s.trusted_only", st->conf_path);
			if (unlink(tp_flag) == 0) {
				(void)load_json_trusted_ports_only(st, st->conf_path);
			} else if (load_json_config_ex(st, st->conf_path, &cfg_changed) &&
				   cfg_changed) {
#ifndef ZMESH_NO_WSC
				enrolled_load(st);
				renew_profile_loaded(st);
#endif
				zmeshd_reconcile_ft_state(st, zmesh_mono_ms());
			}
		}

		idx_ipc = (int)nfds;
		pfds[nfds].fd = lfd;
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		nfds++;

		if (st->net.l2_active && st->net.l2_fd >= 0) {
			idx_l2 = (int)nfds;
			pfds[nfds].fd = st->net.l2_fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (st->net.udp_active && st->net.udp_fd >= 0) {
			idx_udp = (int)nfds;
			pfds[nfds].fd = st->net.udp_fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (st->dp.nl_ev_fd >= 0) {
			idx_nl = (int)nfds;
			pfds[nfds].fd = st->dp.nl_ev_fd;
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		hapd_pfd_base = nfds;
		hapd_fd_cnt = zmeshd_local_hapd_fill_pfds(&st->local_hapd, hapd_fds,
							  ZMESHD_LOCAL_MAX_VAPS);
		for (hi = 0U; hi < hapd_fd_cnt; ++hi) {
			pfds[nfds].fd = hapd_fds[hi];
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}

		if (poll(pfds, nfds, 500) > 0) {
			now = zmesh_mono_ms();
			if (idx_nl >= 0 && (pfds[idx_nl].revents & POLLIN))
				zmeshd_datapath_pump_netlink(&st->dp, &st->net, now);
			for (hi = 0U; hi < hapd_fd_cnt; ++hi) {
				if (pfds[hapd_pfd_base + hi].revents &
				    (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
					zmeshd_local_hapd_pump_events(&st->local_hapd);
					break;
				}
			}

			if (idx_ipc >= 0 && (pfds[idx_ipc].revents & POLLIN)) {
				int cfd = accept(lfd, NULL, NULL);
				if (cfd >= 0) {
					serve_client(st, cfd);
					(void)close(cfd);
				}
			}
			if (idx_l2 >= 0 && (pfds[idx_l2].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
				if (pfds[idx_l2].revents & POLLIN) {
					uint8_t src[6], dst[6];
					uint16_t et = 0U;
					ssize_t rlen = zmeshd_net_recv_l2(&st->net, src, dst, &et,
									  st->rx_pkt_buf, 1536U);
					if (rlen > 0 && !is_local_host_mac(st, src))
						(void)process_rx_cmdu(st, src, dst, et,
								      st->rx_pkt_buf, (size_t)rlen, NULL);
				}
				if (pfds[idx_l2].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					int serr = 0;
					socklen_t slen = sizeof(serr);
					(void)getsockopt(st->net.l2_fd, SOL_SOCKET, SO_ERROR, &serr, &slen);
					if (pfds[idx_l2].revents & (POLLHUP | POLLNVAL) ||
					    serr == ENETDOWN || serr == ENXIO || serr == ENODEV) {
						zmeshd_net_close(&st->net);
						zmeshd_net_init(&st->net, st->bridge, st->udp_port);
						(void)zmeshd_net_open(&st->net, extra_ets, extra_cnt);
						zmeshd_datapath_sync_bridge_ports(&st->dp, &st->net);
					}
					(void)poll(NULL, 0, 100);
				}
			}
			if (idx_udp >= 0 && (pfds[idx_udp].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
				if (pfds[idx_udp].revents & POLLIN) {
					uint8_t src_al[6];
					ssize_t clen = zmeshd_net_recv_udp(&st->net, src_al,
									   st->rx_pkt_buf, 1536U);
					if (clen > 0 && !is_local_host_mac(st, src_al))
						(void)process_rx_cmdu(st, src_al, st->net.local_mac,
								      ZMESH_ETH_P_1905,
								      st->rx_pkt_buf, (size_t)clen, NULL);
				}
				if (pfds[idx_udp].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					int serr = 0;
					socklen_t slen = sizeof(serr);
					(void)getsockopt(st->net.udp_fd, SOL_SOCKET, SO_ERROR, &serr, &slen);
					(void)poll(NULL, 0, 100);
				}
			}
		}

		reap_roam_hooks(st);
		now = zmesh_mono_ms();
		{
			uint64_t hapd_iv = zmeshd_roam_calc_node_poll_ms(
				&st->roam, ZMESH_MAX_NODES, st->net.local_mac,
				st->roam_cfg.roam_rssi_2g, st->roam_cfg.roam_rssi_5g);
			if (hapd_iv <= ZMESH_ROAM_POLL_FAST_MS)
				hapd_iv = 1000ULL;
			else if (hapd_iv > 2000ULL)
				hapd_iv = 2000ULL;
			if (st->last_hapd_poll_ms == 0ULL || now - st->last_hapd_poll_ms >= hapd_iv) {
				uint8_t lc;
				zmeshd_local_hapd_poll(&st->local_hapd, now);
				for (lc = 0U; lc < st->local_hapd.client_count; ++lc) {
					(void)zmeshd_roam_observe_sta(
						&st->roam, st->net.local_mac, 0,
						&st->local_hapd.clients[lc],
						st->roam_cfg.roam_rssi_2g,
						st->roam_cfg.roam_rssi_5g, now);
				}
				{
					size_t ni;
					for (ni = 0U; ni < st->node_count; ++ni)
						reconcile_node_backhaul(st, (int)ni, NULL);
				}
				st->last_hapd_poll_ms = now;
			}
		}
		if (now - st->last_tick_ms >= ZMESH_TICK_INTERVAL_MS) {
			struct zmesh_mod_host_api host;
			size_t ni;
			build_host_api(st, &host);
			zmeshd_ir_dispatch_tick(&st->ir, &host, st->nodes, st->node_count);
			zmeshd_reconcile_ft_state(st, now);
			zmeshd_reconcile_11k_neighbors(st, now, false);
			if (st->net.l2_active && zmesh_role_is_controller(st->role)) {
				for (ni = 0U; ni < st->node_count; ++ni) {
					struct zmesh_node_ir *nd = &st->nodes[ni];
					struct zmesh_node_tel_sched *sc = &st->roam.node_sched[ni];
					uint64_t poll_iv;
					size_t ql = 0U;
					if (!nd->online)
						continue;
					if (strcmp(nd->proto_id, "easymesh") != 0 &&
					    strcmp(nd->proto_id, "zte_oem") != 0 &&
					    strcmp(nd->proto_id, "zmesh_ext") != 0)
						continue;
					{
						bool need_radio_q = (nd->radio_count == 0U);
						uint8_t ri;
						for (ri = 0U; !need_radio_q && ri < nd->radio_count &&
							      ri < ZMESH_MAX_RADIOS; ++ri) {
							if (nd->radios[ri].channel == 0U ||
							    nd->radios[ri].bw_mhz == 0U ||
							    nd->radios[ri].txpower == 0)
								need_radio_q = true;
						}
						if (need_radio_q && st->node_cap_retries[ni] < 5U &&
						    (st->node_cap_query_ms[ni] == 0ULL ||
						     now - st->node_cap_query_ms[ni] >= 60000ULL)) {
							send_radio_queries_to(st, nd->al_mac);
							st->node_cap_query_ms[ni] = now;
							st->node_cap_retries[ni]++;
						}
					}
					{
						bool has_ruid = false;	/* the request has no others */
						uint8_t rk;
						for (rk = 0U; rk < nd->radio_count && rk < ZMESH_MAX_RADIOS; ++rk)
							has_ruid = has_ruid || !zmesh_mac_is_zero(nd->radios[rk].ruid);
						if (!sc->policy_pushed && has_ruid) {
							struct zmesh_map_policy_cfg pcfg;
							memset(&pcfg, 0, sizeof(pcfg));
							pcfg.rpt_interval_sec = 10U;
							pcfg.rssi_thr_2g_dbm  = st->roam_cfg.roam_rssi_2g;
							pcfg.rssi_thr_5g_dbm  = st->roam_cfg.roam_rssi_5g;
							pcfg.rcpi_hyst_db     = (uint8_t)st->roam_cfg.roam_hysteresis;
							pcfg.chan_util_thresh = 80U;
							pcfg.steer_policy     = 0U;
							if (zmesh_1905_build_map_policy_cfg(
									st->tx_frag_buf, sizeof(st->tx_frag_buf),
									&ql, host_next_mid(st),
									nd->radios, nd->radio_count,
									&pcfg) == ZMESH_OK) {
								sc->policy_pushed =
									zmeshd_net_send_l2(&st->net, nd->al_mac,
											   ZMESH_ETH_P_1905,
											   st->tx_frag_buf, ql) ==
									ZMESH_OK;
								sc->last_policy_ms = now;
								st->roam.telemetry_queries_sent++;
							}
						}
					}
					poll_iv = zmeshd_roam_calc_node_poll_ms(
						&st->roam, ni, nd->al_mac,
						st->roam_cfg.roam_rssi_2g, st->roam_cfg.roam_rssi_5g);
					if (sc->last_poll_ms == 0ULL || now - sc->last_poll_ms >= poll_iv) {
						uint8_t ci;
						if (nd->radio_count > 0U &&
						    zmesh_1905_build_ap_metrics_query(
								st->tx_frag_buf, sizeof(st->tx_frag_buf),
								&ql, host_next_mid(st),
								nd->radios, nd->radio_count) == ZMESH_OK) {
							(void)zmeshd_net_send_l2(&st->net, nd->al_mac,
										 ZMESH_ETH_P_1905,
										 st->tx_frag_buf, ql);
							st->roam.telemetry_queries_sent++;
						}
						for (ci = 0U; ci < st->node_client_cnt[ni]; ++ci) {
							const struct zmesh_client_ir *cl =
								&st->node_clients[ni][ci].info;
							if (strcmp(cl->conn_type, "wired") == 0)
								continue;
							if (zmesh_1905_build_assoc_sta_metrics_query(
									st->tx_frag_buf,
									sizeof(st->tx_frag_buf),
									&ql, host_next_mid(st),
									cl->mac) == ZMESH_OK) {
								(void)zmeshd_net_send_l2(&st->net,
											 nd->al_mac,
											 ZMESH_ETH_P_1905,
											 st->tx_frag_buf,
											 ql);
								st->roam.telemetry_queries_sent++;
							}
						}
						sc->last_poll_ms = now;
					}
				}
			}
#ifndef ZMESH_NO_WSC
			renew_tick(st, now);
#endif
			zmeshd_run_roam_arbitrator_tick(st, now);
			st->last_tick_ms = now;
		}
		if (st->net.l2_active && now - st->last_beacon_ms >= ZMESH_BEACON_INTERVAL_MS) {
			send_periodic_discovery(st);
			st->last_beacon_ms = now;
		}
		if (st->net.l2_active && zmesh_role_is_controller(st->role) &&
		    now - st->last_topo_query_ms >= ZMESH_TOPO_QUERY_INTERVAL_MS) {
			size_t ni;
			for (ni = 0U; ni < st->node_count; ++ni) {
				if (st->nodes[ni].online &&
				    strcmp(st->nodes[ni].proto_id, "tplink_tpds") != 0)
					send_topo_query_to(st, st->nodes[ni].al_mac);
			}
			st->last_topo_query_ms = now;
		}
		age_nodes(st, now);
	}

	(void)close(lfd);
	(void)unlink(st->sock_path);
	zmeshd_state_free(st);
	return 0;
}
#else
__attribute__((unused))
static void zmeshd_no_main_keep_refs(void)
{
	(void)on_signal;
	(void)age_nodes;
	(void)open_ipc_socket;
	(void)serve_client;
	(void)print_usage;
	(void)zmeshd_load_cluster_ft_state;
	(void)zmeshd_reconcile_11k_neighbors;
	(void)zmeshd_run_roam_arbitrator_tick;
#ifndef ZMESH_NO_WSC
	(void)renew_tick;
#endif
}
#endif /* !ZMESHD_NO_MAIN */
