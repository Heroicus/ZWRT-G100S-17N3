/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zmesh_roam_m5.c — Milestone M5 Deduction & Counter-Proof Verification Suite
 *
 * Verifies:
 *  - M5-R1: Zero wire key bytes in 0x893A SubType 0x0B (4B) & 100% C11 <-> ucode
 *           kh_key equivalence across 3 test vectors (incl. UTF-8 Chinese SSID & >64B key)
 *  - M5-R2: OpenWrt 25.12 ap.uc/hostapd.sh FT-SAE contract on real sync-local-wifi.uc
 *           (ft_psk_generate_local='0', ft_over_ds='0', comma-separated r0kh/r1kh with
 *           0 spaces, pure psk2 ft_psk_generate_local='1', and effective_11r->0 cleanup)
 *  - M5-R3: roam_11r='auto' hetero zte_oem immediate downgrade, transient offline
 *           zero-oscillation, unbind recovery, closed-source mtwifi psk2 vs sae-mixed,
 *           and 60s boot convergence grace period
 *  - M5-R4 & M5-T3: luci.zmesh roam_11r='auto' round-trip preservation + get_roam_status
 *           & zmesh.roam.status IPC observability
 */
#include <assert.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zmesh_1905.h"
#include "../src/daemon/zmeshd_net.h"

struct m5_cap_pkt {
	uint8_t  dst[6];
	uint16_t ethertype;
	uint8_t  buf[1600];
	size_t   len;
};

static struct m5_cap_pkt g_pkts[32];
static size_t g_pkt_cnt = 0U;

static zmesh_err_t mock_m5_send_l2(struct zmeshd_net *net, const uint8_t dst_mac[6],
				   uint16_t ethertype, const uint8_t *payload, size_t len)
{
	(void)net;
	if (dst_mac && payload && len <= sizeof(g_pkts[0].buf) && g_pkt_cnt < 32U) {
		struct m5_cap_pkt *p = &g_pkts[g_pkt_cnt++];
		memcpy(p->dst, dst_mac, 6U);
		p->ethertype = ethertype;
		memcpy(p->buf, payload, len);
		p->len = len;
	}
	return ZMESH_OK;
}

#define zmeshd_net_send_l2 mock_m5_send_l2
#define ZMESHD_NO_MAIN 1
#include "../src/daemon/zmeshd_main.c"
#undef zmeshd_net_send_l2

static bool find_host_ucode(char *out, size_t cap)
{
	static const char *const pats[3] = {
		"../../../../staging_dir/host*/bin/ucode",
		"../../../staging_dir/host*/bin/ucode",
		"/Volumes/Repositories/zte/sr1010-build/immortalwrt-dev/staging_dir/host*/bin/ucode"
	};
	size_t i;

	for (i = 0U; i < 3U; ++i) {
		glob_t g;
		if (glob(pats[i], 0, NULL, &g) == 0 && g.gl_pathc > 0U) {
			(void)snprintf(out, cap, "%s", g.gl_pathv[0]);
			globfree(&g);
			return true;
		}
		globfree(&g);
	}
	return false;
}

static bool buf_contains_bytes(const uint8_t *hay, size_t hay_len,
			       const void *needle, size_t nlen)
{
	size_t i;

	if (!hay || !needle || nlen == 0U || hay_len < nlen)
		return false;
	for (i = 0U; i + nlen <= hay_len; ++i) {
		if (memcmp(hay + i, needle, nlen) == 0)
			return true;
	}
	return false;
}

/* M5-R1: Zero wire secret leakage + C11 <-> ucode 3-vector kh_key equivalence */
static void test_m5_r1_zero_wire_key_and_vectors(const char *ucode_bin)
{
	static const struct {
		const char *pass;
		uint16_t    mdid;
		const char *mdid_str;
		const char *ssid;
	} vecs[3] = {
		{ "ZMesh#Pass2026!", 0x5A4DU, "5A4D", "ZMesh-Home" },
		{ "中兴全屋漫游密码888", 0xA1B2U, "a1b2", "智联漫游_5G" },
		{ "VeryLongPassphraseExceedingSixtyFourBytesBlockBoundaryForHmacSha256KeyHashTest!2026",
		  0x0000U, "0000", "ZMesh_FTTR_Pro" }
	};
	char stub_dir[160] = "/tmp/zmesh-m5-r1-stubs";
	char stub_uci[200];
	FILE *fp;
	size_t i;

	(void)mkdir(stub_dir, 0755);
	(void)snprintf(stub_uci, sizeof(stub_uci), "%s/uci.uc", stub_dir);
	fp = fopen(stub_uci, "wb");
	assert(fp != NULL);
	fputs("export function cursor() { return {}; };\n", fp);
	fclose(fp);

	for (i = 0U; i < 3U; ++i) {
		char c_hex[33] = "";
		char cmd[1024], u_hex[64] = "";
		FILE *pp;
		size_t ul;

		assert(zmesh_derive_ft_kh_key(vecs[i].pass, vecs[i].mdid, vecs[i].ssid, c_hex));
		assert(strlen(c_hex) == 32U);

		(void)snprintf(cmd, sizeof(cmd),
			       "'%s' -L '%s' files/sync-local-wifi.uc --derive-kh '%s' '%s' '%s'",
			       ucode_bin, stub_dir, vecs[i].pass, vecs[i].mdid_str, vecs[i].ssid);
		pp = popen(cmd, "r");
		assert(pp != NULL);
		assert(fgets(u_hex, (int)sizeof(u_hex), pp) != NULL);
		assert(pclose(pp) == 0);
		ul = strlen(u_hex);
		while (ul > 0U && (u_hex[ul - 1U] == '\n' || u_hex[ul - 1U] == '\r'))
			u_hex[--ul] = '\0';
		assert(strcmp(c_hex, u_hex) == 0);
	}

	/* Capture real 0x893A SubType 0x0B wire frame and scan every byte for secret leakage */
	{
		struct zmeshd_state *st = zmeshd_state_alloc();
		const uint8_t ctrl_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
		const uint8_t ext_al[6]   = { 0x02, 0x5A, 0x4D, 0x00, 0x01, 0x01 };
		struct zmesh_node_ir *nd;
		char kh_hex[33] = "";
		uint8_t kh_raw[16];
		struct zmesh_cmdu_hdr hdr;
		struct zmesh_tlv_index tlvs;
		const uint8_t *p_ft;
		size_t ft_len = 0U, b;
		struct zmesh_ext_ft_config_msg ft_parsed;

		assert(st != NULL);
		zmeshd_ir_register_builtins(&st->ir);
		memcpy(st->net.local_mac, ctrl_mac, 6U);
		st->net.l2_active = true;
		(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "ZMesh-Home");
		(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "ZMesh#Pass2026!");
		st->intent.akm_mask = ZMESH_AKM_PSK2_SAE;
		st->roam_cfg.roam_11r_mode = ZMESH_11R_AUTO;
		st->roam_cfg.mobility_domain = 0x5A4DU;

		assert(zmesh_derive_ft_kh_key(st->intent.passphrase, 0x5A4DU, st->intent.ssid, kh_hex));
		for (b = 0U; b < 16U; ++b) {
			unsigned v = 0U;
			(void)sscanf(kh_hex + b * 2U, "%02x", &v);
			kh_raw[b] = (uint8_t)v;
		}

		nd = host_find_or_add_node(st, ext_al, "zmesh_ext");
		assert(nd != NULL);
		nd->online = true;

		g_pkt_cnt = 0U;
		zmeshd_reconcile_ft_state(st, st->boot_ms + 1000ULL);
		assert(st->effective_11r == true);
		assert(g_pkt_cnt == 1U);
		assert(g_pkts[0].ethertype == ZMESH_ETH_P_1905);

		/* Strictly ZERO bytes of passphrase, ASCII kh_key, or raw binary kh_key on wire! */
		assert(!buf_contains_bytes(g_pkts[0].buf, g_pkts[0].len,
					   st->intent.passphrase, strlen(st->intent.passphrase)));
		assert(!buf_contains_bytes(g_pkts[0].buf, g_pkts[0].len, kh_hex, 32U));
		assert(!buf_contains_bytes(g_pkts[0].buf, g_pkts[0].len, kh_raw, 16U));
		assert(!buf_contains_bytes(g_pkts[0].buf, g_pkts[0].len,
					   st->intent.passphrase, 4U));

		assert(zmesh_cmdu_parse(g_pkts[0].buf, g_pkts[0].len, &hdr, &tlvs) == ZMESH_OK);
		assert(hdr.msg_type == ZMESH_CMDU_VENDOR_SPECIFIC);
		p_ft = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_FT_CONFIG, NULL, &ft_len);
		assert(p_ft != NULL && ft_len == 4U);
		assert(zmesh_ext_parse_ft_config(p_ft, ft_len, &ft_parsed) == ZMESH_OK);
		assert(ft_parsed.enable == true && ft_parsed.mdid == 0x5A4DU && ft_parsed.ft_flags == 0U);

		zmeshd_state_free(st);
	}
	printf("[PASS] M5-R1: 0x0B 4-byte zero-wire-key proof + 3-vector C11<->ucode HMAC-SHA256 match\n");
}

/* M5-R2 & M5-R4: Real ucode execution of sync-local-wifi.uc & luci.zmesh */
static void test_m5_r2_and_r4_ucode_ft_sae_and_luci(const char *ucode_bin)
{
	char sdir[160] = "/tmp/zmesh-m5-uc-sandbox";
	char uci_mod[200], ubus_mod[200], runner[200], db_json[200], ft_rt[200];
	char kh_expected[33] = "";
	char cmd[1024];
	FILE *fp;
	int rc;

	assert(zmesh_derive_ft_kh_key("SaePass#2026", 0x5A4DU, "ZMesh-SAE", kh_expected));
	(void)mkdir(sdir, 0755);
	(void)snprintf(uci_mod, sizeof(uci_mod), "%s/uci.uc", sdir);
	(void)snprintf(ubus_mod, sizeof(ubus_mod), "%s/ubus.uc", sdir);
	(void)snprintf(runner, sizeof(runner), "%s/verify_m5_uc.uc", sdir);
	(void)snprintf(db_json, sizeof(db_json), "%s/uci_db.json", sdir);
	(void)snprintf(ft_rt, sizeof(ft_rt), "%s/ft_runtime.json", sdir);

	/* Write JSON-backed uci.cursor() mock supporting load/get/get_all/foreach/set/delete/commit */
	fp = fopen(uci_mod, "wb");
	assert(fp != NULL);
	fputs("import { readfile, writefile } from 'fs';\n"
	      "export function cursor(cdir) {\n"
	      "  const dbp = (cdir || '/tmp/zmesh-m5-uc-sandbox') + '/uci_db.json';\n"
	      "  let db = json(readfile(dbp) || '{}');\n"
	      "  return {\n"
	      "    load: function(cfg) { db = json(readfile(dbp) || '{}'); if (!db[cfg]) db[cfg] = {}; return true; },\n"
	      "    get_all: function(cfg, sec) {\n"
	      "      if (!sec) return db[cfg] || {};\n"
	      "      return db[cfg]?.[sec] || null;\n"
	      "    },\n"
	      "    get: function(cfg, sec, opt) {\n"
	      "      const s = db[cfg]?.[sec];\n"
	      "      if (!s) return null;\n"
	      "      if (opt == null) return s['.type'] || null;\n"
	      "      return (opt in s) ? s[opt] : null;\n"
	      "    },\n"
	      "    foreach: function(cfg, stype, cb) {\n"
	      "      const c = db[cfg] || {};\n"
	      "      for (let k in c) {\n"
	      "        if (c[k]?.['.type'] == stype) cb({ '.name': k, ...c[k] });\n"
	      "      }\n"
	      "    },\n"
	      "    set: function(cfg, sec, opt, val) {\n"
	      "      if (!db[cfg]) db[cfg] = {};\n"
	      "      if (val == null) {\n"
	      "        if (!db[cfg][sec]) db[cfg][sec] = {};\n"
	      "        db[cfg][sec]['.type'] = opt;\n"
	      "      } else {\n"
	      "        if (!db[cfg][sec]) db[cfg][sec] = { '.type': 'section' };\n"
	      "        db[cfg][sec][opt] = val;\n"
	      "      }\n"
	      "    },\n"
	      "    delete: function(cfg, sec, opt) {\n"
	      "      if (!db[cfg]?.[sec]) return;\n"
	      "      if (opt == null) delete db[cfg][sec];\n"
	      "      else delete db[cfg][sec][opt];\n"
	      "    },\n"
	      "    commit: function(cfg) { writefile(dbp, sprintf('%J\\n', db)); return true; }\n"
	      "  };\n"
	      "};\n", fp);
	fclose(fp);

	fp = fopen(ubus_mod, "wb");
	assert(fp != NULL);
	fputs("export function connect() { return null; };\n", fp);
	fclose(fp);

	/* Seed initial UCI database with roam_11r='auto' and sae-mixed */
	fp = fopen(db_json, "wb");
	assert(fp != NULL);
	fputs("{\n"
	      "  \"zmesh\": {\n"
	      "    \"global\": {\n"
	      "      \".type\": \"zmesh\",\n"
	      "      \"enabled\": \"1\",\n"
	      "      \"role\": \"controller\",\n"
	      "      \"onboard_state\": \"configured\",\n"
	      "      \"ssid\": \"ZMesh-SAE\",\n"
	      "      \"passphrase\": \"SaePass#2026\",\n"
	      "      \"encryption\": \"sae-mixed\",\n"
	      "      \"smart_connect\": \"1\",\n"
	      "      \"roam_11k\": \"1\",\n"
	      "      \"roam_11v\": \"1\",\n"
	      "      \"roam_11r\": \"auto\",\n"
	      "      \"mobility_domain\": \"5a4d\",\n"
	      "      \"ft_over_ds\": \"1\",\n"
	      "      \"roam_hysteresis\": \"8\",\n"
	      "      \"roam_auto_steer\": \"1\"\n"
	      "    }\n"
	      "  },\n"
	      "  \"wireless\": {\n"
	      "    \"radio0\": { \".type\": \"wifi-device\", \"band\": \"2g\", \"channel\": \"6\" },\n"
	      "    \"radio1\": { \".type\": \"wifi-device\", \"band\": \"5g\", \"channel\": \"36\" },\n"
	      "    \"default_radio0\": { \".type\": \"wifi-iface\", \"device\": \"radio0\", \"network\": \"lan\", \"mode\": \"ap\", \"ssid\": \"Old\" },\n"
	      "    \"default_radio1\": { \".type\": \"wifi-iface\", \"device\": \"radio1\", \"network\": \"lan\", \"mode\": \"ap\", \"ssid\": \"Old\" }\n"
	      "  }\n"
	      "}\n", fp);
	fclose(fp);

	/* 1. ft_runtime.json effective_11r = true under sae-mixed */
	fp = fopen(ft_rt, "wb");
	assert(fp != NULL);
	fputs("{\"effective_11r\":true,\"roam_11r_mode\":\"auto\",\"mdid\":\"5a4d\",\"ft_block_reason\":\"none\"}\n", fp);
	fclose(fp);

	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_FT_RUNTIME_JSON='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, ft_rt, ucode_bin, sdir);
	rc = system(cmd);
	assert(rc == 0);

	/* 2. Write ucode verifier checking M5-R2 (sae-mixed -> effective_11r=0 -> psk2) & M5-R4 (luci.zmesh) */
	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile, writefile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"const exp_kh = '%s';\n"
		"let db = json(readfile('%s'));\n"
		"for (let s in ['default_radio0', 'default_radio1']) {\n"
		"  const v = db.wireless[s];\n"
		"  if (v.ieee80211r !== '1') die(s + ' ieee80211r != 1');\n"
		"  if (v.ft_over_ds !== '0') die(s + ' ft_over_ds != 0');\n"
		"  if (v.ft_psk_generate_local !== '0') die(s + ' ft_psk_generate_local != 0 on SAE');\n"
		"  if (type(v.r0kh) != 'array' || length(v.r0kh) != 1) die(s + ' r0kh not array');\n"
		"  if (v.r0kh[0] !== 'ff:ff:ff:ff:ff:ff,*,' + exp_kh) die(s + ' r0kh mismatch: ' + v.r0kh[0]);\n"
		"  if (index(v.r0kh[0], ' ') >= 0) die(s + ' r0kh contains space');\n"
		"  if (v.r1kh[0] !== '00:00:00:00:00:00,00:00:00:00:00:00,' + exp_kh) die(s + ' r1kh mismatch');\n"
		"}\n",
		kh_expected, db_json);
	fclose(fp);

	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);

	/* Flip effective_11r -> false and verify ieee80211r == '0' & r0kh/r1kh deleted! */
	fp = fopen(ft_rt, "wb");
	assert(fp != NULL);
	fputs("{\"effective_11r\":false,\"roam_11r_mode\":\"auto\",\"mdid\":\"5a4d\",\"ft_block_reason\":\"hetero_proto:zte_oem\"}\n", fp);
	fclose(fp);

	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_FT_RUNTIME_JSON='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, ft_rt, ucode_bin, sdir);
	assert(system(cmd) == 0);

	/* Verify cleanup + test M5-R4 real luci.zmesh get_config -> save_advanced 'auto' preservation */
	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"let db = json(readfile('%s'));\n"
		"for (let s in ['default_radio0', 'default_radio1']) {\n"
		"  const v = db.wireless[s];\n"
		"  if (v.ieee80211r !== '0') die(s + ' ieee80211r not cleared to 0');\n"
		"  if ('r0kh' in v || 'r1kh' in v) die(s + ' stale r0kh/r1kh not deleted');\n"
		"}\n"
		"const mod = loadfile('../luci-app-zmesh/root/usr/share/rpcd/ucode/luci.zmesh')();\n"
		"const methods = mod['luci.zmesh'];\n"
		"const cfg = methods.get_config.call();\n"
		"if (cfg.roam_11r_mode !== 'auto' || cfg.roam_11r !== 'auto') die('get_config lost auto: ' + cfg.roam_11r_mode);\n"
		"const sr = methods.save_advanced.call({ args: { payload: cfg } });\n"
		"if (!sr?.ok) die('save_advanced failed: ' + sprintf('%%J', sr));\n"
		"db = json(readfile('%s'));\n"
		"if (db.zmesh.global.roam_11r !== 'auto') die('save_advanced clobbered auto to ' + db.zmesh.global.roam_11r);\n"
		"/* Also verify legacy payload omitting roam_11r_mode does NOT clobber auto into 1 or 0 */\n"
		"const sr2 = methods.save_advanced.call({ args: { payload: { ieee80211r: true, mobility_domain: '5a4d', roam_hysteresis: 9, roam_auto_steer: false } } });\n"
		"if (!sr2?.ok) die('save_advanced legacy failed');\n"
		"db = json(readfile('%s'));\n"
		"if (db.zmesh.global.roam_11r !== 'auto') die('legacy save_advanced clobbered auto to ' + db.zmesh.global.roam_11r);\n"
		"if (db.zmesh.global.roam_hysteresis !== '9' || db.zmesh.global.roam_auto_steer !== '0') die('hyst/auto_steer not saved');\n"
		"const rs = methods.get_roam_status.call();\n"
		"if (!rs?.ok || rs.effective_11r !== false || rs.ft_block_reason !== 'hetero_proto:zte_oem') die('get_roam_status mismatch');\n",
		db_json, db_json, db_json);
	fclose(fp);

	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_FT_RUNTIME_JSON='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' '%s'",
		       sdir, ft_rt, ucode_bin, sdir, runner);
	assert(system(cmd) == 0);
	printf("[PASS] M5-R2 & M5-R4: sync-local-wifi.uc FT-SAE comma r0kh/r1kh + 11r->0 cleanup + luci.zmesh 'auto' round-trip\n");
}

/* M5-R3 & M5-T3: Hetero auto-avoidance, closed-source mtwifi, 60s boot grace & zmesh.roam.status */
static void test_m5_r3_and_t3_gating_and_roam_status(void)
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	const uint8_t ctrl_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	const uint8_t ext_al[6]   = { 0x02, 0x5A, 0x4D, 0x00, 0x02, 0x01 };
	const uint8_t ext_bss[6]  = { 0x02, 0x5A, 0x4D, 0x00, 0x52, 0x01 };
	const uint8_t zte_al[6]   = { 0xD4, 0x76, 0xEA, 0x11, 0x22, 0x33 };
	const uint8_t mtk_al[6]   = { 0x02, 0x5A, 0x4D, 0x00, 0x03, 0x01 };
	char rt_file[160] = "/tmp/zmesh-m5-ft-runtime.json";
	char cs_file[160] = "/tmp/zmesh-m5-cluster-state.json";
	struct zmesh_node_ir *n_ext, *n_zte, *n_mtk;
	uint64_t t0, trans_before;
	char *rpc_resp;

	assert(st != NULL);
	(void)unlink(rt_file);
	(void)unlink(cs_file);
	zmeshd_ir_register_builtins(&st->ir);
	memcpy(st->net.local_mac, ctrl_mac, 6U);
	st->net.l2_active = true;
	(void)snprintf(st->ft_runtime_path, sizeof(st->ft_runtime_path), "%s", rt_file);
	(void)snprintf(st->cluster_state_path, sizeof(st->cluster_state_path), "%s", cs_file);
	(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "ZMesh-Cluster");
	(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "Cluster#2026");
	st->intent.akm_mask = ZMESH_AKM_PSK2_SAE;
	st->roam_cfg.roam_11r_mode = ZMESH_11R_AUTO;
	st->roam_cfg.mobility_domain = 0x5A4DU;
	t0 = st->boot_ms;

	/* 1. Pure white-box cluster -> effective_11r == true */
	n_ext = host_find_or_add_node(st, ext_al, "zmesh_ext");
	n_ext->online = true;
	n_ext->radio_count = 1U;
	n_ext->radios[0].present = true;
	n_ext->radios[0].band = 1U;
	n_ext->radios[0].channel = 36U;
	n_ext->radios[0].bw_mhz = 80U;
	memcpy(n_ext->radios[0].bssid, ext_bss, 6U);
	n_ext->radios[0].bssid_verified = true;
	(void)snprintf(n_ext->radios[0].ssid, sizeof(n_ext->radios[0].ssid), "ZMesh-Cluster");

	zmeshd_reconcile_ft_state(st, t0 + 1000ULL);
	assert(st->effective_11r == true);
	assert(strcmp(st->ft_block_reason, "none") == 0);

	/* 2. Heterogeneous zte_oem child joins -> immediate downgrade to false */
	n_zte = host_find_or_add_node(st, zte_al, "zte_oem");
	n_zte->online = true;
	zmeshd_reconcile_ft_state(st, t0 + 2000ULL);
	assert(st->effective_11r == false);
	assert(strstr(st->ft_block_reason, "zte_oem") != NULL);

	/* 3. zte_oem child briefly drops offline -> ZERO oscillation! */
	trans_before = st->ft_transitions;
	n_zte->online = false;
	zmeshd_reconcile_ft_state(st, t0 + 5000ULL);
	zmeshd_reconcile_ft_state(st, t0 + 70000ULL);
	assert(st->effective_11r == false);
	assert(st->ft_transitions == trans_before);

	/* 4. Simulate reboot BEFORE unbind: 60s boot convergence holds effective_11r == false! */
	{
		struct zmeshd_state *st_boot = zmeshd_state_alloc();
		uint64_t bt;
		assert(st_boot != NULL);
		zmeshd_ir_register_builtins(&st_boot->ir);
		(void)snprintf(st_boot->cluster_state_path, sizeof(st_boot->cluster_state_path), "%s", cs_file);
		st_boot->intent.akm_mask = ZMESH_AKM_PSK2_SAE;
		st_boot->roam_cfg.roam_11r_mode = ZMESH_11R_AUTO;
		bt = st_boot->boot_ms;

		zmeshd_load_cluster_ft_state(st_boot);
		assert(st_boot->boot_had_hetero == true);
		zmeshd_reconcile_ft_state(st_boot, bt + 0ULL);
		assert(st_boot->effective_11r == false);
		assert(strcmp(st_boot->ft_block_reason, "boot_grace_hetero") == 0);
		zmeshd_reconcile_ft_state(st_boot, bt + 30000ULL);
		zmeshd_reconcile_ft_state(st_boot, bt + 59900ULL);
		assert(st_boot->effective_11r == false);
		assert(st_boot->ft_transitions == 0ULL);
		zmeshd_state_free(st_boot);
	}

	/* 5. Explicit unbind of zte_oem -> effective_11r recovers to true! */
	rpc_resp = (char *)malloc(ZMESH_IPC_MAX_RESP);
	assert(rpc_resp != NULL);
	handle_rpc(st,
		   "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.node.action\","
		   "\"params\":{\"al_mac\":\"d4:76:ea:11:22:33\",\"action\":\"unbind\"}}\n",
		   rpc_resp, ZMESH_IPC_MAX_RESP);
	assert(strstr(rpc_resp, "\"ok\":true") != NULL);
	assert(st->effective_11r == true);
	assert(strcmp(st->ft_block_reason, "none") == 0);

	/* 6. Closed-source .dat mtwifi: psk2 -> true; sae-mixed -> false! */
	n_mtk = host_find_or_add_node(st, mtk_al, "owrt_ubus");
	n_mtk->online = true;
	n_mtk->radio_count = 1U;
	n_mtk->radios[0].present = true;
	n_mtk->radios[0].dialect = ZMESH_DIALECT_MTWIFI_LOGAN;

	st->intent.akm_mask = ZMESH_AKM_PSK2;
	zmeshd_reconcile_ft_state(st, t0 + 80000ULL);
	assert(st->effective_11r == true);
	assert((n_mtk->caps_mask & ZMESH_CAP_11R_FT) != 0U);

	st->intent.akm_mask = ZMESH_AKM_PSK2_SAE;
	zmeshd_reconcile_ft_state(st, t0 + 81000ULL);
	assert(st->effective_11r == false);
	assert((n_mtk->caps_mask & ZMESH_CAP_11R_FT) == 0U);
	assert(strcmp(st->ft_block_reason, "mtwifi_sae_unsupported") == 0);

	/* 7. M5-T3: zmesh.roam.status IPC observability */
	zmeshd_roam_push_trace(&st->roam, t0 + 82000ULL, "soft_btm",
			       zte_al, ctrl_mac, ext_bss, ext_al, ext_bss, -77);
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"zmesh.roam.status\"}\n",
		   rpc_resp, ZMESH_IPC_MAX_RESP);
	assert(strstr(rpc_resp, "\"effective_11r\":false") != NULL);
	assert(strstr(rpc_resp, "\"roam_11r_mode\":\"auto\"") != NULL);
	assert(strstr(rpc_resp, "\"mdid\":\"5a4d\"") != NULL);
	assert(strstr(rpc_resp, "\"ft_block_reason\":\"mtwifi_sae_unsupported\"") != NULL);
	assert(strstr(rpc_resp, "\"nr_candidates\":[") != NULL);
	assert(strstr(rpc_resp, "\"datapath\":{\"reactive_migrations\":") != NULL);
	assert(strstr(rpc_resp, "\"npu_roam_flushes\":") != NULL);
	assert(strstr(rpc_resp, "\"steering\":{\"soft_btm_sent\":") != NULL);
	assert(strstr(rpc_resp, "\"recent_events\":[{\"ts_ms\":") != NULL);

	free(rpc_resp);
	zmeshd_state_free(st);
	printf("[PASS] M5-R3 & M5-T3: hetero auto-avoidance, mtwifi SAE gate, 60s boot grace & zmesh.roam.status\n");
}

/* M5-MLO: sync-local-wifi.uc respects /var/run/zte-wifi7/lock, writes zmesh-sync.pending, and protects active zte_wifi7_mlo */
static void test_sync_local_wifi_mlo_guard(const char *ucode_bin)
{
	char sdir[160] = "/tmp/zmesh-m5-uc-sandbox";
	char db_json[200], orig_json[200], lock_path[200], pending_path[200], runner[200], cmd[1280];
	FILE *fp;
	int lfd;

	(void)snprintf(db_json, sizeof(db_json), "%s/uci_db.json", sdir);
	(void)snprintf(orig_json, sizeof(orig_json), "%s/orig.json", sdir);
	(void)snprintf(lock_path, sizeof(lock_path), "%s/zte-wifi7.lock", sdir);
	(void)snprintf(pending_path, sizeof(pending_path), "%s/zmesh-sync.pending", sdir);
	(void)snprintf(runner, sizeof(runner), "%s/verify_mlo_guard.uc", sdir);
	(void)unlink(pending_path);

	/* 1. Non-MLO DB: independently prove exclusive flock blocks a mutation that WOULD happen once unlocked */
	fp = fopen(db_json, "wb");
	assert(fp != NULL);
	fputs("{\n"
	      "  \"zmesh\": {\n"
	      "    \"global\": {\n"
	      "      \".type\": \"zmesh\", \"enabled\": \"1\", \"role\": \"controller\",\n"
	      "      \"ssid\": \"AfterUnlock\", \"passphrase\": \"UnlockPass#2026\",\n"
	      "      \"encryption\": \"sae\", \"roam_11r\": \"1\", \"bridge\": \"br-lan\"\n"
	      "    }\n"
	      "  },\n"
	      "  \"wireless\": {\n"
	      "    \"radio0\": { \".type\": \"wifi-device\", \"band\": \"2g\", \"channel\": \"6\", \"htmode\": \"EHT40\" },\n"
	      "    \"default_radio0\": {\n"
	      "      \".type\": \"wifi-iface\", \"device\": \"radio0\", \"mode\": \"ap\", \"network\": \"lan\",\n"
	      "      \"ssid\": \"BeforeLock\", \"encryption\": \"sae\", \"key\": \"BeforePass#1\", \"disabled\": \"0\"\n"
	      "    }\n"
	      "  }\n"
	      "}\n", fp);
	fclose(fp);

	fp = fopen(orig_json, "wb");
	assert(fp != NULL);
	fputs("{\"version\":2,\"sections\":{\"default_radio0\":{\"orig\":{\"ssid\":\"BeforeLock\"},\"applied\":{\"ssid\":\"BeforeLock\"}}}}\n", fp);
	fclose(fp);

	lfd = open(lock_path, O_CREAT | O_RDWR, 0600);
	assert(lfd >= 0);
	assert(flock(lfd, LOCK_EX | LOCK_NB) == 0);

	/* While lock is held: --force defers without modifying DB, writes 'sync', and exits 0 */
	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	assert(access(pending_path, F_OK) == 0);

	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"const db = json(readfile('%s'));\n"
		"if (db.wireless.default_radio0.ssid !== 'BeforeLock') die('locked sync mutated SSID');\n"
		"if (readfile('%s') !== 'sync\\n') die('pending marker != sync\\n');\n",
		db_json, pending_path);
	fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);

	/* While lock is held: --restore defers without deleting snapshot, writes 'restore', and exits 0 */
	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --restore",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	assert(access(orig_json, F_OK) == 0);

	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"if (readfile('%s') !== 'restore\\n') die('pending marker != restore\\n');\n",
		pending_path);
	fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);

	/* Release lock and verify normal --force now applies AfterUnlock. */
	(void)flock(lfd, LOCK_UN);
	(void)close(lfd);
	(void)unlink(pending_path);
	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"const db = json(readfile('%s'));\n"
		"if (db.wireless.default_radio0.ssid !== 'AfterUnlock') die('unlocked sync did not update SSID');\n",
		db_json);
	fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);

	/* 2. Active zte_wifi7_mlo with unlocked flock -> primary AP / radio / 11r untouched & snapshot kept on --restore */
	fp = fopen(db_json, "wb");
	assert(fp != NULL);
	fputs("{\n"
	      "  \"zmesh\": {\n"
	      "    \"global\": {\n"
	      "      \".type\": \"zmesh\", \"enabled\": \"1\", \"role\": \"controller\",\n"
	      "      \"ssid\": \"ZMesh-MLO\", \"passphrase\": \"SaePass#2026\",\n"
	      "      \"encryption\": \"sae\", \"roam_11r\": \"1\", \"bridge\": \"br-lan\"\n"
	      "    }\n"
	      "  },\n"
	      "  \"wireless\": {\n"
	      "    \"radio0\": { \".type\": \"wifi-device\", \"band\": \"2g\", \"channel\": \"6\", \"htmode\": \"EHT40\" },\n"
	      "    \"radio1\": { \".type\": \"wifi-device\", \"band\": \"5g\", \"channel\": \"36\", \"htmode\": \"EHT160\" },\n"
	      "    \"zte_wifi7_mlo\": {\n"
	      "      \".type\": \"wifi-iface\", \"zte_owner\": \"zte-wifi7-v2\", \"ifname\": \"zte-mld0\",\n"
	      "      \"device\": [ \"radio0\", \"radio1\" ], \"mode\": \"ap\", \"network\": \"lan\",\n"
	      "      \"mlo\": \"1\", \"ssid\": \"KeepMLO\", \"encryption\": \"sae\", \"key\": \"SaePass#2026\",\n"
	      "      \"ieee80211r\": \"0\", \"disabled\": \"0\"\n"
	      "    },\n"
	      "    \"extra_lan\": {\n"
	      "      \".type\": \"wifi-iface\", \"device\": \"radio0\", \"mode\": \"ap\", \"network\": \"lan\",\n"
	      "      \"ssid\": \"ExtraAP\", \"encryption\": \"sae\", \"key\": \"ExtraPass#1\", \"ieee80211r\": \"0\", \"disabled\": \"0\"\n"
	      "    }\n"
	      "  }\n"
	      "}\n", fp);
	fclose(fp);
	fp = fopen(orig_json, "wb");
	assert(fp != NULL);
	fputs("{\"version\":2,\"sections\":{\"radio1\":{\"orig\":{\"channel\":\"149\"},\"applied\":{\"channel\":\"36\"}}}}\n", fp);
	fclose(fp);

	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --restore",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	assert(access(orig_json, F_OK) == 0);

	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"const db = json(readfile('%s'));\n"
		"if (db.wireless.radio1.channel !== '36') die('MLO radio1 channel overwritten');\n"
		"if (db.wireless.zte_wifi7_mlo.ssid !== 'KeepMLO') die('MLO SSID overwritten');\n"
		"if (db.wireless.zte_wifi7_mlo.ieee80211r !== '0') die('MLO 11r re-enabled');\n"
		"if (db.wireless.extra_lan.ieee80211r !== '0') die('extra_lan 11r re-enabled on MLO radio');\n",
		db_json);
	fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);
	printf("[PASS] M5-MLO: sync-local-wifi.uc lock-block counter-proof + pending marker + active MLO protection\n");

	/* 3. Split-band smart_connect=0 with empty ssid_5g and encryption_5g='sae-compat' preserves 5G sae-compat */
	fp = fopen(db_json, "wb");
	assert(fp != NULL);
	fputs("{\n"
	      "  \"zmesh\": {\n"
	      "    \"global\": {\n"
	      "      \".type\": \"zmesh\", \"enabled\": \"1\", \"role\": \"controller\",\n"
	      "      \"ssid\": \"SplitNet\", \"passphrase\": \"SplitPass#2026\",\n"
	      "      \"encryption\": \"psk2\", \"smart_connect\": \"0\",\n"
	      "      \"ssid_5g\": \"\", \"encryption_5g\": \"sae-compat\",\n"
	      "      \"roam_11r\": \"1\", \"mobility_domain\": \"5a4d\", \"bridge\": \"br-lan\"\n"
	      "    }\n"
	      "  },\n"
	      "  \"wireless\": {\n"
	      "    \"radio0\": { \".type\": \"wifi-device\", \"band\": \"2g\", \"channel\": \"6\" },\n"
	      "    \"radio1\": { \".type\": \"wifi-device\", \"band\": \"5g\", \"channel\": \"36\" },\n"
	      "    \"default_radio0\": { \".type\": \"wifi-iface\", \"device\": \"radio0\", \"mode\": \"ap\", \"network\": \"lan\", \"ssid\": \"Old\" },\n"
	      "    \"default_radio1\": { \".type\": \"wifi-iface\", \"device\": \"radio1\", \"mode\": \"ap\", \"network\": \"lan\", \"ssid\": \"Old\" }\n"
	      "  }\n"
	      "}\n", fp);
	fclose(fp);
	(void)unlink(orig_json);
	(void)snprintf(cmd, sizeof(cmd),
		       "ZMESH_UCI_CONFDIR='%s' ZMESH_ORIG_JSON='%s' ZMESH_WIFI7_LOCK='%s' "
		       "ZMESH_SYNC_PENDING='%s' ZMESH_DRY_RUN=1 "
		       "'%s' -L '%s' files/sync-local-wifi.uc --force",
		       sdir, orig_json, lock_path, pending_path, ucode_bin, sdir);
	assert(system(cmd) == 0);
	fp = fopen(runner, "wb");
	assert(fp != NULL);
	fprintf(fp,
		"import { readfile } from 'fs';\n"
		"function die(m) { warn('FAIL: ' + m + '\\n'); exit(1); }\n"
		"const db = json(readfile('%s'));\n"
		"const r1 = db.wireless.default_radio1;\n"
		"if (r1.encryption !== 'sae-compat') die('5G encryption != sae-compat: ' + r1.encryption);\n"
		"if (r1.ieee80211w !== '0' || r1.gcmp256 !== '1' || r1.sae_ext_key !== '1') die('5G sae-compat flags missing');\n"
		"if (r1.ft_psk_generate_local !== '0') die('5G sae-compat ft_psk_generate_local != 0');\n"
		"if (db.wireless.default_radio0.encryption !== 'psk2') die('2G encryption != psk2');\n",
		db_json);
	fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "'%s' -L '%s' '%s'", ucode_bin, sdir, runner);
	assert(system(cmd) == 0);
	printf("[PASS] M5-2B9: sync-local-wifi.uc split_band empty ssid_5g preserves 5G sae-compat\n");
}

#ifdef ZMESH_BUILTIN_MOD_OWRT_UBUS
extern void zmesh_owrt_ubus_set_test_dialer(
	int (*fn)(const char *host, uint16_t port, void *ctx), void *ctx);

struct m5_owrt_mock {
	int      srv_fd;
	int      mode; /* 0=mixed, 1=mlo_only, 2=single_ap, 3=single_ap_to_mld, 4=uci_mld_ws_unmarked */
	unsigned uci_get_calls;
	unsigned wifi_status_calls;
	unsigned iwinfo_calls;
	unsigned uci_set_calls;
	bool     track_next_rpc;
	char     first_rpc_after_iwinfo[48];
	char     set_2g[1024];
	char     set_5g[1024];
};

static int m5_owrt_dial(const char *host, uint16_t port, void *ctx)
{
	struct m5_owrt_mock *m = (struct m5_owrt_mock *)ctx;
	int sv[2], fl;

	(void)host;
	(void)port;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return -1;
	if (m->srv_fd >= 0) {
		(void)close(m->srv_fd);
		m->srv_fd = -1;
	}
	fl = fcntl(sv[1], F_GETFL, 0);
	if (fl >= 0)
		(void)fcntl(sv[1], F_SETFL, fl | O_NONBLOCK);
	m->srv_fd = sv[1];
	return sv[0];
}

static bool m5_owrt_get_cred(void *ctx, const uint8_t al_mac[6],
			     const char *mgmt_ip, struct zmesh_node_cred *out)
{
	(void)ctx;
	(void)al_mac;
	(void)mgmt_ip;
	memset(out, 0, sizeof(*out));
	(void)snprintf(out->host, sizeof(out->host), "twin:192.0.2.10");
	out->port = 80U;
	(void)snprintf(out->username, sizeof(out->username), "root");
	(void)snprintf(out->password, sizeof(out->password), "TestPass#2026");
	out->has_explicit = true;
	return true;
}

static void m5_owrt_reply_json(int fd, const char *json_body)
{
	char resp[4096];
	int n = snprintf(resp, sizeof(resp),
			 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
			 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
			 strlen(json_body), json_body);
	if (n > 0)
		(void)send(fd, resp, (size_t)n, 0);
}

static void m5_owrt_pump_srv(struct m5_owrt_mock *m)
{
	char buf[4096];
	ssize_t r;
	const char *body = NULL;
	const char *cl;
	size_t hdr_end = 0U, need = 0U;

	if (m->srv_fd < 0)
		return;
	r = recv(m->srv_fd, buf, sizeof(buf) - 1U, MSG_PEEK);
	if (r <= 0)
		return;
	buf[r] = '\0';
	body = strstr(buf, "\r\n\r\n");
	if (!body)
		return;
	hdr_end = (size_t)((body + 4) - buf);
	cl = strstr(buf, "Content-Length:");
	if (cl)
		need = (size_t)strtoul(cl + 15, NULL, 10);
	if ((size_t)r < hdr_end + need)
		return;
	r = recv(m->srv_fd, buf, hdr_end + need, 0);
	if (r <= 0)
		return;
	buf[r] = '\0';

	if (m->track_next_rpc && !m->first_rpc_after_iwinfo[0]) {
		const char *tag = strstr(buf, "\"uci\",\"get\"") ? "uci.get" :
				  strstr(buf, "\"uci\",\"set\"") ? "uci.set" :
				  strstr(buf, "\"network.wireless\",\"status\"") ? "wifi.status" :
				  strstr(buf, "\"iwinfo\"") ? "iwinfo" : "other";
		(void)snprintf(m->first_rpc_after_iwinfo,
			       sizeof(m->first_rpc_after_iwinfo), "%s", tag);
	}

	if (strstr(buf, "\"session\",\"login\"")) {
		m5_owrt_reply_json(m->srv_fd,
				   "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[0,{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}]}");
	} else if (strstr(buf, "\"system\",\"board\"")) {
		m5_owrt_reply_json(m->srv_fd,
				   "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":[0,{\"hostname\":\"ap\",\"model\":\"M\",\"board_name\":\"b\",\"release\":{\"description\":\"OpenWrt\"}}]}");
	} else if (strstr(buf, "\"uci\",\"get\"") && strstr(buf, "\"wireless\"")) {
		const char *w_mlo_only =
			"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":[0,{\"values\":{"
			"\"radio0\":{\".type\":\"wifi-device\",\"band\":\"2g\",\"channel\":\"6\"},"
			"\"radio1\":{\".type\":\"wifi-device\",\"band\":\"5g\",\"channel\":\"36\"},"
			"\"zte_wifi7_mlo\":{\".type\":\"wifi-iface\",\"device\":\"radio0\",\"mode\":\"ap\",\"ssid\":\"Z\"},"
			"\"mld_flag\":{\".type\":\"wifi-iface\",\"device\":\"radio0\",\"mode\":\"ap\",\"mlo\":\"1\",\"ssid\":\"M1\"},"
			"\"mld_ref\":{\".type\":\"wifi-iface\",\"device\":\"radio1\",\"mode\":\"ap\",\"mld\":\"mld0\",\"ssid\":\"M2\"},"
			"\"multi_arr\":{\".type\":\"wifi-iface\",\"device\":[\"radio0\",\"radio1\"],\"mode\":\"ap\",\"ssid\":\"M3\"},"
			"\"multi_str\":{\".type\":\"wifi-iface\",\"device\":\"radio0 radio1\",\"mode\":\"ap\",\"ssid\":\"M4\"},"
			"\"mld_ifn\":{\".type\":\"wifi-iface\",\"device\":\"radio1\",\"ifname\":\"zte-mld0\",\"mode\":\"ap\",\"ssid\":\"M5\"}"
			"}}]}";
		const char *w_mixed =
			"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":[0,{\"values\":{"
			"\"radio0\":{\".type\":\"wifi-device\",\"band\":\"2g\",\"channel\":\"6\"},"
			"\"radio1\":{\".type\":\"wifi-device\",\"band\":\"5g\",\"channel\":\"36\"},"
			"\"zte_wifi7_mlo\":{\".type\":\"wifi-iface\",\"device\":[\"radio0\",\"radio1\"],\"ifname\":\"zte-mld0\",\"mlo\":\"1\",\"mode\":\"ap\",\"ssid\":\"Z\"},"
			"\"mld_ref\":{\".type\":\"wifi-iface\",\"device\":\"radio1\",\"mode\":\"ap\",\"mld\":\"mld0\",\"ssid\":\"M2\"},"
			"\"default_radio0\":{\".type\":\"wifi-iface\",\"device\":\"radio0\",\"ifname\":\"wlan0\",\"mode\":\"ap\",\"ssid\":\"Old2\"},"
			"\"default_radio1\":{\".type\":\"wifi-iface\",\"device\":\"radio1\",\"ifname\":\"wlan1\",\"mode\":\"ap\",\"ssid\":\"Old5\"}"
			"}}]}";
		const char *w_single_ap =
			"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":[0,{\"values\":{"
			"\"radio0\":{\".type\":\"wifi-device\",\"band\":\"2g\",\"channel\":\"6\"},"
			"\"default_radio0\":{\".type\":\"wifi-iface\",\"device\":\"radio0\",\"ifname\":\"wlan0\",\"mode\":\"ap\",\"ssid\":\"Old2\"}"
			"}}]}";
		const char *w_single_ap_mld =
			"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":[0,{\"values\":{"
			"\"radio0\":{\".type\":\"wifi-device\",\"band\":\"2g\",\"channel\":\"6\"},"
			"\"default_radio0\":{\".type\":\"wifi-iface\",\"device\":[\"radio0\",\"radio1\"],\"ifname\":\"wlan0\",\"mlo\":\"1\",\"mode\":\"ap\",\"ssid\":\"Old2\"}"
			"}}]}";
		const char *w_resp = (m->mode == 1) ? w_mlo_only :
				     (m->mode == 2) ? w_single_ap :
				     (m->mode == 3 || m->mode == 4) ? w_single_ap_mld : w_mixed;
		m->uci_get_calls++;
		m5_owrt_reply_json(m->srv_fd, w_resp);
	} else if (strstr(buf, "\"network.wireless\",\"status\"")) {
		const char *ws_mlo_only =
			"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":[0,{"
			"\"radio0\":{\"config\":{\"band\":\"2g\",\"channel\":6},\"interfaces\":["
			"{\"section\":\"zte_wifi7_mlo\",\"ifname\":\"zte-mld0\",\"config\":{\"mode\":\"ap\",\"ssid\":\"Z\"}},"
			"{\"section\":\"mld_bool\",\"ifname\":\"wlan0\",\"config\":{\"mode\":\"ap\",\"mlo\":true,\"ssid\":\"M\"}},"
			"{\"section\":\"mld_cfg\",\"ifname\":\"wlan0\",\"config\":{\"mode\":\"ap\",\"mld\":\"mld0\",\"ssid\":\"M\"}}"
			"]},"
			"\"radio1\":{\"config\":{\"band\":\"5g\",\"channel\":36},\"interfaces\":["
			"{\"section\":\"multi_arr\",\"ifname\":\"wlan1\",\"config\":{\"mode\":\"ap\",\"device\":[\"radio0\",\"radio1\"],\"ssid\":\"M\"}}"
			"]}}]}";
		const char *ws_mixed =
			"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":[0,{"
			"\"radio0\":{\"config\":{\"band\":\"2g\",\"channel\":6},\"interfaces\":["
			"{\"section\":\"zte_wifi7_mlo\",\"ifname\":\"zte-mld0\",\"config\":{\"mode\":\"ap\",\"mlo\":\"1\",\"ssid\":\"Z\"}},"
			"{\"section\":\"default_radio0\",\"ifname\":\"wlan0\",\"config\":{\"mode\":\"ap\",\"ssid\":\"Old2\"}}"
			"]},"
			"\"radio1\":{\"config\":{\"band\":\"5g\",\"channel\":36},\"interfaces\":["
			"{\"section\":\"mld_ref\",\"ifname\":\"zte-mld0\",\"config\":{\"mode\":\"ap\",\"mld\":\"mld0\",\"ssid\":\"M2\"}},"
			"{\"section\":\"default_radio1\",\"ifname\":\"wlan1\",\"config\":{\"mode\":\"ap\",\"ssid\":\"Old5\"}}"
			"]}}]}";
		const char *ws_single_ap =
			"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":[0,{"
			"\"radio0\":{\"config\":{\"band\":\"2g\",\"channel\":6},\"interfaces\":["
			"{\"section\":\"default_radio0\",\"ifname\":\"wlan0\",\"config\":{\"mode\":\"ap\",\"ssid\":\"Old2\"}}"
			"]}}]}";
		const char *ws_single_ap_mld =
			"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":[0,{"
			"\"radio0\":{\"config\":{\"band\":\"2g\",\"channel\":6},\"interfaces\":["
			"{\"section\":\"default_radio0\",\"ifname\":\"wlan0\",\"config\":{\"mode\":\"ap\",\"mlo\":true,\"device\":[\"radio0\",\"radio1\"],\"ssid\":\"Old2\"}}"
			"]}}]}";
		const char *ws_resp = (m->mode == 1) ? ws_mlo_only :
				      (m->mode == 2 || m->mode == 4) ? ws_single_ap :
				      (m->mode == 3) ? ws_single_ap_mld : ws_mixed;
		m->wifi_status_calls++;
		m5_owrt_reply_json(m->srv_fd, ws_resp);
	} else if (strstr(buf, "\"iwinfo\"")) {
		m->iwinfo_calls++;
		m5_owrt_reply_json(m->srv_fd, "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":[0,{}]}");
	} else if (strstr(buf, "\"uci\",\"set\"")) {
		m->uci_set_calls++;
		if (strstr(buf, "\"default_radio0\""))
			(void)snprintf(m->set_2g, sizeof(m->set_2g), "%s", body + 4);
		else if (strstr(buf, "\"default_radio1\""))
			(void)snprintf(m->set_5g, sizeof(m->set_5g), "%s", body + 4);
		m5_owrt_reply_json(m->srv_fd, "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":[0]}");
	} else {
		m5_owrt_reply_json(m->srv_fd, "{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":[0,{}]}");
	}
	(void)close(m->srv_fd);
	m->srv_fd = -1;
}

static void test_owrt_mlo_and_split_5g_overrides(void)
{
	struct zmeshd_ir_ctx ir;
	struct m5_owrt_mock srv;
	struct zmesh_mod_host_api hapi;
	struct zmesh_node_ir nd;
	struct zmesh_action_ir act;
	const uint8_t mac_a[6] = { 0x02, 0x00, 0x5E, 0x00, 0x01, 0x01 };
	const uint8_t mac_b[6] = { 0x02, 0x00, 0x5E, 0x00, 0x01, 0x02 };
	const uint8_t mac_c[6] = { 0x02, 0x00, 0x5E, 0x00, 0x01, 0x03 };
	const uint8_t mac_d[6] = { 0x02, 0x00, 0x5E, 0x00, 0x01, 0x04 };
	int i;

	zmeshd_ir_init(&ir);
	zmeshd_ir_register_builtins(&ir);
	memset(&srv, 0, sizeof(srv));
	srv.srv_fd = -1;
	zmesh_owrt_ubus_set_test_dialer(m5_owrt_dial, &srv);

	memset(&hapi, 0, sizeof(hapi));
	(void)snprintf(hapi.ssid, sizeof(hapi.ssid), "MainNet");
	(void)snprintf(hapi.passphrase, sizeof(hapi.passphrase), "MainPass#2026");
	hapi.akm_mask = ZMESH_AKM_PSK2;
	hapi.split_band = true;
	hapi.ssid_5g[0] = '\0';
	hapi.passphrase_5g[0] = '\0';
	hapi.akm_mask_5g = ZMESH_AKM_SAE_COMPAT;
	hapi.host_ctx = &srv;
	hapi.get_node_cred = m5_owrt_get_cred;

	/* 2B #6: MLD/MLO-only peer must never receive uci.set (neither creds nor ieee80211r=1) */
	srv.mode = 1;
	memset(&nd, 0, sizeof(nd));
	memcpy(nd.al_mac, mac_a, 6U);
	(void)snprintf(nd.proto_id, sizeof(nd.proto_id), "owrt_ubus");
	nd.online = true;
	memset(&act, 0, sizeof(act));
	act.kind = ZMESH_ACT_SYNC_FT;
	act.ft_enable = true;
	act.mdid = 0x5A4DU;
	hapi.now_ms = 1000ULL;
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 40; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_set_calls == 0U);

	/* 2B #6 + 2B #9: mixed peer skips MLD/MLO, syncs default_radio1 with 5G sae-compat despite empty ssid_5g */
	srv.mode = 0;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	srv.set_5g[0] = '\0';
	memset(&nd, 0, sizeof(nd));
	memcpy(nd.al_mac, mac_b, 6U);
	(void)snprintf(nd.proto_id, sizeof(nd.proto_id), "owrt_ubus");
	nd.online = true;
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 60 && strcmp(nd.tx_status, "synced") != 0; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_set_calls == 2U);
	assert(strstr(srv.set_2g, "\"encryption\":\"psk2+ccmp\"") != NULL);
	assert(strstr(srv.set_2g, "\"ft_psk_generate_local\":\"1\"") != NULL);
	assert(strstr(srv.set_5g, "\"ssid\":\"MainNet\"") != NULL);
	assert(strstr(srv.set_5g, "\"encryption\":\"sae-compat\"") != NULL);
	assert(strstr(srv.set_5g, "\"ieee80211w\":\"0\"") != NULL);
	assert(strstr(srv.set_5g, "\"gcmp256\":\"1\"") != NULL);
	assert(strstr(srv.set_5g, "\"sae_ext_key\":\"1\"") != NULL);
	assert(strstr(srv.set_5g, "\"ft_psk_generate_local\":\"0\"") != NULL);

	/* Polish-3 2B P1 #1: select plain default_radio0, convert in-place to MLD, re-probe -> cache cleared & zero uci.set/iwinfo */
	srv.mode = 2;
	srv.uci_get_calls = 0U;
	srv.wifi_status_calls = 0U;
	srv.iwinfo_calls = 0U;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	memset(&nd, 0, sizeof(nd));
	memcpy(nd.al_mac, mac_c, 6U);
	(void)snprintf(nd.proto_id, sizeof(nd.proto_id), "owrt_ubus");
	nd.online = true;
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 60 && strcmp(nd.tx_status, "synced") != 0; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_set_calls == 1U);
	assert(strstr(srv.set_2g, "\"ieee80211r\":\"1\"") != NULL);

	srv.mode = 3;
	srv.uci_get_calls = 0U;
	srv.wifi_status_calls = 0U;
	srv.iwinfo_calls = 0U;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 40; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_get_calls >= 1U);
	assert(srv.wifi_status_calls >= 1U);
	assert(srv.iwinfo_calls == 0U);
	assert(srv.uci_set_calls == 0U);
	assert(srv.set_2g[0] == '\0');

	/* Codex 2B P1 #1 (Root Cause A): uci.get excludes default_radio0, wifi.status omits MLD markers -> zero uci.set/iwinfo */
	srv.mode = 4;
	srv.uci_get_calls = 0U;
	srv.wifi_status_calls = 0U;
	srv.iwinfo_calls = 0U;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	memset(&nd, 0, sizeof(nd));
	memcpy(nd.al_mac, mac_d, 6U);
	(void)snprintf(nd.proto_id, sizeof(nd.proto_id), "owrt_ubus");
	nd.online = true;
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 40; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_get_calls >= 1U);
	assert(srv.wifi_status_calls >= 1U);
	assert(srv.iwinfo_calls == 0U);
	assert(srv.uci_set_calls == 0U);
	assert(srv.set_2g[0] == '\0');

	/* Codex 2B P1 #1 (Root Cause B): pending_sync raised mid-poll during IWINFO_2G must refresh uci.get before uci.set */
	srv.mode = 2;
	srv.uci_get_calls = 0U;
	srv.wifi_status_calls = 0U;
	srv.iwinfo_calls = 0U;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	for (i = 0; i < 60 && strcmp(nd.tx_status, "synced") != 0; ++i) {
		m5_owrt_pump_srv(&srv);
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	}
	assert(srv.uci_set_calls == 1U);

	/* Start periodic poll and pause right when IWINFO_2G request is pending on srv_fd */
	hapi.now_ms += 6000ULL;
	zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
	m5_owrt_pump_srv(&srv); /* replies to wifi.status */
	hapi.now_ms += 100ULL;
	zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U); /* sends iwinfo.info */
	{
		char peek[1024];
		ssize_t pr = recv(srv.srv_fd, peek, sizeof(peek) - 1U, MSG_PEEK);
		assert(pr > 0);
		peek[pr] = '\0';
		assert(strstr(peek, "\"iwinfo\"") != NULL);
	}
	/* Now convert default_radio0 to MLD in uci.get (unmarked in wifi.status) and raise pending_sync mid-IWINFO_2G */
	srv.mode = 4;
	srv.uci_get_calls = 0U;
	srv.wifi_status_calls = 0U;
	srv.iwinfo_calls = 0U;
	srv.uci_set_calls = 0U;
	srv.set_2g[0] = '\0';
	srv.track_next_rpc = false;
	srv.first_rpc_after_iwinfo[0] = '\0';
	assert(zmeshd_ir_exec_action(&ir, &hapi, &nd, &act) == ZMESH_OK);
	m5_owrt_pump_srv(&srv); /* replies to the in-flight iwinfo.info */
	assert(srv.iwinfo_calls == 1U);
	srv.iwinfo_calls = 0U;
	srv.track_next_rpc = true;
	for (i = 0; i < 40; ++i) {
		hapi.now_ms += 100ULL;
		zmeshd_ir_dispatch_tick(&ir, &hapi, &nd, 1U);
		m5_owrt_pump_srv(&srv);
	}
	srv.track_next_rpc = false;
	assert(strcmp(srv.first_rpc_after_iwinfo, "uci.get") == 0);
	assert(srv.uci_get_calls >= 1U);
	assert(srv.wifi_status_calls >= 1U);
	assert(srv.iwinfo_calls == 0U);
	assert(srv.uci_set_calls == 0U);
	assert(srv.set_2g[0] == '\0');

	if (srv.srv_fd >= 0)
		(void)close(srv.srv_fd);
	zmesh_owrt_ubus_set_test_dialer(NULL, NULL);
	zmeshd_ir_destroy(&ir);
	printf("[PASS] M5-OWRT-2B: MLD/MLO skipped + split_band empty ssid_5g preserves 5G sae-compat\n");
}
#endif

int main(void)
{
	char ucode_bin[256] = "";

	assert(find_host_ucode(ucode_bin, sizeof(ucode_bin)));
	test_m5_r1_zero_wire_key_and_vectors(ucode_bin);
	test_m5_r2_and_r4_ucode_ft_sae_and_luci(ucode_bin);
	test_sync_local_wifi_mlo_guard(ucode_bin);
#ifdef ZMESH_BUILTIN_MOD_OWRT_UBUS
	test_owrt_mlo_and_split_5g_overrides();
#endif
	test_m5_r3_and_t3_gating_and_roam_status();
	printf("=== ALL M5 L3 802.11r AUTO-GATING, FT-SAE, LUCI & OBSERVABILITY TESTS PASSED ===\n");
	return 0;
}
