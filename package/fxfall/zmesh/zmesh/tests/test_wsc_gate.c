/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_wsc_gate.c — Counter-proof suite for 1905 WSC M2 enrollment gate (#388)
 */
#define ZMESHD_NO_MAIN 1
#include "../src/daemon/zmeshd_main.c"

#include <assert.h>
#include <sys/stat.h>

static void mkdir_p(const char *path)
{
	char tmp[256];
	char *p;

	(void)snprintf(tmp, sizeof(tmp), "%s", path);
	for (p = tmp + 1; *p; ++p) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

static void write_file_str(const char *path, const char *s)
{
	FILE *fp = fopen(path, "w");
	assert(fp != NULL);
	fputs(s, fp);
	fclose(fp);
}

static void write_fdb_entry(const char *path, const uint8_t mac[6],
			    uint16_t port_no, uint8_t is_local, uint32_t age_cs)
{
	uint8_t rec[16];
	FILE *fp;

	memset(rec, 0, sizeof(rec));
	memcpy(rec, mac, 6U);
	rec[6] = (uint8_t)(port_no & 0xFFU);
	rec[7] = is_local;
	memcpy(rec + 8, &age_cs, sizeof(age_cs));
	rec[12] = (uint8_t)((port_no >> 8) & 0xFFU);

	fp = fopen(path, "wb");
	assert(fp != NULL);
	assert(fwrite(rec, 1U, sizeof(rec), fp) == sizeof(rec));
	fclose(fp);
}

int main(void)
{
	char root[128], state_dir[160], conf_path[180], sys_dir[200], p[256];
	struct zmeshd_state *st, *st2;
	struct stat sb;
	const uint8_t m_unk[6]   = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	const uint8_t m_pair[6]  = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
	const uint8_t m_fttr[6]  = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02 };
	const uint8_t m_stale[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03 };
	const char *reason = NULL;

	(void)snprintf(root, sizeof(root), "/tmp/zmesh-wsc-gate-%ld", (long)getpid());
	(void)snprintf(state_dir, sizeof(state_dir), "%s/state", root);
	(void)snprintf(conf_path, sizeof(conf_path), "%s/zmeshd.json", root);
	(void)snprintf(sys_dir, sizeof(sys_dir), "%s/sysroot", root);
	mkdir_p(root);
	assert(setenv("ZMESH_STATE_DIR", state_dir, 1) == 0);
	assert(setenv("ZMESH_SYSFS_ROOT", sys_dir, 1) == 0);

	/* 1. Default wps_gate=true + pairing closed -> reject unknown MAC */
	st = zmeshd_state_alloc();
	assert(st != NULL);
	assert(st->wps_gate);
	assert(!wsc_m1_admit(st, m_unk, m_unk, &reason));
	assert(strcmp(reason, "denied") == 0);

	/* 2. Open pairing window -> admit + persist 0600 enrolled file */
	st->pair_until_ms = zmesh_mono_ms() + 60000ULL;
	assert(wsc_m1_admit(st, m_pair, m_pair, &reason));
	assert(strcmp(reason, "pairing") == 0);
	st->pair_until_ms = 0ULL;
	assert(stat(st->enroll_path, &sb) == 0);
	assert((sb.st_mode & 0777) == 0600);

	/* 3. Reboot persistence: fresh state loads enrolled file and admits m_pair */
	st2 = zmeshd_state_alloc();
	assert(st2 != NULL);
	enrolled_load(st2);
	assert(wsc_m1_admit(st2, m_pair, m_pair, &reason));
	assert(strcmp(reason, "enrolled") == 0);
	assert(!wsc_m1_admit(st2, m_unk, m_unk, &reason));

	/* 4. Unbind removes MAC from enrolled list and disk */
	enrolled_remove(st2, m_pair);
	assert(!wsc_m1_admit(st2, m_pair, m_pair, &reason));
	zmeshd_state_free(st2);

	/* 5. SIGHUP JSON config: load trusted_ports=["fttr0"], wps_gate_1905=1 */
	write_file_str(conf_path,
		       "{\n"
		       "  \"wps_gate_1905\": 1,\n"
		       "  \"trusted_ports\": [\"fttr0\", \"eth4\"]\n"
		       "}\n");
	assert(load_json_config(st, conf_path));
	assert(st->wps_gate);
	assert(st->trusted_port_count == 2U);
	assert(strcmp(st->trusted_ports[0], "fttr0") == 0);

	/* 6. Active FDB on trusted port fttr0 (age 100 < 30000 cs) -> admit & auto-enroll */
	(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/bridge", sys_dir);
	mkdir_p(p);
	(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/bridge/ageing_time", sys_dir);
	write_file_str(p, "30000\n");
	(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/fttr0", sys_dir);
	mkdir_p(p);
	(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/fttr0/port_no", sys_dir);
	write_file_str(p, "0x7\n");
	(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brforward", sys_dir);
	write_fdb_entry(p, m_fttr, 7U, 0U, 100U);

	assert(wsc_m1_admit(st, m_fttr, m_fttr, &reason));
	assert(strcmp(reason, "trusted_port") == 0);
	assert(enrolled_has(st, m_fttr));

	/* 7. Stale FDB entry (age 35000 >= 30000 cs) on trusted port -> REJECT */
	write_fdb_entry(p, m_stale, 7U, 0U, 35000U);
	assert(!wsc_m1_admit(st, m_stale, m_stale, &reason));
	assert(strcmp(reason, "denied") == 0);

	/* 8. SIGHUP JSON toggle wps_gate_1905=0 -> gate_off admits unknown MAC */
	write_file_str(conf_path,
		       "{\n"
		       "  \"wps_gate_1905\": 0,\n"
		       "  \"trusted_ports\": []\n"
		       "}\n");
	assert(load_json_config(st, conf_path));
	assert(!st->wps_gate);
	assert(st->trusted_port_count == 0U);
	assert(wsc_m1_admit(st, m_unk, m_unk, &reason));
	assert(strcmp(reason, "gate_off") == 0);

	/* 8b. Trusted-ports-only reload skips intent/FT changes; cfg_changed detects tp-only edits */
	{
		bool changed = true;
		write_file_str(conf_path,
			       "{\n"
			       "  \"encryption\": \"psk2\",\n"
			       "  \"wps_gate_1905\": 0,\n"
			       "  \"trusted_ports\": [\"fttr0\"]\n"
			       "}\n");
		assert(load_json_config_ex(st, conf_path, &changed));
		assert(changed);
		assert(st->intent.akm_mask == ZMESH_AKM_PSK2);
		/* Only trusted_ports changes -> cfg_changed MUST be false */
		write_file_str(conf_path,
			       "{\n"
			       "  \"encryption\": \"psk2\",\n"
			       "  \"wps_gate_1905\": 0,\n"
			       "  \"trusted_ports\": [\"fttr0\", \"eth4\"]\n"
			       "}\n");
		assert(load_json_config_ex(st, conf_path, &changed));
		assert(!changed && st->trusted_port_count == 2U);
		/* Remote-only runtime change to OPEN must NOT be clobbered by trusted-ports-only refresh */
		st->intent.akm_mask = ZMESH_AKM_OPEN;
		write_file_str(conf_path,
			       "{\n"
			       "  \"encryption\": \"psk2\",\n"
			       "  \"wps_gate_1905\": 0,\n"
			       "  \"trusted_ports\": [\"fttr0\"]\n"
			       "}\n");
		assert(load_json_trusted_ports_only(st, conf_path));
		assert(st->trusted_port_count == 1U &&
		       strcmp(st->trusted_ports[0], "fttr0") == 0 &&
		       st->intent.akm_mask == ZMESH_AKM_OPEN);
	}

	/* 9. #386 split-band SIGHUP JSON load + WSC M1->M2 per-band credential verification
	 *    + #393 global ubus_pass must NOT set has_explicit=true for passive LLDP peers */
	{
		struct zmesh_node_cred cred;
		const uint8_t ruid[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
		uint8_t m1[1024], m2[1536];
		size_t m1_len = 0U, m2_len = 0U;
		struct zmesh_cmdu_hdr hdr;
		struct zmesh_tlv_index tlvs;
		const struct zmesh_tlv_span *wsc_tlv;
		struct zmesh_wsc_session *enr = calloc(1U, sizeof(*enr));
		struct zmesh_wsc_session *reg = calloc(1U, sizeof(*reg));
		struct zmesh_intent_ir got;

		assert(enr && reg);
		write_file_str(conf_path,
			       "{\n"
			       "  \"ssid\": \"Home-2G\",\n"
			       "  \"passphrase\": \"pass2g2g\",\n"
			       "  \"encryption\": \"psk2\",\n"
			       "  \"smart_connect\": 0,\n"
			       "  \"ssid_5g\": \"Home-5G\",\n"
			       "  \"passphrase_5g\": \"pass5g5g\",\n"
			       "  \"encryption_5g\": \"sae-mixed\",\n"
			       "  \"ubus_pass\": \"global_secret\"\n"
			       "}\n");
		assert(load_json_config(st, conf_path));
		assert(st->intent.split_band);
		assert(strcmp(st->intent.ssid_5g, "Home-5G") == 0);
		assert(strcmp(st->intent.passphrase_5g, "pass5g5g") == 0);

		/* #393 counterproof: global fallback ubus_pass must keep has_explicit=false */
		assert(host_get_node_cred(st, m_unk, "192.168.1.99", &cred));
		assert(!cred.has_explicit);

		/* 9a. 5G radio M1 (peer_rf_bands=0x02) -> receives Home-5G / pass5g5g */
		assert(zmesh_wsc_build_m1_cmdu(enr, m_unk, ruid, 1U, NULL, m1, sizeof(m1), &m1_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m1, m1_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		assert(wsc_tlv && zmesh_wsc_parse_m1_tlv(wsc_tlv->val, wsc_tlv->len, reg) == ZMESH_OK);
		reg->peer_rf_bands = 0x02U;
		assert(zmesh_wsc_build_m2_cmdu(reg, ruid, &st->intent, 1U, NULL, m2, sizeof(m2), &m2_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m2, m2_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		memset(&got, 0, sizeof(got));
		assert(wsc_tlv && zmesh_wsc_parse_m2_tlv(enr, wsc_tlv->val, wsc_tlv->len, &got) == ZMESH_OK);
		assert(strcmp(got.ssid, "Home-5G") == 0);
		assert(strcmp(got.passphrase, "pass5g5g") == 0);

		/* 9b. 2.4G radio M1 (peer_rf_bands=0x01) -> receives Home-2G / pass2g2g */
		memset(enr, 0, sizeof(*enr));
		memset(reg, 0, sizeof(*reg));
		assert(zmesh_wsc_build_m1_cmdu(enr, m_unk, ruid, 2U, NULL, m1, sizeof(m1), &m1_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m1, m1_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		assert(wsc_tlv && zmesh_wsc_parse_m1_tlv(wsc_tlv->val, wsc_tlv->len, reg) == ZMESH_OK);
		reg->peer_rf_bands = 0x01U;
		assert(zmesh_wsc_build_m2_cmdu(reg, ruid, &st->intent, 2U, NULL, m2, sizeof(m2), &m2_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m2, m2_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		memset(&got, 0, sizeof(got));
		assert(wsc_tlv && zmesh_wsc_parse_m2_tlv(enr, wsc_tlv->val, wsc_tlv->len, &got) == ZMESH_OK);
		assert(strcmp(got.ssid, "Home-2G") == 0);
		assert(strcmp(got.passphrase, "pass2g2g") == 0);

		/* 9c. Combined 0x03 M1 -> safely falls back to primary SSID */
		memset(enr, 0, sizeof(*enr));
		memset(reg, 0, sizeof(*reg));
		assert(zmesh_wsc_build_m1_cmdu(enr, m_unk, ruid, 3U, NULL, m1, sizeof(m1), &m1_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m1, m1_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		assert(wsc_tlv && zmesh_wsc_parse_m1_tlv(wsc_tlv->val, wsc_tlv->len, reg) == ZMESH_OK);
		reg->peer_rf_bands = 0x03U;
		assert(zmesh_wsc_build_m2_cmdu(reg, ruid, &st->intent, 3U, NULL, m2, sizeof(m2), &m2_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m2, m2_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		memset(&got, 0, sizeof(got));
		assert(wsc_tlv && zmesh_wsc_parse_m2_tlv(enr, wsc_tlv->val, wsc_tlv->len, &got) == ZMESH_OK);
		assert(strcmp(got.ssid, "Home-2G") == 0);

		/* 9d. Toggle Smart Connect ON via SIGHUP -> 5G radio receives unified Home-2G */
		write_file_str(conf_path, "{\n  \"smart_connect\": 1\n}\n");
		assert(load_json_config(st, conf_path));
		assert(!st->intent.split_band);
		memset(enr, 0, sizeof(*enr));
		memset(reg, 0, sizeof(*reg));
		assert(zmesh_wsc_build_m1_cmdu(enr, m_unk, ruid, 4U, NULL, m1, sizeof(m1), &m1_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m1, m1_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		assert(wsc_tlv && zmesh_wsc_parse_m1_tlv(wsc_tlv->val, wsc_tlv->len, reg) == ZMESH_OK);
		reg->peer_rf_bands = 0x02U;
		assert(zmesh_wsc_build_m2_cmdu(reg, ruid, &st->intent, 4U, NULL, m2, sizeof(m2), &m2_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m2, m2_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		memset(&got, 0, sizeof(got));
		assert(wsc_tlv && zmesh_wsc_parse_m2_tlv(enr, wsc_tlv->val, wsc_tlv->len, &got) == ZMESH_OK);
		assert(strcmp(got.ssid, "Home-2G") == 0);

		/* 9e. Split-band open 5G (empty passphrase_5g) must NOT leak 2.4G passphrase */
		write_file_str(conf_path,
			       "{\n"
			       "  \"ssid\": \"Home-2G\",\n"
			       "  \"passphrase\": \"pass2g2g\",\n"
			       "  \"encryption\": \"psk2\",\n"
			       "  \"smart_connect\": 0,\n"
			       "  \"ssid_5g\": \"Home-5G-Open\",\n"
			       "  \"passphrase_5g\": \"\",\n"
			       "  \"encryption_5g\": \"none\"\n"
			       "}\n");
		assert(load_json_config(st, conf_path));
		assert(st->intent.split_band);
		memset(enr, 0, sizeof(*enr));
		memset(reg, 0, sizeof(*reg));
		assert(zmesh_wsc_build_m1_cmdu(enr, m_unk, ruid, 5U, NULL, m1, sizeof(m1), &m1_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m1, m1_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		assert(wsc_tlv && zmesh_wsc_parse_m1_tlv(wsc_tlv->val, wsc_tlv->len, reg) == ZMESH_OK);
		reg->peer_rf_bands = 0x02U;
		assert(zmesh_wsc_build_m2_cmdu(reg, ruid, &st->intent, 5U, NULL, m2, sizeof(m2), &m2_len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(m2, m2_len, &hdr, &tlvs) == ZMESH_OK);
		wsc_tlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_WSC);
		memset(&got, 0, sizeof(got));
		assert(wsc_tlv && zmesh_wsc_parse_m2_tlv(enr, wsc_tlv->val, wsc_tlv->len, &got) == ZMESH_OK);
		assert(strcmp(got.ssid, "Home-5G-Open") == 0);
		assert(got.passphrase[0] == '\0');

		free(enr);
		free(reg);
	}

	/* 10. Issue #36 item #4: Foreign EasyMesh-R1 advertising SupportedService=Controller
	 *     MUST NOT flap role="controller" or managed=true in zmesh.nodes.list / zmesh.status */
	{
		struct zmeshd_state *st_em = zmeshd_state_alloc();
		uint8_t cmdu[512];
		size_t clen = 0U;
		struct zmesh_cmdu_writer cw;
		const uint8_t local_al[6] = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01 };
		const uint8_t peer_al[6]  = { 0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x11 };
		const uint8_t svc_ctrl_only[2] = { 1U, ZMESH_MAP_SVC_CONTROLLER };
		const uint8_t svc_dual[3]      = { 2U, ZMESH_MAP_SVC_CONTROLLER, ZMESH_MAP_SVC_AGENT };
		char json_buf[8192];

		assert(st_em != NULL);
		zmeshd_ir_register_builtins(&st_em->ir);
		memcpy(st_em->net.local_mac, local_al, 6U);
		st_em->role = ZMESH_ROLE_CONTROLLER;

		/* 10a. Peer sends TOPO_RESPONSE claiming SupportedService=[Controller] */
		zmesh_cmdu_init(&cw, cmdu, sizeof(cmdu), ZMESH_CMDU_TOPO_RESPONSE, 41U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&cw, ZMESH_TLV_AL_MAC, peer_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&cw, ZMESH_TLV_SUPPORTED_SERVICE,
					  svc_ctrl_only, sizeof(svc_ctrl_only)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&cw, &clen) == ZMESH_OK);
		assert(process_rx_cmdu(st_em, peer_al, local_al, ZMESH_ETH_P_1905,
				       cmdu, clen, NULL) == ZMESH_OK);
		assert(st_em->node_count == 1U);
		assert(st_em->nodes[0].role == ZMESH_ROLE_AGENT);
		assert(!st_em->nodes[0].encrypted_ready && !st_em->nodes[0].ssh_managed);

		/* 10b. Peer sends dual-role SupportedService=[Controller, Agent] -> still agent */
		zmesh_cmdu_init(&cw, cmdu, sizeof(cmdu), ZMESH_CMDU_TOPO_RESPONSE, 42U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&cw, ZMESH_TLV_AL_MAC, peer_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&cw, ZMESH_TLV_SUPPORTED_SERVICE,
					  svc_dual, sizeof(svc_dual)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&cw, &clen) == ZMESH_OK);
		assert(process_rx_cmdu(st_em, peer_al, local_al, ZMESH_ETH_P_1905,
				       cmdu, clen, NULL) == ZMESH_OK);
		assert(st_em->nodes[0].role == ZMESH_ROLE_AGENT);

		/* 10c. JSON-RPC nodes.list & status emit role=agent, managed=false, nodes_total=0, discovered_count=1 */
		memset(json_buf, 0, sizeof(json_buf));
		assert(format_nodes_json(st_em, json_buf, sizeof(json_buf)) > 0U);
		assert(strstr(json_buf, "\"role\":\"agent\"") != NULL);
		assert(strstr(json_buf, "\"role\":\"controller\"") == NULL);
		assert(strstr(json_buf, "\"managed\":false") != NULL);

		memset(json_buf, 0, sizeof(json_buf));
		rpc_handle_status(st_em, json_buf, sizeof(json_buf));
		assert(strstr(json_buf, "\"nodes_total\":0") != NULL);
		assert(strstr(json_buf, "\"nodes_online\":0") != NULL);
		assert(strstr(json_buf, "\"discovered_count\":1") != NULL);

		zmeshd_state_free(st_em);
	}

	zmeshd_state_free(st);
	printf("[PASS] WSC M2 enrollment gate (#388) + split-band (#386) + ubus_pass guard (#393) + EasyMesh peer role isolation (#36) verified\n");
	return 0;
}
