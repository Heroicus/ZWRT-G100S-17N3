/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_easymesh_ctrl.c — Unit tests for IEEE 1905.1 / EasyMesh R1-R2 controls,
 * EHT/Wi-Fi 7 detection, ZTE OEM capabilities, zmesh.node.action 1905 wiring,
 * zmesh.debug.frames ring buffer wraparound & JSON escaping, and parent_mac fallback.
 */
#define ZMESHD_NO_MAIN 1
#include "../src/daemon/zmeshd_main.c"

#include <assert.h>

static uint16_t rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static struct zmeshd_state *make_test_ctrl(const uint8_t ctrl_mac[6])
{
	struct zmeshd_state *st = zmeshd_state_alloc();

	assert(st != NULL);
	zmeshd_ir_register_builtins(&st->ir);
	zmeshd_net_init(&st->net, "br-lan", 0U);
	memcpy(st->net.local_mac, ctrl_mac, 6U);
	st->net.l2_active = true;
	st->net.l2_fd = 0; /* non-Linux send_l2 writes frame into st->net.tx_buf */
	st->role = ZMESH_ROLE_CONTROLLER;
	st->wps_gate = false;
	(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "ZWRT-Mesh");
	(void)snprintf(st->intent.passphrase, sizeof(st->intent.passphrase), "TestPass1234!");
	return st;
}

static void free_test_ctrl(struct zmeshd_state *st)
{
	st->net.l2_fd = -1;
	st->net.l2_active = false;
	zmeshd_state_free(st);
}

/* 1. 0x8006 CHAN_SEL_REQ builder (opclass + channel + optional 0x8D TxPower Limit) & 0x8007 parser */
static void test_chan_sel_req_and_resp(void)
{
	const uint8_t ruid[6] = { 'M', 'A', 'P', '5', 'G', 'L' };
	const uint8_t ruid2[6] = { 'M', 'A', 'P', '2', '4', 'G' };
	uint8_t buf[512];
	size_t len = 0U;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	const struct zmesh_tlv_span *cp, *tpl;

	/* Opclass mapping checks */
	assert(zmesh_1905_calc_chan_opclass(0U, 6U, 20U) == 81U);
	assert(zmesh_1905_calc_chan_opclass(0U, 1U, 40U) == 83U);
	assert(zmesh_1905_calc_chan_opclass(0U, 11U, 40U) == 84U);
	assert(zmesh_1905_calc_chan_opclass(1U, 36U, 20U) == 115U);
	assert(zmesh_1905_calc_chan_opclass(1U, 52U, 20U) == 118U);
	assert(zmesh_1905_calc_chan_opclass(1U, 100U, 20U) == 121U);
	assert(zmesh_1905_calc_chan_opclass(1U, 149U, 20U) == 124U);
	assert(zmesh_1905_calc_chan_opclass(1U, 165U, 20U) == 125U);
	assert(zmesh_1905_calc_chan_opclass(1U, 36U, 40U) == 116U);
	assert(zmesh_1905_calc_chan_opclass(1U, 40U, 40U) == 117U);
	assert(zmesh_1905_calc_chan_opclass(1U, 149U, 40U) == 126U);
	assert(zmesh_1905_calc_chan_opclass(1U, 153U, 40U) == 127U);
	assert(zmesh_1905_calc_chan_opclass(1U, 36U, 80U) == 128U);
	assert(zmesh_1905_calc_chan_opclass(1U, 36U, 160U) == 129U);

	/* 5G 80MHz ch 36 (center 42) + txpower 20 dBm */
	assert(zmesh_1905_build_chan_sel_req(buf, sizeof(buf), &len, 0x0042U,
					     ruid, 128U, 36U, 20U) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_CHAN_SEL_REQ);
	assert(hdr.mid == 0x0042U);

	cp = zmesh_tlv_find(&tlvs, ZMESH_TLV_CHANNEL_PREF);
	assert(cp != NULL && cp->len > 10U);
	assert(memcmp(cp->val, ruid, 6U) == 0);
	/* First opclass entry: oc=128, nch=1, ch=42 (center for ch 36), pref=0xF0 (score 15) */
	assert(cp->val[6] >= 4U);
	assert(cp->val[7] == 128U && cp->val[8] == 1U && cp->val[9] == 42U && cp->val[10] == 0xF0U);
	/* Second entry: oc=128, non-target 5 channels, pref=0x00 (score 0) */
	assert(cp->val[11] == 128U && cp->val[12] == 5U && cp->val[18] == 0x00U);

	/* Transmit Power Limit TLV (0x8D): 6B ruid + 20 dBm */
	tpl = zmesh_tlv_find(&tlvs, ZMESH_TLV_TX_POWER_LIMIT);
	assert(tpl != NULL && tpl->len == 7U);
	assert(memcmp(tpl->val, ruid, 6U) == 0 && tpl->val[6] == 20U);

	/* 2.4G 20MHz ch 6 with txpower=0 -> 0x8D MUST be omitted */
	assert(zmesh_1905_build_chan_sel_req(buf, sizeof(buf), &len, 0x0043U,
					     ruid2, 81U, 6U, 0U) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	cp = zmesh_tlv_find(&tlvs, ZMESH_TLV_CHANNEL_PREF);
	assert(cp != NULL && memcmp(cp->val, ruid2, 6U) == 0);
	assert(cp->val[7] == 81U && cp->val[8] == 1U && cp->val[9] == 6U && cp->val[10] == 0xF0U);
	assert(cp->val[11] == 81U && cp->val[12] == 12U && cp->val[25] == 0x00U);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_TX_POWER_LIMIT) == NULL);

	/* Parse 0x8007 Channel Selection Response (TLV 0x8E) */
	{
		struct zmesh_cmdu_writer w;
		uint8_t r1[7], r2[7];
		struct zmesh_chan_sel_resp_item items[4];

		memcpy(r1, ruid, 6U);  r1[6] = 0x00U; /* Accept */
		memcpy(r2, ruid2, 6U); r2[6] = 0x02U; /* Decline */
		zmesh_cmdu_init(&w, buf, sizeof(buf), ZMESH_CMDU_CHAN_SEL_RESP, 0x0042U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_CHAN_SEL_RESP, r1, 7U) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_CHAN_SEL_RESP, r2, 7U) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &len) == ZMESH_OK);
		assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
		assert(zmesh_1905_parse_chan_sel_resp(&tlvs, items, 4U) == 2U);
		assert(memcmp(items[0].ruid, ruid, 6U) == 0 && items[0].status_code == 0x00U);
		assert(memcmp(items[1].ruid, ruid2, 6U) == 0 && items[1].status_code == 0x02U);
	}
	printf("[PASS] 0x8006 CHAN_SEL_REQ (0x8B + 0x8D) & 0x8007 CHAN_SEL_RESP codec\n");
}

/* 2. 0x8016 CLIENT_ASSOC_CTRL_REQ builder (block + unblock) */
static void test_client_assoc_ctrl(void)
{
	const uint8_t bssid[6] = { 0x78, 0x52, 0x37, 0x11, 0x22, 0x33 };
	const uint8_t sta[6]   = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
	uint8_t buf[128];
	size_t len = 0U;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	const struct zmesh_tlv_span *t;

	/* Block for 90s */
	assert(zmesh_1905_build_client_assoc_ctrl(buf, sizeof(buf), &len, 0x0055U,
						  bssid, true, 90U, sta) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_CLIENT_ASSOC_CTRL_REQ);
	assert(hdr.mid == 0x0055U);
	t = zmesh_tlv_find(&tlvs, ZMESH_TLV_CLIENT_ASSOC_CTRL_REQ);
	assert(t != NULL && t->len == 16U);
	assert(memcmp(t->val, bssid, 6U) == 0);
	assert(t->val[6] == 0x00U); /* Block */
	assert(rd_be16(t->val + 7U) == 90U);
	assert(t->val[9] == 1U);
	assert(memcmp(t->val + 10U, sta, 6U) == 0);

	/* Unblock (validity period zeroed per Multi-AP 17.2.33) */
	assert(zmesh_1905_build_client_assoc_ctrl(buf, sizeof(buf), &len, 0x0056U,
						  bssid, false, 60U, sta) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	t = zmesh_tlv_find(&tlvs, ZMESH_TLV_CLIENT_ASSOC_CTRL_REQ);
	assert(t != NULL && t->len == 16U);
	assert(t->val[6] == 0x01U); /* Unblock */
	assert(rd_be16(t->val + 7U) == 0U);
	assert(t->val[9] == 1U);
	assert(memcmp(t->val + 10U, sta, 6U) == 0);
	printf("[PASS] 0x8016 CLIENT_ASSOC_CTRL_REQ (TLV 0x9D) block & unblock\n");
}

/* 3. 0x8003 MAP_POLICY_CFG_REQ builder (0x89 Steering Policy + 0x8A Metric Reporting Policy) */
static void test_map_policy_cfg_builder(void)
{
	struct zmesh_radio_ir rads[2];
	struct zmesh_map_policy_cfg cfg;
	uint8_t buf[256];
	size_t len = 0U;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	const struct zmesh_tlv_span *sp, *mp;

	memset(rads, 0, sizeof(rads));
	rads[0].present = true;
	rads[0].band = 0U;
	memcpy(rads[0].ruid, "MAP24G", 6U);
	rads[1].present = true;
	rads[1].band = 1U;
	memcpy(rads[1].ruid, "MAP5GL", 6U);

	memset(&cfg, 0, sizeof(cfg));
	cfg.rpt_interval_sec = 15U;
	cfg.rssi_thr_2g_dbm  = -78; /* RCPI = (-78 + 110) * 2 = 64 */
	cfg.rssi_thr_5g_dbm  = -72; /* RCPI = (-72 + 110) * 2 = 76 */
	cfg.rcpi_hyst_db     = 8U;  /* 16 */
	cfg.chan_util_thresh = 80U; /* 204 */
	cfg.steer_policy     = 0U;

	assert(zmesh_1905_build_map_policy_cfg(buf, sizeof(buf), &len, 0x0066U,
					       rads, 2U, &cfg) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_MAP_POLICY_CFG_REQ);

	sp = zmesh_tlv_find(&tlvs, ZMESH_TLV_STEERING_POLICY);
	assert(sp != NULL && sp->len == 3U + 2U * 9U);
	assert(sp->val[0] == 0U && sp->val[1] == 0U && sp->val[2] == 2U);
	assert(memcmp(sp->val + 3U, "MAP24G", 6U) == 0);
	assert(sp->val[9] == 0U && sp->val[10] == 204U && sp->val[11] == 64U);
	assert(memcmp(sp->val + 12U, "MAP5GL", 6U) == 0);
	assert(sp->val[18] == 0U && sp->val[19] == 204U && sp->val[20] == 76U);

	mp = zmesh_tlv_find(&tlvs, ZMESH_TLV_METRIC_RPT_POLICY);
	assert(mp != NULL && mp->len == 2U + 2U * 10U);
	assert(mp->val[0] == 15U && mp->val[1] == 2U);
	assert(memcmp(mp->val + 2U, "MAP24G", 6U) == 0);
	assert(mp->val[8] == 64U && mp->val[9] == 16U && mp->val[10] == 204U && mp->val[11] == 0xC0U);
	assert(memcmp(mp->val + 12U, "MAP5GL", 6U) == 0);
	assert(mp->val[18] == 76U && mp->val[19] == 16U && mp->val[20] == 204U && mp->val[21] == 0xC0U);
	printf("[PASS] 0x8003 MAP_POLICY_CFG_REQ (TLV 0x89 + TLV 0x8A per-band thresholds)\n");
}

/* 4. EHT/Wi-Fi 7 detection (0xD4 / 0xC7 / 0xB3>=6), 0x8005 Chan Pref summary & 0x96 raw rates */
static void test_eht_chan_pref_and_sta_metrics(void)
{
	const uint8_t ruid5[6] = { 'M', 'A', 'P', '5', 'G', 'L' };
	const uint8_t ruid2[6] = { 'M', 'A', 'P', '2', '4', 'G' };
	struct zmesh_node_ir nd_w7, nd_w6;
	struct zmesh_cmdu_writer w;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	uint8_t buf[512];
	size_t len = 0U;

	/* Wi-Fi 7 BE3600 (max 160 MHz + TLV 0xD4 Wi-Fi 7 Agent Caps) -> EHT160 */
	memset(&nd_w7, 0, sizeof(nd_w7));
	zmesh_cmdu_init(&w, buf, sizeof(buf), ZMESH_CMDU_AP_CAP_REPORT, 1U, ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t rbc5[11] = { 'M','A','P','5','G','L', 4U, 1U, 129U, 23U, 0U };
		uint8_t he5[13]  = { 'M','A','P','5','G','L', 4U, 0,0,0,0, 0x21U, 0x00U };
		uint8_t w7cap[8] = { 2U, 2U, 1U, 0U, 0U, 0U, 0U, 0U };
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_RADIO_BASIC_CAPS, rbc5, sizeof(rbc5)) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_HE_CAPS, he5, sizeof(he5)) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_WIFI7_AGENT_CAPS, w7cap, sizeof(w7cap)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &len) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	zmesh_1905_extract_topo_tlvs(&tlvs, &nd_w7);
	assert(nd_w7.radio_count == 1U);
	assert(nd_w7.radios[0].bw_mhz == 160U);
	assert(strcmp(nd_w7.radios[0].htmode, "EHT160") == 0);

	/* Subsequent 0x0003 reporting 0x0108 must NOT downgrade EHT160 back to HE160 */
	zmesh_cmdu_init(&w, buf, sizeof(buf), ZMESH_CMDU_TOPO_RESPONSE, 2U, ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t di[7 + 9] = { 0x78,0x52,0x37,0x01,0x02,0x03, 1U,
				      'M','A','P','5','G','L', 0x01U, 0x08U, 0U };
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_DEVICE_INFO, di, sizeof(di)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &len) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	zmesh_1905_extract_topo_tlvs(&tlvs, &nd_w7);
	assert(strcmp(nd_w7.radios[0].htmode, "EHT160") == 0);

	/* Pure Wi-Fi 6 node (0x88 + 0xB3=2, NO 0xD4/0xC7) preserves HE160 */
	memset(&nd_w6, 0, sizeof(nd_w6));
	zmesh_cmdu_init(&w, buf, sizeof(buf), ZMESH_CMDU_AP_CAP_REPORT, 3U, ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t rbc5[11] = { 'M','A','P','5','G','L', 4U, 1U, 129U, 23U, 0U };
		uint8_t he5[13]  = { 'M','A','P','5','G','L', 4U, 0,0,0,0, 0x21U, 0x00U };
		uint8_t prof2 = ZMESH_MAP_PROFILE_R2;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_RADIO_BASIC_CAPS, rbc5, sizeof(rbc5)) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_HE_CAPS, he5, sizeof(he5)) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_MULTIAP_PROFILE, &prof2, 1U) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &len) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	zmesh_1905_extract_topo_tlvs(&tlvs, &nd_w6);
	assert(strcmp(nd_w6.radios[0].htmode, "HE160") == 0);

	/* 0x8005 Channel Preference Report parser stores per-radio chan_pref_summary */
	zmesh_cmdu_init(&w, buf, sizeof(buf), ZMESH_CMDU_CHAN_PREF_REPORT, 4U, ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t cp5[16] = {
			'M','A','P','5','G','L', 2U,
			115U, 2U, 40U, 44U, 0x00U,
			128U, 1U, 42U, 0xF0U
		};
		uint8_t cp2[7] = { 'M','A','P','2','4','G', 0U };
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_CHANNEL_PREF, cp5, sizeof(cp5)) == ZMESH_OK);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_CHANNEL_PREF, cp2, sizeof(cp2)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &len) == ZMESH_OK);
	assert(zmesh_cmdu_parse(buf, len, &hdr, &tlvs) == ZMESH_OK);
	assert(zmesh_1905_parse_chan_pref_report(&tlvs, &nd_w7) == 2U);
	assert(memcmp(nd_w7.radios[0].ruid, ruid5, 6U) == 0);
	assert(strcmp(nd_w7.radios[0].chan_pref_summary, "oc115:40/44(0),oc128:42(15)") == 0);
	assert(memcmp(nd_w7.radios[1].ruid, ruid2, 6U) == 0);
	assert(strcmp(nd_w7.radios[1].chan_pref_summary, "all(15)") == 0);

	/* TLV 0x96 raw dl/ul preservation + 0xFFFFFFFF unspecified sentinel */
	{
		struct zmesh_client_ir cli;
		uint8_t t96[26] = {
			0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01, 1U,
			0x78, 0x52, 0x37, 0x01, 0x02, 0x20,
			0x00, 0x00, 0x00, 0x05,
			0x00, 0x12, 0x4F, 0x80, /* 1200000 raw -> 1200 Mbps */
			0xFF, 0xFF, 0xFF, 0xFF, /* unspecified sentinel -> 0 Mbps */
			104U
		};
		assert(zmesh_1905_parse_sta_link_metrics(t96, sizeof(t96), &cli));
		assert(cli.raw_dl_rate == 1200000U && cli.raw_ul_rate == 0xFFFFFFFFU);
		assert(cli.tx_mbps == 1200U && cli.rx_mbps == 0U && cli.signal_dbm == -58);
	}
	printf("[PASS] EHT/Wi-Fi 7 detection, 0x8005 chan_pref_summary, 0x96 raw rates\n");
}

/* 5. zmesh.node.action 1905 wiring for zte_oem / easymesh + ZTE caps */
static void test_node_actions_1905(void)
{
	const uint8_t ctrl[6]  = { 0xD8, 0xB2, 0xAA, 0x00, 0x00, 0x01 };
	const uint8_t al[6]    = { 0x78, 0x52, 0x37, 0xAA, 0xBB, 0x01 };
	const uint8_t bss2[6]  = { 0x78, 0x52, 0x37, 0xAA, 0xBB, 0x10 };
	const uint8_t bss5[6]  = { 0x78, 0x52, 0x37, 0xAA, 0xBB, 0x20 };
	const uint8_t dstb[6]  = { 0xD8, 0xB2, 0xAA, 0x00, 0x00, 0x20 };
	const uint8_t zte_oui[3] = { 0x00, 0x19, 0xC6 };
	struct zmeshd_state *st = make_test_ctrl(ctrl);
	char resp[1024];
	uint8_t frame[256];
	size_t flen = 0U;
	struct zmesh_cmdu_writer w;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	uint64_t tx_before;

	/* Feed a ZTE OEM discovery frame and verify expanded capabilities */
	{
		uint8_t zbody[4] = { 0x02U, 0x00U, 0x01U, 0x00U };
		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_VENDOR_SPECIFIC, 1U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_put_vendor_tlv(&w, zte_oui, zbody, sizeof(zbody)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		assert(process_rx_cmdu(st, al, ctrl, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	}
	assert(st->node_count == 1U && strcmp(st->nodes[0].proto_id, "zte_oem") == 0);
	assert((st->nodes[0].caps_mask & ZMESH_CAP_STEER) != 0U);
	assert((st->nodes[0].caps_mask & ZMESH_CAP_RADIO_OVERRIDE) != 0U);
	assert((st->nodes[0].caps_mask & ZMESH_CAP_KICK) != 0U);

	/* Populate 2.4G and 5G radios on the node */
	st->nodes[0].radio_count = 2U;
	st->nodes[0].radios[0].present = true;
	st->nodes[0].radios[0].band = 0U;
	memcpy(st->nodes[0].radios[0].ruid, "MAP24G", 6U);
	memcpy(st->nodes[0].radios[0].bssid, bss2, 6U);
	st->nodes[0].radios[0].bssid_verified = true;
	st->nodes[0].radios[1].present = true;
	st->nodes[0].radios[1].band = 1U;
	memcpy(st->nodes[0].radios[1].ruid, "MAP5GL", 6U);
	memcpy(st->nodes[0].radios[1].bssid, bss5, 6U);
	st->nodes[0].radios[1].bssid_verified = true;

	/* Local target radio for steer destination channel lookup */
	st->local_hapd.radios[0].present = true;
	st->local_hapd.radios[0].band = 1U;
	st->local_hapd.radios[0].channel = 149U;
	st->local_hapd.radios[0].bw_mhz = 80U;
	memcpy(st->local_hapd.radios[0].bssid, dstb, 6U);

	/* a) wireless_sync: sends 2 unicast Renews (2.4G+5G) + 1 ZTE OEM intent = 3 frames */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"wireless_sync\"}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 3U);
	assert(memcmp(st->net.tx_buf, al, 6U) == 0);

	/* b) channel_pref_query: sends 0x8004 to al */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"channel_pref_query\"}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 1U);
	assert(memcmp(st->net.tx_buf, al, 6U) == 0);
	assert(rd_be16(st->net.tx_buf + 14U + 2U) == ZMESH_CMDU_CHAN_PREF_QUERY);

	/* c) set_radio: sends 0x8006 with 0x8B + 0x8D */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"set_radio\","
		       "\"band\":\"5G\",\"channel\":36,\"bw_mhz\":80,\"txpower\":20}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 1U);
	assert(zmesh_cmdu_parse(st->net.tx_buf + 14U, 256U, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_CHAN_SEL_REQ);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_CHANNEL_PREF) != NULL);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_TX_POWER_LIMIT) != NULL);

	/* d) map_policy: sends 0x8003 with 0x89 + 0x8A */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"map_policy\","
		       "\"rssi_2g\":-80,\"rssi_5g\":-70,\"report_interval_s\":12,\"chan_util_thresh\":75}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 1U);
	assert(zmesh_cmdu_parse(st->net.tx_buf + 14U, 256U, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_MAP_POLICY_CFG_REQ);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_STEERING_POLICY) != NULL);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_METRIC_RPT_POLICY) != NULL);

	/* e) assoc_ctrl without bssid: fans out 0x8016 across both radio BSSIDs */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"assoc_ctrl\","
		       "\"sta_mac\":\"aa:bb:cc:dd:ee:01\",\"block\":true,\"validity_sec\":45}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 2U);
	assert(zmesh_cmdu_parse(st->net.tx_buf + 14U, 128U, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_CLIENT_ASSOC_CTRL_REQ);

	/* f) assoc_ctrl with explicit bssid & block=false -> 1 unblock frame */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"assoc_ctrl\","
		       "\"sta_mac\":\"aa:bb:cc:dd:ee:01\",\"bssid\":\"78:52:37:aa:bb:20\",\"block\":false}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 1U);
	assert(zmesh_cmdu_parse(st->net.tx_buf + 14U, 128U, &hdr, &tlvs) == ZMESH_OK);
	assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_CLIENT_ASSOC_CTRL_REQ)->val[6] == 0x01U);

	/* g) steer with disassoc_imminent: true -> Hard BTM (0xE0) and dst_channel=149 */
	tx_before = st->net.tx_frames;
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"zmesh.node.action\","
		       "\"params\":{\"al_mac\":\"78:52:37:aa:bb:01\",\"action\":\"steer\","
		       "\"sta_mac\":\"aa:bb:cc:dd:ee:01\",\"dst_bssid\":\"d8:b2:aa:00:00:20\","
		       "\"disassoc_imminent\":true}}",
		   resp, sizeof(resp));
	assert(strstr(resp, "\"ok\":true") != NULL);
	assert(st->net.tx_frames == tx_before + 1U);
	assert(zmesh_cmdu_parse(st->net.tx_buf + 14U, 128U, &hdr, &tlvs) == ZMESH_OK);
	assert(hdr.msg_type == ZMESH_CMDU_CLIENT_STEER_REQ);
	{
		const struct zmesh_tlv_span *stlv = zmesh_tlv_find(&tlvs, ZMESH_TLV_STEERING_REQ);
		assert(stlv != NULL && stlv->len == 27U);
		assert(stlv->val[6] == 0xE0U);
		assert(stlv->val[26] == 149U);
	}

	free_test_ctrl(st);
	printf("[PASS] zmesh.node.action 1905 wiring (wireless_sync/chan_pref/set_radio/map_policy/assoc_ctrl/steer)\n");
}

/* 6. zmesh.debug.frames ring buffer wraparound, al_mac filter & JSON escaping */
static void test_debug_frames_ring_and_escaping(void)
{
	const uint8_t ctrl[6]  = { 0xD8, 0xB2, 0xAA, 0x00, 0x00, 0x01 };
	const uint8_t src_a[6] = { 0x78, 0x52, 0x37, 0x10, 0x00, 0x01 };
	const uint8_t src_b[6] = { 0x78, 0x52, 0x37, 0x10, 0x00, 0x02 };
	struct zmeshd_state *st = make_test_ctrl(ctrl);
	struct zmesh_cmdu_hdr hdr;
	uint8_t body[256];
	char *resp = calloc(1U, ZMESH_IPC_MAX_RESP);
	unsigned int i;

	assert(resp != NULL);
	memset(body, 0xAB, sizeof(body));
	memset(&hdr, 0, sizeof(hdr));
	hdr.flags = ZMESH_1905_FLAG_LAST_FRAG;

	/* Push 40 frames (exceeds ring size 32 -> first 8 evicted, last 32 retained) */
	for (i = 0U; i < 40U; ++i) {
		char sum[64];
		const uint8_t *src = ((i % 4U) == 0U) ? src_b : src_a;

		hdr.msg_type = (i == 39U) ? ZMESH_CMDU_ASSOC_STA_METRICS_R : ZMESH_CMDU_VENDOR_SPECIFIC;
		hdr.mid = (uint16_t)(100U + i);
		if (i == 39U)
			(void)snprintf(sum, sizeof(sum), "quote \"test\" \\ slash\nline");
		else
			(void)snprintf(sum, sizeof(sum), "frame#%u", i);
		dbg_frame_record(st, src, &hdr, body, sizeof(body), sum);
	}
	assert(st->dbg_frame_count == ZMESH_DBG_FRAMES_MAX);

	/* Full list: count == 32, frame#0..7 evicted, frame#8 present, escaped summary valid */
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.debug.frames\"}",
		   resp, ZMESH_IPC_MAX_RESP);
	assert(strstr(resp, "\"count\":32,") != NULL);
	assert(strstr(resp, "\"frame#7\"") == NULL);
	assert(strstr(resp, "\"frame#8\"") != NULL);
	assert(strstr(resp, "\"msg_type\":\"0x800e\"") != NULL);
	/* 256B TLV + 8B hdr = 264 raw len, capped at 192 bytes (384 hex chars) */
	assert(strstr(resp, "\"len\":264,") != NULL);
	/* JSON escaping of quotes, backslash, and newline in summary */
	assert(strstr(resp, "quote \\\"test\\\" \\\\ slash\\nline") != NULL);

	/* Filter by src_b: indices 8,12,16,20,24,28,32,36 -> exactly 8 frames */
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"zmesh.debug.frames\","
		       "\"params\":{\"al_mac\":\"78:52:37:10:00:02\"}}",
		   resp, ZMESH_IPC_MAX_RESP);
	assert(strstr(resp, "\"count\":8,") != NULL);
	assert(strstr(resp, "78:52:37:10:00:01") == NULL);

	/* Invalid al_mac returns -32602 */
	handle_rpc(st, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"zmesh.debug.frames\","
		       "\"params\":{\"al_mac\":\"not-a-mac\"}}",
		   resp, ZMESH_IPC_MAX_RESP);
	assert(strstr(resp, "-32602") != NULL);

	/* A back-to-back 0x800e from the same src_a within 30s must be rate-limited */
	{
		uint32_t head_before = st->dbg_frame_head;
		hdr.msg_type = ZMESH_CMDU_ASSOC_STA_METRICS_R;
		hdr.mid = 999U;
		dbg_frame_record(st, src_a, &hdr, body, sizeof(body), "throttled-0x800e");
		assert(st->dbg_frame_head == head_before);
		/* Another peer (src_b) is NOT blocked by src_a's 30s window */
		dbg_frame_record(st, src_b, &hdr, body, sizeof(body), "other-peer-0x800e");
		assert(st->dbg_frame_head == (head_before + 1U) % ZMESH_DBG_FRAMES_MAX);
	}

	free(resp);
	free_test_ctrl(st);
	printf("[PASS] zmesh.debug.frames ring wraparound, 192B cap, al_mac filter & JSON escaping\n");
}

/* 7. parent_mac fallback on managed/online hop-1 agent + fronthaul txpower/max_hop JSON load */
static void test_parent_mac_and_fh_config(void)
{
	const uint8_t ctrl[6]   = { 0xD8, 0xB2, 0xAA, 0x00, 0x00, 0x01 };
	const uint8_t hop1[6]   = { 0x78, 0x52, 0x37, 0x20, 0x00, 0x01 };
	const uint8_t unmgd[6]  = { 0x78, 0x52, 0x37, 0x20, 0x00, 0x02 };
	const uint8_t hop2[6]   = { 0x78, 0x52, 0x37, 0x20, 0x00, 0x03 };
	const uint8_t offl[6]   = { 0x78, 0x52, 0x37, 0x20, 0x00, 0x04 };
	struct zmeshd_state *st = make_test_ctrl(ctrl);
	char jbuf[16384];

	/* Node 0: managed (wsc_m2_sent), online, hop-1 (hops=0 -> 1), zero parent_mac -> defaults to ctrl */
	memset(&st->nodes[0], 0, sizeof(st->nodes[0]));
	memcpy(st->nodes[0].al_mac, hop1, 6U);
	st->nodes[0].online = true;
	st->nodes[0].hops = 1U;
	st->node_wsc_m2_sent[0] = true;

	/* Node 1: discovered/unmanaged, online, zero parent_mac -> stays "" */
	memset(&st->nodes[1], 0, sizeof(st->nodes[1]));
	memcpy(st->nodes[1].al_mac, unmgd, 6U);
	st->nodes[1].online = true;
	st->nodes[1].hops = 1U;

	/* Node 2: managed, online, hop-2 with explicit parent_mac -> keeps hop1 */
	memset(&st->nodes[2], 0, sizeof(st->nodes[2]));
	memcpy(st->nodes[2].al_mac, hop2, 6U);
	memcpy(st->nodes[2].parent_mac, hop1, 6U);
	st->nodes[2].online = true;
	st->nodes[2].hops = 2U;
	st->nodes[2].encrypted_ready = true;

	/* Node 3: managed, offline, zero parent_mac -> stays "" */
	memset(&st->nodes[3], 0, sizeof(st->nodes[3]));
	memcpy(st->nodes[3].al_mac, offl, 6U);
	st->nodes[3].online = false;
	st->nodes[3].hops = 1U;
	st->nodes[3].encrypted_ready = true;

	st->node_count = 4U;

	assert(format_nodes_json(st, jbuf, sizeof(jbuf)) > 0U);
	assert(strstr(jbuf, "\"al_mac\":\"78:52:37:20:00:01\",\"parent_mac\":\"d8:b2:aa:00:00:01\"") != NULL);
	assert(strstr(jbuf, "\"al_mac\":\"78:52:37:20:00:02\",\"parent_mac\":\"\"") != NULL);
	assert(strstr(jbuf, "\"al_mac\":\"78:52:37:20:00:03\",\"parent_mac\":\"78:52:37:20:00:01\"") != NULL);
	assert(strstr(jbuf, "\"al_mac\":\"78:52:37:20:00:04\",\"parent_mac\":\"\"") != NULL);

	/* In agent role, controller fallback must NOT activate */
	st->role = ZMESH_ROLE_AGENT;
	assert(format_nodes_json(st, jbuf, sizeof(jbuf)) > 0U);
	assert(strstr(jbuf, "\"al_mac\":\"78:52:37:20:00:01\",\"parent_mac\":\"\"") != NULL);

	/* Fronthaul JSON loader parses txpower_2g, txpower_5g, max_hop cleanly */
	load_fronthaul_config(st, "{\"txpower_2g\":80,\"txpower_5g\":100,\"max_hop\":6}");
	assert(st->fh.txpower_pct[0] == 80U);
	assert(st->fh.txpower_pct[1] == 100U);
	assert(st->fh.max_hop == 6U);
	load_fronthaul_config(st, "{\"txpower_2g\":0,\"txpower_5g\":150,\"max_hop\":99}");
	assert(st->fh.txpower_pct[0] == 0U && st->fh.txpower_pct[1] == 0U);
	assert(st->fh.max_hop == 8U);
	load_fronthaul_config(st, "{}");
	assert(st->fh.txpower_pct[0] == 0U && st->fh.txpower_pct[1] == 0U && st->fh.max_hop == 4U);

	free_test_ctrl(st);
	printf("[PASS] parent_mac hop-1 controller fallback & fronthaul txpower/max_hop JSON config\n");
}

int main(void)
{
	test_chan_sel_req_and_resp();
	test_client_assoc_ctrl();
	test_map_policy_cfg_builder();
	test_eht_chan_pref_and_sta_metrics();
	test_node_actions_1905();
	test_debug_frames_ring_and_escaping();
	test_parent_mac_and_fh_config();
	printf("=== ALL EASYMESH CONTROL, ACD, DEBUG FRAMES & PARENT_MAC TESTS PASSED ===\n");
	return 0;
}
