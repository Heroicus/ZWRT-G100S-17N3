/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zmesh_topo_disc.c — Regression tests for 1905.1 radio TLV extraction,
 * AP Capability / Operating Channel / AP Metrics updates, local/ghost node
 * filtering, vendor/model specificity preservation, and 4-tier backhaul detection.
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

	fp = fopen(path, "ab");
	assert(fp != NULL);
	assert(fwrite(rec, 1U, sizeof(rec), fp) == sizeof(rec));
	fclose(fp);
}

static struct zmeshd_state *make_controller_state(const uint8_t ctrl_mac[6])
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	assert(st != NULL);
	zmeshd_ir_init(&st->ir);
	zmeshd_ir_register_builtins(&st->ir);
	zmeshd_net_init(&st->net, "br-lan", 0U);
	memcpy(st->net.local_mac, ctrl_mac, 6U);
	st->role = ZMESH_ROLE_CONTROLLER;
	st->wps_gate = false;
	return st;
}

/* Test 1: ASCII RUID band inference & Global OpClass table */
static void test_ruid_and_opclass(void)
{
	const uint8_t r_map24g[6] = { 'M', 'A', 'P', '2', '4', 'G' };
	const uint8_t r_map5gl[6] = { 'M', 'A', 'P', '5', 'G', 'L' };
	const uint8_t r_map5gh[6] = { 'M', 'A', 'P', '5', 'G', 'H' };
	const uint8_t r_map6g0[6] = { 'M', 'A', 'P', '6', 'G', '0' };
	const uint8_t r_np24g0[6] = { 'N', 'P', '2', '4', 'G', '0' };
	const uint8_t r_binmac[6] = { 0x78, 0x52, 0x37, 0x11, 0x22, 0x33 };
	const uint8_t r_random[6] = { 'A', 'B', '5', 'G', '1', '2' };
	uint8_t band = 99U;

	assert(zmesh_1905_infer_band_from_ruid(r_map24g, &band) && band == 0U);
	assert(zmesh_1905_infer_band_from_ruid(r_map5gl, &band) && band == 1U);
	assert(zmesh_1905_infer_band_from_ruid(r_map5gh, &band) && band == 1U);
	assert(zmesh_1905_infer_band_from_ruid(r_map6g0, &band) && band == 2U);
	assert(zmesh_1905_infer_band_from_ruid(r_np24g0, &band) && band == 0U);
	assert(!zmesh_1905_infer_band_from_ruid(r_binmac, &band));
	assert(!zmesh_1905_infer_band_from_ruid(r_random, &band));

	assert(zmesh_1905_opclass_to_bw_mhz(81U) == 20U);
	assert(zmesh_1905_opclass_to_bw_mhz(83U) == 40U);
	assert(zmesh_1905_opclass_to_bw_mhz(115U) == 20U);
	assert(zmesh_1905_opclass_to_bw_mhz(128U) == 80U);
	assert(zmesh_1905_opclass_to_bw_mhz(129U) == 160U);
	assert(zmesh_1905_opclass_to_bw_mhz(136U) == 20U);
	assert(zmesh_1905_opclass_to_bw_mhz(137U) == 320U);
	assert(zmesh_1905_opclass_to_bw_mhz(250U) == 0U);

	assert(zmesh_1905_opclass_to_band(81U, &band) && band == 0U);
	assert(zmesh_1905_opclass_to_band(128U, &band) && band == 1U);
	assert(zmesh_1905_opclass_to_band(136U, &band) && band == 2U);
	assert(!zmesh_1905_opclass_to_band(250U, &band));
	printf("[PASS] ASCII RUID band inference & Global OpClass mapping\n");
}

/* Test 2: ZTE FTTR 0x0003 + 0x8002 + 0x8008 + 0x800C non-degrading radio pipeline */
static void test_radio_tlv_and_metrics_pipeline(void)
{
	const uint8_t ctrl_mac[6]   = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x01 };
	const uint8_t node_al[6]    = { 0x78, 0x52, 0x37, 0x01, 0x02, 0x03 };
	const uint8_t ruid_2g[6]    = { 'M', 'A', 'P', '2', '4', 'G' };
	const uint8_t ruid_5g[6]    = { 'M', 'A', 'P', '5', 'G', 'L' };
	const uint8_t bss_2g[6]     = { 0x78, 0x52, 0x37, 0x01, 0x02, 0x10 };
	const uint8_t bss_2g_iot[6] = { 0x78, 0x52, 0x37, 0x01, 0x02, 0x11 };
	const uint8_t bss_5g[6]     = { 0x78, 0x52, 0x37, 0x01, 0x02, 0x20 };
	const uint8_t bss_guest[6]  = { 0x78, 0x52, 0x37, 0x01, 0x02, 0x99 };
	const uint8_t sta_iot[6]    = { 0x44, 0x23, 0x7c, 0x10, 0x20, 0x30 };
	const uint8_t sta_phone[6]  = { 0x7a, 0xbc, 0xf9, 0x10, 0x20, 0x31 };
	struct zmeshd_state *st = make_controller_state(ctrl_mac);
	struct zmesh_cmdu_writer w;
	uint8_t frame[1024];
	size_t flen = 0U;
	int idx;

	/* 1) Build 0x0003 Topology Response mimicking ZTE FTTR:
	 *    TLV 0x03: 2x 802.11ax (mtype=0x0108, mlen=0),
	 *    TLV 0x83: MAP24G -> bss_2g ("Home2G"), MAP5GL -> bss_5g ("Home5G"),
	 *    TLV 0x84: sta_iot on bss_2g, sta_phone on bss_5g. */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_RESPONSE, 10U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t dev_info[7 + 9 * 2];
		memset(dev_info, 0, sizeof(dev_info));
		memcpy(dev_info, node_al, 6U);
		dev_info[6] = 2U;
		memcpy(dev_info + 7, bss_2g, 6U);
		dev_info[13] = 0x01U; dev_info[14] = 0x08U; dev_info[15] = 0x00U;
		memcpy(dev_info + 16, bss_5g, 6U);
		dev_info[22] = 0x01U; dev_info[23] = 0x08U; dev_info[24] = 0x00U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_DEVICE_INFO, dev_info, sizeof(dev_info)) == ZMESH_OK);
	}
	{
		uint8_t op_bss[1 + (7 + 7 + 6 + 7 + 6) + (7 + 7 + 6)];
		size_t p = 0U;
		op_bss[p++] = 2U;
		memcpy(op_bss + p, ruid_2g, 6U); p += 6U;
		op_bss[p++] = 2U;
		memcpy(op_bss + p, bss_2g, 6U); p += 6U;
		op_bss[p++] = 6U;
		memcpy(op_bss + p, "Home2G", 6U); p += 6U;
		memcpy(op_bss + p, bss_2g_iot, 6U); p += 6U;
		op_bss[p++] = 6U;
		memcpy(op_bss + p, "IoT2GG", 6U); p += 6U;
		memcpy(op_bss + p, ruid_5g, 6U); p += 6U;
		op_bss[p++] = 1U;
		memcpy(op_bss + p, bss_5g, 6U); p += 6U;
		op_bss[p++] = 6U;
		memcpy(op_bss + p, "Home5G", 6U); p += 6U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_OPER_BSS, op_bss, (uint16_t)p) == ZMESH_OK);
	}
	{
		uint8_t assoc[1 + (8 + 8) + (8 + 8)];
		size_t p = 0U;
		assoc[p++] = 2U;
		memcpy(assoc + p, bss_2g, 6U); p += 6U;
		assoc[p++] = 0U; assoc[p++] = 1U;
		memcpy(assoc + p, sta_iot, 6U); p += 6U;
		assoc[p++] = 0U; assoc[p++] = 42U;
		memcpy(assoc + p, bss_5g, 6U); p += 6U;
		assoc[p++] = 0U; assoc[p++] = 1U;
		memcpy(assoc + p, sta_phone, 6U); p += 6U;
		assoc[p++] = 0U; assoc[p++] = 99U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_ASSOC_CLIENTS, assoc, (uint16_t)p) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);

	idx = find_node_idx(st, node_al);
	assert(idx >= 0);
	assert(st->nodes[idx].radio_count == 2U);
	assert(st->nodes[idx].radios[0].band == 0U);      /* 2.4G, NOT 5G! */
	assert(st->nodes[idx].radios[0].bw_mhz == 0U);    /* unknown, NOT 80! */
	assert(st->nodes[idx].radios[0].htmode[0] == '\0');
	assert(st->nodes[idx].radios[0].sta_count == 1U);
	assert(st->nodes[idx].radios[1].band == 1U);
	assert(st->nodes[idx].radios[1].bw_mhz == 0U);
	assert(st->nodes[idx].radios[1].sta_count == 1U);

	/* Verify associated IoT client got 2.4G and phone got 5G */
	assert(st->node_client_cnt[idx] == 2U);
	{
		bool found_iot = false, found_phone = false;
		uint8_t c;
		for (c = 0U; c < st->node_client_cnt[idx]; ++c) {
			if (memcmp(st->node_clients[idx][c].info.mac, sta_iot, 6U) == 0) {
				assert(strcmp(st->node_clients[idx][c].info.band, "2.4G") == 0);
				found_iot = true;
			} else if (memcmp(st->node_clients[idx][c].info.mac, sta_phone, 6U) == 0) {
				assert(strcmp(st->node_clients[idx][c].info.band, "5G") == 0);
				found_phone = true;
			}
		}
		assert(found_iot && found_phone);
	}

	/* 2) Feed 0x8002 AP Capability Report (0x85 + 0x86 + 0x88) */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_AP_CAP_REPORT, 11U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		/* 0x85 for 2.4G (opclass 81, max txp 20) */
		uint8_t rbc_2g[11];
		memcpy(rbc_2g, ruid_2g, 6U);
		rbc_2g[6] = 4U; rbc_2g[7] = 1U;
		rbc_2g[8] = 81U; rbc_2g[9] = 20U; rbc_2g[10] = 0U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_RADIO_BASIC_CAPS, rbc_2g, sizeof(rbc_2g)) == ZMESH_OK);

		/* 0x86 HT caps for 2.4G: 20MHz only */
		uint8_t ht_2g[7];
		memcpy(ht_2g, ruid_2g, 6U);
		ht_2g[6] = 0x40U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_HT_CAPS, ht_2g, sizeof(ht_2g)) == ZMESH_OK);

		/* 0x85 for 5G (opclass 128, max txp 23) */
		uint8_t rbc_5g[11];
		memcpy(rbc_5g, ruid_5g, 6U);
		rbc_5g[6] = 4U; rbc_5g[7] = 1U;
		rbc_5g[8] = 128U; rbc_5g[9] = 23U; rbc_5g[10] = 0U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_RADIO_BASIC_CAPS, rbc_5g, sizeof(rbc_5g)) == ZMESH_OK);

		/* 0x88 HE caps for 5G (Multi-AP 17.2.10): 4B MCS + f1(bit0=160MHz, 2x2) + f2 */
		uint8_t he_5g[13];
		memset(he_5g, 0, sizeof(he_5g));
		memcpy(he_5g, ruid_5g, 6U);
		he_5g[6] = 4U; /* 4B MCS */
		he_5g[11] = 0x21U; /* 2x2 + 160MHz (bit 0) */
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_HE_CAPS, he_5g, sizeof(he_5g)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].radios[0].band == 0U);
	assert(st->nodes[idx].radios[0].bw_mhz == 20U);
	assert(strcmp(st->nodes[idx].radios[0].htmode, "HT20") == 0);
	/* 0x85 AP Basic Capabilities reports regulatory max power, not live txpower (PR #543) */
	assert(st->nodes[idx].radios[0].txpower == 0);
	assert(st->nodes[idx].radios[1].band == 1U);
	assert(st->nodes[idx].radios[1].bw_mhz == 160U);
	assert(strcmp(st->nodes[idx].radios[1].htmode, "HE160") == 0);
	assert(st->nodes[idx].radios[1].txpower == 0);

	/* 3) Feed 0x8008 Operating Channel Report: 80MHz center ch 42 BEFORE 20MHz primary ch 36 */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_OPER_CHAN_REPORT, 12U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t ocr_2g[10];
		memcpy(ocr_2g, ruid_2g, 6U);
		ocr_2g[6] = 1U; ocr_2g[7] = 81U; ocr_2g[8] = 6U; ocr_2g[9] = 17U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_OPER_CHAN_REPORT, ocr_2g, sizeof(ocr_2g)) == ZMESH_OK);

		uint8_t ocr_5g[12];
		memcpy(ocr_5g, ruid_5g, 6U);
		ocr_5g[6] = 2U;
		ocr_5g[7] = 128U; ocr_5g[8] = 42U; /* 80MHz center channel first */
		ocr_5g[9] = 115U; ocr_5g[10] = 36U; /* 20MHz primary channel second */
		ocr_5g[11] = 19U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_OPER_CHAN_REPORT, ocr_5g, sizeof(ocr_5g)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].radios[0].channel == 6U);
	assert(st->nodes[idx].radios[0].txpower == 17);
	assert(st->nodes[idx].radios[1].channel == 36U); /* primary 20MHz channel, NOT 42 */
	assert(st->nodes[idx].radios[1].bw_mhz == 80U);
	assert(st->nodes[idx].radios[1].txpower == 19);

	/* 4) Subsequent 0x0003 Topology Response must NOT overwrite learned channel/bw/txpower/band */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_RESPONSE, 13U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t dev_info[7 + 9 * 2];
		memset(dev_info, 0, sizeof(dev_info));
		memcpy(dev_info, node_al, 6U);
		dev_info[6] = 2U;
		memcpy(dev_info + 7, bss_2g, 6U);
		dev_info[13] = 0x01U; dev_info[14] = 0x08U; dev_info[15] = 0x00U;
		memcpy(dev_info + 16, bss_5g, 6U);
		dev_info[22] = 0x01U; dev_info[23] = 0x08U; dev_info[24] = 0x00U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_DEVICE_INFO, dev_info, sizeof(dev_info)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].radios[0].band == 0U);
	assert(st->nodes[idx].radios[0].channel == 6U);
	assert(st->nodes[idx].radios[0].bw_mhz == 20U);
	assert(st->nodes[idx].radios[0].txpower == 17);
	assert(memcmp(st->nodes[idx].radios[0].ruid, ruid_2g, 6U) == 0);
	assert(st->nodes[idx].radios[1].band == 1U);
	assert(st->nodes[idx].radios[1].channel == 36U);
	assert(st->nodes[idx].radios[1].bw_mhz == 80U);
	assert(st->nodes[idx].radios[1].txpower == 19);
	assert(memcmp(st->nodes[idx].radios[1].ruid, ruid_5g, 6U) == 0);

	/* Follow-up Operating Channel Report with original RUIDs must match in-place (no duplicate radios) */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_OPER_CHAN_REPORT, 15U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t ocr_2g[10];
		memcpy(ocr_2g, ruid_2g, 6U);
		ocr_2g[6] = 1U; ocr_2g[7] = 81U; ocr_2g[8] = 11U; ocr_2g[9] = 18U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_OPER_CHAN_REPORT, ocr_2g, sizeof(ocr_2g)) == ZMESH_OK);

		uint8_t ocr_5g[10];
		memcpy(ocr_5g, ruid_5g, 6U);
		ocr_5g[6] = 1U; ocr_5g[7] = 124U; ocr_5g[8] = 149U; ocr_5g[9] = 21U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_OPER_CHAN_REPORT, ocr_5g, sizeof(ocr_5g)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].radio_count == 2U);
	assert(memcmp(st->nodes[idx].radios[0].ruid, ruid_2g, 6U) == 0);
	assert(st->nodes[idx].radios[0].channel == 11U);
	assert(memcmp(st->nodes[idx].radios[1].ruid, ruid_5g, 6U) == 0);
	assert(st->nodes[idx].radios[1].channel == 149U);

	/* 5) 0x800C AP Metrics Response aggregates multi-BSSID VAPs per radio, supports zeroing,
	 *    and ignores unlisted guest BSSID without creating a 3rd radio */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_AP_METRICS_RESP, 14U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t m2g[13], m2g_iot[13], m5g[13], mguest[13];
		memset(m2g, 0, sizeof(m2g));
		memcpy(m2g, bss_2g, 6U);
		m2g[6] = 128U; /* ~50% */
		m2g[7] = 0U; m2g[8] = 7U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_METRICS, m2g, sizeof(m2g)) == ZMESH_OK);

		memset(m2g_iot, 0, sizeof(m2g_iot));
		memcpy(m2g_iot, bss_2g_iot, 6U);
		m2g_iot[6] = 166U; /* ~65% */
		m2g_iot[7] = 0U; m2g_iot[8] = 4U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_METRICS, m2g_iot, sizeof(m2g_iot)) == ZMESH_OK);

		memset(m5g, 0, sizeof(m5g));
		memcpy(m5g, bss_5g, 6U);
		m5g[6] = 26U; /* ~10% */
		m5g[7] = 0U; m5g[8] = 0U; /* zeroing */
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_METRICS, m5g, sizeof(m5g)) == ZMESH_OK);

		memset(mguest, 0, sizeof(mguest));
		memcpy(mguest, bss_guest, 6U);
		mguest[6] = 51U;
		mguest[7] = 0U; mguest[8] = 3U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AP_METRICS, mguest, sizeof(mguest)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, node_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].radio_count == 2U); /* no phantom 3rd radio */
	assert(st->nodes[idx].radios[0].sta_count == 11U); /* 7 + 4 across 2 VAPs on MAP24G */
	assert(st->nodes[idx].radios[0].chan_util_pct >= 64U && st->nodes[idx].radios[0].chan_util_pct <= 66U);
	assert(st->nodes[idx].radios[1].sta_count == 0U);
	assert(st->nodes[idx].radios[1].chan_util_pct >= 9U && st->nodes[idx].radios[1].chan_util_pct <= 11U);

	zmeshd_state_free(st);
	printf("[PASS] Radio TLV 0x03/0x83/0x84/0x85/0x86/0x88/0x8F/0x94 non-degrading pipeline\n");
}

/* Test 3: Ghost node rejection, local multi-MAC filter, relay guard, bSTA alias reclamation */
static void test_discovery_filtering_and_reclamation(void)
{
	const uint8_t ctrl_mac[6]   = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x01 };
	const uint8_t slave_mac[6]  = { 0x16, 0xa1, 0x38, 0x00, 0x00, 0x02 };
	const uint8_t vap_bssid[6]  = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x10 };
	const uint8_t mld_mac[6]    = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x20 };
	const uint8_t bsta_mac[6]   = { 0x0e, 0xe2, 0xac, 0x11, 0x22, 0x33 };
	const uint8_t real_al[6]    = { 0x78, 0x52, 0x37, 0xaa, 0xbb, 0xcc };
	const uint8_t mtk_oui[3]    = { 0x00, 0x0C, 0xE7 };
	struct zmeshd_state *st = make_controller_state(ctrl_mac);
	struct zmesh_cmdu_writer w;
	uint8_t frame[512];
	size_t flen = 0U;

	/* Configure local slave & local VAP/MLD MACs */
	st->net.slave_count = 1U;
	memcpy(st->net.slave_macs[0], slave_mac, 6U);
	st->local_hapd.radios[0].present = true;
	memcpy(st->local_hapd.radios[0].bssid, vap_bssid, 6U);
	memcpy(st->local_hapd.radios[0].mld_addr, mld_mac, 6U);

	/* 1) Local host MACs (bridge, slave port, VAP BSSID, MLD addr) are rejected */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 1U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, slave_mac, 6U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, slave_mac, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 0U);

	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 2U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, vap_bssid, 6U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, vap_bssid, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 0U);

	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 3U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, mld_mac, 6U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, mld_mac, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 0U);

	/* 2) Non-discovery CMDUs (0x8000 ACK, 0x0002 Query, unknown OUI 0x0004) never spawn nodes */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_1905_ACK, 4U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	(void)process_rx_cmdu(st, bsta_mac, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL);
	assert(st->node_count == 0U);

	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_QUERY, 5U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, bsta_mac, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 0U);

	{
		uint8_t body[6] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_VENDOR_SPECIFIC, 6U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_vendor_tlv(&w, mtk_oui, body, sizeof(body)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		(void)process_rx_cmdu(st, bsta_mac, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL);
		assert(st->node_count == 0U);
	}

	/* 3) Relayed frame without explicit AL-MAC is rejected; with TLV 0x01 attributes to real_al */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 7U,
			ZMESH_1905_FLAG_LAST_FRAG | ZMESH_1905_FLAG_RELAY);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	(void)process_rx_cmdu(st, bsta_mac, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL);
	assert(st->node_count == 0U);

	/* 4) Early bSTA ghost (e.g. from unattributed discovery) is reclaimed once real_al's
	 *    TLV 0x03 reports bsta_mac as one of its interfaces, and future frames merge cleanly */
	{
		struct zmesh_node_ir ghost;
		memset(&ghost, 0, sizeof(ghost));
		memcpy(ghost.al_mac, bsta_mac, 6U);
		ghost.backhaul = ZMESH_LINK_UNKNOWN;
		(void)snprintf(ghost.proto_id, sizeof(ghost.proto_id), "easymesh");
		assert(upsert_node_idx(st, &ghost, NULL) == 0);
		assert(st->node_count == 1U);
	}
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_RESPONSE, 8U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t dev_info[7 + 9 + 10];
		memset(dev_info, 0, sizeof(dev_info));
		memcpy(dev_info, real_al, 6U);
		dev_info[6] = 1U;
		memcpy(dev_info + 7, bsta_mac, 6U);
		dev_info[13] = 0x01U; dev_info[14] = 0x08U; dev_info[15] = 10U;
		/* bSTA role=0x04 with non-zero BSSID */
		dev_info[16] = 0xe2U; dev_info[17] = 0x0dU; dev_info[18] = 0x5cU;
		dev_info[19] = 0x01U; dev_info[20] = 0x02U; dev_info[21] = 0x03U;
		dev_info[22] = 0x40U; /* role 0x04 */
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_DEVICE_INFO, dev_info, sizeof(dev_info)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, bsta_mac, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 1U);
	assert(memcmp(st->nodes[0].al_mac, real_al, 6U) == 0);
	assert(st->nodes[0].backhaul == ZMESH_LINK_WIFI_4ADDR);
	assert(st->nodes[0].rx_packets >= 2U);

	/* Subsequent frame from bsta_mac without TLV 0x01 still resolves to real_al (no 2nd node) */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_AP_AUTOCFG_SEARCH, 9U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_SEARCHED_ROLE, (const uint8_t[]){ 0x00U }, 1U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, bsta_mac, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->node_count == 1U);
	assert(memcmp(st->nodes[0].al_mac, real_al, 6U) == 0);

	zmeshd_state_free(st);
	printf("[PASS] Local multi-MAC filter, non-discovery reject, relay guard & ghost reclamation\n");
}

/* Test 4: Monotonic vendor/model/protocol protection & 4-tier backhaul classification */
static void test_vendor_model_and_backhaul_tiers(void)
{
	const uint8_t ctrl_mac[6]   = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x01 };
	const uint8_t peer_al[6]    = { 0xe0, 0xb6, 0x68, 0x11, 0x22, 0x33 };
	const uint8_t bridge_al[6]  = { 0xc0, 0x51, 0x5c, 0x44, 0x55, 0x66 };
	const uint8_t bridge_sta[6] = { 0xc6, 0x51, 0x5c, 0x44, 0x55, 0x66 };
	const uint8_t wired_al[6]   = { 0x78, 0x52, 0x37, 0x77, 0x88, 0x99 };
	const uint8_t zte_oui[3]    = { 0x00, 0x19, 0xC6 };
	struct zmeshd_state *st = make_controller_state(ctrl_mac);
	struct zmesh_cmdu_writer w;
	uint8_t frame[512];
	size_t flen = 0U;
	int idx;

	/* 1) Vendor/model specificity: WSC M1 ("ZTE"/"ZXHN E1630") -> ZTE OEM ("ZTE"/"ZTE-OEM-v2")
	 *    -> EasyMesh ("WFA EasyMesh"/"EasyMesh-R1") preserves highest specificity */
	{
		struct zmesh_node_ir n1;
		memset(&n1, 0, sizeof(n1));
		memcpy(n1.al_mac, peer_al, 6U);
		n1.backhaul = ZMESH_LINK_UNKNOWN;
		(void)snprintf(n1.vendor, sizeof(n1.vendor), "ZTE");
		(void)snprintf(n1.model, sizeof(n1.model), "ZXHN E1630");
		assert(upsert_node_idx(st, &n1, NULL) == 0);
	}
	{
		uint8_t zbody[4] = { 0x02U, 0x00U, 0x01U, 0x00U };
		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_VENDOR_SPECIFIC, 20U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, peer_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_put_vendor_tlv(&w, zte_oui, zbody, sizeof(zbody)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		assert(process_rx_cmdu(st, peer_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	}
	{
		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 21U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, peer_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		assert(process_rx_cmdu(st, peer_al, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	}
	idx = find_node_idx(st, peer_al);
	assert(idx >= 0);
	assert(strcmp(st->nodes[idx].vendor, "ZTE") == 0);
	assert(strcmp(st->nodes[idx].model, "ZXHN E1630") == 0);
	assert(strcmp(st->nodes[idx].proto_id, "zte_oem") == 0);
	assert(st->nodes[idx].backhaul == ZMESH_LINK_UNKNOWN);
	assert(strcmp(backhaul_name(st->nodes[idx].backhaul), "") == 0);

	/* 2) Register wireless STA c6:51:5c under peer_al, then discover c0:51:5c via ZTE OEM:
	 *    Tier 2B LAA sibling match classifies c0:51:5c as wifi_4addr, hops=2, rssi=-64 */
	{
		struct zmesh_client_ir cli;
		memset(&cli, 0, sizeof(cli));
		memcpy(cli.mac, bridge_sta, 6U);
		(void)snprintf(cli.conn_type, sizeof(cli.conn_type), "wifi");
		(void)snprintf(cli.band, sizeof(cli.band), "5G");
		cli.signal_dbm = -64;
		cli.tx_mbps = 17U;
		cli.rx_mbps = 68U;
		cli.source_bit = ZMESH_CLI_SRC_1905_ASSOC;
		host_report_client(st, peer_al, &cli);
	}
	{
		uint8_t zbody[4] = { 0x02U, 0x00U, 0x01U, 0x00U };
		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_VENDOR_SPECIFIC, 22U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, bridge_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_put_vendor_tlv(&w, zte_oui, zbody, sizeof(zbody)) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		assert(process_rx_cmdu(st, bridge_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	}
	idx = find_node_idx(st, bridge_al);
	assert(idx >= 0);
	assert(st->nodes[idx].backhaul == ZMESH_LINK_WIFI_4ADDR);
	assert(strcmp(backhaul_name(st->nodes[idx].backhaul), "wifi_4addr") == 0);
	assert(memcmp(st->nodes[idx].parent_mac, peer_al, 6U) == 0);
	assert(st->nodes[idx].hops == 2U);
	assert(st->nodes[idx].link_rssi_dbm == -64);

	/* Subsequent generic EasyMesh frame must NOT degrade vendor or backhaul */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 23U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, bridge_al, 6U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, bridge_al, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(strcmp(st->nodes[idx].vendor, "ZTE") == 0);
	assert(st->nodes[idx].backhaul == ZMESH_LINK_WIFI_4ADDR);

	/* 3) Tier 3 bridge FDB medium probe via mock sysfs + JSON serialization check */
	{
		char root[128], p[256];
		char jbuf[8192];
		(void)snprintf(root, sizeof(root), "/tmp/zmesh_topo_disc_%d", (int)getpid());
		(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/bridge", root);
		mkdir_p(p);
		(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/bridge/ageing_time", root);
		write_file_str(p, "30000\n");
		(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan1", root);
		mkdir_p(p);
		(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan1/port_no", root);
		write_file_str(p, "0x1\n");
		(void)snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brforward", root);
		(void)unlink(p);
		write_fdb_entry(p, wired_al, 1U, 0U, 100U);
		assert(setenv("ZMESH_SYSFS_ROOT", root, 1) == 0);

		zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 24U,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, wired_al, 6U) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
		assert(process_rx_cmdu(st, wired_al, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
		idx = find_node_idx(st, wired_al);
		assert(idx >= 0);
		assert(st->nodes[idx].backhaul == ZMESH_LINK_WIRED);
		assert(strcmp(st->nodes[idx].backhaul_port, "lan1") == 0);

		/* Verify parent_mac and backhaul_port are serialized in nodes.list JSON */
		assert(format_nodes_json(st, jbuf, sizeof(jbuf)) > 0U);
		assert(strstr(jbuf, "\"parent_mac\":\"e0:b6:68:11:22:33\"") != NULL);
		assert(strstr(jbuf, "\"parent_mac\":\"\"") != NULL);
		assert(strstr(jbuf, "\"backhaul_port\":\"lan1\"") != NULL);

		/* 4) Offline parent & medium transition: age peer_al offline, add wired FDB for bridge_al */
		write_fdb_entry(p, bridge_al, 1U, 0U, 50U);
		idx = find_node_idx(st, peer_al);
		assert(idx >= 0);
		st->nodes[idx].last_seen_ms = 1ULL;
		age_nodes(st, 1ULL + ZMESH_NODE_TIMEOUT_MS + 1000ULL);
		assert(!st->nodes[idx].online);

		idx = find_node_idx(st, bridge_al);
		assert(idx >= 0);
		assert(st->nodes[idx].backhaul == ZMESH_LINK_WIRED);
		assert(zmesh_mac_is_zero(st->nodes[idx].parent_mac));
		assert(st->nodes[idx].link_rssi_dbm == 0);
		assert(strcmp(st->nodes[idx].backhaul_port, "lan1") == 0);
		(void)unsetenv("ZMESH_SYSFS_ROOT");
	}

	zmeshd_state_free(st);
	printf("[PASS] Vendor/model specificity, JSON fields & dynamic 4-tier backhaul\n");
}

/* Test 5: Relayed src_mac isolation, managed ghost guard, slot compaction & AP_AUTOCFG_RESP */
static void test_relay_backhaul_slot_sync_and_autocfg_resp(void)
{
	const uint8_t ctrl_mac[6]   = { 0xd8, 0xb2, 0xaa, 0x00, 0x00, 0x01 };
	const uint8_t relay_mac[6]  = { 0x02, 0x44, 0x55, 0x66, 0x77, 0x01 };
	const uint8_t orig_al[6]    = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x02 };
	const uint8_t mgd_mac[6]    = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x03 };
	const uint8_t unk_mac[6]    = { 0x02, 0x99, 0x88, 0x77, 0x66, 0x55 };
	struct zmeshd_state *st = make_controller_state(ctrl_mac);
	struct zmesh_cmdu_writer w;
	uint8_t frame[512];
	size_t flen = 0U;
	int idx;
	uint32_t before_pkts;

	/* Register relay_mac as a local wireless client */
	st->local_hapd.client_count = 1U;
	memset(&st->local_hapd.clients[0], 0, sizeof(st->local_hapd.clients[0]));
	memcpy(st->local_hapd.clients[0].mac, relay_mac, 6U);
	(void)snprintf(st->local_hapd.clients[0].conn_type,
		       sizeof(st->local_hapd.clients[0].conn_type), "wifi");
	st->local_hapd.clients[0].signal_dbm = -55;

	/* 1) Relay B forwards A's 0x0000 with FLAG_RELAY + TLV 0x01 = A:
	 *    B's L2 src_mac must NOT mark A as wifi_4addr */
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_DISCOVERY, 30U,
			ZMESH_1905_FLAG_LAST_FRAG | ZMESH_1905_FLAG_RELAY);
	assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_AL_MAC, orig_al, 6U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, relay_mac, ZMESH_1905_MCAST_MAC, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	idx = find_node_idx(st, orig_al);
	assert(idx >= 0);
	assert(st->nodes[idx].backhaul == ZMESH_LINK_UNKNOWN);
	assert(zmesh_mac_is_zero(st->nodes[idx].parent_mac));

	/* 2) Managed node (encrypted_ready=true, radio_count=0) must NOT be reclaimed as ghost */
	{
		struct zmesh_node_ir mgd;
		memset(&mgd, 0, sizeof(mgd));
		memcpy(mgd.al_mac, mgd_mac, 6U);
		mgd.backhaul = ZMESH_LINK_UNKNOWN;
		mgd.encrypted_ready = true;
		(void)snprintf(mgd.proto_id, sizeof(mgd.proto_id), "zmesh_ext");
		assert(upsert_node_idx(st, &mgd, NULL) >= 0);
	}
	zmesh_cmdu_init(&w, frame, sizeof(frame), ZMESH_CMDU_TOPO_RESPONSE, 31U,
			ZMESH_1905_FLAG_LAST_FRAG);
	{
		uint8_t dev_info[7 + 9];
		memset(dev_info, 0, sizeof(dev_info));
		memcpy(dev_info, orig_al, 6U);
		dev_info[6] = 1U;
		memcpy(dev_info + 7, mgd_mac, 6U);
		dev_info[13] = 0x00U; dev_info[14] = 0x01U; dev_info[15] = 0x00U;
		assert(zmesh_cmdu_put_tlv(&w, ZMESH_TLV_DEVICE_INFO, dev_info, sizeof(dev_info)) == ZMESH_OK);
	}
	assert(zmesh_cmdu_finish(&w, &flen) == ZMESH_OK);
	assert(process_rx_cmdu(st, orig_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(find_node_idx(st, mgd_mac) >= 0);

	/* 3) AP_AUTOCFG_RESP without AL-MAC TLV:
	 *    - unknown sender creates NO ghost node
	 *    - known direct sender updates existing node */
	assert(zmesh_1905_build_autocfg_resp(frame, sizeof(frame), &flen, 32U,
					     ZMESH_1905_BAND_5G, NULL) == ZMESH_OK);
	{
		size_t prev_cnt = st->node_count;
		assert(process_rx_cmdu(st, unk_mac, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
		assert(st->node_count == prev_cnt);
		assert(find_node_idx(st, unk_mac) < 0);
	}
	idx = find_node_idx(st, orig_al);
	assert(idx >= 0);
	before_pkts = st->nodes[idx].rx_packets;
	assert(process_rx_cmdu(st, orig_al, ctrl_mac, ZMESH_ETH_P_1905, frame, flen, NULL) == ZMESH_OK);
	assert(st->nodes[idx].rx_packets == before_pkts + 1U);

	/* 4) remove_node_at compacts roam.node_sched & new upsert resets FT/roam state */
	assert(st->node_count == 2U);
	st->roam.node_sched[0].policy_pushed = false;
	st->roam.node_sched[1].policy_pushed = true;
	st->roam.node_sched[1].last_poll_ms = 123456ULL;
	st->node_ft_pushed[0] = 1;
	st->node_ft_mdid[0] = 0x5A4DU;
	remove_node_at(st, 0U);
	assert(st->node_count == 1U);
	assert(st->roam.node_sched[0].policy_pushed);
	assert(st->roam.node_sched[0].last_poll_ms == 123456ULL);
	/* Re-add orig_al into slot 1 and confirm clean FT/roam initialization */
	st->roam.node_sched[1].policy_pushed = true;
	st->node_ft_pushed[1] = 1;
	st->node_ft_mdid[1] = 0x1234U;
	{
		struct zmesh_node_ir fresh;
		memset(&fresh, 0, sizeof(fresh));
		memcpy(fresh.al_mac, orig_al, 6U);
		fresh.backhaul = ZMESH_LINK_UNKNOWN;
		assert(upsert_node_idx(st, &fresh, NULL) == 1);
		assert(!st->roam.node_sched[1].policy_pushed);
		assert(st->node_ft_pushed[1] == -1);
		assert(st->node_ft_mdid[1] == 0U);
	}

	zmeshd_state_free(st);
	printf("[PASS] Relay backhaul isolation, managed guard, slot sync & AP_AUTOCFG_RESP\n");
}

int main(void)
{
	test_ruid_and_opclass();
	test_radio_tlv_and_metrics_pipeline();
	test_discovery_filtering_and_reclamation();
	test_vendor_model_and_backhaul_tiers();
	test_relay_backhaul_slot_sync_and_autocfg_resp();
	printf("=== ALL TOPOLOGY & DISCOVERY REGRESSION TESTS PASSED ===\n");
	return 0;
}
