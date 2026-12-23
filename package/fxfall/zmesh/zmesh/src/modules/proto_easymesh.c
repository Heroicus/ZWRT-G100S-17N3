/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * proto_easymesh.c — WFA EasyMesh R1-R3+ / IEEE 1905.1a Protocol Module
 * Supports both compile-time builtin and runtime dlopen() .so loading.
 */
#include "zmesh_1905.h"
#include "zmesh_mod_abi.h"

#include <stdio.h>
#include <string.h>

#define EM_TLV_TX_LINK_METRIC   0x09U
#define EM_TLV_RX_LINK_METRIC   0x0AU
#define EM_WSC_ATTR_MAC_ADDR    0x1020U
#define EM_WSC_ATTR_MANUF       0x1021U
#define EM_WSC_ATTR_MSG_TYPE    0x1022U
#define EM_WSC_ATTR_MODEL_NAME  0x1023U
#define EM_WSC_ATTR_SERIAL_NUM  0x1042U
#define EM_WSC_MSG_M1           0x04U
#define EM_WSC_MSG_M2           0x05U

static uint16_t g_em_mid = 1U;
static uint8_t g_em_local_al_mac[6];

static uint16_t em_rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static bool em_is_valid_unicast_mac(const uint8_t mac[6])
{
	return mac && !zmesh_mac_is_zero(mac) && (mac[0] & 0x01U) == 0U;
}

static bool em_is_relayed(const struct zmesh_rx_frame *rx)
{
	return rx && rx->payload && rx->payload_len >= ZMESH_1905_HDR_LEN &&
	       (rx->payload[7] & ZMESH_1905_FLAG_RELAY) != 0U;
}

static void em_copy_printable(char *dst, size_t dst_sz, const uint8_t *src, size_t slen)
{
	size_t i, n = 0U;

	if (!dst || dst_sz == 0U || !src)
		return;
	for (i = 0U; i < slen && n + 1U < dst_sz; ++i) {
		uint8_t c = src[i];
		if (c == 0U)
			break;
		if (c >= 0x20U && c <= 0x7EU)
			dst[n++] = (char)c;
	}
	dst[n] = '\0';
}

/*
 * Pure ACKs, controller-originated queries/requests, and vendor-specific
 * frames (handled by dedicated OUI modules) carry no standard EasyMesh
 * identity and must not create generic EasyMesh nodes or clobber metadata.
 */
static bool em_is_non_discovery_cmdu(uint16_t msg_type)
{
	switch (msg_type) {
	case ZMESH_CMDU_TOPO_QUERY:
	case ZMESH_CMDU_VENDOR_SPECIFIC:
	case ZMESH_CMDU_LINK_METRIC_QUERY:
	case ZMESH_CMDU_1905_ACK:
	case ZMESH_CMDU_AP_CAP_QUERY:
	case ZMESH_CMDU_MAP_POLICY_CFG_REQ:
	case 0x8004U: /* Channel Preference Query */
	case 0x8006U: /* Channel Selection Request */
	case 0x8009U: /* Client Capability Query */
	case ZMESH_CMDU_AP_METRICS_QUERY:
	case ZMESH_CMDU_ASSOC_STA_METRICS_Q:
	case 0x800FU: /* Unassociated STA Link Metrics Query */
	case 0x8011U: /* Beacon Metrics Query */
	case ZMESH_CMDU_CLIENT_STEER_REQ:
	case ZMESH_CMDU_CLIENT_ASSOC_CTRL_REQ: /* Client Association Control Request */
	case 0x8017U: /* Client Steering Completed */
	case 0x8019U: /* Backhaul Steering Request */
		return true;
	default:
		return false;
	}
}

static bool em_parse_wsc_m1_identity(const struct zmesh_tlv_index *tlvs,
				     uint8_t mac_out[6],
				     struct zmesh_node_ir *node_opt,
				     bool *is_m2_out)
{
	const struct zmesh_tlv_span *wsc;
	size_t off = 0U;
	uint8_t msg_type = 0U;
	bool has_mac = false;

	if (is_m2_out)
		*is_m2_out = false;
	if (!tlvs)
		return false;
	wsc = zmesh_tlv_find(tlvs, ZMESH_TLV_WSC);
	if (!wsc || wsc->len < 8U)
		return false;

	while (off + 4U <= wsc->len) {
		uint16_t attr = em_rd_be16(wsc->val + off);
		uint16_t alen = em_rd_be16(wsc->val + off + 2U);
		const uint8_t *aval;

		off += 4U;
		if (off + (size_t)alen > wsc->len)
			break;
		aval = wsc->val + off;
		if (attr == EM_WSC_ATTR_MSG_TYPE && alen == 1U) {
			msg_type = aval[0];
		} else if (attr == EM_WSC_ATTR_MAC_ADDR && alen == 6U &&
			   em_is_valid_unicast_mac(aval)) {
			if (mac_out)
				memcpy(mac_out, aval, 6U);
			has_mac = true;
		} else if (node_opt && attr == EM_WSC_ATTR_MANUF && alen > 0U &&
			   !node_opt->vendor[0]) {
			em_copy_printable(node_opt->vendor, sizeof(node_opt->vendor), aval, alen);
		} else if (node_opt && attr == EM_WSC_ATTR_MODEL_NAME && alen > 0U &&
			   !node_opt->model[0]) {
			em_copy_printable(node_opt->model, sizeof(node_opt->model), aval, alen);
		} else if (node_opt && attr == EM_WSC_ATTR_SERIAL_NUM && alen > 0U &&
			   !node_opt->serial_number[0]) {
			em_copy_printable(node_opt->serial_number, sizeof(node_opt->serial_number),
					  aval, alen);
		}
		off += alen;
	}
	if (msg_type == EM_WSC_MSG_M2) {
		if (is_m2_out)
			*is_m2_out = true;
		return false;
	}
	return msg_type == EM_WSC_MSG_M1 && has_mac;
}

static bool em_find_explicit_al_mac(const struct zmesh_rx_frame *rx,
				    uint8_t al_out[6],
				    struct zmesh_node_ir *node_opt,
				    bool *is_wsc_m2_out)
{
	const struct zmesh_tlv_span *sp;

	if (is_wsc_m2_out)
		*is_wsc_m2_out = false;
	if (!rx || !rx->tlvs)
		return false;

	sp = zmesh_tlv_find(rx->tlvs, ZMESH_TLV_AL_MAC);
	if (sp && sp->len >= 6U && em_is_valid_unicast_mac(sp->val)) {
		if (al_out)
			memcpy(al_out, sp->val, 6U);
		return true;
	}
	sp = zmesh_tlv_find(rx->tlvs, ZMESH_TLV_DEVICE_INFO);
	if (sp && sp->len >= 6U && em_is_valid_unicast_mac(sp->val)) {
		if (al_out)
			memcpy(al_out, sp->val, 6U);
		return true;
	}
	sp = zmesh_tlv_find(rx->tlvs, EM_TLV_TX_LINK_METRIC);
	if (sp && sp->len >= 12U && em_is_valid_unicast_mac(sp->val)) {
		if (al_out)
			memcpy(al_out, sp->val, 6U);
		return true;
	}
	sp = zmesh_tlv_find(rx->tlvs, EM_TLV_RX_LINK_METRIC);
	if (sp && sp->len >= 12U && em_is_valid_unicast_mac(sp->val)) {
		if (al_out)
			memcpy(al_out, sp->val, 6U);
		return true;
	}
	if (rx->msg_type == ZMESH_CMDU_AP_AUTOCFG_WSC)
		return em_parse_wsc_m1_identity(rx->tlvs, al_out, node_opt, is_wsc_m2_out);
	return false;
}

/*
 * Detect wireless backhaul from standard IEEE 1905.1 TLVs:
 *  - TLV 0x03 Device Information: an IEEE 802.11 interface (0x0100..0x010F)
 *    with role == 0x04 (non-AP STA / backhaul STA) and non-zero BSSID.
 *  - TLV 0x09 / 0x0A Link Metric Response: link entries toward the controller
 *    (or all reported links) using IEEE 802.11 media types.
 */
static void em_detect_backhaul_from_tlvs(const struct zmesh_tlv_index *tlvs,
					 const uint8_t local_al[6],
					 struct zmesh_node_ir *node)
{
	uint16_t ti;
	bool saw_local_wifi = false, saw_local_eth = false;
	bool saw_any_wifi = false, saw_any_eth = false;
	bool has_local = !zmesh_mac_is_zero(local_al);

	if (!tlvs || !node)
		return;

	for (ti = 0U; ti < tlvs->count; ++ti) {
		const struct zmesh_tlv_span *t = &tlvs->items[ti];

		if (t->type == ZMESH_TLV_DEVICE_INFO && t->len >= 7U) {
			size_t pos = 7U;
			uint8_t nif = t->val[6];
			uint8_t k;

			for (k = 0U; k < nif && pos + 9U <= t->len; ++k) {
				uint16_t mtype = em_rd_be16(t->val + pos + 6U);
				uint8_t mlen = t->val[pos + 8U];

				pos += 9U;
				if (pos + mlen > t->len)
					break;
				if (mtype >= 0x0100U && mtype <= 0x010FU && mlen >= 10U) {
					uint8_t wifi_role = (uint8_t)((t->val[pos + 6U] >> 4) & 0x0FU);
					if (wifi_role == 0x04U && !zmesh_mac_is_zero(t->val + pos)) {
						node->backhaul = ZMESH_LINK_WIFI_4ADDR;
						return;
					}
				}
				pos += mlen;
			}
		} else if ((t->type == EM_TLV_TX_LINK_METRIC || t->type == EM_TLV_RX_LINK_METRIC) &&
			   t->len >= 12U) {
			size_t stride = (t->type == EM_TLV_TX_LINK_METRIC) ? 29U : 23U;
			bool to_local = has_local && memcmp(t->val + 6U, local_al, 6U) == 0;
			size_t pos = 12U;

			while (pos + stride <= t->len) {
				uint16_t itype = em_rd_be16(t->val + pos + 12U);
				bool is_wifi = (itype >= 0x0100U && itype <= 0x010FU);
				bool is_eth  = (itype <= 0x0001U);

				if (is_wifi) {
					saw_any_wifi = true;
					if (to_local)
						saw_local_wifi = true;
				} else if (is_eth) {
					saw_any_eth = true;
					if (to_local)
						saw_local_eth = true;
				}
				if (t->type == EM_TLV_TX_LINK_METRIC &&
				    (to_local || !has_local) && node->link_tx_mbps == 0U) {
					uint16_t phy = em_rd_be16(t->val + pos + 27U);
					uint16_t cap = em_rd_be16(t->val + pos + 23U);
					if (phy > 0U && phy != 0xFFFFU)
						node->link_tx_mbps = phy;
					else if (cap > 0U && cap != 0xFFFFU)
						node->link_tx_mbps = cap;
				}
				pos += stride;
			}
		}
	}

	if (saw_local_wifi && !saw_local_eth)
		node->backhaul = ZMESH_LINK_WIFI_4ADDR;
	else if (saw_local_eth && !saw_local_wifi)
		node->backhaul = ZMESH_LINK_WIRED;
	else if (!saw_local_eth && saw_any_wifi && !saw_any_eth)
		node->backhaul = ZMESH_LINK_WIFI_4ADDR;
	else if (!saw_local_wifi && saw_any_eth && !saw_any_wifi)
		node->backhaul = ZMESH_LINK_WIRED;
}

static int easymesh_match(const struct zmesh_rx_frame *rx)
{
	bool is_m2 = false;

	if (!rx || rx->ethertype != ZMESH_ETH_P_1905)
		return 0;
	if (em_is_non_discovery_cmdu(rx->msg_type))
		return 0;
	if (em_is_relayed(rx) && !em_find_explicit_al_mac(rx, NULL, NULL, &is_m2))
		return 0;
	if (rx->msg_type == ZMESH_CMDU_AP_AUTOCFG_WSC && rx->tlvs &&
	    !em_find_explicit_al_mac(rx, NULL, NULL, &is_m2) && is_m2)
		return 0;
	return 60; /* Baseline EasyMesh score; specific OUI modules override with >=85 */
}

static zmesh_err_t easymesh_decode(const struct zmesh_rx_frame *rx,
				   struct zmesh_ir_event *ev)
{
	const struct zmesh_tlv_span *svc, *prof;
	uint8_t map_ver = 1U;
	uint8_t explicit_al[6];
	bool has_explicit_al = false;
	bool is_wsc_m2 = false;

	if (!rx || !ev)
		return ZMESH_ERR_INVAL;
	if (em_is_non_discovery_cmdu(rx->msg_type))
		return ZMESH_ERR_UNSUPPORTED;

	memset(ev, 0, sizeof(*ev));
	ev->node.backhaul = ZMESH_LINK_UNKNOWN;
	memcpy(ev->src_mac, rx->src_mac, 6U);

	if (rx->tlvs) {
		has_explicit_al = em_find_explicit_al_mac(rx, explicit_al, &ev->node, &is_wsc_m2);
		if (has_explicit_al)
			memcpy(ev->node.al_mac, explicit_al, 6U);
	}
	if (!has_explicit_al) {
		if (em_is_relayed(rx) || is_wsc_m2 || !em_is_valid_unicast_mac(rx->src_mac))
			return ZMESH_ERR_UNSUPPORTED;
		memcpy(ev->node.al_mac, rx->src_mac, 6U);
	}

	if (rx->tlvs) {
		svc = zmesh_tlv_find(rx->tlvs, ZMESH_TLV_SUPPORTED_SERVICE);
		if (svc && svc->len >= 2U && svc->val[0] >= 1U) {
			bool has_ctrl = false, has_agent = false;
			uint8_t nsvc = svc->val[0];
			uint8_t k;
			for (k = 0U; k < nsvc && (size_t)(1U + k) < svc->len; ++k) {
				if (svc->val[1U + k] == ZMESH_MAP_SVC_CONTROLLER)
					has_ctrl = true;
				else if (svc->val[1U + k] == ZMESH_MAP_SVC_AGENT)
					has_agent = true;
			}
			/* Dual-role Controller+Agent peers classify as agent; only pure-controller
			 * peers report ZMESH_ROLE_CONTROLLER (still normalized by local controller). */
			ev->node.role = (has_ctrl && !has_agent) ?
					ZMESH_ROLE_CONTROLLER : ZMESH_ROLE_AGENT;
		} else {
			ev->node.role = ZMESH_ROLE_AGENT;
		}

		prof = zmesh_tlv_find(rx->tlvs, ZMESH_TLV_MULTIAP_PROFILE);
		if (prof && prof->len >= 1U)
			map_ver = prof->val[0];
		zmesh_1905_extract_topo_tlvs(rx->tlvs, &ev->node);
		em_detect_backhaul_from_tlvs(rx->tlvs, g_em_local_al_mac, &ev->node);
	} else {
		ev->node.role = ZMESH_ROLE_AGENT;
	}
	ev->node.caps_mask |= ZMESH_CAP_STEER | ZMESH_CAP_RADIO_OVERRIDE | ZMESH_CAP_KICK;
	ev->node.light_state = -1;

	switch (rx->msg_type) {
	case ZMESH_CMDU_TOPO_RESPONSE:
		ev->kind = ZMESH_IR_EV_TOPO_UPDATE;
		break;
	case ZMESH_CMDU_AP_AUTOCFG_SEARCH:
	case ZMESH_CMDU_AP_AUTOCFG_RESP:
	case ZMESH_CMDU_AP_AUTOCFG_WSC:
	case ZMESH_CMDU_AP_AUTOCFG_RENEW:
		ev->kind = ZMESH_IR_EV_AP_AUTOCFG;
		break;
	case ZMESH_CMDU_CLIENT_STEER_BTM:
		ev->kind = ZMESH_IR_EV_STA_ROAM;
		break;
	default:
		ev->kind = ZMESH_IR_EV_NODE_SEEN;
		break;
	}

	(void)snprintf(ev->source_proto, sizeof(ev->source_proto), "easymesh");
	if (!ev->node.vendor[0])
		(void)snprintf(ev->node.vendor, sizeof(ev->node.vendor), "WFA EasyMesh");
	if (!ev->node.model[0])
		(void)snprintf(ev->node.model, sizeof(ev->node.model), "EasyMesh-R%u", (unsigned)map_ver);
	(void)snprintf(ev->node.proto_id, sizeof(ev->node.proto_id), "easymesh");
	ev->node.online = true;
	ev->node.last_seen_ms = zmesh_mono_ms();
	(void)snprintf(ev->summary, sizeof(ev->summary),
		       "1905.1 CMDU 0x%04x (R%u)", (unsigned)rx->msg_type, (unsigned)map_ver);
	return ZMESH_OK;
}

static zmesh_err_t easymesh_lower_intent(const struct zmesh_node_ir *target,
					 const struct zmesh_intent_ir *intent,
					 struct zmesh_tx_frame *tx_out)
{
	uint8_t band;

	if (!target || !intent || !tx_out)
		return ZMESH_ERR_INVAL;
	memset(tx_out, 0, sizeof(*tx_out));
	tx_out->ethertype = ZMESH_ETH_P_1905;
	memcpy(tx_out->dst_mac, ZMESH_1905_MCAST_MAC, 6U);
	band = (intent->channel_5g > 0U) ? ZMESH_1905_BAND_5G : ZMESH_1905_BAND_24G;
	return zmesh_1905_build_autocfg_renew(tx_out->buf, sizeof(tx_out->buf), &tx_out->len,
					      g_em_mid++, g_em_local_al_mac, band);
}

static int easymesh_on_rx_cmdu(const struct zmesh_mod_host_api *host,
			       const uint8_t src_mac[6], uint16_t msg_type,
			       uint16_t mid, uint8_t flags,
			       const uint8_t *tlv_buf, size_t tlv_len)
{
	(void)src_mac;
	(void)msg_type;
	(void)mid;
	(void)flags;
	(void)tlv_buf;
	(void)tlv_len;
	if (host && !zmesh_mac_is_zero(host->local_al_mac))
		memcpy(g_em_local_al_mac, host->local_al_mac, 6U);
	return 0;
}

static zmesh_err_t easymesh_exec_action(const struct zmesh_mod_host_api *host,
					struct zmesh_node_ir *target,
					const struct zmesh_action_ir *act)
{
	(void)target;
	(void)act;
	if (host && !zmesh_mac_is_zero(host->local_al_mac))
		memcpy(g_em_local_al_mac, host->local_al_mac, 6U);
	return ZMESH_ERR_UNSUPPORTED;
}

static zmesh_err_t easymesh_lower_roam(const struct zmesh_node_ir *target,
				       const struct zmesh_roam_req_ir *req,
				       struct zmesh_tx_frame *tx_out)
{
	if (!target || !req || !tx_out)
		return ZMESH_ERR_INVAL;
	memset(tx_out, 0, sizeof(*tx_out));
	tx_out->ethertype = ZMESH_ETH_P_1905;
	memcpy(tx_out->dst_mac, target->al_mac, 6U);
	return zmesh_1905_build_client_steer(tx_out->buf, sizeof(tx_out->buf), &tx_out->len,
					     g_em_mid++, req);
}

static const struct zmesh_proto_ops g_easymesh_ops = {
	.match_frame  = easymesh_match,
	.decode_to_ir = easymesh_decode,
	.lower_intent = easymesh_lower_intent,
	.lower_roam   = easymesh_lower_roam,
	.on_rx_cmdu   = easymesh_on_rx_cmdu,
	.exec_action  = easymesh_exec_action
};

static const struct zmesh_mod_desc g_easymesh_desc = {
	.abi_version = ZMESH_MOD_ABI_VERSION,
	.struct_size = sizeof(struct zmesh_mod_desc),
	.kind        = ZMESH_MOD_KIND_PROTOCOL,
	.id          = "easymesh",
	.name        = "WFA EasyMesh R1-R3+ (IEEE 1905.1a)",
	.version     = "1.0.0",
	.vendor      = "WFA",
	.ethertype   = ZMESH_ETH_P_1905,
	.oui         = { 0x00, 0x00, 0x00 },
	.has_oui     = false,
	.caps        = ZMESH_MOD_CAP_EASYMESH | ZMESH_MOD_CAP_ROAM_BTM,
	.proto_ops   = &g_easymesh_ops
};

#ifdef ZMESH_MOD_BUILTIN
const struct zmesh_mod_desc *zmesh_mod_easymesh_desc(void)
{
	return &g_easymesh_desc;
}
#else
const struct zmesh_mod_desc *zmesh_mod_get_desc(void)
{
	return &g_easymesh_desc;
}
#endif
