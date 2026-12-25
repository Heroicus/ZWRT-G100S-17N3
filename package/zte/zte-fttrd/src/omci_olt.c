/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "zte_fttrd.h"

/* OMCI frame exchanged with the ZX279201 over the inner port, same layout as the
 * factory driver (fpp_convertDrvPkt2CpuPkt / fpp_convertCpuPkt2DrvPkt):
 * [0..5] DA | [6..11] SA | [12..13] 0x0701 | [14..15] gemport | [16..17] type |
 * [18..63] zero | [64..107] OMCI without its CRC
 *
 * The chip strips a fixed 64-byte header. A frame with the OMCI right after the
 * type field is dropped without any error counter moving. It also appends the
 * OMCI CRC downstream and checks it upstream (rsmcon_0 omci_crc_en0).
 */
struct zx201_omci_frame {
	uint8_t da[6];
	uint8_t sa[6];
	uint16_t tpid_be;
	uint16_t gem_be;
	uint16_t etype_be;
	uint8_t pad[46];
	uint16_t tc_id_be;
	uint8_t msg_type;
	uint8_t dev_id;
	uint16_t me_class_be;
	uint16_t me_inst_be;
	uint8_t content[32];
	uint32_t trailer_len_be;
} __attribute__((packed));

_Static_assert(sizeof(struct zx201_omci_frame) == 108, "OMCI frame layout");

/* ITU-T G.988 Table 11.2.2-1 Baseline OMCI actions (AR=0x40 set on requests) */
#define OMCI_ACT_CREATE			0x44U /* AR | 4  */
#define OMCI_ACT_DELETE			0x46U /* AR | 6  */
#define OMCI_ACT_SET			0x48U /* AR | 8  */
#define OMCI_ACT_GET			0x49U /* AR | 9  */
#define OMCI_ACT_GET_ALL_ALARMS		0x4bU /* AR | 11 */
#define OMCI_ACT_GET_ALL_ALARMS_NEXT	0x4cU /* AR | 12 */
#define OMCI_ACT_MIB_UPLOAD		0x4dU /* AR | 13 */
#define OMCI_ACT_MIB_UPLOAD_NEXT	0x4eU /* AR | 14 */
#define OMCI_ACT_MIB_RESET		0x4fU /* AR | 15 */
#define OMCI_ACT_REBOOT			0x59U /* AR | 25 */
#define OMCI_ACT_GET_CURRENT_DATA	0x5cU /* AR | 28 */

#define OMCI_TIMEOUT_MS		1000
#define OMCI_TIMEOUT_SLOW_MS	3000	/* MIB reset, and the upload snapshot */
#define OMCI_ALARM_TIMEOUT_MS	5000
#define OMCI_RESENDS		3U
#define OMCI_MAX_UPLOAD		FTTR_MIB_MAX_ENTRIES

#define OMCI_BRIDGE		1U	/* ME 45 */
#define OMCI_DEF_TCONT		0x8001U
#define OMCI_DEF_ANIG		0x8001U
#define OMCI_BP_ANI		0x0101U	/* ME 47 instances, freely chosen by the OLT */
#define OMCI_BP_UNI		0x2101U
#define OMCI_BP_VEIP		0xa101U
#define OMCI_TD_US		0x0001U	/* ME 280 Traffic Descriptor: upstream */
#define OMCI_TD_DS		0x0002U	/* ME 280 Traffic Descriptor: downstream */

enum omci_prov_phase {
	OMCI_PROV_IDLE = 0,
	OMCI_PROV_RESET,
	OMCI_PROV_UPLOAD,
	OMCI_PROV_UPLOAD_NEXT,
	OMCI_PROV_CONFIG,
	OMCI_PROV_RO_UPLOAD,
	OMCI_PROV_RO_UPLOAD_NEXT,
};

struct omci_req {
	uint8_t type;
	uint16_t me_class;
	uint16_t me_inst;
	uint8_t c[32];
	bool must;	/* the slave carries no traffic without it */
};

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void omci_extract_ascii(const uint8_t *src, size_t max_len,
			       char *dst, size_t dst_sz)
{
	char tmp[32];
	size_t n = 0U;

	if (!dst || dst_sz == 0U)
		return;
	dst[0] = '\0';
	if (max_len >= sizeof(tmp))
		max_len = sizeof(tmp) - 1U;
	for (size_t i = 0U; i < max_len; i++) {
		uint8_t ch = src[i];

		if (ch == '\0')
			break;
		if (ch >= 0x20U && ch <= 0x7eU)
			tmp[n++] = (char)ch;
	}
	while (n > 0U && tmp[n - 1U] == ' ')
		n--;
	tmp[n] = '\0';
	const char *p = tmp;
	while (*p == ' ')
		p++;
	snprintf(dst, dst_sz, "%s", p);
}

int omci_olt_open(struct fttr_ctx *ctx)
{
	struct ifreq ifr;

	omci_olt_close(ctx);
	ctx->omci_sock = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
				htons(ETH_P_ALL));
	if (ctx->omci_sock < 0)
		return -errno;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "mini-olt");
	if (ioctl(ctx->omci_sock, SIOCGIFINDEX, &ifr) < 0) {
		omci_olt_close(ctx);
		return -ENODEV;
	}
	ctx->omci_ifindex = ifr.ifr_ifindex;

	if (ioctl(ctx->omci_sock, SIOCGIFHWADDR, &ifr) == 0)
		memcpy(ctx->host_mac, ifr.ifr_hwaddr.sa_data, 6);
	else {
		const uint8_t def_mac[6] = { 0x02, 0x00, 0x5a, 0x54, 0x45, 0x00 };
		memcpy(ctx->host_mac, def_mac, 6);
	}

	/* Ensure mini-olt netdev is UP so 0x0701 packets arrive */
	if (ioctl(ctx->omci_sock, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_UP)) {
		ifr.ifr_flags |= IFF_UP;
		(void)ioctl(ctx->omci_sock, SIOCSIFFLAGS, &ifr);
	}

	struct sockaddr_ll sll = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ETH_P_ALL),
		.sll_ifindex = ctx->omci_ifindex,
	};
	if (bind(ctx->omci_sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		int err = -errno;
		omci_olt_close(ctx);
		return err;
	}
	return 0;
}

static int omci_send_pdu(struct fttr_ctx *ctx, uint16_t gem, uint8_t msg_type,
			 uint16_t me_class, uint16_t me_inst,
			 const uint8_t content[32])
{
	struct zx201_omci_frame f;
	static const uint8_t peer_mac[6] = { 0x02, 0x00, 0x5a, 0x54, 0x45, 0x01 };

	if (ctx->omci_sock < 0)
		return -EBADF;

	memset(&f, 0, sizeof(f));
	memcpy(f.da, peer_mac, 6);
	memcpy(f.sa, ctx->host_mac, 6);
	f.tpid_be = htons(0x0701U);
	f.gem_be = htons(gem);
	f.etype_be = htons(0x88b5U);
	f.tc_id_be = htons(++ctx->omci_tid_seq | 0x8000U);
	f.msg_type = msg_type; /* AR=1 | action */
	f.dev_id = 0x0aU;      /* ITU-T G.988 Baseline OMCI */
	f.me_class_be = htons(me_class);
	f.me_inst_be = htons(me_inst);
	if (content)
		memcpy(f.content, content, 32);
	f.trailer_len_be = htonl(0x00000028U);

	return send(ctx->omci_sock, &f, sizeof(f), 0) < 0 ? -errno : 0;
}

/* --------------------------------------------------------------------------
 * MIB Upload Capture & JSON Snapshot Persistence
 * -------------------------------------------------------------------------- */

void omci_olt_free_onu(struct fttr_onu *onu)
{
	if (!onu)
		return;
	free(onu->mib_entries);
	onu->mib_entries = NULL;
	onu->mib_count = 0U;
	onu->mib_cap = 0U;
	onu->mib_vendor_count = 0U;
	onu->mib_snapshot_path[0] = '\0';
	onu->mib_check = false;
	onu->mib_zero_logged = false;
}

void omci_olt_cleanup(struct fttr_ctx *ctx)
{
	if (!ctx)
		return;
	for (int i = 0; i < FTTR_MAX_ONUS; i++)
		omci_olt_free_onu(&ctx->onus[i]);
}

bool omci_mib_is_priority_std(uint16_t me_class)
{
	switch (me_class) {
	case 2U:   /* ONU Data */
	case 5U:   /* Cardholder */
	case 6U:   /* Circuit Pack */
	case 7U:   /* Software Image */
	case 11U:  /* PPTP Ethernet UNI */
	case 24U:  /* Ethernet PMHD */
	case 45U:  /* MAC Bridge Service Profile */
	case 47U:  /* MAC Bridge Port Config Data */
	case 84U:  /* VLAN Tagging Filter Data */
	case 131U: /* OLT-G */
	case 171U: /* Extended VLAN Tagging Op Config Data */
	case 256U: /* ONU-G */
	case 257U: /* ONU2-G */
	case 262U: /* T-CONT */
	case 263U: /* ANI-G */
	case 266U: /* GEM Interworking TP */
	case 268U: /* GEM Port Network CTP */
	case 272U: /* GAL Ethernet Profile */
	case 277U: /* Priority Queue */
	case 280U: /* Traffic Descriptor */
	case 281U: /* Multicast GEM Interworking TP */
	case 296U: /* Ethernet PMHD 3 */
	case 321U: /* Ethernet Frame PMHD Downstream */
	case 322U: /* Ethernet Frame PMHD Upstream */
	case 329U: /* VEIP */
	case 334U: /* Ethernet Frame Extended PM */
		return true;
	default:
		return false;
	}
}

static void omci_mib_reset(struct fttr_onu *onu, uint32_t hint_cap)
{
	if (hint_cap > FTTR_MIB_MAX_ENTRIES)
		hint_cap = FTTR_MIB_MAX_ENTRIES;
	onu->mib_count = 0U;
	onu->mib_vendor_count = 0U;
	if (hint_cap == 0U)
		return;
	if (hint_cap > onu->mib_cap) {
		struct fttr_mib_entry *buf = realloc(onu->mib_entries,
						     hint_cap * sizeof(*buf));
		if (!buf)
			return;
		onu->mib_entries = buf;
		onu->mib_cap = hint_cap;
	}
}

static void omci_mib_record(struct fttr_onu *onu, const uint8_t c[32])
{
	uint16_t me_class = get16(&c[0]);
	uint16_t me_inst = get16(&c[2]);
	uint16_t attr_mask = get16(&c[4]);

	if (onu->mib_count >= FTTR_MIB_MAX_ENTRIES)
		return;
	if (onu->mib_count >= onu->mib_cap) {
		uint32_t next_cap = onu->mib_cap ? onu->mib_cap * 2U : 64U;
		if (next_cap > FTTR_MIB_MAX_ENTRIES)
			next_cap = FTTR_MIB_MAX_ENTRIES;
		struct fttr_mib_entry *buf = realloc(onu->mib_entries,
						     next_cap * sizeof(*buf));
		if (!buf)
			return;
		onu->mib_entries = buf;
		onu->mib_cap = next_cap;
	}

	struct fttr_mib_entry *e = &onu->mib_entries[onu->mib_count++];
	e->me_class = me_class;
	e->me_inst = me_inst;
	e->attr_mask = attr_mask;
	memcpy(e->data, &c[6], sizeof(e->data));
	if (me_class >= 65280U)
		onu->mib_vendor_count++;
}

static void omci_json_fputs_escaped(FILE *fp, const char *s)
{
	fputc('"', fp);
	if (s) {
		for (; *s; s++) {
			unsigned char ch = (unsigned char)*s;

			if (ch == '"' || ch == '\\') {
				fputc('\\', fp);
				fputc((int)ch, fp);
			} else if (ch < 0x20U) {
				fprintf(fp, "\\u%04x", ch);
			} else {
				fputc((int)ch, fp);
			}
		}
	}
	fputc('"', fp);
}

static void omci_mib_write_snapshot(struct fttr_onu *onu)
{
	char path[64], tmp_path[80];
	FILE *fp;

	snprintf(path, sizeof(path), "/tmp/fttr-mib-onu%u.json",
		 (unsigned int)onu->onu_id);
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

	fp = fopen(tmp_path, "w");
	if (!fp) {
		fttr_log_err("onu=%u failed to write %s: %s\n",
			     onu->onu_id, tmp_path, strerror(errno));
		return;
	}

	fprintf(fp, "{\"onu_id\":%u,\"sn\":", (unsigned int)onu->onu_id);
	omci_json_fputs_escaped(fp, onu->sn);
	fputs(",\"model\":", fp);
	omci_json_fputs_escaped(fp, onu->model);
	fprintf(fp, ",\"total_entries\":%u,\"vendor_count\":%u,\"entries\":[",
		onu->mib_count, onu->mib_vendor_count);

	for (uint32_t i = 0U; i < onu->mib_count; i++) {
		const struct fttr_mib_entry *e = &onu->mib_entries[i];
		char hex[53];

		for (size_t b = 0U; b < sizeof(e->data); b++)
			snprintf(&hex[b * 2U], 3U, "%02x", e->data[b]);
		fprintf(fp,
			"%s{\"me_class\":%u,\"me_inst\":%u,\"attr_mask\":\"0x%04x\",\"data_hex\":\"%s\",\"vendor\":%s}",
			i ? "," : "",
			(unsigned int)e->me_class,
			(unsigned int)e->me_inst,
			(unsigned int)e->attr_mask,
			hex,
			(e->me_class >= 65280U) ? "true" : "false");
	}
	fputs("]}\n", fp);

	if (fflush(fp) != 0 || ferror(fp)) {
		fclose(fp);
		(void)unlink(tmp_path);
		return;
	}
	fclose(fp);
	if (rename(tmp_path, path) == 0) {
		snprintf(onu->mib_snapshot_path, sizeof(onu->mib_snapshot_path),
			 "%s", path);
	} else {
		(void)unlink(tmp_path);
	}
}

/* --------------------------------------------------------------------------
 * Pure ITU-T G.988 OMCI Control PDU Builders
 * -------------------------------------------------------------------------- */

static bool omci_speed_mode_to_code(const char *mode, uint8_t *code_out)
{
	if (!mode || !code_out)
		return false;
	if (strcmp(mode, "auto") == 0) {
		*code_out = 0x00U;
		return true;
	}
	if (strcmp(mode, "1000f") == 0) {
		*code_out = 0x03U;
		return true;
	}
	if (strcmp(mode, "100f") == 0) {
		*code_out = 0x02U;
		return true;
	}
	if (strcmp(mode, "100h") == 0) {
		*code_out = 0x12U;
		return true;
	}
	if (strcmp(mode, "10f") == 0) {
		*code_out = 0x01U;
		return true;
	}
	if (strcmp(mode, "10h") == 0) {
		*code_out = 0x11U;
		return true;
	}
	return false;
}

static const char *omci_code_to_speed_mode(uint8_t code)
{
	switch (code) {
	case 0x01U: return "10f";
	case 0x02U: return "100f";
	case 0x03U: return "1000f";
	case 0x11U: return "10h";
	case 0x12U: return "100h";
	default:    return "auto";
	}
}

static void omci_build_reboot(struct fttr_omci_cmd *cmd)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_REBOOT;
	cmd->me_class = 256U; /* ONU-G */
	cmd->me_inst = 0U;
	cmd->c[0] = 0x00U;    /* unconditional reboot */
}

static void omci_build_uni_admin(struct fttr_omci_cmd *cmd, uint16_t uni_inst,
				 bool enable)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_SET;
	cmd->me_class = 11U;  /* PPTP Ethernet UNI */
	cmd->me_inst = uni_inst;
	put16(&cmd->c[0], 0x0800U); /* Attr 5: Administrative state */
	cmd->c[2] = enable ? 0x00U : 0x01U; /* 0=unlock, 1=lock */
}

static void omci_build_uni_speed_mode(struct fttr_omci_cmd *cmd,
				      uint16_t uni_inst, uint8_t code)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_SET;
	cmd->me_class = 11U;  /* PPTP Ethernet UNI */
	cmd->me_inst = uni_inst;
	put16(&cmd->c[0], 0x2000U); /* Attr 3: Auto detection configuration */
	cmd->c[2] = code;
}

/* ME 84 VLAN tagging filter data (ITU-T G.988 9.3.11) on UNI bridge port */
static void omci_build_vlan_filter_create(struct fttr_omci_cmd *cmd,
					  uint16_t bp_inst, uint16_t vlan_id)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_CREATE;
	cmd->me_class = 84U;
	cmd->me_inst = bp_inst;
	put16(&cmd->c[0], (uint16_t)(vlan_id & 0x0fffU)); /* Attr 1: VLAN filter list[0] */
	cmd->c[24] = 0x10U; /* Attr 2: Forward op (untagged bridge, tagged filter VID) */
	cmd->c[25] = 0x01U; /* Attr 3: Number of entries */
}

static void omci_build_vlan_filter_set(struct fttr_omci_cmd *cmd,
				       uint16_t bp_inst, uint16_t vlan_id)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_SET;
	cmd->me_class = 84U;
	cmd->me_inst = bp_inst;
	put16(&cmd->c[0], 0xe000U); /* Attr 1 | Attr 2 | Attr 3 */
	put16(&cmd->c[2], (uint16_t)(vlan_id & 0x0fffU));
	cmd->c[26] = 0x10U;
	cmd->c[27] = 0x01U;
}

static void omci_build_vlan_filter_delete(struct fttr_omci_cmd *cmd,
					  uint16_t bp_inst)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_DELETE;
	cmd->me_class = 84U;
	cmd->me_inst = bp_inst;
}

static uint32_t omci_td_burst_bytes(uint32_t bps)
{
	uint32_t burst = bps / 8U;

	if (burst < 16384U)
		burst = 16384U;
	if (burst > 262144U)
		burst = 262144U;
	return burst;
}

/* ME 280 Traffic Descriptor (ITU-T G.988 9.2.14): SIR/CIR & PIR in bytes/sec */
static void omci_build_td_create(struct fttr_omci_cmd *cmd, uint16_t td_inst,
				 uint32_t rate_kbps)
{
	uint32_t bps = rate_kbps * 125U;
	uint32_t burst = omci_td_burst_bytes(bps);

	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_CREATE;
	cmd->me_class = 280U;
	cmd->me_inst = td_inst;
	put32(&cmd->c[0], bps);    /* Attr 1: CIR / SIR (bytes/s) */
	put32(&cmd->c[4], bps);    /* Attr 2: PIR (bytes/s) */
	put32(&cmd->c[8], burst);  /* Attr 3: CBS (bytes) */
	put32(&cmd->c[12], burst); /* Attr 4: PBS (bytes) */
	cmd->c[16] = 0x00U;        /* Attr 5: Colour mode (0=colour-blind) */
	cmd->c[17] = 0x00U;        /* Attr 6: Ingress colour marking */
	cmd->c[18] = 0x00U;        /* Attr 7: Egress colour marking */
	cmd->c[19] = 0x00U;        /* Attr 8: Meter type (0=not specified) */
}

static void omci_build_td_set(struct fttr_omci_cmd *cmd, uint16_t td_inst,
			      uint32_t rate_kbps)
{
	uint32_t bps = rate_kbps * 125U;
	uint32_t burst = omci_td_burst_bytes(bps);

	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_SET;
	cmd->me_class = 280U;
	cmd->me_inst = td_inst;
	put16(&cmd->c[0], 0xf000U); /* Attr 1 | Attr 2 | Attr 3 | Attr 4 */
	put32(&cmd->c[2], bps);
	put32(&cmd->c[6], bps);
	put32(&cmd->c[10], burst);
	put32(&cmd->c[14], burst);
}

static void omci_build_td_delete(struct fttr_omci_cmd *cmd, uint16_t td_inst)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_DELETE;
	cmd->me_class = 280U;
	cmd->me_inst = td_inst;
}

/* ME 268 GEM Port Network CTP (ITU-T G.988 9.2.3):
 * Attr 5 (mask 0x0800): Traffic descriptor profile pointer for upstream
 * Attr 9 (mask 0x0080): Traffic descriptor profile pointer for downstream
 */
static void omci_build_gem_td_attach(struct fttr_omci_cmd *cmd,
				     uint16_t gem_inst, bool downstream,
				     uint16_t td_inst)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_SET;
	cmd->me_class = 268U;
	cmd->me_inst = gem_inst;
	put16(&cmd->c[0], downstream ? 0x0080U : 0x0800U);
	put16(&cmd->c[2], td_inst);
}

static void omci_build_get_all_alarms(struct fttr_omci_cmd *cmd)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_GET_ALL_ALARMS;
	cmd->me_class = 2U; /* ONU Data */
	cmd->me_inst = 0U;
	cmd->c[0] = 0x00U;  /* mode 0: get all alarms regardless of ARC */
}

static void omci_build_get_all_alarms_next(struct fttr_omci_cmd *cmd,
					   uint16_t seq)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->type = OMCI_ACT_GET_ALL_ALARMS_NEXT;
	cmd->me_class = 2U;
	cmd->me_inst = 0U;
	put16(&cmd->c[0], seq);
}

/* --------------------------------------------------------------------------
 * Pure ITU-T G.988 ME Attribute Parsers (Shared by Get RX & MIB Upload)
 * -------------------------------------------------------------------------- */

static void omci_parse_onu_g(struct fttr_onu *onu, uint16_t mask,
			     const uint8_t *attr, size_t attr_len)
{
	size_t off = 0U;

	if (mask & 0x8000U) { /* Attr 1: Vendor ID (4 bytes ASCII) */
		if (off + 4U > attr_len)
			return;
		omci_extract_ascii(&attr[off], 4U, onu->vendor_id,
				   sizeof(onu->vendor_id));
		off += 4U;
	}
	if (mask & 0x4000U) { /* Attr 2: Version / HW version (14 bytes ASCII) */
		if (off + 14U > attr_len)
			return;
		omci_extract_ascii(&attr[off], 14U, onu->hw_ver,
				   sizeof(onu->hw_ver));
		off += 14U;
	}
	if ((mask & 0xc000U) == 0xc000U ||
	    (onu->vendor_id[0] != '\0' && onu->hw_ver[0] != '\0'))
		onu->got_onu_g = true;
}

static void omci_parse_onu2_g(struct fttr_onu *onu, uint16_t mask,
			      const uint8_t *attr, size_t attr_len)
{
	size_t off = 0U;

	if (mask & 0x8000U) { /* Attr 1: Equipment ID (20 bytes ASCII) */
		char eq[24];

		if (off + 20U > attr_len)
			return;
		omci_extract_ascii(&attr[off], 20U, eq, sizeof(eq));
		if (eq[0])
			snprintf(onu->model, sizeof(onu->model), "%s", eq);
		off += 20U;
	}
	if (mask & 0x4000U) { /* Attr 2: OMCC version (1 byte uint8) */
		if (off + 1U > attr_len)
			return;
		onu->omcc_ver = attr[off];
		off += 1U;
	}
	if ((mask & 0xc000U) == 0xc000U ||
	    (onu->model[0] != '\0' && onu->omcc_ver != 0U))
		onu->got_onu2_g = true;
}

static void omci_refresh_sw_summary(struct fttr_onu *onu)
{
	const char *act = "";
	const char *stby = "";

	if (onu->sw_active[0]) {
		act = onu->sw_ver[0];
		stby = onu->sw_ver[1];
	} else if (onu->sw_active[1]) {
		act = onu->sw_ver[1];
		stby = onu->sw_ver[0];
	} else if (onu->sw_committed[0]) {
		act = onu->sw_ver[0];
		stby = onu->sw_ver[1];
	} else if (onu->sw_committed[1]) {
		act = onu->sw_ver[1];
		stby = onu->sw_ver[0];
	} else if (onu->sw_seen[0]) {
		act = onu->sw_ver[0];
		stby = onu->sw_ver[1];
	} else if (onu->sw_seen[1]) {
		act = onu->sw_ver[1];
		stby = onu->sw_ver[0];
	}

	snprintf(onu->fw_ver_active, sizeof(onu->fw_ver_active), "%s", act);
	snprintf(onu->fw_ver_standby, sizeof(onu->fw_ver_standby), "%s", stby);
	snprintf(onu->fw_ver, sizeof(onu->fw_ver), "%s", act);
}

static void omci_parse_sw_image(struct fttr_onu *onu, uint16_t inst,
				uint16_t mask, const uint8_t *attr,
				size_t attr_len)
{
	size_t off = 0U;

	if (inst > 1U)
		return;
	if (mask & 0x8000U) { /* Attr 1: Version (14 bytes ASCII) */
		if (off + 14U > attr_len)
			return;
		omci_extract_ascii(&attr[off], 14U, onu->sw_ver[inst],
				   sizeof(onu->sw_ver[inst]));
		off += 14U;
	}
	if (mask & 0x4000U) { /* Attr 2: Is committed (1 byte) */
		if (off + 1U > attr_len)
			return;
		onu->sw_committed[inst] = (attr[off] != 0U);
		off += 1U;
	}
	if (mask & 0x2000U) { /* Attr 3: Is active (1 byte) */
		if (off + 1U > attr_len)
			return;
		onu->sw_active[inst] = (attr[off] != 0U);
		off += 1U;
	}
	if ((mask & 0xe000U) != 0U) {
		onu->sw_seen[inst] = true;
		omci_refresh_sw_summary(onu);
	}
}

static void omci_parse_pptp_uni(struct fttr_onu *onu, uint16_t inst,
				uint16_t mask, const uint8_t *attr,
				size_t attr_len)
{
	uint8_t ucnt = (onu->omci_uni_cnt > FTTR_MAX_UNIS) ?
		       FTTR_MAX_UNIS : onu->omci_uni_cnt;
	int p = -1;

	for (uint8_t i = 0U; i < ucnt; i++) {
		if (onu->omci_uni[i] == inst) {
			p = (int)i;
			break;
		}
	}
	if (p < 0)
		return;

	size_t off = 0U;
	bool has_sensed = false, has_auto = false, has_admin = false;
	bool has_oper = false, has_cfg = false;
	uint8_t sensed = 0U, auto_det = 0U, admin = 0U, oper = 1U, cfg = 0U;

	if (mask & 0x8000U) { /* Attr 1: Expected type (1B) */
		if (off + 1U > attr_len) return;
		off += 1U;
	}
	if (mask & 0x4000U) { /* Attr 2: Sensed type (1B) */
		if (off + 1U > attr_len) return;
		sensed = attr[off++];
		has_sensed = true;
	}
	if (mask & 0x2000U) { /* Attr 3: Auto detection config (1B) */
		if (off + 1U > attr_len) return;
		auto_det = attr[off++];
		has_auto = true;
	}
	if (mask & 0x1000U) { /* Attr 4: Ethernet loopback config (1B) */
		if (off + 1U > attr_len) return;
		off += 1U;
	}
	if (mask & 0x0800U) { /* Attr 5: Administrative state (1B) */
		if (off + 1U > attr_len) return;
		admin = attr[off++];
		has_admin = true;
	}
	if (mask & 0x0400U) { /* Attr 6: Operational state (1B) */
		if (off + 1U > attr_len) return;
		oper = attr[off++];
		has_oper = true;
	}
	if (mask & 0x0200U) { /* Attr 7: Configuration ind (1B) */
		if (off + 1U > attr_len) return;
		cfg = attr[off++];
		has_cfg = true;
	}

	struct fttr_uni_port *u = &onu->unis[p];
	u->me_inst = inst;
	if (has_admin)
		u->admin_locked = (admin != 0U);
	if (has_auto)
		snprintf(u->speed_mode, sizeof(u->speed_mode), "%s",
			 omci_code_to_speed_mode(auto_det));

	uint32_t link_spd = u->speed_mbps;
	const char *duplex_str = u->duplex;
	if (has_cfg) {
		switch (cfg) {
		case 0x01U: link_spd = 10U;    duplex_str = "full"; break;
		case 0x02U: link_spd = 100U;   duplex_str = "full"; break;
		case 0x03U: link_spd = 1000U;  duplex_str = "full"; break;
		case 0x04U: link_spd = 10000U; duplex_str = "full"; break;
		case 0x05U: link_spd = 2500U;  duplex_str = "full"; break;
		case 0x06U: link_spd = 5000U;  duplex_str = "full"; break;
		case 0x11U: link_spd = 10U;    duplex_str = "half"; break;
		case 0x12U: link_spd = 100U;   duplex_str = "half"; break;
		case 0x13U: link_spd = 1000U;  duplex_str = "half"; break;
		default:    link_spd = 0U;     duplex_str = "";     break;
		}
	}
	if (has_sensed) {
		uint32_t max_spd = 1000U;
		switch (sensed) {
		case 0x18U: max_spd = 100U; break;
		case 0x2fU: max_spd = 1000U; break;
		case 0x31U: max_spd = 10000U; break;
		case 0x32U: max_spd = 2500U; break;
		case 0x33U: max_spd = 5000U; break;
		case 0x35U: max_spd = (link_spd > 2500U) ? link_spd : 2500U; break;
		default:    max_spd = 1000U; break;
		}
		if (link_spd > max_spd)
			max_spd = link_spd;
		u->max_speed_mbps = max_spd;
	}
	if (has_oper)
		u->link_up = (oper == 0U);
	if (has_oper || has_cfg) {
		if (u->link_up) {
			u->speed_mbps = link_spd;
			if (has_cfg)
				snprintf(u->duplex, sizeof(u->duplex), "%s",
					 duplex_str);
		} else {
			u->speed_mbps = 0U;
			u->duplex[0] = '\0';
		}
	}
	if ((uint8_t)(p + 1) > onu->uni_count)
		onu->uni_count = (uint8_t)(p + 1);
}

static void omci_parse_eth_pm24(struct fttr_onu *onu, uint8_t p, uint16_t mask,
				const uint8_t *attr, size_t attr_len)
{
	size_t off = 0U;
	uint64_t ovf = 0U;
	bool has_ovf = false;

	if (mask & 0x8000U) { if (off + 1U > attr_len) return; off += 1U; }
	if (mask & 0x4000U) { if (off + 2U > attr_len) return; off += 2U; }
	if (mask & 0x2000U) { /* Attr 3: FCS errors (4B) */
		if (off + 4U > attr_len) return;
		onu->unis[p].crc_errors = get32(&attr[off]);
		off += 4U;
	}
	for (unsigned int bit = 3U; bit < 6U; bit++) { /* Attrs 4..6 */
		if (mask & (0x8000U >> bit)) {
			if (off + 4U > attr_len) return;
			off += 4U;
		}
	}
	if (mask & 0x0200U) { /* Attr 7: Buffer overflows on receive (4B) */
		if (off + 4U > attr_len) return;
		ovf += get32(&attr[off]);
		has_ovf = true;
		off += 4U;
	}
	if (mask & 0x0100U) { /* Attr 8: Buffer overflows on transmit (4B) */
		if (off + 4U > attr_len) return;
		ovf += get32(&attr[off]);
		has_ovf = true;
		off += 4U;
	}
	if (has_ovf && onu->pm296_state[p] != FTTR_PM_SUPPORTED &&
	    onu->pm322_state[p] != FTTR_PM_SUPPORTED)
		onu->unis[p].drop_events = ovf;
}

static void omci_parse_eth_pm296(struct fttr_onu *onu, uint8_t p, uint16_t mask,
				 const uint8_t *attr, size_t attr_len)
{
	size_t off = 0U;

	if (mask & 0x8000U) { if (off + 1U > attr_len) return; off += 1U; }
	if (mask & 0x4000U) { if (off + 2U > attr_len) return; off += 2U; }
	if (mask & 0x2000U) { /* Attr 3: Drop events (4B) */
		if (off + 4U > attr_len) return;
		onu->unis[p].drop_events = get32(&attr[off]);
		off += 4U;
	}
	if (mask & 0x1000U) { /* Attr 4: Octets (4B) */
		if (off + 4U > attr_len) return;
		if (onu->pm322_state[p] != FTTR_PM_SUPPORTED)
			onu->unis[p].rx_bytes = get32(&attr[off]);
		off += 4U;
	}
	if (mask & 0x0800U) { /* Attr 5: Packets (4B) */
		if (off + 4U > attr_len) return;
		if (onu->pm322_state[p] != FTTR_PM_SUPPORTED)
			onu->unis[p].rx_packets = get32(&attr[off]);
		off += 4U;
	}
}

static void omci_parse_eth_pm321_322(struct fttr_onu *onu, uint8_t p,
				     bool is_us, uint16_t mask,
				     const uint8_t *attr, size_t attr_len)
{
	size_t off = 0U;

	if (mask & 0x8000U) { if (off + 1U > attr_len) return; off += 1U; }
	if (mask & 0x4000U) { if (off + 2U > attr_len) return; off += 2U; }
	if (mask & 0x2000U) { /* Attr 3: Drop events (4B) */
		if (off + 4U > attr_len) return;
		if (is_us)
			onu->unis[p].drop_events = get32(&attr[off]);
		off += 4U;
	}
	if (mask & 0x1000U) { /* Attr 4: Octets (4B) */
		if (off + 4U > attr_len) return;
		if (is_us)
			onu->unis[p].rx_bytes = get32(&attr[off]);
		else
			onu->unis[p].tx_bytes = get32(&attr[off]);
		off += 4U;
	}
	if (mask & 0x0800U) { /* Attr 5: Packets (4B) */
		if (off + 4U > attr_len) return;
		if (is_us)
			onu->unis[p].rx_packets = get32(&attr[off]);
		else
			onu->unis[p].tx_packets = get32(&attr[off]);
		off += 4U;
	}
	for (unsigned int bit = 5U; bit < 14U; bit++) { /* Attrs 6..14 (4B each) */
		if (mask & (0x8000U >> bit)) {
			if (off + 4U > attr_len) return;
			off += 4U;
		}
	}
	if (mask & 0x0002U) { /* Attr 15: CRC errored packets (4B) */
		if (off + 4U > attr_len) return;
		if (is_us && onu->pm24_state[p] != FTTR_PM_SUPPORTED)
			onu->unis[p].crc_errors = get32(&attr[off]);
		off += 4U;
	}
}

/* --------------------------------------------------------------------------
 * Stop-and-Wait OMCI Control Queue
 * -------------------------------------------------------------------------- */

static void omci_ctrl_kick(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	if (onu->prov_phase != OMCI_PROV_IDLE || onu->ctrl_inflight ||
	    onu->ctrl_count == 0U || !onu->present || !onu->online)
		return;

	const struct fttr_omci_cmd *cmd = &onu->ctrl_q[onu->ctrl_head];
	if (omci_send_pdu(ctx, onu->omci_gem, cmd->type, cmd->me_class,
			  cmd->me_inst, cmd->c) == 0) {
		onu->ctrl_tid = (uint16_t)(ctx->omci_tid_seq | 0x8000U);
		onu->ctrl_sent_ms = fttr_mono_ms();
		onu->ctrl_resends = 0U;
		onu->ctrl_inflight = true;
		fttr_arm_prov_timer();
	}
}

static void omci_ctrl_resend(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	const struct fttr_omci_cmd *cmd = &onu->ctrl_q[onu->ctrl_head];
	uint16_t seq = ctx->omci_tid_seq;

	ctx->omci_tid_seq = (uint16_t)(onu->ctrl_tid - 1U);
	(void)omci_send_pdu(ctx, onu->omci_gem, cmd->type, cmd->me_class,
			    cmd->me_inst, cmd->c);
	ctx->omci_tid_seq = seq;
	onu->ctrl_sent_ms = fttr_mono_ms();
}

static int omci_ctrl_enqueue(struct fttr_ctx *ctx, struct fttr_onu *onu,
			     const struct fttr_omci_cmd *cmd)
{
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (onu->ctrl_count >= FTTR_OMCI_CTRL_Q_SIZE)
		return -ENOSPC;

	uint8_t tail = (uint8_t)((onu->ctrl_head + onu->ctrl_count) %
				 FTTR_OMCI_CTRL_Q_SIZE);
	onu->ctrl_q[tail] = *cmd;
	onu->ctrl_count++;
	omci_ctrl_kick(ctx, onu);
	return 0;
}

static void omci_ctrl_handle_reply(struct fttr_ctx *ctx, struct fttr_onu *onu,
				   const struct zx201_omci_frame *f)
{
	if (!onu->ctrl_inflight || onu->ctrl_count == 0U ||
	    ntohs(f->tc_id_be) != onu->ctrl_tid)
		return;

	struct fttr_omci_cmd *cmd = &onu->ctrl_q[onu->ctrl_head];
	if (((f->msg_type ^ cmd->type) & 0x1fU) != 0U ||
	    ntohs(f->me_class_be) != cmd->me_class ||
	    ntohs(f->me_inst_be) != cmd->me_inst)
		return;

	uint8_t res = f->content[0];

	/* Idempotent Create -> Set fallback when ME 84 / ME 280 already exists */
	if (cmd->type == OMCI_ACT_CREATE && res == 7U) {
		if (cmd->me_class == 84U) {
			uint8_t orig[26];
			memcpy(orig, cmd->c, sizeof(orig));
			memset(cmd->c, 0, sizeof(cmd->c));
			cmd->type = OMCI_ACT_SET;
			put16(&cmd->c[0], 0xe000U);
			memcpy(&cmd->c[2], orig, sizeof(orig));
			onu->ctrl_inflight = false;
			omci_ctrl_kick(ctx, onu);
			return;
		}
		if (cmd->me_class == 280U) {
			uint8_t orig[16];
			memcpy(orig, cmd->c, sizeof(orig));
			memset(cmd->c, 0, sizeof(cmd->c));
			cmd->type = OMCI_ACT_SET;
			put16(&cmd->c[0], 0xf000U);
			memcpy(&cmd->c[2], orig, sizeof(orig));
			onu->ctrl_inflight = false;
			omci_ctrl_kick(ctx, onu);
			return;
		}
	}

	bool ok = (res == 0U || res == 7U ||
		   (cmd->type == OMCI_ACT_DELETE && res == 5U));

	/* Track dynamic ME lifecycle state */
	if (cmd->me_class == 84U && cmd->me_inst >= OMCI_BP_UNI &&
	    cmd->me_inst < OMCI_BP_UNI + FTTR_MAX_UNIS) {
		uint8_t p = (uint8_t)(cmd->me_inst - OMCI_BP_UNI);
		if (cmd->type == OMCI_ACT_DELETE && ok)
			onu->unis[p].omci_vlan_created = false;
		else if ((cmd->type == OMCI_ACT_CREATE || cmd->type == OMCI_ACT_SET) && ok)
			onu->unis[p].omci_vlan_created = true;
	} else if (cmd->me_class == 280U) {
		if (cmd->me_inst == OMCI_TD_US && ok)
			onu->omci_td_us_created = (cmd->type != OMCI_ACT_DELETE);
		else if (cmd->me_inst == OMCI_TD_DS && ok)
			onu->omci_td_ds_created = (cmd->type != OMCI_ACT_DELETE);
	} else if (cmd->type == OMCI_ACT_CREATE &&
		   (cmd->me_class == 24U || cmd->me_class == 296U ||
		    cmd->me_class == 321U || cmd->me_class == 322U)) {
		uint8_t next_st = ok ? FTTR_PM_SUPPORTED : FTTR_PM_UNSUPPORTED;
		if (cmd->me_class == 24U || cmd->me_class == 296U) {
			uint8_t ucnt = (onu->omci_uni_cnt > FTTR_MAX_UNIS) ?
				       FTTR_MAX_UNIS : onu->omci_uni_cnt;
			for (uint8_t p = 0U; p < ucnt; p++) {
				if (onu->omci_uni[p] == cmd->me_inst) {
					if (cmd->me_class == 24U)
						onu->pm24_state[p] = next_st;
					else
						onu->pm296_state[p] = next_st;
					break;
				}
			}
		} else if (cmd->me_inst >= OMCI_BP_UNI &&
			   cmd->me_inst < OMCI_BP_UNI + FTTR_MAX_UNIS) {
			uint8_t p = (uint8_t)(cmd->me_inst - OMCI_BP_UNI);
			if (cmd->me_class == 321U)
				onu->pm321_state[p] = next_st;
			else
				onu->pm322_state[p] = next_st;
		}
	}

	if (!ok && !cmd->silent_err) {
		fttr_log_err("onu=%u OMCI ctrl ME %u inst 0x%x action 0x%02x failed: result %u\n",
			     onu->onu_id, cmd->me_class, cmd->me_inst,
			     cmd->type & 0x1fU, res);
	}

	onu->ctrl_head = (uint8_t)((onu->ctrl_head + 1U) % FTTR_OMCI_CTRL_Q_SIZE);
	onu->ctrl_count--;
	onu->ctrl_inflight = false;
	omci_ctrl_kick(ctx, onu);
}

/* --------------------------------------------------------------------------
 * Provisioning & Read-Only MIB Upload State Machine
 * -------------------------------------------------------------------------- */

/* MAC bridge port (ME 47) with the factory OLT's defaults */
static void omci_bridge_port(struct omci_req *r, uint16_t inst, uint8_t port,
			     uint8_t tp_type, uint16_t tp_ptr)
{
	r->me_class = 47U;
	r->me_inst = inst;
	put16(&r->c[0], OMCI_BRIDGE);
	r->c[2] = port;
	r->c[3] = tp_type;
	put16(&r->c[4], tp_ptr);
	put16(&r->c[8], 1U);	/* path cost */
	r->c[10] = 1U;		/* spanning tree */
	r->c[11] = 1U;		/* LLC encapsulation */
}

/* Request number "step" of the service model the factory master builds for its
 * slaves: one transparent MAC bridge that joins every LAN port, the VEIP and
 * the GEM ports. There is no VLAN filter, so tagged frames pass as they are.
 * Returns false past the last step.
 */
static bool omci_cfg_step(const struct fttr_onu *onu, unsigned int step,
			  struct omci_req *r)
{
	/* Downstream-only GEMs shared by all ONUs, as used by fttr0 in the kernel:
	 * 0x0ffe carries broadcast and unknown unicast, 0x0ffd multicast.
	 */
	static const uint16_t shared_gem[] = { 0x0ffeU, 0x0ffdU };
	unsigned int n = 0;

	memset(r, 0, sizeof(*r));
	r->type = OMCI_ACT_CREATE;

	/* OLT-G: the equipment ID lets a ZWRT slave recognise a ZWRT master. The
	 * vendor stays the one a factory slave expects.
	 */
	if (step == n++) {
		r->type = OMCI_ACT_SET;
		r->me_class = 131U;
		r->c[0] = 0xc0U; /* vendor ID, equipment ID */
		memcpy(&r->c[2], "ZTEG", 4);
		memset(&r->c[6], ' ', 20);
		memcpy(&r->c[6], FTTR_OLT_EQUIPMENT_ID, sizeof(FTTR_OLT_EQUIPMENT_ID) - 1U);
		return true;
	}

	/* MAC bridge service profile. Unknown MACs must be flooded, not dropped */
	if (step == n++) {
		r->me_class = 45U;
		r->me_inst = OMCI_BRIDGE;
		r->c[0] = 1U; /* spanning tree */
		r->c[1] = 1U; /* learning */
		r->c[2] = 1U; /* LAN port to LAN port */
		put16(&r->c[3], 0xffffU); /* priority: never the root */
		put16(&r->c[5], 15U * 256U); /* max age, 1/256 s */
		put16(&r->c[7], 5U * 256U);  /* hello */
		put16(&r->c[9], 15U * 256U); /* forward delay */
		put16(&r->c[15], 300U); /* ageing, low half of 4 bytes */
		return true;
	}

	for (uint8_t i = 0; i < onu->omci_uni_cnt; i++) {
		if (step == n++) {
			omci_bridge_port(r, (uint16_t)(OMCI_BP_UNI + i), (uint8_t)(i + 1U),
					 1U, onu->omci_uni[i]);
			return true;
		}
		if (step == n++) {
			r->type = OMCI_ACT_SET; /* PPTP Ethernet UNI: unlock */
			r->me_class = 11U;
			r->me_inst = onu->omci_uni[i];
			r->c[0] = 0x08U;
			return true;
		}
	}
	if (onu->omci_has_veip) {
		if (step == n++) {
			omci_bridge_port(r, OMCI_BP_VEIP, 0x20U, 11U, onu->omci_veip);
			return true;
		}
		if (step == n++) {
			r->type = OMCI_ACT_SET; /* VEIP: unlock */
			r->me_class = 329U;
			r->me_inst = onu->omci_veip;
			r->c[0] = 0x80U;
			return true;
		}
	}

	/* T-CONT: Alloc-ID = 0x100 + onu_id */
	if (step == n++) {
		r->type = OMCI_ACT_SET;
		r->me_class = 262U;
		r->me_inst = onu->omci_tcont;
		r->c[0] = 0x80U;
		put16(&r->c[2], onu->alloc_id);
		r->must = true;
		return true;
	}

	/* GAL Ethernet profile: 1600-byte payload, the factory value */
	if (step == n++) {
		r->me_class = 272U;
		r->me_inst = OMCI_BRIDGE;
		put16(&r->c[0], 1600U);
		return true;
	}

	/* Unicast service: GEM port CTP -> interworking TP -> bridge port */
	if (step == n++) {
		r->me_class = 268U;
		r->me_inst = onu->data_gem;
		put16(&r->c[0], onu->data_gem);
		put16(&r->c[2], onu->omci_tcont);
		r->c[4] = 3U; /* bidirectional */
		put16(&r->c[5], onu->omci_us_queue);
		put16(&r->c[9], onu->omci_ds_queue);
		r->must = true;
		return true;
	}
	if (step == n++) {
		r->me_class = 266U;
		r->me_inst = onu->data_gem;
		put16(&r->c[0], onu->data_gem);
		r->c[2] = 1U; /* MAC-bridged LAN */
		put16(&r->c[3], OMCI_BRIDGE);
		put16(&r->c[7], OMCI_BRIDGE);
		r->must = true;
		return true;
	}
	if (step == n++) {
		omci_bridge_port(r, OMCI_BP_ANI, 0x40U, 5U, onu->data_gem);
		return true;
	}

	/* Shared GEMs with their multicast interworking TPs. Without them the
	 * slave drops every ARP, DHCP and IPv6 ND frame the master broadcasts.
	 */
	for (unsigned int i = 0; i < sizeof(shared_gem) / sizeof(shared_gem[0]); i++) {
		if (step == n++) {
			r->me_class = 268U;
			r->me_inst = shared_gem[i];
			put16(&r->c[0], shared_gem[i]);
			r->c[4] = 2U; /* ANI-to-UNI, no T-CONT */
			put16(&r->c[9], onu->omci_ds_queue);
			r->must = true;
			return true;
		}
		if (step == n++) {
			r->me_class = 281U;
			r->me_inst = shared_gem[i];
			put16(&r->c[0], shared_gem[i]);
			r->c[2] = 1U;
			put16(&r->c[3], OMCI_BRIDGE);
			put16(&r->c[7], OMCI_BRIDGE);
			r->must = true;
			return true;
		}
		if (step == n++) {
			omci_bridge_port(r, (uint16_t)(OMCI_BP_ANI + 1U + i),
					 (uint8_t)(0x41U + i), 6U, shared_gem[i]);
			return true;
		}
	}
	return false;
}

/* Request for the current phase; false when provisioning is complete */
static bool omci_prov_req(const struct fttr_onu *onu, struct omci_req *r)
{
	memset(r, 0, sizeof(*r));
	r->me_class = 2U; /* ONU data */
	switch (onu->prov_phase) {
	case OMCI_PROV_RESET:
		r->type = OMCI_ACT_MIB_RESET;
		return true;
	case OMCI_PROV_UPLOAD:
	case OMCI_PROV_RO_UPLOAD:
		r->type = OMCI_ACT_MIB_UPLOAD;
		return true;
	case OMCI_PROV_UPLOAD_NEXT:
	case OMCI_PROV_RO_UPLOAD_NEXT:
		r->type = OMCI_ACT_MIB_UPLOAD_NEXT;
		put16(&r->c[0], onu->prov_step);
		return true;
	case OMCI_PROV_CONFIG:
		return omci_cfg_step(onu, onu->prov_step, r);
	default:
		return false;
	}
}

static void omci_prov_send(struct fttr_ctx *ctx, struct fttr_onu *onu, bool resend)
{
	struct omci_req r;
	uint16_t seq = ctx->omci_tid_seq;

	if (!omci_prov_req(onu, &r)) {
		bool ok = onu->prov_phase == OMCI_PROV_CONFIG && !onu->prov_failed;

		onu->prov_phase = OMCI_PROV_IDLE;
		onu->omci_timeouts = 0U;
		if (ok && onu->state == ONU_STATE_O5_OPERATION) {
			onu->state = ONU_STATE_OMCI_SYNCED;
			onu->omci_relocks = 0U;
			fttr_log_info("onu=%u SN=%s provisioned over OMCI (uni=%u veip=%d tcont=0x%x mib=%u vendor=%u)\n",
				      onu->onu_id, onu->sn, onu->omci_uni_cnt,
				      onu->omci_has_veip, onu->omci_tcont,
				      onu->mib_count, onu->mib_vendor_count);
		}
		omci_ctrl_kick(ctx, onu);
		return;
	}

	if (resend) {
		/* Same transaction ID, so a slow ONU cannot answer twice */
		ctx->omci_tid_seq = (uint16_t)(onu->prov_tid - 1U);
		(void)omci_send_pdu(ctx, onu->omci_gem, r.type, r.me_class, r.me_inst, r.c);
		ctx->omci_tid_seq = seq;
	} else {
		(void)omci_send_pdu(ctx, onu->omci_gem, r.type, r.me_class, r.me_inst, r.c);
		onu->prov_tid = (uint16_t)(ctx->omci_tid_seq | 0x8000U);
		onu->prov_resends = 0U;
	}
	onu->prov_sent_ms = fttr_mono_ms();
	onu->provision_mono = fttr_mono_sec();
	fttr_arm_prov_timer();
}

static void omci_prov_enter(struct fttr_ctx *ctx, struct fttr_onu *onu, uint8_t phase)
{
	onu->prov_phase = phase;
	onu->prov_step = 0U;
	omci_prov_send(ctx, onu, false);
}

int omci_olt_provision_onu(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	bool had_rate_limit = (onu->rate_limit_us_kbps > 0U);

	if (onu->prov_tries < 255U)
		onu->prov_tries++;
	onu->prov_failed = false;
	onu->mib_counts = false;
	onu->mib_check = false;
	onu->telemetry_turn = 0U;
	onu->omci_uni_cnt = 0U;
	onu->omci_has_veip = false;
	onu->omci_tcont = OMCI_DEF_TCONT;
	onu->omci_tcont_seen = false;
	onu->omci_anig = OMCI_DEF_ANIG;
	onu->omci_anig_seen = false;
	onu->omci_us_queue = 0U;
	onu->omci_ds_queue = 0U;
	onu->got_onu_g = false;
	onu->got_onu2_g = false;
	onu->asset_probes = 0U;
	onu->sw_seen[0] = false;
	onu->sw_seen[1] = false;
	onu->rate_limit_us_kbps = 0U;
	onu->rate_limit_ds_kbps = 0U;
	onu->omci_td_us_created = false;
	onu->omci_td_ds_created = false;
	onu->ctrl_head = 0U;
	onu->ctrl_count = 0U;
	onu->ctrl_inflight = false;
	onu->alarm_fetching = false;
	onu->alarms_polled = false;
	onu->alarms_dirty = false;
	onu->alarm_count = 0U;
	memset(onu->pm24_state, 0, sizeof(onu->pm24_state));
	memset(onu->pm296_state, 0, sizeof(onu->pm296_state));
	memset(onu->pm321_state, 0, sizeof(onu->pm321_state));
	memset(onu->pm322_state, 0, sizeof(onu->pm322_state));
	memset(onu->pm24_probes, 0, sizeof(onu->pm24_probes));
	memset(onu->pm296_probes, 0, sizeof(onu->pm296_probes));
	memset(onu->pm321_probes, 0, sizeof(onu->pm321_probes));
	memset(onu->pm322_probes, 0, sizeof(onu->pm322_probes));
	onu->pm24_created_mask = 0U;
	onu->pm296_created_mask = 0U;
	onu->pm321_created_mask = 0U;
	onu->pm322_created_mask = 0U;
	onu->pm_use_get = false;
	onu->pm_cursor = 0U;

	onu->uni_count = 0U;
	memset(onu->unis, 0, sizeof(onu->unis));
	if (had_rate_limit)
		zx201_olt_refresh_dba(ctx);
	omci_prov_enter(ctx, onu, OMCI_PROV_RESET);
	return 0;
}

int omci_olt_mib_upload_ro(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (onu->prov_phase != OMCI_PROV_IDLE)
		return -EBUSY;

	fttr_log_info("onu=%u SN=%s starting read-only MIB upload\n",
		      onu->onu_id, onu->sn);
	omci_prov_enter(ctx, onu, OMCI_PROV_RO_UPLOAD);
	return 0;
}

static void omci_init_unis_from_mib(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	uint8_t cnt = onu->omci_uni_cnt;

	if (cnt > FTTR_MAX_UNIS)
		cnt = FTTR_MAX_UNIS;
	if (cnt == 0U)
		cnt = 2U; /* conservative 2x1G fallback when MIB upload yielded no ME 11 */
	onu->uni_count = cnt;
	for (uint8_t p = 0U; p < cnt; p++) {
		onu->unis[p].me_inst = (p < onu->omci_uni_cnt) ? onu->omci_uni[p] : 0U;
		onu->unis[p].link_up = false;
		onu->unis[p].admin_locked = false;
		onu->unis[p].omci_vlan_created = false;
		onu->unis[p].speed_mbps = 0U;
		onu->unis[p].max_speed_mbps = 1000U;
		onu->unis[p].vlan_id = (p == 3U && ctx->cfg.iptv_vlan > 0) ?
				       ctx->cfg.iptv_vlan : 0U;
		onu->unis[p].duplex[0] = '\0';
		snprintf(onu->unis[p].speed_mode, sizeof(onu->unis[p].speed_mode),
			 "auto");
	}
}

/* Opportunistically extract passive asset attributes seen during MIB upload */
static void omci_learn_passive_attrs(struct fttr_onu *onu, const uint8_t c[32])
{
	uint16_t me_class = get16(&c[0]);
	uint16_t inst = get16(&c[2]);
	uint16_t mask = get16(&c[4]);

	switch (me_class) {
	case 256U: /* ONU-G */
		omci_parse_onu_g(onu, mask, &c[6], 26U);
		break;
	case 257U: /* ONU2-G */
		omci_parse_onu2_g(onu, mask, &c[6], 26U);
		break;
	case 7U:   /* Software Image */
		omci_parse_sw_image(onu, inst, mask, &c[6], 26U);
		break;
	default:
		break;
	}
}

/* Note what the slave consists of. Instances come from its own MIB because
 * they differ between products.
 */
static void omci_prov_learn(struct fttr_onu *onu, const uint8_t c[32])
{
	uint16_t me_class = get16(&c[0]);
	uint16_t inst = get16(&c[2]);
	uint16_t mask = get16(&c[4]);

	omci_learn_passive_attrs(onu, c);

	switch (me_class) {
	case 11U: /* PPTP Ethernet UNI */
		for (uint8_t i = 0; i < onu->omci_uni_cnt; i++)
			if (onu->omci_uni[i] == inst)
				return;
		if (onu->omci_uni_cnt < FTTR_OMCI_MAX_UNIS)
			onu->omci_uni[onu->omci_uni_cnt++] = inst;
		break;
	case 329U: /* VEIP */
		if (!onu->omci_has_veip || inst < onu->omci_veip)
			onu->omci_veip = inst;
		onu->omci_has_veip = true;
		break;
	case 262U: /* T-CONT */
		if (!onu->omci_tcont_seen || inst < onu->omci_tcont)
			onu->omci_tcont = inst;
		onu->omci_tcont_seen = true;
		break;
	case 263U: /* ANI-G */
		if (!onu->omci_anig_seen || inst < onu->omci_anig)
			onu->omci_anig = inst;
		onu->omci_anig_seen = true;
		break;
	case 277U: { /* priority queue: attributes 1-5 precede the related port */
		static const uint8_t len[5] = { 1U, 2U, 2U, 2U, 2U };
		size_t off = 6U;

		if (!(inst & 0x8000U)) {
			if (!onu->omci_ds_queue)
				onu->omci_ds_queue = inst;
			break;
		}
		if (!(mask & 0x0400U))
			break;
		for (unsigned int a = 0; a < 5U; a++)
			if (mask & (0x8000U >> a))
				off += len[a];
		if (off + 2U > 32U)
			break;
		/* Queue of the lowest T-CONT, whatever order the slave uploads in */
		if (!onu->omci_us_queue || get16(&c[off]) < onu->omci_usq_tcont) {
			onu->omci_us_queue = inst;
			onu->omci_usq_tcont = get16(&c[off]);
		}
		break;
	}
	default:
		break;
	}
}

static void omci_prov_reply(struct fttr_ctx *ctx, struct fttr_onu *onu,
			    const struct zx201_omci_frame *f)
{
	struct omci_req r;

	if (onu->prov_phase == OMCI_PROV_IDLE || ntohs(f->tc_id_be) != onu->prov_tid ||
	    !omci_prov_req(onu, &r) || ((f->msg_type ^ r.type) & 0x1fU) != 0U ||
	    ntohs(f->me_class_be) != r.me_class || ntohs(f->me_inst_be) != r.me_inst)
		return;

	switch (onu->prov_phase) {
	case OMCI_PROV_RESET:
		if (f->content[0] != 0U)
			fttr_log_err("onu=%u MIB reset result %u\n",
				     onu->onu_id, f->content[0]);
		omci_prov_enter(ctx, onu, OMCI_PROV_UPLOAD);
		return;
	case OMCI_PROV_UPLOAD:
		onu->prov_total = get16(&f->content[0]);
		if (onu->prov_total > OMCI_MAX_UPLOAD)
			onu->prov_total = OMCI_MAX_UPLOAD;
		omci_mib_reset(onu, onu->prov_total);
		if (!onu->prov_total) {
			omci_mib_write_snapshot(onu);
			omci_init_unis_from_mib(ctx, onu);
		}
		omci_prov_enter(ctx, onu, onu->prov_total ? OMCI_PROV_UPLOAD_NEXT :
							    OMCI_PROV_CONFIG);
		return;
	case OMCI_PROV_UPLOAD_NEXT:
		omci_mib_record(onu, f->content);
		omci_prov_learn(onu, f->content);
		if (onu->prov_step + 1U >= onu->prov_total) {
			omci_mib_write_snapshot(onu);
			omci_init_unis_from_mib(ctx, onu);
			omci_prov_enter(ctx, onu, OMCI_PROV_CONFIG);
			return;
		}
		break;
	case OMCI_PROV_RO_UPLOAD:
		onu->prov_total = get16(&f->content[0]);
		if (onu->prov_total > OMCI_MAX_UPLOAD)
			onu->prov_total = OMCI_MAX_UPLOAD;
		omci_mib_reset(onu, onu->prov_total);
		if (!onu->prov_total) {
			omci_mib_write_snapshot(onu);
			fttr_log_info("onu=%u read-only MIB upload complete (entries=0 vendor=0)\n",
				      onu->onu_id);
			onu->prov_phase = OMCI_PROV_IDLE;
			omci_ctrl_kick(ctx, onu);
			return;
		}
		omci_prov_enter(ctx, onu, OMCI_PROV_RO_UPLOAD_NEXT);
		return;
	case OMCI_PROV_RO_UPLOAD_NEXT:
		omci_mib_record(onu, f->content);
		omci_learn_passive_attrs(onu, f->content);
		if (onu->prov_step + 1U >= onu->prov_total) {
			omci_mib_write_snapshot(onu);
			fttr_log_info("onu=%u read-only MIB upload complete (entries=%u vendor=%u path=%s)\n",
				      onu->onu_id, onu->mib_count,
				      onu->mib_vendor_count,
				      onu->mib_snapshot_path);
			onu->prov_phase = OMCI_PROV_IDLE;
			omci_ctrl_kick(ctx, onu);
			return;
		}
		break;
	default:
		/* 7 = the ME already existed */
		if (f->content[0] != 0U && f->content[0] != 7U) {
			fttr_log_err("onu=%u rejected ME %u inst 0x%x: result %u%s\n",
				     onu->onu_id, r.me_class, r.me_inst, f->content[0],
				     r.must ? "" : " (optional)");
			if (r.must)
				onu->prov_failed = true;
		}
		break;
	}
	onu->prov_step++;
	omci_prov_send(ctx, onu, false);
}

bool omci_olt_provision_tick(struct fttr_ctx *ctx)
{
	int64_t now = fttr_mono_ms();
	bool pending = false;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || !o->online) {
			o->prov_phase = OMCI_PROV_IDLE;
			o->ctrl_head = 0U;
			o->ctrl_count = 0U;
			o->ctrl_inflight = false;
			o->alarm_fetching = false;
			continue;
		}

		/* 1. Provisioning / MIB Upload state machine */
		if (o->prov_phase != OMCI_PROV_IDLE) {
			bool slow = o->prov_phase == OMCI_PROV_RESET ||
				    o->prov_phase == OMCI_PROV_UPLOAD ||
				    o->prov_phase == OMCI_PROV_RO_UPLOAD;

			if (now - o->prov_sent_ms <
			    (slow ? OMCI_TIMEOUT_SLOW_MS : OMCI_TIMEOUT_MS)) {
				pending = true;
				continue;
			}
			if (o->prov_resends < OMCI_RESENDS) {
				uint8_t sent = o->prov_resends;

				omci_prov_send(ctx, o, true);
				o->prov_resends = (uint8_t)(sent + 1U);
				pending = true;
				continue;
			}
			if (o->prov_phase == OMCI_PROV_RO_UPLOAD ||
			    o->prov_phase == OMCI_PROV_RO_UPLOAD_NEXT) {
				fttr_log_err("onu=%u read-only MIB upload stopped at %u/%u\n",
					     o->onu_id, o->prov_step, o->prov_total);
				if (o->mib_count > 0U)
					omci_mib_write_snapshot(o);
				o->prov_phase = OMCI_PROV_IDLE;
				omci_ctrl_kick(ctx, o);
				if (o->ctrl_inflight)
					pending = true;
				continue;
			}
			/* The upload only refines the model; go on with the defaults */
			if (o->prov_phase == OMCI_PROV_UPLOAD ||
			    o->prov_phase == OMCI_PROV_UPLOAD_NEXT) {
				fttr_log_err("onu=%u MIB upload stopped at %u/%u\n",
					     o->onu_id, o->prov_step, o->prov_total);
				if (o->mib_count > 0U)
					omci_mib_write_snapshot(o);
				omci_init_unis_from_mib(ctx, o);
				omci_prov_enter(ctx, o, OMCI_PROV_CONFIG);
				pending = true;
				continue;
			}
			fttr_log_err("onu=%u SN=%s OMCI timeout in phase %u step %u\n",
				     o->onu_id, o->sn, o->prov_phase, o->prov_step);
			o->prov_phase = OMCI_PROV_IDLE;
			if (o->omci_timeouts < 255U)
				o->omci_timeouts++;
			omci_ctrl_kick(ctx, o);
		}

		/* 2. Stop-and-wait OMCI control command queue */
		if (o->ctrl_inflight) {
			if (now - o->ctrl_sent_ms < OMCI_TIMEOUT_MS) {
				pending = true;
			} else if (o->ctrl_resends < OMCI_RESENDS) {
				o->ctrl_resends++;
				omci_ctrl_resend(ctx, o);
				pending = true;
			} else {
				const struct fttr_omci_cmd *cmd = &o->ctrl_q[o->ctrl_head];
				if (!cmd->silent_err)
					fttr_log_err("onu=%u OMCI ctrl timeout ME %u inst 0x%x action 0x%02x\n",
						     o->onu_id, cmd->me_class,
						     cmd->me_inst, cmd->type & 0x1fU);
				o->ctrl_head = (uint8_t)((o->ctrl_head + 1U) %
							 FTTR_OMCI_CTRL_Q_SIZE);
				o->ctrl_count--;
				o->ctrl_inflight = false;
				omci_ctrl_kick(ctx, o);
				if (o->ctrl_inflight)
					pending = true;
			}
		} else if (o->ctrl_count > 0U) {
			omci_ctrl_kick(ctx, o);
			if (o->ctrl_inflight)
				pending = true;
		}

		/* 3. Alarm fetch watchdog */
		if (o->alarm_fetching) {
			if (now - o->alarm_sent_ms >= OMCI_ALARM_TIMEOUT_MS)
				o->alarm_fetching = false;
			else
				pending = true;
		}
	}
	return pending;
}

/* --------------------------------------------------------------------------
 * Public ITU-T G.988 OMCI Control Commands
 * -------------------------------------------------------------------------- */

int omci_olt_reboot_onu(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	struct fttr_omci_cmd cmd;

	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;

	omci_build_reboot(&cmd);
	int rc = omci_send_pdu(ctx, onu->omci_gem, cmd.type, cmd.me_class,
			       cmd.me_inst, cmd.c);
	if (rc == 0)
		fttr_log_info("onu=%u SN=%s sent OMCI Reboot (ME 256)\n",
			      onu->onu_id, onu->sn);
	return rc;
}

int omci_olt_set_uni_admin(struct fttr_ctx *ctx, struct fttr_onu *onu,
			   uint8_t port, bool enable)
{
	struct fttr_omci_cmd cmd;

	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (port < 1U || port > FTTR_MAX_UNIS || port > onu->omci_uni_cnt)
		return -EINVAL;

	uint8_t p = (uint8_t)(port - 1U);
	omci_build_uni_admin(&cmd, onu->omci_uni[p], enable);
	int rc = omci_ctrl_enqueue(ctx, onu, &cmd);
	if (rc < 0)
		return rc;

	onu->unis[p].admin_locked = !enable;
	if (!enable) {
		onu->unis[p].link_up = false;
		onu->unis[p].speed_mbps = 0U;
		onu->unis[p].duplex[0] = '\0';
	}
	fttr_log_info("onu=%u port=%u (ME 11 inst=0x%04x) admin %s\n",
		      onu->onu_id, port, onu->omci_uni[p],
		      enable ? "unlock" : "lock");
	return 0;
}

int omci_olt_config_uni(struct fttr_ctx *ctx, struct fttr_onu *onu,
			uint8_t port, const char *speed_mode, int vlan_id)
{
	uint8_t spd_code = 0U;
	uint8_t need = 0U;

	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (port < 1U || port > FTTR_MAX_UNIS || port > onu->omci_uni_cnt)
		return -EINVAL;
	if (!speed_mode && vlan_id < 0)
		return -EINVAL;
	if (speed_mode) {
		if (!omci_speed_mode_to_code(speed_mode, &spd_code))
			return -EINVAL;
		need++;
	}
	if (vlan_id >= 0) {
		if (vlan_id > 4094)
			return -EINVAL;
		need++;
	}
	if (onu->ctrl_count + need > FTTR_OMCI_CTRL_Q_SIZE)
		return -ENOSPC;

	uint8_t p = (uint8_t)(port - 1U);
	if (speed_mode) {
		struct fttr_omci_cmd cmd;

		omci_build_uni_speed_mode(&cmd, onu->omci_uni[p], spd_code);
		int rc = omci_ctrl_enqueue(ctx, onu, &cmd);
		if (rc < 0)
			return rc;
		snprintf(onu->unis[p].speed_mode, sizeof(onu->unis[p].speed_mode),
			 "%s", speed_mode);
	}
	if (vlan_id >= 0) {
		struct fttr_omci_cmd cmd;
		uint16_t bp_inst = (uint16_t)(OMCI_BP_UNI + p);

		if (vlan_id == 0)
			omci_build_vlan_filter_delete(&cmd, bp_inst);
		else if (onu->unis[p].omci_vlan_created)
			omci_build_vlan_filter_set(&cmd, bp_inst, (uint16_t)vlan_id);
		else
			omci_build_vlan_filter_create(&cmd, bp_inst, (uint16_t)vlan_id);

		int rc = omci_ctrl_enqueue(ctx, onu, &cmd);
		if (rc < 0)
			return rc;
		onu->unis[p].vlan_id = (uint16_t)vlan_id;
	}
	fttr_log_info("onu=%u port=%u uni_config speed=%s vlan=%d\n",
		      onu->onu_id, port,
		      speed_mode ? speed_mode : "(keep)", vlan_id);
	return 0;
}

int omci_olt_set_rate_limit(struct fttr_ctx *ctx, struct fttr_onu *onu,
			    int32_t rate_us_kbps, int32_t rate_ds_kbps)
{
	uint8_t need = 0U;

	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (rate_us_kbps < -1 || rate_us_kbps > (int32_t)FTTR_MAX_RATE_KBPS ||
	    rate_ds_kbps < -1 || rate_ds_kbps > (int32_t)FTTR_MAX_RATE_KBPS)
		return -EINVAL;
	if (rate_us_kbps < 0 && rate_ds_kbps < 0)
		return -EINVAL;

	if (rate_us_kbps >= 0)
		need += 2U;
	if (rate_ds_kbps >= 0)
		need += 2U;
	if (onu->ctrl_count + need > FTTR_OMCI_CTRL_Q_SIZE)
		return -ENOSPC;

	if (rate_us_kbps >= 0) {
		struct fttr_omci_cmd c_td, c_gem;

		if (rate_us_kbps > 0) {
			if (onu->omci_td_us_created)
				omci_build_td_set(&c_td, OMCI_TD_US,
						  (uint32_t)rate_us_kbps);
			else
				omci_build_td_create(&c_td, OMCI_TD_US,
						     (uint32_t)rate_us_kbps);
			omci_build_gem_td_attach(&c_gem, onu->data_gem,
						 false, OMCI_TD_US);
			(void)omci_ctrl_enqueue(ctx, onu, &c_td);
			(void)omci_ctrl_enqueue(ctx, onu, &c_gem);
		} else {
			omci_build_gem_td_attach(&c_gem, onu->data_gem,
						 false, 0x0000U);
			(void)omci_ctrl_enqueue(ctx, onu, &c_gem);
			if (onu->omci_td_us_created) {
				omci_build_td_delete(&c_td, OMCI_TD_US);
				(void)omci_ctrl_enqueue(ctx, onu, &c_td);
			}
		}
		onu->rate_limit_us_kbps = (uint32_t)rate_us_kbps;
		zx201_olt_refresh_dba(ctx);
	}

	if (rate_ds_kbps >= 0) {
		struct fttr_omci_cmd c_td, c_gem;

		if (rate_ds_kbps > 0) {
			if (onu->omci_td_ds_created)
				omci_build_td_set(&c_td, OMCI_TD_DS,
						  (uint32_t)rate_ds_kbps);
			else
				omci_build_td_create(&c_td, OMCI_TD_DS,
						     (uint32_t)rate_ds_kbps);
			omci_build_gem_td_attach(&c_gem, onu->data_gem,
						 true, OMCI_TD_DS);
			(void)omci_ctrl_enqueue(ctx, onu, &c_td);
			(void)omci_ctrl_enqueue(ctx, onu, &c_gem);
		} else {
			omci_build_gem_td_attach(&c_gem, onu->data_gem,
						 true, 0x0000U);
			(void)omci_ctrl_enqueue(ctx, onu, &c_gem);
			if (onu->omci_td_ds_created) {
				omci_build_td_delete(&c_td, OMCI_TD_DS);
				(void)omci_ctrl_enqueue(ctx, onu, &c_td);
			}
		}
		onu->rate_limit_ds_kbps = (uint32_t)rate_ds_kbps;
	}

	fttr_log_info("onu=%u rate_limit us=%u kbps ds=%u kbps\n",
		      onu->onu_id, onu->rate_limit_us_kbps,
		      onu->rate_limit_ds_kbps);
	return 0;
}

int omci_olt_refresh_alarms(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	struct fttr_omci_cmd cmd;

	if (!ctx || !onu || !onu->present || !onu->online)
		return -ENOLINK;
	if (ctx->omci_sock < 0)
		return -EBADF;
	if (onu->prov_phase != OMCI_PROV_IDLE)
		return -EBUSY;

	omci_build_get_all_alarms(&cmd);
	int rc = omci_send_pdu(ctx, onu->omci_gem, cmd.type, cmd.me_class,
			       cmd.me_inst, cmd.c);
	if (rc == 0) {
		onu->alarm_fetching = true;
		onu->alarms_dirty = false;
		onu->alarm_seq = 0U;
		onu->alarm_total = 0U;
		onu->alarm_stage_count = 0U;
		onu->alarm_sent_ms = fttr_mono_ms();
		fttr_arm_prov_timer();
	}
	return rc;
}

/* --------------------------------------------------------------------------
 * Periodic Telemetry, Asset, Alarm & Lazy PM Polling
 * -------------------------------------------------------------------------- */

static int omci_poll_next_pm(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	uint8_t ucnt = (onu->omci_uni_cnt > FTTR_MAX_UNIS) ?
		       FTTR_MAX_UNIS : onu->omci_uni_cnt;
	uint8_t act = onu->pm_use_get ? OMCI_ACT_GET : OMCI_ACT_GET_CURRENT_DATA;
	uint8_t c[32] = {0};

	if (ucnt == 0U || onu->state != ONU_STATE_OMCI_SYNCED)
		return -ENOENT;

	uint8_t total_slots = (uint8_t)(ucnt * 4U);
	for (uint8_t step = 0U; step < total_slots; step++) {
		uint8_t cur = (uint8_t)((onu->pm_cursor + step) % total_slots);
		uint8_t p = (uint8_t)(cur / 4U);
		uint8_t kind = (uint8_t)(cur % 4U);

		if (kind == 0U) { /* ME 24: Ethernet PMHD */
			if (onu->pm24_state[p] == FTTR_PM_UNSUPPORTED)
				continue;
			if (onu->pm24_state[p] == FTTR_PM_UNKNOWN &&
			    ++onu->pm24_probes[p] > 3U) {
				onu->pm24_state[p] = FTTR_PM_UNSUPPORTED;
				continue;
			}
			onu->pm_cursor = (uint8_t)((cur + 1U) % total_slots);
			put16(&c[0], 0x2300U); /* FCS errors, buf overflow RX/TX */
			return omci_send_pdu(ctx, onu->omci_gem, act,
					     24U, onu->omci_uni[p], c);
		}
		if (kind == 1U) { /* ME 296: Ethernet PMHD 3 */
			if (onu->pm296_state[p] == FTTR_PM_UNSUPPORTED)
				continue;
			if (onu->pm296_state[p] == FTTR_PM_UNKNOWN &&
			    ++onu->pm296_probes[p] > 3U) {
				onu->pm296_state[p] = FTTR_PM_UNSUPPORTED;
				continue;
			}
			onu->pm_cursor = (uint8_t)((cur + 1U) % total_slots);
			put16(&c[0], 0x3800U); /* Drop events, Octets, Packets */
			return omci_send_pdu(ctx, onu->omci_gem, act,
					     296U, onu->omci_uni[p], c);
		}
		if (kind == 2U) { /* ME 322: Ethernet Frame PMHD Upstream (UNI RX) */
			if (onu->pm322_state[p] == FTTR_PM_UNSUPPORTED)
				continue;
			if (onu->pm322_state[p] == FTTR_PM_UNKNOWN &&
			    ++onu->pm322_probes[p] > 3U) {
				onu->pm322_state[p] = FTTR_PM_UNSUPPORTED;
				continue;
			}
			onu->pm_cursor = (uint8_t)((cur + 1U) % total_slots);
			put16(&c[0], 0x3802U); /* Drop, Octets, Packets, CRC */
			return omci_send_pdu(ctx, onu->omci_gem, act,
					     322U, (uint16_t)(OMCI_BP_UNI + p), c);
		}
		/* kind == 3: ME 321: Ethernet Frame PMHD Downstream (UNI TX) */
		if (onu->pm321_state[p] == FTTR_PM_UNSUPPORTED)
			continue;
		if (onu->pm321_state[p] == FTTR_PM_UNKNOWN &&
		    ++onu->pm321_probes[p] > 3U) {
			onu->pm321_state[p] = FTTR_PM_UNSUPPORTED;
			continue;
		}
		onu->pm_cursor = (uint8_t)((cur + 1U) % total_slots);
		put16(&c[0], 0x3800U); /* Drop, Octets, Packets */
		return omci_send_pdu(ctx, onu->omci_gem, act,
				     321U, (uint16_t)(OMCI_BP_UNI + p), c);
	}
	return -ENOENT;
}

int omci_olt_poll_onu_telemetry(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	uint8_t c[32] = {0};
	uint8_t turn;

	if (onu->prov_phase != OMCI_PROV_IDLE || onu->ctrl_inflight ||
	    onu->ctrl_count > 0U || onu->alarm_fetching)
		return -EAGAIN;

	turn = onu->telemetry_turn++;

	/* Every 4th turn: ONU Data (ME 2) MIB data sync audit */
	if ((turn & 3U) == 3U) {
		c[0] = 0x80U;
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 2U, 0U, c);
	}

	/* Refresh alarms immediately on unsolicited notification or initial sync */
	if (onu->alarms_dirty ||
	    (onu->state == ONU_STATE_OMCI_SYNCED && !onu->alarms_polled &&
	     turn >= 4U))
		return omci_olt_refresh_alarms(ctx, onu);

	/* Fast initial asset discovery (ME 256, ME 257, ME 7 inst 0 & 1) */
	if (onu->asset_probes < 12U) {
		if (!onu->got_onu_g) {
			onu->asset_probes++;
			put16(&c[0], 0xc000U); /* Vendor ID + Version (hw_ver) */
			return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET,
					     256U, 0U, c);
		}
		if (!onu->got_onu2_g) {
			onu->asset_probes++;
			put16(&c[0], 0xc000U); /* Equipment ID + OMCC version */
			return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET,
					     257U, 0U, c);
		}
		if (!onu->sw_seen[0]) {
			onu->asset_probes++;
			put16(&c[0], 0xe000U); /* Version + IsCommitted + IsActive */
			return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET,
					     7U, 0U, c);
		}
		if (!onu->sw_seen[1]) {
			onu->asset_probes++;
			put16(&c[0], 0xe000U);
			return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET,
					     7U, 1U, c);
		}
	}

	/* Periodic background asset & alarm refresh */
	switch (turn & 0x3fU) {
	case 0U:
		put16(&c[0], 0xc000U);
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 256U, 0U, c);
	case 16U:
		put16(&c[0], 0xc000U);
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 257U, 0U, c);
	case 32U:
		put16(&c[0], 0xe000U);
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 7U, 0U, c);
	case 36U:
		put16(&c[0], 0xe000U);
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 7U, 1U, c);
	case 48U:
		return omci_olt_refresh_alarms(ctx, onu);
	default:
		break;
	}

	/* Live operational polling: UNI status, PM counters, ANI-G optical power */
	uint8_t slot = turn & 3U;
	if (slot == 0U && onu->omci_uni_cnt > 0U) {
		/* PPTP Ethernet UNI (ME 11): Sensed | AutoDet | Admin | Oper | ConfigInd */
		uint8_t ucnt = (onu->omci_uni_cnt > FTTR_MAX_UNIS) ?
			       FTTR_MAX_UNIS : onu->omci_uni_cnt;
		uint8_t uidx = (uint8_t)((turn >> 2) % ucnt);

		put16(&c[0], 0x6e00U);
		return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET,
				     11U, onu->omci_uni[uidx], c);
	}
	if (slot == 1U && onu->omci_uni_cnt > 0U) {
		if (omci_poll_next_pm(ctx, onu) == 0)
			return 0;
	}

	/* ANI-G optical signal level and transmit optical level: attributes 10
	 * and 14 of ME 263, mask 0x0044
	 */
	put16(&c[0], 0x0044U);
	return omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 263U,
			     onu->omci_anig ? onu->omci_anig : OMCI_DEF_ANIG, c);
}

static void omci_mib_lost(struct fttr_ctx *ctx, struct fttr_onu *onu)
{
	fttr_log_err("onu=%u SN=%s lost its MIB, provisioning again\n",
		     onu->onu_id, onu->sn);
	onu->state = ONU_STATE_O5_OPERATION;
	(void)omci_olt_provision_onu(ctx, onu);
}

/* The sync counter is 0 only in a MIB that nobody has configured: the ONU lost
 * its service model, for example because its OMCI stack restarted, while the
 * PLOAM state stayed O5. Some ONUs (G1612 V1.0.6P2T7) never count, though: one
 * that has not counted since it was provisioned is asked for its data GEM port.
 */
static void omci_audit(struct fttr_ctx *ctx, struct fttr_onu *onu, uint8_t sync)
{
	if (onu->prov_phase != OMCI_PROV_IDLE || onu->state != ONU_STATE_OMCI_SYNCED)
		return;
	if (sync) {
		onu->mib_counts = true;
		return;
	}
	if (onu->mib_counts) {
		onu->prov_tries = 0U;
		omci_mib_lost(ctx, onu);
		return;
	}
	uint8_t c[32] = { 0x80U };	/* attribute 1, the port ID */

	onu->mib_check = omci_send_pdu(ctx, onu->omci_gem, OMCI_ACT_GET, 268U,
				       onu->data_gem, c) == 0;
}

/* Its data GEM port. Only "unknown ME" or "unknown instance" says it is gone */
static void omci_audit_gem(struct fttr_ctx *ctx, struct fttr_onu *onu, uint8_t result)
{
	if (!onu->mib_check)
		return;
	onu->mib_check = false;
	if (onu->prov_phase != OMCI_PROV_IDLE || onu->state != ONU_STATE_OMCI_SYNCED)
		return;
	if (result == 4U || result == 5U) {
		if (onu->prov_tries < FTTR_OMCI_MAX_TRIES)
			omci_mib_lost(ctx, onu);
		return;
	}
	if (result == 0U)
		onu->prov_tries = 0U;
	if (!onu->mib_zero_logged) {
		onu->mib_zero_logged = true;
		fttr_log_info("onu=%u SN=%s keeps MIB data sync at 0, GEM port 0x%x asked: %s (result %u)\n",
			      onu->onu_id, onu->sn, onu->data_gem,
			      result ? "no usable answer, left alone" : "still there", result);
	}
}

static void omci_handle_pm_reply(struct fttr_ctx *ctx, struct fttr_onu *o,
				 uint8_t action, uint16_t me_class,
				 uint16_t inst, const uint8_t content[32])
{
	uint8_t res = content[0];
	uint16_t mask = get16(&content[1]);
	uint8_t ucnt = (o->omci_uni_cnt > FTTR_MAX_UNIS) ?
		       FTTR_MAX_UNIS : o->omci_uni_cnt;
	int p = -1;

	if (me_class == 24U || me_class == 296U) {
		for (uint8_t i = 0U; i < ucnt; i++) {
			if (o->omci_uni[i] == inst) {
				p = (int)i;
				break;
			}
		}
	} else if (inst >= OMCI_BP_UNI && inst < OMCI_BP_UNI + FTTR_MAX_UNIS) {
		p = (int)(inst - OMCI_BP_UNI);
	}
	if (p < 0)
		return;

	uint8_t *st = (me_class == 24U) ? &o->pm24_state[p] :
		      (me_class == 296U) ? &o->pm296_state[p] :
		      (me_class == 321U) ? &o->pm321_state[p] :
					   &o->pm322_state[p];
	uint8_t *cmask = (me_class == 24U) ? &o->pm24_created_mask :
			 (me_class == 296U) ? &o->pm296_created_mask :
			 (me_class == 321U) ? &o->pm321_created_mask :
					      &o->pm322_created_mask;

	if (res == 0U || res == 9U) {
		*st = FTTR_PM_SUPPORTED;
		if (me_class == 24U)
			omci_parse_eth_pm24(o, (uint8_t)p, mask, &content[3], 25U);
		else if (me_class == 296U)
			omci_parse_eth_pm296(o, (uint8_t)p, mask, &content[3], 25U);
		else
			omci_parse_eth_pm321_322(o, (uint8_t)p, me_class == 322U,
						 mask, &content[3], 25U);
		return;
	}

	/* Fall back from Get Current Data (28) to Get (9) if action 28 unsupported */
	if (res == 3U && action == 28U && !o->pm_use_get) {
		o->pm_use_get = true;
		return;
	}

	/* If ME instance not created yet (result 5), silently try one Create */
	if (res == 5U && !(*cmask & (uint8_t)(1U << p))) {
		struct fttr_omci_cmd cmd;

		*cmask |= (uint8_t)(1U << p);
		memset(&cmd, 0, sizeof(cmd));
		cmd.type = OMCI_ACT_CREATE;
		cmd.me_class = me_class;
		cmd.me_inst = inst;
		cmd.silent_err = true;
		/* Attr 2 (Threshold Data 1/2 ID) = 0x0000 */
		(void)omci_ctrl_enqueue(ctx, o, &cmd);
		return;
	}

	/* Unsupported ME / persistent error: disable silently without log spam */
	*st = FTTR_PM_UNSUPPORTED;
}

static void omci_handle_alarm_reply(struct fttr_ctx *ctx, struct fttr_onu *o,
				    uint8_t action, const uint8_t content[32])
{
	if (action == 0x0bU) { /* Get All Alarms response */
		uint16_t total = get16(&content[0]);

		o->alarms_polled = true;
		if (total == 0U) {
			o->alarm_count = 0U;
			o->alarm_fetching = false;
			return;
		}
		if (total > FTTR_MAX_ALARMS)
			total = FTTR_MAX_ALARMS;
		o->alarm_total = total;
		o->alarm_seq = 0U;
		o->alarm_stage_count = 0U;
		o->alarm_fetching = true;
		o->alarm_sent_ms = fttr_mono_ms();

		struct fttr_omci_cmd cmd;
		omci_build_get_all_alarms_next(&cmd, 0U);
		(void)omci_send_pdu(ctx, o->omci_gem, cmd.type, cmd.me_class,
				    cmd.me_inst, cmd.c);
		return;
	}

	if (action == 0x0cU && o->alarm_fetching) { /* Get All Alarms Next response */
		uint16_t mc = get16(&content[0]);
		uint16_t mi = get16(&content[2]);

		if (mc != 0U && o->alarm_stage_count < FTTR_MAX_ALARMS) {
			struct fttr_alarm *a = &o->alarm_stage[o->alarm_stage_count++];
			a->me_class = mc;
			a->me_inst = mi;
			memcpy(a->bitmap, &content[4], sizeof(a->bitmap));
		}
		o->alarm_seq++;
		if (o->alarm_seq < o->alarm_total) {
			struct fttr_omci_cmd cmd;

			o->alarm_sent_ms = fttr_mono_ms();
			omci_build_get_all_alarms_next(&cmd, o->alarm_seq);
			(void)omci_send_pdu(ctx, o->omci_gem, cmd.type,
					    cmd.me_class, cmd.me_inst, cmd.c);
		} else {
			memcpy(o->alarms, o->alarm_stage,
			       o->alarm_stage_count * sizeof(o->alarms[0]));
			o->alarm_count = o->alarm_stage_count;
			o->alarm_fetching = false;
		}
	}
}

void omci_olt_handle_rx(struct fttr_ctx *ctx)
{
	struct zx201_omci_frame f;
	int64_t mono_now = fttr_mono_sec();

	while (ctx->omci_sock >= 0) {
		ssize_t n = recv(ctx->omci_sock, &f, sizeof(f), 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		/* Discard short non-OMCI frames (e.g. IPv6 RS/DAD on mini-olt)
		 * without prematurely breaking the socket drain loop.
		 */
		if ((size_t)n < sizeof(f))
			continue;
		/* The chip fills in DA, SA and type itself, so do not match them. */
		if (ntohs(f.tpid_be) != 0x0701U || f.dev_id != 0x0aU ||
		    ntohl(f.trailer_len_be) != 0x00000028U)
			continue;

		uint8_t flags = f.msg_type & 0x60U;
		uint8_t action = f.msg_type & 0x1fU;
		uint16_t gem = ntohs(f.gem_be);

		if (gem >= FTTR_MAX_ONUS || !ctx->onus[gem].present)
			continue;

		struct fttr_onu *o = &ctx->onus[gem];

		/* Unsolicited OMCI Alarm Notification (AR=0, AK=0, action=16) */
		if (flags == 0x00U && action == 0x10U) {
			o->last_seen_mono = mono_now;
			o->alarms_dirty = true;
			continue;
		}
		/* AR or a clear AK would be our own request, not a response. */
		if (flags != 0x20U)
			continue;

		o->last_seen_mono = mono_now;
		ctx->idle_ticks = 0;
		uint16_t me_class = ntohs(f.me_class_be);
		uint16_t me_inst = ntohs(f.me_inst_be);

		if (action == 9U && (f.content[0] == 0U || f.content[0] == 9U)) {
			uint16_t mask = get16(&f.content[1]);

			if (me_class == 256U) {
				omci_parse_onu_g(o, mask, &f.content[3], 25U);
			} else if (me_class == 257U) {
				omci_parse_onu2_g(o, mask, &f.content[3], 25U);
			} else if (me_class == 7U) {
				omci_parse_sw_image(o, me_inst, mask,
						    &f.content[3], 25U);
			} else if (me_class == 11U) {
				omci_parse_pptp_uni(o, me_inst, mask,
						    &f.content[3], 25U);
			} else if (me_class == 263U && f.content[0] == 0U &&
				   mask == 0x0044U) {
				/* ITU-T G.988 9.2.1 ANI-G: 2s complement in 0.002 dBm */
				int16_t rx_raw = (int16_t)get16(&f.content[3]);
				int16_t tx_raw = (int16_t)get16(&f.content[5]);
				o->onu_rx_dbm = (double)rx_raw * 0.002;
				o->onu_tx_dbm = (double)tx_raw * 0.002;
			}
		}

		if ((action == 9U || action == 28U) &&
		    (me_class == 24U || me_class == 296U ||
		     me_class == 321U || me_class == 322U)) {
			omci_handle_pm_reply(ctx, o, action, me_class,
					     me_inst, f.content);
		} else if ((action == 0x0bU || action == 0x0cU) &&
			   me_class == 2U && me_inst == 0U) {
			omci_handle_alarm_reply(ctx, o, action, f.content);
		}

		omci_prov_reply(ctx, o, &f);
		omci_ctrl_handle_reply(ctx, o, &f);
		if (action == 9U && me_class == 2U && f.content[0] == 0U)
			omci_audit(ctx, o, f.content[3]);
		else if (action == 9U && me_class == 268U && me_inst == o->data_gem)
			omci_audit_gem(ctx, o, f.content[0]);
	}
}

void omci_olt_close(struct fttr_ctx *ctx)
{
	if (ctx->omci_sock >= 0) {
		close(ctx->omci_sock);
		ctx->omci_sock = -1;
	}
}
