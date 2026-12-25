/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZTE_FTTRD_H
#define ZTE_FTTRD_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

static inline void __attribute__((format(printf, 1, 2)))
fttr_log_info(const char *fmt, ...)
{
	va_list ap;

	fputs("zte-fttrd: ", stdout);
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fflush(stdout);
}

static inline void __attribute__((format(printf, 1, 2)))
fttr_log_err(const char *fmt, ...)
{
	va_list ap;

	fputs("zte-fttrd: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stderr);
}

#define FTTR_MAX_ONUS		16
#define FTTR_MAX_UNIS		4
#define UX3326_I2C_ADDR		0x60
#define UX3326_CAL_SIZE		1344
#define FTTR_ONU_STALE_SEC	30LL
#define FTTR_ONU_RANGING_SEC	10LL	/* G.984.3 TO1: ONU falls back to O3 after 10 s in O4 */
#define FTTR_OMCI_RETRY_SEC	6LL	/* doubled after every attempt */
#define FTTR_OMCI_MAX_TRIES	5U
#define FTTR_REREG_TIMEOUTS	2U
#define FTTR_OMCI_MAX_UNIS	8U
#define FTTR_MAX_ALARMS		32U
#define FTTR_MIB_MAX_ENTRIES	4096U
#define FTTR_MIB_UBUS_MAX	512U
#define FTTR_OMCI_CTRL_Q_SIZE	16U
#define FTTR_MAX_RATE_KBPS	2500000U
#define FTTR_OLT_EQUIPMENT_ID	"ZWRT-FTTR"	/* OLT-G, tells a ZWRT slave who its master is */
#define FTTR_FRAME_BITS		(19440U * 8U)	/* 125 us at 1.24416G upstream */
/* Pre-assigned delay (Teqd): the receiver expects every burst this many frames
 * after its grant. ZX201_REG_URX_TRDIS and the EqD sent to ONUs must agree.
 */
#define FTTR_TEQD_FRAMES	2U
#define FTTR_EQD_AT_ZERO_M	265300U		/* measured: 265249 bits over a few metres of fibre */
/* Gap between bursts of two ONUs, in bytes (factory GPON value). It has to hold
 * the guard time, preamble and delimiter sent ahead of StartTime (~42 bytes).
 */
#define FTTR_BURST_GAP		0x90U
#define FTTR_QWIN_CYCLES	4U	/* quiet windows played per discovery, 250 us each */
/* Type 3 preamble in bytes (Extended_Burst_Length): before and after ranging */
#define FTTR_T3_PRERANGED	0x28U
#define FTTR_T3_RANGED		0x20U
/* Bits added to the calculated EqD when the receiver oversamples twice: it moves
 * bursts that would sit on the edge between two samples.
 */
#define FTTR_EQD_ADJ_2X		1U
/* Receiver tuning: samples in ms, errors tolerated in a sample, pause between runs */
#define FTTR_TUNE_SAMPLE_MS	120U
#define FTTR_TUNE_VERIFY_MS	450U
#define FTTR_TUNE_WATCH_MS	60U
#define FTTR_TUNE_MAX_ERRORS	2U
#define FTTR_TUNE_BAD_TICKS	3U
#define FTTR_BIP_BURST_THRESH	4U
#define FTTR_RELOCK_CLEAN_SEC	60LL
#define FTTR_RELOCK_MIN_SEC	30LL
#define FTTR_RELOCK_MAX_SEC	600LL
#define FTTR_LOST_BURST_WEIGHT	8U	/* BIP errors a lost burst counts for */
#define FTTR_MAX_RELOCKS	3U
#define FTTR_RELOCK_MS		300U
#define FTTR_TUNE_MIN_SEC	30LL
#define FTTR_TUNE_MAX_SEC	600LL

/* Kernel laser lease (433-mfd-zx279201): while the laser is on, renew
 * periodically so a stuck or stopped daemon triggers kernel shutoff.
 */
#define FTTR_LASER_LEASE_MS	5000U
#define FTTR_LASER_LEASE_FEED_MS	1000
#define FTTR_LASER_LEASE_GAP_MS	500LL
/* Steady-state Quiet Window backoff: 6s during boot/rescan/topology changes,
 * 30s once stable (matches mixed_t3 and zwrt-olt steady discovery cadence).
 */
#define FTTR_DISCOVERY_BOOST_SEC	60LL
#define FTTR_QW_FAST_TICKS		3U
#define FTTR_QW_STEADY_TICKS		15U

enum fttr_lease_state {
	FTTR_LEASE_IDLE = 0,
	FTTR_LEASE_ARMED,
	FTTR_LEASE_UNSUPPORTED,
	FTTR_LEASE_ERROR,
};

/* ZX279201 /dev/peripheral ioctl ABI (matches drivers/mfd/zx279201.c) */
#define ZX201_IOC_READ		0x35
#define ZX201_IOC_WRITE		0x36

/* ZX279201 FPP SPI Word Addresses (verified against g_fpp_reg_info & zx279201.c) */
#define ZX201_REG_INIT_STA		0x000005U
#define ZX201_REG_SERDES_RST_STA	0x000009U
#define ZX201_REG_OPTICAL_STA		0x00000aU
#define ZX201_REG_GPIO_OUT		0x000038U
#define ZX201_REG_CHIP_ID		0x00004cU
#define ZX201_REG_TX_DIS		0x004400U
#define ZX201_UX3326_RST_N_BIT		(1U << 6)
#define ZX201_REG_GPON_RST_HW		0x030030U /* gpon_glrst_hw */
#define ZX201_REG_GPON_RST_SOFT		0x030031U /* gpon_glrst_soft */
#define ZX201_REG_GPON_INT_STA		0x030032U
#define ZX201_REG_GPON_INT_EN		0x030033U
#define ZX201_REG_GPON_INIT_DONE	0x030035U /* gpon_initial_done */
#define ZX201_REG_GREG_XGPON_SEL	0x03004aU /* BIT11=oversampling_sel, BIT10=gpon_sym_sel */
#define ZX201_REG_ROGUE_CFG0		0x030055U /* greg_rogue_cfg0 */
#define ZX201_REG_ROGUE_RESULT		0x030058U /* greg_rogue_result */
#define ZX201_REG_GIANT_FRAME_EN	0x030064U /* giant_frame_en */
#define ZX201_REG_OPT_CTRL_CFG		0x030065U /* opt_ctrl_cfg: BIT3=tdm_opt_sel, BIT2=opt_txdis_pol */
#define ZX201_REG_URX_IND_CMD		0x030205U /* urx_ind_cmd: [28]=rw(0=WR,1=RD),[27:20]=mem_id,[19:0]=addr */
#define ZX201_REG_URX_IND_STA		0x030206U /* urx_ind_sta: BIT0=indirect_access_done */
#define ZX201_REG_URX_IND_DATA0		0x030207U /* urx_ind_data0 */
#define ZX201_URX_MEM_ONU_INFO		0x0U	/* per ONU, 24 words each; read-to-clear */
#define ZX201_URX_ONU_INFO_WORDS	24U
#define ZX201_URX_INFO_PLOAM_VLD	0x00U
#define ZX201_URX_INFO_PLOAM_ERR	0x01U
#define ZX201_URX_INFO_PLOAM_FULL	0x02U
#define ZX201_URX_INFO_FEC_ERR_BLK	0x05U
#define ZX201_URX_INFO_FEC_ERR_BIT	0x06U
#define ZX201_URX_INFO_FEC_COR_BLK	0x07U
#define ZX201_URX_INFO_FEC_BLK		0x08U
#define ZX201_URX_INFO_BURST		0x0cU	/* [31:16]=detected, [15:0]=lost */
#define ZX201_URX_INFO_BIP		0x0dU
#define ZX201_URX_INFO_GEM_HDR		0x0fU	/* [31:16]=ogsl [15:0]=ocg */
#define ZX201_URX_INFO_GEM_BYTES	0x10U	/* 5-byte GEM headers included */
#define ZX201_REG_DTX_IND_CMD		0x030405U /* dtx_ind_cmd, same layout as urx_ind_cmd */
#define ZX201_REG_DTX_IND_STA		0x030406U
#define ZX201_REG_DTX_IND_DATA0		0x030407U
#define ZX201_DTX_MEM_ONU		0x3U	/* per ONU: GEM frames, payload bytes */
#define ZX201_REG_URX_TRDIS		0x030220U /* logic distance: [31:16]=bytes, [3:0]=frames */
#define ZX201_REG_URX_RXCFG		0x030221U /* rxcfg: BIT7=rx_bit_order_cfg */
#define ZX201_REG_URX_DEL_CFG0		0x030223U /* delcfg (mod=5 raw=0x1088c) */
#define ZX201_REG_URX_WIN_CFG		0x030224U /* wincfg (mod=5 raw=0x10890) */
#define ZX201_REG_URX_PONRST		0x030225U /* ponrst: BCDR reset timing/polarity, [23:16]=lead in bytes */
#define ZX201_REG_UPPPFDT0		0x030226U /* GPON GURX PLOAMu data0: onu_id|msg_id|d0|d1 */
#define ZX201_REG_UPPPFDT1		0x030227U /* GPON GURX PLOAMu data1: d2..d5 */
#define ZX201_REG_UPPPFDT2		0x030228U /* GPON GURX PLOAMu data2: d6..d9 */
#define ZX201_REG_UPPPFDT3		0x030229U /* GPON GURX PLOAMu info0: crc|onu|bshift|sn|crcerr|rg|afrm|efrm */
#define ZX201_REG_UPPPFDT4		0x03022aU /* GPON GURX PLOAMu info1: [31:16]=exp_start,[15:0]=act_sstart */
#define ZX201_REG_UPPPFDT5		0x03022bU /* GPON GURX PLOAMu info2: [4:0]=ind */
#define ZX201_REG_UPPPFDTS		0x03022cU /* GPON GURX PLOAMu FIFO status/ack: BIT0=updts */
#define ZX201_REG_RSSI_TRIG		0x03022dU /* pon_power (mod=5 raw=0x108b4) */
#define ZX201_REG_PLOAMU_ERR		0x030233U /* plm_crc_err_cnt */
#define ZX201_REG_PLOAMU_OK		0x030234U /* plm_crc_ok_cnt */
#define ZX201_REG_URX_INIT_DONE		0x030236U /* urx_init_done: BIT0=urxr, BIT1=udbr */
#define ZX201_REG_URX_CFG		0x030287U /* gpon urx_cfg (RO dbg) */
#define ZX201_REG_URX_BIP_ERR		0x030270U /* bip_err_cnt, 24 bits */
#define ZX201_REG_UGTC_BURST_CNT	0x0302a0U /* [31:16]=burst_sop_cnt, [15:0]=burst_eop_cnt */
#define ZX201_REG_UGTC_PLOAM_CNT	0x0302a2U /* ugtc_ploam_cnt */
#define ZX201_REG_URX_PON_201		0x030251U /* BIT18=urx2urc_sym_mode_sel, [13:0]=sn_dual_allocid */
#define ZX201_REG_URX_OPT_RSTCFG	0x030290U /* [31:16]=snrg_len, [9:0]=urx_opt_pretm */
#define ZX201_REG_URX_BCDR_RSTCFG	0x030291U /* BCDR hard reset pol/wid/pretm */
#define ZX201_REG_URX_BCDR_SETCFG	0x030292U /* BCDR hard set pol/wid/pretm */
#define ZX201_REG_DTX_TX_CFG		0x030400U /* dtx_tx_cfg: BIT5=bit_order, BIT4=aesen, BIT2=scren, BIT1=txen, BIT0=pondis_soft */
#define ZX201_REG_DTX_SUPERCNT		0x030401U /* dtx_supercnt: 125us GTC downstream frame counter */
#define ZX201_REG_DTX_TX_STA		0x030403U /* dtx_tx_sta: GPON DTX status */
#define ZX201_REG_DTX_PSYNC_CFG		0x030410U /* psync_cfg: GPON downstream PSYNC (0xb6ab31e0) */
#define ZX201_REG_DTX_PONDIS_HWSEL	0x030416U /* dtx_pon_txdis_hwsel: BIT1=pondis_hw, BIT0=hw_sel */
#define ZX201_REG_PLOAMD_CTRL		0x0304a0U /* dplm_ctl (mod=5 raw=0x11280) */
#define ZX201_REG_PLOAMD_DATA0		0x0304a1U /* dplm_data0 (mod=5 raw=0x11284) */
#define ZX201_REG_PLOAMD_DATA1		0x0304a2U /* dplm_data1 (mod=5 raw=0x11288) */
#define ZX201_REG_PLOAMD_DATA2		0x0304a3U /* dplm_data2 (mod=5 raw=0x1128c) */
#define ZX201_REG_PLOAMD_STA		0x0304a4U /* cpu_sendplm_cntdplm_sta */
/* FPP GPON TDMDBA registers (verified from Drv_G_* / g_fpp_reg_info) */
#define ZX201_REG_DBA_BWMCMD		0x030a05U /* dba_bwmcmd: [28]=rw(0=WR),[27:20]=mem_id,[19:0]=addr */
#define ZX201_REG_DBA_BWMST		0x030a06U /* dba_bwmst: BIT0=indirect_access_done */
#define ZX201_REG_DBA_BWMDAT0		0x030a07U /* dba_bwmdat0: [31:16]=start_time,[15:0]=stop_time */
#define ZX201_REG_DBA_BWMDAT1		0x030a08U /* dba_bwmdat1: flags + alloc_id */
#define ZX201_REG_DBA_CYCMAPA_G		0x030a40U /* dba_cycmapa_g: [27:16]=cycctr, [11:0]=cyccon */
#define ZX201_REG_DBA_CYCMAPB_G		0x030a42U /* dba_cycmapb_g: [27:16]=cycctr, [11:0]=cyccon */
#define ZX201_REG_DBA_CBAC		0x030a44U /* dba_cbac: BIT16=cbardy_g,BIT8=swovr,BIT0=cbae */
#define ZX201_REG_DBA_TMCTRL		0x030a45U /* dba_tmctrl: BIT1=tmrsel,BIT0=tmren */
#define ZX201_REG_DBA_CBAS		0x030a80U /* dba_cbas: BIT16=actmap (0=mapA,1=mapB) */
#define ZX201_REG_DBA_CPU_CTRL		0x030acaU /* dba_cpu_ctrl: BIT4=sn_start,BIT1=req_bwm,BIT0=force_bwm */
#define ZX201_REG_DBA_PLOAM_CTRL	0x030ad2U /* dba_ploam_ctrl: BIT5=qsta,BIT4=ploam_en,[3:0]=time */
#define ZX201_REG_DBA_PLO_BYTE_G	0x030ad4U /* dba_plo_byte1_g: upstream PLO length, set 1 */
#define ZX201_REG_DBA_PLO_BYTE_G2	0x030adcU /* dba_plo_byte1_g2: upstream PLO length, set 2 */
#define ZX201_REG_DBA_CHS		0x030b00U /* dba_chs: BIT2=sn_end,BIT1=tbl_ack,BIT0=ch_sel */
/* PUB / URSM registers (mod=4 -> SPI 0x040000) */
#define ZX201_REG_URSM_IND_CMD		0x040005U /* ursm_ind_cmd: [29]=rw(0=WR),[28:20]=mem_id,[19:0]=addr */
#define ZX201_REG_URSM_IND_STA		0x040006U /* ursm_ind_sta: BIT0=done */
#define ZX201_REG_URSM_IND_DATA0	0x040007U /* ursm_ind_data0 */
#define ZX201_REG_RSMCON_0		0x040009U /* rsmcon_0: BIT4=omci_crc_en0,BIT0=rsm_en0 */
#define ZX201_REG_MOPC_EN		0x040313U /* mopc_en: BIT0=1 lets reassembled upstream packets out */
#define ZX201_REG_OMCI_CFG_DAH		0x050002U /* mod=1 raw=0x408 */
#define ZX201_REG_OMCI_CFG_DAL_SAH	0x050003U /* mod=1 raw=0x40c */
#define ZX201_REG_OMCI_CFG_SAL		0x050004U /* mod=1 raw=0x410 */
#define ZX201_REG_OMCI_CFG_TPID		0x050005U /* mod=1 raw=0x414 */
#define ZX201_REG_ETH_CFG_TPID		0x050006U /* mod=1 raw=0x418 */
#define ZX201_REG_PON_SERDES_RATE	0x06004cU /* BIT25: 0=2.488G sampled RX, 1=1.244G RX */
#define ZX201_REG_PON_SERDES_PLL	0x0600d0U
#define ZX201_REG_PON_SERDES_RX		0x0600e4U
#define ZX201_REG_INNER_LINK		0x0b0021U

/* Monotonic seconds since boot (immune to RTC-less NTP wall-clock jumps) */
static inline int64_t fttr_mono_sec(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (int64_t)ts.tv_sec;
	return 0;
}

static inline int64_t fttr_mono_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	return 0;
}

enum fttr_onu_state {
	ONU_STATE_OFFLINE = 0,
	ONU_STATE_O2_O3_SERIAL,
	ONU_STATE_O4_RANGING,
	ONU_STATE_O5_OPERATION,
	ONU_STATE_OMCI_SYNCED,
	ONU_STATE_ROGUE_ISOLATED,
};

enum fttr_pm_state {
	FTTR_PM_UNKNOWN = 0,
	FTTR_PM_SUPPORTED,
	FTTR_PM_UNSUPPORTED,
};

struct fttr_mib_entry {
	uint16_t me_class;
	uint16_t me_inst;
	uint16_t attr_mask;
	uint8_t data[26];
};

struct fttr_alarm {
	uint16_t me_class;
	uint16_t me_inst;
	uint8_t bitmap[28];
};

struct fttr_omci_cmd {
	uint8_t type;
	uint16_t me_class;
	uint16_t me_inst;
	uint8_t c[32];
	bool silent_err;
};

struct fttr_uni_port {
	uint16_t me_inst;
	bool link_up;
	bool admin_locked;
	bool omci_vlan_created;
	uint32_t speed_mbps;
	uint32_t max_speed_mbps;
	uint16_t vlan_id;
	char duplex[8];
	char speed_mode[12];
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_packets;
	uint64_t tx_packets;
	uint64_t crc_errors;
	uint64_t drop_events;
};

/*
 * Counters since the previous read. The hardware clears them when they are
 * read. up_gem_ocg and up_gem_ogsl are 16 bits wide and wrap without notice.
 * So do the burst counts, after about 8 s of one burst per frame, unless the
 * poll loop reads them in between. up_gem_bytes includes the 5-byte header
 * of every GEM frame or fragment, down_payload_bytes does not.
 */
struct zx201_onu_stats {
	uint32_t up_ploam_valid;
	uint32_t up_ploam_errors;
	uint32_t up_ploam_fifo_full;
	uint32_t up_fec_error_blocks;
	uint32_t up_fec_error_bits;
	uint32_t up_fec_corrected_blocks;
	uint32_t up_fec_code_blocks;
	uint64_t up_burst_detected;
	uint64_t up_burst_lost;
	uint64_t up_bip_errors;
	uint32_t up_gem_ocg;
	uint32_t up_gem_ogsl;
	uint32_t up_gem_bytes;
	uint32_t down_gem_frames;
	uint32_t down_payload_bytes;
};

struct fttr_onu {
	bool present;
	bool online;
	bool whitelisted;
	bool blocked;
	bool enable_sn;		/* let in again, not heard since: repeat the message */
	uint8_t onu_id;
	enum fttr_onu_state state;
	uint8_t raw_sn[8];
	char sn[17];
	char alias[64];
	char model[32];
	char vendor_id[8];
	char hw_ver[20];
	uint8_t omcc_ver;
	char fw_ver[32];
	char fw_ver_active[32];
	char fw_ver_standby[32];
	char sw_ver[2][16];
	bool sw_committed[2];
	bool sw_active[2];
	bool sw_seen[2];
	bool got_onu_g;
	bool got_onu2_g;
	uint8_t asset_probes;
	uint32_t eqd_bits;
	uint8_t eqd_adj;	/* bits added to eqd_bits by the receiver tuning */
	uint8_t t3_ranged;	/* type 3 preamble length chosen by the receiver tuning */
	double distance_m;
	bool olt_rx_supported;	/* true only when real burst RSSI is sampled */
	double olt_rx_dbm;	/* OLT burst RX power via 0x03022d + UX3326 */
	double onu_rx_dbm;	/* ONU remote RX power via OMCI ME 263 */
	double onu_tx_dbm;	/* ONU remote TX power via OMCI ME 263 */
	uint16_t omci_gem;
	uint16_t data_gem;
	uint16_t alloc_id;
	uint32_t rate_limit_us_kbps;
	uint32_t rate_limit_ds_kbps;
	bool omci_td_us_created;
	bool omci_td_ds_created;
	uint8_t uni_count;
	struct fttr_uni_port unis[FTTR_MAX_UNIS];
	uint32_t client_count;
	int64_t online_since_mono;
	int64_t last_seen_mono;
	int64_t assign_mono;	/* last Assign_ONU-ID, bounds O4 */
	int64_t provision_mono;	/* last sign of progress in OMCI provisioning */
	int64_t prov_sent_ms;	/* when the request in flight was sent */
	uint16_t prov_tid;	/* its transaction ID */
	uint16_t prov_step;
	uint16_t prov_total;	/* MIB upload length */
	uint8_t prov_phase;	/* enum omci_prov_phase */
	uint8_t prov_resends;
	bool prov_failed;	/* a request the service depends on was rejected */
	bool mib_counts;	/* the ONU maintains its MIB data sync counter */
	bool mib_check;		/* asked for its data GEM port, because the counter is 0 */
	bool mib_zero_logged;	/* the answer to that is in the log */
	uint8_t telemetry_turn;
	bool omci_has_veip;
	bool omci_tcont_seen;
	bool omci_anig_seen;
	uint8_t omci_uni_cnt;
	uint16_t omci_uni[FTTR_OMCI_MAX_UNIS];	/* ME 11 instances */
	uint16_t omci_veip;	/* ME 329 */
	uint16_t omci_tcont;	/* ME 262 */
	uint16_t omci_anig;	/* ME 263 */
	uint16_t omci_us_queue;	/* ME 277 */
	uint16_t omci_usq_tcont;	/* the T-CONT that queue feeds */
	uint16_t omci_ds_queue;
	uint8_t prov_tries;	/* attempts since the ONU entered O5 */
	uint8_t omci_timeouts;	/* OMCI runs in a row that ended in a timeout, this O5 */
	uint8_t omci_relocks;	/* solo-OMCI laser relocks since it was provisioned */
	/* Captured MIB upload snapshot (heap-allocated, freed via omci_olt_free_onu) */
	struct fttr_mib_entry *mib_entries;
	uint32_t mib_count;
	uint32_t mib_cap;
	uint32_t mib_vendor_count;
	char mib_snapshot_path[64];
	/* OMCI Get All Alarms state */
	struct fttr_alarm alarms[FTTR_MAX_ALARMS];
	uint8_t alarm_count;
	bool alarm_fetching;
	bool alarms_polled;
	bool alarms_dirty;
	uint16_t alarm_seq;
	uint16_t alarm_total;
	uint8_t alarm_stage_count;
	struct fttr_alarm alarm_stage[FTTR_MAX_ALARMS];
	int64_t alarm_sent_ms;
	/* Stop-and-wait OMCI control command queue */
	struct fttr_omci_cmd ctrl_q[FTTR_OMCI_CTRL_Q_SIZE];
	uint8_t ctrl_head;
	uint8_t ctrl_count;
	bool ctrl_inflight;
	uint16_t ctrl_tid;
	int64_t ctrl_sent_ms;
	uint8_t ctrl_resends;
	/* Lazy per-UNI Ethernet PMHD discovery state */
	uint8_t pm24_state[FTTR_MAX_UNIS];
	uint8_t pm296_state[FTTR_MAX_UNIS];
	uint8_t pm321_state[FTTR_MAX_UNIS];
	uint8_t pm322_state[FTTR_MAX_UNIS];
	uint8_t pm24_probes[FTTR_MAX_UNIS];
	uint8_t pm296_probes[FTTR_MAX_UNIS];
	uint8_t pm321_probes[FTTR_MAX_UNIS];
	uint8_t pm322_probes[FTTR_MAX_UNIS];
	uint8_t pm24_created_mask;
	uint8_t pm296_created_mask;
	uint8_t pm321_created_mask;
	uint8_t pm322_created_mask;
	bool pm_use_get;
	uint8_t pm_cursor;
	/* Burst / BIP accumulators shared between poll loop and onu_stats ubus */
	bool burst_valid;
	uint32_t burst_det_pend;	/* read since the last poll */
	uint32_t burst_det_delta;	/* last poll */
	uint32_t burst_det_o5;		/* since O5 */
	/* Read by the poll since the last onu_stats call */
	uint64_t stats_burst_det;
	uint64_t stats_burst_lost;
	uint64_t stats_bip;
};

struct ux3326_ctx {
	int i2c_fd;
	int i2c_bus;
	bool is_ux3326s;
	bool cal_loaded;
	bool calibrated;
	bool olt_rx_supported;
	int last_lut_idx;
	uint32_t poll_seq;
	uint32_t cal_crc32;
	uint8_t cal_buf[UX3326_CAL_SIZE];
	double tx_power_dbm;
	double bias_ma;
	double temp_c;
	double vcc_v;
};

struct fttr_cfg {
	bool enabled;
	bool auto_auth;
	bool hairpin;
	bool rogue_detect;
	uint32_t guaranteed_mbps;
	uint32_t max_mbps;
	uint16_t iptv_vlan;
};

struct fttr_ctx {
	int periph_fd;
	int omci_sock;
	int omci_ifindex;
	uint8_t host_mac[6];
	bool hw_ready;
	bool laser_on;
	bool rogue_alarm;
	int rogue_slot;
	bool sysfs_synced;
	uint32_t last_onu_mask;
	bool last_hairpin;
	uint32_t idle_ticks;
	uint32_t poll_tick;
	bool dba_active;
	uint32_t chip_id;
	bool urx_ind_ok;
	uint8_t dba_fail_streak;	/* static DBA: consecutive BWmap commit failures */
	int64_t dba_recover_mono;	/* static DBA: last DBA-only recovery attempt */
	bool force_rescan;	/* explicit ubus rescan forces an immediate Quiet Window */
	int64_t discovery_boost_until_mono; /* fast 6s QW window until this monotonic deadline */
	uint16_t us_data_grant_bytes; /* per-ONU steady-state data grant bytes per 125us frame */
	uint32_t qw_period_s;	/* active discovery Quiet Window cadence in seconds (0=full) */
	bool urx_2x;		/* 1.244G upstream received with 2x oversampling */
	bool bip_watch_valid;
	uint32_t bip_watch_prev;
	uint32_t bip_watch_prev_sop;
	uint32_t bip_watch_prev_frm;
	uint32_t bip_watch_last_delta;
	uint32_t bip_watch_total;
	uint32_t bip_watch_online;
	int64_t bip_clean_since_mono;
	uint8_t us_bad_ticks;	/* consecutive polls with upstream errors */
	uint8_t relocks;	/* laser restarts in a row without a clean signal */
	int64_t relock_mono;	/* last relock timestamp */
	int64_t relock_wait;	/* exponential backoff between relocks */
	bool relight_pending;	/* non-blocking relock/recovery laser-off window */
	int64_t tune_mono;	/* last run of the receiver tuning */
	int64_t tune_wait;	/* seconds before the next one */
	enum fttr_lease_state lease_state;
	int64_t lease_fed_ms;
	int lease_err;
	bool lease_lost;
	uint32_t lease_forced;
	struct fttr_cfg cfg;
	struct ux3326_ctx bosa;
	struct fttr_onu onus[FTTR_MAX_ONUS];
	uint16_t omci_tid_seq;
};

/* ux3326.c */
int ux3326_init(struct fttr_ctx *ctx);
int ux3326_diag(void);
int ux3326s_try_init(struct fttr_ctx *ctx);
void ux3326s_poll_ddm(struct fttr_ctx *ctx);
void ux3326_poll_ddm_and_lut(struct fttr_ctx *ctx);
bool ux3326_sample_burst_rssi_dbm(struct fttr_ctx *ctx, double *out_dbm);
void ux3326_close(struct fttr_ctx *ctx);

/* zx201_olt.c */
void zx201_parse_gpon_sn(const char *sn_str, uint8_t raw[8]);
int zx201_reg_read(struct fttr_ctx *ctx, uint32_t reg, uint32_t *val);
int zx201_reg_write(struct fttr_ctx *ctx, uint32_t reg, uint32_t val);
int zx201_olt_diag(void);
int zx201_olt_hw_init(struct fttr_ctx *ctx);
int zx201_olt_set_laser(struct fttr_ctx *ctx, bool on);
void zx201_laser_lease_feed(struct fttr_ctx *ctx);
void zx201_olt_laser_lease_lost(struct fttr_ctx *ctx);
void zx201_olt_relight_complete(struct fttr_ctx *ctx);
void zx201_olt_relock_reset(struct fttr_ctx *ctx);
const char *zx201_laser_lease_name(const struct fttr_ctx *ctx);
bool zx201_olt_poll_ploam_and_ranging(struct fttr_ctx *ctx);
int zx201_olt_onu_stats(struct fttr_ctx *ctx, unsigned int id,
			struct zx201_onu_stats *stats);
void zx201_olt_refresh_dba(struct fttr_ctx *ctx);
int zx201_olt_isolate_onu(struct fttr_ctx *ctx, uint8_t onu_id, bool isolate);
int zx201_olt_reboot_onu(struct fttr_ctx *ctx, uint8_t onu_id);
void zx201_led_update(struct fttr_ctx *ctx);

/* omci_olt.c */
int omci_olt_open(struct fttr_ctx *ctx);
void omci_olt_handle_rx(struct fttr_ctx *ctx);
int omci_olt_provision_onu(struct fttr_ctx *ctx, struct fttr_onu *onu);
int omci_olt_mib_upload_ro(struct fttr_ctx *ctx, struct fttr_onu *onu);
bool omci_olt_provision_tick(struct fttr_ctx *ctx);
int omci_olt_poll_onu_telemetry(struct fttr_ctx *ctx, struct fttr_onu *onu);
int omci_olt_reboot_onu(struct fttr_ctx *ctx, struct fttr_onu *onu);
int omci_olt_set_uni_admin(struct fttr_ctx *ctx, struct fttr_onu *onu,
			   uint8_t port, bool enable);
int omci_olt_config_uni(struct fttr_ctx *ctx, struct fttr_onu *onu,
			uint8_t port, const char *speed_mode, int vlan_id);
int omci_olt_set_rate_limit(struct fttr_ctx *ctx, struct fttr_onu *onu,
			    int32_t rate_us_kbps, int32_t rate_ds_kbps);
int omci_olt_refresh_alarms(struct fttr_ctx *ctx, struct fttr_onu *onu);
bool omci_mib_is_priority_std(uint16_t me_class);
void omci_olt_free_onu(struct fttr_onu *onu);
void omci_olt_cleanup(struct fttr_ctx *ctx);
void omci_olt_close(struct fttr_ctx *ctx);

/* zte_fttrd.c */
void fttr_sync_datapath_sysfs(struct fttr_ctx *ctx, bool force);
void fttr_flush_onu_datapath(uint8_t onu_id);
void fttr_schedule_relight(struct fttr_ctx *ctx, int delay_ms);
void fttr_arm_prov_timer(void);

#endif /* ZTE_FTTRD_H */
