/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Zero-copy C11 SeqLock mmap shared telemetry page (/var/run/zte-pon.shm)
 * shared between zte-pond (single writer) and /usr/lib/rpcd/zte-pon.so
 * (lock-free readers in rpcd, 0 fork/exec, <0.2ms ubus RPC latency).
 *
 * Pure <stdint.h> / <stdbool.h> ABI — zero kernel UAPI header dependencies.
 */
#ifndef ZTE_PON_SHM_H
#define ZTE_PON_SHM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ZTE_PON_SHM_MAGIC		0x5a504f4eU /* "ZPON" */
#define ZTE_PON_SHM_VERSION		4U
#define ZTE_PON_SHM_PATH		"/var/run/zte-pon.shm"

#define ZTE_PON_SHM_HIST_LEN		60U
#define ZTE_PON_SHM_MAX_PORTS		6U
#define ZTE_PON_SHM_MAX_VLANS		8U
#define ZTE_PON_SHM_MAX_FLOWS		16U
#define ZTE_PON_SHM_MAX_L2BR		4U
#define ZTE_PON_SHM_DBM_INVALID		((int16_t)-32768)

/* The former pad_drv byte is zero for existing v4 producers. */
#define ZTE_EPON_FEC_VALID 0x80U
#define ZTE_EPON_FEC_RX    0x01U
#define ZTE_EPON_FEC_TX    0x02U

/* pad_tail in v4. Only publish link states that the driver supplied. */
#define ZTE_ZX201_READY_VALID  0x01U
#define ZTE_ZX201_CPU_VALID    0x02U
#define ZTE_ZX201_PHY_VALID    0x04U
#define ZTE_ZX201_XMAC3_VALID  0x08U
#define ZTE_ZX201_XMAC3_UP     0x10U
#define ZTE_ZX201_SPI_LINKS    0x20U
#define ZTE_ZX201_LAN1_INDEX   1U

struct zte_pon_shm_port {
	char     name[8];
	char     cap[12];
	char     duplex[12];
	char     operstate[12];
	uint8_t  present;
	uint8_t  up;
	uint16_t pad0;
	int32_t  speed_mbps;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_bps;
	uint64_t tx_bps;
};

struct zte_pon_shm_vlan {
	char     name[24];
	char     operstate[12];
	uint8_t  present;
	uint8_t  carrier;
	uint16_t vid;
	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t tx_packets;
	uint64_t tx_bytes;
};

struct zte_pon_shm_flow {
	uint16_t alloc_id;
	uint16_t gem_id;
	uint16_t uni_vid;
	uint16_t ani_vid;
	uint8_t  vlan_act;
	uint8_t  pbit_mask;
	uint8_t  multicast;
	uint8_t  aes_enable;
};

struct zte_pon_shm_l2br_slot {
	uint8_t  active;
	uint8_t  vlan_filtered;
	uint8_t  vlan_act;
	uint8_t  pon_pcp;
	uint16_t uni_vid;
	uint16_t wire_vid;
	uint16_t mcast_vid;
	uint16_t lan_vid;
	uint16_t gem_id;
	uint16_t usch_qid;
	uint16_t fdb_learned;
	uint16_t fdb_hw_active;
	uint32_t rx_pkts;
	uint32_t tx_pkts;
	char     bridge[16];
	char     pon_ifname[16];
	char     mcast_ifname[16];
	char     lan_ports[48];
};

struct zte_pon_shm {
	/* Cacheline 0: SeqLock & adaptive viewer heartbeat */
	uint32_t seq;              /* Odd = writing, Even = consistent snapshot */
	uint32_t magic;            /* ZTE_PON_SHM_MAGIC */
	uint32_t version;          /* ZTE_PON_SHM_VERSION */
	uint32_t static_gen;       /* Incremented only when identity/flows/topology change */
	uint64_t mono_ms;          /* Writer monotonic timestamp (ms) */
	uint64_t last_viewer_ms;   /* Atomically updated by rpcd reader on UI tick */
	uint32_t sample_interval_ms;
	uint32_t pid;

	/* Kernel /dev/zte-pon driver state */
	uint8_t  drv_present;
	uint8_t  pon_mode_id;
	uint8_t  onu_state_num;
	uint8_t  initialized;
	uint8_t  tx_enabled;
	uint8_t  rx_los;
	uint8_t  bosa_opsd;
	uint8_t  pll_locked;
	uint8_t  cdr_locked;
	uint8_t  ds_synced;
	uint8_t  keys_derived;
	uint8_t  omci_mic_verified;
	uint8_t  service_ready;
	uint8_t  regid_set;
	uint8_t  loid_auth_status;
	uint8_t  omci_tx_mode;
	uint8_t  omci_ik_mode;
	uint8_t  epon_fec_flags;
	uint16_t onu_id;
	uint32_t eqd;
	uint32_t drv_flow_count;
	uint32_t ploam_rx_cnt;
	uint32_t ploam_tx_cnt;
	uint32_t omci_rx_cnt;
	uint32_t omci_tx_cnt;
	uint32_t omci_fifo_recoveries;
	uint32_t deactivate_cnt;
	uint32_t disable_sn_cnt;
	uint32_t o5_stall_recoveries;
	uint32_t ugem_omcc_tx_pkts;
	uint64_t irq_cnt;
	char     mode_str[16];
	char     onu_state_str[28];
	char     onu_id_str[20];
	char     pon_netdev[16];
	char     active_sn[20];
	char     active_loid[28];
	char     pon_tag_hex[20];
	char     serdes_seq[24];
	char     init_stage[20];

	/* zte-pond control plane summary */
	uint8_t  pond_channel_avail;
	uint8_t  pond_loid_cfg;
	uint8_t  pond_enh_sec;
	uint8_t  pond_enh_state;
	uint8_t  pond_msk_active;
	uint8_t  pond_omcc_ver;
	int16_t  pond_auth_status;
	uint16_t active_alloc_id;
	uint16_t active_gem_id;
	uint16_t mib_count;
	uint16_t tcont_count;
	uint16_t gem_port_count;
	uint16_t vlan_rule_count;
	uint8_t  vlan_id_cnt;
	uint8_t  mcast_vid_cnt;
	uint16_t vlan_ids[16];
	uint16_t mcast_vids[16];
	uint64_t pond_rx_msgs;
	uint64_t pond_tx_msgs;
	uint64_t pond_parse_errs;
	char     pond_version[16];
	char     pond_protocol[8];
	char     pond_state[24];
	char     pond_auth_meaning[24];
	char     pond_enh_mode[12];
	char     olt_vendor_id[8];
	char     olt_equip_id[24];
	char     olt_version[18];

	/* Factory TAGH0201 read-only identity (redacted: never stores passwords) */
	uint8_t  fac_has_loid_pw;
	uint8_t  fac_has_regid;
	uint16_t pad_fac;
	char     fac_param_part[16];
	char     fac_model[48];
	char     fac_hw_ver[20];
	char     fac_sn[20];
	char     fac_vendor_id[8];
	char     fac_vssn[16];
	char     fac_mac[20];
	char     fac_loid[28];

	/* Upstream BOSA SFF-8472 optical DDM + 60-point circular sparkline ring */
	uint8_t  opt_valid_ddm;
	uint8_t  opt_calib_busy;
	uint16_t opt_ring_head;    /* Next write index (0..59) */
	uint16_t opt_ring_count;   /* Valid samples (0..60) */
	uint16_t pad_opt;
	uint32_t opt_calib_bytes;
	int32_t  opt_temp_x100;    /* 0.01 degC */
	int32_t  opt_vcc_mv;       /* 0.001 V */
	int32_t  opt_bias_ua10;    /* 0.01 mA */
	int32_t  opt_tx_dbm_x100;  /* 0.01 dBm */
	int32_t  opt_rx_dbm_x100;  /* 0.01 dBm */
	int16_t  rx_dbm_ring[ZTE_PON_SHM_HIST_LEN]; /* 0.01 dBm, ZTE_PON_SHM_DBM_INVALID = empty */
	int16_t  tx_dbm_ring[ZTE_PON_SHM_HIST_LEN];
	char     opt_i2c_bus[12];
	char     opt_chip[16];
	char     opt_calib_part[16];
	char     opt_calib_status[24];
	char     opt_a2_status[16];

	/* FTTR Downstream Mini-OLT (ZX279201 + UX3326S @ i2c-1 0x60) */
	uint8_t  fttr_present;
	uint8_t  fttr_zx201_ready;
	uint8_t  fttr_pon_abs;
	uint8_t  fttr_bob_rst_n;
	uint8_t  fttr_tx_disable;
	uint8_t  fttr_ctrl_en;
	uint8_t  fttr_bosa_present;
	uint8_t  fttr_bosa_calibrated;
	uint8_t  fttr_bosa_valid_ddm;
	uint8_t  fttr_bosa_bus;
	uint16_t fttr_bosa_addr;
	uint32_t fttr_zx201_chip_id;
	uint32_t fttr_die_temp_raw;
	uint32_t fttr_onu_online;
	uint32_t fttr_onu_total;
	int32_t  fttr_temp_x100;
	int32_t  fttr_vcc_mv;
	int32_t  fttr_bias_ua10;
	int32_t  fttr_tx_dbm_x100;
	int32_t  fttr_rx_dbm_x100;
	uint8_t  fttr_raw_ddm[10];
	uint16_t pad_fttr;
	char     fttr_mode[24];
	char     fttr_phase[24];
	char     fttr_bosa_chip[16];
	char     fttr_calib_part[24];

	/* NPU Hardware Offload, FullCone NAT & SoC System Telemetry */
	uint8_t  npu_flow_offload;
	uint8_t  npu_flow_offload_hw;
	uint8_t  npu_fullcone;
	uint8_t  npu_fullcone_active;
	uint8_t  npu_ready;
	uint8_t  npu_qos_enabled;
	uint8_t  npu_l2br_armed;
	uint8_t  npu_zx201_ready;
	uint8_t  npu_zx201_10g_link;
	uint8_t  npu_zx201_phy_link;
	uint16_t npu_api;
	uint32_t npu_seddr_mb;
	uint32_t npu_ddr_mb;
	uint32_t npu_zcam_used;
	uint32_t npu_conntrack_total;
	uint32_t npu_conntrack_offload;
	char     npu_tcp_cc[16];
	char     npu_wan_ports[32];
	char     npu_zx201_id[16];

	uint32_t sys_cpu_cur_khz;
	uint32_t sys_cpu_max_khz;
	int32_t  sys_temp_cpu_x10;    /* 0.1 degC, -1000 = unavailable */
	int32_t  sys_temp_wifi24_x10;
	int32_t  sys_temp_wifi5_x10;
	uint32_t sys_mem_total_kb;
	uint32_t sys_mem_used_kb;
	uint32_t sys_mem_avail_kb;
	uint32_t sys_zram_total_kb;
	uint32_t sys_zram_used_kb;
	uint32_t sys_uptime_sec;
	char     sys_cpu_gov[20];
	char     sys_load1[12];

	/* Physical 6-port matrix (pon, lan1..lan5) + PON VLANs + Flows + D-13 L2BR */
	uint8_t  port_count;
	uint8_t  vlan_count;
	uint8_t  flow_count;
	uint8_t  l2br_supported;
	uint8_t  l2br_ppu_armed;
	uint8_t  l2br_slot_count;
	uint16_t l2br_fdb_hw;
	uint16_t l2br_fdb_used;
	uint16_t npu_zx201_flags;
	uint32_t l2br_pon_rx_pkts;
	uint32_t l2br_pon_tx_pkts;
	struct zte_pon_shm_port      ports[ZTE_PON_SHM_MAX_PORTS];
	struct zte_pon_shm_vlan      vlans[ZTE_PON_SHM_MAX_VLANS];
	struct zte_pon_shm_flow      flows[ZTE_PON_SHM_MAX_FLOWS];
	struct zte_pon_shm_l2br_slot l2br_slots[ZTE_PON_SHM_MAX_L2BR];
};

static inline void zte_pon_shm_write_begin(volatile struct zte_pon_shm *shm)
{
	uint32_t s = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);

	__atomic_store_n(&shm->seq, (s + 1U) | 1U, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_ACQ_REL);
}

static inline void zte_pon_shm_write_end(volatile struct zte_pon_shm *shm)
{
	uint32_t s = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);

	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&shm->seq, (s + 1U) & ~1U, __ATOMIC_RELEASE);
}

static inline bool zte_pon_shm_read_snapshot(const volatile struct zte_pon_shm *shm,
					     struct zte_pon_shm *out)
{
	int tries;

	if (!shm || !out)
		return false;

	for (tries = 0; tries < 12; tries++) {
		uint32_t s1 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
		uint32_t s2;

		if (s1 & 1U)
			continue;
		/* Snapshot fields after seq; preserve atomic viewer heartbeat exclusion */
		memcpy(out, (const void *)shm, sizeof(*out));
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		s2 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
		if (s1 == s2 &&
		    out->magic == ZTE_PON_SHM_MAGIC &&
		    out->version == ZTE_PON_SHM_VERSION) {
			out->seq = s1;
			return true;
		}
	}
	return false;
}

#endif /* ZTE_PON_SHM_H */
