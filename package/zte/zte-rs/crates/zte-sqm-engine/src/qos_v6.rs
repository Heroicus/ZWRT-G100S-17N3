// SPDX-License-Identifier: GPL-2.0-only
//! SQM-NPU v6.1 kernel UAPI extensions layered cleanly over `zte_sys::uapi_npu`
//! with exact byte-for-byte ABI compatibility (80-byte `zte_npu_qos_op_req`).

use zte_sys::uapi_npu::{
    zte_npu_qos_op_req, zte_npu_qos_sched_entry, zte_npu_qos_shaper_entry,
};

pub const ZTE_NPU_QOS_QUEUE_PORT: u8 = 8;
pub const ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE: u8 = 9;

pub const ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET: u32 = 6;
pub const ZTE_NPU_QOS_OP_SECSCH_SET: u32 = 7;

pub const ZTE_NPU_QOS_PIPE_F_ECN_MARK: u8 = 1 << 0;
pub const ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK: u8 = 1 << 1;
pub const ZTE_NPU_QOS_PIPE_F_ALL_MASK: u8 =
    ZTE_NPU_QOS_PIPE_F_ECN_MARK | ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK;

/// Extended v6.1 layout of `struct zte_npu_qos_op_req` (exact 80-byte ABI match).
/// Repurposes `reserved: u16` as `(strict_mask, pipe_flags)` and `reserved2: u32` as `cir_kbps`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZteNpuQosOpReqV6 {
    pub version: u32,
    pub op: u32,
    pub ifname: [u8; 16],
    pub queue: u8,
    pub strict_queue: u8,
    pub strict_mask: u8,
    pub pipe_flags: u8,
    pub rate_kbps: u32,
    pub cap_raw: u32,
    pub flags_mask: u32,
    pub flags_val: u32,
    pub cir_kbps: u32,
    pub weights: [u32; 8],
}

const _: () = {
    assert!(std::mem::size_of::<ZteNpuQosOpReqV6>() == 80);
    assert!(
        std::mem::size_of::<ZteNpuQosOpReqV6>() == std::mem::size_of::<zte_npu_qos_op_req>()
    );
};

impl ZteNpuQosOpReqV6 {
    pub fn into_base(self) -> zte_npu_qos_op_req {
        zte_npu_qos_op_req {
            version: self.version,
            op: self.op,
            ifname: self.ifname,
            queue: self.queue,
            strict_queue: self.strict_queue,
            reserved: u16::from_ne_bytes([self.strict_mask, self.pipe_flags]),
            rate_kbps: self.rate_kbps,
            cap_raw: self.cap_raw,
            flags_mask: self.flags_mask,
            flags_val: self.flags_val,
            reserved2: self.cir_kbps,
            weights: self.weights,
        }
    }

    pub fn from_base(req: zte_npu_qos_op_req) -> Self {
        let [strict_mask, pipe_flags] = req.reserved.to_ne_bytes();
        Self {
            version: req.version,
            op: req.op,
            ifname: req.ifname,
            queue: req.queue,
            strict_queue: req.strict_queue,
            strict_mask,
            pipe_flags,
            rate_kbps: req.rate_kbps,
            cap_raw: req.cap_raw,
            flags_mask: req.flags_mask,
            flags_val: req.flags_val,
            cir_kbps: req.reserved2,
            weights: req.weights,
        }
    }
}

/// Decoded v6.1 fields packed inside `zte_npu_qos_sched_entry.reserved`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedV6Ext {
    pub strict_mask: u8,
    pub secsch_en: bool,
    pub secsch_sp_mask: u16,
}

#[inline]
pub fn decode_sched_v6_ext(sc: &zte_npu_qos_sched_entry) -> SchedV6Ext {
    let b = sc.reserved.to_ne_bytes();
    SchedV6Ext {
        strict_mask: b[0],
        secsch_en: b[1] != 0,
        secsch_sp_mask: u16::from_ne_bytes([b[2], b[3]]),
    }
}

#[inline]
pub fn encode_sched_v6_reserved(strict_mask: u8, secsch_en: bool, secsch_sp_mask: u16) -> u32 {
    let sp = secsch_sp_mask.to_ne_bytes();
    u32::from_ne_bytes([strict_mask, u8::from(secsch_en), sp[0], sp[1]])
}

#[inline]
pub fn decode_shaper_ecn_mark(sh: &zte_npu_qos_shaper_entry) -> bool {
    sh.reserved[0] != 0
}

/// Compute WAN-DL PLCR 4095 trTCM committed rate (CIR) from target PIR and ECN settings.
/// Clamps `ecn_cir_pct` to `50..=100` and applies the 64 kbps floor matching upstream v6.1.
#[inline]
pub fn calc_dl_pipe_cir_kbps(target_kbps: u32, ecn_ce_mark: bool, ecn_cir_pct: u32) -> u32 {
    if target_kbps == 0 {
        return 0;
    }
    let pct = ecn_cir_pct.clamp(50, 100);
    let mut cir = if ecn_ce_mark {
        ((target_kbps as u64 * pct as u64) / 100) as u32
    } else {
        target_kbps
    };
    if cir < 64 {
        cir = target_kbps.min(64);
    }
    cir
}
