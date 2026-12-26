// SPDX-License-Identifier: GPL-2.0-only
//! Full ITU-T G.988 OMCI Managed Entity database & PDU engine (`omci_mib.c` parity).
//!
//! Supports baseline 48B (`0x0a`) and extended (`0x0b`) OMCI, MIB Upload/Next,
//! Create/Set/SetTable/Get/GetCurrentData/GetNext/Delete/MIB Reset/SyncTime/
//! Reboot/Test/SW Download/Activate/Commit, ME 332 enhanced security MSK/IK,
//! LOID auth (ME 256 / 240 / 65305 / 65530), and `alarm_loss` reporting.

#![allow(dead_code)]

pub mod me332;
pub mod specs;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use zte_pon_core::crypto::{hex_to_bytes, secure_zero};
use zte_pon_core::uci_cfg::{auth_meaning_str, read_bosa_ddm_raw};
use crate::ctx::{
    EnhRowMode, EscCrypto, OmciAlarmRec, OmciAvc, OmciMe, OmciRow, OmciTable, OmciTestRes,
    OmciUploadRec, PondCtx, PondLastTx, ZTE_MAX_ATTRS, ZTE_MAX_AVC_QUEUE, ZTE_MAX_MIBS,
    ZTE_MAX_ROW_LEN, ZTE_MAX_SCALAR_LEN, ZTE_MAX_SNAP_BYTES, ZTE_MAX_TABLE_ROWS,
    ZTE_MAX_TABLE_SLOTS, ZTE_MAX_TEST_RES_QUEUE, ZTE_MAX_UPLOAD_RECS,
};
use crate::os_ffi::{monotonic_ms, EBADMSG};
use specs::{
    attr_bit, find_me_spec, CreateSrc, MeSpec, ME_SPECS, OMCI_ACT_ACTIVATE_SW, OMCI_ACT_AVC,
    OMCI_ACT_COMMIT_SW, OMCI_ACT_CREATE, OMCI_ACT_DELETE, OMCI_ACT_DL_SECTION, OMCI_ACT_END_SW_DL,
    OMCI_ACT_GET, OMCI_ACT_GET_ALL_ALARMS, OMCI_ACT_GET_ALL_ALARMS_NEXT, OMCI_ACT_GET_CURRENT_DATA,
    OMCI_ACT_GET_NEXT, OMCI_ACT_MIB_RESET, OMCI_ACT_MIB_UPLOAD, OMCI_ACT_MIB_UPLOAD_NEXT,
    OMCI_ACT_REBOOT, OMCI_ACT_SET, OMCI_ACT_SET_TABLE, OMCI_ACT_START_SW_DL, OMCI_ACT_SYNC_TIME,
    OMCI_ACT_TEST, OMCI_ACT_TEST_RESULT, OMCI_RES_ATTR_FAILED, OMCI_RES_PARAM_ERROR,
    OMCI_RES_PROC_ERROR, OMCI_RES_SUCCESS, OMCI_RES_UNKNOWN_INST, OMCI_RES_UNKNOWN_ME,
};
use zte_sys::uapi_pon::ZTE_PON_OMCI_MAX_PDU;

const OMCI_LOG_DEDUP_CAP: usize = 256;
const OMCI_LOG_DEDUP_MAX_CTXS: usize = 64;

#[derive(Default)]
struct OmciLogDedupState {
    last_event_seq: u32,
    seen: BTreeSet<(u8, u16, u16, u8)>,
    suppressed: u64,
    cap_warned: bool,
}

static OMCI_LOG_DEDUP: OnceLock<Mutex<BTreeMap<usize, OmciLogDedupState>>> = OnceLock::new();

fn omci_dedup_clear(ctx: &PondCtx) {
    let key = ctx as *const PondCtx as usize;
    if let Some(mtx) = OMCI_LOG_DEDUP.get() {
        let mut map = mtx.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }
}

/// Deduplicate repetitive OMCI miss/unknown-ME log events per
/// `(action_tag, class_id, entity_id, rcode)` until `mib_reset(ctx)`.
/// Capped at `OMCI_LOG_DEDUP_CAP` (256) distinct keys per context.
fn log_omci_dedup(
    ctx: &mut PondCtx,
    action_tag: u8,
    class_id: u16,
    entity_id: u16,
    rcode: u8,
    msg: String,
) {
    let ctx_key = ctx as *const PondCtx as usize;
    let cur_seq = ctx.rt.event_seq;
    let mtx = OMCI_LOG_DEDUP.get_or_init(|| Mutex::new(BTreeMap::new()));
    let (emit_msg, update_seq) = {
        let mut map = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= OMCI_LOG_DEDUP_MAX_CTXS && !map.contains_key(&ctx_key) {
            map.clear();
        }
        let st = map.entry(ctx_key).or_default();
        if cur_seq < st.last_event_seq {
            *st = OmciLogDedupState::default();
        }
        let dedup_key = (action_tag, class_id, entity_id, rcode);
        if st.seen.contains(&dedup_key) {
            st.suppressed = st.suppressed.saturating_add(1);
            (None, false)
        } else if st.seen.len() < OMCI_LOG_DEDUP_CAP {
            st.seen.insert(dedup_key);
            (Some(msg), true)
        } else if !st.cap_warned {
            st.cap_warned = true;
            st.suppressed = st.suppressed.saturating_add(1);
            (
                Some(format!(
                    "OMCI miss/unknown log dedup cap ({OMCI_LOG_DEDUP_CAP}) reached; suppressing further repeat logs until MIB Reset"
                )),
                true,
            )
        } else {
            st.suppressed = st.suppressed.saturating_add(1);
            (None, false)
        }
    };
    if let Some(detail) = emit_msg {
        ctx.log_event("omci", detail);
        if update_seq {
            let mut map = mtx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = map.get_mut(&ctx_key) {
                st.last_event_seq = ctx.rt.event_seq;
            }
        }
    }
}

#[inline]
fn get_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
fn put_be16(p: &mut [u8], v: u16) {
    let b = v.to_be_bytes();
    p[0] = b[0];
    p[1] = b[1];
}

#[inline]
fn put_be32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_be_bytes());
}

fn alloc_table_slot(ctx: &mut PondCtx) -> Option<usize> {
    for (i, t) in ctx.tables.iter_mut().enumerate() {
        if !t.used {
            t.used = true;
            t.rows.clear();
            return Some(i);
        }
    }
    if ctx.tables.len() < ZTE_MAX_TABLE_SLOTS {
        ctx.tables.push(OmciTable {
            used: true,
            rows: Vec::new(),
        });
        return Some(ctx.tables.len() - 1);
    }
    ctx.log_event(
        "omci",
        format!("WARNING: table pool full ({ZTE_MAX_TABLE_SLOTS} slots)"),
    );
    None
}

pub(crate) fn ensure_attr_table_by_me_idx(
    ctx: &mut PondCtx,
    me_idx: usize,
    attr_idx: usize,
) -> Option<usize> {
    if attr_idx < 1 || attr_idx > ZTE_MAX_ATTRS {
        return None;
    }
    if !ctx.mibs[me_idx].attrs[attr_idx].is_table {
        return None;
    }
    if ctx.mibs[me_idx].attrs[attr_idx].tbl_idx < 0 {
        let slot = alloc_table_slot(ctx)?;
        ctx.mibs[me_idx].attrs[attr_idx].tbl_idx = slot as i16;
    }
    let tidx = ctx.mibs[me_idx].attrs[attr_idx].tbl_idx as usize;
    if tidx < ctx.tables.len() {
        Some(tidx)
    } else {
        None
    }
}

pub fn get_table<'a>(ctx: &'a PondCtx, me: &OmciMe, attr_idx: u8) -> Option<&'a OmciTable> {
    let idx = attr_idx as usize;
    if !(1..=ZTE_MAX_ATTRS).contains(&idx) {
        return None;
    }
    let a = &me.attrs[idx];
    if !a.present || !a.is_table || a.tbl_idx < 0 {
        return None;
    }
    ctx.tables.get(a.tbl_idx as usize)
}

pub(crate) fn get_table_cloned(ctx: &PondCtx, me_idx: usize, attr_idx: u8) -> Option<OmciTable> {
    get_table(ctx, &ctx.mibs[me_idx], attr_idx).cloned()
}

pub(crate) fn tbl_insert_sorted(t: &mut OmciTable, key: &[u8], data: &[u8]) -> bool {
    if key.is_empty() || key.len() > 8 || data.len() > ZTE_MAX_ROW_LEN {
        return false;
    }
    for row in &mut t.rows {
        if row.key_len as usize == key.len() && &row.key[..key.len()] == key {
            row.data.fill(0);
            row.data[..data.len()].copy_from_slice(data);
            row.data_len = data.len() as u8;
            return true;
        }
    }
    if t.rows.len() >= ZTE_MAX_TABLE_ROWS {
        return false;
    }

    let pos = t
        .rows
        .iter()
        .position(|r| {
            let rkey = &r.key[..r.key_len as usize];
            key < rkey
        })
        .unwrap_or(t.rows.len());

    let mut row = OmciRow::default();
    row.key[..key.len()].copy_from_slice(key);
    row.key_len = key.len() as u8;
    row.data[..data.len()].copy_from_slice(data);
    row.data_len = data.len() as u8;
    t.rows.insert(pos, row);
    true
}

fn tbl_remove_key(t: &mut OmciTable, key: &[u8]) {
    if let Some(pos) = t
        .rows
        .iter()
        .position(|r| r.key_len as usize == key.len() && &r.key[..key.len()] == key)
    {
        t.rows.remove(pos);
    }
}

fn mib_find_idx(ctx: &PondCtx, class_id: u16, entity_id: u16) -> Option<usize> {
    ctx.mibs
        .iter()
        .position(|m| m.used && m.class_id == class_id && m.entity_id == entity_id)
}

pub fn find_me_const(ctx: &PondCtx, class_id: u16, entity_id: u16) -> Option<&OmciMe> {
    ctx.mibs
        .iter()
        .find(|m| m.used && m.class_id == class_id && m.entity_id == entity_id)
}

fn mib_find_aliased_idx(ctx: &PondCtx, class_id: u16, entity_id: u16) -> Option<usize> {
    if let Some(i) = mib_find_idx(ctx, class_id, entity_id) {
        return Some(i);
    }
    if class_id == 329 && matches!(entity_id, 0x0001 | 0x0101 | 0x0601 | 0x0a01) {
        return mib_find_idx(ctx, 329, 0x0601).or_else(|| mib_find_idx(ctx, 329, 0x0101));
    }
    if class_id == 264 && matches!(entity_id, 0x0001 | 0x0601) {
        return mib_find_idx(ctx, 264, 0x0601).or_else(|| mib_find_idx(ctx, 264, 0x0101));
    }
    None
}

fn mib_instantiate(
    ctx: &mut PondCtx,
    spec: &MeSpec,
    entity_id: u16,
    olt_created: bool,
) -> Option<usize> {
    if let Some(idx) = mib_find_idx(ctx, spec.class_id, entity_id) {
        return Some(idx);
    }

    let slot_idx = if let Some(free) = ctx.mibs.iter().position(|m| !m.used) {
        free
    } else if ctx.mibs.len() < ZTE_MAX_MIBS {
        ctx.mibs.push(OmciMe::default());
        ctx.mibs.len() - 1
    } else {
        ctx.log_event(
            "omci",
            format!(
                "WARNING: MIB pool full ({ZTE_MAX_MIBS}), failed ME {}.{}",
                spec.class_id, entity_id
            ),
        );
        return None;
    };

    let e = &mut ctx.mibs[slot_idx];
    *e = OmciMe::default();
    e.used = true;
    e.olt_created = olt_created;
    e.class_id = spec.class_id;
    e.entity_id = entity_id;

    for aspec in spec.attrs {
        let ai = aspec.index as usize;
        if ai == 0 || ai > ZTE_MAX_ATTRS {
            continue;
        }
        let a = &mut e.attrs[ai];
        a.present = true;
        a.writable = aspec.writable;
        a.is_table = aspec.is_table;
        a.upload = aspec.upload;
        a.len = aspec.length;
        a.tbl_idx = -1;
        if aspec.def_len > 0 && (aspec.def_len as usize) <= ZTE_MAX_SCALAR_LEN {
            let dl = aspec.def_len as usize;
            a.val[..dl].copy_from_slice(&aspec.def_val[..dl]);
        }
    }
    Some(slot_idx)
}

pub(crate) fn set_u8(e: &mut OmciMe, idx: u8, v: u8) {
    let i = idx as usize;
    if i <= ZTE_MAX_ATTRS && e.attrs[i].present {
        e.attrs[i].val[0] = v;
    }
}

fn set_u16(e: &mut OmciMe, idx: u8, v: u16) {
    let i = idx as usize;
    if i <= ZTE_MAX_ATTRS && e.attrs[i].present && e.attrs[i].len >= 2 {
        put_be16(&mut e.attrs[i].val[..2], v);
    }
}

fn set_u32(e: &mut OmciMe, idx: u8, v: u32) {
    let i = idx as usize;
    if i <= ZTE_MAX_ATTRS && e.attrs[i].present && e.attrs[i].len >= 4 {
        put_be32(&mut e.attrs[i].val[..4], v);
    }
}

fn set_ascii(e: &mut OmciMe, idx: u8, s: &str) {
    let i = idx as usize;
    if i > ZTE_MAX_ATTRS || !e.attrs[i].present {
        return;
    }
    let len = e.attrs[i].len as usize;
    e.attrs[i].val[..len].fill(0);
    let b = s.as_bytes();
    let n = b.len().min(len);
    e.attrs[i].val[..n].copy_from_slice(&b[..n]);
}

fn encode_operator_id(src: &str) -> [u8; 4] {
    let mut dst = [0u8; 4];
    if src.is_empty() {
        dst[0] = b'C';
        dst[1] = b'T';
        dst[2] = b'C';
        return dst;
    }
    if hex_to_bytes(src, &mut dst) {
        return dst;
    }
    let b = src.as_bytes();
    let n = b.len().min(4);
    dst[..n].copy_from_slice(&b[..n]);
    dst
}

fn mib_inc_sync(ctx: &mut PondCtx) {
    ctx.mib_data_sync = ctx.mib_data_sync.wrapping_add(1);
    if ctx.mib_data_sync == 0 {
        ctx.mib_data_sync = 1;
    }
    let sync = ctx.mib_data_sync;
    if let Some(idx) = mib_find_idx(ctx, 2, 0) {
        set_u8(&mut ctx.mibs[idx], 1, sync);
    }
}

pub(crate) fn mib_queue_avc(
    ctx: &mut PondCtx,
    class_id: u16,
    entity_id: u16,
    mask: u16,
    val: &[u8],
) {
    if val.len() > 28 {
        return;
    }
    if ctx.avcs.len() >= ZTE_MAX_AVC_QUEUE {
        ctx.avcs.remove(0);
    }
    let mut avc = OmciAvc {
        class_id,
        entity_id,
        mask,
        val: [0; 28],
        val_len: val.len() as u8,
    };
    avc.val[..val.len()].copy_from_slice(val);
    ctx.avcs.push(avc);
}

pub fn pop_avc_pdu(ctx: &mut PondCtx, dev_id: u8, tx: &mut [u8]) -> usize {
    if ctx.avcs.is_empty() {
        return 0;
    }
    let avc = ctx.avcs.remove(0);
    let tci: u16 = 0x0000;
    let vlen = avc.val_len as usize;

    if dev_id == 0x0b {
        let clen = (2 + vlen) as u16;
        let pdu_len = 10 + clen as usize;
        if tx.len() < pdu_len {
            return 0;
        }
        tx[..pdu_len].fill(0);
        put_be16(&mut tx[0..2], tci);
        tx[2] = OMCI_ACT_AVC;
        tx[3] = 0x0b;
        put_be16(&mut tx[4..6], avc.class_id);
        put_be16(&mut tx[6..8], avc.entity_id);
        put_be16(&mut tx[8..10], clen);
        put_be16(&mut tx[10..12], avc.mask);
        tx[12..12 + vlen].copy_from_slice(&avc.val[..vlen]);
        return pdu_len;
    }

    if tx.len() < 44 {
        return 0;
    }
    tx[..44].fill(0);
    put_be16(&mut tx[0..2], tci);
    tx[2] = OMCI_ACT_AVC;
    tx[3] = 0x0a;
    put_be16(&mut tx[4..6], avc.class_id);
    put_be16(&mut tx[6..8], avc.entity_id);
    put_be16(&mut tx[8..10], avc.mask);
    if vlen <= 30 {
        tx[10..10 + vlen].copy_from_slice(&avc.val[..vlen]);
    }
    tx[43] = 0x28;
    44
}

fn log_anig_result(ctx: &mut PondCtx, tci: u16, live: bool) {
    let detail = format!(
        "ANI-G Test(0x07) -> queued TestResult (TCI=0x{tci:04x}, ddm={})",
        if live { "live" } else { "default" }
    );
    if live {
        ctx.log_info("omci", detail);
    } else {
        // Failed DDM read: keep the fallback visible on the error stream.
        ctx.log_warn("omci", detail);
    }
}

fn mib_queue_test_result(
    ctx: &mut PondCtx,
    tci: u16,
    dev_id: u8,
    class_id: u16,
    entity_id: u16,
    body: &[u8],
) {
    if body.is_empty() || body.len() > 28 {
        return;
    }
    if ctx.test_results.len() >= ZTE_MAX_TEST_RES_QUEUE {
        ctx.test_results.remove(0);
    }
    let mut tr = OmciTestRes {
        tci,
        dev_id: if dev_id == 0x0b { 0x0b } else { 0x0a },
        class_id,
        entity_id,
        body: [0; 28],
        body_len: body.len() as u8,
    };
    tr.body[..body.len()].copy_from_slice(body);
    ctx.test_results.push(tr);
}

pub fn pop_test_result_pdu(ctx: &mut PondCtx, tx: &mut [u8]) -> usize {
    if ctx.test_results.is_empty() {
        return 0;
    }
    let tr = ctx.test_results.remove(0);
    let blen = tr.body_len as usize;

    if tr.dev_id == 0x0b {
        let pdu_len = 10 + blen;
        if tx.len() < pdu_len {
            return 0;
        }
        tx[..pdu_len].fill(0);
        put_be16(&mut tx[0..2], tr.tci);
        tx[2] = OMCI_ACT_TEST_RESULT;
        tx[3] = 0x0b;
        put_be16(&mut tx[4..6], tr.class_id);
        put_be16(&mut tx[6..8], tr.entity_id);
        put_be16(&mut tx[8..10], blen as u16);
        tx[10..10 + blen].copy_from_slice(&tr.body[..blen]);
        return pdu_len;
    }

    if tx.len() < 44 {
        return 0;
    }
    tx[..44].fill(0);
    put_be16(&mut tx[0..2], tr.tci);
    tx[2] = OMCI_ACT_TEST_RESULT;
    tx[3] = 0x0a;
    put_be16(&mut tx[4..6], tr.class_id);
    put_be16(&mut tx[6..8], tr.entity_id);
    let cp = blen.min(32);
    tx[8..8 + cp].copy_from_slice(&tr.body[..cp]);
    tx[43] = 0x28;
    44
}

fn clamp_i16(v: i64) -> i16 {
    v.clamp(i16::MIN as i64, i16::MAX as i64) as i16
}

fn anig_read_and_encode_ddm(
    ctx: &mut PondCtx,
    anig_idx: Option<usize>,
    tlv15: Option<&mut [u8; 15]>,
) -> bool {
    let mut temp_256: i16 = 11520;
    let mut vcc_20mv: i16 = 165;
    let mut bias_2ua: u16 = 7500;
    let mut rx_dbm: f64 = -18.0;
    let mut tx_dbm: f64 = 2.5;

    let bus_ov = if ctx.cfg.i2c_bus >= 0 {
        Some(ctx.cfg.i2c_bus)
    } else {
        None
    };
    let (a2_opt, _) = read_bosa_ddm_raw(bus_ov);
    let live = a2_opt.is_some();
    if let Some(a2) = a2_opt {
        let vcc_raw = get_be16(&a2[2..4]);
        let bias_raw = get_be16(&a2[4..6]);
        let tx_raw = get_be16(&a2[6..8]);
        let rx_raw = get_be16(&a2[8..10]);
        let tx_mw = (tx_raw as f64) * 0.0001;
        let rx_mw = (rx_raw as f64) * 0.0001;

        temp_256 = get_be16(&a2[0..2]) as i16;
        vcc_20mv = clamp_i16(((vcc_raw as i64) + 100) / 200);
        bias_2ua = bias_raw;
        tx_dbm = if tx_mw > 0.0001 {
            10.0 * tx_mw.log10()
        } else {
            -40.0
        };
        rx_dbm = if rx_mw > 0.0001 {
            10.0 * rx_mw.log10()
        } else {
            -40.0
        };
    }

    let rx_002dbm = clamp_i16((rx_dbm * 500.0).round() as i64);
    let tx_002dbm = clamp_i16((tx_dbm * 500.0).round() as i64);
    let rx_002dbu = clamp_i16(((rx_dbm + 30.0) * 500.0).round() as i64);
    let tx_002dbu = clamp_i16(((tx_dbm + 30.0) * 500.0).round() as i64);

    if let Some(idx) = anig_idx {
        set_u16(&mut ctx.mibs[idx], 13, rx_002dbm as u16);
        set_u16(&mut ctx.mibs[idx], 14, tx_002dbm as u16);
    }
    if let Some(tlv) = tlv15 {
        tlv[0] = 0x01;
        put_be16(&mut tlv[1..3], vcc_20mv as u16);
        tlv[3] = 0x03;
        put_be16(&mut tlv[4..6], rx_002dbu as u16);
        tlv[6] = 0x05;
        put_be16(&mut tlv[7..9], tx_002dbu as u16);
        tlv[9] = 0x09;
        put_be16(&mut tlv[10..12], bias_2ua);
        tlv[12] = 0x0c;
        put_be16(&mut tlv[13..15], temp_256 as u16);
    }
    live
}

/// Update optical LOS (`alarm_loss`) state reported via OMCI GetAllAlarms and status JSON.
pub fn set_alarm_loss(ctx: &mut PondCtx, active: bool) {
    if ctx.alarm_loss != active {
        ctx.alarm_loss = active;
        ctx.log_event(
            "alarm_loss",
            if active {
                "ANI-G optical LOS alarm_loss asserted"
            } else {
                "ANI-G optical LOS alarm_loss cleared"
            },
        );
    }
}

fn build_alarm_snapshot(ctx: &mut PondCtx) {
    ctx.alarm_recs.clear();
    if ctx.alarm_loss {
        let mut bitmap = [0u8; 28];
        /* ITU-T G.988 §9.2.1 ANI-G alarm 0 (Low RX optical power) + alarm 3 (SF/LOS) */
        bitmap[0] = 0x90;
        ctx.alarm_recs.push(OmciAlarmRec {
            class_id: 263,
            entity_id: 0x8001,
            bitmap,
        });
    }
}

pub fn mib_reset(ctx: &mut PondCtx) {
    omci_dedup_clear(ctx);
    ctx.mibs.clear();
    ctx.tables.clear();
    // A stale OLT identity must not survive re-registration (upstream 83c8ddbd).
    ctx.olt_equipment_id.clear();
    ctx.olt_version.clear();
    ctx.mib_data_sync = 0;
    ctx.upload_recs.clear();
    ctx.alarm_recs.clear();
    ctx.has_table_snap = false;
    ctx.snap_bytes.clear();
    ctx.sw_dl_active = false;
    ctx.avcs.clear();
    ctx.test_results.clear();
    ctx.esc_active_mode = ctx.cfg.enh_row_mode;
    ctx.esc_active_crypto = if ctx.cfg.enh_row_mode == EnhRowMode::ItuHmacSha256 {
        EscCrypto::HmacSha256
    } else {
        EscCrypto::AesCmac128
    };
    ctx.esc_auth_state = if ctx.esc_active_crypto == EscCrypto::HmacSha256 {
        1
    } else {
        0
    };
    ctx.esc_msk_active = false;
    ctx.esc_pending_msk_push = false;
    secure_zero(&mut ctx.esc_pending_msk);
    ctx.esc_msk_name = [0; 16];

    let op_id = encode_operator_id(&ctx.cfg.operator_id);
    let sn_bytes = ctx.cfg.sn_bytes;
    let local_mac = ctx.local_mac;
    let vendor_id = ctx.cfg.vendor_id.clone();
    let hw_ver = ctx.cfg.hw_ver.clone();
    let equipment_id = ctx.cfg.equipment_id.clone();
    let loid = ctx.cfg.loid.clone();
    let loid_passwd = ctx.cfg.loid_passwd.clone();
    let sw_ver_a = ctx.cfg.sw_ver_a.clone();
    let sw_ver_b = ctx.cfg.sw_ver_b.clone();
    let omcc_ver = ctx.cfg.omcc_ver;
    let ge_ports = if ctx.cfg.ge_ports != 0 {
        ctx.cfg.ge_ports
    } else {
        5
    };
    let auth_u8 = if ctx.auth_status >= 0 {
        ctx.auth_status as u8
    } else {
        0
    };

    /* ME 2: ONU Data */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(2).unwrap(), 0, false) {
        set_u8(&mut ctx.mibs[idx], 1, 0);
    }

    /* ME 256: ONU-G */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(256).unwrap(), 0, false) {
        let e = &mut ctx.mibs[idx];
        set_ascii(e, 1, &vendor_id);
        set_ascii(e, 2, &hw_ver);
        e.attrs[3].val[..8].copy_from_slice(&sn_bytes);
        set_u8(e, 4, 2);
        set_u8(e, 6, 1);
        set_ascii(e, 10, &loid);
        set_ascii(e, 11, &loid_passwd);
        set_u8(e, 12, auth_u8);
        set_u16(e, 13, 0x0003);
    }

    /* ME 257: ONU2-G */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(257).unwrap(), 0, false) {
        let e = &mut ctx.mibs[idx];
        set_ascii(e, 1, &equipment_id);
        set_u8(e, 2, omcc_ver);
        set_u16(e, 3, 0);
        set_u8(e, 4, 1);
        set_u8(e, 5, 1);
        set_u16(e, 6, 56);
        set_u8(e, 7, 7);
        set_u8(e, 8, 1);
        set_u16(e, 9, 64);
        set_u16(e, 11, 0x007f);
        set_u8(e, 12, 0);
        set_u16(e, 13, 0x003e);
        set_u16(e, 14, 1);
    }

    /* ME 7: Software Image 0 & 1 */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(7).unwrap(), 0, false) {
        let e = &mut ctx.mibs[idx];
        set_ascii(e, 1, &sw_ver_a);
        set_u8(e, 2, 0);
        set_u8(e, 3, 0);
        set_u8(e, 4, 1);
    }
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(7).unwrap(), 1, false) {
        let e = &mut ctx.mibs[idx];
        set_ascii(e, 1, &sw_ver_b);
        set_u8(e, 2, 1);
        set_u8(e, 3, 1);
        set_u8(e, 4, 1);
    }

    /* ME 5 & ME 6: Cardholder & Circuit Pack */
    for &(eid, etype) in &[(0x0101u16, 47u8), (0x0106, 48), (0x0180, 0xed)] {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(5).unwrap(), eid, false) {
            set_u8(&mut ctx.mibs[idx], 1, etype);
            set_u8(&mut ctx.mibs[idx], 2, etype);
        }
    }
    for &(eid, etype, nports, tconts, pq_cnt) in &[
        (0x0101u16, 47u8, ge_ports, 0u8, 0x28u8),
        (0x0106, 48, 1, 0, 0x08),
        (0x0180, 0xed, 1, 7, 0x38),
    ] {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(6).unwrap(), eid, false) {
            let e = &mut ctx.mibs[idx];
            set_u8(e, 1, etype);
            set_u8(e, 2, nports);
            e.attrs[3].val[..8].copy_from_slice(&sn_bytes);
            set_ascii(e, 4, &hw_ver);
            set_ascii(e, 5, &vendor_id);
            set_ascii(e, 9, &equipment_id);
            if tconts != 0 {
                set_u8(e, 11, tconts);
            }
            set_u8(e, 12, pq_cnt);
        }
    }

    /* ME 329 & ME 264: VEIP + UNI-G */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(329).unwrap(), 0x0601, false) {
        let e = &mut ctx.mibs[idx];
        set_u8(e, 1, 0);
        set_u8(e, 2, 0);
        set_u16(e, 5, 0xffff);
    }
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(264).unwrap(), 0x0601, false) {
        set_u16(&mut ctx.mibs[idx], 1, 0x000e);
        set_u8(&mut ctx.mibs[idx], 3, 2);
    }

    /* ME 11: PPTP Ethernet UNI (0x0101..0x010N) + companion UNI-G */
    for i in 1..=(ge_ports as u16) {
        let inst = 0x0100 | i;
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(11).unwrap(), inst, false) {
            let e = &mut ctx.mibs[idx];
            set_u8(e, 1, 47);
            set_u8(e, 2, 47);
            set_u8(e, 6, 1);
            set_u8(e, 7, 0);
            set_u16(e, 8, 2000);
            set_u8(e, 11, 2);
        }
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(264).unwrap(), inst, false) {
            set_u16(&mut ctx.mibs[idx], 1, 0x000e);
            set_u8(&mut ctx.mibs[idx], 3, 2);
        }
    }

    /* ME 263: ANI-G */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(263).unwrap(), 0x8001, false) {
        let e = &mut ctx.mibs[idx];
        set_u8(e, 1, 1);
        set_u16(e, 2, 7);
        set_u16(e, 3, 48);
        set_u8(e, 6, 5);
        set_u8(e, 7, 9);
        set_u8(e, 11, 0xff);
        set_u8(e, 12, 0xff);
        set_u16(e, 13, (-9000i16) as u16);
        set_u16(e, 14, 1250);
        set_u8(e, 15, 0x81);
        set_u8(e, 16, 0x81);
    }

    /* ME 262 (T-CONT), ME 278 (Scheduler), ME 277 (56 upstream + 8 downstream PQs) */
    for tc in 1u16..=7 {
        let tcont_id = 0x8000 | tc;
        let sched_id = 0xff00 | (tc - 1);
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(262).unwrap(), tcont_id, false) {
            set_u16(&mut ctx.mibs[idx], 1, 0xffff);
            set_u8(&mut ctx.mibs[idx], 2, 1);
            set_u8(&mut ctx.mibs[idx], 3, 1);
        }
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(278).unwrap(), sched_id, false) {
            set_u16(&mut ctx.mibs[idx], 1, tcont_id);
            set_u8(&mut ctx.mibs[idx], 3, 2);
        }
        for i in 0u16..8 {
            let up_q = 0x8000 | ((tc - 1) * 8 + i);
            if let Some(idx) = mib_instantiate(ctx, find_me_spec(277).unwrap(), up_q, false) {
                set_u32(&mut ctx.mibs[idx], 6, ((tcont_id as u32) << 16) | (7 - i) as u32);
                set_u16(&mut ctx.mibs[idx], 7, tcont_id);
            }
        }
    }
    for i in 0u16..8 {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(277).unwrap(), i, false) {
            set_u32(&mut ctx.mibs[idx], 6, (0x0101u32 << 16) | (7 - i) as u32);
        }
    }

    /* ME 134: IP Host Config Data (0 & 1) */
    for eid in [0u16, 1] {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(134).unwrap(), eid, false) {
            ctx.mibs[idx].attrs[2].val[..6].copy_from_slice(&local_mac);
        }
    }

    /* ME 131: OLT-G */
    let _ = mib_instantiate(ctx, find_me_spec(131).unwrap(), 0, false);

    /* ME 287: OMCI capability list (standard ITU-T G.988 MEs only; exclude vendor ranges) */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(287).unwrap(), 0, false) {
        if let Some(tidx) = ensure_attr_table_by_me_idx(ctx, idx, 1) {
            for (i, sp) in ME_SPECS
                .iter()
                .filter(|sp| !is_vendor_me_class(sp.class_id))
                .enumerate()
            {
                if ctx.tables[tidx].rows.len() >= ZTE_MAX_TABLE_ROWS {
                    break;
                }
                let row = sp.class_id.to_be_bytes();
                let key = (i as u16).to_be_bytes();
                tbl_insert_sorted(&mut ctx.tables[tidx], &key, &row);
            }
        }
    }

    /* ME 332: Enhanced Security Control */
    if ctx.cfg.enh_sec_enable {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(332).unwrap(), 0, false) {
            let active_crypto = ctx.esc_active_crypto;
            let auth_state = ctx.esc_auth_state;
            set_u8(&mut ctx.mibs[idx], 4, active_crypto as u8);
            set_u8(&mut ctx.mibs[idx], 9, auth_state);
            let fill = if active_crypto == EscCrypto::HmacSha256 {
                0xff
            } else {
                0x00
            };
            ctx.mibs[idx].attrs[10].val[..16].fill(fill);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 2);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 5);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 6);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 7);
        }
    }

    /* ME 65529: CTC ONU Capability */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(65529).unwrap(), 0, false) {
        let e = &mut ctx.mibs[idx];
        e.attrs[1].val[..4].copy_from_slice(&op_id);
        set_u8(e, 2, 0x00);
        set_u8(e, 3, 0x01);
        set_u8(e, 4, 0x02);
    }

    /* ME 65530: CTC LOID Auth */
    if let Some(idx) = mib_instantiate(ctx, find_me_spec(65530).unwrap(), 0, false) {
        let e = &mut ctx.mibs[idx];
        e.attrs[1].val[..4].copy_from_slice(&op_id);
        set_ascii(e, 2, &loid);
        set_ascii(e, 3, &loid_passwd);
        set_u8(e, 4, auth_u8);
    }

    /* ME 240 & ME 65305: Vendor LOID Auth MEs (non-upload, ready for OLT Get/Set) */
    for &cid in &[240u16, 65305] {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(cid).unwrap(), 0, false) {
            let e = &mut ctx.mibs[idx];
            e.attrs[1].val[..4].copy_from_slice(&op_id);
            set_ascii(e, 2, &loid);
            set_ascii(e, 3, &loid_passwd);
            set_u8(e, 4, auth_u8);
        }
    }

    /* ME 350 & ME 373: Huawei vendor singletons (non-upload, ready for direct OLT Get/Set) */
    for &cid in &[350u16, 373] {
        let _ = mib_instantiate(ctx, find_me_spec(cid).unwrap(), 0, false);
    }
}

pub fn refresh_identity(ctx: &mut PondCtx) {
    let op_id = encode_operator_id(&ctx.cfg.operator_id);
    let sn_bytes = ctx.cfg.sn_bytes;
    let local_mac = ctx.local_mac;
    let vendor_id = ctx.cfg.vendor_id.clone();
    let hw_ver = ctx.cfg.hw_ver.clone();
    let equipment_id = ctx.cfg.equipment_id.clone();
    let loid = ctx.cfg.loid.clone();
    let loid_passwd = ctx.cfg.loid_passwd.clone();
    let sw_ver_a = ctx.cfg.sw_ver_a.clone();
    let sw_ver_b = ctx.cfg.sw_ver_b.clone();
    let omcc_ver = ctx.cfg.omcc_ver;

    if let Some(idx) = mib_find_idx(ctx, 256, 0) {
        let e = &mut ctx.mibs[idx];
        set_ascii(e, 1, &vendor_id);
        set_ascii(e, 2, &hw_ver);
        e.attrs[3].val[..8].copy_from_slice(&sn_bytes);
        set_ascii(e, 10, &loid);
        set_ascii(e, 11, &loid_passwd);
    }
    if let Some(idx) = mib_find_idx(ctx, 257, 0) {
        set_ascii(&mut ctx.mibs[idx], 1, &equipment_id);
        set_u8(&mut ctx.mibs[idx], 2, omcc_ver);
    }
    if let Some(idx) = mib_find_idx(ctx, 7, 0) {
        set_ascii(&mut ctx.mibs[idx], 1, &sw_ver_a);
    }
    if let Some(idx) = mib_find_idx(ctx, 7, 1) {
        set_ascii(&mut ctx.mibs[idx], 1, &sw_ver_b);
    }
    if let Some(idx) = mib_find_idx(ctx, 6, 0x0101) {
        let e = &mut ctx.mibs[idx];
        e.attrs[3].val[..8].copy_from_slice(&sn_bytes);
        set_ascii(e, 4, &hw_ver);
        set_ascii(e, 5, &vendor_id);
        set_ascii(e, 9, &equipment_id);
    }
    if let Some(idx) = mib_find_idx(ctx, 65529, 0) {
        ctx.mibs[idx].attrs[1].val[..4].copy_from_slice(&op_id);
    }
    for &cid in &[65530u16, 240, 65305] {
        if let Some(idx) = mib_find_idx(ctx, cid, 0) {
            let e = &mut ctx.mibs[idx];
            e.attrs[1].val[..4].copy_from_slice(&op_id);
            set_ascii(e, 2, &loid);
            set_ascii(e, 3, &loid_passwd);
        }
    }
    if let Some(idx) = mib_find_idx(ctx, 134, 1) {
        ctx.mibs[idx].attrs[2].val[..6].copy_from_slice(&local_mac);
    }
    for m in &mut ctx.mibs {
        if !m.used {
            continue;
        }
        if m.class_id == 46 {
            m.attrs[1].val[..6].copy_from_slice(&local_mac);
        } else if m.class_id == 47 {
            m.attrs[10].val[..6].copy_from_slice(&local_mac);
        }
    }

    if ctx.esc_auth_state <= 1 {
        ctx.esc_active_mode = ctx.cfg.enh_row_mode;
        ctx.esc_active_crypto = if ctx.cfg.enh_row_mode == EnhRowMode::ItuHmacSha256 {
            EscCrypto::HmacSha256
        } else {
            EscCrypto::AesCmac128
        };
    }

    let esc_opt = mib_find_idx(ctx, 332, 0);
    if ctx.cfg.enh_sec_enable && esc_opt.is_none() {
        if let Some(idx) = mib_instantiate(ctx, find_me_spec(332).unwrap(), 0, false) {
            let active_crypto = ctx.esc_active_crypto;
            let auth_state = ctx.esc_auth_state;
            set_u8(&mut ctx.mibs[idx], 4, active_crypto as u8);
            set_u8(&mut ctx.mibs[idx], 9, auth_state);
            let fill = if active_crypto == EscCrypto::HmacSha256 {
                0xff
            } else {
                0x00
            };
            ctx.mibs[idx].attrs[10].val[..16].fill(fill);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 2);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 5);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 6);
            let _ = ensure_attr_table_by_me_idx(ctx, idx, 7);
        }
    } else if ctx.cfg.enh_sec_enable && esc_opt.is_some() && ctx.esc_auth_state <= 1 {
        let active_crypto = ctx.esc_active_crypto;
        set_u8(&mut ctx.mibs[esc_opt.unwrap()], 4, active_crypto as u8);
    } else if !ctx.cfg.enh_sec_enable {
        if let Some(idx) = esc_opt {
            ctx.mibs[idx].used = false;
        }
    }
}

fn is_vendor_me_class(class_id: u16) -> bool {
    matches!(class_id, 240..=255 | 350..=399) || class_id >= 65280
}

fn is_datapath_me(class_id: u16) -> bool {
    matches!(
        class_id,
        45 | 47 | 84 | 130 | 171 | 262 | 266 | 268 | 281 | 309 | 310
    )
}

fn mark_datapath_dirty(ctx: &mut PondCtx) {
    let now = monotonic_ms();
    if !ctx.datapath_dirty {
        ctx.datapath_dirty = true;
        ctx.datapath_first_dirty_ms = now;
    }
    ctx.datapath_due_ms = (now + 150).min(ctx.datapath_first_dirty_ms + 400);
}

fn copy_trimmed_ascii(src: &[u8]) -> String {
    let mut out = String::new();
    for &b in src {
        if b == 0 {
            break;
        }
        if (32..=126).contains(&b) {
            out.push(b as char);
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn build_mib_upload_snapshot(ctx: &mut PondCtx) {
    ctx.upload_recs.clear();
    for e in &ctx.mibs {
        if !e.used {
            continue;
        }
        if e.class_id == 332 && !ctx.cfg.enh_sec_enable {
            continue;
        }
        if matches!(e.class_id, 350 | 373) {
            continue;
        }
        let mut cur_mask: u16 = 0;
        let mut cur_vals = [0u8; 26];
        let mut cur_len: usize = 0;

        for aidx in 1..=ZTE_MAX_ATTRS {
            let a = &e.attrs[aidx];
            let alen = a.len as usize;
            if !a.present || !a.upload || a.is_table || alen == 0 || alen > 26 {
                continue;
            }
            if cur_len + alen > 26 && cur_mask != 0 {
                if ctx.upload_recs.len() < ZTE_MAX_UPLOAD_RECS {
                    ctx.upload_recs.push(OmciUploadRec {
                        class_id: e.class_id,
                        entity_id: e.entity_id,
                        mask: cur_mask,
                        vals: cur_vals,
                        val_len: cur_len as u8,
                    });
                }
                cur_mask = 0;
                cur_len = 0;
                cur_vals.fill(0);
            }
            cur_vals[cur_len..cur_len + alen].copy_from_slice(&a.val[..alen]);
            cur_len += alen;
            cur_mask |= attr_bit(aidx as u8);
        }

        if cur_mask != 0 && ctx.upload_recs.len() < ZTE_MAX_UPLOAD_RECS {
            ctx.upload_recs.push(OmciUploadRec {
                class_id: e.class_id,
                entity_id: e.entity_id,
                mask: cur_mask,
                vals: cur_vals,
                val_len: cur_len as u8,
            });
        }
    }
}

fn apply_table_row_write(ctx: &mut PondCtx, me_idx: usize, idx: u8, v: &[u8]) -> bool {
    let class_id = ctx.mibs[me_idx].class_id;
    let alen = ctx.mibs[me_idx].attrs[idx as usize].len as usize;
    if alen > ZTE_MAX_ROW_LEN || v.len() < alen {
        return false;
    }
    let Some(tidx) = ensure_attr_table_by_me_idx(ctx, me_idx, idx as usize) else {
        return false;
    };

    if class_id == 332 {
        let mut ok = true;
        if idx == 2 || idx == 7 {
            if v[0] == 0 {
                ctx.tables[tidx].rows.clear();
            } else {
                if v[0] == 1 {
                    ctx.tables[tidx].rows.clear();
                }
                ok = tbl_insert_sorted(&mut ctx.tables[tidx], &v[..1], &v[..alen]);
            }
            set_u8(&mut ctx.mibs[me_idx], if idx == 2 { 3 } else { 8 }, 0);
        } else if idx == 11 {
            let ctrl = v[0] & 0x03;
            match ctrl {
                0 => ok = tbl_insert_sorted(&mut ctx.tables[tidx], &v[1..2], &v[..alen]),
                1 => tbl_remove_key(&mut ctx.tables[tidx], &v[1..2]),
                2 => ctx.tables[tidx].rows.clear(),
                _ => {}
            }
        }
        return ok;
    }

    if class_id == 171 && idx == 6 && alen == 16 {
        let del = v[8..16].iter().all(|&b| b == 0xff);
        if del {
            tbl_remove_key(&mut ctx.tables[tidx], &v[..8]);
            return true;
        }
        return tbl_insert_sorted(&mut ctx.tables[tidx], &v[..8], &v[..16]);
    }

    if class_id == 281 && ((idx == 9 && alen == 12) || (idx == 10 && alen == 24)) {
        let all_zero = v[4..alen].iter().all(|&b| b == 0);
        if all_zero {
            tbl_remove_key(&mut ctx.tables[tidx], &v[..4]);
            return true;
        }
        return tbl_insert_sorted(&mut ctx.tables[tidx], &v[..4], &v[..alen]);
    }

    if class_id == 309 && (idx == 7 || idx == 8) && alen == 24 {
        let ctrl = (v[0] >> 6) & 0x03;
        let rkey = [v[0] & 0x3f, v[1]];
        match ctrl {
            1 => {
                let mut clean = [0u8; 24];
                clean.copy_from_slice(&v[..24]);
                clean[0] &= 0x3f;
                return tbl_insert_sorted(&mut ctx.tables[tidx], &rkey, &clean);
            }
            2 => tbl_remove_key(&mut ctx.tables[tidx], &rkey),
            3 => ctx.tables[tidx].rows.clear(),
            _ => {}
        }
        return true;
    }

    if class_id == 310 && ((idx == 6 && alen == 20) || (idx == 7 && alen == 22)) {
        let ctrl = (v[0] >> 6) & 0x03;
        let rkey = [v[0] & 0x3f, v[1]];
        match ctrl {
            1 => {
                let mut clean = [0u8; 24];
                clean[..alen].copy_from_slice(&v[..alen]);
                clean[0] &= 0x3f;
                return tbl_insert_sorted(&mut ctx.tables[tidx], &rkey, &clean[..alen]);
            }
            2 => tbl_remove_key(&mut ctx.tables[tidx], &rkey),
            3 => ctx.tables[tidx].rows.clear(),
            _ => {}
        }
        return true;
    }

    let klen = if alen >= 8 { 8 } else { 2.min(alen) };
    tbl_insert_sorted(&mut ctx.tables[tidx], &v[..klen], &v[..alen])
}

pub fn format_omci_resp(
    tci: u16,
    action: u8,
    dev_id: u8,
    class_id: u16,
    entity_id: u16,
    body: &[u8],
    tx: &mut [u8],
) -> usize {
    let mt = (action & 0x1f) | 0x20;
    if dev_id == 0x0b {
        let total = 10 + body.len();
        if body.len() > ZTE_PON_OMCI_MAX_PDU - 10 || tx.len() < total {
            return 0;
        }
        tx[..total].fill(0);
        put_be16(&mut tx[0..2], tci);
        tx[2] = mt;
        tx[3] = 0x0b;
        put_be16(&mut tx[4..6], class_id);
        put_be16(&mut tx[6..8], entity_id);
        put_be16(&mut tx[8..10], body.len() as u16);
        if !body.is_empty() {
            tx[10..10 + body.len()].copy_from_slice(body);
        }
        return total;
    }

    if tx.len() < 44 {
        return 0;
    }
    tx[..44].fill(0);
    put_be16(&mut tx[0..2], tci);
    tx[2] = mt;
    tx[3] = 0x0a;
    put_be16(&mut tx[4..6], class_id);
    put_be16(&mut tx[6..8], entity_id);
    if !body.is_empty() {
        let cp = body.len().min(32);
        tx[8..8 + cp].copy_from_slice(&body[..cp]);
    }
    tx[43] = 0x28;
    44
}

fn resp_result_only(
    ctx: &mut PondCtx,
    tci: u16,
    action: u8,
    dev_id: u8,
    class_id: u16,
    entity_id: u16,
    res: u8,
    tx: &mut [u8],
) -> usize {
    ctx.last_tx = PondLastTx {
        valid: true,
        tci,
        class_id,
        entity_id,
        action,
        result: res,
    };
    format_omci_resp(tci, action, dev_id, class_id, entity_id, &[res], tx)
}

/// Process an incoming OMCI PDU (baseline `0x0a` or extended `0x0b`).
/// Returns `Ok(tx_len)` on success (`0` if no response is required) or `Err(-errno)`.
pub fn handle_pdu(ctx: &mut PondCtx, rx: &[u8], tx: &mut [u8]) -> Result<usize, i32> {
    ctx.olt_reboot_pending_tx = false;
    ctx.rx_messages += 1;

    if rx.len() < 10 {
        ctx.parse_errors += 1;
        return Err(-EBADMSG);
    }

    let tci = get_be16(&rx[0..2]);
    let msg_type = rx[2];
    let ar = (msg_type & 0x40) != 0;
    let ak = (msg_type & 0x20) != 0;
    let action = msg_type & 0x1f;
    let dev_id = rx[3];
    let class_id = get_be16(&rx[4..6]);
    let entity_id = get_be16(&rx[6..8]);

    let payload: &[u8] = if dev_id == 0x0a {
        if rx.len() < 40 {
            ctx.parse_errors += 1;
            return Err(-EBADMSG);
        }
        &rx[8..40]
    } else if dev_id == 0x0b {
        let clen = get_be16(&rx[8..10]) as usize;
        if rx.len() < 10 + clen {
            ctx.parse_errors += 1;
            return Err(-EBADMSG);
        }
        &rx[10..10 + clen]
    } else {
        ctx.parse_errors += 1;
        return Err(-EBADMSG);
    };

    if ak || !ar {
        return Ok(0);
    }

    if class_id == 332 && !ctx.cfg.enh_sec_enable {
        return Ok(resp_result_only(
            ctx,
            tci,
            action,
            dev_id,
            class_id,
            entity_id,
            OMCI_RES_UNKNOWN_ME,
            tx,
        ));
    }

    match action {
        OMCI_ACT_MIB_RESET => {
            mib_reset(ctx);
            mark_datapath_dirty(ctx);
            ctx.log_event("omci", "MIB Reset completed");
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_MIB_UPLOAD => {
            build_mib_upload_snapshot(ctx);
            let body = (ctx.upload_recs.len() as u16).to_be_bytes();
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: OMCI_RES_SUCCESS,
            };
            Ok(format_omci_resp(
                tci, action, dev_id, class_id, entity_id, &body, tx,
            ))
        }

        OMCI_ACT_MIB_UPLOAD_NEXT => {
            if payload.len() < 2 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let seq = get_be16(&payload[0..2]) as usize;
            let mut body = [0u8; 32];
            if let Some(r) = ctx.upload_recs.get(seq).copied() {
                if seq + 1 >= ctx.upload_recs.len() {
                    ctx.upload_recs.clear();
                    ctx.upload_recs.shrink_to_fit();
                }
                let vlen = r.val_len as usize;
                put_be16(&mut body[0..2], r.class_id);
                put_be16(&mut body[2..4], r.entity_id);
                put_be16(&mut body[4..6], r.mask);
                body[6..6 + vlen].copy_from_slice(&r.vals[..vlen]);
                ctx.last_tx = PondLastTx {
                    valid: true,
                    tci,
                    class_id,
                    entity_id,
                    action,
                    result: OMCI_RES_SUCCESS,
                };
                let blen = if dev_id == 0x0b { 6 + vlen } else { 32 };
                Ok(format_omci_resp(
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    &body[..blen],
                    tx,
                ))
            } else {
                if !ctx.upload_recs.is_empty() {
                    ctx.upload_recs.clear();
                    ctx.upload_recs.shrink_to_fit();
                }
                let blen = if dev_id == 0x0b { 6 } else { 32 };
                Ok(format_omci_resp(
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    &body[..blen],
                    tx,
                ))
            }
        }

        OMCI_ACT_GET_ALL_ALARMS => {
            build_alarm_snapshot(ctx);
            let body = (ctx.alarm_recs.len() as u16).to_be_bytes();
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: OMCI_RES_SUCCESS,
            };
            Ok(format_omci_resp(
                tci, action, dev_id, class_id, entity_id, &body, tx,
            ))
        }

        OMCI_ACT_GET_ALL_ALARMS_NEXT => {
            let seq = if payload.len() >= 2 {
                get_be16(&payload[0..2]) as usize
            } else {
                0
            };
            let mut body = [0u8; 32];
            if let Some(ar) = ctx.alarm_recs.get(seq).copied() {
                put_be16(&mut body[0..2], ar.class_id);
                put_be16(&mut body[2..4], ar.entity_id);
                body[4..32].copy_from_slice(&ar.bitmap);
                ctx.last_tx = PondLastTx {
                    valid: true,
                    tci,
                    class_id,
                    entity_id,
                    action,
                    result: OMCI_RES_SUCCESS,
                };
                Ok(format_omci_resp(
                    tci, action, dev_id, class_id, entity_id, &body, tx,
                ))
            } else {
                let blen = if dev_id == 0x0b { 5 } else { 32 };
                Ok(format_omci_resp(
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    &body[..blen],
                    tx,
                ))
            }
        }

        OMCI_ACT_CREATE => {
            let Some(spec) = find_me_spec(class_id) else {
                log_omci_dedup(
                    ctx,
                    OMCI_ACT_CREATE,
                    class_id,
                    entity_id,
                    OMCI_RES_SUCCESS,
                    format!(
                        "Unknown ME Create class={class_id} eid=0x{entity_id:04x} tci=0x{tci:04x}"
                    ),
                );
                mib_inc_sync(ctx);
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_SUCCESS,
                    tx,
                ));
            };

            let me_idx = if let Some(existing) = mib_find_idx(ctx, class_id, entity_id) {
                existing
            } else {
                match mib_instantiate(ctx, spec, entity_id, true) {
                    Some(i) => i,
                    None => {
                        return Ok(resp_result_only(
                            ctx,
                            tci,
                            action,
                            dev_id,
                            class_id,
                            entity_id,
                            OMCI_RES_PROC_ERROR,
                            tx,
                        ));
                    }
                }
            };

            for aspec in spec.attrs {
                if aspec.create == CreateSrc::None || aspec.is_table {
                    continue;
                }
                let off = aspec.create_offset as usize;
                let len = aspec.length as usize;
                if off + len <= payload.len() {
                    ctx.mibs[me_idx].attrs[aspec.index as usize].val[..len]
                        .copy_from_slice(&payload[off..off + len]);
                }
            }

            let local_mac = ctx.local_mac;
            if class_id == 45 {
                let br_idx = mib_find_idx(ctx, 46, entity_id)
                    .or_else(|| mib_instantiate(ctx, find_me_spec(46).unwrap(), entity_id, true));
                if let Some(bi) = br_idx {
                    ctx.mibs[bi].attrs[1].val[..6].copy_from_slice(&local_mac);
                }
            } else if class_id == 47 {
                ctx.mibs[me_idx].attrs[10].val[..6].copy_from_slice(&local_mac);
            }

            mib_inc_sync(ctx);
            if is_datapath_me(class_id) {
                mark_datapath_dirty(ctx);
            }
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_DELETE => {
            if let Some(idx) = mib_find_idx(ctx, class_id, entity_id) {
                if ctx.mibs[idx].olt_created {
                    for ai in 1..=ZTE_MAX_ATTRS {
                        let tidx = ctx.mibs[idx].attrs[ai].tbl_idx;
                        if tidx >= 0 && (tidx as usize) < ctx.tables.len() {
                            ctx.tables[tidx as usize].used = false;
                            ctx.tables[tidx as usize].rows.clear();
                        }
                    }
                    ctx.mibs[idx] = OmciMe::default();
                }
            }
            if class_id == 45 {
                if let Some(bi) = mib_find_idx(ctx, 46, entity_id) {
                    if ctx.mibs[bi].olt_created {
                        ctx.mibs[bi] = OmciMe::default();
                    }
                }
            }
            mib_inc_sync(ctx);
            if is_datapath_me(class_id) {
                mark_datapath_dirty(ctx);
            }
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_SET => {
            if payload.len() < 2 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let mask = get_be16(&payload[0..2]);
            let content = &payload[2..];

            let me_idx = if let Some(i) = mib_find_aliased_idx(ctx, class_id, entity_id) {
                i
            } else if let Some(spec) = find_me_spec(class_id) {
                match mib_instantiate(ctx, spec, entity_id, true) {
                    Some(i) => i,
                    None => {
                        return Ok(resp_result_only(
                            ctx,
                            tci,
                            action,
                            dev_id,
                            class_id,
                            entity_id,
                            OMCI_RES_UNKNOWN_INST,
                            tx,
                        ));
                    }
                }
            } else {
                log_omci_dedup(
                    ctx,
                    OMCI_ACT_SET,
                    class_id,
                    entity_id,
                    OMCI_RES_SUCCESS,
                    format!(
                        "Unknown ME Set class={class_id} eid=0x{entity_id:04x} mask=0x{mask:04x} tci=0x{tci:04x}"
                    ),
                );
                mib_inc_sync(ctx);
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_SUCCESS,
                    tx,
                ));
            };

            /* Pass 1: validate attribute bounds */
            let mut off = 0usize;
            for idx in 1u8..=(ZTE_MAX_ATTRS as u8) {
                if (mask & attr_bit(idx)) == 0 {
                    continue;
                }
                let a = ctx.mibs[me_idx].attrs[idx as usize];
                let alen = a.len as usize;
                if !a.present || off + alen > content.len() {
                    return Ok(resp_result_only(
                        ctx,
                        tci,
                        action,
                        dev_id,
                        class_id,
                        entity_id,
                        OMCI_RES_PARAM_ERROR,
                        tx,
                    ));
                }
                if class_id == 332 && (idx == 3 || idx == 8) && content[off] > 1 {
                    return Ok(resp_result_only(
                        ctx,
                        tci,
                        action,
                        dev_id,
                        class_id,
                        entity_id,
                        OMCI_RES_PARAM_ERROR,
                        tx,
                    ));
                }
                off += alen;
            }

            /* Pass 2: commit mutations */
            let mut run_esc_s1 = false;
            let mut run_esc_s2 = false;
            off = 0;
            for idx in 1u8..=(ZTE_MAX_ATTRS as u8) {
                if (mask & attr_bit(idx)) == 0 {
                    continue;
                }
                let a = ctx.mibs[me_idx].attrs[idx as usize];
                let alen = a.len as usize;
                let v = &content[off..off + alen];
                off += alen;

                if a.is_table || (class_id == 332 && matches!(idx, 2 | 7 | 11)) {
                    if !apply_table_row_write(ctx, me_idx, idx, v) {
                        return Ok(resp_result_only(
                            ctx,
                            tci,
                            action,
                            dev_id,
                            class_id,
                            entity_id,
                            OMCI_RES_PROC_ERROR,
                            tx,
                        ));
                    }
                } else {
                    ctx.mibs[me_idx].attrs[idx as usize].val[..alen].copy_from_slice(v);
                    if class_id == 332 && idx == 3 && v[0] == 1 {
                        run_esc_s1 = true;
                    }
                    if class_id == 332 && idx == 8 && v[0] == 1 {
                        run_esc_s2 = true;
                    }
                    if class_id == 131 {
                        match idx {
                            1 => ctx.olt_vendor_id = copy_trimmed_ascii(&v[..4.min(alen)]),
                            2 => ctx.olt_equipment_id = copy_trimmed_ascii(&v[..20.min(alen)]),
                            3 => ctx.olt_version = copy_trimmed_ascii(&v[..14.min(alen)]),
                            _ => {}
                        }
                    }
                    if (class_id == 256 && idx == 12)
                        || (matches!(class_id, 65530 | 240 | 65305) && idx == 4)
                    {
                        ctx.auth_status = v[0] as i32;
                        ctx.auth_status_dirty = true;
                        ctx.log_event(
                            "auth",
                            format!(
                                "OLT set auth status={} ({}) via ME {}",
                                v[0],
                                auth_meaning_str(v[0] as i32),
                                class_id
                            ),
                        );
                    }
                }
            }

            if run_esc_s1 && !me332::run_step1(ctx, me_idx) {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PROC_ERROR,
                    tx,
                ));
            }
            if run_esc_s2 && !me332::run_step2(ctx, me_idx) {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PROC_ERROR,
                    tx,
                ));
            }

            mib_inc_sync(ctx);
            if is_datapath_me(class_id) {
                mark_datapath_dirty(ctx);
            }
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_SET_TABLE => {
            let Some(me_idx) = mib_find_aliased_idx(ctx, class_id, entity_id) else {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_UNKNOWN_INST,
                    tx,
                ));
            };
            if payload.len() < 2 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_UNKNOWN_INST,
                    tx,
                ));
            }
            let mask = get_be16(&payload[0..2]);
            let mut bits = 0u32;
            let mut target_idx = 0u8;
            for idx in 1u8..=(ZTE_MAX_ATTRS as u8) {
                if (mask & attr_bit(idx)) != 0 {
                    bits += 1;
                    target_idx = idx;
                }
            }
            if bits != 1 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let a = ctx.mibs[me_idx].attrs[target_idx as usize];
            let alen = a.len as usize;
            let rem = payload.len() - 2;
            if !a.present || !a.is_table || alen == 0 || alen > ZTE_MAX_ROW_LEN || rem == 0 || (rem % alen) != 0 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let mut off = 2usize;
            while off < payload.len() {
                if !apply_table_row_write(ctx, me_idx, target_idx, &payload[off..off + alen]) {
                    return Ok(resp_result_only(
                        ctx,
                        tci,
                        action,
                        dev_id,
                        class_id,
                        entity_id,
                        OMCI_RES_PROC_ERROR,
                        tx,
                    ));
                }
                off += alen;
            }

            mib_inc_sync(ctx);
            if is_datapath_me(class_id) {
                mark_datapath_dirty(ctx);
            }
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_GET | OMCI_ACT_GET_CURRENT_DATA => {
            if payload.len() < 2 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let Some(me_idx) = mib_find_aliased_idx(ctx, class_id, entity_id) else {
                let rcode = if find_me_spec(class_id).is_some() {
                    OMCI_RES_UNKNOWN_INST
                } else {
                    OMCI_RES_UNKNOWN_ME
                };
                log_omci_dedup(
                    ctx,
                    OMCI_ACT_GET,
                    class_id,
                    entity_id,
                    rcode,
                    format!(
                        "Get miss class={class_id} eid=0x{entity_id:04x} tci=0x{tci:04x} res={rcode}"
                    ),
                );
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    rcode,
                    tx,
                ));
            };

            if ctx.mibs[me_idx].class_id == 257 {
                let uptime_10ms = (monotonic_ms() / 10) as u32;
                set_u32(&mut ctx.mibs[me_idx], 10, uptime_10ms);
            }

            let req_mask = get_be16(&payload[0..2]);
            if ctx.mibs[me_idx].class_id == 263
                && (req_mask & (attr_bit(13) | attr_bit(14))) != 0
            {
                let _ = anig_read_and_encode_ddm(ctx, Some(me_idx), None);
            }

            let max_vals = if dev_id == 0x0b {
                ZTE_PON_OMCI_MAX_PDU - 20
            } else {
                25
            };
            let mut body = vec![0u8; if dev_id == 0x0b { ZTE_PON_OMCI_MAX_PDU } else { 32 }];
            let mut ret_mask = 0u16;
            let mut unexec_mask = 0u16;
            let mut opt_mask = 0u16;
            let mut vlen = 0usize;

            for idx in 1u8..=(ZTE_MAX_ATTRS as u8) {
                let bit = attr_bit(idx);
                if (req_mask & bit) == 0 {
                    continue;
                }
                let a = ctx.mibs[me_idx].attrs[idx as usize];
                if !a.present {
                    opt_mask |= bit;
                    continue;
                }
                if a.is_table {
                    if vlen + 4 > max_vals {
                        unexec_mask |= bit;
                        continue;
                    }
                    let mut snap = Vec::new();
                    if let Some(t) = get_table(ctx, &ctx.mibs[me_idx], idx) {
                        for row in &t.rows {
                            let dlen = row.data_len as usize;
                            if snap.len() + dlen <= ZTE_MAX_SNAP_BYTES {
                                snap.extend_from_slice(&row.data[..dlen]);
                            }
                        }
                    }
                    let snap_len = snap.len();
                    ctx.has_table_snap = true;
                    ctx.snap_class_id = class_id;
                    ctx.snap_entity_id = entity_id;
                    ctx.snap_mask = bit;
                    ctx.snap_bytes = snap;
                    put_be32(&mut body[3 + vlen..3 + vlen + 4], snap_len as u32);
                    vlen += 4;
                    ret_mask |= bit;
                } else {
                    let alen = a.len as usize;
                    if vlen + alen > max_vals {
                        unexec_mask |= bit;
                        continue;
                    }
                    body[3 + vlen..3 + vlen + alen].copy_from_slice(&a.val[..alen]);
                    vlen += alen;
                    ret_mask |= bit;
                }
            }

            let res = if opt_mask != 0 || unexec_mask != 0 {
                OMCI_RES_ATTR_FAILED
            } else {
                OMCI_RES_SUCCESS
            };
            body[0] = res;
            put_be16(&mut body[1..3], ret_mask);
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: res,
            };

            if dev_id == 0x0b {
                put_be16(&mut body[3 + vlen..5 + vlen], opt_mask);
                put_be16(&mut body[5 + vlen..7 + vlen], unexec_mask);
                Ok(format_omci_resp(
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    &body[..7 + vlen],
                    tx,
                ))
            } else {
                if res == OMCI_RES_ATTR_FAILED {
                    put_be16(&mut body[28..30], opt_mask);
                    put_be16(&mut body[30..32], unexec_mask);
                }
                Ok(format_omci_resp(
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    &body[..32],
                    tx,
                ))
            }
        }

        OMCI_ACT_GET_NEXT => {
            if payload.len() < 4 {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let req_mask = get_be16(&payload[0..2]);
            let seq = get_be16(&payload[2..4]) as usize;
            if !ctx.has_table_snap
                || ctx.snap_class_id != class_id
                || ctx.snap_entity_id != entity_id
                || ctx.snap_mask != req_mask
            {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let chunk_max = if dev_id == 0x0b {
                ZTE_PON_OMCI_MAX_PDU - 16
            } else {
                29
            };
            let off = seq * chunk_max;
            if off >= ctx.snap_bytes.len() && !(seq == 0 && ctx.snap_bytes.is_empty()) {
                return Ok(resp_result_only(
                    ctx,
                    tci,
                    action,
                    dev_id,
                    class_id,
                    entity_id,
                    OMCI_RES_PARAM_ERROR,
                    tx,
                ));
            }
            let rem = ctx.snap_bytes.len().saturating_sub(off);
            let copy_n = rem.min(chunk_max);
            let blen = if dev_id == 0x0b { 3 + copy_n } else { 32 };
            let mut body = vec![0u8; blen];
            body[0] = OMCI_RES_SUCCESS;
            put_be16(&mut body[1..3], req_mask);
            if copy_n > 0 {
                body[3..3 + copy_n].copy_from_slice(&ctx.snap_bytes[off..off + copy_n]);
            }
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: OMCI_RES_SUCCESS,
            };
            Ok(format_omci_resp(
                tci, action, dev_id, class_id, entity_id, &body, tx,
            ))
        }

        OMCI_ACT_TEST => {
            let test_type = payload.first().copied().unwrap_or(0x07);
            let tx_len = resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            );
            if class_id == 263 && test_type == 0x07 {
                let mut tlv = [0u8; 15];
                let anig_idx = mib_find_aliased_idx(ctx, 263, entity_id);
                let live = anig_read_and_encode_ddm(ctx, anig_idx, Some(&mut tlv));
                mib_queue_test_result(ctx, tci, dev_id, class_id, entity_id, &tlv);
                log_anig_result(ctx, tci, live);
            } else if class_id == 256 && test_type == 0x07 {
                mib_queue_test_result(ctx, tci, dev_id, class_id, entity_id, &[0x55]);
            }
            Ok(tx_len)
        }

        OMCI_ACT_SYNC_TIME => {
            let sync_body = [OMCI_RES_SUCCESS, 0x00];
            if class_id == 256 && entity_id == 0 {
                crate::olt_time::olt_time_apply(ctx, class_id, entity_id, payload);
            }
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: OMCI_RES_SUCCESS,
            };
            Ok(format_omci_resp(
                tci, action, dev_id, class_id, entity_id, &sync_body, tx,
            ))
        }

        OMCI_ACT_START_SW_DL => {
            let img_size = if payload.len() >= 4 {
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                0
            };
            let req_win = payload.get(4).copied().unwrap_or(31).min(31);
            ctx.sw_dl_active = true;
            ctx.sw_dl_entity_id = entity_id;
            ctx.sw_dl_size = img_size;
            ctx.sw_dl_window = req_win;
            ctx.log_event(
                "omci",
                format!("StartSwDl eid=0x{entity_id:04x} size={img_size} win={req_win}"),
            );
            ctx.last_tx = PondLastTx {
                valid: true,
                tci,
                class_id,
                entity_id,
                action,
                result: OMCI_RES_SUCCESS,
            };
            Ok(format_omci_resp(
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                &[OMCI_RES_SUCCESS, req_win],
                tx,
            ))
        }

        OMCI_ACT_DL_SECTION => Ok(resp_result_only(
            ctx,
            tci,
            action,
            dev_id,
            class_id,
            entity_id,
            OMCI_RES_SUCCESS,
            tx,
        )),

        OMCI_ACT_END_SW_DL => {
            ctx.sw_dl_active = false;
            if let Some(idx) = mib_find_idx(ctx, 7, entity_id) {
                set_u8(&mut ctx.mibs[idx], 4, 1);
            }
            ctx.log_event("omci", format!("EndSwDl eid=0x{entity_id:04x}"));
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_ACTIVATE_SW => {
            if let Some(idx) = mib_find_idx(ctx, 7, entity_id) {
                set_u8(&mut ctx.mibs[idx], 3, 1);
            }
            if let Some(other) = mib_find_idx(ctx, 7, entity_id ^ 1) {
                set_u8(&mut ctx.mibs[other], 3, 0);
            }
            ctx.log_event("omci", format!("ActivateSw eid=0x{entity_id:04x}"));
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_COMMIT_SW => {
            if let Some(idx) = mib_find_idx(ctx, 7, entity_id) {
                set_u8(&mut ctx.mibs[idx], 2, 1);
            }
            if let Some(other) = mib_find_idx(ctx, 7, entity_id ^ 1) {
                set_u8(&mut ctx.mibs[other], 2, 0);
            }
            ctx.log_event("omci", format!("CommitSw eid=0x{entity_id:04x}"));
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }

        OMCI_ACT_REBOOT => {
            // Huawei OLTs send ONU-G (ME 256, inst 0) Reboot right after O5 when the previous
            // session ended uncleanly. Answer immediately; pond arms the 500ms timer only
            // after the full response PDU is written to /dev/zte-pon.
            let resp_len = resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            );
            if resp_len > 0 && class_id == 256 && entity_id == 0 && ctx.olt_reboot_due_ms == 0 {
                ctx.olt_reboot_pending_tx = true;
            }
            ctx.log_event(
                "omci",
                format!("Reboot ack class={class_id} eid=0x{entity_id:04x} tci=0x{tci:04x}"),
            );
            Ok(resp_len)
        }

        _ => {
            ctx.log_event(
                "omci",
                format!(
                    "Unhandled OMCI action={action} class={class_id} eid=0x{entity_id:04x} tci=0x{tci:04x}"
                ),
            );
            Ok(resp_result_only(
                ctx,
                tci,
                action,
                dev_id,
                class_id,
                entity_id,
                OMCI_RES_SUCCESS,
                tx,
            ))
        }
    }
}

#[cfg(test)]
mod dedup_tests {
    use super::*;

    fn send_baseline(
        ctx: &mut PondCtx,
        tci: u16,
        action: u8,
        class_id: u16,
        entity_id: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pdu = vec![0u8; 48];
        pdu[0..2].copy_from_slice(&tci.to_be_bytes());
        pdu[2] = 0x40 | (action & 0x1f);
        pdu[3] = 0x0a;
        pdu[4..6].copy_from_slice(&class_id.to_be_bytes());
        pdu[6..8].copy_from_slice(&entity_id.to_be_bytes());
        let cp = payload.len().min(32);
        pdu[8..8 + cp].copy_from_slice(&payload[..cp]);
        pdu[43] = 0x28;
        let mut tx = vec![0u8; ZTE_PON_OMCI_MAX_PDU];
        let n = handle_pdu(ctx, &pdu, &mut tx).expect("handle_pdu should succeed");
        tx.truncate(n);
        tx
    }

    fn send_extended(
        ctx: &mut PondCtx,
        tci: u16,
        action: u8,
        class_id: u16,
        entity_id: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pdu = vec![0u8; 10 + payload.len()];
        pdu[0..2].copy_from_slice(&tci.to_be_bytes());
        pdu[2] = 0x40 | (action & 0x1f);
        pdu[3] = 0x0b;
        pdu[4..6].copy_from_slice(&class_id.to_be_bytes());
        pdu[6..8].copy_from_slice(&entity_id.to_be_bytes());
        pdu[8..10].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pdu[10..].copy_from_slice(payload);
        let mut tx = vec![0u8; ZTE_PON_OMCI_MAX_PDU];
        let n = handle_pdu(ctx, &pdu, &mut tx).expect("handle_pdu should succeed");
        tx.truncate(n);
        tx
    }

    fn count_events_containing(ctx: &PondCtx, needle: &str) -> usize {
        ctx.rt
            .events
            .iter()
            .filter(|e| e.detail.contains(needle))
            .count()
    }

    #[test]
    fn anig_result_routes_live_and_fallback_to_distinct_procd_streams() {
        const CHILD: &str = "ZTE_TEST_ANIG_STDIO";
        if std::env::var_os(CHILD).is_some() {
            let mut ctx = PondCtx::new_boxed();
            log_anig_result(&mut ctx, 1, true);
            log_anig_result(&mut ctx, 2, false);
            assert_eq!(count_events_containing(&ctx, "queued TestResult"), 2);
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let info = String::from_utf8(out.stdout).unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(info.contains("ddm=live") && !info.contains("ddm=default"));
        assert!(err.contains("ddm=default") && !err.contains("ddm=live"));
    }

    #[test]
    fn get_miss_and_unknown_me_create_deduplicate_until_mib_reset() {
        let mut ctx = PondCtx::new_boxed();
        ctx.log_to_stderr = false;
        mib_reset(&mut ctx);

        let get_mask = 0x8000u16.to_be_bytes();

        // Repeated Get miss on truly unknown classes 498 / 499 (different TCIs) must log at most ONCE per (class, eid)
        for i in 0u16..10 {
            let r498 = send_baseline(&mut ctx, 0x1000 + i, OMCI_ACT_GET, 498, 0x0001, &get_mask);
            assert_eq!(r498[8], OMCI_RES_UNKNOWN_ME);
            let r499 = send_baseline(&mut ctx, 0x2000 + i, OMCI_ACT_GET, 499, 0x0001, &get_mask);
            assert_eq!(r499[8], OMCI_RES_UNKNOWN_ME);
        }
        assert_eq!(count_events_containing(&ctx, "Get miss class=498 eid=0x0001"), 1);
        assert_eq!(count_events_containing(&ctx, "Get miss class=499 eid=0x0001"), 1);

        // A distinct entity_id on the same class logs once, then suppresses repeats
        for i in 0u16..5 {
            let _ = send_baseline(&mut ctx, 0x3000 + i, OMCI_ACT_GET, 498, 0x0002, &get_mask);
        }
        assert_eq!(count_events_containing(&ctx, "Get miss class=498 eid=0x0002"), 1);

        // Repeated Unknown ME Create & Set also log once per (class, eid)
        for i in 0u16..6 {
            let rc = send_baseline(&mut ctx, 0x4000 + i, OMCI_ACT_CREATE, 65400, 0x0001, &[]);
            assert_eq!(rc[8], OMCI_RES_SUCCESS);
            let rs = send_baseline(&mut ctx, 0x5000 + i, OMCI_ACT_SET, 65400, 0x0001, &get_mask);
            assert_eq!(rs[8], OMCI_RES_SUCCESS);
        }
        assert_eq!(
            count_events_containing(&ctx, "Unknown ME Create class=65400 eid=0x0001"),
            1
        );
        assert_eq!(
            count_events_containing(&ctx, "Unknown ME Set class=65400 eid=0x0001"),
            1
        );

        // MIB Reset clears the dedup set so the next miss logs once again (and suppresses repeats)
        let r_rst = send_baseline(&mut ctx, 0x6000, OMCI_ACT_MIB_RESET, 2, 0, &[]);
        assert_eq!(r_rst[8], OMCI_RES_SUCCESS);

        for i in 0u16..5 {
            let _ = send_baseline(&mut ctx, 0x7000 + i, OMCI_ACT_GET, 498, 0x0001, &get_mask);
            let _ = send_baseline(&mut ctx, 0x7100 + i, OMCI_ACT_GET, 499, 0x0001, &get_mask);
        }
        assert_eq!(count_events_containing(&ctx, "Get miss class=498 eid=0x0001"), 2);
        assert_eq!(count_events_containing(&ctx, "Get miss class=499 eid=0x0001"), 2);
    }

    #[test]
    fn dedup_table_respects_256_entry_cap_and_silences_flood() {
        let mut ctx = PondCtx::new_boxed();
        ctx.log_to_stderr = false;
        mib_reset(&mut ctx);

        let get_mask = 0x8000u16.to_be_bytes();
        let seq_before = ctx.rt.event_seq;
        for eid in 0u16..320 {
            let r = send_baseline(&mut ctx, eid, OMCI_ACT_GET, 498, eid, &get_mask);
            assert_eq!(r[8], OMCI_RES_UNKNOWN_ME);
        }
        let logged = ctx.rt.event_seq.saturating_sub(seq_before);
        // 256 unique misses + 1 cap-reached summary notice = 257 total events (no unbounded flood)
        assert_eq!(logged, (OMCI_LOG_DEDUP_CAP + 1) as u32);
    }

    #[test]
    fn me425_me426_and_me292_create_get_and_delete_succeed() {
        let mut ctx = PondCtx::new_boxed();
        ctx.log_to_stderr = false;
        mib_reset(&mut ctx);

        // ME 425: Ethernet frame extended PM 64-Bit (G.988 §9.3.34)
        let ctrl_block: [u8; 16] = [
            0x00, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let r_c425 = send_baseline(&mut ctx, 0x0101, OMCI_ACT_CREATE, 425, 0x0001, &ctrl_block);
        assert_eq!(r_c425[8], OMCI_RES_SUCCESS);
        let r_g425_ctrl = send_baseline(
            &mut ctx,
            0x0102,
            OMCI_ACT_GET,
            425,
            0x0001,
            &attr_bit(2).to_be_bytes(),
        );
        assert_eq!(r_g425_ctrl[8], OMCI_RES_SUCCESS);
        assert_eq!(&r_g425_ctrl[9..11], &attr_bit(2).to_be_bytes());
        assert_eq!(&r_g425_ctrl[11..27], &ctrl_block);

        // Extended GetCurrentData on all 16 attrs: 1B + 16B + 14*8B = 129B
        let r_g425_all = send_extended(
            &mut ctx,
            0x0103,
            OMCI_ACT_GET_CURRENT_DATA,
            425,
            0x0001,
            &0xffffu16.to_be_bytes(),
        );
        assert_eq!(r_g425_all[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_g425_all[11], r_g425_all[12]]), 0xffff);
        let body_len_425 = u16::from_be_bytes([r_g425_all[8], r_g425_all[9]]) as usize;
        assert_eq!(body_len_425, 7 + 1 + 16 + 14 * 8);

        // ME 426: Threshold data 64-Bit (G.988 §9.12.17: 4 x 8B thresholds)
        let mut thresh_32 = [0u8; 32];
        thresh_32[0..8].copy_from_slice(&1u64.to_be_bytes());
        thresh_32[8..16].copy_from_slice(&2u64.to_be_bytes());
        thresh_32[16..24].copy_from_slice(&3u64.to_be_bytes());
        thresh_32[24..32].copy_from_slice(&4u64.to_be_bytes());
        let r_c426 = send_baseline(&mut ctx, 0x0104, OMCI_ACT_CREATE, 426, 0x0001, &thresh_32);
        assert_eq!(r_c426[8], OMCI_RES_SUCCESS);
        let r_g426 = send_extended(
            &mut ctx,
            0x0105,
            OMCI_ACT_GET,
            426,
            0x0001,
            &0xf000u16.to_be_bytes(),
        );
        assert_eq!(r_g426[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_g426[8], r_g426[9]]) as usize, 7 + 32);
        assert_eq!(&r_g426[13..45], &thresh_32);

        // ME 292: Dot1X PM history data (G.988 §9.3.29)
        let r_c292 = send_baseline(&mut ctx, 0x0106, OMCI_ACT_CREATE, 292, 0x0101, &[0x00, 0x07]);
        assert_eq!(r_c292[8], OMCI_RES_SUCCESS);
        let r_g292 = send_baseline(
            &mut ctx,
            0x0107,
            OMCI_ACT_GET,
            292,
            0x0101,
            &(attr_bit(1) | attr_bit(2)).to_be_bytes(),
        );
        assert_eq!(r_g292[8], OMCI_RES_SUCCESS);
        assert_eq!(&r_g292[11..14], &[0x00, 0x00, 0x07]);

        // Extended GetCurrentData on all 16 attrs: 1B + 2B + 14*4B = 59B
        let r_g292_all = send_extended(
            &mut ctx,
            0x0108,
            OMCI_ACT_GET_CURRENT_DATA,
            292,
            0x0101,
            &0xffffu16.to_be_bytes(),
        );
        assert_eq!(r_g292_all[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_g292_all[11], r_g292_all[12]]), 0xffff);
        assert_eq!(
            u16::from_be_bytes([r_g292_all[8], r_g292_all[9]]) as usize,
            7 + 1 + 2 + 14 * 4
        );

        assert_eq!(count_events_containing(&ctx, "Unknown ME Create"), 0);
        assert_eq!(count_events_containing(&ctx, "Get miss"), 0);

        assert_eq!(
            send_baseline(&mut ctx, 0x0109, OMCI_ACT_DELETE, 425, 0x0001, &[])[8],
            OMCI_RES_SUCCESS
        );
        assert_eq!(
            send_baseline(&mut ctx, 0x010a, OMCI_ACT_DELETE, 426, 0x0001, &[])[8],
            OMCI_RES_SUCCESS
        );
        assert_eq!(
            send_baseline(&mut ctx, 0x010b, OMCI_ACT_DELETE, 292, 0x0101, &[])[8],
            OMCI_RES_SUCCESS
        );
    }

    #[test]
    fn me344_and_me345_xgpon_pmhd_attribute_sizes_match_g988() {
        let mut ctx = PondCtx::new_boxed();
        ctx.log_to_stderr = false;
        mib_reset(&mut ctx);

        // ME 344: Attrs 11-12 are 8B each; Attrs 13-15 are 4B each
        assert_eq!(
            send_baseline(&mut ctx, 0x0201, OMCI_ACT_CREATE, 344, 0x0001, &[0x00, 0x01])[8],
            OMCI_RES_SUCCESS
        );
        for &aidx in &[11u8, 12] {
            let mask = attr_bit(aidx);
            let r = send_extended(&mut ctx, 0x0202, OMCI_ACT_GET, 344, 0x0001, &mask.to_be_bytes());
            assert_eq!(r[10], OMCI_RES_SUCCESS);
            assert_eq!(u16::from_be_bytes([r[11], r[12]]), mask);
            assert_eq!(u16::from_be_bytes([r[8], r[9]]) as usize, 7 + 8);
        }
        let mask_344_13_15 = attr_bit(13) | attr_bit(14) | attr_bit(15);
        let r_344_tail = send_extended(
            &mut ctx,
            0x0203,
            OMCI_ACT_GET,
            344,
            0x0001,
            &mask_344_13_15.to_be_bytes(),
        );
        assert_eq!(r_344_tail[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_344_tail[11], r_344_tail[12]]), mask_344_13_15);
        assert_eq!(u16::from_be_bytes([r_344_tail[8], r_344_tail[9]]) as usize, 7 + 12);

        let mask_344_11_15 = attr_bit(11) | attr_bit(12) | mask_344_13_15;
        let r_344_11_15 = send_extended(
            &mut ctx,
            0x0204,
            OMCI_ACT_GET,
            344,
            0x0001,
            &mask_344_11_15.to_be_bytes(),
        );
        assert_eq!(r_344_11_15[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_344_11_15[8], r_344_11_15[9]]) as usize, 7 + 28);

        // ME 345: Attrs 15-16 are 4B each
        assert_eq!(
            send_baseline(&mut ctx, 0x0205, OMCI_ACT_CREATE, 345, 0x0001, &[0x00, 0x01])[8],
            OMCI_RES_SUCCESS
        );
        let mask_345_15_16 = attr_bit(15) | attr_bit(16);
        let r_345 = send_extended(
            &mut ctx,
            0x0206,
            OMCI_ACT_GET,
            345,
            0x0001,
            &mask_345_15_16.to_be_bytes(),
        );
        assert_eq!(r_345[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_345[11], r_345[12]]), mask_345_15_16);
        assert_eq!(u16::from_be_bytes([r_345[8], r_345[9]]) as usize, 7 + 8);
    }

    #[test]
    fn vendor_me350_me373_direct_get_set_and_me287_mib_upload_filtering() {
        let mut ctx = PondCtx::new_boxed();
        ctx.log_to_stderr = false;
        mib_reset(&mut ctx);

        // Direct GET / SET on ME 350 (inst 0)
        let r_g350 = send_baseline(
            &mut ctx,
            0x0301,
            OMCI_ACT_GET,
            350,
            0,
            &attr_bit(1).to_be_bytes(),
        );
        assert_eq!(r_g350[8], OMCI_RES_SUCCESS);
        assert_eq!(r_g350[11], 0x00);

        let mut set350 = [0u8; 3];
        set350[0..2].copy_from_slice(&attr_bit(1).to_be_bytes());
        set350[2] = 0x01;
        let r_s350 = send_baseline(&mut ctx, 0x0302, OMCI_ACT_SET, 350, 0, &set350);
        assert_eq!(r_s350[8], OMCI_RES_SUCCESS);
        let r_g350_after = send_baseline(
            &mut ctx,
            0x0303,
            OMCI_ACT_GET,
            350,
            0,
            &attr_bit(1).to_be_bytes(),
        );
        assert_eq!(r_g350_after[8], OMCI_RES_SUCCESS);
        assert_eq!(r_g350_after[11], 0x01);

        // Direct GET on ME 373 (inst 0), specifically attr 14 mask 0x0004
        let mask_attr14 = 0x0004u16;
        assert_eq!(attr_bit(14), mask_attr14);
        let r_g373 = send_baseline(
            &mut ctx,
            0x0304,
            OMCI_ACT_GET,
            373,
            0,
            &mask_attr14.to_be_bytes(),
        );
        assert_eq!(r_g373[8], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_g373[9], r_g373[10]]), mask_attr14);
        assert_eq!(&r_g373[11..15], &[0u8; 4]);

        let r_g373_ext = send_extended(
            &mut ctx,
            0x0305,
            OMCI_ACT_GET,
            373,
            0,
            &mask_attr14.to_be_bytes(),
        );
        assert_eq!(r_g373_ext[10], OMCI_RES_SUCCESS);
        assert_eq!(u16::from_be_bytes([r_g373_ext[11], r_g373_ext[12]]), mask_attr14);
        assert_eq!(&r_g373_ext[13..17], &[0u8; 4]);

        // Direct Create/Get on other vendor-range MEs (247, 351) still succeed
        assert_eq!(
            send_baseline(&mut ctx, 0x0306, OMCI_ACT_CREATE, 247, 0x0001, &[0; 4])[8],
            OMCI_RES_SUCCESS
        );
        assert_eq!(
            send_baseline(&mut ctx, 0x0307, OMCI_ACT_CREATE, 351, 0x0001, &[0; 2])[8],
            OMCI_RES_SUCCESS
        );

        // ME 287 Attr 1 (ME type table) must exclude all vendor-range MEs while including standard MEs
        let g287 = send_baseline(
            &mut ctx,
            0x0310,
            OMCI_ACT_GET,
            287,
            0,
            &attr_bit(1).to_be_bytes(),
        );
        assert_eq!(g287[8], OMCI_RES_SUCCESS);
        let tbl_bytes = u32::from_be_bytes([g287[11], g287[12], g287[13], g287[14]]) as usize;
        assert!(tbl_bytes > 0 && tbl_bytes % 2 == 0);
        let mut raw = Vec::with_capacity(tbl_bytes);
        let chunks = tbl_bytes.div_ceil(29);
        for seq in 0..chunks {
            let mut pl = [0u8; 4];
            pl[0..2].copy_from_slice(&attr_bit(1).to_be_bytes());
            pl[2..4].copy_from_slice(&(seq as u16).to_be_bytes());
            let nxt = send_baseline(&mut ctx, 0x0320 + seq as u16, OMCI_ACT_GET_NEXT, 287, 0, &pl);
            assert_eq!(nxt[8], OMCI_RES_SUCCESS);
            let take = (tbl_bytes - raw.len()).min(29);
            raw.extend_from_slice(&nxt[11..11 + take]);
        }
        let advertised: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        for &vendor_cid in &[240u16, 247, 350, 351, 373, 65305, 65529, 65530] {
            assert!(
                !advertised.contains(&vendor_cid),
                "ME 287 Attr 1 must not advertise vendor class {vendor_cid}"
            );
        }
        assert!(advertised.iter().all(|&c| !is_vendor_me_class(c)));
        for &std_cid in &[292u16, 344, 345, 425, 426, 453] {
            assert!(
                advertised.contains(&std_cid),
                "ME 287 Attr 1 should advertise standard class {std_cid}"
            );
        }

        // MIB Upload must not advertise vendor singletons 350 or 373
        let up = send_baseline(&mut ctx, 0x0340, OMCI_ACT_MIB_UPLOAD, 2, 0, &[]);
        let total_cmds = u16::from_be_bytes([up[8], up[9]]);
        for seq in 0..total_cmds {
            let nxt = send_baseline(
                &mut ctx,
                0x0400 + seq,
                OMCI_ACT_MIB_UPLOAD_NEXT,
                2,
                0,
                &seq.to_be_bytes(),
            );
            let cid = u16::from_be_bytes([nxt[8], nxt[9]]);
            assert!(
                !matches!(cid, 350 | 373),
                "MIB Upload must not advertise vendor singleton ME {cid}"
            );
        }
    }
}
