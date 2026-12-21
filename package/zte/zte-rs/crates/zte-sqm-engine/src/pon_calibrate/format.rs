// SPDX-License-Identifier: GPL-2.0-only
//! Pure BOSA calibration format parsers (OEM ASCII LUT, UX3361/UX3360 INI,
//! GN28L95/GN28L96 1028B/1024B binary),
//! SFF-8472 DDM math, IEEE CRC32 verification, and MTD TAGH0201 parser.

use crate::common::crc32_ieee;
use std::fmt;
use zte_sys::uapi_pon::{
    ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_XGPON,
};

pub const DDM_FLOOR_DBM: f64 = -40.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibError {
    InvalidSize(usize),
    BadCrc { expected: u32, actual: u32 },
    MagicNotFound,
    NoData,
    InvalidFormat,
}

impl fmt::Display for CalibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CalibError::InvalidSize(sz) => write!(f, "invalid calibration blob size {sz}"),
            CalibError::BadCrc { expected, actual } => {
                write!(f, "CRC32 mismatch (got 0x{actual:08x}, expected 0x{expected:08x})")
            }
            CalibError::MagicNotFound => write!(f, "TAGH0201 magic not found"),
            CalibError::NoData => write!(f, "no valid calibration or factory data"),
            CalibError::InvalidFormat => write!(f, "invalid format"),
        }
    }
}

/* --- PON Mode Helpers (exact match with uci_cfg.c) --- */

pub fn pon_mode_from_str(s: &str) -> u8 {
    zte_sys::pon::parse_mode(s).unwrap_or(ZTE_PON_MODE_XGPON)
}

#[inline]
pub fn pon_mode_is_epon(mode: u8) -> bool {
    matches!(
        mode,
        ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM | ZTE_PON_MODE_10GEPON_SYM
    )
}

/* --- OEM BOB_CHIP_SELECT / *_MCU_MODE Config Parsers --- */

#[derive(Clone, Debug)]
pub struct CalibCfgMap {
    pub chip_sel: i32, // -1=auto, 0=UX3360, 1=GN28L95, 2=UX3361, 3=GN28L97
    pub gn97_mcu: i32, // -1=unset, 0=EEPROM, 1=host-load
    pub ux61_mcu: i32,
    pub ux60_mcu: i32,
    pub gn95_mcu: i32,
    pub cfg_mnt_idx: i32,
    pub cfg_path: String,
}

impl Default for CalibCfgMap {
    fn default() -> Self {
        Self {
            chip_sel: -1,
            gn97_mcu: -1,
            ux61_mcu: -1,
            ux60_mcu: -1,
            gn95_mcu: -1,
            cfg_mnt_idx: -1,
            cfg_path: String::new(),
        }
    }
}

pub fn parse_c_int_auto(s: &str) -> Option<i32> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let (radix, digits) = if let Some(h) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
    {
        (16, h)
    } else if rest.starts_with('0') && rest.len() > 1 {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    let end = digits
        .bytes()
        .take_while(|&b| match radix {
            16 => b.is_ascii_hexdigit(),
            8 => (b'0'..=b'7').contains(&b),
            _ => b.is_ascii_digit(),
        })
        .count();
    if end == 0 {
        return None;
    }
    let v = i64::from_str_radix(&digits[..end], radix).ok()?;
    Some((if neg { -v } else { v }) as i32)
}

pub fn parse_oem_scalar_int_text(text: &str) -> Option<i32> {
    for line in text.lines() {
        let p = line.trim_start();
        if p.is_empty() || p.starts_with('#') || p.starts_with(';') {
            continue;
        }
        let vp = p
            .find(':')
            .or_else(|| p.find('='))
            .map(|i| p[i + 1..].trim_start())
            .unwrap_or(p);
        if let Some(v) = parse_c_int_auto(vp) {
            return Some(v);
        }
    }
    None
}

pub fn parse_bob_config_text(text: &str, cfg: &mut CalibCfgMap, mnt_idx: i32, path_label: &str) {
    for line in text.lines() {
        let p = line.trim_start();
        if p.is_empty() || p.starts_with('#') || p.starts_with(';') {
            continue;
        }
        let Some(sep) = p.find('=').or_else(|| p.find(':')) else {
            continue;
        };
        let key = p[..sep].trim();
        let val_s = p[sep + 1..].trim_start();
        let Some(val) = parse_c_int_auto(val_s) else {
            continue;
        };

        if key.eq_ignore_ascii_case("BOB_CHIP_SELECT") && cfg.chip_sel < 0 {
            cfg.chip_sel = val;
        } else if key.eq_ignore_ascii_case("GN28L97_MCU_MODE") && cfg.gn97_mcu < 0 {
            cfg.gn97_mcu = val;
            if cfg.cfg_mnt_idx < 0 {
                cfg.cfg_mnt_idx = mnt_idx;
                cfg.cfg_path = path_label.to_string();
            }
        } else if key.eq_ignore_ascii_case("UX3361_MCU_MODE") && cfg.ux61_mcu < 0 {
            cfg.ux61_mcu = val;
            if cfg.cfg_mnt_idx < 0 {
                cfg.cfg_mnt_idx = mnt_idx;
                cfg.cfg_path = path_label.to_string();
            }
        } else if key.eq_ignore_ascii_case("UX3360_MCU_MODE") && cfg.ux60_mcu < 0 {
            cfg.ux60_mcu = val;
            if cfg.cfg_mnt_idx < 0 {
                cfg.cfg_mnt_idx = mnt_idx;
                cfg.cfg_path = path_label.to_string();
            }
        } else if (key.eq_ignore_ascii_case("GN28L95_MCU_MODE")
            || key.eq_ignore_ascii_case("GN25L95_MCU_MODE"))
            && cfg.gn95_mcu < 0
        {
            cfg.gn95_mcu = val;
            if cfg.cfg_mnt_idx < 0 {
                cfg.cfg_mnt_idx = mnt_idx;
                cfg.cfg_path = path_label.to_string();
            }
        }
    }
}

/* --- Hex Token, OEM ASCII LUT & UX INI Parsers --- */

pub fn parse_hex_token_byte(raw: &str) -> Option<u8> {
    let mut s = raw.trim_start();
    if let Some(rest) = s.strip_prefix('"').or_else(|| s.strip_prefix('\'')) {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }
    let hex_len = s.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if hex_len == 0 {
        return None;
    }
    let val = u32::from_str_radix(&s[..hex_len], 16).ok()?;
    if val > 0xff {
        return None;
    }
    let mut rem = s[hex_len..].trim_start();
    if let Some(rest) = rem.strip_prefix('"').or_else(|| rem.strip_prefix('\'')) {
        rem = rest;
    }
    let rem = rem.trim_start();
    if !rem.is_empty() && !rem.starts_with([',', ';', '#']) {
        return None;
    }
    Some(val as u8)
}

pub fn bytes_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

/// Parse OEM GN28L97 / GN28L95 ASCII LUT table text into `([u8; 256], [bool; 256])`.
pub fn parse_ascii_reg_table(
    text: &str,
    start_reg: u8,
    end_reg: u8,
    is_gn97_tbl81: bool,
) -> ([u8; 256], [bool; 256]) {
    let mut vals = [0u8; 256];
    let mut present = [false; 256];
    let mut seq_idx = 0u32;
    let max_len = (end_reg as u32) - (start_reg as u32) + 1;

    for line in text.lines() {
        let p = line.trim_start();
        if p.is_empty() || p.starts_with(['#', ';', '/', '[']) {
            continue;
        }
        let mut toks = p
            .split(|c: char| matches!(c, ' ' | '\t' | ':' | '=' | '\r' | '\n'))
            .filter(|t| !t.is_empty());
        let Some(t1) = toks.next() else { continue };
        let t2 = toks.next();

        let (reg_u, val) = if let Some(second) = t2 {
            let Some(v) = parse_hex_token_byte(second) else {
                continue;
            };
            let r = if is_gn97_tbl81 {
                if t1.eq_ignore_ascii_case("SAFE_MODE_STARTUP") {
                    start_reg as u32 + 8
                } else if t1.eq_ignore_ascii_case("EEPROM_CTRL_1") {
                    start_reg as u32 + 13
                } else {
                    let mapped = if seq_idx < 8 {
                        seq_idx
                    } else if seq_idx < 12 {
                        seq_idx + 1
                    } else {
                        seq_idx + 2
                    };
                    seq_idx += 1;
                    start_reg as u32 + mapped
                }
            } else {
                if seq_idx >= max_len {
                    continue;
                }
                let r = start_reg as u32 + seq_idx;
                seq_idx += 1;
                r
            };
            (r, v)
        } else if let Some(v) = parse_hex_token_byte(t1) {
            if seq_idx >= max_len {
                continue;
            }
            let r = start_reg as u32 + seq_idx;
            seq_idx += 1;
            (r, v)
        } else {
            continue;
        };

        if reg_u >= start_reg as u32 && reg_u <= end_reg as u32 {
            vals[reg_u as usize] = val;
            present[reg_u as usize] = true;
        }
    }

    (vals, present)
}

/// Parse OEM UX3361.ini / UX3360.ini section into `[start_reg..=end_reg]`.
pub fn parse_ini_section_bytes(
    text: &str,
    sec_name: &str,
    start_reg: u8,
    end_reg: u8,
) -> ([u8; 256], [bool; 256]) {
    let mut vals = [0u8; 256];
    let mut present = [false; 256];
    let want_hdr = format!("[{sec_name}]");
    let mut in_sec = false;
    let mut seq_idx = 0u32;
    let max_len = (end_reg as u32) - (start_reg as u32) + 1;

    for raw_line in text.lines() {
        let p = raw_line.trim();
        if p.is_empty() || p.starts_with([';', '#']) {
            continue;
        }
        if p.starts_with('[') {
            in_sec = p.eq_ignore_ascii_case(&want_hdr);
            continue;
        }
        if !in_sec {
            continue;
        }

        let mut reg_u = 256u32;
        let val;
        if let Some((lhs, rhs)) = p.split_once('=') {
            let key = lhs.trim_end();
            let Some(v) = parse_hex_token_byte(rhs.trim_start()) else {
                continue;
            };
            val = v;
            let mut dec_ok = false;
            if let Some(us_idx) = key.rfind('_') {
                let tail = &key[us_idx + 1..];
                if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(dec) = tail.parse::<u32>() {
                        if dec <= 255 {
                            dec_ok = true;
                            if dec >= start_reg as u32 && dec <= end_reg as u32 {
                                reg_u = dec;
                            } else if start_reg > 0 && dec < max_len {
                                reg_u = start_reg as u32 + dec;
                            }
                        }
                    }
                }
            }
            if !dec_ok {
                if (key.starts_with("0x") || key.starts_with("0X"))
                    && parse_hex_token_byte(key).is_some()
                {
                    let hex_reg = parse_hex_token_byte(key).unwrap() as u32;
                    if hex_reg >= start_reg as u32 && hex_reg <= end_reg as u32 {
                        reg_u = hex_reg;
                    } else if start_reg > 0 && hex_reg < max_len {
                        reg_u = start_reg as u32 + hex_reg;
                    }
                } else if seq_idx < max_len {
                    reg_u = start_reg as u32 + seq_idx;
                    seq_idx += 1;
                }
            }
        } else if let Some(v) = parse_hex_token_byte(p) {
            val = v;
            if seq_idx < max_len {
                reg_u = start_reg as u32 + seq_idx;
                seq_idx += 1;
            }
        } else {
            continue;
        }

        if reg_u >= start_reg as u32 && reg_u <= end_reg as u32 {
            vals[reg_u as usize] = val;
            present[reg_u as usize] = true;
        }
    }

    (vals, present)
}

/* --- GN28L95 / GN28L96 Binary 1028B/1024B Masks & Validation --- */

pub const GN28L95_A2_LOWER_MASK: [u8; 128] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x6b,
    0xff, 0xc0, 0xf0, 0xff, 0xff, 0xc0, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub const GN28L95_TABLE2_MASK: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xc0,
    0xff, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff,
    0xff, 0xff, 0x0f, 0xff, 0xff, 0xff, 0xff, 0x7f,
    0xff, 0xff, 0xff, 0xff, 0x80, 0xff, 0x0f, 0x0f,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0x00, 0x8d, 0xff, 0xff, 0xff, 0xff, 0xe7,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
];

#[inline]
pub fn gn28l96_lower_writable(reg: u8) -> bool {
    if reg >= 0x80 {
        return false;
    }
    if (0x5c..=0x5e).contains(&reg)
        || (0x60..=0x6d).contains(&reg)
        || reg == 0x72
        || reg == 0x77
        || reg >= 0x7b
    {
        return false;
    }
    true
}

#[inline]
pub fn gn28l96_upper_writable(reg: u8) -> bool {
    reg >= 0x80 && !matches!(reg, 0xfa | 0xfb | 0xfe | 0xff)
}

#[inline]
pub fn gn28l96_page81_writable(reg: u8) -> bool {
    if reg < 0x84 {
        return false;
    }
    if reg == 0x88
        || (0x95..=0x97).contains(&reg)
        || reg == 0xb8
        || matches!(reg, 0xf6 | 0xf7 | 0xfa | 0xfb | 0xfe | 0xff)
    {
        return false;
    }
    true
}

pub fn gn28l96_count_a2_writes() -> u32 {
    let mut n = 128u32 + 96 + 64 + 64 + 32 + 128 + 1;
    for r in 0x00u8..=0x7f {
        if gn28l96_lower_writable(r) {
            n += 1;
        }
    }
    for r in 0x80u8..=0xff {
        if gn28l96_page81_writable(r) {
            n += 1;
        }
        if gn28l96_upper_writable(r) {
            n += 1;
        }
    }
    n
}

pub fn gn28l95_count_a2_writes() -> u32 {
    let mut n = 128u32 + 128 + 128 + 64 + 64 + 6 + 32;
    for i in 0..128 {
        if GN28L95_A2_LOWER_MASK[i] != 0 {
            n += 1;
        }
        if GN28L95_TABLE2_MASK[i] != 0 {
            n += 1;
        }
    }
    n
}

pub fn is_gn28l95_blob(blob_path: &str, blob: &[u8]) -> bool {
    let base = blob_path.rsplit('/').next().unwrap_or(blob_path);
    let lower = base.to_ascii_lowercase();
    if lower.contains("gn28l95") || lower.contains("gn25l95") {
        return true;
    }
    blob.len() >= 0x2f
        && (&blob[0x28..0x2f] == b"GN28L95" || &blob[0x28..0x2f] == b"GN25L95")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bosa1kValidation {
    pub has_crc_trailer: bool,
    pub crc32: u32,
    pub is_gn28l95: bool,
}

/// Validate a 1028-byte (with IEEE CRC32 LE trailer) or 1024-byte GN28L95/GN28L96 blob.
pub fn validate_bosa_1k_blob(blob_path: &str, data: &[u8]) -> Result<Bosa1kValidation, CalibError> {
    if data.len() != 1028 && data.len() != 1024 {
        return Err(CalibError::InvalidSize(data.len()));
    }
    let actual_crc = crc32_ieee(&data[..1024]);
    let has_crc_trailer = data.len() == 1028;
    if has_crc_trailer {
        let expected_crc = u32::from_le_bytes([data[1024], data[1025], data[1026], data[1027]]);
        if actual_crc != expected_crc {
            return Err(CalibError::BadCrc {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
    }
    if !has_crc_trailer && !is_gn28l95_blob(blob_path, data) {
        return Err(CalibError::InvalidSize(data.len()));
    }
    Ok(Bosa1kValidation {
        has_crc_trailer,
        crc32: actual_crc,
        is_gn28l95: is_gn28l95_blob(blob_path, data),
    })
}

/// Validate at discovery and immediately before programming: the source can change
/// after discovery, and a bad primary copy must not mask a valid same-mode backup.
pub(crate) fn validate_bin_for_mode(
    path: &str,
    data: &[u8],
    mode: u8,
    n6: bool,
) -> Result<Bosa1kValidation, CalibError> {
    let val = validate_bosa_1k_blob(path, data)?;
    if !zte_sys::pon::binary_profile_matches(path, data, mode, n6, val.is_gn28l95) {
        return Err(CalibError::InvalidFormat);
    }
    Ok(val)
}

/* --- Optical DDM Decoding Math (SFF-8472) --- */

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DdmReading {
    pub temp_c: f64,
    pub vcc_v: f64,
    pub tx_bias_ma: f64,
    pub tx_power_dbm: f64,
    pub rx_power_dbm: f64,
}

#[inline]
pub fn mw_to_dbm(mw: f64) -> f64 {
    if mw <= 0.0001 {
        DDM_FLOOR_DBM
    } else {
        10.0 * mw.log10()
    }
}

/// Decode standard SFF-8472 / Semtech GN28L95/GN28L96/GN28L97 10-byte DDM (`0x51:0x60..0x69`).
pub fn decode_sff8472_ddm(a2_60: &[u8; 10]) -> Option<DdmReading> {
    if bytes_all_zero(a2_60) {
        return None;
    }
    let temp_raw = i16::from_be_bytes([a2_60[0], a2_60[1]]);
    let vcc_raw = u16::from_be_bytes([a2_60[2], a2_60[3]]);
    let bias_raw = u16::from_be_bytes([a2_60[4], a2_60[5]]);
    let tx_raw = u16::from_be_bytes([a2_60[6], a2_60[7]]);
    let rx_raw = u16::from_be_bytes([a2_60[8], a2_60[9]]);
    Some(DdmReading {
        temp_c: temp_raw as f64 / 256.0,
        vcc_v: vcc_raw as f64 * 0.0001,
        tx_bias_ma: bias_raw as f64 * 0.002,
        tx_power_dbm: mw_to_dbm(tx_raw as f64 * 0.0001),
        rx_power_dbm: mw_to_dbm(rx_raw as f64 * 0.0001),
    })
}

/* --- MTD Parameter Tag (TAGH0201) Binary Parser --- */

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactoryInfo {
    pub param_part: String,
    pub model: String,
    pub hw_ver: String,
    pub sn: String,
    pub vendor_id: String,
    pub vssn: String,
    pub regid: String,
    pub loid: String,
    pub loid_passwd: String,
    pub mac: String,
    pub valid: bool,
}

fn tagh_valid_hdr(b: &[u8], pos: usize) -> bool {
    if pos + 6 > b.len() {
        return false;
    }
    let t = u16::from_le_bytes([b[pos], b[pos + 1]]);
    let l = u16::from_le_bytes([b[pos + 2], b[pos + 3]]);
    let m = u16::from_le_bytes([b[pos + 4], b[pos + 5]]);
    t > 0 && t < 65_535 && l > 0 && l <= 256 && l == m && pos + 6 + (l as usize) <= b.len()
}

fn tagh_copy_ascii(src: &[u8], max_len: usize, allow_space: bool) -> String {
    let mut out = String::new();
    for &c in src {
        if c == 0 || out.len() >= max_len {
            break;
        }
        let ok = if allow_space {
            (32..=126).contains(&c)
        } else {
            (33..=126).contains(&c)
        };
        if ok {
            out.push(c as char);
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub use zte_sys::pon::valid_sn12 as is_valid_gpon_sn12;

/// Parse ZTE MTD `parameter tags` binary blob (`TAGH0201` TLV stream) with exact `uci_cfg.c` parity.
pub fn parse_paramtag_buf(buf: &[u8]) -> Result<FactoryInfo, CalibError> {
    const MAGIC: &[u8; 8] = b"TAGH0201";
    if buf.len() < 26 {
        return Err(CalibError::InvalidSize(buf.len()));
    }
    let mut start_pos: Option<usize> = None;
    for i in 0..=buf.len() - 20 {
        if &buf[i..i + 8] == MAGIC {
            start_pos = Some(i + 20);
        }
    }
    let mut cur = start_pos.ok_or(CalibError::MagicNotFound)?;
    let mut out = FactoryInfo::default();
    let mut gpon_pw = String::new();

    while cur + 6 <= buf.len() {
        if !tagh_valid_hdr(buf, cur) {
            if tagh_valid_hdr(buf, cur + 1) {
                cur += 1;
            } else if tagh_valid_hdr(buf, cur + 2) {
                cur += 2;
            } else if tagh_valid_hdr(buf, cur + 3) {
                cur += 3;
            } else {
                break;
            }
        }
        let tag = u16::from_le_bytes([buf[cur], buf[cur + 1]]);
        let vlen = u16::from_le_bytes([buf[cur + 2], buf[cur + 3]]) as usize;
        let val = &buf[cur + 6..cur + 6 + vlen];

        match tag {
            256 => {
                if vlen >= 6
                    && (val[0] & 0x01) == 0
                    && (val[0] | val[1] | val[2] | val[3] | val[4] | val[5]) != 0
                {
                    out.mac = format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        val[0], val[1], val[2], val[3], val[4], val[5]
                    );
                }
            }
            512 => out.sn = zte_sys::pon::identity_tag(val),
            515 | 32_775 => out.hw_ver = tagh_copy_ascii(val, 31, true),
            516 | 32_774 => out.model = tagh_copy_ascii(val, 63, true),
            2176 => out.vendor_id = zte_sys::pon::identity_tag(val),
            2177 => out.vssn = zte_sys::pon::identity_tag(val),
            2179 => out.regid = tagh_copy_ascii(val, 79, false),
            2180 => gpon_pw = tagh_copy_ascii(val, 23, false),
            2181 => out.loid = tagh_copy_ascii(val, 31, false),
            2182 => out.loid_passwd = tagh_copy_ascii(val, 23, false),
            _ => {}
        }
        cur += 6 + vlen;
    }

    out.sn = zte_sys::pon::factory_sn(&out.sn, &out.vendor_id, &out.vssn).unwrap_or_default();

    if out.sn.is_empty() && out.mac.is_empty() {
        return Err(CalibError::NoData);
    }

    if is_valid_gpon_sn12(&out.sn)
        && (out.vendor_id.is_empty()
            || !out.sn[..4].eq_ignore_ascii_case(&out.vendor_id))
    {
        out.vendor_id = out.sn[..4].to_string();
        out.vssn = out.sn[4..12].to_string();
    }

    if !out.loid.is_empty() && out.loid_passwd.is_empty() && !gpon_pw.is_empty() {
        out.loid_passwd = gpon_pw;
    }

    out.valid = true;
    Ok(out)
}

/// Parse `/proc/mtd` content to find `("/dev/mtdX", "mtdX")` for `part_name`.
pub fn find_mtd_in_proc_text(proc_mtd: &str, part_name: &str) -> Option<(String, String)> {
    for line in proc_mtd.lines() {
        if !line.starts_with("mtd") {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let rest = &line[colon + 1..];
        let Some(q1) = rest.find('"') else { continue };
        let after_q1 = &rest[q1 + 1..];
        let Some(q2) = after_q1.find('"') else { continue };
        if &after_q1[..q2] == part_name {
            let idx = &line[..colon];
            return Some((format!("/dev/{idx}"), idx.to_string()));
        }
    }
    None
}
