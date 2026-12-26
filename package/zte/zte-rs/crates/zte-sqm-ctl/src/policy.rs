// SPDX-License-Identifier: GPL-2.0-only
//! Pure SQM policy compiler: UCI MAC policies, app limits, host limits,
//! kernel command buffer builders, nftables `inet zte_sqm` table generator,
//! deterministic MAC-guard state signature, and autorate args builder.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use zte_sqm_engine::qos_v6::ZteNpuQosOpReqV6;
use zte_sys::uapi_npu::{ZTE_NPU_SQM_MAX_MPOL_BATCH, ZTE_NPU_SQM_RULE_APPS_MAX};

use crate::oaf::ZoafDb;
use crate::parse::{
    crc32_ieee, format_dscp, format_mac_str, format_port_spec, parse_hhmm_minutes, parse_mac_str,
    parse_weekdays_mask, time_window_is_active, truncate_utf8, valid_ifname, valid_ip_or_cidr,
    valid_ip_or_cidr_ex, valid_nft_addr_expr, valid_port_spec, ArpEntry, LeaseEntry, AF_INET6_U8,
    AF_INET_U8,
};
use crate::uci::{UciDoc, UciSec};

pub const IKUAI_CTRL_JSON_PATH: &str = "/etc/ferro/ikuai-ctrl.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IkuaiOafAppPolicy {
    pub id: String,
    pub app_id: u16,
    pub target_mac: Option<[u8; 6]>, // None => global "all", Some(mac) => per-MAC
    pub action: String,              // "block" | "limit"
    pub rate_mbps: u32,
}

fn json_skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn json_read_string(s: &str, start_quote: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if start_quote >= b.len() || b[start_quote] != b'"' {
        return None;
    }
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < b.len() {
        let c = b[i];
        if c == b'"' {
            return Some((out, i + 1));
        }
        if c == b'\\' {
            i += 1;
            if i >= b.len() {
                return None;
            }
            match b[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= b.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                    if let Ok(cp) = u32::from_str_radix(hex, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
        } else {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn json_skip_value(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let i = json_skip_ws(b, start);
    if i >= b.len() {
        return None;
    }
    match b[i] {
        b'"' => json_read_string(s, i).map(|(_, next)| next),
        b'{' | b'[' => {
            let open = b[i];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 1usize;
            let mut p = i + 1;
            while p < b.len() {
                if b[p] == b'"' {
                    p = json_read_string(s, p)?.1;
                    continue;
                }
                if b[p] == open {
                    depth += 1;
                } else if b[p] == close {
                    depth -= 1;
                    if depth == 0 {
                        return Some(p + 1);
                    }
                }
                p += 1;
            }
            None
        }
        _ => {
            let mut p = i;
            while p < b.len() && !b[p].is_ascii_whitespace() && !matches!(b[p], b',' | b'}' | b']')
            {
                p += 1;
            }
            Some(p)
        }
    }
}

/// Pure-`std` parser extracting enabled `oaf:<id>` `block`/`limit` entries from
/// `/etc/ferro/ikuai-ctrl.json` (`app_policies` array).
pub fn parse_ikuai_oaf_app_policies(raw: &str) -> Vec<IkuaiOafAppPolicy> {
    let b = raw.as_bytes();
    let mut i = json_skip_ws(b, 0);
    if i >= b.len() || b[i] != b'{' {
        return Vec::new();
    }
    i += 1;
    let mut arr_start = None;
    while i < b.len() {
        i = json_skip_ws(b, i);
        if i >= b.len() || b[i] == b'}' {
            break;
        }
        if b[i] == b',' {
            i += 1;
            continue;
        }
        let Some((key, after_k)) = json_read_string(raw, i) else {
            break;
        };
        i = json_skip_ws(b, after_k);
        if i >= b.len() || b[i] != b':' {
            break;
        }
        i = json_skip_ws(b, i + 1);
        if key == "app_policies" && i < b.len() && b[i] == b'[' {
            arr_start = Some(i + 1);
            break;
        }
        let Some(next_i) = json_skip_value(raw, i) else {
            break;
        };
        i = next_i;
    }

    let Some(mut p) = arr_start else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while p < b.len() && out.len() < 256 {
        p = json_skip_ws(b, p);
        if p >= b.len() || b[p] == b']' {
            break;
        }
        if b[p] == b',' {
            p += 1;
            continue;
        }
        if b[p] != b'{' {
            let Some(next_p) = json_skip_value(raw, p) else {
                break;
            };
            p = next_p;
            continue;
        }
        let mut q = p + 1;
        let mut id = String::new();
        let mut app_id_str = String::new();
        let mut target_mac_str = String::from("all");
        let mut action_str = String::new();
        let mut rate_mbps = 0u32;
        let mut rate_kbps = 0u32;
        let mut enabled = true;

        let mut ok_obj = false;
        while q < b.len() {
            q = json_skip_ws(b, q);
            if q >= b.len() {
                break;
            }
            if b[q] == b'}' {
                q += 1;
                ok_obj = true;
                break;
            }
            if b[q] == b',' {
                q += 1;
                continue;
            }
            let Some((fk, after_fk)) = json_read_string(raw, q) else {
                break;
            };
            q = json_skip_ws(b, after_fk);
            if q >= b.len() || b[q] != b':' {
                break;
            }
            q = json_skip_ws(b, q + 1);
            if q >= b.len() {
                break;
            }
            let Some(val_end) = json_skip_value(raw, q) else {
                break;
            };
            match fk.as_str() {
                "id" => {
                    if let Some((v, _)) = json_read_string(raw, q) {
                        id = v;
                    }
                }
                "app_id" => {
                    if let Some((v, _)) = json_read_string(raw, q) {
                        app_id_str = v;
                    }
                }
                "target_mac" => {
                    if let Some((v, _)) = json_read_string(raw, q) {
                        target_mac_str = v;
                    }
                }
                "action" | "policy_action" => {
                    if let Some((v, _)) = json_read_string(raw, q) {
                        if action_str.is_empty() || fk == "policy_action" {
                            action_str = v;
                        }
                    }
                }
                "rate_mbps" => {
                    if let Ok(n) = raw[q..val_end].trim().parse::<u64>() {
                        rate_mbps = n.min(10_000) as u32;
                    }
                }
                "rate_kbps" => {
                    if let Ok(n) = raw[q..val_end].trim().parse::<u64>() {
                        rate_kbps = n.min(10_000_000) as u32;
                    }
                }
                "enabled" => {
                    let lit = raw[q..val_end].trim();
                    if lit == "false" {
                        enabled = false;
                    } else if lit == "true" {
                        enabled = true;
                    }
                }
                _ => {}
            }
            q = val_end;
        }
        if !ok_obj {
            break;
        }
        p = q;
        if !enabled {
            continue;
        }
        let Some(aid_raw) = app_id_str.trim().strip_prefix("oaf:") else {
            continue;
        };
        let Ok(app_id) = aid_raw.parse::<u16>() else {
            continue;
        };
        if app_id == 0 {
            continue;
        }
        let act = action_str.trim().to_ascii_lowercase();
        if !matches!(act.as_str(), "block" | "limit") {
            continue;
        }
        if act == "limit" && rate_mbps == 0 && rate_kbps > 0 {
            rate_mbps = ((rate_kbps + 999) / 1000).clamp(1, 10_000);
        }
        if act == "limit" && rate_mbps == 0 {
            continue;
        }
        let tm = target_mac_str.trim();
        let target_mac = if tm.is_empty() || tm.eq_ignore_ascii_case("all") {
            None
        } else {
            match parse_mac_str(tm) {
                Some(m) if m != [0u8; 6] => Some(m),
                _ => continue,
            }
        };
        out.push(IkuaiOafAppPolicy {
            id: truncate_utf8(&id, 39),
            app_id,
            target_mac,
            action: act,
            rate_mbps,
        });
    }
    out
}

pub fn load_ikuai_app_policies_from_path(path: &Path) -> Vec<IkuaiOafAppPolicy> {
    match std::fs::read_to_string(path) {
        Ok(raw) => parse_ikuai_oaf_app_policies(&raw),
        Err(_) => Vec::new(),
    }
}

pub fn load_ikuai_app_policies(io: &dyn crate::io_adapter::CtlIo) -> Vec<IkuaiOafAppPolicy> {
    load_ikuai_app_policies_from_path(&io.resolve_path(IKUAI_CTRL_JSON_PATH))
}

/// Synthesize and append per-MAC kernel L7 `ParsedMacPol` chunks (max 8 `app_ids` per rule,
/// `flags = 0x08` `QUIC_DROP` ONLY — NEVER `0x10` `GUARD_DOH`!) respecting `ZTE_NPU_SQM_MAX_MPOL_BATCH`.
pub fn merge_ikuai_mac_policies(
    pols: &mut Vec<ParsedMacPol>,
    ikuai_pols: &[IkuaiOafAppPolicy],
) {
    let mut blocks_by_mac: BTreeMap<[u8; 6], Vec<u16>> = BTreeMap::new();
    let mut blocked_set: BTreeSet<([u8; 6], u16)> = BTreeSet::new();
    for p in ikuai_pols {
        let Some(mac) = p.target_mac else { continue };
        if p.action == "block" {
            let entry = blocks_by_mac.entry(mac).or_default();
            if !entry.contains(&p.app_id) {
                entry.push(p.app_id);
                blocked_set.insert((mac, p.app_id));
            }
        }
    }

    let mut limits_by_mac_rate: BTreeMap<([u8; 6], u32), Vec<u16>> = BTreeMap::new();
    let mut seen_limit_app: BTreeSet<([u8; 6], u16)> = BTreeSet::new();
    for p in ikuai_pols {
        let Some(mac) = p.target_mac else { continue };
        if p.action == "limit" && p.rate_mbps > 0 && !blocked_set.contains(&(mac, p.app_id)) {
            if seen_limit_app.insert((mac, p.app_id)) {
                limits_by_mac_rate
                    .entry((mac, p.rate_mbps))
                    .or_default()
                    .push(p.app_id);
            }
        }
    }

    let mut seq = 0usize;
    for (mac, apps) in blocks_by_mac {
        let mac_s = format_mac_str(&mac);
        for chunk in apps.chunks(ZTE_NPU_SQM_RULE_APPS_MAX) {
            if pols.len() >= ZTE_NPU_SQM_MAX_MPOL_BATCH {
                return;
            }
            let mut app_ids = [0u16; ZTE_NPU_SQM_RULE_APPS_MAX];
            for (i, &aid) in chunk.iter().enumerate() {
                app_ids[i] = aid;
            }
            seq += 1;
            pols.push(ParsedMacPol {
                mac,
                action: 1,
                days_mask: 0x7f,
                target_q: 1,
                flags: 0x08, // QUIC_DROP only (NEVER 0x10 GUARD_DOH!)
                start_min: 0,
                end_min: 1440,
                cat_mask: 0,
                app_ids,
                quota_min: 0,
                quota_mb: 0,
                up_kbps: 0,
                down_kbps: 0,
                active_now: true,
                has_l7_or_quota: true,
                sec_id: format!("ikuai_blk_{seq}"),
                name: "FerroAppBlock".to_string(),
                hostname: String::new(),
                configured_mac: mac_s.clone(),
                mac_source: "static",
                resolved: true,
            });
        }
    }

    for ((mac, rate_mbps), apps) in limits_by_mac_rate {
        let mac_s = format_mac_str(&mac);
        let kbps = rate_mbps.saturating_mul(1000).max(64);
        for chunk in apps.chunks(ZTE_NPU_SQM_RULE_APPS_MAX) {
            if pols.len() >= ZTE_NPU_SQM_MAX_MPOL_BATCH {
                return;
            }
            let mut app_ids = [0u16; ZTE_NPU_SQM_RULE_APPS_MAX];
            for (i, &aid) in chunk.iter().enumerate() {
                app_ids[i] = aid;
            }
            seq += 1;
            pols.push(ParsedMacPol {
                mac,
                action: 2,
                days_mask: 0x7f,
                target_q: 1,
                flags: 0x08, // QUIC_DROP only (NEVER 0x10 GUARD_DOH!)
                start_min: 0,
                end_min: 1440,
                cat_mask: 0,
                app_ids,
                quota_min: 0,
                quota_mb: 0,
                up_kbps: kbps,
                down_kbps: kbps,
                active_now: true,
                has_l7_or_quota: true,
                sec_id: format!("ikuai_lim_{seq}"),
                name: "FerroAppLimit".to_string(),
                hostname: String::new(),
                configured_mac: mac_s.clone(),
                mac_source: "static",
                resolved: true,
            });
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAppRule {
    pub sec_id: String,
    pub app_id: u16,
    pub name: String,
    pub action: String, // "block" | "prioritize" | "rate_limit" | "ignore" | "observe"
    pub queue: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedPortRule {
    pub proto: u8, // 6=tcp, 17=udp, 0=both
    pub sp_lo: u16,
    pub sp_hi: u16,
    pub dp_lo: u16,
    pub dp_hi: u16,
}

#[derive(Clone, Debug, Default)]
pub struct AppRuleOafOverrides {
    pub kcmd_overrides: String,
    pub dns_overrides: Vec<(String, &'static str)>,
    pub blocked_ports: Vec<BlockedPortRule>,
    pub has_block: bool,
    pub rule_count: usize,
}

fn parse_app_rule_queue(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if t.len() == 2 && (t.starts_with('Q') || t.starts_with('q')) {
        let d = t.as_bytes()[1];
        if (b'0'..=b'7').contains(&d) {
            return Some(d - b'0');
        }
    }
    t.parse::<u8>().ok().filter(|&q| q <= 7)
}

fn queue_to_oaf_target(q: u8) -> &'static str {
    match q {
        0 => "q0",
        1 => "q1",
        2 => "q2",
        3 => "q3",
        4 => "q4",
        5 => "q5",
        6 => "bulk",
        _ => "bt",
    }
}

fn sanitize_oaf_domain(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if clean.len() < 3 || clean.contains('*') || clean.contains('/') || clean.contains(' ') {
        return None;
    }
    if clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && clean.contains('.')
        && !clean.starts_with('-')
        && !clean.ends_with('.')
    {
        Some(clean)
    } else {
        None
    }
}

pub fn collect_uci_app_rules(doc: &UciDoc) -> Vec<ParsedAppRule> {
    let mut out = Vec::new();
    for s in &doc.secs {
        if out.len() >= 128 {
            break;
        }
        if s.stype != "app_rule" || !s.get_bool("enabled", true) {
            continue;
        }
        let raw_aid = s.get("app_id", "").trim();
        let stripped = raw_aid
            .strip_prefix("oaf:")
            .or_else(|| raw_aid.strip_prefix("app:"))
            .unwrap_or(raw_aid);
        let Ok(aid) = stripped.parse::<u16>() else {
            continue;
        };
        if aid == 0 {
            continue;
        }
        let act = match s.get("action", "observe").trim().to_ascii_lowercase().as_str() {
            "block" | "drop" => "block",
            "prioritize" | "priority" => "prioritize",
            "rate_limit" | "limit" => "rate_limit",
            "ignore" => "ignore",
            "observe" => "observe",
            _ => continue,
        };
        let queue = parse_app_rule_queue(s.get("queue", ""));
        out.push(ParsedAppRule {
            sec_id: truncate_utf8(&s.name, 39),
            app_id: aid,
            name: truncate_utf8(s.get("name", ""), 47),
            action: act.to_string(),
            queue,
        });
    }
    out
}

/// Compile `config app_rule` overrides (`block`, `prioritize`/`rate_limit` queue overrides, `ignore`)
/// against `oaf.db` into kernel OAF `@1:` override commands, dnsmasq nftset targets, and
/// L4 port rules for `mac_guard` (`ct mark set 0x5300fffe`).
pub fn build_app_rule_oaf_overrides(doc: &UciDoc, db: Option<&ZoafDb>) -> AppRuleOafOverrides {
    build_app_rule_oaf_overrides_with_ikuai(doc, db, &[])
}

pub fn build_app_rule_oaf_overrides_with_ikuai(
    doc: &UciDoc,
    db: Option<&ZoafDb>,
    ikuai_pols: &[IkuaiOafAppPolicy],
) -> AppRuleOafOverrides {
    let mut rules = collect_uci_app_rules(doc);
    for ipol in ikuai_pols {
        if ipol.target_mac.is_some() || ipol.action != "block" {
            continue;
        }
        if let Some(existing) = rules.iter_mut().find(|r| r.app_id == ipol.app_id) {
            if existing.action != "ignore" {
                existing.action = "block".to_string();
                existing.queue = None;
            }
        } else if rules.len() < 256 {
            rules.push(ParsedAppRule {
                sec_id: if ipol.id.is_empty() {
                    format!("ikuai_all_blk_{}", ipol.app_id)
                } else {
                    ipol.id.clone()
                },
                app_id: ipol.app_id,
                name: String::new(),
                action: "block".to_string(),
                queue: None,
            });
        }
    }
    let mut ov = AppRuleOafOverrides::default();
    if rules.is_empty() {
        return ov;
    }
    ov.has_block = rules.iter().any(|r| r.action == "block");
    let Some(db) = db else {
        return ov;
    };

    for r in &rules {
        if r.action == "ignore" || r.action == "observe" {
            continue;
        }
        let cat_id = db
            .apps()
            .iter()
            .find(|a| a.app_id == r.app_id)
            .map(|a| a.cat_id)
            .unwrap_or(0);
        if r.action == "block" {
            for dom in db.domains() {
                if dom.app_id == r.app_id {
                    if let Some(clean) = sanitize_oaf_domain(db.str_at(dom.pattern)) {
                        ov.dns_overrides.push((clean, "zte_app_block"));
                        ov.rule_count += 1;
                    }
                }
            }
            for sig in db.sigs() {
                if sig.app_id != r.app_id {
                    continue;
                }
                let host_raw = db.str_at(sig.host);
                if !host_raw.is_empty() {
                    if let Some(clean) = sanitize_oaf_domain(host_raw) {
                        ov.dns_overrides.push((clean, "zte_app_block"));
                        ov.rule_count += 1;
                    }
                }
                let is_pure_l4 = host_raw.is_empty()
                    && db.str_at(sig.dict).is_empty()
                    && db.str_at(sig.req).is_empty()
                    && sig.pred_count == 0;
                let has_sp = sig.sp_lo >= 1 && sig.sp_hi >= sig.sp_lo;
                if is_pure_l4
                    && sig.dp_lo >= 1
                    && sig.dp_hi >= sig.dp_lo
                    && (has_sp || (sig.dp_hi - sig.dp_lo) < 10_000)
                    && ov.blocked_ports.len() < 64
                {
                    let bp = BlockedPortRule {
                        proto: sig.proto,
                        sp_lo: if has_sp { sig.sp_lo } else { 0 },
                        sp_hi: if has_sp { sig.sp_hi } else { 0 },
                        dp_lo: sig.dp_lo,
                        dp_hi: sig.dp_hi,
                    };
                    if !ov.blocked_ports.contains(&bp) {
                        ov.blocked_ports.push(bp);
                        ov.rule_count += 1;
                    }
                }
            }
        } else if let Some(q) = r.queue {
            let tgt = queue_to_oaf_target(q);
            for dom in db.domains() {
                if dom.app_id == r.app_id {
                    if let Some(clean) = sanitize_oaf_domain(db.str_at(dom.pattern)) {
                        let _ = writeln!(
                            ov.kcmd_overrides,
                            "domain add {clean} {tgt} @1:{cat_id}:{}",
                            r.app_id
                        );
                        ov.rule_count += 1;
                    }
                }
            }
            for sig in db.sigs() {
                if sig.app_id != r.app_id {
                    continue;
                }
                let host_raw = db.str_at(sig.host);
                let dict_raw = db.str_at(sig.dict);
                let req_raw = db.str_at(sig.req);
                let name_raw = db.str_at(sig.name);
                let pstr = match sig.proto {
                    6 => "tcp",
                    17 => "udp",
                    _ => "any",
                };
                let sp_s = if sig.sp_hi == 0 {
                    "0".to_string()
                } else if sig.sp_lo == sig.sp_hi {
                    sig.sp_lo.to_string()
                } else {
                    format!("{}-{}", sig.sp_lo, sig.sp_hi)
                };
                let dp_s = if sig.dp_hi == 0 {
                    "0".to_string()
                } else if sig.dp_lo == sig.dp_hi {
                    sig.dp_lo.to_string()
                } else {
                    format!("{}-{}", sig.dp_lo, sig.dp_hi)
                };
                let sname = if name_raw.is_empty() { "ov" } else { name_raw };
                let d_tok = if dict_raw.is_empty() { "-" } else { dict_raw };
                let r_tok = if req_raw.is_empty() { "-" } else { req_raw };
                let h_tok = if host_raw.is_empty() { "-" } else { host_raw };
                let _ = writeln!(
                    ov.kcmd_overrides,
                    "sig add {sname} {pstr} {sp_s} {dp_s} {d_tok} {tgt} {r_tok} {h_tok} @1:{cat_id}:{}",
                    r.app_id
                );
                ov.rule_count += 1;
            }
        }
    }
    ov
}

/// Inject `@1:` custom overrides right before `oaf commit\n` and emit `zte_app_block` dnsmasq nftset lines.
pub fn apply_oaf_app_rule_overrides(
    oaf_cmd: &mut String,
    dns_buf: &mut String,
    ov: &AppRuleOafOverrides,
) {
    if !ov.kcmd_overrides.is_empty() {
        if let Some(pos) = oaf_cmd.rfind("oaf commit\n") {
            oaf_cmd.insert_str(pos, &ov.kcmd_overrides);
        } else {
            oaf_cmd.push_str(&ov.kcmd_overrides);
        }
    }
    let mut lines: Vec<String> = dns_buf
        .lines()
        .filter(|l| l.contains("#zte_app_block4,"))
        .map(|l| l.to_string())
        .collect();
    for (dom, stem) in &ov.dns_overrides {
        if *stem != "zte_app_block" {
            continue;
        }
        let prefix = format!("nftset=/{dom}/");
        let new_line = format!("nftset=/{dom}/4#inet#zte_sqm#{stem}4,6#inet#zte_sqm#{stem}6");
        if let Some(slot) = lines.iter_mut().find(|l| l.starts_with(&prefix)) {
            *slot = new_line;
        } else {
            lines.push(new_line);
        }
    }
    dns_buf.clear();
    for l in lines {
        dns_buf.push_str(&l);
        dns_buf.push('\n');
    }
}

#[derive(Clone, Debug)]
pub struct ParsedMacPol {
    pub mac: [u8; 6],
    pub action: u8, // 1=block, 2=low, 3=vip, 4=queue
    pub days_mask: u8,
    pub target_q: u8,
    pub flags: u8, // BIT(3)=QUIC_DROP, BIT(4)=GUARD_DOH
    pub start_min: u16,
    pub end_min: u16,
    pub cat_mask: u16,
    pub app_ids: [u16; ZTE_NPU_SQM_RULE_APPS_MAX],
    pub quota_min: u32,
    pub quota_mb: u32,
    pub up_kbps: u32,
    pub down_kbps: u32,
    pub active_now: bool,
    pub has_l7_or_quota: bool,
    pub sec_id: String,
    pub name: String,
    pub hostname: String,
    pub configured_mac: String,
    pub mac_source: &'static str, // "hostname" | "static" | "unmatched"
    pub resolved: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedAppLimit {
    pub sec_id: String,
    pub name: String,
    pub has_mac: bool,
    pub mac: [u8; 6],
    pub cat_id: u8,
    pub app_id: u16,
    pub up_kbps: u32,
    pub down_kbps: u32,
}

#[derive(Clone, Debug)]
pub struct EffMacPol {
    pub mac: [u8; 6],
    pub act: u8,
    pub no_quic: bool,
    pub no_doh: bool,
    pub up_k: u32,
    pub dn_k: u32,
}

fn parse_pol_u16_tokens(
    raw: &str,
    cat_mask_io: Option<&mut u16>,
    apps_io: Option<&mut [u16; ZTE_NPU_SQM_RULE_APPS_MAX]>,
    napp_io: Option<&mut usize>,
    is_cat: bool,
) {
    let mut cat_mask = cat_mask_io;
    let mut apps = apps_io;
    let mut napp = napp_io;

    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
        if tok.is_empty() {
            continue;
        }
        let val = if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else {
            tok.parse::<u64>().ok()
        };
        let Some(v) = val else { continue };
        if is_cat {
            if (1..=12).contains(&v) {
                if let Some(cm) = cat_mask.as_deref_mut() {
                    *cm |= 1u16 << (v as u16);
                }
            }
        } else if (1..=65535).contains(&v) {
            if let (Some(arr), Some(cnt)) = (apps.as_deref_mut(), napp.as_deref_mut()) {
                if *cnt < ZTE_NPU_SQM_RULE_APPS_MAX && !arr[..*cnt].contains(&(v as u16)) {
                    arr[*cnt] = v as u16;
                    *cnt += 1;
                }
            }
        }
    }
}

fn lease_hostname_matches(lease_host: &str, wanted: &str) -> bool {
    let lh = lease_host.trim();
    let w = wanted.trim();
    if lh.is_empty() || w.is_empty() || lh == "*" {
        return false;
    }
    if lh.eq_ignore_ascii_case(w) {
        return true;
    }
    if lh.len() > w.len() && lh[..w.len()].eq_ignore_ascii_case(w) {
        return matches!(lh.as_bytes()[w.len()], b'-' | b'_' | b' ' | b'.');
    }
    false
}

/// Resolve the freshest DHCP lease MAC for `wanted` hostname (exact match preferred over
/// separator-delimited prefix match, then highest lease expiry timestamp so Apple Private
/// Wi-Fi Address MAC rotation immediately wins).
pub fn resolve_hostname_mac(wanted: &str, leases: &[LeaseEntry]) -> Option<[u8; 6]> {
    let w = wanted.trim();
    if w.is_empty() {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut best: Option<&LeaseEntry> = None;
    for l in leases {
        // Ignore expired DHCP leases (`expiry == 0` means infinite/static lease in dnsmasq).
        if l.expiry > 0 && now > 1_700_000_000 && l.expiry <= now {
            continue;
        }
        if !lease_hostname_matches(&l.hostname, w) {
            continue;
        }
        let take = match best {
            None => true,
            Some(b) => {
                let l_exact = l.hostname.trim().eq_ignore_ascii_case(w);
                let b_exact = b.hostname.trim().eq_ignore_ascii_case(w);
                (l_exact && !b_exact) || (l_exact == b_exact && l.expiry >= b.expiry)
            }
        };
        if take {
            best = Some(l);
        }
    }
    best.map(|l| l.mac)
}

/// Returns true iff any enabled `mac_policy` section specifies a dynamic `hostname`.
pub fn doc_has_hostname_mac_policy(doc: &UciDoc) -> bool {
    doc.secs.iter().any(|s| {
        s.stype == "mac_policy"
            && s.get_bool("enabled", true)
            && !s.get("hostname", "").trim().is_empty()
    })
}

pub fn collect_uci_mac_policies(
    doc: &UciDoc,
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_with_leases(doc, &[], cur_wday, cur_min)
}

pub fn collect_uci_mac_policies_with_leases(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_inner(doc, leases, cur_wday, cur_min, false)
}

/// Like [`collect_uci_mac_policies_with_leases`], but also keeps enabled hostname-only
/// policies whose hostname currently has no active DHCP lease (`resolved == false`,
/// `mac_source == "unmatched"`) for status/UI visibility.
pub fn collect_uci_mac_policies_all_with_leases(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_inner(doc, leases, cur_wday, cur_min, true)
}

fn collect_uci_mac_policies_inner(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
    include_unmatched: bool,
) -> Vec<ParsedMacPol> {
    let mut out = Vec::new();
    for s in &doc.secs {
        if out.len() >= ZTE_NPU_SQM_MAX_MPOL_BATCH {
            break;
        }
        if s.stype != "mac_policy" || !s.get_bool("enabled", true) {
            continue;
        }
        let host_raw = s.get("hostname", "").trim();
        let static_mac_raw = s.get("mac", "").trim();
        let static_mac = parse_mac_str(static_mac_raw);
        let (mac, mac_source, resolved) = if !host_raw.is_empty() {
            if let Some(lmac) = resolve_hostname_mac(host_raw, leases) {
                (lmac, "hostname", true)
            } else if let Some(smac) = static_mac {
                (smac, "static", true)
            } else if include_unmatched {
                ([0u8; 6], "unmatched", false)
            } else {
                continue;
            }
        } else if let Some(smac) = static_mac {
            (smac, "static", true)
        } else {
            continue;
        };
        let mode_s = s.get("mode", "block");
        let (act, tq) = if mode_s.eq_ignore_ascii_case("block")
            || mode_s.eq_ignore_ascii_case("drop")
        {
            (1u8, 1u8)
        } else if mode_s.eq_ignore_ascii_case("low") || mode_s.eq_ignore_ascii_case("throttle") {
            (2u8, 1u8)
        } else if mode_s.eq_ignore_ascii_case("vip") || mode_s.eq_ignore_ascii_case("priority") {
            (3u8, (s.get_u32("target_queue", 1) & 7) as u8)
        } else if mode_s.eq_ignore_ascii_case("queue") {
            (4u8, (s.get_u32("target_queue", 1) & 7) as u8)
        } else {
            let mb = mode_s.as_bytes();
            if mb.len() == 2 && (mb[0] == b'q' || mb[0] == b'Q') && (b'0'..=b'7').contains(&mb[1]) {
                (4u8, mb[1] - b'0')
            } else {
                continue;
            }
        };

        let Some(st_m) = parse_hhmm_minutes(s.get("start_time", "00:00"), 0) else {
            continue;
        };
        let Some(en_m) = parse_hhmm_minutes(s.get("end_time", "24:00"), 1440) else {
            continue;
        };
        let dmask = parse_weekdays_mask(s.get("weekdays", "all"));
        let (up_k, dn_k) = if act == 2 {
            let u = s.get_u32("up_kbps", 256).max(64);
            let d = s.get_u32("down_kbps", 512).max(64);
            (u, d)
        } else {
            (0, 0)
        };

        let mut cat_mask = (s.get_u32("cat_mask", 0) & 0x1ffe) as u16;
        let mut app_ids = [0u16; ZTE_NPU_SQM_RULE_APPS_MAX];
        let mut napp = 0usize;
        for o in &s.opts {
            if o.val.is_empty() {
                continue;
            }
            if o.key == "cats" || o.key == "cat_ids" {
                parse_pol_u16_tokens(&o.val, Some(&mut cat_mask), None, None, true);
            } else if o.key == "apps" || o.key == "app_ids" {
                parse_pol_u16_tokens(&o.val, None, Some(&mut app_ids), Some(&mut napp), false);
            }
        }

        let q_min = s.get_u32("quota_min", 0);
        let q_mb = s.get_u32("quota_mb", 0);
        let quic_fb = s.get_bool("quic_fallback", cat_mask != 0 || napp > 0);
        let guard_doh = s.get_bool("block_doh", false);
        let flags = (if quic_fb { 0x08 } else { 0 }) | (if guard_doh { 0x10 } else { 0 });

        out.push(ParsedMacPol {
            mac,
            action: act,
            days_mask: dmask,
            target_q: tq & 7,
            flags,
            start_min: st_m,
            end_min: en_m,
            cat_mask,
            app_ids,
            quota_min: q_min,
            quota_mb: q_mb,
            up_kbps: up_k,
            down_kbps: dn_k,
            active_now: time_window_is_active(dmask, st_m, en_m, cur_wday, cur_min),
            has_l7_or_quota: cat_mask != 0 || napp > 0 || q_min > 0 || q_mb > 0,
            sec_id: truncate_utf8(&s.name, 39),
            name: truncate_utf8(s.get("name", ""), 47),
            hostname: truncate_utf8(host_raw, 63),
            configured_mac: static_mac.map(|m| format_mac_str(&m)).unwrap_or_default(),
            mac_source,
            resolved,
        });
    }
    out
}

pub fn collect_uci_app_limits(doc: &UciDoc) -> Vec<ParsedAppLimit> {
    let ignored_apps: Vec<u16> = collect_uci_app_rules(doc)
        .into_iter()
        .filter(|r| r.action == "ignore")
        .map(|r| r.app_id)
        .collect();
    let mut out = Vec::new();
    for s in &doc.secs {
        if out.len() >= 128 {
            break;
        }
        if s.stype != "app_limit" || !s.get_bool("enabled", true) {
            continue;
        }
        let aid = s.get_u32("app_id", 0);
        if aid > 0 && aid <= 65535 && ignored_apps.contains(&(aid as u16)) {
            continue;
        }
        let cid = s.get_u32("cat_id", 0);
        let up_k = s.get_u32("up_kbps", 0);
        let dn_k = s.get_u32("down_kbps", 0);
        if (aid == 0 && (cid == 0 || cid > 12)) || aid > 65535 || (up_k == 0 && dn_k == 0) {
            continue;
        }
        let ms = s.get("mac", "");
        let (has_mac, mac) = if !ms.is_empty() && !ms.eq_ignore_ascii_case("any") && ms != "*" {
            let Some(m) = parse_mac_str(ms) else {
                continue;
            };
            (true, m)
        } else {
            (false, [0; 6])
        };
        out.push(ParsedAppLimit {
            sec_id: truncate_utf8(&s.name, 39),
            name: truncate_utf8(s.get("name", ""), 47),
            has_mac,
            mac,
            cat_id: if cid <= 12 { cid as u8 } else { 0 },
            app_id: aid as u16,
            up_kbps: up_k,
            down_kbps: dn_k,
        });
    }
    out
}

pub fn dedup_effective_mac_policies(pols: &[ParsedMacPol]) -> (Vec<EffMacPol>, bool) {
    let mut eff: Vec<EffMacPol> = Vec::new();
    for p in pols {
        let idx = match eff.iter().position(|e| e.mac == p.mac) {
            Some(i) => i,
            None => {
                eff.push(EffMacPol {
                    mac: p.mac,
                    act: 0,
                    no_quic: false,
                    no_doh: false,
                    up_k: 0,
                    dn_k: 0,
                });
                eff.len() - 1
            }
        };
        if !p.active_now {
            continue;
        }
        if (p.flags & 0x08) != 0 {
            eff[idx].no_quic = true;
        }
        if (p.flags & 0x10) != 0 {
            eff[idx].no_doh = true;
        }
        if p.has_l7_or_quota {
            continue;
        }
        let cur_a = eff[idx].act;
        let new_a = if p.action == 4 { 3 } else { p.action };
        let take = cur_a == 0 || new_a == 1 || (new_a == 2 && cur_a != 1);
        if take {
            eff[idx].act = new_a;
            eff[idx].up_k = p.up_kbps;
            eff[idx].dn_k = p.down_kbps;
        }
    }
    let has_block = eff.iter().any(|e| e.act == 1 || e.no_quic || e.no_doh);
    (eff, has_block)
}

pub fn emit_kernel_mac_policy_line(kcmd: &mut String, mp: &ParsedMacPol) {
    let ms = format_mac_str(&mp.mac);
    let act_buf = if mp.action == 1 {
        "block".to_string()
    } else if mp.action == 2 {
        "low".to_string()
    } else if mp.action == 4 || (mp.target_q & 7) != 1 {
        format!("q{}", mp.target_q & 7)
    } else {
        "vip".to_string()
    };

    let mut apps_buf = String::new();
    for &aid in &mp.app_ids {
        if aid == 0 {
            break;
        }
        if !apps_buf.is_empty() {
            apps_buf.push(',');
        }
        let _ = write!(apps_buf, "{aid}");
    }
    if apps_buf.is_empty() {
        apps_buf.push('-');
    }

    let _ = writeln!(
        kcmd,
        "mac-policy add {} {} 0x{:02x} {} {} {} {} 0x{:x} {} {} {} 0x{:02x}",
        ms,
        act_buf,
        mp.days_mask,
        mp.start_min,
        mp.end_min,
        mp.up_kbps,
        mp.down_kbps,
        mp.cat_mask,
        apps_buf,
        mp.quota_min,
        mp.quota_mb,
        mp.flags
    );
}

pub fn emit_kernel_app_limits(doc: &UciDoc, kcmd: &mut String) {
    emit_kernel_app_limits_with_ikuai(doc, &[], kcmd);
}

pub fn emit_kernel_app_limits_with_ikuai(
    doc: &UciDoc,
    ikuai_pols: &[IkuaiOafAppPolicy],
    kcmd: &mut String,
) {
    let ignored_apps: Vec<u16> = collect_uci_app_rules(doc)
        .into_iter()
        .filter(|r| r.action == "ignore")
        .map(|r| r.app_id)
        .collect();
    let alims = collect_uci_app_limits(doc);
    kcmd.push_str("flow-cap clear-l7\n");
    let mut emitted_global_apps: BTreeSet<u16> = BTreeSet::new();
    for al in &alims {
        let lip = if al.has_mac {
            format!("mac:{}", format_mac_str(&al.mac))
        } else {
            if al.app_id > 0 {
                emitted_global_apps.insert(al.app_id);
            }
            "any".to_string()
        };
        let tag = if al.app_id > 0 {
            format!("app:{}", al.app_id)
        } else {
            format!("cat:{}", al.cat_id)
        };
        let _ = writeln!(
            kcmd,
            "flow-cap set group any {} any any any {} {} 0 {}",
            lip, al.up_kbps, al.down_kbps, tag
        );
    }
    for ipol in ikuai_pols {
        if ipol.target_mac.is_some()
            || ipol.action != "limit"
            || ipol.rate_mbps == 0
            || ignored_apps.contains(&ipol.app_id)
            || !emitted_global_apps.insert(ipol.app_id)
        {
            continue;
        }
        let kbps = ipol.rate_mbps.saturating_mul(1000);
        let _ = writeln!(
            kcmd,
            "flow-cap set group any any any any any {} {} 0 app:{}",
            kbps, kbps, ipol.app_id
        );
    }
}

pub fn find_static_host_limit(doc: &UciDoc, mac: &[u8; 6]) -> (u32, u32) {
    for s in &doc.secs {
        if s.stype != "host_limit" {
            continue;
        }
        if let Some(m) = parse_mac_str(s.get("mac", "")) {
            if &m == mac {
                return (s.get_u32("up_kbps", 0), s.get_u32("down_kbps", 0));
            }
        }
    }
    (0, 0)
}

pub fn find_client_limit_entry(cl_doc: &UciDoc, mac: &[u8; 6]) -> (u64, u64) {
    for s in &cl_doc.secs {
        if s.stype != "client" {
            continue;
        }
        if let Some(m) = parse_mac_str(s.get("mac", "")) {
            if &m == mac {
                let u = s
                    .get("upload", "0")
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v <= 1_048_576_000)
                    .unwrap_or(0);
                let d = s
                    .get("download", "0")
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v <= 1_048_576_000)
                    .unwrap_or(0);
                return (u, d);
            }
        }
    }
    (0, 0)
}

fn mix_neigh_sig_item(sum_h: &mut u64, xor_h: &mut u64, mac: &[u8; 6], tag: u8, addr: &[u8]) {
    let mut buf = [0u8; 24];
    buf[0..6].copy_from_slice(mac);
    buf[6] = tag;
    let n = 7 + addr.len().min(17);
    buf[7..n].copy_from_slice(&addr[..n - 7]);
    let mut mix: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in &buf[..n] {
        mix ^= b as u64;
        mix = mix.wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix ^= (mix >> 32) ^ ((crc32_ieee(&buf[..n]) as u64) << 17);
    *sum_h = sum_h.wrapping_add(mix);
    *xor_h ^= mix;
}

pub fn compute_blocked_neigh_sig(
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
) -> (u64, u64) {
    let mut sum_h = 0u64;
    let mut xor_h = 0u64;
    for e in eff {
        if e.act != 1 {
            continue;
        }
        for a in arps {
            if a.mac == e.mac {
                if let Ok(v4) = Ipv4Addr::from_str(&a.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 4, &v4.octets());
                }
            }
        }
        for l in leases {
            if l.mac == e.mac {
                if let Ok(v4) = Ipv4Addr::from_str(&l.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 4, &v4.octets());
                }
            }
        }
        for v in neigh6 {
            if v.mac == e.mac {
                if let Ok(v6) = Ipv6Addr::from_str(&v.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 6, &v6.octets());
                }
            }
        }
    }
    (sum_h, xor_h)
}

pub fn build_mac_guard_sig(
    tz_min: i32,
    nh_sum: u64,
    nh_xor: u64,
    eff: &[EffMacPol],
    pols: &[ParsedMacPol],
) -> String {
    let mut sb = String::with_capacity(512);
    let _ = write!(sb, "tz={tz_min};nh={nh_sum:016x}_{nh_xor:016x};");
    for e in eff {
        let ms = format_mac_str(&e.mac);
        let _ = write!(
            sb,
            "{}:{}:{}:{}:{}:{};",
            ms,
            e.act,
            e.up_k,
            e.dn_k,
            if e.no_quic { 1 } else { 0 },
            if e.no_doh { 1 } else { 0 }
        );
    }
    for (i, p) in pols.iter().enumerate() {
        let ms = format_mac_str(&p.mac);
        let mut apps_sig = String::new();
        for &aid in &p.app_ids {
            if aid == 0 {
                break;
            }
            if !apps_sig.is_empty() {
                apps_sig.push(',');
            }
            let _ = write!(apps_sig, "{aid}");
        }
        if apps_sig.is_empty() {
            apps_sig.push('0');
        }
        let _ = write!(
            sb,
            "r{}={}:{}:{:x}:{}:{}:{:x}:{}:{}:{}:{}:{:x};",
            i,
            ms,
            p.action,
            p.days_mask,
            p.start_min,
            p.end_min,
            p.cat_mask,
            apps_sig,
            p.quota_min,
            p.quota_mb,
            p.target_q,
            p.flags
        );
    }
    sb
}

pub fn append_mac_nft_set_elements(
    nb: &mut String,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    include_vip: bool,
) {
    for e in eff {
        let ms = format_mac_str(&e.mac);
        if e.act == 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_block {{ {ms} }}");
            for a in arps {
                if a.mac == e.mac && valid_ip_or_cidr_ex(&a.ip, false, false) == Some(AF_INET_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip4 {{ {} }}", a.ip);
                }
            }
            for l in leases {
                if l.mac == e.mac && valid_ip_or_cidr_ex(&l.ip, false, false) == Some(AF_INET_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip4 {{ {} }}", l.ip);
                }
            }
            for v in neigh6 {
                if v.mac == e.mac && valid_ip_or_cidr_ex(&v.ip, false, false) == Some(AF_INET6_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip6 {{ {} }}", v.ip);
                }
            }
        } else if include_vip && e.act == 3 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_vip {{ {ms} }}");
        }
        if e.no_quic && e.act != 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_noquic {{ {ms} }}");
        }
        if e.no_doh && e.act != 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_nodoh {{ {ms} }}");
        }
    }
}

fn append_nft_port_match(nb: &mut String, dir_kw: &str, expr: &str) {
    if expr.is_empty() {
        return;
    }
    let Some((norm, neg, multi)) = format_port_spec(expr) else {
        return;
    };
    let neg_s = if neg { "!= " } else { "" };
    if multi {
        let _ = write!(nb, " {dir_kw} {neg_s}{{ {norm} }}");
    } else {
        let _ = write!(nb, " {dir_kw} {neg_s}{norm}");
    }
}

fn append_nft_addr_match(nb: &mut String, is_v6: bool, dir_kw: &str, val: &str) {
    if val.is_empty() || !valid_nft_addr_expr(val, is_v6) {
        return;
    }
    let ip_kw = if is_v6 { "ip6" } else { "ip" };
    if val.starts_with('@') {
        let last = val.as_bytes()[val.len() - 1];
        if last == b'4' || last == b'6' {
            let set_v6 = last == b'6';
            if set_v6 != is_v6 {
                return;
            }
            let _ = write!(nb, " {ip_kw} {dir_kw} {val}");
        } else {
            let suf = if is_v6 { '6' } else { '4' };
            let _ = write!(nb, " {ip_kw} {dir_kw} {val}{suf}");
        }
        return;
    }
    if is_v6 && val.starts_with("::") && val.contains("/::") {
        if let Some((lhs, rhs)) = val.split_once('/') {
            let _ = write!(nb, " ip6 {dir_kw} & {rhs} == {lhs}");
        }
        return;
    }
    let _ = write!(nb, " {ip_kw} {dir_kw} {val}");
}

pub fn rule_target_ctmark(tgt: &str) -> u32 {
    if tgt.is_empty() {
        return 0x5300_00d1;
    }
    if tgt.eq_ignore_ascii_case("exempt") {
        return 0x5300_00c8;
    }
    if tgt.eq_ignore_ascii_case("game") {
        return 0x5300_28d1;
    }
    if tgt.eq_ignore_ascii_case("bt") {
        return 0x5300_38e7;
    }
    if tgt.eq_ignore_ascii_case("bulk") {
        return 0x5300_3ce6;
    }
    let b = tgt.as_bytes();
    if b.len() == 2 && (b[0] == b'q' || b[0] == b'Q') && (b'0'..=b'7').contains(&b[1]) {
        let q = (b[1] - b'0') as u32;
        let meta = if q == 6 { 0x0400 } else { 0 };
        return 0x5300_00d0 | meta | q;
    }
    0x5300_00d1
}

#[allow(clippy::too_many_arguments)]
pub fn build_nft_table(
    doc: Option<&UciDoc>,
    wan_sec: Option<&UciSec>,
    is_smart: bool,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    build_nft_table_with_app_blocks(doc, wan_sec, is_smart, eff, arps, leases, neigh6, &[], stderr_cb)
}

#[allow(clippy::too_many_arguments)]
pub fn build_nft_table_with_app_blocks(
    doc: Option<&UciDoc>,
    wan_sec: Option<&UciSec>,
    is_smart: bool,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    blocked_app_ports: &[BlockedPortRule],
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    build_nft_table_with_app_overrides(
        doc,
        wan_sec,
        is_smart,
        eff,
        arps,
        leases,
        neigh6,
        false,
        blocked_app_ports,
        stderr_cb,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_nft_table_with_app_overrides(
    doc: Option<&UciDoc>,
    wan_sec: Option<&UciSec>,
    is_smart: bool,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    force_has_app_block: bool,
    blocked_app_ports: &[BlockedPortRule],
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    let has_app_block = force_has_app_block
        || !blocked_app_ports.is_empty()
        || doc
            .map(|d| collect_uci_app_rules(d).iter().any(|r| r.action == "block"))
            .unwrap_or(false);

    let mut nb = String::with_capacity(4096);
    nb.push_str("table inet zte_sqm\ndelete table inet zte_sqm\n");
    nb.push_str("table inet zte_sqm {\n");
    nb.push_str(
        "\tset zte_mac_block { type ether_addr; }\n\
         \tset zte_mac_noquic { type ether_addr; }\n\
         \tset zte_mac_nodoh { type ether_addr; }\n\
         \tset zte_block_ip4 { type ipv4_addr; }\n\
         \tset zte_block_ip6 { type ipv6_addr; }\n",
    );
    if is_smart || has_app_block {
        nb.push_str(
            "\tset zte_app_block4 { type ipv4_addr; flags timeout; timeout 2h; }\n\
             \tset zte_app_block6 { type ipv6_addr; flags timeout; timeout 2h; }\n",
        );
    }
    if is_smart {
        nb.push_str("\tset zte_mac_vip { type ether_addr; }\n");
        if let Some(d) = doc {
            const LEGACY_STEMS: [&str; 9] = [
                "zte_q0", "zte_q1", "zte_q2", "zte_q3", "zte_q4", "zte_q5", "zte_game",
                "zte_bulk", "zte_bt",
            ];
            for stem in &LEGACY_STEMS {
                let s4 = format!("@{stem}4");
                let s6 = format!("@{stem}6");
                let sb = format!("@{stem}");
                let need4 = d.secs.iter().any(|r| {
                    r.stype == "rule"
                        && r.get_bool("enabled", true)
                        && [r.get("src_ip", ""), r.get("dst_ip", "")]
                            .iter()
                            .any(|v| *v == s4 || *v == sb)
                });
                let need6 = d.secs.iter().any(|r| {
                    r.stype == "rule"
                        && r.get_bool("enabled", true)
                        && [r.get("src_ip", ""), r.get("dst_ip", "")]
                            .iter()
                            .any(|v| *v == s6 || *v == sb)
                });
                if need4 {
                    let _ = writeln!(
                        nb,
                        "\tset {stem}4 {{ type ipv4_addr; flags timeout; timeout 2h; }}"
                    );
                }
                if need6 {
                    let _ = writeln!(
                        nb,
                        "\tset {stem}6 {{ type ipv6_addr; flags timeout; timeout 2h; }}"
                    );
                }
            }
        }
    }

    nb.push_str(
        "\tchain mac_guard {\n\
         \t\ttype filter hook forward priority filter - 10; policy accept;\n",
    );
    if is_smart || has_app_block {
        nb.push_str(
            "\t\tip daddr @zte_app_block4 counter ct mark set 0x5300fffe comment \"SQM_RULE:L7_App_Policy_Drop\"\n\
             \t\tip6 daddr @zte_app_block6 counter ct mark set 0x5300fffe comment \"SQM_RULE:L7_App_Policy_Drop\"\n",
        );
    }
    if has_app_block {
        for bp in blocked_app_ports {
            let protos: &[&str] = match bp.proto {
                6 => &["tcp"],
                17 => &["udp"],
                _ => &["tcp", "udp"],
            };
            let dp_s = if bp.dp_lo == bp.dp_hi {
                format!("{}", bp.dp_lo)
            } else {
                format!("{}-{}", bp.dp_lo, bp.dp_hi)
            };
            let sp_clause = if bp.sp_lo >= 1 && bp.sp_hi >= bp.sp_lo {
                if bp.sp_lo == bp.sp_hi {
                    format!(" sport {}", bp.sp_lo)
                } else {
                    format!(" sport {}-{}", bp.sp_lo, bp.sp_hi)
                }
            } else {
                String::new()
            };
            for &p in protos {
                let sp_full = if sp_clause.is_empty() {
                    String::new()
                } else {
                    format!("{sp_clause} {p}")
                };
                let _ = writeln!(
                    nb,
                    "\t\tiifname \"br-lan\" oifname != \"br-lan\" {p}{sp_full} dport {dp_s} counter ct mark set 0x5300fffe comment \"SQM_RULE:L7_App_Policy_Drop\""
                );
            }
        }
    }
    nb.push_str(
        "\t\tct mark 0x5300fffe meta l4proto tcp counter reject with tcp reset comment \"SQM_RULE:L7_App_Policy_Drop\"\n\
         \t\tct mark 0x5300fffe counter drop comment \"SQM_RULE:L7_App_Policy_Drop\"\n\
         \t\tether saddr @zte_mac_block counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip saddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip daddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip6 saddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip6 daddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tether saddr @zte_mac_noquic udp dport 443 counter reject comment \"SQM_RULE:QUIC_Fallback_SNI\"\n\
         \t\tether saddr @zte_mac_nodoh meta l4proto { tcp, udp } th dport 853 counter drop comment \"SQM_RULE:DoT_Guard_Block\"\n\
         \t}\n",
    );

    if !is_smart {
        nb.push_str("}\n");
        append_mac_nft_set_elements(&mut nb, eff, arps, leases, neigh6, false);
        return nb;
    }

    nb.push_str(
        "\tchain classify {\n\
         \t\ttype filter hook forward priority mangle - 5; policy accept;\n\
         \t\tether saddr @zte_mac_vip counter ct mark set 0x530038d9 comment \"SQM_RULE:MAC_VIP_Priority\"\n",
    );

    if wan_sec
        .map(|w| w.get_bool("preset_wifi_calling", true))
        .unwrap_or(true)
    {
        nb.push_str("\t\tudp dport { 500, 4500 } ct mark == 0 counter ct mark set 0x530008d0 comment \"SQM_RULE:WiFi_Calling\"\n");
    }
    if wan_sec
        .map(|w| w.get_bool("preset_cloud_gaming", true))
        .unwrap_or(true)
    {
        nb.push_str(
            "\t\tudp dport { 8000-8010, 47998-48010, 49003-49006 } ct mark == 0 counter ct mark set 0x530028d1 comment \"SQM_RULE:Cloud_Gaming\"\n\
             \t\ttcp dport { 47984, 47989, 48010 } ct mark == 0 counter ct mark set 0x530028d1 comment \"SQM_RULE:Cloud_Gaming\"\n",
        );
    }

    if let Some(d) = doc {
        for r in &d.secs {
            if r.stype != "rule" || !r.get_bool("enabled", true) {
                continue;
            }
            let rname = r.get("name", "Rule");
            let fam = r.get("family", "any");
            let proto = r.get("proto", "any");
            let sip = r.get("src_ip", "");
            let dip = r.get("dst_ip", "");
            let sp = r.get("src_port", "");
            let dp = r.get("dst_port", "");
            let dscp = r.get("dscp", "");
            let tgt = r.get("target", "q1");
            let mark = rule_target_ctmark(tgt);

            let safe_name: String = rname
                .bytes()
                .filter(|&c| c != b'"' && c != b'\\' && (0x20..=0x7e).contains(&c))
                .take(47)
                .map(|b| b as char)
                .collect();
            let display_name = if safe_name.is_empty() {
                "Rule"
            } else {
                safe_name.as_str()
            };

            let norm_dscp = if !dscp.is_empty() {
                match format_dscp(dscp) {
                    Some(nd) => nd,
                    None => {
                        stderr_cb(&format!(
                            "sqm-npu-ctl: skipping malformed UCI rule '{display_name}'\n"
                        ));
                        continue;
                    }
                }
            } else {
                String::new()
            };

            let malformed = (!sp.is_empty() && !valid_port_spec(sp))
                || (!dp.is_empty() && !valid_port_spec(dp))
                || (!sip.is_empty()
                    && !valid_nft_addr_expr(sip, false)
                    && !valid_nft_addr_expr(sip, true))
                || (!dip.is_empty()
                    && !valid_nft_addr_expr(dip, false)
                    && !valid_nft_addr_expr(dip, true));
            if malformed {
                stderr_cb(&format!(
                    "sqm-npu-ctl: skipping malformed UCI rule '{display_name}'\n"
                ));
                continue;
            }

            for fv in 0..2 {
                let is_v6 = fv == 1;
                if fam.eq_ignore_ascii_case("ipv4") && is_v6 {
                    continue;
                }
                if fam.eq_ignore_ascii_case("ipv6") && !is_v6 {
                    continue;
                }
                if !sip.is_empty() && !valid_nft_addr_expr(sip, is_v6) {
                    continue;
                }
                if !dip.is_empty() && !valid_nft_addr_expr(dip, is_v6) {
                    continue;
                }
                if sip.starts_with('@') {
                    let last = sip.as_bytes()[sip.len() - 1];
                    if (last == b'4' && is_v6) || (last == b'6' && !is_v6) {
                        continue;
                    }
                }
                if dip.starts_with('@') {
                    let last = dip.as_bytes()[dip.len() - 1];
                    if (last == b'4' && is_v6) || (last == b'6' && !is_v6) {
                        continue;
                    }
                }
                if sip.is_empty()
                    && dip.is_empty()
                    && norm_dscp.is_empty()
                    && fam.eq_ignore_ascii_case("any")
                    && is_v6
                {
                    continue;
                }

                let protos: &[Option<&str>] = if proto.eq_ignore_ascii_case("tcp") {
                    &[Some("tcp")]
                } else if proto.eq_ignore_ascii_case("udp") {
                    &[Some("udp")]
                } else if proto.eq_ignore_ascii_case("tcp_udp") || !sp.is_empty() || !dp.is_empty()
                {
                    &[Some("tcp"), Some("udp")]
                } else {
                    &[None]
                };

                for &pr in protos {
                    nb.push_str("\t\t");
                    if sip.is_empty()
                        && dip.is_empty()
                        && norm_dscp.is_empty()
                        && !fam.eq_ignore_ascii_case("any")
                    {
                        let _ = write!(nb, "meta nfproto {}", if is_v6 { "ipv6" } else { "ipv4" });
                    }
                    append_nft_addr_match(&mut nb, is_v6, "saddr", sip);
                    append_nft_addr_match(&mut nb, is_v6, "daddr", dip);
                    if !norm_dscp.is_empty() {
                        let _ = write!(
                            nb,
                            " {} dscp {}",
                            if is_v6 { "ip6" } else { "ip" },
                            norm_dscp
                        );
                    }
                    if let Some(p_kw) = pr {
                        let _ = write!(nb, " {p_kw}");
                        append_nft_port_match(&mut nb, "sport", sp);
                        append_nft_port_match(&mut nb, "dport", dp);
                    }
                    let _ = writeln!(
                        nb,
                        " counter ct mark set 0x{mark:08x} comment \"SQM_RULE:{display_name}\""
                    );
                }
            }
        }
    }

    let _ = wan_sec;
    nb.push_str("\t}\n}\n");
    append_mac_nft_set_elements(&mut nb, eff, arps, leases, neigh6, true);
    nb
}

pub struct ApplyParams {
    pub upload: u32,
    pub download: u32,
    pub is_smart: bool,
    pub ds_mode: u32,
    pub ds_bt_pct: u32,
    pub ds_bulk_pct: u32,
    pub ds_bt_kbps: u32,
    pub ds_bulk_kbps: u32,
    pub sens: u32,
}

pub fn is_smart_profile(wan: Option<&UciSec>) -> bool {
    wan.map(|w| !w.get("profile", "smart").eq_ignore_ascii_case("balanced"))
        .unwrap_or(true)
}

pub fn compute_apply_params(wan: &UciSec) -> ApplyParams {
    let upload = wan.get_u32("upload", 0);
    let download = wan.get_u32("download", 0);
    let is_smart = is_smart_profile(Some(wan));

    let sens_s = wan.get("sensitivity", "medium");
    let sens = if sens_s.eq_ignore_ascii_case("high") {
        2
    } else if sens_s.eq_ignore_ascii_case("conservative") {
        0
    } else {
        1
    };

    let ds_s = wan.get("ds_bt_mode", "auto");
    let ds_mode = if ds_s.eq_ignore_ascii_case("off") {
        0
    } else if ds_s.eq_ignore_ascii_case("police") {
        1
    } else if ds_s.eq_ignore_ascii_case("software") {
        2
    } else {
        3
    };

    let ds_bt_pct = wan.get_u32("ds_bt_percent", 65).min(100);
    let ds_bulk_pct = wan.get_u32("ds_bulk_percent", 85).min(100);

    let mut ds_bt_kbps = if download > 0 && (ds_mode == 1 || ds_mode == 3) {
        ((download as u64 * ds_bt_pct as u64) / 100) as u32
    } else {
        0
    };
    if ds_bt_kbps > 0 && ds_bt_kbps < 64 {
        ds_bt_kbps = 64;
    }

    let mut ds_bulk_kbps = if download > 0 && ds_bulk_pct > 0 && ds_bulk_pct < 100 {
        ((download as u64 * ds_bulk_pct as u64) / 100) as u32
    } else {
        0
    };
    if ds_bulk_kbps > 0 && ds_bulk_kbps < 128 {
        ds_bulk_kbps = 128;
    }

    ApplyParams {
        upload,
        download,
        is_smart,
        ds_mode,
        ds_bt_pct,
        ds_bulk_pct,
        ds_bt_kbps,
        ds_bulk_kbps,
        sens,
    }
}

pub fn parse_u8_mask_str(s: Option<&str>, fallback: u8) -> u8 {
    let Some(raw) = s else {
        return fallback;
    };
    let t = raw.trim();
    if t.is_empty() || t.starts_with('-') || t.starts_with('+') {
        return fallback;
    }
    let parsed = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() {
            None
        } else {
            u64::from_str_radix(hex, 16).ok()
        }
    } else {
        t.parse::<u64>().ok()
    };
    match parsed {
        Some(v) if v <= 255 => v as u8,
        _ => fallback,
    }
}

pub fn resolve_strict_mask_uci(wan: Option<&UciSec>, is_smart: bool) -> u8 {
    if !is_smart {
        return 0;
    }
    let Some(w) = wan else {
        return 0;
    };
    let strict_mask = w
        .get_opt("strict_mask")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sm| parse_u8_mask_str(Some(sm), 0))
        .unwrap_or(0);
    if strict_mask != 0 {
        strict_mask
    } else if w.get_bool("strict_q0", false) {
        0x01
    } else {
        0
    }
}

pub fn parse_q_caps_pct_uci_checked(wan: Option<&UciSec>) -> Result<[u32; 8], String> {
    let mut out = [0u32; 8];
    let Some(w) = wan else {
        return Ok(out);
    };
    let q0_def = match w
        .get_opt("q0_cap_percent")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => crate::parse::parse_u32_strict(raw, 0, 100)
            .ok_or_else(|| format!("q0_cap_percent '{raw}' (expected 0..=100)"))?,
        None => 25,
    };
    out[0] = q0_def;
    let raw = w.get("wan_q_caps_pct", "").trim();
    if raw.is_empty() {
        return Ok(out);
    }
    let mut parsed = [0u32; 8];
    let mut idx = 0usize;
    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
        if tok.is_empty() {
            continue;
        }
        if idx >= 8 {
            return Err(format!("wan_q_caps_pct '{raw}' has more than 8 entries"));
        }
        let Some(pv) = crate::parse::parse_u32_strict(tok, 0, 100) else {
            return Err(format!(
                "wan_q_caps_pct entry '{tok}' (expected integer 0..=100)"
            ));
        };
        parsed[idx] = pv;
        idx += 1;
    }
    if idx == 0 {
        return Err(format!(
            "wan_q_caps_pct '{raw}' must contain 1..=8 entries (got 0)"
        ));
    }
    Ok(parsed)
}

pub fn parse_q_caps_pct_uci(wan: Option<&UciSec>) -> [u32; 8] {
    match parse_q_caps_pct_uci_checked(wan) {
        Ok(caps) => caps,
        Err(_) => {
            let mut out = [0u32; 8];
            if let Some(w) = wan {
                out[0] = w.get_u32("q0_cap_percent", 25).min(100);
            }
            out
        }
    }
}

fn default_pon_wrr_weights(sp_mask: u8) -> [u32; 8] {
    const DEF_W: [u32; 8] = [64, 64, 64, 32, 16, 16, 8, 4];
    let mut out = [0u32; 8];
    for q in 0..8 {
        out[q] = if (sp_mask & (1u8 << q)) != 0 {
            0
        } else {
            DEF_W[q]
        };
    }
    out
}

pub fn parse_pon_wrr_weights_uci_checked(s: Option<&str>, sp_mask: u8) -> Result<[u32; 8], String> {
    let Some(raw) = s.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(default_pon_wrr_weights(sp_mask));
    };
    let mut out = default_pon_wrr_weights(sp_mask);
    let mut idx = 0usize;
    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
        if tok.is_empty() {
            continue;
        }
        if idx >= 8 {
            return Err(format!("pon_wrr_weights '{raw}' has more than 8 entries"));
        }
        let Some(wv) = crate::parse::parse_u32_strict(tok, 0, 127) else {
            return Err(format!(
                "pon_wrr_weights entry '{tok}' (expected integer 0..=127)"
            ));
        };
        out[idx] = wv;
        idx += 1;
    }
    if idx == 0 {
        return Err(format!(
            "pon_wrr_weights '{raw}' must contain 1..=8 entries (got 0)"
        ));
    }
    // FG-SQM6-25: enforce disjoint SP/WRR covering all 8 T-CONT queues
    for q in 0..8 {
        if (sp_mask & (1u8 << q)) != 0 {
            out[q] = 0;
        } else if out[q] == 0 {
            out[q] = 1;
        }
    }
    Ok(out)
}

pub fn parse_pon_wrr_weights_uci(s: Option<&str>, sp_mask: u8) -> [u32; 8] {
    parse_pon_wrr_weights_uci_checked(s, sp_mask).unwrap_or_else(|_| default_pon_wrr_weights(sp_mask))
}

pub const MIN_PCQ_RATE_KBPS: u32 = 64;
pub const MAX_PCQ_RATE_KBPS: u32 = 10_000_000;

pub fn validate_pcq_pair(dir: &str, cir: u32, pir: u32) -> Result<(), String> {
    if cir != 0 && !(MIN_PCQ_RATE_KBPS..=MAX_PCQ_RATE_KBPS).contains(&cir) {
        return Err(format!(
            "pcq_{dir}_cir_kbps ({cir}) must be 0 or {MIN_PCQ_RATE_KBPS}..={MAX_PCQ_RATE_KBPS}"
        ));
    }
    if pir != 0 && !(MIN_PCQ_RATE_KBPS..=MAX_PCQ_RATE_KBPS).contains(&pir) {
        return Err(format!(
            "pcq_{dir}_pir_kbps ({pir}) must be 0 or {MIN_PCQ_RATE_KBPS}..={MAX_PCQ_RATE_KBPS}"
        ));
    }
    if cir > 0 && pir == 0 {
        return Err(format!(
            "pcq_{dir}_pir_kbps must be > 0 when pcq_{dir}_cir_kbps={cir} > 0"
        ));
    }
    if pir > 0 && cir > pir {
        return Err(format!(
            "pcq_{dir}_cir_kbps ({cir}) must be <= pcq_{dir}_pir_kbps ({pir})"
        ));
    }
    Ok(())
}

/// Encode an 8-queue SP/WRR split across the 4 hardware stage-2 SECSCH groups (0x28340).
/// Every Q0..Q7 bit appears in exactly one group byte of `op.cap_raw` so TX never stalls.
pub fn encode_pon_secsch_op(sp_qmask: u8, q_w: &[u32; 8], op: &mut ZteNpuQosOpReqV6) {
    let mut m = [0u32; 4];
    op.weights[0] = 0x100;
    op.weights[1] = 0x100;
    op.weights[2] = 0x100;
    op.weights[3] = 0x100;

    if sp_qmask == 0xff {
        op.cap_raw = 0x0000_00ff;
        op.strict_mask = 0x01;
        return;
    }
    if sp_qmask == 0x00 {
        op.cap_raw = 0xc030_0c03;
        op.strict_mask = 0x00;
        for s in 0..4 {
            let wsum = q_w[s * 2].saturating_add(q_w[s * 2 + 1]);
            op.weights[s] = if wsum != 0 { wsum } else { 1 };
        }
        return;
    }

    // Mount SP queues on stage-2 secsch 0 and partition WRR queues across secsch 1..3
    m[0] = sp_qmask as u32;
    op.strict_mask = 0x01;

    let mut wrr_q = [0usize; 8];
    let mut k = 0usize;
    for q in 0..8usize {
        if (sp_qmask & (1u8 << q)) == 0 {
            wrr_q[k] = q;
            k += 1;
        }
    }
    let n_grp = k.min(3);
    for g in 0..n_grp {
        let start = (g * k) / n_grp;
        let end = ((g + 1) * k) / n_grp;
        let mut wsum = 0u32;
        for &q in &wrr_q[start..end] {
            m[1 + g] |= 1u32 << q;
            wsum = wsum.saturating_add(q_w[q]);
        }
        op.weights[1 + g] = if wsum != 0 { wsum } else { 1 };
    }
    op.cap_raw = m[0] | (m[1] << 8) | (m[2] << 16) | (m[3] << 24);
}

#[allow(clippy::too_many_arguments)]
pub fn build_apply_kcmd_prefix(
    doc: &UciDoc,
    wan: &UciSec,
    params: &ApplyParams,
    wan_l3: &str,
    tz_min: i32,
    pols: &[ParsedMacPol],
    stage_enabled_zero: bool,
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    build_apply_kcmd_prefix_with_ikuai(
        doc,
        &[],
        wan,
        params,
        wan_l3,
        tz_min,
        pols,
        stage_enabled_zero,
        stderr_cb,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_apply_kcmd_prefix_with_ikuai(
    doc: &UciDoc,
    ikuai_pols: &[IkuaiOafAppPolicy],
    wan: &UciSec,
    params: &ApplyParams,
    wan_l3: &str,
    tz_min: i32,
    pols: &[ParsedMacPol],
    stage_enabled_zero: bool,
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    let mut kcmd = String::with_capacity(4096);
    let safe_wan_l3 = if !wan_l3.is_empty() && (wan_l3 == "auto" || valid_ifname(wan_l3)) {
        wan_l3
    } else {
        "auto"
    };

    let enabled_clause = if stage_enabled_zero { " enabled=0" } else { "" };
    let mut pcq_up_cir = wan.get_u32("pcq_up_cir_kbps", 0).min(MAX_PCQ_RATE_KBPS);
    let pcq_up_pir = wan.get_u32("pcq_up_pir_kbps", 0).min(MAX_PCQ_RATE_KBPS);
    let mut pcq_dn_cir = wan.get_u32("pcq_down_cir_kbps", 0).min(MAX_PCQ_RATE_KBPS);
    let pcq_dn_pir = wan.get_u32("pcq_down_pir_kbps", 0).min(MAX_PCQ_RATE_KBPS);
    if let Err(msg) = validate_pcq_pair("up", pcq_up_cir, pcq_up_pir) {
        stderr_cb(&format!("sqm-npu-ctl: invalid {msg}, clamping CIR\n"));
        pcq_up_cir = pcq_up_pir;
    }
    if let Err(msg) = validate_pcq_pair("down", pcq_dn_cir, pcq_dn_pir) {
        stderr_cb(&format!("sqm-npu-ctl: invalid {msg}, clamping CIR\n"));
        pcq_dn_cir = pcq_dn_pir;
    }
    let _ = write!(
        kcmd,
        "config wan_dev={}{} sensitivity={} obs_pkts={} \
         bw_up_kbps={} bw_down_kbps={} tz_offset_min={} \
         ds_bt_mode={} ds_bt_rate_kbps={} ds_bulk_rate_kbps={} \
         elephant_mb={} port_ttl={} p2p_ttl={} trust_dscp={} \
         wash_dscp_up={} wash_dscp_down={} udp_game_max_pps={} \
         ack_demote_ratio={} \
         pcq_up_cir_kbps={} pcq_up_pir_kbps={} \
         pcq_down_cir_kbps={} pcq_down_pir_kbps={}\nwhitelist clear\nmac-policy clear\n",
        safe_wan_l3,
        enabled_clause,
        params.sens,
        wan.get_u32("obs_pkts", 12),
        params.upload,
        params.download,
        tz_min,
        params.ds_mode,
        params.ds_bt_kbps,
        params.ds_bulk_kbps,
        wan.get_u32("elephant_mb", 24),
        wan.get_u32("port_ttl", 300),
        wan.get_u32("p2p_ttl", 180),
        wan.get_u32("trust_dscp", 1),
        if wan.get_bool("wash_dscp_up", true) { 1 } else { 0 },
        if wan.get_bool("wash_dscp_down", false) { 1 } else { 0 },
        wan.get_u32("udp_game_max_pps", 450),
        wan.get_u32("ack_demote_ratio", 20),
        pcq_up_cir,
        pcq_up_pir,
        pcq_dn_cir,
        pcq_dn_pir,
    );

    for o in &wan.opts {
        if o.key == "whitelist_ip" && !o.val.is_empty() {
            if !valid_ip_or_cidr(&o.val, true) {
                stderr_cb(&format!(
                    "sqm-npu-ctl: skipping invalid whitelist_ip '{}'\n",
                    o.val
                ));
                continue;
            }
            let _ = writeln!(kcmd, "whitelist add {}", o.val);
        }
    }

    for p in pols {
        if !params.is_smart && p.action != 1 {
            continue;
        }
        emit_kernel_mac_policy_line(&mut kcmd, p);
    }

    if params.is_smart {
        emit_kernel_app_limits_with_ikuai(doc, ikuai_pols, &mut kcmd);
    } else {
        kcmd.push_str("flow-cap clear-l7\n");
    }

    kcmd
}

pub fn build_autorate_args_content(
    wan: &UciSec,
    params: &ApplyParams,
    wan_phys: &str,
    lan_ports: &[String],
) -> Option<String> {
    let dl_use_plcr = wan.get("dl_pipe_mode", "plcr") != "ssch";
    let ecn_ce_mark = wan.get_bool("ecn_ce_mark", true);
    let ecn_cir_pct = wan.get_u32("ecn_cir_pct", 85).clamp(50, 100);
    build_autorate_args_content_v6(
        wan,
        params,
        wan_phys,
        lan_ports,
        dl_use_plcr,
        ecn_ce_mark,
        ecn_cir_pct,
    )
}

pub fn build_autorate_args_content_v6(
    wan: &UciSec,
    params: &ApplyParams,
    wan_phys: &str,
    lan_ports: &[String],
    dl_use_plcr: bool,
    ecn_ce_mark: bool,
    ecn_cir_pct: u32,
) -> Option<String> {
    let q_caps = parse_q_caps_pct_uci(Some(wan));
    build_autorate_args_content_v6_with_caps(
        wan,
        params,
        wan_phys,
        lan_ports,
        dl_use_plcr,
        ecn_ce_mark,
        ecn_cir_pct,
        &q_caps,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_autorate_args_content_v6_with_caps(
    wan: &UciSec,
    params: &ApplyParams,
    wan_phys: &str,
    lan_ports: &[String],
    dl_use_plcr: bool,
    ecn_ce_mark: bool,
    ecn_cir_pct: u32,
    q_caps_pct: &[u32; 8],
) -> Option<String> {
    if !params.is_smart || !wan.get_bool("autorate", false) || (params.upload == 0 && params.download == 0) {
        return None;
    }
    let mut lan_csv = String::new();
    for lp in lan_ports {
        if !valid_ifname(lp) {
            continue;
        }
        if !lan_csv.is_empty() {
            lan_csv.push(',');
        }
        lan_csv.push_str(lp);
    }

    let raw_refl = wan.get(
        "autorate_reflectors",
        "223.5.5.5 119.29.29.29 114.114.114.114",
    );
    let mut refl_clean = String::new();
    let mut rcnt = 0usize;
    for rt in raw_refl.split(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | ',' | ';')) {
        if rt.is_empty() || rcnt >= 8 {
            continue;
        }
        if !valid_ip_or_cidr(rt, false) {
            continue;
        }
        let add_len = if rcnt > 0 { 1 + rt.len() } else { rt.len() };
        if refl_clean.len() + add_len >= 255 {
            break;
        }
        if rcnt > 0 {
            refl_clean.push(' ');
        }
        refl_clean.push_str(rt);
        rcnt += 1;
    }
    if rcnt == 0 {
        refl_clean.push_str("223.5.5.5 119.29.29.29 114.114.114.114");
    }

    let mut min_pct = wan.get_u32("autorate_min_pct", 35).clamp(10, 100);
    let max_pct = wan.get_u32("autorate_max_pct", 105).clamp(10, 120);
    if min_pct > max_pct {
        min_pct = max_pct;
    }
    let safe_wan_phys = if params.upload > 0 && !wan_phys.is_empty() && valid_ifname(wan_phys) {
        wan_phys
    } else {
        "none"
    };
    let safe_lan_csv = if params.download > 0 && !lan_csv.is_empty() {
        lan_csv.as_str()
    } else {
        "none"
    };
    let ar_q0_pct = q_caps_pct[0].min(100);
    let ar_caps_csv = q_caps_pct
        .iter()
        .map(|p| p.min(&100).to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ecn_pct = ecn_cir_pct.clamp(50, 100);

    Some(format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        safe_wan_phys,
        safe_lan_csv,
        params.upload,
        params.download,
        refl_clean,
        wan.get_u32("autorate_inc_ms", 5),
        wan.get_u32("autorate_dec_ms", 12),
        min_pct,
        max_pct,
        params.ds_mode,
        params.ds_bt_pct,
        params.ds_bulk_pct,
        ar_q0_pct,
        if dl_use_plcr { 1 } else { 0 },
        if ecn_ce_mark { 1 } else { 0 },
        ecn_pct,
        ar_caps_csv
    ))
}

// ---------------------------------------------------------------------------
// P0-04 Patch 317 `ct mark` Ownership Contract Verification
// ---------------------------------------------------------------------------

/// Patch 317 SQM `ct mark` upper 16-bit signature prefix (`[31:16] = 0x5300`, keeping
/// bits `[23:16]` (`0x00FF_0000`, Tailscale `mangle PREROUTING` mask) strictly ZERO!).
pub const PATCH317_CT_PREFIX_MASK: u32 = 0xFFFF_0000;
pub const PATCH317_CT_PREFIX: u32 = 0x5300_0000;
/// Tailscale `mangle PREROUTING` conntrack mark mask (`ct mark & 0x00ff0000 != 0`).
pub const TAILSCALE_CT_MARK_MASK: u32 = 0x00FF_0000;
/// Patch 317 metadata byte `[15:8]` (obs_pkts / FIN_* / classification origin tag).
pub const PATCH317_CT_META_MASK: u32 = 0x0000_FF00;
/// Patch 317 flags `[7:3]` (EXEMPT | PINNED | BT | FAST | FINAL).
pub const PATCH317_CT_FLAGS_MASK: u32 = 0x0000_00F8;
/// Patch 317 hardware queue index `[2:0]` (Q0..Q7).
pub const PATCH317_CT_QUEUE_MASK: u32 = 0x0000_0007;

const _: () = assert!((PATCH317_CT_PREFIX & TAILSCALE_CT_MARK_MASK) == 0);

/// Audit summary confirming `table inet zte_sqm` strictly writes only Patch 317 `0x5300_xxxx`
/// values onto `ct mark` (with `(mark & 0x00ff_0000) == 0`) and NEVER mutates packet-level
/// `meta mark` (owned by routing/VPN/proxy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqmCtMarkAudit {
    pub ct_mark_writes: usize,
    pub meta_mark_writes: usize,
    pub queues_referenced_mask: u8,
}

/// Validate that a raw 32-bit `ct mark` carries the Patch 317 `0x5300` signature prefix
/// and leaves Tailscale's `0x00FF_0000` mask strictly zero.
pub fn is_valid_patch317_sqm_ctmark(mark: u32) -> bool {
    (mark & PATCH317_CT_PREFIX_MASK) == PATCH317_CT_PREFIX
        && (mark & TAILSCALE_CT_MARK_MASK) == 0
}

/// Statically audit generated `table inet zte_sqm` nftables output for P0-04 metadata isolation:
/// 1. Every `ct mark set 0x...` writes a valid Patch 317 `0x5300_xxxx` mark (`& 0x00ff_0000 == 0`).
/// 2. Zero `meta mark set` statements exist (multi-WAN/VPN/proxy `meta mark` is never clobbered).
pub fn audit_sqm_nft_ct_mark_isolation(nft_text: &str) -> Result<SqmCtMarkAudit, Vec<String>> {
    let mut errs = Vec::new();
    let mut ct_mark_writes = 0usize;
    let mut meta_mark_writes = 0usize;
    let mut queues_referenced_mask = 0u8;

    for (idx, raw_line) in nft_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.contains("meta mark set") {
            meta_mark_writes += 1;
            errs.push(format!(
                "line {line_no}: SQM table must never write packet-level meta mark: {line}"
            ));
        }
        if let Some(pos) = line.find("ct mark set ") {
            ct_mark_writes += 1;
            let after = &line[pos + "ct mark set ".len()..];
            let tok = after.split_whitespace().next().unwrap_or("");
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                match u32::from_str_radix(hex, 16) {
                    Ok(v) => {
                        if !is_valid_patch317_sqm_ctmark(v) {
                            errs.push(format!(
                                "line {line_no}: non-Patch-317 ct mark 0x{v:08x} (missing 0x5300 prefix)"
                            ));
                        } else {
                            queues_referenced_mask |= 1u8 << ((v & PATCH317_CT_QUEUE_MASK) as u8);
                        }
                    }
                    Err(_) => errs.push(format!("line {line_no}: invalid ct mark literal '{tok}'")),
                }
            } else {
                errs.push(format!(
                    "line {line_no}: non-literal ct mark expression '{tok}'"
                ));
            }
        }
    }

    if errs.is_empty() {
        Ok(SqmCtMarkAudit {
            ct_mark_writes,
            meta_mark_writes,
            queues_referenced_mask,
        })
    } else {
        Err(errs)
    }
}

#[cfg(test)]
mod pass3_policy_tests {
    use super::*;

    #[test]
    fn app_rule_block_queue_override_and_ignore_compile_cleanly() {
        use crate::oaf::ZoafDb;
        let mut db = ZoafDb::new();
        db.upsert_app(5002, 1, false, "Game");
        db.upsert_app(5018, 4, false, "Video");
        db.add_domain("game.example.cn", 4, 1, 5002, false);
        db.add_domain("video.example.cn", 5, 4, 5018, false);
        db.add_sig("v5018", 17, 0, 0, 1935, 1936, "", "", "", 5, 4, 5018, false);

        let doc = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             config app_rule 'r_blk'\n\toption enabled '1'\n\toption app_id '5018'\n\toption action 'block'\n\
             config app_rule 'r_prio'\n\toption enabled '1'\n\toption app_id '5002'\n\toption action 'prioritize'\n\toption queue 'Q1'\n\
             config app_limit 'al_all_a5018'\n\toption enabled '1'\n\toption app_id '5018'\n\toption up_kbps '500'\n\
             config app_rule 'r_ign'\n\toption enabled '1'\n\toption app_id '5018'\n\toption action 'ignore'\n",
        );
        // ignore suppresses matching app_limit
        assert!(collect_uci_app_limits(&doc).is_empty());

        let doc_blk = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             config app_rule 'r_blk'\n\toption enabled '1'\n\toption app_id '5018'\n\toption action 'block'\n\
             config app_rule 'r_prio'\n\toption enabled '1'\n\toption app_id '5002'\n\toption action 'prioritize'\n\toption queue 'Q1'\n",
        );
        let ov = build_app_rule_oaf_overrides(&doc_blk, Some(&db));
        assert!(ov.has_block);
        assert!(ov.kcmd_overrides.contains("domain add game.example.cn q1 @1:1:5002"));
        assert!(ov.dns_overrides.iter().any(|(d, s)| d == "video.example.cn" && *s == "zte_app_block"));
        assert_eq!(ov.blocked_ports.len(), 1);

        let mut oaf_cmd = "oaf begin\noaf commit\n".to_string();
        let mut dns_buf = "nftset=/game.example.cn/4#inet#zte_sqm#zte_q44,6#inet#zte_sqm#zte_q46\n".to_string();
        apply_oaf_app_rule_overrides(&mut oaf_cmd, &mut dns_buf, &ov);
        assert!(oaf_cmd.starts_with("oaf begin\ndomain add game.example.cn q1 @1:1:5002\noaf commit\n"));
        assert!(
            !dns_buf.contains("game.example.cn"),
            "QoS queue overrides must not emit dnsmasq nftset= lines: {dns_buf}"
        );
        assert!(dns_buf.contains("nftset=/video.example.cn/4#inet#zte_sqm#zte_app_block4,6#inet#zte_sqm#zte_app_block6"));

        let nft = build_nft_table_with_app_blocks(
            Some(&doc_blk),
            doc_blk.find_named(Some("wan"), Some("wan")),
            true,
            &[],
            &[],
            &[],
            &[],
            &ov.blocked_ports,
            &mut |_| {},
        );
        assert!(nft.contains("set zte_app_block4 { type ipv4_addr; flags timeout; timeout 2h; }"));
        assert!(nft.contains("set zte_app_block6 { type ipv6_addr; flags timeout; timeout 2h; }"));
        assert!(!nft.contains("flags interval"), "zte_app_block sets must be pure O(1) hash sets:\n{nft}");
        assert!(!nft.contains("set zte_q04"), "redundant QoS rbtree sets must be omitted:\n{nft}");
        assert!(!nft.contains("@zte_game4"), "redundant QoS classify rules must be omitted:\n{nft}");
        assert!(nft.contains("ip daddr @zte_app_block4 counter ct mark set 0x5300fffe"));
        assert!(nft.contains(
            "iifname \"br-lan\" oifname != \"br-lan\" udp dport 1935-1936 counter ct mark set 0x5300fffe"
        ));
        assert!(audit_sqm_nft_ct_mark_isolation(&nft).is_ok());
    }

    #[test]
    fn balanced_profile_resolves_zero_strict_mask() {
        let doc = UciDoc::parse(
            "config wan 'wan'\n\toption profile 'balanced'\n\toption strict_q0 '1'\n\toption strict_mask '0x03'\n",
        );
        let wan = doc.find_named(Some("wan"), Some("wan"));
        assert!(!is_smart_profile(wan));
        assert_eq!(resolve_strict_mask_uci(wan, is_smart_profile(wan)), 0);

        let doc_smart = UciDoc::parse(
            "config wan 'wan'\n\toption profile 'smart'\n\toption strict_q0 '1'\n\toption strict_mask '0'\n",
        );
        let wan_s = doc_smart.find_named(Some("wan"), Some("wan"));
        assert!(is_smart_profile(wan_s));
        assert_eq!(resolve_strict_mask_uci(wan_s, is_smart_profile(wan_s)), 1);
    }

    #[test]
    fn legacy_short_caps_and_wrr_and_pcq_floor() {
        let doc_caps = UciDoc::parse(
            "config wan 'wan'\n\toption q0_cap_percent '25'\n\toption wan_q_caps_pct '0, 40'\n",
        );
        assert_eq!(
            parse_q_caps_pct_uci_checked(doc_caps.find_named(Some("wan"), Some("wan"))).unwrap(),
            [0, 40, 0, 0, 0, 0, 0, 0]
        );
        let doc_caps_one = UciDoc::parse("config wan 'wan'\n\toption wan_q_caps_pct '35'\n");
        assert_eq!(
            parse_q_caps_pct_uci_checked(doc_caps_one.find_named(Some("wan"), Some("wan"))).unwrap(),
            [35, 0, 0, 0, 0, 0, 0, 0]
        );
        for bad in ["1 2 3 4 5 6 7 8 9", "-1, 40", "abc, 40", "101, 40", ",,,"] {
            let d = UciDoc::parse(&format!("config wan 'wan'\n\toption wan_q_caps_pct '{bad}'\n"));
            assert!(
                parse_q_caps_pct_uci_checked(d.find_named(Some("wan"), Some("wan"))).is_err(),
                "expected error for wan_q_caps_pct='{bad}'"
            );
        }

        // Short legacy pon_wrr_weights tail-pads from default_pon_wrr_weights(sp_mask).
        assert_eq!(
            parse_pon_wrr_weights_uci_checked(Some("0, 0, 50"), 0x03).unwrap(),
            [0, 0, 50, 32, 16, 16, 8, 4]
        );
        assert_eq!(
            parse_pon_wrr_weights_uci_checked(Some("10, 20, 0"), 0x03).unwrap(),
            [0, 0, 1, 32, 16, 16, 8, 4]
        );
        for bad in ["1 2 3 4 5 6 7 8 9", "1, -2", "1, abc", "1, 128", ",,,"] {
            assert!(
                parse_pon_wrr_weights_uci_checked(Some(bad), 0x03).is_err(),
                "expected error for pon_wrr_weights='{bad}'"
            );
        }

        // PCQ floor matches kernel 64 kbps minimum (0 allowed, 1..=63 rejected).
        assert!(validate_pcq_pair("up", 0, 0).is_ok());
        assert!(validate_pcq_pair("up", 64, 64).is_ok());
        assert!(validate_pcq_pair("up", 0, 64).is_ok());
        assert!(validate_pcq_pair("up", 10_000_000, 10_000_000).is_ok());
        assert!(validate_pcq_pair("up", 10, 30).is_err());
        assert!(validate_pcq_pair("up", 63, 100).is_err());
        assert!(validate_pcq_pair("down", 0, 63).is_err());
        assert!(validate_pcq_pair("down", 64, 10_000_001).is_err());
    }
}
