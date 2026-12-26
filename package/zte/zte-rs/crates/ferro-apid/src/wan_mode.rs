// SPDX-License-Identifier: GPL-2.0-only
//! Fast WAN operating mode switcher (`router` PPPoE/DHCP ↔ `bridge` optical modem bridge).
//!
//! Design invariants:
//! - Losslessly edits `/etc/config/network` (preserving every untouched line verbatim, including
//!   special-character PPPoE passwords, `ipv6`, `keepalive`, `lan`, `fttr0`, and comments).
//! - Switching to `bridge` NEVER deletes saved `wan`/`wan6` PPPoE credentials or VLAN tags;
//!   it only sets `auto='0'` and `disabled='1'` so switching back to `router` restores dialing
//!   with zero re-entry.
//! - Strictly whitelists `bridge_port` to `lan1..=lan5` and refuses to empty `br-lan`, keeping
//!   the remaining 4 LAN ports + `fttr0` + Wi-Fi on `br-lan` so management access is never lost.
//! - Zero external crates, zero AI/MCP, never echoes plaintext passwords in API responses or logs,
//!   and strips `LD_PRELOAD` before spawning live OpenWrt tools.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ferro_common::tx::{
    cleanup_active_manifest_and_backups, kill_verified_pid, monotonic_ms, read_manifest,
    realtime_sec, tx_dir_path,
};
use zte_npu_ctl::npu_ctl::LinuxNpuCtl;
use zte_npu_ctl::wan_ports::{
    flush_wan_binding, resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs,
    WanBindingResolveError, WanLineIdentity,
};
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::sys::is_live_openwrt_sysroot;
use crate::infra::tx::{
    commit_timed_tx, confirm_tx, lock_tx, rollback_tx, ReloadHook, SysfsBaseline, TxBundle,
    TxCommitResult, TxFileChange, TxLockGuard, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_network_uci;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const ALLOWED_BRIDGE_PORTS: [&str; 5] = ["lan1", "lan2", "lan3", "lan4", "lan5"];
pub const DEFAULT_BRIDGE_PORT: &str = "lan1";
pub const DEFAULT_BRIDGE_VLAN_MODE: &str = "untag";
pub const DEFAULT_LAN_IP: &str = "192.168.10.1";
const BRIDGE_DEV_SECTION: &str = "wan_bridge_dev";
const BRIDGE_DEV_NAME: &str = "br-wan-bridge";
const BRIDGE_IFACE_SECTION: &str = "wan_bridge";
#[allow(dead_code)]
pub(crate) const NET_TX_DIR: &str = ferro_common::tx::TX_DIR_REL;
pub(crate) const NET_TX_TIMEOUT_SECS: u64 = ferro_common::tx::DEFAULT_TX_TIMEOUT_SECS;

pub(crate) struct NetworkWriteGuard(#[allow(dead_code)] TxLockGuard);

pub(crate) fn lock_network_write(sysroot: Option<&Path>) -> Result<NetworkWriteGuard, String> {
    lock_tx(sysroot)
        .map(NetworkWriteGuard)
        .map_err(|e| e.message)
}

#[derive(Clone, Debug)]
pub(crate) enum UciEntry {
    Option {
        key: String,
        val: String,
        raw: Option<String>,
    },
    List {
        key: String,
        val: String,
        raw: Option<String>,
    },
    Raw(String),
}

#[derive(Clone, Debug)]
pub(crate) struct UciSection {
    header_raw: String,
    pub(crate) stype: String,
    pub(crate) name: Option<String>,
    entries: Vec<UciEntry>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UciDocument {
    preamble: Vec<String>,
    pub(crate) sections: Vec<UciSection>,
}

fn format_uci_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('\'');
    for ch in val.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Strictly parse one UCI token (single-quoted, double-quoted, or bare word) and return
/// `Ok(Some((decoded_value, remaining_slice)))`, `Ok(None)` at end/comment, or `Err` on
/// unterminated quotes or dangling escape backslashes.
fn parse_uci_token_strict(input: &str) -> Result<Option<(String, &str)>, String> {
    let s = input.trim_start_matches([' ', '\t']);
    if s.is_empty() || s.starts_with('#') {
        return Ok(None);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err("unterminated single-quoted string".to_string());
                }
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\\' {
                        if i + 1 >= bytes.len() {
                            return Err("dangling escape inside double-quoted string".to_string());
                        }
                        i += 1;
                    }
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err("unterminated double-quoted string".to_string());
                }
            }
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return Err("dangling escape backslash".to_string());
                }
                i += 1;
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            b' ' | b'\t' | b'\r' | b'\n' => break,
            _ => {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Ok(Some((out, &s[i..])))
}

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl UciSection {
    fn new_named(stype: &str, name: &str) -> Self {
        Self {
            header_raw: format!("config {stype} {}", format_uci_value(name)),
            stype: stype.to_string(),
            name: Some(name.to_string()),
            entries: Vec::new(),
        }
    }

    pub(crate) fn new_anon(stype: &str) -> Self {
        Self {
            header_raw: format!("config {stype}"),
            stype: stype.to_string(),
            name: None,
            entries: Vec::new(),
        }
    }

    pub(crate) fn get_option(&self, key: &str) -> Option<&str> {
        let mut found = None;
        for e in &self.entries {
            if let UciEntry::Option { key: k, val, .. } = e {
                if k == key {
                    found = Some(val.as_str());
                }
            }
        }
        found
    }

    pub(crate) fn get_list(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in &self.entries {
            match e {
                UciEntry::List { key: k, val, .. } if k == key => out.push(val.clone()),
                UciEntry::Option { key: k, val, .. } if k == key => {
                    for tok in val.split_ascii_whitespace() {
                        if !tok.is_empty() {
                            out.push(tok.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub(crate) fn delete_option(&mut self, key: &str) {
        self.entries.retain(|e| match e {
            UciEntry::Option { key: k, .. } | UciEntry::List { key: k, .. } => k != key,
            UciEntry::Raw(_) => true,
        });
    }

    pub(crate) fn set_option(&mut self, key: &str, val: &str) {
        for e in &mut self.entries {
            if let UciEntry::Option {
                key: k,
                val: v,
                raw,
            } = e
            {
                if k == key {
                    *v = val.to_string();
                    *raw = None;
                    return;
                }
            }
        }
        let insert_idx = self
            .entries
            .iter()
            .rposition(|e| !matches!(e, UciEntry::Raw(r) if r.trim().is_empty()))
            .map(|i| i + 1)
            .unwrap_or(self.entries.len());
        self.entries.insert(
            insert_idx,
            UciEntry::Option {
                key: key.to_string(),
                val: val.to_string(),
                raw: None,
            },
        );
    }

    pub(crate) fn set_list(&mut self, key: &str, values: &[String]) {
        let first_pos = self.entries.iter().position(|e| match e {
            UciEntry::List { key: k, .. } | UciEntry::Option { key: k, .. } => k == key,
            UciEntry::Raw(_) => false,
        });
        self.entries.retain(|e| match e {
            UciEntry::List { key: k, .. } | UciEntry::Option { key: k, .. } => k != key,
            UciEntry::Raw(_) => true,
        });
        let insert_at = first_pos.unwrap_or_else(|| {
            self.entries
                .iter()
                .rposition(|e| !matches!(e, UciEntry::Raw(r) if r.trim().is_empty()))
                .map(|i| i + 1)
                .unwrap_or(self.entries.len())
        });
        for (offset, val) in values.iter().enumerate() {
            self.entries.insert(
                insert_at + offset,
                UciEntry::List {
                    key: key.to_string(),
                    val: val.clone(),
                    raw: None,
                },
            );
        }
    }
}

impl UciDocument {
    pub(crate) fn parse_strict(raw: &str) -> Result<Self, String> {
        if raw.trim().is_empty() {
            return Err("network UCI is empty".to_string());
        }
        if let Some(bad) = raw.chars().find(|c| c.is_control() && !matches!(*c, '\t' | '\n' | '\r')) {
            return Err(format!("invalid control character 0x{:02x}", bad as u32));
        }
        let mut doc = Self::default();
        for (idx, raw_line) in raw.lines().enumerate() {
            let lineno = idx + 1;
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                match doc.sections.last_mut() {
                    Some(sec) => sec.entries.push(UciEntry::Raw(line.to_string())),
                    None => doc.preamble.push(line.to_string()),
                }
                continue;
            }
            let kw_end = trimmed.find(|c: char| c == ' ' || c == '\t').unwrap_or(trimmed.len());
            let (kw, rest) = (&trimmed[..kw_end], &trimmed[kw_end..]);
            let tok = |s| parse_uci_token_strict(s).map_err(|e| format!("line {lineno}: {e}"));
            match kw {
                "config" => {
                    let Some((stype, after)) = tok(rest)? else {
                        return Err(format!("line {lineno}: missing section type"));
                    };
                    if !is_valid_uci_ident(&stype) {
                        return Err(format!("line {lineno}: invalid section type '{stype}'"));
                    }
                    let name = match tok(after)? {
                        Some((n, tail)) if !n.is_empty() => {
                            if let Some((extra, _)) = tok(tail)? {
                                return Err(format!("line {lineno}: trailing token '{extra}'"));
                            }
                            Some(n)
                        }
                        Some(_) => return Err(format!("line {lineno}: empty section name")),
                        None => None,
                    };
                    doc.sections.push(UciSection { header_raw: line.to_string(), stype, name, entries: Vec::new() });
                }
                "option" | "list" => {
                    let sec = doc.sections.last_mut().ok_or_else(|| format!("line {lineno}: orphan {kw}"))?;
                    let Some((key, after)) = tok(rest)? else {
                        return Err(format!("line {lineno}: missing key in {kw}"));
                    };
                    if !is_valid_uci_ident(&key) {
                        return Err(format!("line {lineno}: invalid {kw} key '{key}'"));
                    }
                    let Some((val, tail)) = tok(after)? else {
                        return Err(format!("line {lineno}: missing value for {kw} '{key}'"));
                    };
                    if let Some((extra, _)) = tok(tail)? {
                        return Err(format!("line {lineno}: trailing token '{extra}'"));
                    }
                    let raw = Some(line.to_string());
                    sec.entries.push(if kw == "option" {
                        UciEntry::Option { key, val, raw }
                    } else {
                        UciEntry::List { key, val, raw }
                    });
                }
                _ => return Err(format!("line {lineno}: unknown directive '{kw}'")),
            }
        }
        Ok(doc)
    }

    pub(crate) fn parse(text: &str) -> Self {
        let mut doc = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("config ").or_else(|| trimmed.strip_prefix("config\t")) {
                if let Ok(Some((stype, after))) = parse_uci_token_strict(rest) {
                    let name = parse_uci_token_strict(after).ok().flatten().map(|(n, _)| n);
                    doc.sections.push(UciSection { header_raw: line.to_string(), stype, name, entries: Vec::new() });
                    continue;
                }
            }
            if let Some(sec) = doc.sections.last_mut() {
                let kv = trimmed
                    .strip_prefix("option ").or_else(|| trimmed.strip_prefix("option\t")).map(|r| (true, r))
                    .or_else(|| trimmed.strip_prefix("list ").or_else(|| trimmed.strip_prefix("list\t")).map(|r| (false, r)));
                if let Some((is_opt, rest)) = kv {
                    if let Ok(Some((key, after))) = parse_uci_token_strict(rest) {
                        let val = parse_uci_token_strict(after).ok().flatten().map(|(v, _)| v).unwrap_or_default();
                        let raw = Some(line.to_string());
                        sec.entries.push(if is_opt { UciEntry::Option { key, val, raw } } else { UciEntry::List { key, val, raw } });
                        continue;
                    }
                }
                sec.entries.push(UciEntry::Raw(line.to_string()));
            } else {
                doc.preamble.push(line.to_string());
            }
        }
        doc
    }

    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.preamble {
            out.push_str(line);
            out.push('\n');
        }
        for (idx, sec) in self.sections.iter().enumerate() {
            if idx > 0 && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(&sec.header_raw);
            out.push('\n');
            for entry in &sec.entries {
                match entry {
                    UciEntry::Option {
                        raw: Some(r), ..
                    }
                    | UciEntry::List {
                        raw: Some(r), ..
                    }
                    | UciEntry::Raw(r) => {
                        out.push_str(r);
                        out.push('\n');
                    }
                    UciEntry::Option {
                        key,
                        val,
                        raw: None,
                    } => {
                        out.push_str(&format!("\toption {key} {}\n", format_uci_value(val)));
                    }
                    UciEntry::List {
                        key,
                        val,
                        raw: None,
                    } => {
                        out.push_str(&format!("\tlist {key} {}\n", format_uci_value(val)));
                    }
                }
            }
        }
        out
    }

    pub(crate) fn canonical_ref(&self, target_idx: usize) -> String {
        let sec = &self.sections[target_idx];
        if let Some(ref name) = sec.name {
            if !name.is_empty() && !name.starts_with('@') {
                return name.clone();
            }
        }
        let type_idx = self.sections[..target_idx]
            .iter()
            .filter(|s| s.stype == sec.stype)
            .count();
        format!("@{}[{type_idx}]", sec.stype)
    }

    pub(crate) fn remove_section_at(&mut self, idx: usize) {
        if idx < self.sections.len() {
            self.sections.remove(idx);
        }
    }

    fn find_named(&self, stype: &str, name: &str) -> Option<&UciSection> {
        self.sections
            .iter()
            .find(|s| s.stype == stype && s.name.as_deref() == Some(name))
    }

    fn find_named_mut(&mut self, stype: &str, name: &str) -> Option<&mut UciSection> {
        self.sections
            .iter_mut()
            .find(|s| s.stype == stype && s.name.as_deref() == Some(name))
    }

    fn find_device_by_name(&self, dev_name: &str) -> Option<&UciSection> {
        self.sections
            .iter()
            .find(|s| s.stype == "device" && s.get_option("name") == Some(dev_name))
    }

    fn find_device_by_name_mut(&mut self, dev_name: &str) -> Option<&mut UciSection> {
        self.sections
            .iter_mut()
            .find(|s| s.stype == "device" && s.get_option("name") == Some(dev_name))
    }
}

pub(crate) fn network_uci_path(sysroot: Option<&Path>) -> PathBuf {
    match sysroot {
        Some(root) => root.join("etc/config/network"),
        None => PathBuf::from("/etc/config/network"),
    }
}

fn is_truthy(val: Option<&str>) -> bool {
    matches!(val, Some("1" | "true" | "yes" | "on"))
}

fn is_allowed_bridge_port(port: &str) -> bool {
    ALLOWED_BRIDGE_PORTS.contains(&port)
}

fn split_device_vlan(dev: &str) -> (String, String) {
    let trimmed = dev.trim();
    if trimmed.is_empty() {
        return ("pon".to_string(), String::new());
    }
    if let Some((base, suffix)) = trimmed.rsplit_once('.') {
        if !base.is_empty() && !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return (base.to_string(), suffix.to_string());
        }
    }
    (trimmed.to_string(), String::new())
}

fn insert_port_ordered(ports: &mut Vec<String>, port: &str) {
    if ports.iter().any(|p| p == port) {
        return;
    }
    if let Some(target_rank) = ALLOWED_BRIDGE_PORTS.iter().position(|&p| p == port) {
        for (idx, existing) in ports.iter().enumerate() {
            if let Some(existing_rank) = ALLOWED_BRIDGE_PORTS.iter().position(|&p| p == existing) {
                if existing_rank > target_rank {
                    ports.insert(idx, port.to_string());
                    return;
                }
            } else {
                // Insert LAN port ahead of non-LAN ports (e.g. fttr0) to match stock ordering.
                ports.insert(idx, port.to_string());
                return;
            }
        }
    }
    ports.push(port.to_string());
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanModeState {
    pub mode: String,
    pub wan_proto: String,
    pub wan_device: String,
    pub wan_base_device: String,
    pub wan_vlan: String,
    pub wan_username: String,
    pub has_wan_password: bool,
    pub wan_disabled: bool,
    pub bridge_port: String,
    pub bridge_vlan_mode: String,
    pub bridge_upstream: String,
    pub lan_ip: String,
    pub br_lan_ports: Vec<String>,
    pub available_ports: Vec<String>,
}

fn inspect_wan_mode(doc: &UciDocument, sysroot: Option<&Path>) -> WanModeState {
    let wan = doc.find_named("interface", "wan");
    let wan_proto = wan
        .and_then(|s| s.get_option("proto"))
        .unwrap_or("")
        .to_string();
    let wan_device = wan
        .and_then(|s| s.get_option("device").or_else(|| s.get_option("ifname")))
        .unwrap_or("pon")
        .to_string();
    let (wan_base_device, wan_vlan) = split_device_vlan(&wan_device);
    let wan_username = wan
        .and_then(|s| s.get_option("username"))
        .unwrap_or("")
        .to_string();
    let has_wan_password = wan
        .and_then(|s| s.get_option("password"))
        .is_some_and(|p| !p.is_empty());
    let wan_disabled = wan.is_some_and(|s| {
        is_truthy(s.get_option("disabled")) || s.get_option("auto") == Some("0")
    });

    let lan_ip = doc
        .find_named("interface", "lan")
        .and_then(|s| {
            s.get_option("ipaddr").map(|v| v.to_string()).or_else(|| {
                s.get_list("ipaddr")
                    .into_iter()
                    .next()
                    .map(|cidr| cidr.split('/').next().unwrap_or(&cidr).to_string())
            })
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_LAN_IP.to_string());

    let other_bridge_ports =
        crate::domains_net::ports_occupied_by_other_bridges(doc, &["br-lan", BRIDGE_DEV_NAME]);
    let br_lan_ports = doc
        .find_device_by_name("br-lan")
        .map(|s| s.get_list("ports"))
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !other_bridge_ports.contains_key(p.split(':').next().unwrap_or(p).trim()))
        .collect();
    let available_ports = ALLOWED_BRIDGE_PORTS
        .iter()
        .filter(|&&p| {
            crate::domains_net::is_port_available_for_wan_bridge(doc, sysroot, p).is_ok()
        })
        .map(|&p| p.to_string())
        .collect();

    let wan_bridge_if = doc.find_named("interface", BRIDGE_IFACE_SECTION);
    let wan_bridge_dev = doc
        .find_named("device", BRIDGE_DEV_SECTION)
        .or_else(|| doc.find_device_by_name(BRIDGE_DEV_NAME));

    let bridge_active = wan_bridge_if.is_some_and(|iface| {
        !is_truthy(iface.get_option("disabled"))
            && iface.get_option("auto") != Some("0")
            && (iface.get_option("device") == Some(BRIDGE_DEV_NAME) || wan_bridge_dev.is_some())
    });

    let detected_port = wan_bridge_if
        .and_then(|s| s.get_option("ferro_bridge_port"))
        .filter(|p| is_allowed_bridge_port(p))
        .map(|s| s.to_string())
        .or_else(|| {
            wan_bridge_dev.and_then(|d| {
                d.get_list("ports")
                    .into_iter()
                    .find(|p| is_allowed_bridge_port(p))
            })
        });

    let detected_vlan_mode = wan_bridge_if
        .and_then(|s| s.get_option("ferro_bridge_vlan_mode"))
        .filter(|m| matches!(*m, "untag" | "passthrough"))
        .map(|s| s.to_string())
        .or_else(|| {
            wan_bridge_dev.map(|d| {
                let has_tagged = d
                    .get_list("ports")
                    .iter()
                    .any(|p| !is_allowed_bridge_port(p) && p.contains('.'));
                if has_tagged {
                    "untag".to_string()
                } else {
                    "passthrough".to_string()
                }
            })
        });

    let bridge_port = detected_port.unwrap_or_else(|| DEFAULT_BRIDGE_PORT.to_string());
    let bridge_vlan_mode =
        detected_vlan_mode.unwrap_or_else(|| DEFAULT_BRIDGE_VLAN_MODE.to_string());

    let bridge_upstream = if bridge_active {
        wan_bridge_dev
            .and_then(|d| {
                d.get_list("ports")
                    .into_iter()
                    .find(|p| !is_allowed_bridge_port(p))
            })
            .unwrap_or_else(|| {
                if bridge_vlan_mode == "passthrough" || wan_vlan.is_empty() {
                    wan_base_device.clone()
                } else {
                    format!("{wan_base_device}.{wan_vlan}")
                }
            })
    } else if bridge_vlan_mode == "passthrough" || wan_vlan.is_empty() {
        wan_base_device.clone()
    } else {
        format!("{wan_base_device}.{wan_vlan}")
    };

    WanModeState {
        mode: if bridge_active {
            "bridge".to_string()
        } else {
            "router".to_string()
        },
        wan_proto,
        wan_device,
        wan_base_device,
        wan_vlan,
        wan_username,
        has_wan_password,
        wan_disabled,
        bridge_port,
        bridge_vlan_mode,
        bridge_upstream,
        lan_ip,
        br_lan_ports,
        available_ports,
    }
}

fn is_pon_device(dev: &str) -> bool {
    let t = dev.trim();
    t == "pon" || t.starts_with("pon.")
}

fn is_pon_or_macvlan_over_pon(doc: &UciDocument, dev: &str) -> bool {
    let mut cur = dev.trim();
    for _ in 0..8 {
        if cur.is_empty() {
            return false;
        }
        if is_pon_device(cur) {
            return true;
        }
        let next = doc
            .find_device_by_name(cur)
            .filter(|d| d.get_option("type") == Some("macvlan"))
            .and_then(|d| d.get_option("ifname"))
            .map(str::trim);
        match next {
            Some(parent) if parent != cur => cur = parent,
            _ => return false,
        }
    }
    false
}

fn collect_secondary_pon_wans(doc: &UciDocument) -> Vec<String> {
    let mut paused: Vec<String> = Vec::new();
    let mut bases: Vec<String> = Vec::new();
    for s in &doc.sections {
        if s.stype != "interface" {
            continue;
        }
        let Some(ref name) = s.name else {
            continue;
        };
        if matches!(name.as_str(), "wan" | "wan6" | "lan" | "loopback" | BRIDGE_IFACE_SECTION)
            || name.starts_with("zte_iptv_")
        {
            continue;
        }
        if s.get_option("proto") == Some("none") {
            continue;
        }
        if is_truthy(s.get_option("disabled")) || s.get_option("auto") == Some("0") {
            continue;
        }
        let dev = s.get_option("device").or_else(|| s.get_option("ifname")).unwrap_or("");
        if is_pon_or_macvlan_over_pon(doc, dev) {
            bases.push(name.clone());
            paused.push(name.clone());
        }
    }
    for s in &doc.sections {
        if s.stype != "interface" {
            continue;
        }
        let Some(ref name) = s.name else {
            continue;
        };
        if paused.contains(name)
            || matches!(name.as_str(), "wan" | "wan6" | "lan" | "loopback" | BRIDGE_IFACE_SECTION)
            || name.starts_with("zte_iptv_")
        {
            continue;
        }
        if is_truthy(s.get_option("disabled")) || s.get_option("auto") == Some("0") {
            continue;
        }
        let dev = s.get_option("device").or_else(|| s.get_option("ifname")).unwrap_or("");
        if let Some(target) = dev.strip_prefix('@') {
            if bases.iter().any(|b| b == target) {
                paused.push(name.clone());
            }
        }
    }
    paused
}

const L2BR_EPON_PARAM: &str = "/sys/module/npu_pon/parameters/l2br_epon_untagged";
const L2BR_GPON_PARAM: &str = "/sys/module/npu_pon/parameters/l2br_gpon_untagged";

fn normalize_l2br_param(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "Y" | "y" | "1" => Some("Y"),
        "N" | "n" | "0" => Some("N"),
        _ => None,
    }
}

fn collect_l2br_sysfs_baselines(sysroot: Option<&Path>) -> Vec<SysfsBaseline> {
    let mut out = Vec::new();
    for abs in [L2BR_EPON_PARAM, L2BR_GPON_PARAM] {
        let p = resolve_in_sysroot(sysroot, abs);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Some(norm) = normalize_l2br_param(&raw) {
                out.push(SysfsBaseline::new(abs, norm));
            }
        }
    }
    out
}

fn reset_l2br_untagged_params(sysroot: Option<&Path>) -> (bool, bool) {
    let reset_one = |abs: &str| -> bool {
        let p = resolve_in_sysroot(sysroot, abs);
        if !p.exists() {
            return false;
        }
        fs::write(&p, "N\n").is_ok()
    };
    (reset_one(L2BR_EPON_PARAM), reset_one(L2BR_GPON_PARAM))
}

fn apply_switch_to_bridge(
    doc: &mut UciDocument,
    sysroot: Option<&Path>,
    bridge_port: &str,
    bridge_vlan_mode: &str,
) -> Result<Vec<String>, (u16, &'static str, String)> {
    if !is_allowed_bridge_port(bridge_port) {
        return Err((
            400,
            "VALIDATION_ERROR",
            "bridge_port must be one of lan1..lan5".to_string(),
        ));
    }
    if !matches!(bridge_vlan_mode, "untag" | "passthrough") {
        return Err((
            400,
            "VALIDATION_ERROR",
            "bridge_vlan_mode must be 'untag' or 'passthrough'".to_string(),
        ));
    }
    crate::domains_net::is_port_available_for_wan_bridge(doc, sysroot, bridge_port)?;

    let prev_state = inspect_wan_mode(doc, sysroot);
    let prev_bridged_port = if prev_state.mode == "bridge" && prev_state.bridge_port != bridge_port
    {
        Some(prev_state.bridge_port.clone())
    } else {
        None
    };

    let upstream_port = if bridge_vlan_mode == "passthrough" || prev_state.wan_vlan.is_empty() {
        prev_state.wan_base_device.clone()
    } else {
        format!("{}.{}", prev_state.wan_base_device, prev_state.wan_vlan)
    };

    // Update br-lan ports: return any previously bridged port (if changing ports and still free)
    // and remove the newly selected bridge_port, refusing to leave br-lan without management ports.
    let other_bridge_ports =
        crate::domains_net::ports_occupied_by_other_bridges(doc, &["br-lan", BRIDGE_DEV_NAME]);
    let br_lan = doc.find_device_by_name_mut("br-lan").ok_or_else(|| {
        (
            409,
            "CONFLICT",
            "br-lan bridge device not found in /etc/config/network".to_string(),
        )
    })?;
    let mut ports = br_lan.get_list("ports");
    if let Some(ref old_p) = prev_bridged_port {
        if !other_bridge_ports.contains_key(old_p.as_str()) {
            insert_port_ordered(&mut ports, old_p);
        }
    }
    ports.retain(|p| p != bridge_port);
    if ports.is_empty() {
        return Err((
            409,
            "CONFLICT",
            "refusing to remove the last port from br-lan (would lose management access)"
                .to_string(),
        ));
    }
    br_lan.set_list("ports", &ports);

    let mut paused_wans: Vec<String> = doc
        .find_named("interface", BRIDGE_IFACE_SECTION)
        .and_then(|s| s.get_option("ferro_paused_wans"))
        .map(|raw| {
            raw.split_ascii_whitespace()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    for extra in collect_secondary_pon_wans(doc) {
        if !paused_wans.iter().any(|p| p == &extra) {
            paused_wans.push(extra);
        }
    }

    // Pause wan, wan6, and any secondary WANs bound to pon/pon.* WITHOUT deleting saved credentials.
    if let Some(wan) = doc.find_named_mut("interface", "wan") {
        wan.set_option("auto", "0");
        wan.set_option("disabled", "1");
    }
    if let Some(wan6) = doc.find_named_mut("interface", "wan6") {
        wan6.set_option("auto", "0");
        wan6.set_option("disabled", "1");
    }
    for name in &paused_wans {
        if let Some(sec) = doc.find_named_mut("interface", name) {
            sec.set_option("auto", "0");
            sec.set_option("disabled", "1");
        }
    }

    // Replace/create wan_bridge_dev and wan_bridge sections cleanly.
    doc.sections.retain(|s| {
        !(s.stype == "device"
            && (s.name.as_deref() == Some(BRIDGE_DEV_SECTION)
                || s.get_option("name") == Some(BRIDGE_DEV_NAME)))
            && !(s.stype == "interface" && s.name.as_deref() == Some(BRIDGE_IFACE_SECTION))
    });

    let mut bridge_dev = UciSection::new_named("device", BRIDGE_DEV_SECTION);
    bridge_dev.set_option("name", BRIDGE_DEV_NAME);
    bridge_dev.set_option("type", "bridge");
    bridge_dev.set_option("igmp_snooping", "0");
    bridge_dev.set_option("stp", "0");
    let is_bare_pon = upstream_port == "pon";
    bridge_dev.set_list("ports", &[upstream_port, bridge_port.to_string()]);
    doc.sections.push(bridge_dev);

    let mut bridge_iface = UciSection::new_named("interface", BRIDGE_IFACE_SECTION);
    bridge_iface.set_option("proto", "none");
    bridge_iface.set_option("device", BRIDGE_DEV_NAME);
    bridge_iface.set_option("auto", "1");
    bridge_iface.set_option("ferro_bridge_port", bridge_port);
    bridge_iface.set_option("ferro_bridge_vlan_mode", bridge_vlan_mode);
    if is_bare_pon {
        bridge_iface.set_option("l2br_untagged", "1");
    }
    if !paused_wans.is_empty() {
        bridge_iface.set_option("ferro_paused_wans", &paused_wans.join(" "));
    }
    doc.sections.push(bridge_iface);

    Ok(paused_wans)
}

fn apply_switch_to_router(
    doc: &mut UciDocument,
    sysroot: Option<&Path>,
) -> Result<(), (u16, &'static str, String)> {
    let prev = inspect_wan_mode(doc, sysroot);
    let port_to_restore = doc
        .find_named("interface", BRIDGE_IFACE_SECTION)
        .and_then(|s| s.get_option("ferro_bridge_port"))
        .filter(|p| is_allowed_bridge_port(p))
        .map(|s| s.to_string())
        .or_else(|| {
            doc.find_named("device", BRIDGE_DEV_SECTION)
                .or_else(|| doc.find_device_by_name(BRIDGE_DEV_NAME))
                .and_then(|d| {
                    d.get_list("ports")
                        .into_iter()
                        .find(|p| is_allowed_bridge_port(p))
                })
        })
        .or_else(|| {
            if prev.mode == "bridge" {
                Some(prev.bridge_port)
            } else {
                None
            }
        });

    let paused_wans: Vec<String> = doc
        .find_named("interface", BRIDGE_IFACE_SECTION)
        .and_then(|s| s.get_option("ferro_paused_wans"))
        .map(|raw| {
            raw.split_ascii_whitespace()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    doc.sections.retain(|s| {
        !(s.stype == "interface" && s.name.as_deref() == Some(BRIDGE_IFACE_SECTION))
            && !(s.stype == "device"
                && (s.name.as_deref() == Some(BRIDGE_DEV_SECTION)
                    || s.get_option("name") == Some(BRIDGE_DEV_NAME)))
    });

    if let Some(port) = port_to_restore {
        let other_bridge_ports =
            crate::domains_net::ports_occupied_by_other_bridges(doc, &["br-lan", BRIDGE_DEV_NAME]);
        if !other_bridge_ports.contains_key(port.as_str()) {
            if let Some(br_lan) = doc.find_device_by_name_mut("br-lan") {
                let mut ports = br_lan.get_list("ports");
                insert_port_ordered(&mut ports, &port);
                br_lan.set_list("ports", &ports);
            }
        }
    }

    if let Some(wan) = doc.find_named_mut("interface", "wan") {
        wan.set_option("auto", "1");
        wan.set_option("disabled", "0");
    }
    if let Some(wan6) = doc.find_named_mut("interface", "wan6") {
        wan6.set_option("auto", "1");
        wan6.set_option("disabled", "0");
    }
    for name in &paused_wans {
        if let Some(sec) = doc.find_named_mut("interface", name) {
            sec.set_option("auto", "1");
            sec.set_option("disabled", "0");
        }
    }

    Ok(())
}

pub(crate) fn validate_rendered_network_uci(raw: &str) -> Result<(), String> {
    let doc = UciDocument::parse_strict(raw)?;
    let lan = doc
        .find_named("interface", "lan")
        .ok_or_else(|| "rendered network UCI missing interface 'lan'".to_string())?;
    let dev = lan
        .get_option("device")
        .or_else(|| lan.get_option("ifname"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "interface 'lan' missing management device".to_string())?;
    let base = split_device_vlan(dev).0;
    if doc.find_device_by_name(dev).is_none() && doc.find_device_by_name(&base).is_none() {
        return Err(format!("missing device section for '{base}'"));
    }
    Ok(())
}

pub(crate) fn read_network_uci_strict(net_path: &Path) -> Result<(String, UciDocument), String> {
    let raw = fs::read_to_string(net_path).map_err(|e| format!("read {}: {e}", net_path.display()))?;
    let doc = UciDocument::parse_strict(&raw).map_err(|e| format!("invalid UCI {}: {e}", net_path.display()))?;
    Ok((raw, doc))
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetTxHandle {
    pub tx_id: String,
    pub deadline_sec: u64,
    pub remaining_sec: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetTxStatus {
    pub tx_id: String,
    pub deadline_sec: u64,
    pub remaining_sec: u64,
    pub phase: String,
    pub detail: Option<String>,
}

/// Thin compatibility delegation onto `crate::infra::tx::commit_timed_tx`.
#[allow(dead_code)]
pub(crate) fn begin_net_tx(
    sysroot: Option<&Path>,
    net_path: &Path,
    baseline_raw: &str,
    live: bool,
) -> Result<NetTxHandle, String> {
    if baseline_raw.trim().is_empty() {
        return Err("network baseline is empty".to_string());
    }
    let bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", net_path, baseline_raw, 0))
        .with_hook(ReloadHook::Network)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
    let res = commit_timed_tx(sysroot, &bundle, |_| Ok(()), || Ok(())).map_err(|e| e.message)?;
    Ok(NetTxHandle {
        tx_id: res.tx_id,
        deadline_sec: res.deadline_sec,
        remaining_sec: res.deadline_remaining_s,
    })
}

/// Thin compatibility delegation: detached Rust `ferro-ops tx-watchdog` is spawned directly by
/// `crate::infra::tx::commit_timed_tx`.
#[allow(dead_code)]
pub(crate) fn spawn_net_tx_watchdog(
    _sysroot: Option<&Path>,
    _tx: &NetTxHandle,
    _live: bool,
) -> Result<(), String> {
    Ok(())
}

/// Disarm and clear the active v2 transaction manifest if its `tx_id` matches.
pub(crate) fn abort_net_tx(sysroot: Option<&Path>, tx_id: &str) {
    let Ok(_guard) = lock_tx(sysroot) else {
        return;
    };
    let tx_dir = tx_dir_path(sysroot);
    if let Ok(Some(m)) = read_manifest(&tx_dir) {
        if m.tx_id == tx_id {
            let _ = kill_verified_pid(m.watchdog_pid, m.watchdog_start_ticks);
            cleanup_active_manifest_and_backups(&tx_dir);
        }
    }
}

/// Read active unexpired v2 transaction status directly from `manifest.json` using monotonic time.
pub(crate) fn net_tx_status(sysroot: Option<&Path>) -> Option<NetTxStatus> {
    let tx_dir = tx_dir_path(sysroot);
    let m = read_manifest(&tx_dir).ok()??;
    let now_mono = monotonic_ms();
    if m.deadline_mono_ms == 0 || now_mono >= m.deadline_mono_ms {
        return None;
    }
    let rem_ms = m.deadline_mono_ms - now_mono;
    let rem_s = (rem_ms.saturating_add(999) / 1_000).max(1);
    Some(NetTxStatus {
        tx_id: m.tx_id,
        deadline_sec: realtime_sec().saturating_add(rem_s),
        remaining_sec: rem_s,
        phase: "applied".to_string(),
        detail: None,
    })
}

/// Thin delegation onto `crate::infra::tx::confirm_tx`.
pub(crate) fn confirm_net_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
) -> Result<String, (u16, &'static str, String)> {
    confirm_tx(sysroot, req_tx_id, Some("net_tx"))
        .map(|res| res.tx_id)
        .map_err(Into::into)
}

/// Thin delegation onto `crate::infra::tx::rollback_tx`.
pub(crate) fn rollback_net_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
    _live: bool,
) -> Result<String, (u16, &'static str, String)> {
    rollback_tx(sysroot, req_tx_id, Some("net_tx"))
        .map(|res| res.tx_id)
        .map_err(Into::into)
}

#[allow(dead_code)]
pub(crate) fn run_uci_revert_network() -> Result<(), String> {
    run_uci_network_cmd("revert")
}

#[allow(dead_code)]
pub(crate) fn restore_network_with_errors(
    net_path: &Path,
    orig_raw: &str,
    live: bool,
) -> Result<(), String> {
    write_atomic_preserve_mode(net_path, orig_raw)?;
    if !live {
        return Ok(());
    }
    let _ = run_uci_revert_network();
    let res = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/network", &["reload"], 10_000);
    crate::live_hw::invalidate_live_caches_for_pkg("network");
    match res {
        Ok((0, _, _)) => Ok(()),
        Ok((code, _, stderr)) => Err(format!("rollback reload exited {code}: {}", stderr.trim())),
        Err(e) => Err(format!("rollback reload failed: {e}")),
    }
}

#[allow(dead_code)]
pub(crate) fn write_atomic_preserve_mode(path: &Path, content: &str) -> Result<(), String> {
    let mode = fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    crate::infra::sys::write_atomic_mode(path, content.as_bytes(), mode)
}

/// Preserves existing file mode (defaults to `0o600` when creating anew) so network configs
/// carrying PPPoE credentials are never widened to world-readable permissions.
#[allow(dead_code)]
pub(crate) fn write_atomic_0644(path: &Path, content: &str) -> Result<(), String> {
    write_atomic_preserve_mode(path, content)
}

#[allow(dead_code)]
fn run_uci_network_cmd(sub: &str) -> Result<(), String> {
    let out = Command::new("uci")
        .args([sub, "network"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("uci {sub} network: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("uci {sub} network failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

#[allow(dead_code)]
pub(crate) fn run_uci_commit_network() -> Result<(), String> {
    run_uci_network_cmd("commit")
}

fn flush_wan_npu_flows_live(board: &BoardCapabilities, extra_wans: &[String]) -> String {
    let fs_ops = RealTopologyFs::new();
    let ctl = LinuxNpuCtl::new();
    let mut targets: Vec<&str> = vec!["wan"];
    for w in extra_wans {
        if w != "wan" && !w.ends_with('6') && !targets.contains(&w.as_str()) {
            targets.push(w.as_str());
        }
    }
    let mut overall = "no_active_flows".to_string();
    for wan_id in targets {
        let res = match resolve_wan_binding_with_sid(&fs_ops, wan_id, None) {
            Ok(binding) => {
                let mut identity = WanLineIdentity {
                    logical_wan_id: wan_id.to_string(),
                    board_id: board.board_id.clone(),
                    lower_device: wan_id.to_string(),
                    lower_ifindex: binding.ifindex,
                    vlan_id: binding.vlan_id,
                    pppoe_session_id: binding.pppoe_sid,
                    connection_generation: 1,
                    routing_table: 100,
                    policy_generation: 1,
                    observed_wanid_mask: 0,
                };
                match flush_wan_binding(&mut identity, &ctl, true) {
                    Ok(outcome) => match outcome.convergence {
                        FlushConvergenceState::NoActiveFlows => "no_active_flows",
                        FlushConvergenceState::FlushedResyncPending => "flushed",
                        other => other.as_str(),
                    },
                    Err(_) => "failed",
                }
            }
            Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid { .. }) => {
                "ambiguous_skipped"
            }
            Err(_) => "unavailable",
        };
        if wan_id == "wan" || (res == "flushed" && overall == "no_active_flows") || res == "failed" {
            overall = res.to_string();
        }
    }
    overall
}

pub(crate) fn schedule_live_network_reload(live: bool) {
    if !live {
        return;
    }
    let _ = thread::Builder::new()
        .name("ferro-net-reload".to_string())
        .stack_size(64 * 1024)
        .spawn(|| {
            thread::sleep(Duration::from_millis(500));
            let _ = Command::new("/etc/init.d/network")
                .arg("reload")
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            crate::live_hw::invalidate_live_caches_for_pkg("network");
        });
}

fn render_wan_mode_json(
    board: &BoardCapabilities,
    st: &WanModeState,
    applied_live: Option<bool>,
    npu_flush: Option<&str>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
    pending_tx: Option<&NetTxStatus>,
) -> String {
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("mode", &st.mode);
    w.kv_str("wan_proto", &st.wan_proto);
    w.kv_str("wan_device", &st.wan_device);
    w.kv_str("wan_base_device", &st.wan_base_device);
    w.kv_str("wan_vlan", &st.wan_vlan);
    w.kv_str("wan_username", &st.wan_username);
    w.kv_bool("has_wan_password", st.has_wan_password);
    w.kv_bool("wan_disabled", st.wan_disabled);
    w.kv_str("bridge_port", &st.bridge_port);
    w.kv_str("bridge_vlan_mode", &st.bridge_vlan_mode);
    w.kv_str("bridge_upstream", &st.bridge_upstream);
    w.key("available_ports");
    w.begin_arr();
    for p in &st.available_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_str("lan_ip", &st.lan_ip);
    w.key("br_lan_ports");
    w.begin_arr();
    for p in &st.br_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(fl) = npu_flush {
        w.kv_str("npu_flush", fl);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    if let Some(t) = tx_commit {
        t.to_json_fields(&mut w);
    }
    if let Some(pt) = pending_tx {
        w.key_obj("pending_tx");
        w.kv_str("tx_id", &pt.tx_id);
        w.kv_u64("deadline_sec", pt.deadline_sec);
        w.kv_u64("remaining_sec", pt.remaining_sec);
        w.kv_u64("rollback_timeout_s", NET_TX_TIMEOUT_SECS);
        w.end_obj();
    }
    w.end_obj();
    w.into_string()
}

/// `GET /api/wan/mode` — inspect current router/bridge WAN mode from `/etc/config/network`.
pub fn handle_wan_mode_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net_path = network_uci_path(sysroot);
    let raw = fs::read_to_string(&net_path).unwrap_or_default();
    let doc = UciDocument::parse(&raw);
    let st = inspect_wan_mode(&doc, sysroot);
    let pending = net_tx_status(sysroot);
    HttpResponse::json(
        200,
        render_wan_mode_json(board, &st, None, None, None, None, pending.as_ref()),
    )
}

/// `POST /api/wan/mode` — switch cleanly between `bridge` and `router` modes (or confirm/rollback pending tx).
pub fn handle_wan_mode_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if matches!(action.as_str(), "confirm_tx" | "rollback_tx") {
        let req_tx = extract_json_string(&body, "tx_id");
        let req_kind = extract_json_string(&body, "tx_kind");
        let res = if action == "confirm_tx" {
            confirm_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
        } else {
            rollback_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
        };
        return match res {
            Ok(act) => {
                let mut w = JsonWriter::with_capacity(512);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_str("board_id", &board.board_id);
                w.kv_str("compatible", &board.compatible);
                w.kv_str("action", &action);
                w.kv_str("tx_kind", &act.tx_kind);
                w.kv_str("tx_id", &act.tx_id);
                w.kv_str("net_tx_id", &act.tx_id);
                w.kv_str("status", &act.phase);
                w.kv_str("phase", &act.phase);
                w.kv_str("state", &act.phase);
                w.kv_bool("pending", false);
                w.kv_bool("confirm_required", false);
                w.kv_bool("confirmation_required", false);
                w.kv_bool("confirmed", action == "confirm_tx");
                w.kv_bool("rolled_back", action == "rollback_tx");
                w.key_arr("domains");
                for d in &act.domains {
                    w.val_str(d);
                }
                w.end_arr();
                if let Some(ref detail) = act.detail {
                    w.kv_str("detail", detail);
                }
                w.key_obj("tx");
                w.kv_str("id", &act.tx_id);
                w.kv_str("tx_id", &act.tx_id);
                w.kv_str("kind", &act.tx_kind);
                w.kv_str("tx_kind", &act.tx_kind);
                if let Some(first) = act.domains.first() {
                    w.kv_str("domain", first);
                } else {
                    w.kv_null("domain");
                }
                w.key_arr("domains");
                for d in &act.domains {
                    w.val_str(d);
                }
                w.end_arr();
                w.kv_str("status", &act.phase);
                w.kv_str("phase", &act.phase);
                w.kv_str("state", &act.phase);
                w.kv_bool("pending", false);
                w.kv_u64("deadline_remaining_s", 0);
                w.kv_u64("remaining_secs", 0);
                w.kv_u64("rollback_timeout_s", NET_TX_TIMEOUT_SECS);
                w.end_obj();
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err(err) => err.to_http_response(request_id),
        };
    }

    let target_mode = extract_json_string(&body, "mode")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !matches!(target_mode.as_str(), "bridge" | "router") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "mode must be 'bridge' or 'router'",
            request_id,
        );
    }

    let bridge_port = extract_json_string(&body, "bridge_port")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BRIDGE_PORT.to_string());
    let bridge_vlan_mode = extract_json_string(&body, "bridge_vlan_mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BRIDGE_VLAN_MODE.to_string());

    let net_path = network_uci_path(sysroot);
    let (_raw, mut doc) = match read_network_uci_strict(&net_path) {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id);
        }
    };

    let paused_secondary = if target_mode == "bridge" {
        match apply_switch_to_bridge(&mut doc, sysroot, &bridge_port, &bridge_vlan_mode) {
            Ok(list) => list,
            Err((status, code, msg)) => return HttpResponse::error_json(status, code, &msg, request_id),
        }
    } else {
        if let Err((status, code, msg)) = apply_switch_to_router(&mut doc, sysroot) {
            return HttpResponse::error_json(status, code, &msg, request_id);
        }
        Vec::new()
    };
    if let Err((status, code, msg)) =
        crate::domains_net::validate_mgmt_bridge_candidate(&doc, sysroot)
    {
        return HttpResponse::error_json(status, code, &msg, request_id);
    }

    let rendered = doc.render();
    if let Err(e) = validate_rendered_network_uci(&rendered) {
        return HttpResponse::error_json(500, "UCI_VALIDATION_ERROR", &e, request_id);
    }

    let new_state = inspect_wan_mode(&doc, sysroot);
    let live = is_live_openwrt_sysroot(sysroot);
    let touches_l2br = (new_state.mode == "bridge" && new_state.bridge_upstream == "pon")
        || new_state.mode == "router";

    let mut bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", "/etc/config/network", rendered, 0))
        .with_hook(ReloadHook::Network)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
    if touches_l2br {
        for sb in collect_l2br_sysfs_baselines(sysroot) {
            bundle = bundle.with_sysfs(sb);
        }
    }

    let mut l2br_warn: Option<&'static str> = None;
    let mut npu_flush = if live {
        "no_active_flows".to_string()
    } else {
        "skipped_sysroot".to_string()
    };

    let tx_commit = match commit_timed_tx(
        sysroot,
        &bundle,
        |files| validate_network_uci(files, sysroot),
        || {
            if new_state.mode == "bridge" && new_state.bridge_upstream == "pon" {
                let (epon_ok, gpon_ok) = crate::live_hw::enable_l2br_untagged_params(sysroot);
                if live && !epon_ok && !gpon_ok {
                    l2br_warn = Some(
                        "；警告：未能开启 l2br_epon_untagged/l2br_gpon_untagged，硬件桥接可能回退软桥接",
                    );
                }
            } else if new_state.mode == "router" {
                let _ = reset_l2br_untagged_params(sysroot);
            }
            if live {
                npu_flush = flush_wan_npu_flows_live(board, &paused_secondary);
                schedule_live_network_reload(true);
            }
            Ok(())
        },
    ) {
        Ok(res) => res,
        Err(err) => return err.to_http_response(request_id),
    };

    let applied_live = false;
    let mut msg = if new_state.mode == "bridge" {
        format!(
            "已切换至光猫桥接模式（{} ↔ {}），请在 {} 秒内确认连通性，超时自动回滚",
            new_state.bridge_upstream,
            new_state.bridge_port.to_ascii_uppercase(),
            tx_commit.deadline_remaining_s
        )
    } else {
        format!(
            "已切换回路由拨号模式（{}），请在 {} 秒内确认连通性，超时自动回滚",
            new_state.wan_device, tx_commit.deadline_remaining_s
        )
    };
    if let Some(w) = l2br_warn {
        msg.push_str(w);
    }

    HttpResponse::json(
        200,
        render_wan_mode_json(
            board,
            &new_state,
            Some(applied_live),
            Some(&npu_flush),
            Some(&msg),
            Some(&tx_commit),
            None,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const SAMPLE_NETWORK_UCI: &str = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\tlist ipaddr '127.0.0.1/8'

config globals 'globals'
\toption ula_prefix 'fdec:ff80:3e17::/48'
\toption packet_steering '0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'lan3'
\tlist ports 'lan4'
\tlist ports 'lan5'
\tlist ports 'fttr0'
\toption vlan_filtering '0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ip6assign '60'
\toption auto '1'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
\toption defaultroute '0'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption username '01034315741'
\toption password 'S3cret'\\''Pass#41'
\toption ipv6 '1'
\toption keepalive '6 30'

config interface 'wan6'
\toption device '@wan'
\toption proto 'dhcpv6'
\toption reqaddress 'try'
\toption reqprefix 'auto'

config interface 'zx201_conduit'
\toption proto 'none'
\toption device 'eth0'

config device
\toption name 'pon'
";

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wan/mode".to_string(),
            path: "/api/wan/mode".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn setup_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/ferro_wan_mode_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(dir.join("etc/config/network"), SAMPLE_NETWORK_UCI).unwrap();
        dir
    }

    #[test]
    fn wan_mode_router_to_bridge_untag_and_back_preserves_password_and_ports() {
        let dir = setup_dir("untag_rt");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Initial GET reports router mode, has_wan_password=true, zero password leakage.
        let g0 = handle_wan_mode_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"mode\":\"router\""));
        assert!(s0.contains("\"wan_proto\":\"pppoe\""));
        assert!(s0.contains("\"wan_device\":\"pon.41\""));
        assert!(s0.contains("\"wan_vlan\":\"41\""));
        assert!(s0.contains("\"wan_username\":\"01034315741\""));
        assert!(s0.contains("\"has_wan_password\":true"));
        assert!(s0.contains("\"bridge_port\":\"lan1\""));
        assert!(s0.contains("\"bridge_vlan_mode\":\"untag\""));
        assert!(s0.contains("\"lan_ip\":\"192.168.10.1\""));
        assert!(!s0.contains("S3cret"), "password must never leak in GET response");

        // 2. Switch to bridge (untag on lan1).
        let p1 = handle_wan_mode_post(
            &make_req("{\"mode\":\"bridge\",\"bridge_port\":\"lan1\",\"bridge_vlan_mode\":\"untag\"}"),
            Some(&dir),
            &board,
            "req-1",
        );
        assert_eq!(p1.status, 200);
        let s1 = String::from_utf8_lossy(&p1.body);
        assert!(s1.contains("\"mode\":\"bridge\""));
        assert!(s1.contains("\"bridge_port\":\"lan1\""));
        assert!(s1.contains("\"bridge_vlan_mode\":\"untag\""));
        assert!(s1.contains("\"bridge_upstream\":\"pon.41\""));
        assert!(s1.contains("\"has_wan_password\":true"));
        assert!(s1.contains("\"applied_live\":false"));
        assert!(!s1.contains("S3cret"), "password must never leak in POST response");

        let net_bridge = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        let doc_bridge = UciDocument::parse(&net_bridge);
        let br_lan = doc_bridge.find_device_by_name("br-lan").unwrap();
        assert_eq!(
            br_lan.get_list("ports"),
            vec!["lan2", "lan3", "lan4", "lan5", "fttr0"]
        );
        let wan = doc_bridge.find_named("interface", "wan").unwrap();
        assert_eq!(wan.get_option("auto"), Some("0"));
        assert_eq!(wan.get_option("disabled"), Some("1"));
        assert_eq!(wan.get_option("username"), Some("01034315741"));
        assert_eq!(wan.get_option("password"), Some("S3cret'Pass#41"));
        assert_eq!(wan.get_option("ipv6"), Some("1"));
        assert_eq!(wan.get_option("keepalive"), Some("6 30"));
        let wan6 = doc_bridge.find_named("interface", "wan6").unwrap();
        assert_eq!(wan6.get_option("auto"), Some("0"));
        assert_eq!(wan6.get_option("disabled"), Some("1"));

        let bdev = doc_bridge.find_named("device", BRIDGE_DEV_SECTION).unwrap();
        assert_eq!(bdev.get_option("name"), Some(BRIDGE_DEV_NAME));
        assert_eq!(bdev.get_option("type"), Some("bridge"));
        assert_eq!(bdev.get_option("igmp_snooping"), Some("0"));
        assert_eq!(bdev.get_option("stp"), Some("0"));
        assert_eq!(bdev.get_list("ports"), vec!["pon.41", "lan1"]);
        let bif = doc_bridge.find_named("interface", BRIDGE_IFACE_SECTION).unwrap();
        assert_eq!(bif.get_option("proto"), Some("none"));
        assert_eq!(bif.get_option("device"), Some(BRIDGE_DEV_NAME));
        assert_eq!(bif.get_option("ferro_bridge_port"), Some("lan1"));
        assert_eq!(bif.get_option("ferro_bridge_vlan_mode"), Some("untag"));

        // 3. Switch back to router: lan1 restored cleanly, wan_bridge removed, wan/wan6 enabled.
        let p2 = handle_wan_mode_post(
            &make_req("{\"mode\":\"router\"}"),
            Some(&dir),
            &board,
            "req-2",
        );
        assert_eq!(p2.status, 200);
        let s2 = String::from_utf8_lossy(&p2.body);
        assert!(s2.contains("\"mode\":\"router\""));
        assert!(s2.contains("\"has_wan_password\":true"));
        assert!(!s2.contains("S3cret"));

        let net_back = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        let doc_back = UciDocument::parse(&net_back);
        assert!(doc_back.find_named("interface", BRIDGE_IFACE_SECTION).is_none());
        assert!(doc_back.find_named("device", BRIDGE_DEV_SECTION).is_none());
        assert_eq!(
            doc_back.find_device_by_name("br-lan").unwrap().get_list("ports"),
            vec!["lan1", "lan2", "lan3", "lan4", "lan5", "fttr0"]
        );
        let wan_back = doc_back.find_named("interface", "wan").unwrap();
        assert_eq!(wan_back.get_option("auto"), Some("1"));
        assert_eq!(wan_back.get_option("disabled"), Some("0"));
        assert_eq!(wan_back.get_option("password"), Some("S3cret'Pass#41"));
        assert_eq!(wan_back.get_option("device"), Some("pon.41"));
        assert_eq!(wan_back.get_option("keepalive"), Some("6 30"));
        let wan6_back = doc_back.find_named("interface", "wan6").unwrap();
        assert_eq!(wan6_back.get_option("auto"), Some("1"));
        assert_eq!(wan6_back.get_option("disabled"), Some("0"));
        assert!(doc_back.find_named("interface", "zx201_conduit").is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_mode_router_to_bridge_passthrough_port_retarget_and_validation_guards() {
        let dir = setup_dir("passthrough_rt");
        let board = BoardCapabilities::g100p_17n6();

        // Validation guards: invalid mode, invalid port (fttr0/eth0/lan6), invalid vlan mode.
        assert_eq!(
            handle_wan_mode_post(&make_req("{\"mode\":\"ap\"}"), Some(&dir), &board, "r1").status,
            400
        );
        assert_eq!(
            handle_wan_mode_post(
                &make_req("{\"mode\":\"bridge\",\"bridge_port\":\"fttr0\"}"),
                Some(&dir),
                &board,
                "r2"
            )
            .status,
            400
        );
        assert_eq!(
            handle_wan_mode_post(
                &make_req("{\"mode\":\"bridge\",\"bridge_port\":\"lan2\",\"bridge_vlan_mode\":\"trunk\"}"),
                Some(&dir),
                &board,
                "r3"
            )
            .status,
            400
        );

        // 1. Switch to bridge passthrough on lan2 -> bare `pon` upstream!
        let p1 = handle_wan_mode_post(
            &make_req("{\"mode\":\"bridge\",\"bridge_port\":\"lan2\",\"bridge_vlan_mode\":\"passthrough\"}"),
            Some(&dir),
            &board,
            "r4",
        );
        assert_eq!(p1.status, 200);
        let s1 = String::from_utf8_lossy(&p1.body);
        assert!(s1.contains("\"mode\":\"bridge\""));
        assert!(s1.contains("\"bridge_port\":\"lan2\""));
        assert!(s1.contains("\"bridge_vlan_mode\":\"passthrough\""));
        assert!(s1.contains("\"bridge_upstream\":\"pon\""));

        let doc1 = UciDocument::parse(&fs::read_to_string(dir.join("etc/config/network")).unwrap());
        assert_eq!(
            doc1.find_named("device", BRIDGE_DEV_SECTION).unwrap().get_list("ports"),
            vec!["pon", "lan2"]
        );
        assert_eq!(
            doc1.find_device_by_name("br-lan").unwrap().get_list("ports"),
            vec!["lan1", "lan3", "lan4", "lan5", "fttr0"]
        );

        // 2. Retarget bridge from lan2 -> lan3 while staying in bridge mode: lan2 returned, lan3 removed!
        let p2 = handle_wan_mode_post(
            &make_req("{\"mode\":\"bridge\",\"bridge_port\":\"lan3\",\"bridge_vlan_mode\":\"passthrough\"}"),
            Some(&dir),
            &board,
            "r5",
        );
        assert_eq!(p2.status, 200);
        let doc2 = UciDocument::parse(&fs::read_to_string(dir.join("etc/config/network")).unwrap());
        assert_eq!(
            doc2.find_device_by_name("br-lan").unwrap().get_list("ports"),
            vec!["lan1", "lan2", "lan4", "lan5", "fttr0"]
        );
        assert_eq!(
            doc2.find_named("device", BRIDGE_DEV_SECTION).unwrap().get_list("ports"),
            vec!["pon", "lan3"]
        );

        // 3. Switch back to router -> lan3 returned cleanly (zero duplicate ports, zero lost ports).
        let p3 = handle_wan_mode_post(
            &make_req("{\"mode\":\"router\"}"),
            Some(&dir),
            &board,
            "r6",
        );
        assert_eq!(p3.status, 200);
        let doc3 = UciDocument::parse(&fs::read_to_string(dir.join("etc/config/network")).unwrap());
        assert_eq!(
            doc3.find_device_by_name("br-lan").unwrap().get_list("ports"),
            vec!["lan1", "lan2", "lan3", "lan4", "lan5", "fttr0"]
        );
        assert!(doc3.find_named("interface", BRIDGE_IFACE_SECTION).is_none());
        assert!(doc3.find_named("device", BRIDGE_DEV_SECTION).is_none());
        assert_eq!(
            doc3.find_named("interface", "wan").unwrap().get_option("password"),
            Some("S3cret'Pass#41")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn net_tx_begin_confirm_rollback_and_expired_rejected() {
        let dir = setup_dir("net_tx");
        let board = BoardCapabilities::g100s_17n3();
        let net_path = dir.join("etc/config/network");
        let orig = fs::read_to_string(&net_path).unwrap();

        let missing = setup_dir("net_tx_missing");
        fs::remove_file(missing.join("etc/config/network")).unwrap();
        let r_err = handle_wan_mode_post(&make_req(r#"{"mode":"bridge","bridge_port":"lan1"}"#), Some(&missing), &board, "m");
        assert_eq!(r_err.status, 500);
        assert!(String::from_utf8_lossy(&r_err.body).contains("UCI_READ_ERROR"));

        // Switch -> pending v2 tx with nested `tx` object -> rollback restores baseline verbatim.
        let p = handle_wan_mode_post(&make_req(r#"{"mode":"bridge","bridge_port":"lan1"}"#), Some(&dir), &board, "sw");
        assert_eq!(p.status, 200);
        let pb = String::from_utf8_lossy(&p.body).to_string();
        let tx_id = extract_json_string(&pb, "tx_id").expect("tx_id");
        assert!(pb.contains(r#""rollback_timeout_s":90"#), "{pb}");
        assert!(pb.contains(r#""tx":{"id":""#), "missing nested tx object: {pb}");
        assert!(pb.contains(r#""domains":["network_core"]"#), "{pb}");
        assert!(String::from_utf8_lossy(&handle_wan_mode_get(Some(&dir), &board).body).contains(&tx_id));
        let rb = handle_wan_mode_post(&make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)), Some(&dir), &board, "rb");
        assert_eq!(rb.status, 200);
        assert_eq!(fs::read_to_string(&net_path).unwrap(), orig);
        assert!(net_tx_status(Some(&dir)).is_none());

        // Second edit preserves tx1 original backup; abort matches tx_id; confirm clears tx.
        let tx_dir = tx_dir_path(Some(&dir));
        let t1 = begin_net_tx(Some(&dir), &net_path, &orig, false).unwrap();
        let edited = orig.replace("192.168.10.1", "192.168.11.1");
        fs::write(&net_path, &edited).unwrap();
        let t2 = begin_net_tx(Some(&dir), &net_path, &edited, false).unwrap();
        let m2 = read_manifest(&tx_dir).unwrap().expect("v2 manifest");
        let b0 = fs::read_to_string(tx_dir.join("backups").join(&m2.files[0].backup_name)).unwrap();
        assert_eq!(b0, orig, "chained tx2 must preserve tx1 pre-edit backup");
        abort_net_tx(Some(&dir), &t1.tx_id);
        assert_eq!(net_tx_status(Some(&dir)).unwrap().tx_id, t2.tx_id);
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t2.tx_id)).unwrap(), t2.tx_id);
        assert!(net_tx_status(Some(&dir)).is_none());

        // Expired monotonic deadline hides status and rejects confirm; dir=0700, manifest=0600.
        let t3 = begin_net_tx(Some(&dir), &net_path, &orig, false).unwrap();
        assert_eq!(fs::metadata(&tx_dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(tx_dir.join("manifest.json")).unwrap().permissions().mode() & 0o777, 0o600);
        let mut m3 = read_manifest(&tx_dir).unwrap().expect("manifest t3");
        m3.deadline_mono_ms = 1;
        ferro_common::tx::write_manifest(&tx_dir, &m3).unwrap();
        assert!(net_tx_status(Some(&dir)).is_none());
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t3.tx_id)).unwrap_err().1, "NET_TX_EXPIRED");
        abort_net_tx(Some(&dir), &t3.tx_id);

        // Preserve existing mode (default 0600) and live min_confirm guard (`TX_RELOADING`).
        let new_cfg = dir.join("etc/config/network.new");
        write_atomic_preserve_mode(&new_cfg, &orig).unwrap();
        assert_eq!(fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&new_cfg, fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic_preserve_mode(&new_cfg, &orig).unwrap();
        assert_eq!(fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777, 0o640);
        let t_live = begin_net_tx(Some(&dir), &net_path, &orig, true).unwrap();
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t_live.tx_id)).unwrap_err().1, "TX_RELOADING");
        assert!(tx_dir.join("manifest.json").exists());
        abort_net_tx(Some(&dir), &t_live.tx_id);

        // Pre-commit schema rejection on invalid LAN IP in network UCI leaves 0 disk writes and no tx dir.
        let bad_dir = setup_dir("bad_schema");
        let bad_net = bad_dir.join("etc/config/network");
        let broken_lan = SAMPLE_NETWORK_UCI.replace("192.168.10.1", "0.0.0.0");
        fs::write(&bad_net, &broken_lan).unwrap();
        let bad_resp = handle_wan_mode_post(
            &make_req(r#"{"mode":"bridge","bridge_port":"lan1"}"#),
            Some(&bad_dir),
            &board,
            "bad-lan-ip",
        );
        assert_eq!(bad_resp.status, 400, "{}", String::from_utf8_lossy(&bad_resp.body));
        assert_eq!(fs::read_to_string(&bad_net).unwrap(), broken_lan);
        assert!(!tx_dir_path(Some(&bad_dir)).exists());
        let _ = fs::remove_dir_all(&bad_dir);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&missing);
    }

    #[test]
    fn strict_uci_parser_rejects_malformed_and_validates_candidate() {
        let dir = setup_dir("strict_parse");
        let bad = [
            "", "config interface 'lan'\n\toption ipaddr '192.168.10.1'\0\n",
            "config interface 'lan'\n\toption ipaddr '192.168.10.1\n",
            "config interface 'lan'\n\toption ipaddr \"192.168.10.1\n",
            "config interface 'lan'\n\toption proto\n", "\toption proto 'static'\n",
            "config interface 'lan'\n\tbogus foo 'bar'\n",
            "config interface 'lan'\n\toption proto 'static' extra\n",
            "config interface 'lan'\n\toption desc abc\\\n",
        ];
        for (i, content) in bad.iter().enumerate() {
            let p = dir.join(format!("etc/config/bad_{i}"));
            fs::write(&p, content).unwrap();
            assert!(read_network_uci_strict(&p).is_err(), "bad_{i} must fail");
        }
        let ok_doc = UciDocument::parse_strict(SAMPLE_NETWORK_UCI).unwrap();
        assert_eq!(ok_doc.find_named("interface", "wan").unwrap().get_option("password"), Some("S3cret'Pass#41"));
        validate_rendered_network_uci(SAMPLE_NETWORK_UCI).unwrap();
        assert!(validate_rendered_network_uci("config interface 'wan'\n\toption proto 'dhcp'\n").is_err());
        assert!(validate_rendered_network_uci("config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_mode_rejects_and_hides_ports_owned_by_other_bridges() {
        let dir = setup_dir("other_bridge");
        let net_path = dir.join("etc/config/network");
        let custom = SAMPLE_NETWORK_UCI
            .replace("\tlist ports 'lan4'\n", "")
            + "\nconfig device\n\toption name 'br-iot'\n\toption type 'bridge'\n\tlist ports 'lan4'\n";
        fs::write(&net_path, &custom).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let g = String::from_utf8_lossy(&handle_wan_mode_get(Some(&dir), &board).body).to_string();
        assert!(g.contains(r#""available_ports":["lan1","lan2","lan3","lan5"]"#), "{g}");
        assert!(!g.contains(r#""br_lan_ports":["lan1","lan2","lan3","lan4""#), "{g}");

        let bad = handle_wan_mode_post(
            &make_req(r#"{"mode":"bridge","bridge_port":"lan4"}"#),
            Some(&dir),
            &board,
            "b-iot",
        );
        assert_eq!(bad.status, 409, "{}", String::from_utf8_lossy(&bad.body));
        assert!(String::from_utf8_lossy(&bad.body).contains("PORT_IN_USE"));

        // Switch to lan2, then move lan2 into br-iot; switching back to router must skip restoring lan2.
        assert_eq!(
            handle_wan_mode_post(
                &make_req(r#"{"mode":"bridge","bridge_port":"lan2"}"#),
                Some(&dir),
                &board,
                "b-l2"
            )
            .status,
            200
        );
        let hijacked = fs::read_to_string(&net_path)
            .unwrap()
            .replace("\tlist ports 'lan4'\n", "\tlist ports 'lan4'\n\tlist ports 'lan2'\n");
        fs::write(&net_path, hijacked).unwrap();
        assert_eq!(
            handle_wan_mode_post(&make_req(r#"{"mode":"router"}"#), Some(&dir), &board, "b-rt")
                .status,
            200
        );
        let doc_after = UciDocument::parse(&fs::read_to_string(&net_path).unwrap());
        let br_lan_ports = doc_after.find_device_by_name("br-lan").unwrap().get_list("ports");
        assert!(!br_lan_ports.contains(&"lan2".to_string()), "{br_lan_ports:?}");
        assert!(!br_lan_ports.contains(&"lan4".to_string()), "{br_lan_ports:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_mode_bridge_pauses_secondary_pon_wans_and_resets_untagged_on_router() {
        let dir = setup_dir("sec_pon_untagged");
        let net_path = dir.join("etc/config/network");
        let param_dir = dir.join("sys/module/npu_pon/parameters");
        fs::create_dir_all(&param_dir).unwrap();
        fs::write(param_dir.join("l2br_epon_untagged"), "N\n").unwrap();
        fs::write(param_dir.join("l2br_gpon_untagged"), "N\n").unwrap();
        let uci = format!(
            "{SAMPLE_NETWORK_UCI}\nconfig interface 'wan2'\n\toption device 'pon.42'\n\toption proto 'pppoe'\n\nconfig interface 'wan2_6'\n\toption device '@wan2'\n\toption proto 'dhcpv6'\n\nconfig device\n\toption name 'mv_pon43'\n\toption type 'macvlan'\n\toption ifname 'pon.43'\n\nconfig interface 'wan3'\n\toption device 'mv_pon43'\n\toption proto 'pppoe'\n\nconfig interface 'zte_iptv_wan'\n\toption device 'pon.45'\n\toption proto 'dhcp'\n\nconfig interface 'zte_iptv_mcast'\n\toption device 'pon.51'\n\toption proto 'static'\n\nconfig interface 'wan_eth'\n\toption device 'lan5'\n\toption proto 'dhcp'\n"
        );
        fs::write(&net_path, uci).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let p1 = handle_wan_mode_post(
            &make_req(r#"{"mode":"bridge","bridge_port":"lan1","bridge_vlan_mode":"passthrough"}"#),
            Some(&dir),
            &board,
            "bp-1",
        );
        assert_eq!(p1.status, 200);
        let tx_id = extract_json_string(&String::from_utf8_lossy(&p1.body), "tx_id").unwrap();
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "Y");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "Y");
        let d_br = UciDocument::parse(&fs::read_to_string(&net_path).unwrap());
        assert_eq!(d_br.find_named("interface", "wan2").unwrap().get_option("disabled"), Some("1"));
        assert_eq!(d_br.find_named("interface", "wan2_6").unwrap().get_option("disabled"), Some("1"));
        assert_eq!(d_br.find_named("interface", "wan3").unwrap().get_option("disabled"), Some("1"));
        assert_ne!(d_br.find_named("interface", "zte_iptv_wan").unwrap().get_option("disabled"), Some("1"));
        assert_ne!(d_br.find_named("interface", "zte_iptv_mcast").unwrap().get_option("disabled"), Some("1"));
        assert_ne!(d_br.find_named("interface", "wan_eth").unwrap().get_option("disabled"), Some("1"));

        // Manual rollback restores captured l2br_epon_untagged/l2br_gpon_untagged values.
        let rb = handle_wan_mode_post(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)),
            Some(&dir),
            &board,
            "bp-rb",
        );
        assert_eq!(rb.status, 200);
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "N");

        // Re-apply bridge then switch back to router cleanly restores wan2/wan2_6/wan3.
        assert_eq!(
            handle_wan_mode_post(
                &make_req(r#"{"mode":"bridge","bridge_port":"lan1","bridge_vlan_mode":"passthrough"}"#),
                Some(&dir),
                &board,
                "bp-1b",
            )
            .status,
            200
        );
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "Y");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "Y");

        let p2 = handle_wan_mode_post(
            &make_req(r#"{"mode":"router"}"#),
            Some(&dir),
            &board,
            "bp-2",
        );
        assert_eq!(p2.status, 200);
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "N");
        let d_rt = UciDocument::parse(&fs::read_to_string(&net_path).unwrap());
        assert_eq!(d_rt.find_named("interface", "wan2").unwrap().get_option("disabled"), Some("0"));
        assert_eq!(d_rt.find_named("interface", "wan2_6").unwrap().get_option("disabled"), Some("0"));
        assert_eq!(d_rt.find_named("interface", "wan3").unwrap().get_option("disabled"), Some("0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_mode_v2_watchdog_auto_restores_network_and_l2br_sysfs_baselines() {
        let dir = setup_dir("wd_l2br_v2");
        let net_path = dir.join("etc/config/network");
        let param_dir = dir.join("sys/module/npu_pon/parameters");
        fs::create_dir_all(&param_dir).unwrap();
        fs::write(param_dir.join("l2br_epon_untagged"), "N\n").unwrap();
        fs::write(param_dir.join("l2br_gpon_untagged"), "N\n").unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let p1 = handle_wan_mode_post(
            &make_req(r#"{"mode":"bridge","bridge_port":"lan1","bridge_vlan_mode":"passthrough"}"#),
            Some(&dir),
            &board,
            "wd-l2br-1",
        );
        assert_eq!(p1.status, 200);
        let body = String::from_utf8_lossy(&p1.body).to_string();
        let tx_id = extract_json_string(&body, "tx_id").expect("tx_id");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "Y");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "Y");

        // Run pure-Rust `ferro_common::tx::run_watchdog` with short timeout & hook log
        let tx_dir = tx_dir_path(Some(&dir));
        let hook_log = dir.join("hooks.log");
        let cfg = ferro_common::tx::WatchdogConfig {
            tx_dir: tx_dir.clone(),
            tx_id,
            lock_path: ferro_common::tx::tx_lock_path(Some(&dir)),
            sysroot: Some(dir.clone()),
            timeout_ms: Some(50),
            deadline_mono_ms: None,
            hook_log: Some(hook_log.clone()),
        };
        let exit = ferro_common::tx::run_watchdog(&cfg).unwrap();
        assert!(matches!(exit, ferro_common::tx::WatchdogExit::RolledBack { .. }), "{exit:?}");
        assert_eq!(fs::read_to_string(&net_path).unwrap(), SAMPLE_NETWORK_UCI);
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "N");
        assert!(!tx_dir.join("manifest.json").exists());
        assert_eq!(fs::read_to_string(&hook_log).unwrap().trim(), "network");
        assert_eq!(crate::infra::tx::tx_status(Some(&dir)).phase, "rolled_back");

        let _ = fs::remove_dir_all(&dir);
    }
}
