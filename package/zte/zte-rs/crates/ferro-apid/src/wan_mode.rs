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
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use zte_npu_ctl::npu_ctl::LinuxNpuCtl;
use zte_npu_ctl::wan_ports::{
    flush_wan_binding, resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs,
    WanBindingResolveError, WanLineIdentity,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;

use crate::crypto::random_hex_token;
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const ALLOWED_BRIDGE_PORTS: [&str; 5] = ["lan1", "lan2", "lan3", "lan4", "lan5"];
pub const DEFAULT_BRIDGE_PORT: &str = "lan1";
pub const DEFAULT_BRIDGE_VLAN_MODE: &str = "untag";
pub const DEFAULT_LAN_IP: &str = "192.168.10.1";
const BRIDGE_DEV_SECTION: &str = "wan_bridge_dev";
const BRIDGE_DEV_NAME: &str = "br-wan-bridge";
const BRIDGE_IFACE_SECTION: &str = "wan_bridge";
pub(crate) const NET_TX_DIR: &str = "/tmp/ferro-net-tx";
const NET_TX_LOCK_PATH: &str = "/tmp/ferro-net-tx.lock";
pub(crate) const NET_TX_TIMEOUT_SECS: u64 = 90;

static NETWORK_WRITE_LOCK: Mutex<()> = Mutex::new(());

struct FileLockFd(std::os::raw::c_int);

impl Drop for FileLockFd {
    fn drop(&mut self) {
        unsafe {
            let _ = zte_sys::libc_ffi::flock(self.0, zte_sys::libc_ffi::LOCK_UN);
            zte_sys::libc_ffi::close(self.0);
        }
    }
}

pub(crate) struct NetworkWriteGuard {
    // Drop file lock before releasing the in-process mutex.
    _file_lock: FileLockFd,
    _mutex: std::sync::MutexGuard<'static, ()>,
}

pub(crate) fn lock_network_write(sysroot: Option<&Path>) -> Result<NetworkWriteGuard, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use zte_sys::libc_ffi::{close, flock, open, LOCK_EX, O_CLOEXEC, O_CREAT, O_RDWR};

    let mutex = NETWORK_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lock_path = resolve_in_sysroot(sysroot, NET_TX_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create lock dir: {e}"))?;
    }
    let c_path = CString::new(lock_path.as_os_str().as_bytes()).map_err(|_| "invalid lock path")?;
    let fd = unsafe { open(c_path.as_ptr(), O_CREAT | O_RDWR | O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Err(format!("open {} failed", lock_path.display()));
    }
    while unsafe { flock(fd, LOCK_EX) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            unsafe { close(fd) };
            return Err(format!("flock {} failed: {err}", lock_path.display()));
        }
    }
    Ok(NetworkWriteGuard { _file_lock: FileLockFd(fd), _mutex: mutex })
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

fn capture_l2br_baseline_if_missing(sysroot: Option<&Path>) {
    let tx_dir = net_tx_dir(sysroot);
    let baseline_p = tx_dir.join("baseline.l2br");
    if baseline_p.exists() {
        return;
    }
    let mut body = String::new();
    for (key, abs) in [("epon", L2BR_EPON_PARAM), ("gpon", L2BR_GPON_PARAM)] {
        let p = resolve_in_sysroot(sysroot, abs);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Some(norm) = normalize_l2br_param(&raw) {
                body.push_str(&format!("{key}={norm}\n"));
            }
        }
    }
    if !body.is_empty() {
        let _ = crate::infra::sys::write_atomic_0600(&baseline_p, &body);
    }
}

fn restore_l2br_baseline(sysroot: Option<&Path>, tx_dir: &Path) {
    let Ok(text) = fs::read_to_string(tx_dir.join("baseline.l2br")) else {
        return;
    };
    for (key, abs) in [("epon", L2BR_EPON_PARAM), ("gpon", L2BR_GPON_PARAM)] {
        if let Some(val) = parse_kv_line(&text, key).and_then(|v| normalize_l2br_param(&v)) {
            let p = resolve_in_sysroot(sysroot, abs);
            if p.exists() {
                let _ = fs::write(&p, format!("{val}\n"));
            }
        }
    }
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

fn net_tx_dir(sysroot: Option<&Path>) -> PathBuf {
    resolve_in_sysroot(sysroot, NET_TX_DIR)
}

fn parse_kv_line(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|l| l.strip_prefix(&prefix).map(|v| v.trim().to_string()))
        .filter(|v| !v.is_empty())
}

fn read_active_tx(tx_dir: &Path) -> Option<(String, u64, Option<PathBuf>)> {
    let text = fs::read_to_string(tx_dir.join("active.tx")).ok()?;
    let tx_id = parse_kv_line(&text, "tx_id")?;
    let deadline_sec = parse_kv_line(&text, "deadline_sec")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let target = parse_kv_line(&text, "target").map(PathBuf::from);
    Some((tx_id, deadline_sec, target))
}

fn kill_watchdog(tx_dir: &Path) {
    let pid_path = tx_dir.join("watchdog.pid");
    if let Ok(text) = fs::read_to_string(&pid_path) {
        if let Ok(pid) = text.trim().parse::<i32>() {
            if pid > 1 {
                unsafe {
                    let _ = zte_sys::libc_ffi::kill(pid, zte_sys::libc_ffi::SIGTERM);
                }
            }
        }
    }
    let _ = fs::remove_file(&pid_path);
}

const NET_TX_WATCHDOG_SCRIPT: &str = r#"umask 077
tx_dir="$1"; tx_id="$2"; net_path="$3"; secs="$4"; lock_path="$5"
rollback_body() {
  cur="$(sed -n 's/^tx_id=//p' "$tx_dir/active.tx" 2>/dev/null | head -n 1)"
  [ "$cur" = "$tx_id" ] || exit 0
  [ -s "$tx_dir/baseline.network" ] || exit 1
  tmp="${net_path}.txrb.$$"
  cp -f "$tx_dir/baseline.network" "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$net_path" || { rm -f "$tmp"; exit 1; }
  if [ -f "$tx_dir/baseline.l2br" ]; then
    epon_val="$(sed -n 's/^epon=//p' "$tx_dir/baseline.l2br" 2>/dev/null | head -n 1)"
    gpon_val="$(sed -n 's/^gpon=//p' "$tx_dir/baseline.l2br" 2>/dev/null | head -n 1)"
    case "$epon_val" in Y|y|1) epon_val=Y ;; N|n|0) epon_val=N ;; *) epon_val="" ;; esac
    case "$gpon_val" in Y|y|1) gpon_val=Y ;; N|n|0) gpon_val=N ;; *) gpon_val="" ;; esac
    [ -n "$epon_val" ] && [ -w /sys/module/npu_pon/parameters/l2br_epon_untagged ] && printf '%s\n' "$epon_val" > /sys/module/npu_pon/parameters/l2br_epon_untagged 2>/dev/null || true
    [ -n "$gpon_val" ] && [ -w /sys/module/npu_pon/parameters/l2br_gpon_untagged ] && printf '%s\n' "$gpon_val" > /sys/module/npu_pon/parameters/l2br_gpon_untagged 2>/dev/null || true
  fi
  rm -rf "$tx_dir"
  uci revert network >/dev/null 2>&1 || true
  /etc/init.d/network reload >/dev/null 2>&1 || true
}
(
  umask 077
  sleep "$secs"
  if command -v flock >/dev/null 2>&1; then
    ( flock -x 9 || exit 1; rollback_body ) 9>"$lock_path"
  else
    rollback_body
  fi
) </dev/null >/dev/null 2>&1 &
printf '%s\n' "$!" > "$tx_dir/watchdog.pid"
"#;

pub(crate) fn begin_net_tx(
    sysroot: Option<&Path>,
    net_path: &Path,
    baseline_raw: &str,
    live: bool,
) -> Result<NetTxHandle, String> {
    let tx_dir = net_tx_dir(sysroot);
    fs::create_dir_all(&tx_dir)
        .map_err(|e| format!("failed to create {}: {e}", tx_dir.display()))?;

    let now = realtime_sec();
    let baseline_p = tx_dir.join("baseline.network");
    let has_pending = read_active_tx(&tx_dir).is_some_and(|(_, dl, _)| dl > now)
        && baseline_p.exists();
    if !has_pending {
        if baseline_raw.trim().is_empty() {
            return Err("network baseline is empty".to_string());
        }
        crate::infra::sys::write_atomic_0600(&baseline_p, baseline_raw)?;
    }

    kill_watchdog(&tx_dir);
    let tx_id = format!("net-{now}-{}", &random_hex_token()[..12]);
    let deadline_sec = now.saturating_add(NET_TX_TIMEOUT_SECS);
    let min_confirm_line = if live {
        format!("min_confirm_at={}\n", now.saturating_add(2))
    } else {
        String::new()
    };
    let active_body = format!(
        "tx_id={tx_id}\ndeadline_sec={deadline_sec}\ntarget={}\n{min_confirm_line}",
        net_path.display()
    );
    crate::infra::sys::write_atomic_0600(&tx_dir.join("active.tx"), &active_body)?;

    Ok(NetTxHandle {
        tx_id,
        deadline_sec,
        remaining_sec: NET_TX_TIMEOUT_SECS,
    })
}

pub(crate) fn spawn_net_tx_watchdog(
    sysroot: Option<&Path>,
    tx: &NetTxHandle,
    live: bool,
) -> Result<(), String> {
    if !live {
        return Ok(());
    }
    let tx_dir = net_tx_dir(sysroot);
    let net_path = read_active_tx(&tx_dir)
        .and_then(|(_, _, t)| t)
        .unwrap_or_else(|| network_uci_path(sysroot));
    let lock_path = resolve_in_sysroot(sysroot, NET_TX_LOCK_PATH);
    kill_watchdog(&tx_dir);
    let secs = tx.remaining_sec.max(1).to_string();
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        NET_TX_WATCHDOG_SCRIPT,
        "ferro-net-wd",
        &tx_dir.to_string_lossy(),
        &tx.tx_id,
        &net_path.to_string_lossy(),
        &secs,
        &lock_path.to_string_lossy(),
    ])
    .env_remove("LD_PRELOAD")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                crate::infra::sys::setsid_current();
                Ok(())
            });
        }
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn net rollback watchdog: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("net rollback watchdog launcher exited {status}"))
    }
}

pub(crate) fn abort_net_tx(sysroot: Option<&Path>, tx_id: &str) {
    let tx_dir = net_tx_dir(sysroot);
    if read_active_tx(&tx_dir).is_some_and(|(id, _, _)| id == tx_id) {
        kill_watchdog(&tx_dir);
        let _ = fs::remove_dir_all(&tx_dir);
    }
}

pub(crate) fn net_tx_status(sysroot: Option<&Path>) -> Option<NetTxStatus> {
    let (tx_id, deadline_sec, _) = read_active_tx(&net_tx_dir(sysroot))?;
    let now = realtime_sec();
    if deadline_sec == 0 || now >= deadline_sec {
        return None;
    }
    Some(NetTxStatus {
        tx_id,
        deadline_sec,
        remaining_sec: deadline_sec - now,
        phase: "applied".to_string(),
        detail: None,
    })
}

pub(crate) fn confirm_net_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
) -> Result<String, (u16, &'static str, String)> {
    let tx_dir = net_tx_dir(sysroot);
    let Some((active_id, deadline_sec, _)) = read_active_tx(&tx_dir) else {
        return Err((404, "NET_TX_NOT_FOUND", "当前没有待确认的网络事务".to_string()));
    };
    let now = realtime_sec();
    if deadline_sec == 0 || now >= deadline_sec {
        return Err((
            409,
            "NET_TX_EXPIRED",
            format!("网络事务 '{active_id}' 已超过确认期限，拒绝确认"),
        ));
    }
    if let Some(want) = req_tx_id.map(str::trim).filter(|s| !s.is_empty()) {
        if want != active_id {
            return Err((
                409,
                "NET_TX_MISMATCH",
                format!("待确认事务为 '{active_id}'，与请求 '{want}' 不一致"),
            ));
        }
    }
    let min_confirm_at = fs::read_to_string(tx_dir.join("active.tx"))
        .ok()
        .and_then(|t| parse_kv_line(&t, "min_confirm_at"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if min_confirm_at > 0 && now < min_confirm_at {
        return Err((
            409,
            "TX_RELOADING",
            "网络正在重载生效中，请等待 2 秒后再确认".to_string(),
        ));
    }
    kill_watchdog(&tx_dir);
    let _ = fs::remove_dir_all(&tx_dir);
    Ok(active_id)
}

pub(crate) fn rollback_net_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
    live: bool,
) -> Result<String, (u16, &'static str, String)> {
    let tx_dir = net_tx_dir(sysroot);
    let Some((active_id, _, saved_target)) = read_active_tx(&tx_dir) else {
        return Err((404, "NET_TX_NOT_FOUND", "当前没有可回滚的网络事务".to_string()));
    };
    if let Some(want) = req_tx_id.map(str::trim).filter(|s| !s.is_empty()) {
        if want != active_id {
            return Err((
                409,
                "NET_TX_MISMATCH",
                format!("待回滚事务为 '{active_id}'，与请求 '{want}' 不一致"),
            ));
        }
    }
    let baseline_raw = fs::read_to_string(tx_dir.join("baseline.network"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| (500, "NET_TX_BACKUP_MISSING", "回滚基线缺失".to_string()))?;
    let target = saved_target.unwrap_or_else(|| network_uci_path(sysroot));
    write_atomic_preserve_mode(&target, &baseline_raw)
        .map_err(|e| (500, "UCI_APPLY_ERROR", format!("网络回滚写盘失败: {e}")))?;
    restore_l2br_baseline(sysroot, &tx_dir);
    kill_watchdog(&tx_dir);
    let _ = fs::remove_dir_all(&tx_dir);
    if live {
        let _ = run_uci_revert_network();
        schedule_live_network_reload(true);
    }
    Ok(active_id)
}

pub(crate) fn run_uci_revert_network() -> Result<(), String> {
    run_uci_network_cmd("revert")
}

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

pub(crate) fn write_atomic_preserve_mode(path: &Path, content: &str) -> Result<(), String> {
    let mode = fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    crate::infra::sys::write_atomic_mode(path, content.as_bytes(), mode)
}

/// Preserves existing file mode (defaults to `0o600` when creating anew) so network configs
/// carrying PPPoE credentials are never widened to world-readable permissions.
pub(crate) fn write_atomic_0644(path: &Path, content: &str) -> Result<(), String> {
    write_atomic_preserve_mode(path, content)
}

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
        .spawn(|| {
            thread::sleep(Duration::from_millis(500));
            let _ = Command::new("/etc/init.d/network")
                .arg("reload")
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

fn render_wan_mode_json(
    board: &BoardCapabilities,
    st: &WanModeState,
    applied_live: Option<bool>,
    npu_flush: Option<&str>,
    message: Option<&str>,
    tx_handle: Option<&NetTxHandle>,
    pending_tx: Option<&NetTxStatus>,
) -> String {
    let mut w = JsonWriter::with_capacity(640);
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
    if let Some(t) = tx_handle {
        w.kv_str("tx_id", &t.tx_id);
        w.kv_bool("confirm_required", true);
        w.kv_u64("rollback_timeout_s", t.remaining_sec);
        w.kv_str("state", "pending_confirm");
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
        let _guard = match lock_network_write(sysroot) {
            Ok(g) => g,
            Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
        };
        let req_tx = extract_json_string(&body, "tx_id");
        let res = if action == "confirm_tx" {
            confirm_net_tx(sysroot, req_tx.as_deref())
        } else {
            rollback_net_tx(sysroot, req_tx.as_deref(), sysroot.is_none())
        };
        return match res {
            Ok(tx_id) => {
                let mut w = JsonWriter::with_capacity(192);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_str("board_id", &board.board_id);
                w.kv_str("compatible", &board.compatible);
                w.kv_str("action", &action);
                w.kv_str("tx_id", &tx_id);
                w.kv_bool("confirmed", action == "confirm_tx");
                w.kv_bool("rolled_back", action == "rollback_tx");
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err((status, code, msg)) => HttpResponse::error_json(status, code, &msg, request_id),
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

    let _guard = match lock_network_write(sysroot) {
        Ok(g) => g,
        Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
    };
    let net_path = network_uci_path(sysroot);
    let (raw, mut doc) = match read_network_uci_strict(&net_path) {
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
    let live = sysroot.is_none();
    let tx = match begin_net_tx(sysroot, &net_path, &raw, live) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error_json(500, "NET_TX_ERROR", &e, request_id),
    };
    if let Err(e) = write_atomic_preserve_mode(&net_path, &rendered) {
        abort_net_tx(sysroot, &tx.tx_id);
        return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
    }

    let new_state = inspect_wan_mode(&doc, sysroot);
    let mut l2br_warn: Option<&'static str> = None;
    let (applied_live, npu_flush) = if live {
        if let Err(e) = run_uci_commit_network() {
            let _ = restore_network_with_errors(&net_path, &raw, true);
            abort_net_tx(sysroot, &tx.tx_id);
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        if new_state.mode == "bridge" && new_state.bridge_upstream == "pon" {
            capture_l2br_baseline_if_missing(None);
            let (epon_ok, gpon_ok) = crate::live_hw::enable_l2br_untagged_params(None);
            if !epon_ok && !gpon_ok {
                l2br_warn = Some("；警告：未能开启 l2br_epon_untagged/l2br_gpon_untagged，硬件桥接可能回退软桥接");
            }
        } else if new_state.mode == "router" {
            capture_l2br_baseline_if_missing(None);
            let _ = reset_l2br_untagged_params(None);
        }
        let fl = flush_wan_npu_flows_live(board, &paused_secondary);
        if let Err(e) = spawn_net_tx_watchdog(sysroot, &tx, true) {
            restore_l2br_baseline(sysroot, &net_tx_dir(sysroot));
            let _ = restore_network_with_errors(&net_path, &raw, true);
            abort_net_tx(sysroot, &tx.tx_id);
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        schedule_live_network_reload(true);
        (false, fl)
    } else {
        if new_state.mode == "bridge" && new_state.bridge_upstream == "pon" {
            capture_l2br_baseline_if_missing(sysroot);
            let _ = crate::live_hw::enable_l2br_untagged_params(sysroot);
        } else if new_state.mode == "router" {
            capture_l2br_baseline_if_missing(sysroot);
            let _ = reset_l2br_untagged_params(sysroot);
        }
        (false, "skipped_sysroot".to_string())
    };

    let mut msg = if new_state.mode == "bridge" {
        format!(
            "已切换至光猫桥接模式（{} ↔ {}），请在 {} 秒内确认连通性，超时自动回滚",
            new_state.bridge_upstream,
            new_state.bridge_port.to_ascii_uppercase(),
            tx.remaining_sec
        )
    } else {
        format!(
            "已切换回路由拨号模式（{}），请在 {} 秒内确认连通性，超时自动回滚",
            new_state.wan_device, tx.remaining_sec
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
            Some(&tx),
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

        // Switch -> pending tx -> rollback restores baseline verbatim.
        let p = handle_wan_mode_post(&make_req(r#"{"mode":"bridge","bridge_port":"lan1"}"#), Some(&dir), &board, "sw");
        assert_eq!(p.status, 200);
        let pb = String::from_utf8_lossy(&p.body).to_string();
        let tx_id = extract_json_string(&pb, "tx_id").expect("tx_id");
        assert!(pb.contains(r#""rollback_timeout_s":90"#));
        assert!(String::from_utf8_lossy(&handle_wan_mode_get(Some(&dir), &board).body).contains(&tx_id));
        let rb = handle_wan_mode_post(&make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)), Some(&dir), &board, "rb");
        assert_eq!(rb.status, 200);
        assert_eq!(fs::read_to_string(&net_path).unwrap(), orig);
        assert!(net_tx_status(Some(&dir)).is_none());

        // Second edit preserves baseline; abort matches tx_id; confirm clears tx.
        let t1 = begin_net_tx(Some(&dir), &net_path, &orig, false).unwrap();
        let edited = orig.replace("192.168.10.1", "192.168.11.1");
        fs::write(&net_path, &edited).unwrap();
        let t2 = begin_net_tx(Some(&dir), &net_path, &edited, false).unwrap();
        assert_eq!(fs::read_to_string(net_tx_dir(Some(&dir)).join("baseline.network")).unwrap(), orig);
        abort_net_tx(Some(&dir), &t1.tx_id);
        assert_eq!(net_tx_status(Some(&dir)).unwrap().tx_id, t2.tx_id);
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t2.tx_id)).unwrap(), t2.tx_id);
        assert!(net_tx_status(Some(&dir)).is_none());

        // Expired deadline hides status and rejects confirm.
        let t3 = begin_net_tx(Some(&dir), &net_path, &orig, false).unwrap();
        assert_eq!(fs::metadata(net_tx_dir(Some(&dir)).join("baseline.network")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(net_tx_dir(Some(&dir)).join("active.tx")).unwrap().permissions().mode() & 0o777, 0o600);
        fs::write(net_tx_dir(Some(&dir)).join("active.tx"), format!("tx_id={}\ndeadline_sec=1\n", t3.tx_id)).unwrap();
        assert!(net_tx_status(Some(&dir)).is_none());
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t3.tx_id)).unwrap_err().1, "NET_TX_EXPIRED");
        abort_net_tx(Some(&dir), &t3.tx_id);

        // Polish-1 P1-07/P1-08: preserve mode (default 0600), private watchdog restore, live min_confirm_at guard.
        let new_cfg = dir.join("etc/config/network.new");
        write_atomic_preserve_mode(&new_cfg, &orig).unwrap();
        assert_eq!(fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&new_cfg, fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic_preserve_mode(&new_cfg, &orig).unwrap();
        assert_eq!(fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(NET_TX_WATCHDOG_SCRIPT.contains("umask 077"));
        assert!(NET_TX_WATCHDOG_SCRIPT.contains("chmod 600"));
        assert!(!NET_TX_WATCHDOG_SCRIPT.contains("chmod 644"));
        assert!(NET_TX_WATCHDOG_SCRIPT.contains("flock -x"));
        let t_live = begin_net_tx(Some(&dir), &net_path, &orig, true).unwrap();
        assert_eq!(confirm_net_tx(Some(&dir), Some(&t_live.tx_id)).unwrap_err().1, "TX_RELOADING");
        assert!(net_tx_dir(Some(&dir)).join("baseline.network").exists());
        abort_net_tx(Some(&dir), &t_live.tx_id);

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
    fn net_tx_watchdog_script_restores_l2br_baseline_before_cleanup() {
        let restore_pos = NET_TX_WATCHDOG_SCRIPT
            .find("baseline.l2br")
            .expect("watchdog must inspect baseline.l2br");
        let rm_pos = NET_TX_WATCHDOG_SCRIPT
            .find("rm -rf \"$tx_dir\"")
            .expect("watchdog must clean tx_dir");
        assert!(restore_pos < rm_pos, "baseline.l2br must be restored before rm -rf \"$tx_dir\"");

        let dir = setup_dir("wd_l2br");
        let tx_dir = dir.join("tx");
        let param_dir = dir.join("npu_params");
        fs::create_dir_all(&tx_dir).unwrap();
        fs::create_dir_all(&param_dir).unwrap();
        let net_path = dir.join("etc/config/network");
        fs::write(&net_path, "config interface 'lan'\n\toption proto 'static'\n").unwrap();
        fs::write(tx_dir.join("baseline.network"), SAMPLE_NETWORK_UCI).unwrap();
        fs::write(tx_dir.join("baseline.l2br"), "epon=N\ngpon=Y\n").unwrap();
        fs::write(tx_dir.join("active.tx"), "tx_id=tx-wd-1\n").unwrap();
        fs::write(param_dir.join("l2br_epon_untagged"), "Y\n").unwrap();
        fs::write(param_dir.join("l2br_gpon_untagged"), "N\n").unwrap();

        let patched = NET_TX_WATCHDOG_SCRIPT
            .replace(
                "/sys/module/npu_pon/parameters",
                &param_dir.to_string_lossy(),
            )
            .replace(
                "/etc/init.d/network reload",
                "true",
            );
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("{patched}\nwait"),
                "ferro-net-wd",
                &tx_dir.to_string_lossy(),
                "tx-wd-1",
                &net_path.to_string_lossy(),
                "0",
                &dir.join("wd.lock").to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_to_string(&net_path).unwrap(), SAMPLE_NETWORK_UCI);
        assert_eq!(fs::read_to_string(param_dir.join("l2br_epon_untagged")).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(param_dir.join("l2br_gpon_untagged")).unwrap().trim(), "Y");
        assert!(!tx_dir.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
