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

use std::fs::{self, OpenOptions};
use std::io::Write;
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

use crate::crypto::random_hex_token;
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::snapshot::BoardCapabilities;

pub const ALLOWED_BRIDGE_PORTS: [&str; 5] = ["lan1", "lan2", "lan3", "lan4", "lan5"];
pub const DEFAULT_BRIDGE_PORT: &str = "lan1";
pub const DEFAULT_BRIDGE_VLAN_MODE: &str = "untag";
pub const DEFAULT_LAN_IP: &str = "192.168.10.1";
const BRIDGE_DEV_SECTION: &str = "wan_bridge_dev";
const BRIDGE_DEV_NAME: &str = "br-wan-bridge";
const BRIDGE_IFACE_SECTION: &str = "wan_bridge";

static WAN_MODE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
enum UciEntry {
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
struct UciSection {
    header_raw: String,
    stype: String,
    name: Option<String>,
    entries: Vec<UciEntry>,
}

#[derive(Clone, Debug, Default)]
struct UciDocument {
    preamble: Vec<String>,
    sections: Vec<UciSection>,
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

/// Parse one UCI token (single-quoted with `'\''`, double-quoted, or bare word) and return
/// `(decoded_value, remaining_slice)`.
fn parse_uci_token(input: &str) -> Option<(String, &str)> {
    let s = input.trim_start();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'\'' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                }
            }
            b'\\' if i + 1 < bytes.len() => {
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
    Some((out, &s[i..]))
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

    fn get_option(&self, key: &str) -> Option<&str> {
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

    fn get_list(&self, key: &str) -> Vec<String> {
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

    fn set_option(&mut self, key: &str, val: &str) {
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

    fn set_list(&mut self, key: &str, values: &[String]) {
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
    fn parse(text: &str) -> Self {
        let mut doc = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("config ")
                .or_else(|| trimmed.strip_prefix("config\t"))
            {
                if let Some((stype, after_type)) = parse_uci_token(rest) {
                    let name = parse_uci_token(after_type).map(|(n, _)| n);
                    doc.sections.push(UciSection {
                        header_raw: line.to_string(),
                        stype,
                        name,
                        entries: Vec::new(),
                    });
                    continue;
                }
            }
            if let Some(sec) = doc.sections.last_mut() {
                if let Some(rest) = trimmed
                    .strip_prefix("option ")
                    .or_else(|| trimmed.strip_prefix("option\t"))
                {
                    if let Some((key, after_key)) = parse_uci_token(rest) {
                        let val = parse_uci_token(after_key)
                            .map(|(v, _)| v)
                            .unwrap_or_default();
                        sec.entries.push(UciEntry::Option {
                            key,
                            val,
                            raw: Some(line.to_string()),
                        });
                        continue;
                    }
                } else if let Some(rest) = trimmed
                    .strip_prefix("list ")
                    .or_else(|| trimmed.strip_prefix("list\t"))
                {
                    if let Some((key, after_key)) = parse_uci_token(rest) {
                        let val = parse_uci_token(after_key)
                            .map(|(v, _)| v)
                            .unwrap_or_default();
                        sec.entries.push(UciEntry::List {
                            key,
                            val,
                            raw: Some(line.to_string()),
                        });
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

    fn render(&self) -> String {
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

fn network_uci_path(sysroot: Option<&Path>) -> PathBuf {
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
}

fn inspect_wan_mode(doc: &UciDocument) -> WanModeState {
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

    let br_lan_ports = doc
        .find_device_by_name("br-lan")
        .map(|s| s.get_list("ports"))
        .unwrap_or_default();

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
    }
}

fn apply_switch_to_bridge(
    doc: &mut UciDocument,
    bridge_port: &str,
    bridge_vlan_mode: &str,
) -> Result<(), (u16, &'static str, String)> {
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

    let prev_state = inspect_wan_mode(doc);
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

    // Update br-lan ports: return any previously bridged port (if changing ports) and remove
    // the newly selected bridge_port, refusing to leave br-lan without management ports.
    let br_lan = doc.find_device_by_name_mut("br-lan").ok_or_else(|| {
        (
            409,
            "CONFLICT",
            "br-lan bridge device not found in /etc/config/network".to_string(),
        )
    })?;
    let mut ports = br_lan.get_list("ports");
    if let Some(ref old_p) = prev_bridged_port {
        insert_port_ordered(&mut ports, old_p);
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

    // Pause wan and wan6 WITHOUT deleting saved PPPoE credentials, VLAN, ipv6, or keepalive.
    if let Some(wan) = doc.find_named_mut("interface", "wan") {
        wan.set_option("auto", "0");
        wan.set_option("disabled", "1");
    }
    if let Some(wan6) = doc.find_named_mut("interface", "wan6") {
        wan6.set_option("auto", "0");
        wan6.set_option("disabled", "1");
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
    doc.sections.push(bridge_iface);

    Ok(())
}

fn apply_switch_to_router(doc: &mut UciDocument) -> Result<(), (u16, &'static str, String)> {
    let prev = inspect_wan_mode(doc);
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

    doc.sections.retain(|s| {
        !(s.stype == "interface" && s.name.as_deref() == Some(BRIDGE_IFACE_SECTION))
            && !(s.stype == "device"
                && (s.name.as_deref() == Some(BRIDGE_DEV_SECTION)
                    || s.get_option("name") == Some(BRIDGE_DEV_NAME)))
    });

    if let Some(port) = port_to_restore {
        if let Some(br_lan) = doc.find_device_by_name_mut("br-lan") {
            let mut ports = br_lan.get_list("ports");
            insert_port_ordered(&mut ports, &port);
            br_lan.set_list("ports", &ports);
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

    Ok(())
}

fn write_atomic_0644(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent directory: {e}"))?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("network");
    let tmp = path.with_file_name(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp network config: {e}"))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp network config: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing /etc/config/network atomically: {e}")
    })
}

fn run_uci_commit_network() -> Result<(), String> {
    let status = Command::new("uci")
        .args(["commit", "network"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run uci commit network: {e}"))?;
    if status.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&status.stderr);
        Err(format!("uci commit network failed: {}", stderr.trim()))
    }
}

fn flush_wan_npu_flows_live(board: &BoardCapabilities) -> String {
    let fs_ops = RealTopologyFs::new();
    match resolve_wan_binding_with_sid(&fs_ops, "wan", None) {
        Ok(binding) => {
            let mut identity = WanLineIdentity {
                logical_wan_id: "wan".to_string(),
                board_id: board.board_id.clone(),
                lower_device: "wan".to_string(),
                lower_ifindex: binding.ifindex,
                vlan_id: binding.vlan_id,
                pppoe_session_id: binding.pppoe_sid,
                connection_generation: 1,
                routing_table: 100,
                policy_generation: 1,
                observed_wanid_mask: 0,
            };
            let ctl = LinuxNpuCtl::new();
            match flush_wan_binding(&mut identity, &ctl, true) {
                Ok(outcome) => match outcome.convergence {
                    FlushConvergenceState::NoActiveFlows => "no_active_flows".to_string(),
                    FlushConvergenceState::FlushedResyncPending => "flushed".to_string(),
                    other => other.as_str().to_string(),
                },
                Err(_) => "failed".to_string(),
            }
        }
        Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid { .. }) => {
            "ambiguous_skipped".to_string()
        }
        Err(_) => "unavailable".to_string(),
    }
}

fn schedule_live_network_reload() {
    let _ = thread::Builder::new()
        .name("ferro-wan-mode-reload".to_string())
        .spawn(|| {
            // Brief delay lets the HTTP 200 JSON response flush cleanly before netifd bounces links.
            thread::sleep(Duration::from_millis(200));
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
) -> String {
    let mut w = JsonWriter::with_capacity(512);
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
    for p in ALLOWED_BRIDGE_PORTS {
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
    w.end_obj();
    w.into_string()
}

/// `GET /api/wan/mode` — inspect current router/bridge WAN mode from `/etc/config/network`.
pub fn handle_wan_mode_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net_path = network_uci_path(sysroot);
    let raw = fs::read_to_string(&net_path).unwrap_or_default();
    let doc = UciDocument::parse(&raw);
    let st = inspect_wan_mode(&doc);
    HttpResponse::json(200, render_wan_mode_json(board, &st, None, None, None))
}

/// `POST /api/wan/mode` — switch cleanly between `bridge` and `router` modes.
pub fn handle_wan_mode_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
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

    let _guard = WAN_MODE_LOCK.lock().unwrap();
    let net_path = network_uci_path(sysroot);
    let raw = match fs::read_to_string(&net_path) {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("failed to read {}: {e}", net_path.display()),
                request_id,
            );
        }
    };

    let mut doc = UciDocument::parse(&raw);
    let mutate_res = if target_mode == "bridge" {
        apply_switch_to_bridge(&mut doc, &bridge_port, &bridge_vlan_mode)
    } else {
        apply_switch_to_router(&mut doc)
    };
    if let Err((status, code, msg)) = mutate_res {
        return HttpResponse::error_json(status, code, &msg, request_id);
    }

    let rendered = doc.render();
    if let Err(e) = write_atomic_0644(&net_path, &rendered) {
        return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
    }

    let new_state = inspect_wan_mode(&doc);
    let (applied_live, npu_flush) = if sysroot.is_none() {
        if let Err(e) = run_uci_commit_network() {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        if new_state.mode == "bridge" && new_state.bridge_upstream == "pon" {
            let _ = crate::live_hw::enable_l2br_untagged_params(None);
        }
        let fl = flush_wan_npu_flows_live(board);
        schedule_live_network_reload();
        (true, fl)
    } else {
        if new_state.mode == "bridge" && new_state.bridge_upstream == "pon" {
            let _ = crate::live_hw::enable_l2br_untagged_params(sysroot);
        }
        (false, "skipped_sysroot".to_string())
    };

    let msg = if new_state.mode == "bridge" {
        format!(
            "已切换至光猫桥接模式（{} ↔ {}），原拨号配置已完整保留",
            new_state.bridge_upstream,
            new_state.bridge_port.to_ascii_uppercase()
        )
    } else {
        format!(
            "已切换回路由拨号模式（{}），原桥接网口已归还内网",
            new_state.wan_device
        )
    };

    HttpResponse::json(
        200,
        render_wan_mode_json(
            board,
            &new_state,
            Some(applied_live),
            Some(&npu_flush),
            Some(&msg),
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
}
