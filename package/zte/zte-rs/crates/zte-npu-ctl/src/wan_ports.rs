// SPDX-License-Identifier: GPL-2.0-only
//! `zx279133-wan-ports`: UCI/netdev/DSA/PON WAN physical port topology resolver
//! and `/dev/zx279133-ctl` `ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS` sync applet.

use crate::npu_ctl::{env_root_prefix, errno_msg, resolve_root_path, LinuxNpuCtl, NpuCtl};
use ferro_common::{atomic_io, locks};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf, EIO, ENODEV, ENOTTY, EOPNOTSUPP};
use zte_sys::uapi_npu::{
    wan_binding_device, zte_npu_wan_binding_req, ZTE_NPU_WAN_BIND_F_FLUSH,
    zte_npu_wan_ports_req, ZTE_NPU_CTL_VERSION, ZTE_NPU_WAN_MAX_PORTS, ZTE_NPU_WAN_OP_GET,
    ZTE_NPU_WAN_OP_SYNC,
};
use zte_sys::uci::{UciPackage, UciSection};

const STR_SET_MAX_ITEMS: usize = 32;
const STR_SET_MAX_LEN: usize = 32;

/// Insertion-ordered bounded string set matching `struct str_set` in `wan_ports.c`.
#[derive(Clone, Debug, Default)]
pub struct StrSet {
    items: Vec<String>,
}

impl StrSet {
    pub fn add(&mut self, val: &str) {
        if val.is_empty() || val.len() >= STR_SET_MAX_LEN {
            return;
        }
        if self.items.iter().any(|existing| existing == val) {
            return;
        }
        if self.items.len() < STR_SET_MAX_ITEMS {
            self.items.push(val.to_string());
        }
    }

    pub fn add_words(&mut self, words: &str) {
        if words.is_empty() {
            return;
        }
        // C buffers up to 255 bytes before tokenizing
        let slice = if words.len() > 255 {
            &words[..words.floor_char_boundary(255)]
        } else {
            words
        };
        for tok in slice.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
            if !tok.is_empty() {
                self.add(tok);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn as_slice(&self) -> &[String] {
        &self.items
    }
}

/// Strips `@link` and `.vlan` suffixes from a Linux interface name.
pub fn strip_vlan_or_link(input: &str) -> &str {
    let s = match input.find('@') {
        Some(idx) => &input[..idx],
        None => input,
    };
    match s.find('.') {
        Some(idx) => &s[..idx],
        None => s,
    }
}

/// Extracts a flat JSON string field (`"key": "value"`) up to 31 bytes (matching `wan_ports.c`).
pub fn extract_json_string_field(json: &str, key: &str, out: &mut StrSet) {
    if json.is_empty() {
        return;
    }
    let pat = format!("\"{key}\"");
    let Some(pos) = json.find(&pat) else {
        return;
    };
    let rest = &json[pos + pat.len()..];
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':');
    let Some(rest) = rest.strip_prefix('"') else {
        return;
    };
    let val_bytes = rest.as_bytes();
    let end = val_bytes
        .iter()
        .position(|&b| b == b'"')
        .unwrap_or(val_bytes.len())
        .min(31);
    if end > 0 {
        if let Ok(val) = std::str::from_utf8(&val_bytes[..end]) {
            out.add(val);
        }
    }
}

/// Filesystem and netifd ubus abstraction for pure, fixture-testable topology discovery.
pub trait TopologyFs {
    fn exists(&self, abs_path: &str) -> bool;
    fn read_bytes(&self, abs_path: &str) -> Option<Vec<u8>>;
    fn read_link(&self, abs_path: &str) -> Option<String>;
    fn read_dir_names(&self, abs_path: &str) -> Option<Vec<String>>;
    fn is_mock_root(&self) -> bool;
    fn ubus_network_status(&self, net_name: &str) -> Option<String>;
    fn root_path(&self) -> Option<&Path> {
        None
    }
}

/// Concrete Linux sysfs/procfs/UCI/ubus adapter honoring optional mock root prefix.
#[derive(Clone, Debug, Default)]
pub struct RealTopologyFs {
    root: Option<PathBuf>,
}

impl RealTopologyFs {
    pub fn new() -> Self {
        Self {
            root: env_root_prefix(),
        }
    }

    pub fn with_root(root: PathBuf) -> Self {
        Self { root: Some(root) }
    }

    fn resolve(&self, abs_path: &str) -> PathBuf {
        resolve_root_path(self.root.as_deref(), abs_path)
    }
}

impl TopologyFs for RealTopologyFs {
    fn exists(&self, abs_path: &str) -> bool {
        fs::metadata(self.resolve(abs_path)).is_ok()
    }

    fn read_bytes(&self, abs_path: &str) -> Option<Vec<u8>> {
        fs::read(self.resolve(abs_path)).ok()
    }

    fn read_link(&self, abs_path: &str) -> Option<String> {
        let target = fs::read_link(self.resolve(abs_path)).ok()?;
        Some(target.to_string_lossy().into_owned())
    }

    fn read_dir_names(&self, abs_path: &str) -> Option<Vec<String>> {
        let rd = fs::read_dir(self.resolve(abs_path)).ok()?;
        let mut names = Vec::new();
        for entry in rd.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                names.push(s.to_string());
            }
        }
        Some(names)
    }

    fn is_mock_root(&self) -> bool {
        self.root.is_some()
    }

    fn root_path(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    fn ubus_network_status(&self, net_name: &str) -> Option<String> {
        if self.is_mock_root() {
            return None;
        }
        let ubus = Path::new("/bin/ubus");
        let meta = fs::metadata(ubus).ok()?;
        if (meta.permissions().mode() & 0o111) == 0 {
            return None;
        }
        let obj = format!("network.interface.{net_name}");
        let output = Command::new(ubus)
            .args(["call", &obj, "status"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn read_driver_basename(fs_ops: &dyn TopologyFs, ifname: &str) -> Option<String> {
    let link = fs_ops.read_link(&format!("/sys/class/net/{ifname}/device/driver"))?;
    if link.is_empty() {
        return None;
    }
    let base = match link.rfind('/') {
        Some(idx) => &link[idx + 1..],
        None => link.as_str(),
    };
    Some(base.to_string())
}

/// Detects whether the current host uses a DSA switch topology.
pub fn detect_dsa_topology_with(fs_ops: &dyn TopologyFs) -> bool {
    let Some(entries) = fs_ops.read_dir_names("/sys/class/net") else {
        return false;
    };
    for name in entries {
        if name.starts_with('.') {
            continue;
        }
        let p1 = format!("/sys/class/net/{name}/dsa");
        let p2 = format!("/sys/class/net/{name}/phys_switch_id");
        if fs_ops.exists(&p1) || fs_ops.exists(&p2) {
            // Exclude bare eth master itself which has dsa_ptr
            if read_driver_basename(fs_ops, &name).as_deref() != Some("zx279133-eth") {
                return true;
            }
        }
    }
    false
}

/// Returns true if `ifname` is the companion internal XMAC transport (or its VLANs).
///
/// LAN1 and its XMAC transport share the `zx279133-eth` platform driver; only the
/// DT-labelled transport owns the internal link.
pub fn is_companion_internal_port_with(fs_ops: &dyn TopologyFs, ifname: &str) -> bool {
    const LABEL_PATH: &str = "/proc/device-tree/soc/ethernet@19000000/label";
    const COMPANION_PROP: &str = "/proc/device-tree/soc/ethernet@19000000/zte,companion-lan";

    if ifname.is_empty() || !fs_ops.exists(COMPANION_PROP) {
        return false;
    }
    let base = strip_vlan_or_link(ifname);
    if base == "mini-olt" || base == "fttr0" {
        return true;
    }

    let label = match fs_ops.read_bytes(LABEL_PATH) {
        Some(raw) => {
            let cap = raw.len().min(31);
            let slice = &raw[..cap];
            let nul_end = slice.iter().position(|&b| b == 0).unwrap_or(cap);
            let s = String::from_utf8_lossy(&slice[..nul_end]);
            let trimmed = s.split(['\r', '\n']).next().unwrap_or("");
            if trimmed.is_empty() {
                "eth0".to_string()
            } else {
                trimmed.to_string()
            }
        }
        None => "eth0".to_string(),
    };

    base == label
}

/// Convenience wrapper matching C `zc_is_companion_internal_port`.
pub fn is_companion_internal_port(ifname: &str) -> bool {
    let fs_ops = RealTopologyFs::new();
    is_companion_internal_port_with(&fs_ops, ifname)
}

/// Checks whether a netdev is an eligible physical WAN port for NPU offload.
pub fn is_eligible_wan_port_with(fs_ops: &dyn TopologyFs, ifname: &str, is_dsa: bool) -> bool {
    if ifname.is_empty() || ifname == "lo" || is_companion_internal_port_with(fs_ops, ifname) {
        return false;
    }
    let net_p = format!("/sys/class/net/{ifname}");
    if !fs_ops.exists(&net_p) {
        return false;
    }
    if fs_ops.exists(&format!("{net_p}/bridge")) || fs_ops.exists(&format!("{net_p}/brport")) {
        return false;
    }

    let drv = read_driver_basename(fs_ops, ifname);
    if drv.as_deref() == Some("zx279133-lan-conduit") || fs_ops.exists(&format!("{net_p}/dsa")) {
        return false;
    }

    if matches!(
        drv.as_deref(),
        Some("zx279133-pon" | "zx279133-eth" | "zx279133-ge" | "zx279133-sg351-ge")
    ) {
        return true;
    }

    if is_dsa && !ifname.contains('.') {
        if fs_ops.exists(&format!("{net_p}/phys_switch_id")) {
            return true;
        }
        // Fallback: DSA user port whose lower_* points to DSA conduit
        if let Some(entries) = fs_ops.read_dir_names(&net_p) {
            for name in entries {
                if let Some(lower) = name.strip_prefix("lower_") {
                    if read_driver_basename(fs_ops, lower).as_deref()
                        == Some("zx279133-lan-conduit")
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Checks whether `ifname` refers to the optical PON netdev.
pub fn is_pon_port_name_with(fs_ops: &dyn TopologyFs, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    if read_driver_basename(fs_ops, ifname).as_deref() == Some("zx279133-pon") {
        return true;
    }
    ifname == "pon"
        && (fs_ops.exists("/proc/device-tree/soc/pon@17000000")
            || fs_ops.exists("/proc/device-tree/soc/ethernet@19000000/pon")
            || fs_ops.exists("/proc/device-tree/soc/pon"))
}

fn resolve_phys_ports_recursive(
    fs_ops: &dyn TopologyFs,
    dev: &str,
    is_dsa: bool,
    via_bridge: bool,
    depth: u32,
    out: &mut StrSet,
) {
    if dev.is_empty() || depth > 6 {
        return;
    }

    let is_br = fs_ops.exists(&format!("/sys/class/net/{dev}/bridge"));
    let is_brport = fs_ops.exists(&format!("/sys/class/net/{dev}/brport"));

    if via_bridge || is_brport {
        // Never promote Ethernet bridge slaves (or bridged Ethernet VLANs such as
        // lan1.10 in br-lan) to WAN. Only bridged `pon` / `pon.<vid>` resolves
        // to the optical `pon` port.
        let base = strip_vlan_or_link(dev);
        if is_pon_port_name_with(fs_ops, base) {
            out.add(base);
            return;
        }
        if !is_br {
            return;
        }
    }

    if !via_bridge && !is_br && !is_brport {
        if is_eligible_wan_port_with(fs_ops, dev, is_dsa) {
            out.add(dev);
            return;
        }
        let base = strip_vlan_or_link(dev);
        if !is_dsa && is_pon_port_name_with(fs_ops, base) {
            out.add(base);
            return;
        }
        if base != dev && is_eligible_wan_port_with(fs_ops, base, is_dsa) {
            out.add(base);
            return;
        }
    }

    // Walk /sys/class/net/<dev>/lower_* symlinks (PPPoE, VLAN, bridge, etc.)
    if let Some(entries) = fs_ops.read_dir_names(&format!("/sys/class/net/{dev}")) {
        for name in entries {
            if let Some(lower) = name.strip_prefix("lower_") {
                if !lower.is_empty() {
                    resolve_phys_ports_recursive(
                        fs_ops,
                        lower,
                        is_dsa,
                        via_bridge || is_br,
                        depth + 1,
                        out,
                    );
                }
            }
        }
    }

    if !via_bridge && !is_br && !is_brport {
        let base = strip_vlan_or_link(dev);
        if base != dev {
            resolve_phys_ports_recursive(fs_ops, base, is_dsa, false, depth + 1, out);
        }
    }
}

fn uci_get_first<'a>(sec: &'a UciSection, key: &str) -> Option<&'a str> {
    sec.get(key)
        .or_else(|| sec.get_list(key).first().map(|s| s.as_str()))
}

fn uci_get_bool(sec: &UciSection, key: &str, defval: bool) -> bool {
    let Some(v) = uci_get_first(sec, key) else {
        return defval;
    };
    if v.is_empty() {
        return defval;
    }
    if v == "1"
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("enabled")
    {
        return true;
    }
    if v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("disabled")
    {
        return false;
    }
    defval
}

fn uci_for_each_val<F: FnMut(&str)>(sec: &UciSection, key: &str, mut f: F) {
    if let Some(v) = sec.get(key) {
        f(v);
    }
    for v in sec.get_list(key) {
        f(v);
    }
}

fn uci_load_file(fs_ops: &dyn TopologyFs, abs_path: &str) -> Option<UciPackage> {
    let raw = fs_ops.read_bytes(abs_path)?;
    let text = String::from_utf8_lossy(&raw);
    Some(UciPackage::parse(&text))
}

fn collect_uci_network_devs(
    fs_ops: &dyn TopologyFs,
    net_doc: &UciPackage,
    net_name: &str,
    cand_devs: &mut StrSet,
) {
    let ifc = net_doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some(net_name));
    let start_cnt = cand_devs.len();

    if let Some(ifc) = ifc {
        let proto = uci_get_first(ifc, "proto").unwrap_or("");
        if uci_get_bool(ifc, "disabled", false)
            || !uci_get_bool(ifc, "auto", true)
            || proto == "none"
        {
            return;
        }
        uci_for_each_val(ifc, "device", |v| cand_devs.add_words(v));
        uci_for_each_val(ifc, "ifname", |v| cand_devs.add_words(v));
    }

    // Follow named `config device` sections matching collected device names
    let end_cnt = cand_devs.len();
    let collected: Vec<String> = cand_devs.as_slice()[start_cnt..end_cnt].to_vec();
    for dname in &collected {
        let dbase = strip_vlan_or_link(dname);
        for s in &net_doc.sections {
            if s.stype != "device" {
                continue;
            }
            let nm = uci_get_first(s, "name").or(s.name.as_deref());
            let Some(nm) = nm else {
                continue;
            };
            if nm != dname && nm != dbase {
                continue;
            }
            let dtype = uci_get_first(s, "type").unwrap_or("");
            let dev_is_br = dtype == "bridge" || nm.starts_with("br-");

            uci_for_each_val(s, "ifname", |v| cand_devs.add_words(v));
            if !dev_is_br {
                uci_for_each_val(s, "ports", |v| cand_devs.add_words(v));
            } else {
                uci_for_each_val(s, "ports", |v| {
                    for tok in v.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
                        if tok.is_empty() {
                            continue;
                        }
                        let before_colon = tok.split(':').next().unwrap_or("");
                        let tbase = strip_vlan_or_link(before_colon);
                        if is_pon_port_name_with(fs_ops, tbase) {
                            cand_devs.add(tbase);
                        }
                    }
                });
            }
        }
    }

    // Query live netifd ubus status if not running under mock root
    if let Some(json) = fs_ops.ubus_network_status(net_name) {
        extract_json_string_field(&json, "device", cand_devs);
        extract_json_string_field(&json, "l3_device", cand_devs);
    }
}

fn wan_networks(fs_ops: &dyn TopologyFs, cand_devs: &mut StrSet) -> StrSet {
    let mut wan_nets = StrSet::default();
    if let Some(fw_doc) = uci_load_file(fs_ops, "/etc/config/firewall") {
        for s in &fw_doc.sections {
            if s.stype != "zone" {
                continue;
            }
            let zname = uci_get_first(s, "name").unwrap_or("");
            let masq = uci_get_bool(s, "masq", false);
            if zname != "wan" && !masq {
                continue;
            }
            uci_for_each_val(s, "network", |v| wan_nets.add_words(v));
            uci_for_each_val(s, "device", |v| cand_devs.add_words(v));
        }
    }

    if wan_nets.is_empty() {
        wan_nets.add("wan");
        wan_nets.add("wan6");
    }

    wan_nets
}

/// Resolves all physical WAN ports from UCI firewall/network + sysfs topology.
pub fn collect_wan_phys_ports_with(fs_ops: &dyn TopologyFs) -> zte_npu_wan_ports_req {
    let mut cand_devs = StrSet::default();
    let mut phys_ports = StrSet::default();
    let is_dsa = detect_dsa_topology_with(fs_ops);

    let mut req = zte_npu_wan_ports_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_WAN_OP_SYNC,
        ..Default::default()
    };

    let wan_nets = wan_networks(fs_ops, &mut cand_devs);
    if let Some(net_doc) = uci_load_file(fs_ops, "/etc/config/network") {
        for net_name in wan_nets.as_slice() {
            collect_uci_network_devs(fs_ops, &net_doc, net_name, &mut cand_devs);
        }
    }

    for dev in cand_devs.as_slice() {
        resolve_phys_ports_recursive(fs_ops, dev, is_dsa, false, 0, &mut phys_ports);
    }

    // Early-boot L3 PON ONU fallback: if an enabled UCI WAN exists and no
    // physical WAN resolved yet, fall back to `pon` when `pon` exists and is
    // not enslaved to a bridge.
    if phys_ports.is_empty()
        && !cand_devs.is_empty()
        && !is_dsa
        && is_pon_port_name_with(fs_ops, "pon")
        && fs_ops.exists("/sys/class/net/pon")
        && !fs_ops.exists("/sys/class/net/pon/brport")
    {
        phys_ports.add("pon");
    }

    // Keep `pon` first when both PON and an Ethernet secondary WAN are configured
    // simultaneously so `pon` remains Primary WAN (USCH/PPPoE).
    for pass in 0..2 {
        for item in phys_ports.as_slice() {
            if (req.count as usize) >= ZTE_NPU_WAN_MAX_PORTS {
                break;
            }
            let is_pon = item == "pon";
            if (pass == 0) != is_pon {
                continue;
            }
            let idx = req.count as usize;
            copy_str_to_buf(&mut req.ifnames[idx], item);
            req.count += 1;
        }
    }

    req
}

/// Convenience wrapper matching C `zc_collect_wan_phys_ports`.
pub fn collect_wan_phys_ports() -> zte_npu_wan_ports_req {
    let fs_ops = RealTopologyFs::new();
    collect_wan_phys_ports_with(&fs_ops)
}

// ============================================================================
// P0-05: Multi-WAN Line Identity (SID/Generation), Patch 749 Precision Flush,
//        and USB-WAN D-22 DTB/Sysfs SMAC0 Truth Probe
// ============================================================================

/// Canonical Multi-WAN line identity (GPT Review §2.1.4).
///
/// Tracks exact Patch 749 hardware binding tuple `(lower_ifindex, vlan_id, pppoe_session_id)`
/// alongside monotonic `connection_generation` and `policy_generation` counters so redials,
/// SID reuse, and PPP interface disappearance never mix old and new hardware flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanLineIdentity {
    pub logical_wan_id: String,
    pub board_id: String,
    pub lower_device: String,
    pub lower_ifindex: u32,
    pub vlan_id: u16,
    /// `0` = non-PPPoE / whole L2 binding; `1..=0xfffe` = specific PPPoE session ID.
    /// `0xffff` is forbidden by Patch 749 (`K/749:926`).
    pub pppoe_session_id: u16,
    pub connection_generation: u64,
    pub routing_table: u32,
    pub policy_generation: u64,
    pub observed_wanid_mask: u32,
}

impl WanLineIdentity {
    /// Advance `connection_generation` on redial/reconnect (including SID reuse!).
    /// Rejects invalid `pppoe_sid == 0xffff`.
    pub fn advance_connection_generation(
        &mut self,
        new_pppoe_sid: u16,
    ) -> Result<u64, WanBindingResolveError> {
        if new_pppoe_sid == 0xffff {
            return Err(WanBindingResolveError::InvalidPppoeSid(new_pppoe_sid));
        }
        self.pppoe_session_id = new_pppoe_sid;
        self.connection_generation = self.connection_generation.saturating_add(1).max(1);
        Ok(self.connection_generation)
    }

    /// Build a Patch 749 [`zte_npu_wan_binding_req`] targeting this line's exact
    /// `(lower_ifindex, vlan_id, pppoe_session_id)` tuple.
    pub fn to_binding_req(
        &self,
        flush: bool,
    ) -> Result<zte_npu_wan_binding_req, WanBindingResolveError> {
        if self.lower_ifindex == 0 || self.lower_ifindex > i32::MAX as u32 {
            return Err(WanBindingResolveError::InvalidIfindex(
                self.lower_device.clone(),
            ));
        }
        if self.vlan_id > 4094 {
            return Err(WanBindingResolveError::UnresolvableDevice(format!(
                "{}.{}",
                self.lower_device, self.vlan_id
            )));
        }
        if self.pppoe_session_id == 0xffff {
            return Err(WanBindingResolveError::InvalidPppoeSid(
                self.pppoe_session_id,
            ));
        }
        Ok(zte_npu_wan_binding_req {
            version: ZTE_NPU_CTL_VERSION,
            flags: if flush { ZTE_NPU_WAN_BIND_F_FLUSH } else { 0 },
            ifindex: self.lower_ifindex,
            vlan_id: self.vlan_id,
            pppoe_sid: self.pppoe_session_id,
            ..Default::default()
        })
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_str("logical_wan_id", &self.logical_wan_id);
        w.kv_str("board_id", &self.board_id);
        w.kv_str("lower_device", &self.lower_device);
        w.kv_u64("lower_ifindex", self.lower_ifindex as u64);
        w.kv_u64("vlan_id", self.vlan_id as u64);
        w.kv_u64("pppoe_session_id", self.pppoe_session_id as u64);
        w.kv_u64("connection_generation", self.connection_generation);
        w.kv_u64("routing_table", self.routing_table as u64);
        w.kv_u64("policy_generation", self.policy_generation);
        w.kv_str(
            "observed_wanid_mask_hex",
            &format!("0x{:08x}", self.observed_wanid_mask),
        );
        w.kv_u64("observed_wanid_mask", self.observed_wanid_mask as u64);
        w.end_obj();
        w.into_string()
    }
}

/// Resolution failure reasons for Patch 749 `(ifindex, vlan_id, pppoe_sid)` binding lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WanBindingResolveError {
    NotAWanInterface(String),
    UnresolvableDevice(String),
    InvalidPppoeSid(u16),
    InvalidIfindex(String),
    /// Multiple logical WAN interfaces share `(lower_device, vlan_id)` (e.g. multi-dial on
    /// the same physical port and VLAN) and no specific `pppoe_sid` (`1..=0xfffe`) was supplied.
    /// Refused conservatively so sibling dial-up sessions are never wiped.
    AmbiguousSharedBindingNeedsSid {
        logical_wan: String,
        lower_device: String,
        vlan_id: u16,
        peers: Vec<String>,
    },
}

impl fmt::Display for WanBindingResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAWanInterface(n) => write!(f, "'{n}' is not in any WAN firewall zone"),
            Self::UnresolvableDevice(d) => write!(f, "cannot resolve physical binding for '{d}'"),
            Self::InvalidPppoeSid(s) => write!(f, "invalid PPPoE SID 0x{s:04x} (0xffff forbidden)"),
            Self::InvalidIfindex(d) => write!(f, "invalid or missing sysfs ifindex for '{d}'"),
            Self::AmbiguousSharedBindingNeedsSid {
                logical_wan,
                lower_device,
                vlan_id,
                peers,
            } => write!(
                f,
                "logical WAN '{logical_wan}' shares ({lower_device}, vid={vlan_id}) with [{}]; \
                 specific pppoe_sid (1..=65534) is required for precision flush",
                peers.join(", ")
            ),
        }
    }
}

impl std::error::Error for WanBindingResolveError {}

/// Convergence status after a Patch 749 `ZTE_NPU_CTL_IOC_WAN_BINDING` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushConvergenceState {
    /// Zero active hardware entries matched `(ifindex, vlan_id, pppoe_sid)`.
    NoActiveFlows,
    /// All matched hardware entries were retired and kernel scheduled async `ft_resync_work`.
    FlushedResyncPending,
    /// Partial flush or `-EIO`: some matched hardware entries failed to retire.
    /// MUST be surfaced as Degraded/Failed, never as clean completion.
    PartialFlushDegraded { matched: u32, flushed: u32 },
    /// Shared binding without `pppoe_sid` was conservatively skipped.
    AmbiguousBindingSkipped,
    /// Kernel lacks Patch 749 `ZTE_NPU_CTL_IOC_WAN_BINDING`.
    UnsupportedByKernel,
    /// Kernel returned a hard error errno.
    Failed { errno: i32 },
}

impl FlushConvergenceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoActiveFlows => "no_active_flows",
            Self::FlushedResyncPending => "flushed_resync_pending",
            Self::PartialFlushDegraded { .. } => "partial_flush_degraded",
            Self::AmbiguousBindingSkipped => "ambiguous_binding_skipped",
            Self::UnsupportedByKernel => "unsupported_by_kernel",
            Self::Failed { .. } => "failed",
        }
    }

    pub fn is_ok(self) -> bool {
        matches!(self, Self::NoActiveFlows | Self::FlushedResyncPending)
    }
}

/// Complete structured outcome for a Patch 749 binding query or precision flush.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanBindingFlushOutcome {
    pub logical_wan_id: String,
    pub ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_sid: u16,
    pub previous_generation: u64,
    pub new_generation: u64,
    pub wanid_mask: u32,
    pub matched: u32,
    pub flushed: u32,
    pub resync_scheduled: bool,
    pub new_flows_routed: bool,
    pub existing_flows_drained: bool,
    pub convergence: FlushConvergenceState,
}

impl WanBindingFlushOutcome {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_str("logical_wan_id", &self.logical_wan_id);
        w.kv_u64("ifindex", self.ifindex as u64);
        w.kv_u64("vlan_id", self.vlan_id as u64);
        w.kv_u64("pppoe_sid", self.pppoe_sid as u64);
        w.kv_u64("previous_generation", self.previous_generation);
        w.kv_u64("new_generation", self.new_generation);
        w.kv_str("wanid_mask_hex", &format!("0x{:08x}", self.wanid_mask));
        w.kv_u64("wanid_mask", self.wanid_mask as u64);
        w.kv_u64("matched", self.matched as u64);
        w.kv_u64("flushed", self.flushed as u64);
        w.kv_bool("resync_scheduled", self.resync_scheduled);
        w.kv_bool("new_flows_routed", self.new_flows_routed);
        w.kv_bool("existing_flows_drained", self.existing_flows_drained);
        w.kv_str("convergence", self.convergence.as_str());
        w.end_obj();
        w.into_string()
    }
}

const PPPOE_SID_DIR: &str = "/run/zwrt-pppoe";
const LEGACY_PPPOE_SID_DIR: &str = "/var/run/zwrt-pppoe";

fn lock_root(fs_ops: &dyn TopologyFs) -> &Path {
    fs_ops.root_path().unwrap_or_else(|| Path::new("/"))
}

fn is_safe_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_sid_text(s: &str) -> Option<u16> {
    let t = s.trim();
    let parsed = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u16>().ok()
    };
    parsed.filter(|&sid| sid > 0 && sid != 0xffff)
}

fn read_runtime_pppoe_sid(fs_ops: &dyn TopologyFs, name: &str) -> Option<u16> {
    if !is_safe_iface_name(name) {
        return None;
    }
    let candidates = [
        format!("{PPPOE_SID_DIR}/{name}.sid"),
        format!("{LEGACY_PPPOE_SID_DIR}/{name}.sid"),
        format!("/run/pppoe/{name}.sid"),
    ];
    for path in &candidates {
        if let Some(raw) = fs_ops.read_bytes(path) {
            if let Ok(s) = std::str::from_utf8(&raw) {
                if let Some(sid) = parse_sid_text(s) {
                    return Some(sid);
                }
            }
        }
    }
    None
}

fn resolve_uci_interface_device(network: &UciPackage, logical: &str) -> Option<String> {
    let section = network
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some(logical))?;
    let dev = uci_get_first(section, "device").or_else(|| uci_get_first(section, "ifname"))?;
    // Named 802.1q devices need not follow the parent.VID convention.
    if let Some(vlan) = network.sections.iter().find(|s| {
        s.stype == "device"
            && uci_get_first(s, "name") == Some(dev)
            && uci_get_first(s, "type") == Some("8021q")
    }) {
        return Some(format!(
            "{}.{}",
            uci_get_first(vlan, "ifname")?,
            uci_get_first(vlan, "vid")?
        ));
    }
    Some(dev.to_owned())
}

/// Returns true when `logical` is an IPv6-only companion interface (`wan6`, `*_6`,
/// `proto == "dhcpv6"`, or `@<parent>` alias) sharing the same physical uplink with
/// an IPv4/PPPoE/DHCP WAN rather than being an independent multi-dial customer peer.
fn is_ipv6_companion_interface(network: &UciPackage, logical: &str) -> bool {
    if logical == "wan6" || logical.ends_with("_6") {
        return true;
    }
    if let Some(sec) = network
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some(logical))
    {
        if let Some(proto) = uci_get_first(sec, "proto") {
            if proto.eq_ignore_ascii_case("dhcpv6") {
                return true;
            }
        }
        if let Some(dev) = uci_get_first(sec, "device").or_else(|| uci_get_first(sec, "ifname")) {
            if dev.starts_with('@') {
                return true;
            }
        }
    }
    false
}

/// Parse `/proc/net/pppoe` lines into `(sid, remote_mac_lower, device_name)`.
fn parse_proc_net_pppoe(raw: &str) -> Vec<(u16, String, String)> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 3 || toks[0].eq_ignore_ascii_case("id") {
            continue;
        }
        let hex_str = toks[0]
            .strip_prefix("0x")
            .or_else(|| toks[0].strip_prefix("0X"))
            .unwrap_or(toks[0]);
        let Ok(sid_u32) = u32::from_str_radix(hex_str, 16) else {
            continue;
        };
        if sid_u32 == 0 || sid_u32 >= 0xffff {
            continue;
        }
        rows.push((
            sid_u32 as u16,
            toks[1].to_ascii_lowercase(),
            toks[2].to_string(),
        ));
    }
    rows
}

fn collect_claimed_pppoe_sids(fs_ops: &dyn TopologyFs, exclude_iface: &str) -> Vec<u16> {
    let mut claimed = Vec::new();
    for dir in [PPPOE_SID_DIR, LEGACY_PPPOE_SID_DIR] {
        let Some(entries) = fs_ops.read_dir_names(dir) else {
            continue;
        };
        for fname in entries {
            let Some(stem) = fname.strip_suffix(".sid") else {
                continue;
            };
            if stem == exclude_iface {
                continue;
            }
            if let Some(raw) = fs_ops.read_bytes(&format!("{dir}/{fname}")) {
                if let Ok(s) = std::str::from_utf8(&raw) {
                    if let Some(sid) = parse_sid_text(s) {
                        if !claimed.contains(&sid) {
                            claimed.push(sid);
                        }
                    }
                }
            }
        }
    }
    claimed
}

fn capture_pppoe_sid(fs_ops: &dyn TopologyFs, iface: &str, pppdev: &str) -> Option<u16> {
    let raw_bytes = fs_ops.read_bytes("/proc/net/pppoe")?;
    let raw = String::from_utf8_lossy(&raw_bytes);
    let rows = parse_proc_net_pppoe(&raw);
    if rows.is_empty() {
        return None;
    }

    // 1. Direct match on pppdev (e.g. mock /proc/net/pppoe or pppoe-<iface> row)
    let mut candidates: Vec<&(u16, String, String)> = if !pppdev.is_empty() {
        rows.iter().filter(|r| r.2 == pppdev).collect()
    } else {
        Vec::new()
    };

    // 2. Match against lower Ethernet/VLAN device (standard Linux /proc/net/pppoe layout)
    if candidates.is_empty() {
        let mut lower_dev = uci_load_file(fs_ops, "/etc/config/network")
            .and_then(|net| resolve_uci_interface_device(&net, iface));
        if lower_dev.is_none() && !pppdev.is_empty() {
            if let Some(entries) = fs_ops.read_dir_names(&format!("/sys/class/net/{pppdev}")) {
                lower_dev = entries
                    .into_iter()
                    .find_map(|e| e.strip_prefix("lower_").map(|s| s.to_string()));
            }
        }
        if lower_dev.is_none() && !fs_ops.is_mock_root() {
            lower_dev = std::env::var("DEVICE").ok().filter(|s| !s.is_empty());
        }
        if let Some(ref ldev) = lower_dev {
            candidates = rows.iter().filter(|r| &r.2 == ldev).collect();
        }
    }

    if candidates.is_empty() {
        return None;
    }

    // Narrow by peer AC MAC if pppd exported MACREMOTE on a live host.
    if !fs_ops.is_mock_root() {
        if let Ok(mac) = std::env::var("MACREMOTE") {
            let mac_l = mac.trim().to_ascii_lowercase();
            if !mac_l.is_empty() {
                let by_mac: Vec<&(u16, String, String)> =
                    candidates.iter().copied().filter(|r| r.1 == mac_l).collect();
                if !by_mac.is_empty() {
                    candidates = by_mac;
                }
            }
        }
    }

    // Exclude SIDs already claimed by active sibling multi-dial interfaces.
    let claimed = collect_claimed_pppoe_sids(fs_ops, iface);
    if !claimed.is_empty() {
        let unclaimed: Vec<&(u16, String, String)> = candidates
            .iter()
            .copied()
            .filter(|r| !claimed.contains(&r.0))
            .collect();
        if !unclaimed.is_empty() {
            candidates = unclaimed;
        }
    }

    candidates.last().map(|r| r.0)
}

fn unlink_pppoe_sid(fs_ops: &dyn TopologyFs, iface: &str) {
    if !is_safe_iface_name(iface) {
        return;
    }
    let root = lock_root(fs_ops);
    for dir in [PPPOE_SID_DIR, LEGACY_PPPOE_SID_DIR] {
        let path = locks::resolve_path(root, &format!("{dir}/{iface}.sid"));
        let _ = fs::remove_file(path);
    }
}

fn handle_ppp_up(
    fs_ops: &dyn TopologyFs,
    iface: &str,
    pppdev: &str,
    stderr: &mut dyn Write,
) -> i32 {
    if !is_safe_iface_name(iface) {
        let _ = writeln!(stderr, "zx279133-wan-ports: invalid ppp interface '{iface}'");
        return 2;
    }
    if let Some(sid) = capture_pppoe_sid(fs_ops, iface, pppdev) {
        let sid_path = locks::resolve_path(
            lock_root(fs_ops),
            &format!("{PPPOE_SID_DIR}/{iface}.sid"),
        );
        if let Err(e) = atomic_io::write_atomic_str(&sid_path, &format!("0x{sid:04x}\n"), 0o600) {
            let _ = writeln!(
                stderr,
                "zx279133-wan-ports: failed persisting PPPoE SID for {iface}: {e}"
            );
            return 1;
        }
    }
    0
}

fn netdev_is_iff_up(fs_ops: &dyn TopologyFs, dev: &str) -> bool {
    if !is_safe_iface_name(dev) {
        return false;
    }
    let Some(raw) = fs_ops.read_bytes(&format!("/sys/class/net/{dev}/flags")) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&raw) else {
        return false;
    };
    let t = s.trim();
    let parsed = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    };
    parsed.is_some_and(|flags| (flags & 0x1) != 0)
}

fn handle_ppp_down(
    fs_ops: &dyn TopologyFs,
    ctl: &dyn NpuCtl,
    iface: &str,
    pppdev: Option<&str>,
    sid_opt: Option<u16>,
    stderr: &mut dyn Write,
) -> i32 {
    if !is_safe_iface_name(iface) {
        let _ = writeln!(stderr, "zx279133-wan-ports: invalid ppp interface '{iface}'");
        return 2;
    }
    // OpenWrt wires `/lib/netifd/ppp-down` as BOTH `ip-down-script` and `ipv6-down-script`.
    // In `pppd/sys-linux.c`, `sifdown`/`sif6down` clears `IFF_UP` (0x1) before running the
    // down script ONLY when both IPCP and IPV6CP are down. When one NCP flaps while the
    // other remains active, `pppdev` stays `IFF_UP` — keep live NPU flows and `<iface>.sid` intact!
    if let Some(pdev) = pppdev.filter(|s| !s.is_empty()) {
        if netdev_is_iff_up(fs_ops, pdev) {
            return 0;
        }
    }
    if let Ok(mut req) = resolve_wan_binding_with_sid(fs_ops, iface, sid_opt) {
        req.flags = ZTE_NPU_WAN_BIND_F_FLUSH;
        if let Err(err) = ctl.wan_binding(&mut req) {
            if !matches!(err, ENOTTY | EOPNOTSUPP | ENODEV) {
                let _ = writeln!(
                    stderr,
                    "zx279133-wan-ports: ppp-down flush failed for {iface}: {}",
                    errno_msg(err)
                );
            }
        }
    }
    unlink_pppoe_sid(fs_ops, iface);
    0
}

/// Resolve a Patch 749 `(ifindex, vlan_id, pppoe_sid)` binding request from UCI + sysfs.
///
/// Supports multi-dial lines sharing the same physical port & VLAN when a specific
/// `pppoe_sid` (`1..=65534`) is provided (or discovered from `/run/zwrt-pppoe/<name>.sid`).
/// Excludes IPv6-only companion interfaces (`wan6`, `*_6`, `proto == "dhcpv6"`, `@<parent>`)
/// from sibling peer ambiguity when checking an IPv4/PPPoE/DHCP WAN, while still refusing
/// ambiguous `pppoe_sid == 0` across independent multi-dial siblings so healthy sessions
/// are never wiped.
pub fn resolve_wan_binding_with_sid(
    fs_ops: &dyn TopologyFs,
    name: &str,
    pppoe_sid: Option<u16>,
) -> Result<zte_npu_wan_binding_req, WanBindingResolveError> {
    let sid = match pppoe_sid {
        Some(0xffff) => return Err(WanBindingResolveError::InvalidPppoeSid(0xffff)),
        Some(s) => s,
        None => read_runtime_pppoe_sid(fs_ops, name).unwrap_or(0),
    };

    let networks = wan_networks(fs_ops, &mut StrSet::default());
    if !networks.as_slice().iter().any(|n| n == name) {
        return Err(WanBindingResolveError::NotAWanInterface(name.to_string()));
    }
    let network = uci_load_file(fs_ops, "/etc/config/network")
        .ok_or_else(|| WanBindingResolveError::UnresolvableDevice(name.to_string()))?;

    let is_dsa = detect_dsa_topology_with(fs_ops);
    let resolve = |logical: &str| -> Option<(String, u16)> {
        let dev = resolve_uci_interface_device(&network, logical)?;
        let (base, vlan_id) = wan_binding_device(&dev)?;
        let mut ports = StrSet::default();
        resolve_phys_ports_recursive(fs_ops, base, is_dsa, false, 0, &mut ports);
        let [port] = ports.as_slice() else {
            return None;
        };
        Some((port.clone(), vlan_id))
    };

    let target = resolve(name)
        .ok_or_else(|| WanBindingResolveError::UnresolvableDevice(name.to_string()))?;

    let target_is_v6 = is_ipv6_companion_interface(&network, name);
    let peers: Vec<String> = networks
        .as_slice()
        .iter()
        .filter(|n| {
            if n.as_str() == name {
                return false;
            }
            if !target_is_v6 && is_ipv6_companion_interface(&network, n) {
                return false;
            }
            resolve(n).as_ref() == Some(&target)
        })
        .cloned()
        .collect();
    if !peers.is_empty() && sid == 0 {
        return Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid {
            logical_wan: name.to_string(),
            lower_device: target.0,
            vlan_id: target.1,
            peers,
        });
    }

    let (base, vlan_id) = target;
    let raw = fs_ops
        .read_bytes(&format!("/sys/class/net/{base}/ifindex"))
        .ok_or_else(|| WanBindingResolveError::InvalidIfindex(base.clone()))?;
    let ifindex = std::str::from_utf8(&raw)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&i| i > 0 && i <= i32::MAX as u32)
        .ok_or_else(|| WanBindingResolveError::InvalidIfindex(base.clone()))?;

    Ok(zte_npu_wan_binding_req {
        version: ZTE_NPU_CTL_VERSION,
        ifindex,
        vlan_id,
        pppoe_sid: sid,
        ..Default::default()
    })
}

/// Query current hardware WANID mask and matched flow count for a [`WanLineIdentity`].
pub fn query_wan_binding(
    identity: &mut WanLineIdentity,
    ctl: &dyn NpuCtl,
) -> Result<WanBindingFlushOutcome, WanBindingResolveError> {
    let mut req = identity.to_binding_req(false)?;
    let rc = ctl.wan_binding(&mut req);
    let convergence = match rc {
        Ok(()) => {
            identity.observed_wanid_mask = req.wanid_mask;
            if req.matched == 0 {
                FlushConvergenceState::NoActiveFlows
            } else {
                FlushConvergenceState::FlushedResyncPending
            }
        }
        Err(ENOTTY | EOPNOTSUPP) => FlushConvergenceState::UnsupportedByKernel,
        Err(errno) => FlushConvergenceState::Failed { errno },
    };
    Ok(WanBindingFlushOutcome {
        logical_wan_id: identity.logical_wan_id.clone(),
        ifindex: req.ifindex,
        vlan_id: req.vlan_id,
        pppoe_sid: req.pppoe_sid,
        previous_generation: identity.connection_generation,
        new_generation: identity.connection_generation,
        wanid_mask: req.wanid_mask,
        matched: req.matched,
        flushed: req.flushed,
        resync_scheduled: false,
        new_flows_routed: false,
        existing_flows_drained: req.matched == 0 && rc.is_ok(),
        convergence,
    })
}

/// Execute a Patch 749 precision flush for a single [`WanLineIdentity`] `(ifindex, vlan_id, pppoe_sid)`,
/// bump `connection_generation` to prevent stale flow aliasing, parse `wanid_mask`/`matched`/`flushed`,
/// and surface `-EIO` or partial flushes (`flushed < matched`) honestly as `PartialFlushDegraded`.
pub fn flush_wan_binding(
    identity: &mut WanLineIdentity,
    ctl: &dyn NpuCtl,
    new_flows_routed: bool,
) -> Result<WanBindingFlushOutcome, WanBindingResolveError> {
    let mut req = identity.to_binding_req(true)?;
    let prev_gen = identity.connection_generation;
    let rc = ctl.wan_binding(&mut req);
    identity.observed_wanid_mask = req.wanid_mask;
    identity.connection_generation = prev_gen.saturating_add(1).max(1);

    let (convergence, resync_scheduled, existing_flows_drained) = match rc {
        Ok(()) => {
            if req.matched == 0 {
                (FlushConvergenceState::NoActiveFlows, false, true)
            } else if req.flushed < req.matched {
                (
                    FlushConvergenceState::PartialFlushDegraded {
                        matched: req.matched,
                        flushed: req.flushed,
                    },
                    req.flushed > 0,
                    false,
                )
            } else {
                (
                    FlushConvergenceState::FlushedResyncPending,
                    req.flushed > 0,
                    true,
                )
            }
        }
        Err(EIO) => (
            FlushConvergenceState::PartialFlushDegraded {
                matched: req.matched,
                flushed: req.flushed,
            },
            req.flushed > 0,
            false,
        ),
        Err(ENOTTY | EOPNOTSUPP) => (FlushConvergenceState::UnsupportedByKernel, false, false),
        Err(errno) => (FlushConvergenceState::Failed { errno }, false, false),
    };

    Ok(WanBindingFlushOutcome {
        logical_wan_id: identity.logical_wan_id.clone(),
        ifindex: req.ifindex,
        vlan_id: req.vlan_id,
        pppoe_sid: req.pppoe_sid,
        previous_generation: prev_gen,
        new_generation: identity.connection_generation,
        wanid_mask: req.wanid_mask,
        matched: req.matched,
        flushed: req.flushed,
        resync_scheduled,
        new_flows_routed,
        existing_flows_drained,
        convergence,
    })
}

/// Truthful USB-WAN PPU D-22 / Patch 435 hardware offload capability status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbWanOffload {
    /// SMAC0 / HW Port 1 / internal PHY10 is occupied by an enabled physical GE port
    /// (e.g. `ge-ports/port@0` label `lan5` on G100S-17N3 / G100P-17N3-256M / G100P-17N6).
    /// USB WAN adapters MUST run on Linux software forwarding only.
    UnsupportedSmac0InUse,
    /// Platform is ZX279132, DSA switch mode, or does not enable `zte,direct-multi-port`.
    UnsupportedPlatformTopology,
    /// DTB confirms SMAC0 free and Patch 435 `/sys/kernel/debug/zx279133-usb` is live.
    SupportedD22Active,
    /// DTB confirms SMAC0 free, but Patch 435 runtime hook is not observed active yet.
    SupportedD22Available,
    /// Device tree unavailable; conservatively refuse to claim hardware offload.
    Unknown,
}

impl UsbWanOffload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSmac0InUse => "unsupported_smac0_in_use",
            Self::UnsupportedPlatformTopology => "unsupported_platform_topology",
            Self::SupportedD22Active => "supported_d22_active",
            Self::SupportedD22Available => "supported_d22_available",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_hw_supported(self) -> bool {
        matches!(self, Self::SupportedD22Active | Self::SupportedD22Available)
    }
}

/// Forensic report returned by [`probe_usb_wan_offload_with`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbWanCapabilityReport {
    pub status: UsbWanOffload,
    pub board_compatible: Option<String>,
    pub smac0_occupant_label: Option<String>,
    pub smac0_dt_node: Option<String>,
    pub direct_multi_port: bool,
    pub dsa_topology: bool,
    pub patch435_debugfs_present: bool,
    pub forwarding_path: &'static str,
    pub reason: String,
}

impl UsbWanCapabilityReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("status", self.status.as_str());
        w.kv_bool("usb_wan_d22_supported", self.status.is_hw_supported());
        w.kv_opt_str("board_compatible", self.board_compatible.as_deref());
        w.kv_opt_str("smac0_occupant_label", self.smac0_occupant_label.as_deref());
        w.kv_opt_str("smac0_dt_node", self.smac0_dt_node.as_deref());
        w.kv_bool("direct_multi_port", self.direct_multi_port);
        w.kv_bool("dsa_topology", self.dsa_topology);
        w.kv_bool("patch435_debugfs_present", self.patch435_debugfs_present);
        w.kv_str("forwarding_path", self.forwarding_path);
        w.kv_str("reason", &self.reason);
        w.end_obj();
        w.into_string()
    }
}

fn read_dt_cstr(fs_ops: &dyn TopologyFs, path: &str) -> Option<String> {
    let raw = fs_ops.read_bytes(path)?;
    let nul_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..nul_end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_dt_u32_be(fs_ops: &dyn TopologyFs, path: &str) -> Option<u32> {
    let raw = fs_ops.read_bytes(path)?;
    if raw.len() >= 4 {
        Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    } else {
        None
    }
}

fn dt_node_is_available(fs_ops: &dyn TopologyFs, node_dir: &str) -> bool {
    if !fs_ops.exists(node_dir) {
        return false;
    }
    match read_dt_cstr(fs_ops, &format!("{node_dir}/status")) {
        None => true,
        Some(s) => s == "okay" || s == "ok",
    }
}

/// Real hardware probe for USB-WAN D-22 / Patch 435 offload capability (P0-05).
///
/// Mirrors kernel `zx279133_usb_smac0_available()` (`K/435:233-284`):
/// - Checks `/proc/device-tree` (and `/sys/firmware/devicetree/base`) for `ge-ports` /
///   `sg351-ge-ports` child `port@*` with `reg == <0>` (SMAC0 / HW Port 1 / internal PHY 10).
/// - On all three official G100 boards (`g100s-17n3`, `g100p-17n3-256m`, `g100p-17n6`),
///   `port@0` is enabled with `label = "lan5"`, so this ALWAYS returns
///   [`UsbWanOffload::UnsupportedSmac0InUse`] and NEVER falsely claims D-22 hardware offload!
pub fn probe_usb_wan_offload_with(fs_ops: &dyn TopologyFs) -> UsbWanCapabilityReport {
    let dt_base = if fs_ops.exists("/proc/device-tree/compatible")
        || fs_ops.exists("/proc/device-tree/soc")
    {
        Some("/proc/device-tree")
    } else if fs_ops.exists("/sys/firmware/devicetree/base/compatible")
        || fs_ops.exists("/sys/firmware/devicetree/base/soc")
    {
        Some("/sys/firmware/devicetree/base")
    } else {
        None
    };

    let dsa_topology = detect_dsa_topology_with(fs_ops);
    let patch435_debugfs_present = fs_ops.exists("/sys/kernel/debug/zx279133-usb");

    let Some(base) = dt_base else {
        // Sysfs fallback: if `lan5` is bound to ZX279133 direct-GE driver, SMAC0 is occupied.
        if matches!(
            read_driver_basename(fs_ops, "lan5").as_deref(),
            Some("zx279133-eth" | "zx279133-ge" | "zx279133-sg351-ge")
        ) {
            return UsbWanCapabilityReport {
                status: UsbWanOffload::UnsupportedSmac0InUse,
                board_compatible: None,
                smac0_occupant_label: Some("lan5".to_string()),
                smac0_dt_node: None,
                direct_multi_port: true,
                dsa_topology,
                patch435_debugfs_present,
                forwarding_path: "software_only",
                reason: "SMAC0/HW Port 1 occupied by physical port 'lan5' (sysfs fallback); USB-WAN D-22 offload unsupported".to_string(),
            };
        }
        return UsbWanCapabilityReport {
            status: UsbWanOffload::Unknown,
            board_compatible: None,
            smac0_occupant_label: None,
            smac0_dt_node: None,
            direct_multi_port: false,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "unknown",
            reason: "Device Tree unavailable; refusing to claim USB-WAN D-22 hardware offload"
                .to_string(),
        };
    };

    let board_compatible = fs_ops
        .read_bytes(&format!("{base}/compatible"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|s| !s.is_empty());

    let eth_node = format!("{base}/soc/ethernet@19000000");
    let direct_multi_port = fs_ops.exists(&format!("{eth_node}/zte,direct-multi-port"));

    // 1. ZX279132 or DSA or non-multi-port boards cannot run Patch 435 D-22.
    let is_zx279132 = board_compatible
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("zx279132"))
        .unwrap_or(false);
    if is_zx279132 || dsa_topology || !direct_multi_port {
        return UsbWanCapabilityReport {
            status: UsbWanOffload::UnsupportedPlatformTopology,
            board_compatible,
            smac0_occupant_label: None,
            smac0_dt_node: None,
            direct_multi_port,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "software_only",
            reason: "Patch 435 USB-WAN D-22 requires ZX279133 direct-multi-port (non-DSA, non-ZX279132)".to_string(),
        };
    }

    // 2. Check `zte,primary-hw-port == <1>` (SMAC0 / HW Port 1 occupied by primary port)
    if read_dt_u32_be(fs_ops, &format!("{eth_node}/zte,primary-hw-port")) == Some(1) {
        let label = read_dt_cstr(fs_ops, &format!("{eth_node}/label"));
        return UsbWanCapabilityReport {
            status: UsbWanOffload::UnsupportedSmac0InUse,
            board_compatible,
            smac0_occupant_label: label,
            smac0_dt_node: Some(eth_node),
            direct_multi_port,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "software_only",
            reason: "SMAC0 / HW Port 1 is assigned as primary_hw_port; USB-WAN D-22 unsupported"
                .to_string(),
        };
    }

    // 3. Mirror `zx279133_usb_dt_uses_smac0()` (`K/435:237-266`):
    //    inspect `ge-ports` and `sg351-ge-ports` for any available `port@*` with `reg == <0>`.
    for ge_sub in ["ge-ports", "sg351-ge-ports"] {
        let ge_dir = format!("{eth_node}/{ge_sub}");
        if !dt_node_is_available(fs_ops, &ge_dir) {
            continue;
        }
        if let Some(children) = fs_ops.read_dir_names(&ge_dir) {
            let mut sorted = children;
            sorted.sort();
            for child in sorted {
                if child != "port" && !child.starts_with("port@") {
                    continue;
                }
                let child_path = format!("{ge_dir}/{child}");
                if !dt_node_is_available(fs_ops, &child_path) {
                    continue;
                }
                let reg_zero = read_dt_u32_be(fs_ops, &format!("{child_path}/reg")) == Some(0)
                    || child == "port@0";
                if reg_zero {
                    let label = read_dt_cstr(fs_ops, &format!("{child_path}/label"))
                        .unwrap_or_else(|| "smac0".to_string());
                    return UsbWanCapabilityReport {
                        status: UsbWanOffload::UnsupportedSmac0InUse,
                        board_compatible,
                        smac0_occupant_label: Some(label.clone()),
                        smac0_dt_node: Some(child_path.clone()),
                        direct_multi_port,
                        dsa_topology,
                        patch435_debugfs_present,
                        forwarding_path: "software_only",
                        reason: format!(
                            "SMAC0 / HW Port 1 occupied by DTB {child_path} (label='{label}'); \
                             Patch 435 USB-WAN D-22 hardware offload is unsupported (software forwarding only)"
                        ),
                    };
                }
            }
        }
    }

    // 4. Secondary sysfs check: if `lan5` exists on ZX279133 GE driver despite minimal DT fixture
    if matches!(
        read_driver_basename(fs_ops, "lan5").as_deref(),
        Some("zx279133-eth" | "zx279133-ge" | "zx279133-sg351-ge")
    ) {
        return UsbWanCapabilityReport {
            status: UsbWanOffload::UnsupportedSmac0InUse,
            board_compatible,
            smac0_occupant_label: Some("lan5".to_string()),
            smac0_dt_node: None,
            direct_multi_port,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "software_only",
            reason: "SMAC0 occupied by active netdev 'lan5'; USB-WAN D-22 hardware offload unsupported".to_string(),
        };
    }

    // 5. SMAC0 is genuinely free in DTB
    if patch435_debugfs_present {
        UsbWanCapabilityReport {
            status: UsbWanOffload::SupportedD22Active,
            board_compatible,
            smac0_occupant_label: None,
            smac0_dt_node: None,
            direct_multi_port,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "npu_d22_hw",
            reason: "SMAC0 free in DTB and Patch 435 runtime hook (/sys/kernel/debug/zx279133-usb) active".to_string(),
        }
    } else {
        UsbWanCapabilityReport {
            status: UsbWanOffload::SupportedD22Available,
            board_compatible,
            smac0_occupant_label: None,
            smac0_dt_node: None,
            direct_multi_port,
            dsa_topology,
            patch435_debugfs_present,
            forwarding_path: "software_only",
            reason: "SMAC0 free in DTB; Patch 435 USB-WAN D-22 available once USB netdev driver & runtime hook bind".to_string(),
        }
    }
}

/// Live USB-WAN D-22 capability probe honoring `ZTE_SYSROOT`.
pub fn probe_usb_wan_offload() -> UsbWanCapabilityReport {
    let fs_ops = RealTopologyFs::new();
    probe_usb_wan_offload_with(&fs_ops)
}

/// Use the configured L2 name, which survives the disappearance of the
/// PPP interface on ifdown. Never expand an ambiguous shared link to all
/// of its sessions. The device index is always resolved at the event.
#[cfg(test)]
fn logical_binding(fs_ops: &dyn TopologyFs, name: &str) -> Option<zte_npu_wan_binding_req> {
    resolve_wan_binding_with_sid(fs_ops, name, None).ok()
}

fn parse_optional_sid_flag(args: &[String], start_idx: usize) -> Result<Option<u16>, String> {
    let mut i = start_idx;
    while i < args.len() {
        if args[i] == "--sid" {
            let raw = args
                .get(i + 1)
                .ok_or_else(|| "missing value after --sid".to_string())?;
            let sid = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                u16::from_str_radix(hex, 16)
            } else {
                raw.parse::<u16>()
            }
            .map_err(|_| format!("invalid --sid value '{raw}'"))?;
            if sid == 0xffff {
                return Err("pppoe_sid 0xffff is forbidden by Patch 749".to_string());
            }
            return Ok(Some(sid));
        }
        i += 1;
    }
    Ok(None)
}

/// Testable Patch 749 flush for logical WAN `iface`, serialized under `FERRO_WAN_PORTS_LOCK`.
///
/// Returns `Ok(true)` when the hardware binding flush completed cleanly, `Ok(false)` when
/// the running kernel/device lacks Patch 749 (`ENOTTY`/`EOPNOTSUPP`/`ENODEV`), or `Err(msg)`
/// on unresolved/ambiguous binding or partial/hard I/O error.
pub fn flush_wan_binding_for_iface_with(
    fs_ops: &dyn TopologyFs,
    ctl: &dyn NpuCtl,
    iface: &str,
) -> Result<bool, String> {
    let _wan_lock = locks::acquire_under(lock_root(fs_ops), locks::FERRO_WAN_PORTS_LOCK).ok();
    let mut req = resolve_wan_binding_with_sid(fs_ops, iface, None).map_err(|e| e.to_string())?;
    req.flags = ZTE_NPU_WAN_BIND_F_FLUSH;
    match ctl.wan_binding(&mut req) {
        Ok(()) => {
            if req.flushed < req.matched {
                Err(format!(
                    "partial NPU binding flush for '{iface}' (matched={}, flushed={})",
                    req.matched, req.flushed
                ))
            } else {
                Ok(true)
            }
        }
        Err(ENOTTY | EOPNOTSUPP | ENODEV) => Ok(false),
        Err(errno) => Err(format!(
            "NPU binding flush ioctl failed for '{iface}': {}",
            errno_msg(errno)
        )),
    }
}

/// Resolve and execute a Patch 749 NPU hardware flow flush for logical WAN `iface`
/// (honoring `ZTE_SYSROOT`, `/run/zwrt-pppoe/<iface>.sid`, and `FERRO_WAN_PORTS_LOCK`).
pub fn flush_wan_binding_for_iface(iface: &str) -> Result<bool, String> {
    let fs_ops = RealTopologyFs::new();
    let ctl = LinuxNpuCtl::new();
    flush_wan_binding_for_iface_with(&fs_ops, &ctl, iface)
}

fn sorted_port_names(count: u32, buf: &[[u8; 16]; ZTE_NPU_WAN_MAX_PORTS]) -> Vec<String> {
    let n = (count as usize).min(ZTE_NPU_WAN_MAX_PORTS);
    let mut ports: Vec<String> = (0..n)
        .map(|i| cstr_from_buf(&buf[i]).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ports.sort();
    ports
}

pub const WAN_PORTS_STAMP_REL_PATH: &str = "/var/run/zx279133-wan-ports.stamp";
pub const WAN_PORTS_STAMP_TTL_MS: u64 = 1_000;

fn fnv1a64_feed(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Compute a zero-fork state fingerprint over UCI `network`/`firewall`, `/sys/class/net`
/// topology, PPPoE session files, and CLI arguments so redundant boot-storm invocations
/// within 1s can short-circuit before spawning `/bin/ubus` or issuing duplicate ioctls.
fn compute_wan_ports_state_digest(fs_ops: &dyn TopologyFs, args: &[String]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for arg in args.iter().skip(1) {
        h = fnv1a64_feed(h, arg.as_bytes());
        h = fnv1a64_feed(h, &[0xff]);
    }
    for cfg in ["/etc/config/network", "/etc/config/firewall"] {
        h = fnv1a64_feed(h, cfg.as_bytes());
        if let Some(bytes) = fs_ops.read_bytes(cfg) {
            h = fnv1a64_feed(h, &bytes);
        }
        h = fnv1a64_feed(h, &[0xfe]);
    }
    if let Some(mut devs) = fs_ops.read_dir_names("/sys/class/net") {
        devs.sort();
        for d in devs {
            if d.starts_with('.') {
                continue;
            }
            h = fnv1a64_feed(h, d.as_bytes());
            if fs_ops.exists(&format!("/sys/class/net/{d}/brport")) {
                h = fnv1a64_feed(h, b":brport");
            }
            if let Some(ifx) = fs_ops.read_bytes(&format!("/sys/class/net/{d}/ifindex")) {
                h = fnv1a64_feed(h, &ifx);
            }
            h = fnv1a64_feed(h, &[0xfd]);
        }
    }
    if let Some(mut sids) = fs_ops.read_dir_names("/run/zwrt-pppoe") {
        sids.sort();
        for s in sids {
            if s.starts_with('.') {
                continue;
            }
            h = fnv1a64_feed(h, s.as_bytes());
            if let Some(b) = fs_ops.read_bytes(&format!("/run/zwrt-pppoe/{s}")) {
                h = fnv1a64_feed(h, &b);
            }
            h = fnv1a64_feed(h, &[0xfc]);
        }
    }
    h
}

fn stamp_path_for(fs_ops: &dyn TopologyFs) -> PathBuf {
    resolve_root_path(fs_ops.root_path(), WAN_PORTS_STAMP_REL_PATH)
}

fn stamp_is_fresh(stamp_path: &Path, now_ms: u64, ttl_ms: u64, expected_digest: u64) -> bool {
    if ttl_ms == 0 {
        return false;
    }
    let Ok(raw) = fs::read_to_string(stamp_path) else {
        return false;
    };
    let mut ts_opt: Option<u64> = None;
    let mut dig_opt: Option<u64> = None;
    for tok in raw.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("mono_ms=") {
            ts_opt = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("digest=") {
            dig_opt = u64::from_str_radix(v, 16).ok();
        }
    }
    match (ts_opt, dig_opt) {
        (Some(prev_ms), Some(dig)) => {
            dig == expected_digest && now_ms >= prev_ms && now_ms.saturating_sub(prev_ms) < ttl_ms
        }
        _ => false,
    }
}

fn write_stamp(stamp_path: &Path, now_ms: u64, digest: u64) {
    let body = format!("mono_ms={now_ms} digest={digest:016x}\n");
    let _ = atomic_io::write_atomic_str(stamp_path, &body, 0o644);
}

fn wan_ports_match_live_status(desired: &zte_npu_wan_ports_req, ctl: &dyn NpuCtl) -> bool {
    let mut cur = *desired;
    cur.version = ZTE_NPU_CTL_VERSION;
    cur.op = ZTE_NPU_WAN_OP_GET;
    cur.active_count = 0;
    if ctl.sync_wan_ports(&mut cur, false).is_err() {
        return false;
    }
    let want = sorted_port_names(desired.count, &desired.ifnames);
    let active = sorted_port_names(cur.active_count, &cur.active_ifnames);
    want == active
}

/// Core testable `zx279133-wan-ports` runner (`args[0]` = applet name, `args[1..]` = options).
pub fn run_wan_ports(
    args: &[String],
    fs_ops: &dyn TopologyFs,
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let ttl_ms = if fs_ops.is_mock_root() {
        0
    } else {
        WAN_PORTS_STAMP_TTL_MS
    };
    run_wan_ports_with_stamp(
        args,
        fs_ops,
        ctl,
        stdout,
        stderr,
        zte_sys::libc_ffi::monotonic_ms(),
        ttl_ms,
    )
}

/// Inner runner with explicit monotonic timestamp & stamp TTL (`1_000 ms` in production)
/// for deterministic idempotency testing.
pub fn run_wan_ports_with_stamp(
    args: &[String],
    fs_ops: &dyn TopologyFs,
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    now_ms: u64,
    stamp_ttl_ms: u64,
) -> i32 {
    let command = args.get(1).map(String::as_str);
    if command == Some("--usb-wan-cap") {
        let rep = probe_usb_wan_offload_with(fs_ops);
        let _ = writeln!(stdout, "{}", rep.to_json());
        return 0;
    }

    let _wan_lock = locks::acquire_under(lock_root(fs_ops), locks::FERRO_WAN_PORTS_LOCK).ok();

    if command == Some("--ppp-up") {
        let iface = args.get(2).map(String::as_str).unwrap_or("");
        let pppdev = args.get(3).map(String::as_str).unwrap_or("");
        return handle_ppp_up(fs_ops, iface, pppdev, stderr);
    }
    if command == Some("--ppp-down") {
        let iface = args.get(2).map(String::as_str).unwrap_or("");
        let (pppdev, flags_start) = match args.get(3).map(String::as_str) {
            Some(a) if !a.is_empty() && !a.starts_with("--") => (Some(a), 4),
            _ => (None, 3),
        };
        let sid_opt = match parse_optional_sid_flag(args, flags_start) {
            Ok(s) => s,
            Err(msg) => {
                let _ = writeln!(stderr, "zx279133-wan-ports: {msg}");
                return 2;
            }
        };
        return handle_ppp_down(fs_ops, ctl, iface, pppdev, sid_opt, stderr);
    }

    let eligible_for_stamp = stamp_ttl_ms > 0
        && (command.is_none()
            || (command == Some("--hotplug") && args.get(3).map(String::as_str) != Some("ifdown")));
    let stamp_info = if eligible_for_stamp {
        let sp = stamp_path_for(fs_ops);
        let dig = compute_wan_ports_state_digest(fs_ops, args);
        if stamp_is_fresh(&sp, now_ms, stamp_ttl_ms, dig) {
            return 0;
        }
        Some((sp, dig))
    } else {
        None
    };

    if command == Some("--binding") || command == Some("--hotplug") {
        let event = command == Some("--hotplug");
        let name = args.get(2).map(String::as_str).unwrap_or("");
        let sid_opt = match parse_optional_sid_flag(args, 3) {
            Ok(s) => s,
            Err(msg) => {
                let _ = writeln!(stderr, "zx279133-wan-ports: {msg}");
                return 2;
            }
        };
        let mut binding = resolve_wan_binding_with_sid(fs_ops, name, sid_opt).ok();
        let down = event && args.get(3).map(String::as_str) == Some("ifdown");
        if let Some(ref mut req) = binding {
            if down {
                req.flags = ZTE_NPU_WAN_BIND_F_FLUSH;
            }
            match ctl.wan_binding(req) {
                Ok(()) if !event => {
                    let _ = writeln!(
                        stdout,
                        "ifindex={} vlan={} pppoe_sid={} wanid_mask={:#010x} matched={} flushed={}",
                        req.ifindex,
                        req.vlan_id,
                        req.pppoe_sid,
                        req.wanid_mask,
                        req.matched,
                        req.flushed
                    );
                    return 0;
                }
                Ok(()) => (),
                Err(ENOTTY | EOPNOTSUPP) => {
                    if !event {
                        let _ = writeln!(stderr, "当前系统不支持按线路查询加速状态");
                        return 1;
                    }
                }
                Err(_) => {
                    let _ = writeln!(stderr, "未能更新线路加速状态");
                    if !event {
                        return 1;
                    }
                }
            }
        } else if !event {
            let _ = writeln!(stderr, "无法唯一确定外网线路");
            return 1;
        }
        if down {
            unlink_pppoe_sid(fs_ops, name);
        }
        // Old drivers and unresolved links still get the existing role sync.
    }
    if args.get(1).map(|s| s.as_str()) == Some("--status") {
        let mut req = collect_wan_phys_ports_with(fs_ops);
        req.version = ZTE_NPU_CTL_VERSION;
        req.op = ZTE_NPU_WAN_OP_GET;
        if let Err(err) = ctl.sync_wan_ports(&mut req, false) {
            let _ = writeln!(
                stderr,
                "zx279133-wan-ports: status failed: {}",
                errno_msg(err)
            );
            return 1;
        }
        let _ = write!(stdout, "configured=");
        let n_cfg = (req.count as usize).min(ZTE_NPU_WAN_MAX_PORTS);
        for i in 0..n_cfg {
            let _ = write!(
                stdout,
                "{}{}",
                if i > 0 { "," } else { "" },
                cstr_from_buf(&req.ifnames[i])
            );
        }
        let _ = write!(stdout, "\nactive=");
        let n_act = (req.active_count as usize).min(ZTE_NPU_WAN_MAX_PORTS);
        for i in 0..n_act {
            let _ = write!(
                stdout,
                "{}{}",
                if i > 0 { "," } else { "" },
                cstr_from_buf(&req.active_ifnames[i])
            );
        }
        let _ = writeln!(stdout, "\nhas_pon={}", req.has_pon_port);
        return 0;
    }

    let mut req = collect_wan_phys_ports_with(fs_ops);
    let synced_ok = if wan_ports_match_live_status(&req, ctl) {
        true
    } else {
        ctl.sync_wan_ports(&mut req, true).is_ok()
    };
    if synced_ok {
        if let Some((sp, dig)) = stamp_info {
            write_stamp(&sp, now_ms, dig);
        }
    }
    // Tolerate early boot when kmod-zte-fnoffload is not yet loaded
    0
}

/// Public applet entrypoint (`args[0]` = applet name, `args[1..]` = CLI options).
pub fn main_wan_ports(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let fs_ops = RealTopologyFs::new();
    let ctl = LinuxNpuCtl::new();
    run_wan_ports(args, &fs_ops, &ctl, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zte_sys::uapi_npu::{
        zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
        zte_npu_tun_op_req,
    };

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zte-npu-ctl-wan-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn write(&self, rel: &str, data: &[u8]) {
            let full = self.0.join(rel.trim_start_matches('/'));
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, data).unwrap();
        }
        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel.trim_start_matches('/'))).unwrap();
        }
        fn mk_netdev(&self, dev: &str, driver: Option<&str>) {
            self.mkdir(&format!("sys/class/net/{dev}"));
            if let Some(drv) = driver {
                self.mkdir(&format!("sys/class/net/{dev}/device"));
                let link_path = self.0.join(format!("sys/class/net/{dev}/device/driver"));
                let _ = fs::remove_file(&link_path);
                symlink(format!("../../../bus/platform/drivers/{drv}"), link_path).unwrap();
            }
        }
        fn fs(&self) -> RealTopologyFs {
            RealTopologyFs::with_root(self.0.clone())
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[derive(Default)]
    struct MockCtl {
        last_binding: RefCell<Option<zte_npu_wan_binding_req>>,
        last_req: RefCell<Option<(zte_npu_wan_ports_req, bool)>>,
        get_reply: RefCell<Option<zte_npu_wan_ports_req>>,
        fail_errno: Option<i32>,
    }

    impl NpuCtl for MockCtl {
        fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
            *self.last_binding.borrow_mut() = Some(*req);
            if let Some(errno) = self.fail_errno {
                return Err(errno);
            }
            req.wanid_mask = (1 << 11) | (1 << 26);
            req.matched = 2;
            Ok(())
        }

        fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> {
            Ok(())
        }
        fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
            Ok(())
        }
        fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> {
            Ok(())
        }
        fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
            Ok(())
        }
        fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> {
            Ok(())
        }
        fn sync_wan_ports(
            &self,
            req: &mut zte_npu_wan_ports_req,
            writable: bool,
        ) -> Result<(), i32> {
            *self.last_req.borrow_mut() = Some((*req, writable));
            if let Some(e) = self.fail_errno {
                return Err(e);
            }
            if req.op == ZTE_NPU_WAN_OP_GET {
                if let Some(reply) = *self.get_reply.borrow() {
                    *req = reply;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn logical_wan_uses_real_index_and_rejects_shared_aliases() {
        let root = TempRoot::new("bindings");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write("sys/class/net/pon/ifindex", b"17\n");
        root.write("etc/config/network", b"config interface 'wan'\n option device 'pon.41'\n");
        let fs_ops = root.fs();
        let bind = logical_binding(&fs_ops, "wan").unwrap();
        assert_eq!((bind.ifindex, bind.vlan_id, bind.wanid_mask), (17, 41, 0));
        assert!(logical_binding(&fs_ops, "lan").is_none());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let ctl = MockCtl::default();
        let query = svec(&["zx279133-wan-ports", "--binding", "wan"]);
        assert_eq!(run_wan_ports(&query, &fs_ops, &ctl, &mut out, &mut err), 0);
        assert!(String::from_utf8(out.clone()).unwrap().contains("wanid_mask=0x04000800"));
        assert_eq!(ctl.last_binding.borrow().unwrap().flags, 0);
        let down = svec(&["zx279133-wan-ports", "--hotplug", "wan", "ifdown"]);
        assert_eq!(run_wan_ports(&down, &fs_ops, &ctl, &mut out, &mut err), 0);
        assert_eq!(ctl.last_binding.borrow().unwrap().flags, ZTE_NPU_WAN_BIND_F_FLUSH);
        let legacy = MockCtl { fail_errno: Some(zte_sys::libc_ffi::ENOTTY), ..Default::default() };
        assert_eq!(run_wan_ports(&down, &fs_ops, &legacy, &mut out, &mut err), 0);
        assert!(legacy.last_req.borrow().is_some());
        assert!(err.is_empty());
        for name in ["../pon", "pon.0", "pon.4095", "pon.2.3", "pon."] {
            assert!(wan_binding_device(name).is_none());
        }
        // Dual-stack companion (`wan6`, `proto 'dhcpv6'`, `*_6`) MUST NOT block IPv4 `wan` binding!
        root.write("etc/config/network", b"config interface 'wan'\n option proto 'dhcp'\n option device 'pon.41'\nconfig interface 'wan6'\n option proto 'dhcpv6'\n option device 'pon.41'\n");
        assert!(logical_binding(&fs_ops, "wan").is_some());
        // Independent sibling IPv4 WAN (`wan2`) on the same `(pon, 41)` MUST still require SID!
        root.write("etc/config/firewall", b"config zone\n option name 'wan'\n list network 'wan'\n list network 'wan2'\n list network 'wan6'\n option masq '1'\n");
        root.write("etc/config/network", b"config interface 'wan'\n option proto 'pppoe'\n option device 'pon.41'\nconfig interface 'wan2'\n option proto 'pppoe'\n option device 'pon.41'\nconfig interface 'wan6'\n option proto 'dhcpv6'\n option device 'pon.41'\n");
        assert!(logical_binding(&fs_ops, "wan").is_none());
    }

    #[test]
    fn test_companion_internal_port_matches_test_companion_py() {
        let root = TempRoot::new("companion");
        for dev in ["eth0", "eth0.2", "lan1", "wan", "mini-olt", "fttr0"] {
            root.mk_netdev(dev, Some("zx279133-eth"));
        }
        let fs_ops = root.fs();
        assert!(is_eligible_wan_port_with(&fs_ops, "eth0", false));

        // Add companion-lan DT property -> default label is eth0
        root.write(
            "proc/device-tree/soc/ethernet@19000000/zte,companion-lan",
            b"present",
        );
        assert!(!is_eligible_wan_port_with(&fs_ops, "eth0", false));

        // NUL-terminated DT label "eth0\0"
        root.write("proc/device-tree/soc/ethernet@19000000/label", b"eth0\0");
        for dev in ["eth0", "eth0.2", "mini-olt", "fttr0"] {
            assert!(
                !is_eligible_wan_port_with(&fs_ops, dev, false),
                "expected {dev} ineligible"
            );
        }
        assert!(is_eligible_wan_port_with(&fs_ops, "lan1", false));
        root.mkdir("sys/class/net/lan1/brport");
        assert!(!is_eligible_wan_port_with(&fs_ops, "lan1", false));

        // Re-label companion conduit to "wan\0" -> wan excluded, eth0 eligible
        root.write("proc/device-tree/soc/ethernet@19000000/label", b"wan\0");
        assert!(!is_eligible_wan_port_with(&fs_ops, "wan", false));
        assert!(is_eligible_wan_port_with(&fs_ops, "eth0", false));
    }

    #[test]
    fn test_dual_wan_pon_sorted_first_and_bridge_slaves_never_promoted() {
        let root = TempRoot::new("dualwan");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.mk_netdev("lan2", Some("zx279133-eth"));
        root.mk_netdev("lan1", Some("zx279133-eth"));
        root.mkdir("sys/class/net/lan1/brport");
        root.mk_netdev("br-lan", None);
        root.mkdir("sys/class/net/br-lan/bridge");
        // br-lan has lower_lan1 and lower_pon
        symlink(
            "../lan1",
            root.0.join("sys/class/net/br-lan/lower_lan1"),
        )
        .unwrap();
        symlink("../pon", root.0.join("sys/class/net/br-lan/lower_pon")).unwrap();

        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan_eth'\n\tlist network 'wan_pon'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan_eth'\n\toption proto 'dhcp'\n\toption device 'lan2'\n\
              config interface 'wan_pon'\n\toption proto 'pppoe'\n\toption device 'br-lan.41'\n\
              config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'pon:t'\n",
        );

        let fs_ops = root.fs();
        let req = collect_wan_phys_ports_with(&fs_ops);
        assert_eq!(req.version, ZTE_NPU_CTL_VERSION);
        assert_eq!(req.op, ZTE_NPU_WAN_OP_SYNC);
        assert_eq!(req.count, 2);
        // `pon` MUST be sorted first even though wan_eth (lan2) came first in firewall/network
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "pon");
        assert_eq!(cstr_from_buf(&req.ifnames[1]), "lan2");
    }

    #[test]
    fn test_early_boot_pon_fallback_and_disabled_wan_skipped() {
        let root = TempRoot::new("fallback");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pppoe-wan'\n\
              config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption disabled '1'\n\toption device 'lan1'\n",
        );
        let req = collect_wan_phys_ports_with(&root.fs());
        assert_eq!(req.count, 1);
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "pon");
    }

    #[test]
    fn test_dsa_topology_detection_and_port_resolution() {
        let root = TempRoot::new("dsa");
        root.mk_netdev("eth0", Some("zx279133-lan-conduit"));
        root.mkdir("sys/class/net/eth0/dsa");
        root.mk_netdev("wan1", None);
        root.write("sys/class/net/wan1/phys_switch_id", b"01020304\n");
        symlink("../eth0", root.0.join("sys/class/net/wan1/lower_eth0")).unwrap();

        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'wan1.100'\n",
        );

        let fs_ops = root.fs();
        assert!(detect_dsa_topology_with(&fs_ops));
        assert!(!is_eligible_wan_port_with(&fs_ops, "eth0", true));
        assert!(is_eligible_wan_port_with(&fs_ops, "wan1", true));

        let req = collect_wan_phys_ports_with(&fs_ops);
        assert_eq!(req.count, 1);
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "wan1");
    }

    #[test]
    fn test_status_and_sync_cli_behavior() {
        let root = TempRoot::new("cli");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'pon'\n",
        );

        let ctl = MockCtl::default();
        {
            let mut reply = zte_npu_wan_ports_req::default();
            reply.version = 2;
            reply.count = 2;
            copy_str_to_buf(&mut reply.ifnames[0], "pon");
            copy_str_to_buf(&mut reply.ifnames[1], "lan2");
            reply.active_count = 1;
            copy_str_to_buf(&mut reply.active_ifnames[0], "pon");
            reply.has_pon_port = 1;
            *ctl.get_reply.borrow_mut() = Some(reply);
        }

        // --status formats configured, active, has_pon
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--status"]),
                &root.fs(),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "configured=pon,lan2\nactive=pon\nhas_pon=1\n"
        );
        assert!(!ctl.last_req.borrow().unwrap().1); // read-only fd

        // Default sync tolerates ENODEV on early boot
        let fail_ctl = MockCtl {
            fail_errno: Some(ENODEV),
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports"]),
                &root.fs(),
                &fail_ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(fail_ctl.last_req.borrow().unwrap().1); // writable fd

        // --status returns 1 on ioctl error
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--status"]),
                &root.fs(),
                &fail_ctl,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("zx279133-wan-ports: status failed:"));
    }

    #[test]
    fn test_extract_json_string_field_and_strip() {
        assert_eq!(strip_vlan_or_link("eth0.100@eth0"), "eth0");
        assert_eq!(strip_vlan_or_link("br-lan.41"), "br-lan");
        assert_eq!(strip_vlan_or_link("pon"), "pon");

        let mut s = StrSet::default();
        let json = r#"{"up":true,"device":"pon.41","l3_device":"pppoe-wan"}"#;
        extract_json_string_field(json, "device", &mut s);
        extract_json_string_field(json, "l3_device", &mut s);
        assert_eq!(s.as_slice(), &["pon.41", "pppoe-wan"]);
    }

    #[test]
    fn test_dsa_conduit_lower_fallback_and_non_companion_miniolt() {
        let root = TempRoot::new("dsa_lower");
        // Without zte,companion-lan DT prop, mini-olt is not treated as companion internal
        root.mk_netdev("mini-olt", Some("zx279133-eth"));
        assert!(!is_companion_internal_port_with(&root.fs(), "mini-olt"));

        // DSA user port without phys_switch_id, discovered via lower_<conduit>
        root.mk_netdev("eth0", Some("zx279133-lan-conduit"));
        root.mkdir("sys/class/net/eth0/dsa");
        root.mk_netdev("wan2", None);
        symlink("../eth0", root.0.join("sys/class/net/wan2/lower_eth0")).unwrap();
        assert!(detect_dsa_topology_with(&root.fs()));
        assert!(is_eligible_wan_port_with(&root.fs(), "wan2", true));
        assert!(!is_eligible_wan_port_with(&root.fs(), "wan2.100", true));
    }

    #[test]
    fn p005_patch749_multidial_same_port_same_vlan_sid_precision_flush_and_generation() {
        #[derive(Default)]
        struct SessionMockCtl {
            /// Simulated active NPU hardware flows: `(ifindex, vlan_id, pppoe_sid, wanid)`
            flows: RefCell<Vec<(u32, u16, u16, u32)>>,
            fail_partial_eio: bool,
        }

        impl NpuCtl for SessionMockCtl {
            fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
                req.wanid_mask = 0;
                req.matched = 0;
                req.flushed = 0;
                let mut flows = self.flows.borrow_mut();
                let mut kept = Vec::new();
                let mut ret = Ok(());
                for &(ifx, vid, sid, wanid) in flows.iter() {
                    let matches = ifx == req.ifindex
                        && vid == req.vlan_id
                        && (req.pppoe_sid == 0 || sid == req.pppoe_sid);
                    if matches {
                        req.wanid_mask |= 1u32 << wanid;
                        req.matched += 1;
                        if (req.flags & ZTE_NPU_WAN_BIND_F_FLUSH) != 0 {
                            if self.fail_partial_eio && req.flushed >= 1 {
                                kept.push((ifx, vid, sid, wanid));
                                ret = Err(EIO);
                            } else {
                                req.flushed += 1;
                            }
                        } else {
                            kept.push((ifx, vid, sid, wanid));
                        }
                    } else {
                        kept.push((ifx, vid, sid, wanid));
                    }
                }
                *flows = kept;
                ret
            }
            fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> {
                Ok(())
            }
            fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
                Ok(())
            }
            fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> {
                Ok(())
            }
            fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
                Ok(())
            }
            fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> {
                Ok(())
            }
            fn sync_wan_ports(
                &self,
                _req: &mut zte_npu_wan_ports_req,
                _writable: bool,
            ) -> Result<(), i32> {
                Ok(())
            }
        }

        // Two PPPoE multi-dial lines sharing SAME physical port (`pon`) AND SAME VLAN (`41`)
        let root = TempRoot::new("multidial_p749");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write("sys/class/net/pon/ifindex", b"17\n");
        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan_dial1'\n\tlist network 'wan_dial2'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan_dial1'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\
              config interface 'wan_dial2'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n",
        );
        let fs_ops = root.fs();

        // 1. Without PPPoE SID, shared (pon, vid=41) MUST refuse conservatively!
        let ambig = resolve_wan_binding_with_sid(&fs_ops, "wan_dial1", None).unwrap_err();
        assert!(matches!(
            ambig,
            WanBindingResolveError::AmbiguousSharedBindingNeedsSid { vlan_id: 41, .. }
        ));

        // 2. Invalid SID 0xffff MUST be rejected per Patch 749
        assert_eq!(
            resolve_wan_binding_with_sid(&fs_ops, "wan_dial1", Some(0xffff)),
            Err(WanBindingResolveError::InvalidPppoeSid(0xffff))
        );

        // 3. With explicit SID 0x1001, resolves exact (ifindex=17, vlan_id=41, pppoe_sid=0x1001)
        let req1 = resolve_wan_binding_with_sid(&fs_ops, "wan_dial1", Some(0x1001))
            .expect("multi-dial with explicit SID must resolve");
        assert_eq!((req1.ifindex, req1.vlan_id, req1.pppoe_sid), (17, 41, 0x1001));

        // 4. Precision flush retires ONLY wan_dial1 (SID 0x1001), leaving wan_dial2 (SID 0x1002) untouched!
        let ctl = SessionMockCtl {
            flows: RefCell::new(vec![
                (17, 41, 0x1001, 2),
                (17, 41, 0x1001, 2),
                (17, 41, 0x1002, 5),
                (17, 41, 0x1002, 5),
                (17, 41, 0x1002, 5),
            ]),
            fail_partial_eio: false,
        };
        let mut id1 = WanLineIdentity {
            logical_wan_id: "wan_dial1".to_string(),
            board_id: "g100s-17n3".to_string(),
            lower_device: "pon".to_string(),
            lower_ifindex: 17,
            vlan_id: 41,
            pppoe_session_id: 0x1001,
            connection_generation: 1,
            routing_table: 100,
            policy_generation: 3,
            observed_wanid_mask: 0,
        };
        let outcome = flush_wan_binding(&mut id1, &ctl, true).unwrap();
        assert_eq!(outcome.wanid_mask, 1u32 << 2);
        assert_eq!(outcome.matched, 2);
        assert_eq!(outcome.flushed, 2);
        assert_eq!(outcome.previous_generation, 1);
        assert_eq!(outcome.new_generation, 2);
        assert_eq!(id1.connection_generation, 2);
        assert_eq!(outcome.convergence, FlushConvergenceState::FlushedResyncPending);
        assert!(outcome.resync_scheduled);
        assert!(outcome.existing_flows_drained);
        // Sibling session 0x1002 kept all 3 flows intact!
        assert_eq!(ctl.flows.borrow().len(), 3);
        assert!(ctl.flows.borrow().iter().all(|f| f.2 == 0x1002));

        // 5. SID reuse on reconnect bumps generation monotonically (old gen=2 vs new gen=3)
        let gen3 = id1.advance_connection_generation(0x1001).unwrap();
        assert_eq!(gen3, 3);
        assert!(id1.to_json().contains("\"connection_generation\":3"));

        // 6. Partial flush (-EIO, matched=3, flushed=1) MUST report PartialFlushDegraded (NEVER Ok!)
        let ctl_eio = SessionMockCtl {
            flows: RefCell::new(vec![
                (17, 41, 0x1002, 5),
                (17, 41, 0x1002, 5),
                (17, 41, 0x1002, 5),
            ]),
            fail_partial_eio: true,
        };
        let mut id2 = WanLineIdentity {
            logical_wan_id: "wan_dial2".to_string(),
            board_id: "g100s-17n3".to_string(),
            lower_device: "pon".to_string(),
            lower_ifindex: 17,
            vlan_id: 41,
            pppoe_session_id: 0x1002,
            connection_generation: 1,
            routing_table: 101,
            policy_generation: 3,
            observed_wanid_mask: 0,
        };
        let degraded = flush_wan_binding(&mut id2, &ctl_eio, true).unwrap();
        assert_eq!(
            degraded.convergence,
            FlushConvergenceState::PartialFlushDegraded {
                matched: 3,
                flushed: 1,
            }
        );
        assert!(!degraded.convergence.is_ok());
        assert!(!degraded.existing_flows_drained);
        assert!(degraded.to_json().contains("\"partial_flush_degraded\""));

        // 7. CLI `--hotplug wan_dial2 ifdown --sid 0x1002` + `--binding wan_dial2 --sid 0x1002`
        let mut out = Vec::new();
        let mut err = Vec::new();
        let cli_ctl = SessionMockCtl {
            flows: RefCell::new(vec![(17, 41, 0x1002, 5)]),
            fail_partial_eio: false,
        };
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--binding", "wan_dial2", "--sid", "0x1002"]),
                &fs_ops,
                &cli_ctl,
                &mut out,
                &mut err
            ),
            0
        );
        let out_s = String::from_utf8(out).unwrap();
        assert!(out_s.contains("pppoe_sid=4098"));
        assert!(out_s.contains("matched=1"));
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--hotplug", "wan_dial2", "ifdown", "--sid", "0x1002"]),
                &fs_ops,
                &cli_ctl,
                &mut Vec::new(),
                &mut err
            ),
            0
        );
        assert!(cli_ctl.flows.borrow().is_empty());
    }

    #[test]
    fn p005_usb_wan_dtb_truth_probe_reports_unsupported_smac0_in_use_on_all_three_g100_boards() {
        // Replicate exact formal DTB layout of all three G100 boards (`ge-ports/port@0` -> `lan5`)
        for compat in [
            "zte,g100s-17n3\0zte,zx279133\0",
            "zte,g100p-17n3-256m\0zte,zx279133\0",
            "zte,g100p-17n6\0zte,zx279133\0",
        ] {
            let root = TempRoot::new("usb_dtb_g100");
            root.write("proc/device-tree/compatible", compat.as_bytes());
            root.write(
                "proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port",
                b"",
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/zte,primary-hw-port",
                &5u32.to_be_bytes(),
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/ge-ports/status",
                b"okay\0",
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/reg",
                &0u32.to_be_bytes(),
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/label",
                b"lan5\0",
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/ge-ports/port@1/reg",
                &1u32.to_be_bytes(),
            );
            root.write(
                "proc/device-tree/soc/ethernet@19000000/ge-ports/port@1/label",
                b"lan2\0",
            );

            let rep = probe_usb_wan_offload_with(&root.fs());
            assert_eq!(
                rep.status,
                UsbWanOffload::UnsupportedSmac0InUse,
                "board {compat} MUST report UnsupportedSmac0InUse"
            );
            assert!(!rep.status.is_hw_supported());
            assert_eq!(rep.smac0_occupant_label.as_deref(), Some("lan5"));
            assert_eq!(rep.forwarding_path, "software_only");
            let json = rep.to_json();
            assert!(json.contains("\"status\":\"unsupported_smac0_in_use\""));
            assert!(json.contains("\"usb_wan_d22_supported\":false"));
            assert!(json.contains("\"smac0_occupant_label\":\"lan5\""));
        }

        // Positive control: a 3-GE board (e.g. f7615uv3b) with NO port@0 and live Patch 435 debugfs
        let free = TempRoot::new("usb_dtb_free");
        free.write(
            "proc/device-tree/compatible",
            b"zte,f7615uv3b\0zte,zx279133\0",
        );
        free.write(
            "proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port",
            b"",
        );
        free.write(
            "proc/device-tree/soc/ethernet@19000000/zte,primary-hw-port",
            &5u32.to_be_bytes(),
        );
        free.write(
            "proc/device-tree/soc/ethernet@19000000/ge-ports/port@1/reg",
            &1u32.to_be_bytes(),
        );
        free.write("sys/kernel/debug/zx279133-usb", b"ready\n");
        let rep_free = probe_usb_wan_offload_with(&free.fs());
        assert_eq!(rep_free.status, UsbWanOffload::SupportedD22Active);
        assert!(rep_free.status.is_hw_supported());
        assert_eq!(rep_free.forwarding_path, "npu_d22_hw");

        // Negative control: ZX279132 board -> UnsupportedPlatformTopology
        let old_soc = TempRoot::new("usb_dtb_132");
        old_soc.write("proc/device-tree/compatible", b"zte,g7615\0zte,zx279132\0");
        old_soc.write(
            "proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port",
            b"",
        );
        assert_eq!(
            probe_usb_wan_offload_with(&old_soc.fs()).status,
            UsbWanOffload::UnsupportedPlatformTopology
        );

        // Negative control: CLI `--usb-wan-cap` with missing DT -> Unknown (never claims HW!)
        let empty = TempRoot::new("usb_dtb_empty");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let ctl = MockCtl::default();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--usb-wan-cap"]),
                &empty.fs(),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        let cap_out = String::from_utf8(out).unwrap();
        assert!(cap_out.contains("\"status\":\"unknown\""));
        assert!(cap_out.contains("\"usb_wan_d22_supported\":false"));
    }

    #[test]
    fn wan6_companion_patch749_flush_noop_sync_skip_and_flock_serialization() {
        #[derive(Default)]
        struct TrackingCtl {
            sync_calls: RefCell<Vec<(u32, bool)>>,
            active_ports: RefCell<Vec<String>>,
            last_binding: RefCell<Option<zte_npu_wan_binding_req>>,
        }

        impl NpuCtl for TrackingCtl {
            fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
                *self.last_binding.borrow_mut() = Some(*req);
                req.matched = 1;
                req.flushed = if (req.flags & ZTE_NPU_WAN_BIND_F_FLUSH) != 0 { 1 } else { 0 };
                Ok(())
            }
            fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> { Ok(()) }
            fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> { Ok(()) }
            fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> { Ok(()) }
            fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> { Ok(()) }
            fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> { Ok(()) }
            fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req, writable: bool) -> Result<(), i32> {
                self.sync_calls.borrow_mut().push((req.op, writable));
                if req.op == ZTE_NPU_WAN_OP_GET {
                    let active = self.active_ports.borrow();
                    req.active_count = active.len() as u32;
                    for (i, p) in active.iter().enumerate() {
                        copy_str_to_buf(&mut req.active_ifnames[i], p);
                    }
                }
                Ok(())
            }
        }

        let root = TempRoot::new("wan6_noop_lock");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write("sys/class/net/pon/ifindex", b"17\n");
        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan6'\n\tlist network 'wan_6'\n\tlist network 'wan_v6_extra'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'pon.41'\n\
              config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device 'pon.41'\n\
              config interface 'wan_6'\n\toption device 'pon.41'\n\
              config interface 'wan_v6_extra'\n\toption proto 'dhcpv6'\n\toption device 'pon.41'\n",
        );

        let fs_ops = root.fs();
        let ctl = TrackingCtl::default();

        // 1. Dual-stack IPv6 companions MUST NOT block IPv4 WAN Patch 749 flush!
        assert_eq!(flush_wan_binding_for_iface_with(&fs_ops, &ctl, "wan"), Ok(true));
        let last = ctl.last_binding.borrow().unwrap();
        assert_eq!((last.ifindex, last.vlan_id, last.pppoe_sid), (17, 41, 0));
        assert_eq!(last.flags, ZTE_NPU_WAN_BIND_F_FLUSH);

        // 2. When live kernel active ports match desired ["pon"], writable SYNC is skipped!
        *ctl.active_ports.borrow_mut() = vec!["pon".to_string()];
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_wan_ports(&svec(&["zx279133-wan-ports"]), &fs_ops, &ctl, &mut out, &mut err), 0);
        assert_eq!(
            *ctl.sync_calls.borrow(),
            vec![(ZTE_NPU_WAN_OP_GET, false)],
            "no-op sync must skip writable ZTE_NPU_WAN_OP_SYNC"
        );

        // 3. When live kernel active ports differ, writable SYNC runs!
        ctl.sync_calls.borrow_mut().clear();
        ctl.active_ports.borrow_mut().clear();
        assert_eq!(run_wan_ports(&svec(&["zx279133-wan-ports"]), &fs_ops, &ctl, &mut out, &mut err), 0);
        assert_eq!(
            *ctl.sync_calls.borrow(),
            vec![(ZTE_NPU_WAN_OP_GET, false), (ZTE_NPU_WAN_OP_SYNC, true)]
        );

        // 4. FERRO_WAN_PORTS_LOCK serializes concurrent run_wan_ports callers.
        let lock_guard = locks::acquire_under(&root.0, locks::FERRO_WAN_PORTS_LOCK).unwrap();
        let root_clone = root.0.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let fs2 = RealTopologyFs::with_root(root_clone);
            let ctl2 = TrackingCtl::default();
            let mut o = Vec::new();
            let mut e = Vec::new();
            let rc = run_wan_ports(&svec(&["zx279133-wan-ports"]), &fs2, &ctl2, &mut o, &mut e);
            tx.send(rc).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(80)).is_err(),
            "run_wan_ports must block while FERRO_WAN_PORTS_LOCK is held"
        );
        drop(lock_guard);
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), 0);
        t.join().unwrap();
    }

    #[test]
    fn ppp_up_captures_multidial_sid_and_selective_flush_preserves_sibling() {
        #[derive(Default)]
        struct MultiDialCtl {
            flows: RefCell<Vec<(u32, u16, u16)>>,
        }
        impl NpuCtl for MultiDialCtl {
            fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
                req.matched = 0;
                req.flushed = 0;
                let mut flows = self.flows.borrow_mut();
                let mut kept = Vec::new();
                for &(ifx, vid, sid) in flows.iter() {
                    if ifx == req.ifindex
                        && vid == req.vlan_id
                        && (req.pppoe_sid == 0 || sid == req.pppoe_sid)
                    {
                        req.matched += 1;
                        if (req.flags & ZTE_NPU_WAN_BIND_F_FLUSH) != 0 {
                            req.flushed += 1;
                        } else {
                            kept.push((ifx, vid, sid));
                        }
                    } else {
                        kept.push((ifx, vid, sid));
                    }
                }
                *flows = kept;
                Ok(())
            }
            fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> { Ok(()) }
            fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> { Ok(()) }
            fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> { Ok(()) }
            fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> { Ok(()) }
            fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> { Ok(()) }
            fn sync_wan_ports(&self, _req: &mut zte_npu_wan_ports_req, _writable: bool) -> Result<(), i32> { Ok(()) }
        }

        let root = TempRoot::new("ppp_sid_lifecycle");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write("sys/class/net/pon/ifindex", b"17\n");
        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan2'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\
              config interface 'wan2'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n",
        );
        let fs_ops = root.fs();
        let ctl = MultiDialCtl {
            flows: RefCell::new(vec![(17, 41, 0x1001), (17, 41, 0x1001), (17, 41, 0x1002)]),
        };

        // 1. wan dials up first -> captures 0x1001 into 0600 /run/zwrt-pppoe/wan.sid
        root.write(
            "proc/net/pppoe",
            b"Id       Address              Device\n00001001 aa:bb:cc:dd:ee:01   pon.41\n",
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(&svec(&["zx279133-wan-ports", "--ppp-up", "wan", "pppoe-wan"]), &fs_ops, &ctl, &mut out, &mut err),
            0
        );
        let wan_sid = root.0.join("run/zwrt-pppoe/wan.sid");
        assert_eq!(fs::read_to_string(&wan_sid).unwrap(), "0x1001\n");
        assert_eq!(atomic_io::file_mode(&wan_sid), Some(0o600));

        // 2. wan2 dials up on SAME pon.41 -> excludes already-claimed 0x1001, captures 0x1002!
        root.write(
            "proc/net/pppoe",
            b"Id       Address              Device\n00001001 aa:bb:cc:dd:ee:01   pon.41\n00001002 aa:bb:cc:dd:ee:01   pon.41\n",
        );
        assert_eq!(
            run_wan_ports(&svec(&["zx279133-wan-ports", "--ppp-up", "wan2", "pppoe-wan2"]), &fs_ops, &ctl, &mut out, &mut err),
            0
        );
        let wan2_sid = root.0.join("run/zwrt-pppoe/wan2.sid");
        assert_eq!(fs::read_to_string(&wan2_sid).unwrap(), "0x1002\n");
        assert_eq!(atomic_io::file_mode(&wan2_sid), Some(0o600));

        // 3. Failover flush API flushes ONLY wan's 0x1001 while preserving wan2's 0x1002 AND keeping wan.sid!
        assert_eq!(flush_wan_binding_for_iface_with(&fs_ops, &ctl, "wan"), Ok(true));
        assert_eq!(*ctl.flows.borrow(), vec![(17, 41, 0x1002)]);
        assert!(wan_sid.is_file());

        // 4. Re-add a wan flow, then --hotplug wan ifdown flushes ONLY wan and unlinks wan.sid!
        ctl.flows.borrow_mut().push((17, 41, 0x1001));
        assert_eq!(
            run_wan_ports(&svec(&["zx279133-wan-ports", "--hotplug", "wan", "ifdown"]), &fs_ops, &ctl, &mut out, &mut err),
            0
        );
        assert_eq!(*ctl.flows.borrow(), vec![(17, 41, 0x1002)]);
        assert!(!wan_sid.exists(), "wan.sid must be unlinked on ifdown");

        // 5. Dual-stack single-NCP down (e.g. IPV6CP closed while IPv4 stays UP -> IFF_UP=1,
        //    flags=0x10d1) MUST NOT flush live IPv4 NPU flows or unlink wan2.sid!
        root.write("sys/class/net/pppoe-wan2/flags", b"0x10d1\n");
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--ppp-down", "wan2", "pppoe-wan2"]),
                &fs_ops,
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            *ctl.flows.borrow(),
            vec![(17, 41, 0x1002)],
            "live IPv4 flows must survive dual-stack ipv6-down while pppdev is IFF_UP"
        );
        assert!(
            wan2_sid.is_file(),
            "wan2.sid must remain intact while pppdev is still IFF_UP"
        );

        // 6. Full PPP teardown (IFF_UP cleared -> flags=0x1090) flushes wan2's 0x1002 and unlinks wan2.sid!
        root.write("sys/class/net/pppoe-wan2/flags", b"0x1090\n");
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--ppp-down", "wan2", "pppoe-wan2"]),
                &fs_ops,
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(ctl.flows.borrow().is_empty());
        assert!(!wan2_sid.exists(), "wan2.sid must be unlinked on full --ppp-down");
    }

    #[test]
    fn zx279133_ge_driver_and_1s_stamp_dedup_suppress_boot_storm() {
        #[derive(Default)]
        struct CountCtl {
            calls: RefCell<usize>,
            last_sync: RefCell<Option<zte_npu_wan_ports_req>>,
        }
        impl NpuCtl for CountCtl {
            fn wan_binding(&self, _req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
                *self.calls.borrow_mut() += 1;
                Ok(())
            }
            fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> { Ok(()) }
            fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> { Ok(()) }
            fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> { Ok(()) }
            fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> { Ok(()) }
            fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> { Ok(()) }
            fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req, writable: bool) -> Result<(), i32> {
                *self.calls.borrow_mut() += 1;
                if writable {
                    *self.last_sync.borrow_mut() = Some(*req);
                }
                Ok(())
            }
        }

        let root = TempRoot::new("ge_and_stamp");
        root.mk_netdev("pon", Some("zx279133-pon"));
        for idx in 2..=5 {
            root.mk_netdev(&format!("lan{idx}"), Some("zx279133-ge"));
        }
        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan2'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\
              config interface 'wan2'\n\toption proto 'dhcp'\n\toption device 'lan2'\n",
        );

        let fs_ops = root.fs();
        // Verify USB-WAN sysfs fallback also recognizes `lan5` on `zx279133-ge`
        assert_eq!(
            probe_usb_wan_offload_with(&fs_ops).status,
            UsbWanOffload::UnsupportedSmac0InUse
        );

        let ctl = CountCtl::default();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = svec(&["zx279133-wan-ports"]);

        // 1st call @ T=10_000ms: syncs ["pon", "lan2"] (lan2 via zx279133-ge) and writes stamp
        assert_eq!(
            run_wan_ports_with_stamp(&args, &fs_ops, &ctl, &mut out, &mut err, 10_000, 1_000),
            0
        );
        let synced = ctl.last_sync.borrow().unwrap();
        assert_eq!(synced.count, 2);
        assert_eq!(cstr_from_buf(&synced.ifnames[0]), "pon");
        assert_eq!(cstr_from_buf(&synced.ifnames[1]), "lan2");
        let calls_after_first = *ctl.calls.borrow();
        assert!(calls_after_first >= 1);
        assert!(root.0.join("var/run/zx279133-wan-ports.stamp").is_file());

        // 11 repeated calls within < 1000ms with identical state -> 0 ioctls!
        for offset in [10u64, 50, 120, 300, 600, 999] {
            assert_eq!(
                run_wan_ports_with_stamp(
                    &args,
                    &fs_ops,
                    &ctl,
                    &mut out,
                    &mut err,
                    10_000 + offset,
                    1_000,
                ),
                0
            );
        }
        assert_eq!(*ctl.calls.borrow(), calls_after_first);

        // Config change within 1s (lan2 -> lan4 on zx279133-ge) invalidates digest immediately!
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\
              config interface 'wan2'\n\toption proto 'dhcp'\n\toption device 'lan4'\n",
        );
        assert_eq!(
            run_wan_ports_with_stamp(&args, &fs_ops, &ctl, &mut out, &mut err, 10_500, 1_000),
            0
        );
        assert!(*ctl.calls.borrow() > calls_after_first);
        let synced2 = ctl.last_sync.borrow().unwrap();
        assert_eq!(cstr_from_buf(&synced2.ifnames[1]), "lan4");

        // After >= 1000ms TTL expires, re-verifies live status
        let calls_before_expiry = *ctl.calls.borrow();
        assert_eq!(
            run_wan_ports_with_stamp(&args, &fs_ops, &ctl, &mut out, &mut err, 11_501, 1_000),
            0
        );
        assert!(*ctl.calls.borrow() > calls_before_expiry);
    }
}
