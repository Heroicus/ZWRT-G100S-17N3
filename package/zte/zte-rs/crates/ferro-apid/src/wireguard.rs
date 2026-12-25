// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust WireGuard UCI CRUD & live telemetry backend
//! (`GET/POST /api/security/wireguard`).
//!
//! Security & architecture invariants:
//! - Losslessly edits `/etc/config/network` (`config interface '<wg>'` `proto='wireguard'`
//!   and `config wireguard_<wg>` peers), preserving untouched lines verbatim.
//! - NEVER echoes `private_key` or `preshared_key` in `GET` or save responses
//!   (`private_key` is always emitted as `"***REDACTED***"` + `has_private_key: bool`).
//! - `action: "genkey"` pipes newly generated private key via stdin into `wg pubkey`
//!   (never CLI argv) so users can provision fresh keypairs cleanly.
//! - Refuses to overwrite or delete non-WireGuard interfaces (`lan`, `wan`, `loopback`, etc.).
//! - Strips `LD_PRELOAD` before spawning any OpenWrt CLI command.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ferro_common::tx::ReloadHook;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::crypto::{random_bytes_32, random_hex_token};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, rollback_tx, TxBundle, TxCommitResult, TxError,
    TxFileChange,
};
use crate::infra::tx_schema::{validate_firewall_uci, validate_network_uci};
use crate::infra::uci::{is_uci_truthy, UciDoc, UciDocSection as UciSection};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

static WG_LOCK: Mutex<()> = Mutex::new(());

// Narrower than infra::sys::has_control_chars (only NUL/CR/LF); kept to preserve behavior.
fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

fn is_valid_wg_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(
            name,
            "lan" | "wan" | "wan6" | "loopback" | "wan_bridge" | "zx201_conduit" | "globals"
        )
}

fn is_valid_section_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn extract_bool_flexible(json: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(json, key) {
        return Some(b);
    }
    if let Some(s) = extract_json_string(json, key) {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    extract_json_u64(json, key).map(|n| n != 0)
}

/// Extract a JSON string array or comma/space-separated string value for `key`.
fn extract_string_list_flexible(json: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    if let Some(after_bracket) = after_colon.strip_prefix('[') {
        let mut items = Vec::new();
        let bytes = after_bracket.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b']' => return Some(items),
                b'"' => {
                    i += 1;
                    let mut s = String::new();
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                        }
                        let ch = after_bracket[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < bytes.len() && bytes[i] == b'"' {
                        i += 1;
                    }
                    let t = s.trim();
                    if !t.is_empty() {
                        items.push(t.to_string());
                    }
                }
                _ => i += 1,
            }
        }
        Some(items)
    } else if let Some(s) = extract_json_string(json, key) {
        let items: Vec<String> = s
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.to_string())
            .collect();
        Some(items)
    } else {
        None
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[derive(Clone, Debug, Default)]
struct LiveWgPeer {
    latest_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Clone, Debug, Default)]
struct LiveWgIface {
    public_key: String,
    rx_bytes: u64,
    tx_bytes: u64,
    peers: HashMap<String, LiveWgPeer>,
}

/// Parse `wg show all dump` output (strictly ignores private-key & preshared-key columns).
fn parse_wg_dump(text: &str) -> HashMap<String, LiveWgIface> {
    let mut map: HashMap<String, LiveWgIface> = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() == 5 {
            // Interface line: iface \t private_key \t public_key \t listen_port \t fwmark
            let iface = cols[0].trim();
            if iface.is_empty() {
                continue;
            }
            let entry = map.entry(iface.to_string()).or_default();
            let pubk = cols[2].trim();
            if pubk != "(none)" {
                entry.public_key = pubk.to_string();
            }
        } else if cols.len() >= 9 {
            // Peer line: iface \t pubkey \t psk \t endpoint \t allowed_ips \t handshake \t rx \t tx \t keepalive
            let iface = cols[0].trim();
            let pubk = cols[1].trim();
            if iface.is_empty() || pubk.is_empty() {
                continue;
            }
            let hs = cols[5].trim().parse::<u64>().unwrap_or(0);
            let rx = cols[6].trim().parse::<u64>().unwrap_or(0);
            let tx = cols[7].trim().parse::<u64>().unwrap_or(0);
            let entry = map.entry(iface.to_string()).or_default();
            entry.rx_bytes = entry.rx_bytes.saturating_add(rx);
            entry.tx_bytes = entry.tx_bytes.saturating_add(tx);
            entry.peers.insert(
                pubk.to_string(),
                LiveWgPeer {
                    latest_handshake: hs,
                    rx_bytes: rx,
                    tx_bytes: tx,
                },
            );
        }
    }
    map
}

fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn generate_wg_keypair(sysroot: Option<&Path>) -> Result<(String, String), String> {
    if sysroot.is_some() {
        let priv_bytes = random_bytes_32();
        let pub_bytes = crate::crypto::sha256(&priv_bytes);
        return Ok((base64_encode(&priv_bytes), base64_encode(&pub_bytes)));
    }
    let wg_bin = "/usr/bin/wg";
    if !Path::new(wg_bin).exists() {
        return Err("未安装 /usr/bin/wg 工具".to_string());
    }
    let priv_raw = run_capture_clean(wg_bin, &["genkey"])
        .ok_or_else(|| "wg genkey 执行失败".to_string())?;
    let priv_key = priv_raw.trim().to_string();
    if priv_key.is_empty() {
        return Err("wg genkey 输出为空".to_string());
    }

    let mut child = Command::new(wg_bin)
        .arg("pubkey")
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning wg pubkey: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(priv_key.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting wg pubkey: {e}"))?;
    if !out.status.success() {
        return Err("wg pubkey 计算失败".to_string());
    }
    let pub_key = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((priv_key, pub_key))
}

fn existing_file_mode(path: &Path, default_mode: u32) -> u32 {
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
        .filter(|&m| m != 0)
        .unwrap_or(default_mode)
}

fn is_default_route_peer(route_allowed_ips: bool, allowed_ips: &[String]) -> bool {
    route_allowed_ips
        && allowed_ips
            .iter()
            .any(|ip| matches!(ip.trim(), "0.0.0.0/0" | "::/0"))
}

fn doc_has_br_lan(doc: &UciDoc) -> bool {
    doc.sections
        .iter()
        .any(|s| s.stype == "device" && s.get_option("name") == Some("br-lan"))
}

fn doc_has_lan_zone(doc: &UciDoc) -> bool {
    doc.sections
        .iter()
        .any(|s| s.stype == "zone" && s.get_option("name") == Some("lan"))
}

fn stage_wg_firewall_up(
    sysroot: Option<&Path>,
    iface: &str,
    listen_port: u64,
) -> (Option<String>, bool, u32) {
    let fw_path = resolve_in_sysroot(sysroot, "/etc/config/firewall");
    let mode = existing_file_mode(&fw_path, 0o644);
    let raw = fs::read_to_string(&fw_path).unwrap_or_default();
    let mut doc = UciDoc::parse(&raw);
    let has_lan = doc_has_lan_zone(&doc);
    let mut changed = false;

    let attached = doc
        .sections
        .iter()
        .any(|s| s.stype == "zone" && s.get_list("network").iter().any(|n| n == iface));
    if !attached {
        let vpn_idx = doc
            .sections
            .iter()
            .position(|s| s.stype == "zone" && s.get_option("name") == Some("vpn"));
        let z = if let Some(idx) = vpn_idx {
            &mut doc.sections[idx]
        } else {
            doc.sections.push(UciSection::new_named("zone", "vpn"));
            let sec = doc.sections.last_mut().unwrap();
            sec.set_option("name", "vpn");
            sec.set_option("input", "ACCEPT");
            sec.set_option("output", "ACCEPT");
            sec.set_option("forward", "REJECT");
            sec.set_option("masq", "1");
            sec.set_option("mtu_fix", "1");
            sec
        };
        let mut nets = z.get_list("network");
        if !nets.iter().any(|n| n == iface) {
            nets.push(iface.to_string());
            z.set_list("network", &nets);
            changed = true;
        }
        for (fwd_name, dest) in [("wg_vpn_lan", "lan"), ("wg_vpn_wan", "wan")] {
            let exists = doc.sections.iter().any(|s| {
                s.stype == "forwarding"
                    && s.get_option("src") == Some("vpn")
                    && s.get_option("dest") == Some(dest)
            });
            if !exists {
                doc.sections
                    .push(UciSection::new_named("forwarding", fwd_name));
                let f = doc.sections.last_mut().unwrap();
                f.set_option("src", "vpn");
                f.set_option("dest", dest);
                changed = true;
            }
        }
    }

    if listen_port > 0 {
        let rule_id = format!("wg_allow_{iface}");
        let rule_name = format!("Allow-WireGuard-{iface}");
        let port_str = listen_port.to_string();
        let r = if doc.find_named("rule", &rule_id).is_some() {
            doc.find_named_mut("rule", &rule_id).unwrap()
        } else {
            doc.sections.push(UciSection::new_named("rule", &rule_id));
            changed = true;
            doc.sections.last_mut().unwrap()
        };
        if r.get_option("name") != Some(rule_name.as_str())
            || r.get_option("src") != Some("wan")
            || r.get_option("proto") != Some("udp")
            || r.get_option("dest_port") != Some(port_str.as_str())
            || r.get_option("target") != Some("ACCEPT")
        {
            r.set_option("name", &rule_name);
            r.set_option("src", "wan");
            r.set_option("proto", "udp");
            r.set_option("dest_port", &port_str);
            r.set_option("target", "ACCEPT");
            changed = true;
        }
    }

    (changed.then(|| doc.render()), has_lan, mode)
}

fn stage_wg_firewall_down(sysroot: Option<&Path>, iface: &str) -> (Option<String>, bool, u32) {
    let fw_path = resolve_in_sysroot(sysroot, "/etc/config/firewall");
    let mode = existing_file_mode(&fw_path, 0o644);
    let Ok(raw) = fs::read_to_string(&fw_path) else {
        return (None, false, mode);
    };
    let mut doc = UciDoc::parse(&raw);
    let has_lan = doc_has_lan_zone(&doc);
    let mut changed = false;
    for sec in doc.sections.iter_mut().filter(|s| s.stype == "zone") {
        let nets = sec.get_list("network");
        if nets.iter().any(|n| n == iface) {
            let kept: Vec<String> = nets.into_iter().filter(|n| n != iface).collect();
            sec.set_list("network", &kept);
            changed = true;
        }
    }
    let rule_id = format!("wg_allow_{iface}");
    let before = doc.sections.len();
    doc.sections
        .retain(|s| !(s.stype == "rule" && s.name.as_deref() == Some(rule_id.as_str())));
    if doc.sections.len() != before {
        changed = true;
    }
    (changed.then(|| doc.render()), has_lan, mode)
}

fn reload_wg_live(reload_fw: bool) -> Result<(), String> {
    let mut cmds: Vec<(&str, &[&str])> = vec![("/etc/init.d/network", &["reload"])];
    if reload_fw {
        cmds.push(("/etc/init.d/firewall", &["reload"]));
    }
    crate::domains_ops::shared::run_reload_cmds_live(&cmds)?;
    crate::live_hw::invalidate_live_caches_for_pkg("network");
    if reload_fw {
        crate::live_hw::invalidate_live_caches_for_pkg("firewall");
    }
    Ok(())
}

fn tx_err_to_http(err: TxError, request_id: &str) -> HttpResponse {
    HttpResponse::error_json(err.status, err.code, &err.message, request_id)
}

fn render_wireguard_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
) -> String {
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    let raw = fs::read_to_string(&net_path).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let installed = resolve_in_sysroot(sysroot, "/usr/bin/wg").exists();

    let dump_text = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/wg-dump.txt")).unwrap_or_default()
    } else if installed {
        run_capture_clean("/usr/bin/wg", &["show", "all", "dump"]).unwrap_or_default()
    } else {
        String::new()
    };
    let live_map = parse_wg_dump(&dump_text);

    let wg_ifaces: Vec<&UciSection> = doc
        .sections
        .iter()
        .filter(|s| s.stype == "interface" && s.get_option("proto") == Some("wireguard"))
        .collect();
    let wg_peers: Vec<&UciSection> = doc
        .sections
        .iter()
        .filter(|s| s.stype.starts_with("wireguard_"))
        .collect();

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if !doc.sections.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if !doc.sections.is_empty() {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Programmed
        },
        health: HealthStatus::Healthy,
        evidence: if !doc.sections.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "WireGuard {} interface(s), {} peer(s) (CPU ChaCha20-Poly1305; private keys redacted)",
            wg_ifaces.len(),
            wg_peers.len()
        ),
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("forwarding_path", "cpu_kernel_wireguard");
    w.kv_bool("installed", installed);

    w.key_arr("interfaces");
    for iface in &wg_ifaces {
        let name = iface.name.as_deref().unwrap_or("");
        let addrs = iface.get_list("addresses");
        let live = live_map.get(name);
        let pub_key = live
            .map(|l| l.public_key.as_str())
            .filter(|k| !k.is_empty())
            .or_else(|| iface.get_option("public_key"))
            .unwrap_or("");
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_str("listen_port", iface.get_option("listen_port").unwrap_or("51820"));
        w.key_arr("addresses");
        for a in &addrs {
            w.val_str(a);
        }
        w.end_arr();
        w.kv_str("ipaddr", &addrs.join(", "));
        w.kv_str("mtu", iface.get_option("mtu").unwrap_or(""));
        w.kv_str("public_key", pub_key);
        w.kv_str("private_key", "***REDACTED***");
        w.kv_bool(
            "has_private_key",
            iface
                .get_option("private_key")
                .is_some_and(|v| !v.is_empty()),
        );
        w.kv_bool("disabled", is_uci_truthy(iface.get_option("disabled")));
        w.kv_u64("rx_bytes", live.map(|l| l.rx_bytes).unwrap_or(0));
        w.kv_u64("tx_bytes", live.map(|l| l.tx_bytes).unwrap_or(0));
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("peers");
    for (idx, peer) in wg_peers.iter().enumerate() {
        let iface_name = peer
            .stype
            .strip_prefix("wireguard_")
            .unwrap_or(&peer.stype);
        let peer_id = peer
            .name
            .clone()
            .unwrap_or_else(|| format!("wgpeer_{iface_name}_{idx}"));
        let pub_key = peer.get_option("public_key").unwrap_or("");
        let allowed = peer.get_list("allowed_ips");
        let live_peer = live_map
            .get(iface_name)
            .and_then(|li| li.peers.get(pub_key));
        w.begin_obj();
        w.kv_str("id", &peer_id);
        w.kv_str("interface", iface_name);
        w.kv_str(
            "description",
            peer.get_option("description").unwrap_or(&peer_id),
        );
        w.kv_str("public_key", pub_key);
        w.key_arr("allowed_ips");
        for a in &allowed {
            w.val_str(a);
        }
        w.end_arr();
        w.kv_str("endpoint_host", peer.get_option("endpoint_host").unwrap_or(""));
        w.kv_str("endpoint_port", peer.get_option("endpoint_port").unwrap_or(""));
        w.kv_str(
            "persistent_keepalive",
            peer.get_option("persistent_keepalive").unwrap_or("0"),
        );
        w.kv_bool(
            "route_allowed_ips",
            is_uci_truthy(peer.get_option("route_allowed_ips")),
        );
        w.kv_bool(
            "has_preshared_key",
            peer.get_option("preshared_key")
                .is_some_and(|v| !v.is_empty()),
        );
        w.kv_u64(
            "latest_handshake",
            live_peer.map(|p| p.latest_handshake).unwrap_or(0),
        );
        w.kv_u64("rx_bytes", live_peer.map(|p| p.rx_bytes).unwrap_or(0));
        w.kv_u64("tx_bytes", live_peer.map(|p| p.tx_bytes).unwrap_or(0));
        w.end_obj();
    }
    w.end_arr();

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    if let Some(tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/security/wireguard` — real UCI WireGuard interfaces/peers + live `wg show` stats.
pub fn handle_security_wireguard_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(
        200,
        render_wireguard_json(sysroot, board, None, None, None, None),
    )
}

/// `POST /api/security/wireguard` — `genkey`, `save_interface`, `delete_interface`,
/// `save_peer`, `delete_peer` writing real UCI `/etc/config/network`.
pub fn handle_security_wireguard_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save_interface".to_string());

    if action == "genkey" {
        match generate_wg_keypair(sysroot) {
            Ok((priv_key, pub_key)) => {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_str("board_id", &board.board_id);
                w.kv_str("compatible", &board.compatible);
                w.kv_str("action", "genkey");
                w.kv_str("private_key", &priv_key);
                w.kv_str("public_key", &pub_key);
                w.end_obj();
                return HttpResponse::json(200, w.into_string());
            }
            Err(e) => return HttpResponse::error_json(500, "WG_GENKEY_ERROR", &e, request_id),
        }
    }

    let _guard = WG_LOCK.lock().unwrap();
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    let net_mode = existing_file_mode(&net_path, 0o600);
    let raw = fs::read_to_string(&net_path).unwrap_or_default();
    let mut doc = UciDoc::parse(&raw);
    let check_net_schema = sysroot.is_none() || doc_has_br_lan(&doc);

    match action.as_str() {
        "save_interface" => {
            let name = extract_json_string(&body, "name")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !is_valid_wg_iface_name(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid WireGuard interface name (must be 1..15 alphanumeric/underscore chars, non-reserved)",
                    request_id,
                );
            }
            if let Some(existing) = doc.find_named("interface", &name) {
                if existing.get_option("proto") != Some("wireguard") {
                    return HttpResponse::error_json(
                        409,
                        "AUTHORITY_VIOLATION",
                        "interface name already belongs to a non-WireGuard interface",
                        request_id,
                    );
                }
            }

            let listen_port = extract_json_u64(&body, "listen_port").unwrap_or(51820);
            if !(1..=65535).contains(&listen_port) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "listen_port must be between 1 and 65535",
                    request_id,
                );
            }
            let mtu_opt = extract_json_u64(&body, "mtu");
            if let Some(m) = mtu_opt {
                if m != 0 && !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mtu must be between 576 and 9000",
                        request_id,
                    );
                }
            }
            let private_key = extract_json_string(&body, "private_key")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref k) = private_key {
                if has_control_chars(k) || k.len() > 64 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid private_key format",
                        request_id,
                    );
                }
            }
            let addresses = extract_string_list_flexible(&body, "addresses")
                .or_else(|| extract_string_list_flexible(&body, "ipaddr"));
            if let Some(ref addrs) = addresses {
                if addrs.iter().any(|a| has_control_chars(a) || a.len() > 64) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid CIDR address",
                        request_id,
                    );
                }
            }
            let disabled = extract_bool_flexible(&body, "disabled");

            let sec = if doc.find_named("interface", &name).is_some() {
                doc.find_named_mut("interface", &name).unwrap()
            } else {
                doc.sections.push(UciSection::new_named("interface", &name));
                doc.sections.last_mut().unwrap()
            };
            sec.set_option("proto", "wireguard");
            sec.set_option("listen_port", &listen_port.to_string());
            if let Some(ref k) = private_key {
                sec.set_option("private_key", k);
            }
            if let Some(ref addrs) = addresses {
                sec.set_list("addresses", addrs);
            }
            if let Some(m) = mtu_opt {
                if m == 0 {
                    sec.delete_option("mtu");
                } else {
                    sec.set_option("mtu", &m.to_string());
                }
            }
            if let Some(dis) = disabled {
                sec.set_option("disabled", if dis { "1" } else { "0" });
            }

            let (fw_opt, fw_has_lan, fw_mode) = stage_wg_firewall_up(sysroot, &name, listen_port);
            let fw_changed = fw_opt.is_some();
            let check_fw_schema = fw_changed && (sysroot.is_none() || fw_has_lan);
            let mut bundle = TxBundle::new("network_core")
                .with_file(TxFileChange::uci(
                    "network",
                    "/etc/config/network",
                    doc.render(),
                    net_mode,
                ))
                .with_hook(ReloadHook::Network);
            if let Some(fw_rendered) = fw_opt {
                bundle = bundle
                    .with_file(TxFileChange::uci(
                        "firewall",
                        "/etc/config/firewall",
                        fw_rendered,
                        fw_mode,
                    ))
                    .with_hook(ReloadHook::Firewall);
            }
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_net_schema {
                        validate_network_uci(files, sysroot)?;
                    }
                    if check_fw_schema {
                        validate_firewall_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        reload_wg_live(fw_changed)?;
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, request_id);
            }
            let applied_live = sysroot.is_none();

            HttpResponse::json(
                200,
                render_wireguard_json(
                    sysroot,
                    board,
                    Some("save_interface"),
                    Some(applied_live),
                    Some(&format!("WireGuard 接口 {name} 已保存")),
                    None,
                ),
            )
        }
        "delete_interface" => {
            let name = extract_json_string(&body, "name")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !is_valid_wg_iface_name(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid WireGuard interface name",
                    request_id,
                );
            }
            let Some(existing) = doc.find_named("interface", &name) else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "WireGuard interface not found",
                    request_id,
                );
            };
            if existing.get_option("proto") != Some("wireguard") {
                return HttpResponse::error_json(
                    409,
                    "AUTHORITY_VIOLATION",
                    "cannot delete non-WireGuard interface",
                    request_id,
                );
            }
            let peer_stype = format!("wireguard_{name}");
            doc.sections.retain(|s| {
                !(s.stype == "interface" && s.name.as_deref() == Some(name.as_str()))
                    && s.stype != peer_stype
            });

            let (fw_opt, fw_has_lan, fw_mode) = stage_wg_firewall_down(sysroot, &name);
            let fw_changed = fw_opt.is_some();
            let check_fw_schema = fw_changed && (sysroot.is_none() || fw_has_lan);
            let mut bundle = TxBundle::new("network_core")
                .with_file(TxFileChange::uci(
                    "network",
                    "/etc/config/network",
                    doc.render(),
                    net_mode,
                ))
                .with_hook(ReloadHook::Network);
            if let Some(fw_rendered) = fw_opt {
                bundle = bundle
                    .with_file(TxFileChange::uci(
                        "firewall",
                        "/etc/config/firewall",
                        fw_rendered,
                        fw_mode,
                    ))
                    .with_hook(ReloadHook::Firewall);
            }
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_net_schema {
                        validate_network_uci(files, sysroot)?;
                    }
                    if check_fw_schema {
                        validate_firewall_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        reload_wg_live(fw_changed)?;
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, request_id);
            }
            let applied_live = sysroot.is_none();
            HttpResponse::json(
                200,
                render_wireguard_json(
                    sysroot,
                    board,
                    Some("delete_interface"),
                    Some(applied_live),
                    Some(&format!("WireGuard 接口 {name} 及关联节点已删除")),
                    None,
                ),
            )
        }
        "save_peer" => {
            let iface = extract_json_string(&body, "interface")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !is_valid_wg_iface_name(&iface)
                || doc
                    .find_named("interface", &iface)
                    .and_then(|s| s.get_option("proto"))
                    != Some("wireguard")
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "target WireGuard interface does not exist",
                    request_id,
                );
            }
            let public_key = extract_json_string(&body, "public_key")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if public_key.is_empty() || public_key.len() > 64 || has_control_chars(&public_key) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "valid peer public_key is required",
                    request_id,
                );
            }
            let description = extract_json_string(&body, "description")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let endpoint_host = extract_json_string(&body, "endpoint_host")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let endpoint_port = extract_json_u64(&body, "endpoint_port");
            let keepalive = extract_json_u64(&body, "persistent_keepalive");
            let route_allowed_ips = extract_bool_flexible(&body, "route_allowed_ips").unwrap_or(true);
            let clear_psk = extract_bool_flexible(&body, "clear_preshared_key").unwrap_or(false);
            let preshared_key = extract_json_string(&body, "preshared_key")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let allowed_ips = extract_string_list_flexible(&body, "allowed_ips").unwrap_or_default();

            for s in [&description, &endpoint_host] {
                if has_control_chars(s) || s.len() > 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid peer text field",
                        request_id,
                    );
                }
            }
            if !endpoint_host.is_empty() {
                let bad_ep = endpoint_host.contains('[')
                    || endpoint_host.contains(']')
                    || endpoint_host.contains('\\')
                    || endpoint_host.bytes().any(|b| b.is_ascii_whitespace())
                    || (endpoint_host.contains(':')
                        && endpoint_host.parse::<std::net::Ipv6Addr>().is_err());
                if bad_ep {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid endpoint_host (use bare IPv4, bare IPv6, or hostname without port/brackets/backslash)",
                        request_id,
                    );
                }
            }
            if let Some(ref psk) = preshared_key {
                if has_control_chars(psk) || psk.len() > 64 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid preshared_key",
                        request_id,
                    );
                }
            }
            if allowed_ips.iter().any(|a| has_control_chars(a) || a.len() > 64) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid allowed_ips entry",
                    request_id,
                );
            }

            let peer_stype = format!("wireguard_{iface}");
            let req_id_opt = match extract_json_string(&body, "id").map(|s| s.trim().to_string()) {
                Some(s) if !s.is_empty() => {
                    if !is_valid_section_id(&s) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid peer id",
                            request_id,
                        );
                    }
                    Some(s)
                }
                _ => None,
            };

            let existing_idx = match req_id_opt.as_deref() {
                Some(id) => doc
                    .sections
                    .iter()
                    .position(|s| s.stype == peer_stype && s.name.as_deref() == Some(id)),
                None => doc.sections.iter().position(|s| {
                    s.stype == peer_stype && s.get_option("public_key") == Some(public_key.as_str())
                }),
            };

            let sec = if let Some(idx) = existing_idx {
                &mut doc.sections[idx]
            } else {
                let sec_name = req_id_opt
                    .unwrap_or_else(|| format!("wgpeer_{}", &random_hex_token()[..8]));
                doc.sections
                    .push(UciSection::new_named(&peer_stype, &sec_name));
                doc.sections.last_mut().unwrap()
            };

            sec.set_option("public_key", &public_key);
            if description.is_empty() {
                sec.delete_option("description");
            } else {
                sec.set_option("description", &description);
            }
            sec.set_list("allowed_ips", &allowed_ips);
            if endpoint_host.is_empty() {
                sec.delete_option("endpoint_host");
            } else {
                sec.set_option("endpoint_host", &endpoint_host);
            }
            if let Some(p) = endpoint_port {
                if p == 0 {
                    sec.delete_option("endpoint_port");
                } else if p <= 65535 {
                    sec.set_option("endpoint_port", &p.to_string());
                } else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "endpoint_port out of range",
                        request_id,
                    );
                }
            }
            if let Some(ka) = keepalive {
                if ka <= 65535 {
                    sec.set_option("persistent_keepalive", &ka.to_string());
                }
            }
            sec.set_option("route_allowed_ips", if route_allowed_ips { "1" } else { "0" });
            if clear_psk {
                sec.delete_option("preshared_key");
            } else if let Some(ref psk) = preshared_key {
                sec.set_option("preshared_key", psk);
            }

            let is_class_a = is_default_route_peer(route_allowed_ips, &allowed_ips);
            let mut bundle = TxBundle::new("network_core")
                .with_file(TxFileChange::uci(
                    "network",
                    "/etc/config/network",
                    doc.render(),
                    net_mode,
                ))
                .with_hook(ReloadHook::Network);
            let mut check_fw_schema = false;
            if is_class_a {
                let fw_path = resolve_in_sysroot(sysroot, "/etc/config/firewall");
                if let Ok(fw_raw) = fs::read_to_string(&fw_path) {
                    let fw_mode = existing_file_mode(&fw_path, 0o644);
                    let fw_doc = UciDoc::parse(&fw_raw);
                    check_fw_schema = sysroot.is_none() || doc_has_lan_zone(&fw_doc);
                    bundle = bundle.with_file(TxFileChange::uci(
                        "firewall",
                        "/etc/config/firewall",
                        fw_raw,
                        fw_mode,
                    ));
                }
                bundle = bundle.with_hook(ReloadHook::Firewall);
            }

            let tx_commit = if is_class_a {
                let tx = match commit_timed_tx(
                    sysroot,
                    &bundle,
                    |files| {
                        if check_net_schema {
                            validate_network_uci(files, sysroot)?;
                        }
                        if check_fw_schema {
                            validate_firewall_uci(files, sysroot)?;
                        }
                        Ok(())
                    },
                    || {
                        if sysroot.is_none() {
                            reload_wg_live(true)?;
                        }
                        Ok(())
                    },
                ) {
                    Ok(tx) => tx,
                    Err(err) => return tx_err_to_http(err, request_id),
                };
                if let Some(ref reload_err) = tx.reload_error {
                    let _ = rollback_tx(sysroot, Some(&tx.tx_id), None);
                    return HttpResponse::error_json(
                        500,
                        "UCI_APPLY_ERROR",
                        &format!("WireGuard 默认路由应用失败，已自动回滚: {reload_err}"),
                        request_id,
                    );
                }
                Some(tx)
            } else {
                if let Err(err) = apply_sync_bundle(
                    sysroot,
                    &bundle,
                    |files| {
                        if check_net_schema {
                            validate_network_uci(files, sysroot)?;
                        }
                        Ok(())
                    },
                    || {
                        if sysroot.is_none() {
                            reload_wg_live(false)?;
                        }
                        Ok(())
                    },
                ) {
                    return tx_err_to_http(err, request_id);
                }
                None
            };
            let applied_live = sysroot.is_none();

            HttpResponse::json(
                200,
                render_wireguard_json(
                    sysroot,
                    board,
                    Some("save_peer"),
                    Some(applied_live),
                    Some(if is_class_a {
                        "WireGuard 默认路由对端已应用，请在倒计时内确认（超时将自动回滚）"
                    } else {
                        "WireGuard 对端节点已保存"
                    }),
                    tx_commit.as_ref(),
                ),
            )
        }
        "delete_peer" => {
            let iface = extract_json_string(&body, "interface")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let pubk = extract_json_string(&body, "public_key")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if id.is_empty() && pubk.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "delete_peer requires id or public_key",
                    request_id,
                );
            }

            let target_stype = if !iface.is_empty() {
                Some(format!("wireguard_{iface}"))
            } else {
                None
            };
            let before = doc.sections.len();
            doc.sections.retain(|s| {
                if !s.stype.starts_with("wireguard_") {
                    return true;
                }
                if let Some(ref st) = target_stype {
                    if &s.stype != st {
                        return true;
                    }
                }
                let match_id = !id.is_empty() && s.name.as_deref() == Some(id.as_str());
                let match_pk = !pubk.is_empty() && s.get_option("public_key") == Some(pubk.as_str());
                let matched = if !id.is_empty() && !pubk.is_empty() {
                    match_id && match_pk
                } else {
                    match_id || match_pk
                };
                !matched
            });
            if doc.sections.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "WireGuard peer not found",
                    request_id,
                );
            }

            let bundle = TxBundle::new("network_core")
                .with_file(TxFileChange::uci(
                    "network",
                    "/etc/config/network",
                    doc.render(),
                    net_mode,
                ))
                .with_hook(ReloadHook::Network);
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_net_schema {
                        validate_network_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        reload_wg_live(false)?;
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, request_id);
            }
            let applied_live = sysroot.is_none();

            HttpResponse::json(
                200,
                render_wireguard_json(
                    sysroot,
                    board,
                    Some("delete_peer"),
                    Some(applied_live),
                    Some("WireGuard 对端节点已删除"),
                    None,
                ),
            )
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be genkey, save_interface, delete_interface, save_peer, or delete_peer",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/security/wireguard".to_string(),
            path: "/api/security/wireguard".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn wireguard_crud_genkey_live_dump_and_secret_redaction() {
        let dir = PathBuf::from(format!("/tmp/ferro_wg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("usr/bin")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::write(dir.join("usr/bin/wg"), b"stub").unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. genkey returns 44-char base64 keypair in offline sysroot.
        let gk = handle_security_wireguard_post(
            &make_req("{\"action\":\"genkey\"}"),
            Some(&dir),
            &board,
            "r-gk",
        );
        assert_eq!(gk.status, 200);
        let gks = String::from_utf8_lossy(&gk.body);
        assert!(gks.contains("\"private_key\":\""));
        assert!(gks.contains("\"public_key\":\""));

        // 2. Guard against overwriting non-WireGuard interface `lan`.
        assert_eq!(
            handle_security_wireguard_post(
                &make_req("{\"action\":\"save_interface\",\"name\":\"lan\",\"listen_port\":51820}"),
                Some(&dir),
                &board,
                "r-lan"
            )
            .status,
            400
        );

        // 3. Create wg0 interface with private_key -> redacted in response & preserved in UCI.
        let p_if = handle_security_wireguard_post(
            &make_req(
                "{\"action\":\"save_interface\",\"name\":\"wg0\",\"listen_port\":51821,\"addresses\":[\"10.88.0.1/24\"],\"mtu\":1420,\"private_key\":\"WG_PRIV_SECRET_001\"}",
            ),
            Some(&dir),
            &board,
            "r-if",
        );
        assert_eq!(p_if.status, 200);
        let s_if = String::from_utf8_lossy(&p_if.body);
        assert!(s_if.contains("\"name\":\"wg0\""));
        assert!(s_if.contains("\"listen_port\":\"51821\""));
        assert!(s_if.contains("\"***REDACTED***\""));
        assert!(s_if.contains("\"has_private_key\":true"));
        assert!(!s_if.contains("WG_PRIV_SECRET_001"));

        // 4. Add peer with preshared_key + simulate live `wg show all dump`.
        let p_peer = handle_security_wireguard_post(
            &make_req(
                "{\"action\":\"save_peer\",\"interface\":\"wg0\",\"description\":\"Phone\",\"public_key\":\"PEER_PUB_KEY_ABC\",\"allowed_ips\":[\"10.88.0.2/32\"],\"endpoint_host\":\"peer.example.net\",\"endpoint_port\":51820,\"persistent_keepalive\":25,\"route_allowed_ips\":true,\"preshared_key\":\"WG_PSK_SECRET_002\"}",
            ),
            Some(&dir),
            &board,
            "r-peer",
        );
        assert_eq!(p_peer.status, 200);
        let s_peer = String::from_utf8_lossy(&p_peer.body);
        assert!(s_peer.contains("\"public_key\":\"PEER_PUB_KEY_ABC\""));
        assert!(s_peer.contains("\"has_preshared_key\":true"));
        assert!(!s_peer.contains("WG_PSK_SECRET_002"));

        fs::write(
            dir.join("tmp/wg-dump.txt"),
            "wg0\tWG_PRIV_SECRET_001\tIFACE_PUB_KEY_XYZ\t51821\toff\n\
             wg0\tPEER_PUB_KEY_ABC\tWG_PSK_SECRET_002\t203.0.113.5:51820\t10.88.0.2/32\t1765890000\t123456\t654321\t25\n",
        )
        .unwrap();

        let g = handle_security_wireguard_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains("\"public_key\":\"IFACE_PUB_KEY_XYZ\""));
        assert!(gs.contains("\"latest_handshake\":1765890000"));
        assert!(gs.contains("\"rx_bytes\":123456"));
        assert!(gs.contains("\"tx_bytes\":654321"));
        assert!(gs.contains("\"***REDACTED***\""));
        assert!(!gs.contains("WG_PRIV_SECRET_001"));
        assert!(!gs.contains("WG_PSK_SECRET_002"));

        // 5. Delete peer then delete interface; `lan` remains intact.
        let dp = handle_security_wireguard_post(
            &make_req("{\"action\":\"delete_peer\",\"interface\":\"wg0\",\"public_key\":\"PEER_PUB_KEY_ABC\"}"),
            Some(&dir),
            &board,
            "r-dp",
        );
        assert_eq!(dp.status, 200);
        assert!(!String::from_utf8_lossy(&dp.body).contains("PEER_PUB_KEY_ABC"));

        let di = handle_security_wireguard_post(
            &make_req("{\"action\":\"delete_interface\",\"name\":\"wg0\"}"),
            Some(&dir),
            &board,
            "r-di",
        );
        assert_eq!(di.status, 200);
        let net_final = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        assert!(net_final.contains("config interface 'lan'"));
        assert!(!net_final.contains("wg0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wireguard_firewall_sync_endpoint_validation_and_exact_peer_matching() {
        let dir = PathBuf::from(format!("/tmp/ferro_wg_fw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption proto 'static'\n",
        )
        .unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // Save interface creates vpn zone + forwardings + WAN UDP allow rule.
        assert_eq!(
            handle_security_wireguard_post(
                &make_req("{\"action\":\"save_interface\",\"name\":\"wg0\",\"listen_port\":51822}"),
                Some(&dir),
                &board,
                "fw1",
            )
            .status,
            200
        );
        let fw = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(fw.contains("config zone 'vpn'"), "{fw}");
        assert!(fw.contains("list network 'wg0'"), "{fw}");
        assert!(fw.contains("option dest 'lan'"), "{fw}");
        assert!(fw.contains("option dest 'wan'"), "{fw}");
        assert!(fw.contains("config rule 'wg_allow_wg0'"), "{fw}");
        assert!(fw.contains("option dest_port '51822'"), "{fw}");

        // Endpoint host rejects brackets, host:port, and backslash; accepts bare IPv6.
        for bad in ["[2001:db8::1]", "peer.example.com:51820", "bad\\host", "1.2.3.4:51820"] {
            let resp = handle_security_wireguard_post(
                &make_req(&format!(
                    r#"{{"action":"save_peer","interface":"wg0","public_key":"PK_BAD","endpoint_host":"{}"}}"#,
                    bad.replace('\\', "\\\\")
                )),
                Some(&dir),
                &board,
                "ep-bad",
            );
            assert_eq!(resp.status, 400, "must reject endpoint_host={bad}");
        }
        assert_eq!(
            handle_security_wireguard_post(
                &make_req(r#"{"action":"save_peer","interface":"wg0","id":"p1","public_key":"PK_A","endpoint_host":"2001:db8::1"}"#),
                Some(&dir),
                &board,
                "ep-ok",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_wireguard_post(
                &make_req(r#"{"action":"save_peer","interface":"wg0","id":"p2","public_key":"PK_B"}"#),
                Some(&dir),
                &board,
                "p2",
            )
            .status,
            200
        );
        // delete_peer with mismatched (id, public_key) must NOT delete either peer!
        assert_eq!(
            handle_security_wireguard_post(
                &make_req(r#"{"action":"delete_peer","interface":"wg0","id":"p1","public_key":"PK_B"}"#),
                Some(&dir),
                &board,
                "dp-miss",
            )
            .status,
            404
        );
        // Exact match deletes only p1.
        assert_eq!(
            handle_security_wireguard_post(
                &make_req(r#"{"action":"delete_peer","interface":"wg0","id":"p1","public_key":"PK_A"}"#),
                Some(&dir),
                &board,
                "dp-ok",
            )
            .status,
            200
        );
        let net = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        assert!(!net.contains("PK_A") && net.contains("PK_B"));

        // delete_interface cleans up firewall rule and zone membership.
        assert_eq!(
            handle_security_wireguard_post(
                &make_req(r#"{"action":"delete_interface","name":"wg0"}"#),
                Some(&dir),
                &board,
                "fw-del",
            )
            .status,
            200
        );
        let fw_after = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(!fw_after.contains("wg_allow_wg0"), "{fw_after}");
        assert!(!fw_after.contains("list network 'wg0'"), "{fw_after}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_wireguard_default_route_class_a_vs_normal_class_b_and_schema_reject() {
        let dir = PathBuf::from(format!("/tmp/ferro_wg_w3_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let base_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
";
        let base_fw = "\
config zone 'lan'
\toption name 'lan'
\tlist network 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'

config zone 'wan'
\toption name 'wan'
\tlist network 'wan'
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'
";
        fs::write(dir.join("etc/config/network"), base_net).unwrap();
        fs::write(dir.join("etc/config/firewall"), base_fw).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let tx_manifest = dir.join("tmp/ferro-net-tx/manifest.json");

        // 1. save_interface + non-default peer -> Class B (zero /tmp/ferro-net-tx)
        let r_if = handle_security_wireguard_post(
            &make_req(r#"{"action":"save_interface","name":"wg0","listen_port":51820}"#),
            Some(&dir),
            &board,
            "w3-wg-if",
        );
        assert_eq!(r_if.status, 200, "{}", String::from_utf8_lossy(&r_if.body));
        assert!(!String::from_utf8_lossy(&r_if.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        let r_peer_b = handle_security_wireguard_post(
            &make_req(
                r#"{"action":"save_peer","interface":"wg0","public_key":"PK_SPEC","allowed_ips":["10.88.0.2/32"],"route_allowed_ips":true}"#,
            ),
            Some(&dir),
            &board,
            "w3-wg-pb",
        );
        assert_eq!(r_peer_b.status, 200);
        assert!(!String::from_utf8_lossy(&r_peer_b.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 2. Default-route peer with route_allowed_ips=false -> Class B
        let r_peer_noroute = handle_security_wireguard_post(
            &make_req(
                r#"{"action":"save_peer","interface":"wg0","public_key":"PK_DEF_OFF","allowed_ips":["0.0.0.0/0"],"route_allowed_ips":false}"#,
            ),
            Some(&dir),
            &board,
            "w3-wg-nr",
        );
        assert_eq!(r_peer_noroute.status, 200);
        assert!(!String::from_utf8_lossy(&r_peer_noroute.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 3. Default-route peer (0.0.0.0/0 + route_allowed_ips=true) -> Class A bundling network+firewall
        let r_peer_a = handle_security_wireguard_post(
            &make_req(
                r#"{"action":"save_peer","interface":"wg0","public_key":"PK_DEF_ON","allowed_ips":["0.0.0.0/0","::/0"],"route_allowed_ips":true}"#,
            ),
            Some(&dir),
            &board,
            "w3-wg-pa",
        );
        assert_eq!(r_peer_a.status, 200, "{}", String::from_utf8_lossy(&r_peer_a.body));
        let pa_body = String::from_utf8_lossy(&r_peer_a.body);
        assert!(pa_body.contains(r#""tx_id":"tx-"#), "{pa_body}");
        assert!(pa_body.contains(r#""tx":{"#), "{pa_body}");
        assert!(pa_body.contains(r#""network_core""#), "{pa_body}");
        assert!(tx_manifest.exists());
        let manifest_raw = fs::read_to_string(&tx_manifest).unwrap();
        assert!(manifest_raw.contains("/etc/config/network"), "{manifest_raw}");
        assert!(manifest_raw.contains("/etc/config/firewall"), "{manifest_raw}");
        crate::infra::tx::rollback_tx(Some(&dir), None, None).unwrap();

        // 4. Pre-commit schema rejection: empty br-lan ports -> 0 disk writes & no tx dir
        let bad_net = "config device\n\toption name 'br-lan'\n\toption type 'bridge'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n";
        fs::write(dir.join("etc/config/network"), bad_net).unwrap();
        let r_bad = handle_security_wireguard_post(
            &make_req(r#"{"action":"save_interface","name":"wg1","listen_port":51825}"#),
            Some(&dir),
            &board,
            "w3-wg-bad",
        );
        assert!(r_bad.status >= 400, "{}", String::from_utf8_lossy(&r_bad.body));
        assert_eq!(fs::read_to_string(dir.join("etc/config/network")).unwrap(), bad_net);
        assert!(!tx_manifest.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
