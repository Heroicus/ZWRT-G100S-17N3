// SPDX-License-Identifier: GPL-2.0-only
//! UTF-8 safe, flock-serialized, bounded 512-line DHCP fingerprint recorder
//! (`/tmp/ferro-dhcp-fp.tsv`). Replaces `25-ferro-dhcp-fp` shell script.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ferro_common::atomic_io;
use ferro_common::locks::{self, FERRO_DHCP_FP_LOCK};

use crate::resolve_root;

pub const DHCP_FP_PATH: &str = "/tmp/ferro-dhcp-fp.tsv";
pub const MAX_RECORDS: usize = 512;
pub const MAX_FIELD_BYTES: usize = 96;

#[derive(Debug, Clone)]
pub struct DhcpFpInput {
    pub action: Vec<u8>,
    pub macaddr: Vec<u8>,
    pub vendor_class: Vec<u8>,
    pub req_opts: Vec<u8>,
    pub supplied_hostname: Vec<u8>,
    pub hostname: Vec<u8>,
    pub timestamp: u64,
}

impl DhcpFpInput {
    pub fn from_env() -> Self {
        let get = |k: &str| -> Vec<u8> {
            std::env::var_os(k)
                .map(|v| OsStr::as_bytes(v.as_os_str()).to_vec())
                .unwrap_or_default()
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            action: get("ACTION"),
            macaddr: get("MACADDR"),
            vendor_class: get("DNSMASQ_VENDOR_CLASS"),
            req_opts: get("DNSMASQ_REQUESTED_OPTIONS"),
            supplied_hostname: get("DNSMASQ_SUPPLIED_HOSTNAME"),
            hostname: get("HOSTNAME"),
            timestamp: ts,
        }
    }
}

/// Normalize a MAC address to lowercase `xx:xx:xx:xx:xx:xx` or return `None`.
pub fn normalize_mac(raw: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(17);
    for ch in s.chars() {
        let mapped = match ch {
            '0'..='9' | 'a'..='f' | ':' => ch,
            'A'..='F' => ch.to_ascii_lowercase(),
            '-' => ':',
            _ => continue,
        };
        out.push(mapped);
    }
    if out.len() != 17 {
        return None;
    }
    let b = out.as_bytes();
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 2 | 5 | 8 | 11 | 14) {
            if ch != b':' {
                return None;
            }
        } else if !ch.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(out)
}

/// UTF-8 lossy sanitization + control-char stripping + char-boundary 96-byte/char cap.
/// NEVER slices mid-codepoint.
pub fn sanitize_field(raw: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(lossy.len().min(MAX_FIELD_BYTES));
    let mut char_count = 0usize;
    for ch in lossy.chars() {
        let cleaned = if ch == '\t' || ch == '\r' || ch == '\n' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if char_count >= MAX_FIELD_BYTES || out.len() + cleaned.len_utf8() > MAX_FIELD_BYTES {
            break;
        }
        out.push(cleaned);
        char_count += 1;
    }
    out
}

pub fn record_dhcp_fp(root: &Path, input: &DhcpFpInput) -> Result<bool, String> {
    let action = String::from_utf8_lossy(&input.action);
    if action != "add" && action != "update" {
        return Ok(false);
    }
    let Some(mac) = normalize_mac(&input.macaddr) else {
        return Ok(false);
    };

    let vc = sanitize_field(&input.vendor_class);
    let opts = sanitize_field(&input.req_opts);
    let raw_host = if !input.supplied_hostname.is_empty() {
        &input.supplied_hostname
    } else {
        &input.hostname
    };
    let mut shost = sanitize_field(raw_host);
    if matches!(shost.trim(), "*" | "-") {
        shost.clear();
    }

    if vc.trim().is_empty() && opts.trim().is_empty() && shost.trim().is_empty() {
        return Ok(false);
    }

    let _guard = locks::acquire_under(root, FERRO_DHCP_FP_LOCK)
        .map_err(|e| format!("failed acquiring dhcp-fp lock: {e}"))?;

    let tsv_path = resolve_root(root, DHCP_FP_PATH);
    let mut kept: Vec<String> = Vec::new();
    if let Ok(bytes) = fs::read(&tsv_path) {
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let mut cols = line.split('\t');
            let Some(first) = cols.next() else { continue };
            let col_count = 1 + cols.count();
            if col_count >= 4 && first != mac {
                kept.push(line.to_string());
            }
        }
    }

    if kept.len() > MAX_RECORDS - 1 {
        let drop_n = kept.len() - (MAX_RECORDS - 1);
        kept.drain(0..drop_n);
    }
    kept.push(format!("{mac}\t{vc}\t{opts}\t{shost}\t{}", input.timestamp));

    let mut out = kept.join("\n");
    out.push('\n');
    atomic_io::write_atomic_str(&tsv_path, &out, 0o644)
        .map_err(|e| format!("failed writing {}: {e}", tsv_path.display()))?;
    Ok(true)
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else {
            match a {
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops dhcp-fp: --root requires a path");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                "-h" | "--help" => {
                    println!("Usage: ferro-ops dhcp-fp [--root <dir>]");
                    return 0;
                }
                other => {
                    eprintln!("ferro-ops dhcp-fp: unknown argument '{other}'");
                    return 2;
                }
            }
        }
    }

    let input = DhcpFpInput::from_env();
    match record_dhcp_fp(&root, &input) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ferro-ops dhcp-fp: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ops-dhcp-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Mirrors `ferro-apid::device_id::load_dhcp_fingerprints` strict `fs::read_to_string` parser.
    fn parse_like_device_id(root: &Path) -> HashMap<String, (String, String, String)> {
        let raw = fs::read_to_string(resolve_root(root, DHCP_FP_PATH))
            .expect("ferro-dhcp-fp.tsv must be strictly valid UTF-8 for device_id");
        let mut map = HashMap::new();
        for line in raw.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 4 {
                map.insert(
                    cols[0].to_string(),
                    (
                        cols[1].trim().to_string(),
                        cols[2].trim().to_string(),
                        cols[3].trim().to_string(),
                    ),
                );
            }
        }
        map
    }

    #[test]
    fn concurrent_20_thread_burst_chinese_utf8_and_invalid_latin1_produces_valid_tsv() {
        let root = temp_root("burst");
        // 40 Chinese characters = 120 UTF-8 bytes (legacy `cut -c1-96` sliced mid-codepoint!)
        let chinese_120b = "小米平板七超级智能终端设备测试名称一二三四五六七八九十甲乙丙丁戊己庚辛壬癸子丑寅";
        assert_eq!(chinese_120b.len(), 120);

        // Invalid Latin-1 bytes + control chars + tab injection
        let latin1_host: Vec<u8> = b"Caf\xe9\x00\x07\tLaptop\r\nEvil".to_vec();

        let mut handles = Vec::new();
        for idx in 0..20u8 {
            let r = root.clone();
            let host_bytes = match idx % 3 {
                0 => chinese_120b.as_bytes().to_vec(),
                1 => latin1_host.clone(),
                _ => format!("client-{idx}").into_bytes(),
            };
            handles.push(thread::spawn(move || {
                let inp = DhcpFpInput {
                    action: b"add".to_vec(),
                    macaddr: format!("AA-BB-CC-DD-EE-{idx:02X}").into_bytes(),
                    vendor_class: b"android-dhcp-15".to_vec(),
                    req_opts: b"1,3,6,15,26,28,51,58,59".to_vec(),
                    supplied_hostname: host_bytes,
                    hostname: Vec::new(),
                    timestamp: 1_760_000_000 + idx as u64,
                };
                assert!(record_dhcp_fp(&r, &inp).unwrap());
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let parsed = parse_like_device_id(&root);
        assert_eq!(parsed.len(), 20, "0 lost records across 20 concurrent threads");

        let zh = &parsed["aa:bb:cc:dd:ee:00"].2;
        assert!(zh.len() <= MAX_FIELD_BYTES);
        assert_eq!(zh.chars().count(), 32); // 32 * 3 = 96 bytes on exact char boundary

        let lat = &parsed["aa:bb:cc:dd:ee:01"].2;
        assert!(lat.contains("Caf"));
        assert!(!lat.contains('\t') && !lat.contains('\n') && !lat.contains('\0'));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_512_line_bound_and_skips_empty_or_remove_events() {
        let root = temp_root("bound");
        for idx in 0..520u32 {
            let mac = format!("02:00:00:00:{:02x}:{:02x}", (idx >> 8) & 0xff, idx & 0xff);
            let inp = DhcpFpInput {
                action: b"update".to_vec(),
                macaddr: mac.into_bytes(),
                vendor_class: b"MSFT 5.0".to_vec(),
                req_opts: Vec::new(),
                supplied_hostname: Vec::new(),
                hostname: b"*".to_vec(),
                timestamp: 1_760_000_000 + idx as u64,
            };
            assert!(record_dhcp_fp(&root, &inp).unwrap());
        }
        let parsed = parse_like_device_id(&root);
        assert_eq!(parsed.len(), MAX_RECORDS);
        assert!(!parsed.contains_key("02:00:00:00:00:00"));
        assert!(parsed.contains_key("02:00:00:00:02:07"));

        // `remove` action or empty metadata must be ignored
        let rem = DhcpFpInput {
            action: b"remove".to_vec(),
            macaddr: b"11:22:33:44:55:66".to_vec(),
            vendor_class: b"MSFT 5.0".to_vec(),
            req_opts: Vec::new(),
            supplied_hostname: Vec::new(),
            hostname: Vec::new(),
            timestamp: 1_760_000_999,
        };
        assert!(!record_dhcp_fp(&root, &rem).unwrap());

        let _ = fs::remove_dir_all(&root);
    }
}
