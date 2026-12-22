// SPDX-License-Identifier: GPL-2.0-only
//! Primary router Wi-Fi credential loading, placeholder guards, coherence decisions, and atomic UCI writes.

use std::path::Path;

use crate::domains_net::{is_valid_uci_value, parse_uci_file, run_uci, run_uci_set_kv, UciSection};
use crate::snapshot::resolve_in_sysroot;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrimaryWifiCreds {
    pub ssid: String,
    pub encryption: String,
    pub key: String,
    pub ssid_5g: Option<String>,
    pub encryption_5g: Option<String>,
    pub key_5g: Option<String>,
    pub smart_connect: bool,
}

pub(crate) fn is_placeholder_mesh_ssid(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.eq_ignore_ascii_case("zmesh") || t.eq_ignore_ascii_case("zwrt")
}

fn pick_primary_ap_for_band<'a>(
    w_uci: &'a [UciSection],
    radio_names: &[&str],
) -> Result<Option<&'a UciSection>, String> {
    let mut fallback: Vec<&str> = Vec::new();
    let targets: &[&str] = if radio_names.is_empty() {
        for s in w_uci {
            if s.stype == "wifi-iface" {
                if let Some(dev) = s.opt("device").filter(|d| !d.is_empty()) {
                    if !fallback.contains(&dev) {
                        fallback.push(dev);
                    }
                }
            }
        }
        &fallback
    } else {
        radio_names
    };
    for &radio in targets {
        let Some(idx) = crate::domains_net::select_primary_ap_for_radio(w_uci, radio)? else {
            continue;
        };
        let sec = &w_uci[idx];
        if !is_placeholder_mesh_ssid(sec.opt("ssid").unwrap_or("")) {
            return Ok(Some(sec));
        }
    }
    Ok(None)
}

fn is_eligible_primary_mlo_sec(s: &UciSection) -> bool {
    s.stype == "wifi-iface"
        && !s.opt_bool("zmesh_suspended", false)
        && !s.opt_bool("isolate", false)
        && s.opt("mode").unwrap_or("ap") == "ap"
        && s.opt("network").unwrap_or("lan") == "lan"
        && !is_placeholder_mesh_ssid(s.opt("ssid").unwrap_or(""))
        && s.opt("key").is_some_and(|k| k.len() >= 8)
}

/// Read the main router's complete active primary Wi-Fi credentials (SSID + encryption + key,
/// plus split-band 5G credentials when applicable) from `/etc/config/wireless`.
/// Propagates ambiguity errors from primary AP selection instead of silently guessing.
pub(crate) fn read_primary_wifi_credentials_checked(
    sysroot: Option<&Path>,
) -> Result<Option<PrimaryWifiCreds>, String> {
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    // 1. Strictly prefer managed MLO primary AP (`zte_wifi7_mlo` owned by `zte-wifi7-v2`),
    //    including while temporarily paused (`disabled='1'`), so we never fall back to an ordinary LAN AP.
    if let Ok(targets) = crate::domains_net::resolve_primary_wifi_targets(&w_uci, "", "") {
        if targets.is_mlo {
            let sec_name = targets.ap_refs.first().and_then(|(r, _)| r.strip_prefix("wireless."));
            if let Some(sec) = sec_name.and_then(|n| w_uci.iter().find(|s| s.stype == "wifi-iface" && s.name == n)) {
                if is_eligible_primary_mlo_sec(sec) {
                    return Ok(Some(PrimaryWifiCreds {
                        ssid: sec.opt("ssid").unwrap_or("").trim().to_string(),
                        encryption: sec.opt("encryption").unwrap_or("sae-mixed").to_string(),
                        key: sec.opt("key").unwrap_or("").to_string(),
                        ssid_5g: None,
                        encryption_5g: None,
                        key_5g: None,
                        smart_connect: true,
                    }));
                }
            }
            return Ok(None);
        }
    }

    let mut radios_2g: Vec<&str> = Vec::new();
    let mut radios_5g: Vec<&str> = Vec::new();
    for r in &w_uci {
        if r.stype != "wifi-device" {
            continue;
        }
        let band = r.opt("band").unwrap_or("").to_ascii_lowercase();
        let ch_is_5g = r
            .opt("channel")
            .and_then(|c| c.parse::<u32>().ok())
            .is_some_and(|c| c >= 36);
        if band == "5g" || band == "6g" || (band.is_empty() && (ch_is_5g || r.name == "radio1")) {
            radios_5g.push(r.name.as_str());
        } else {
            radios_2g.push(r.name.as_str());
        }
    }
    if radios_2g.is_empty() {
        radios_2g.push("radio0");
    }
    if radios_5g.is_empty() {
        radios_5g.push("radio1");
    }

    let ap2 = pick_primary_ap_for_band(&w_uci, &radios_2g)?;
    let ap5 = pick_primary_ap_for_band(&w_uci, &radios_5g)?;
    let main_ap = match ap2
        .filter(|s| s.opt("key").is_some_and(|k| k.len() >= 8))
        .or_else(|| ap5.filter(|s| s.opt("key").is_some_and(|k| k.len() >= 8)))
        .or(ap2)
        .or(ap5)
    {
        Some(s) => s,
        None => match pick_primary_ap_for_band(&w_uci, &[])? {
            Some(s) => s,
            None => return Ok(None),
        },
    };
    let Some(main_key) = main_ap.opt("key").filter(|k| k.len() >= 8).map(str::to_string) else {
        return Ok(None);
    };
    let main_ssid = main_ap.opt("ssid").unwrap_or("").trim().to_string();
    if is_placeholder_mesh_ssid(&main_ssid) {
        return Ok(None);
    }
    let main_enc = main_ap.opt("encryption").unwrap_or("sae-mixed").to_string();

    let (ssid_5g, encryption_5g, key_5g, smart_connect) = match (ap2, ap5) {
        (Some(a2), Some(a5)) => {
            let s2 = a2.opt("ssid").unwrap_or("").trim();
            let s5 = a5.opt("ssid").unwrap_or("").trim();
            let e2 = a2.opt("encryption").unwrap_or(&main_enc).trim();
            let e5 = a5.opt("encryption").unwrap_or(&main_enc).trim().to_string();
            let k2 = a2.opt("key").filter(|k| k.len() >= 8);
            let k5 = a5.opt("key").filter(|k| k.len() >= 8).map(|k| k.to_string());
            if !is_placeholder_mesh_ssid(s5) && (s5 != s2 || e5 != e2 || k5.as_deref() != k2) {
                (Some(s5.to_string()), Some(e5), k5, false)
            } else {
                (None, None, None, true)
            }
        }
        _ => (None, None, None, true),
    };

    Ok(Some(PrimaryWifiCreds {
        ssid: main_ssid,
        encryption: main_enc,
        key: main_key,
        ssid_5g,
        encryption_5g,
        key_5g,
        smart_connect,
    }))
}

pub(crate) fn read_primary_wifi_credentials(sysroot: Option<&Path>) -> Option<PrimaryWifiCreds> {
    read_primary_wifi_credentials_checked(sysroot).ok().flatten()
}

/// Read the main router's active Wi-Fi key (>= 8 bytes) from `/etc/config/wireless` so blank-password
/// Mesh sync/save NEVER downgrades encrypted Wi-Fi to open (`none`).
#[cfg(test)]
pub(super) fn read_primary_wifi_passphrase(sysroot: Option<&Path>) -> Option<String> {
    read_primary_wifi_credentials(sysroot).map(|c| c.key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum CoherentCredDecision {
    KeepExistingAndApply {
        ssid: Option<String>,
        encryption: Option<String>,
        passphrase: Option<String>,
    },
    ReplaceAllFromPrimary(PrimaryWifiCreds),
    DropOrphanedSecretOnPlaceholder,
}

/// Validate and decide an atomic update for `(ssid, encryption, passphrase)`.
/// Never allows placeholder `ZMesh`/`ZWRT` SSID to be combined with any real password,
/// and never pairs a newly entered SSID with an orphaned secret from a placeholder entry.
pub(super) fn decide_coherent_mesh_cred_update(
    existing_ssid: &str,
    existing_psk: Option<&str>,
    req_ssid: Option<&str>,
    req_enc: Option<&str>,
    req_psk: Option<&str>,
    clear_passphrase: bool,
    primary_creds: Option<&PrimaryWifiCreds>,
) -> Result<CoherentCredDecision, String> {
    let req_ssid_trimmed = req_ssid.map(str::trim);
    if let Some(s) = req_ssid_trimmed {
        if !s.is_empty() && (s.len() > 32 || !is_valid_uci_value(s)) {
            return Err("ssid must be <= 32 bytes with no control characters".to_string());
        }
    }
    let req_psk_nonempty = req_psk.filter(|p| !p.is_empty());
    if let Some(p) = req_psk_nonempty {
        if p.len() < 8 || p.len() > 63 || !is_valid_uci_value(p) {
            return Err("Mesh 同步密码长度必须为 8 至 63 字节".to_string());
        }
    }

    if clear_passphrase {
        return match primary_creds {
            Some(c) => Ok(CoherentCredDecision::ReplaceAllFromPrimary(c.clone())),
            None => Err(
                "无法清空 Mesh 同步密码：主路由未配置有效加密口令，避免降级为开放 Wi-Fi"
                    .to_string(),
            ),
        };
    }

    let existing_ssid_t = existing_ssid.trim();
    let eff_ssid = req_ssid_trimmed.unwrap_or(existing_ssid_t);
    let explicit_placeholder_ssid =
        req_ssid_trimmed.is_some_and(|s| !s.is_empty() && is_placeholder_mesh_ssid(s));

    if is_placeholder_mesh_ssid(eff_ssid) {
        if req_psk_nonempty.is_some() || explicit_placeholder_ssid {
            return Err(
                "不能使用占位 SSID（ZMesh/ZWRT）保存或下发 Wi-Fi 凭据，请填写实际 SSID 或留空以从主路由完整继承"
                    .to_string(),
            );
        }
        return match primary_creds {
            Some(c) => Ok(CoherentCredDecision::ReplaceAllFromPrimary(c.clone())),
            None if existing_psk.is_some() => {
                Ok(CoherentCredDecision::DropOrphanedSecretOnPlaceholder)
            }
            None => Ok(CoherentCredDecision::KeepExistingAndApply {
                ssid: req_ssid_trimmed.map(str::to_string),
                encryption: req_enc
                    .filter(|e| matches!(*e, "sae-mixed" | "sae-compat" | "psk2" | "sae"))
                    .map(str::to_string),
                passphrase: None,
            }),
        };
    }

    if is_placeholder_mesh_ssid(existing_ssid_t) && req_psk_nonempty.is_none() {
        return Err("从占位 SSID 切换为自定义 SSID 时必须同时填写 8 至 63 字节密码".to_string());
    }
    if req_psk_nonempty.is_none() && existing_psk.is_none() {
        if req_ssid_trimmed.is_none() {
            if let Some(c) = primary_creds {
                return Ok(CoherentCredDecision::ReplaceAllFromPrimary(c.clone()));
            }
        }
        return Err("首次配置自定义 Mesh SSID 时必须同时填写 8 至 63 字节密码".to_string());
    }

    Ok(CoherentCredDecision::KeepExistingAndApply {
        ssid: req_ssid_trimmed.map(str::to_string),
        encryption: req_enc
            .filter(|e| matches!(*e, "sae-mixed" | "sae-compat" | "psk2" | "sae"))
            .map(str::to_string),
        passphrase: req_psk_nonempty.map(str::to_string),
    })
}

pub(super) fn uci_delete_optional(key: &str) -> Result<(), String> {
    match run_uci(&["delete", key]) {
        Ok(_) => Ok(()),
        Err(e) if e.contains("Entry not found") || e.contains("Not found") => Ok(()),
        Err(e) => Err(e),
    }
}

pub(super) fn write_primary_creds_to_zmesh_uci_with<S, D, R>(
    creds: &PrimaryWifiCreds,
    mut set_kv: S,
    mut del_opt: D,
    mut revert: R,
) -> Result<(), String>
where
    S: FnMut(&str, &str) -> Result<(), String>,
    D: FnMut(&str) -> Result<(), String>,
    R: FnMut() -> Result<(), String>,
{
    if is_placeholder_mesh_ssid(&creds.ssid) {
        return Err("拒绝写入占位主路由 SSID（ZMesh/ZWRT）到 zmesh UCI".to_string());
    }
    if let Some(ref s5) = creds.ssid_5g {
        if is_placeholder_mesh_ssid(s5) {
            return Err("拒绝写入占位 5G SSID（ZMesh/ZWRT）到 zmesh UCI".to_string());
        }
    }
    let res = (|| -> Result<(), String> {
        set_kv("zmesh.global", "zmesh")?;
        set_kv("zmesh.global.ssid", &creds.ssid)?;
        set_kv("zmesh.global.encryption", &creds.encryption)?;
        set_kv("zmesh.global.passphrase", &creds.key)?;
        del_opt("zmesh.global.key")?;
        set_kv(
            "zmesh.global.smart_connect",
            if creds.smart_connect { "1" } else { "0" },
        )?;
        if !creds.smart_connect {
            if let Some(ref s5) = creds.ssid_5g {
                set_kv("zmesh.global.ssid_5g", s5)?;
            } else {
                del_opt("zmesh.global.ssid_5g")?;
            }
            if let Some(ref e5) = creds.encryption_5g {
                set_kv("zmesh.global.encryption_5g", e5)?;
            } else {
                del_opt("zmesh.global.encryption_5g")?;
            }
            if let Some(ref k5) = creds.key_5g {
                set_kv("zmesh.global.passphrase_5g", k5)?;
            } else {
                del_opt("zmesh.global.passphrase_5g")?;
            }
            del_opt("zmesh.global.key_5g")?;
        } else {
            del_opt("zmesh.global.ssid_5g")?;
            del_opt("zmesh.global.encryption_5g")?;
            del_opt("zmesh.global.passphrase_5g")?;
            del_opt("zmesh.global.key_5g")?;
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = revert();
    }
    res
}

pub(super) fn cleanup_placeholder_ssid5_uci_with<D>(
    eff_smart_connect: bool,
    existing_ssid5: Option<&str>,
    req_ssid5: Option<&str>,
    req_enc5: Option<&str>,
    req_psk5: Option<&str>,
    mut del_opt: D,
) -> Result<bool, String>
where
    D: FnMut(&str) -> Result<(), String>,
{
    let is_ph = existing_ssid5.is_some_and(is_placeholder_mesh_ssid);
    let is_nonempty_ph =
        existing_ssid5.is_some_and(|s| !s.trim().is_empty() && is_placeholder_mesh_ssid(s));
    if !eff_smart_connect && req_ssid5.is_none() && is_ph {
        del_opt("zmesh.global.ssid_5g")?;
        if is_nonempty_ph {
            if req_enc5.is_none() {
                del_opt("zmesh.global.encryption_5g")?;
            }
            if req_psk5.is_none() && req_enc5 != Some("none") {
                del_opt("zmesh.global.passphrase_5g")?;
                del_opt("zmesh.global.key_5g")?;
            }
        }
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn write_primary_creds_to_zmesh_uci(creds: &PrimaryWifiCreds) -> Result<(), String> {
    write_primary_creds_to_zmesh_uci_with(
        creds,
        |k, v| run_uci_set_kv(k, v),
        uci_delete_optional,
        || run_uci(&["revert", "zmesh"]).map(|_| ()),
    )
}
