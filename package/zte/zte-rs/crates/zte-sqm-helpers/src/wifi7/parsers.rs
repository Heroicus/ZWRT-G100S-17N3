// SPDX-License-Identifier: GPL-2.0-only
//! Pure, zero-I/O parsers, option classifiers, channel validator, MAC allocator,
//! and strict apply-options JSON decoder for `zte-wifi7`.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::common::sha256_hex;
use crate::uci_compat::uci_quote;

pub const SECTION: &str = "zte_wifi7_mlo";
pub const IFNAME: &str = "zte-mld0";
pub const OWNER: &str = "zte-wifi7-v2";
pub const LEGACY_OWNER: &str = "zte-wifi7-v1";

pub const CONFIRM_DISABLE_80211R: &str = "disable_80211r";
pub const CONFIRM_SELECT_SOURCE_BAND: &str = "select_source_band";
pub const CONFIRM_UPGRADE_WPA3: &str = "upgrade_wpa3";

pub const COPYABLE_OPTIONS: [&str; 13] = [
    "ieee80211k",
    "bss_transition",
    "hidden",
    "isolate",
    "wnm_sleep_mode",
    "rrm_neighbor_report",
    "rrm_beacon_report",
    "multicast_to_unicast",
    "dtim_period",
    "uapsd",
    "uapsd_advertisement_enabled",
    "macfilter",
    "maclist",
];

pub const FT_OPTIONS: [&str; 11] = [
    "mobility_domain",
    "ft_over_ds",
    "ft_psk_generate_local",
    "r0kh",
    "r1kh",
    "pmk_r1_push",
    "nasid",
    "r1_key_holder",
    "r0_key_lifetime",
    "reassociation_deadline",
    "ft_iface",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApOptionClass {
    /// Safe option understood directly by the MLO merge engine.
    Allowed,
    /// Recognized management metadata kept in the original snapshot, not copied to MLO.
    Metadata,
    /// 802.11r Fast Transition option; scrubbed only after explicit `disable_80211r` confirmation.
    Ft,
    /// Option with real traffic/security/topology semantics that cannot be losslessly merged.
    Incompatible(&'static str),
}

pub fn is_allowed_ap_option(opt: &str) -> bool {
    matches!(
        opt,
        "device"
            | "mode"
            | "network"
            | "ssid"
            | "key"
            | "macaddr"
            | "encryption"
            | "disabled"
            | "mlo"
            | "ieee80211w"
            | "ieee80211r"
            | "ieee80211k"
            | "ieee80211v"
            | "bss_transition"
            | "hidden"
            | "isolate"
            | "wnm_sleep_mode"
            | "rrm_neighbor_report"
            | "rrm_beacon_report"
            | "multicast_to_unicast"
            | "dtim_period"
            | "uapsd"
            | "uapsd_advertisement_enabled"
            | "macfilter"
            | "maclist"
            | "gcmp256"
            | "sae_ext_key"
            | "sae_pwe"
    )
}

pub fn is_ft_option(opt: &str) -> bool {
    FT_OPTIONS.contains(&opt)
}

pub fn classify_ap_option(opt: &str) -> ApOptionClass {
    if is_allowed_ap_option(opt) {
        return ApOptionClass::Allowed;
    }
    if matches!(
        opt,
        "zmesh_managed"
            | "zmesh_synced"
            | "zmesh_role"
            | "zmesh_primary"
            | "zte_primary"
            | "zte_role"
            | "zte_ap_role"
    ) {
        return ApOptionClass::Metadata;
    }
    if is_ft_option(opt) {
        return ApOptionClass::Ft;
    }
    match opt {
        "ocv" => ApOptionClass::Incompatible("OCV 不适用于 MLD，开启 MLO 时将自动清理"),
        "wds" => ApOptionClass::Incompatible("热点启用了 WDS，开启 MLO 时将自动清理"),
        "multi_ap"
        | "multi_ap_backhaul_ssid"
        | "multi_ap_backhaul_key"
        | "multi_ap_profile"
        | "multi_ap_vlanid" => {
            ApOptionClass::Incompatible("热点启用了 Multi-AP/回程设置，开启 MLO 时将自动清理")
        }
        "vlan_file"
        | "vlan_bridge"
        | "vlan_tagged_interface"
        | "dynamic_vlan"
        | "vlan_naming"
        | "per_sta_vif" => {
            ApOptionClass::Incompatible("热点含 VLAN 或单站隔离策略，开启 MLO 时将自动清理")
        }
        _ => ApOptionClass::Incompatible(
            "热点含附加或自定义选项，开启 MLO 时将保留原快照并在关闭时完整恢复",
        ),
    }
}

pub fn is_supported_encryption(enc: &str) -> bool {
    matches!(
        enc,
        "sae"
            | "sae-compat"
            | "sae-mixed"
            | "sae+ccmp"
            | "sae-mixed+ccmp"
            | "psk3"
            | "psk3-mixed"
    )
}

pub fn is_wpa2_upgradeable_encryption(enc: &str) -> bool {
    matches!(
        enc,
        "psk2"
            | "psk2+ccmp"
            | "psk2+aes"
            | "psk2+tkip+ccmp"
            | "psk2+tkip+aes"
            | "psk-mixed"
            | "psk-mixed+ccmp"
            | "psk-mixed+aes"
            | "psk-mixed+tkip+ccmp"
            | "psk-mixed+tkip+aes"
    )
}

pub fn is_open_encryption(enc: &str) -> bool {
    matches!(enc.trim().to_ascii_lowercase().as_str(), "" | "none" | "open")
}

pub fn is_supported_htmode(ht: &str) -> bool {
    matches!(ht, "EHT20" | "EHT40" | "EHT80" | "EHT160" | "EHT320")
}

/// Upgrade a non-EHT (or missing) radio `htmode` to an equivalent-width EHT mode for Wi-Fi 7 MLO.
/// Returns `None` when the radio is already configured with a valid `EHT*` mode.
pub fn upgrade_htmode_to_eht(band: &str, raw_htmode: Option<&str>) -> Option<String> {
    let raw = raw_htmode.unwrap_or("").trim();
    if is_supported_htmode(raw) {
        return None;
    }
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let up = raw.to_ascii_uppercase();
    let base = up.trim_end_matches(['+', '-']);
    let target = if is_2g {
        if base.ends_with("20") && !base.ends_with("320") {
            "EHT20"
        } else {
            "EHT40"
        }
    } else if base.ends_with("320") || base.ends_with("160") || base.contains("80+80") || base.contains("80P80") {
        "EHT160"
    } else if base.ends_with("20") {
        "EHT20"
    } else if base.ends_with("40") {
        "EHT40"
    } else if base.ends_with("80") {
        "EHT80"
    } else {
        "EHT160"
    };
    Some(target.to_string())
}

pub fn normalize_uci_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "yes" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

pub fn is_uci_bool_enabled(v: Option<&str>) -> bool {
    !matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("0") | Some("off") | Some("no") | Some("false")
    )
}

pub fn is_valid_copyable_bool_val(v: &str) -> bool {
    normalize_uci_bool(v).is_some()
}

pub fn parse_dtim_period(v: &str) -> Option<u16> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match v.parse::<u16>() {
        Ok(n) if (1..=255).contains(&n) => Some(n),
        _ => None,
    }
}

pub fn has_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Returns true when a section name designates a secondary/special AP that must
/// never be picked as the primary MLO merge candidate.
pub fn is_excluded_primary_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("zmesh_ext") {
        return true;
    }
    lower
        .split(['_', '-'])
        .any(|seg| matches!(seg, "guest" | "iot" | "extra" | "ext" | "backhaul" | "bh"))
}

/// Resolve `"auto"` / `""` / `"0"` to safe non-DFS fixed channels for MT7993 single-wiphy MLO
/// and validate explicit channel/bandwidth/country legality.
pub fn resolve_and_validate_radio_channel(
    band: &str,
    htmode: &str,
    country: &str,
    raw_channel: &str,
) -> Result<String, String> {
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let is_5g = !is_2g && (bl == "5g" || bl.contains('5'));
    let ht_up = htmode.trim().to_ascii_uppercase();
    let is_160 = ht_up.ends_with("160");
    let is_20 = ht_up.ends_with("20");
    let cc = country.trim().to_ascii_uppercase();
    let t = raw_channel.trim();

    if t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0" {
        if is_2g {
            return Ok("6".to_string());
        }
        if is_160 {
            return Ok("36".to_string());
        }
        return Ok("149".to_string());
    }

    let ch = t
        .parse::<u32>()
        .map_err(|_| format!("无效无线信道 '{t}'（不支持非法或非数字信道）"))?;

    if is_2g {
        if !(1..=13).contains(&ch) {
            return Err(format!("2.4G 频段信道必须在 1–13 之间，收到 {ch}"));
        }
        if matches!(cc.as_str(), "US" | "TW") && ch > 11 {
            return Err(format!(
                "当前国家码 {cc} 不支持 2.4G 信道 {ch}，请改用 1–11 信道"
            ));
        }
        return Ok(ch.to_string());
    }

    if is_5g {
        const VALID_5G: &[u32] = &[
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
            140, 144, 149, 153, 157, 161, 165,
        ];
        if !VALID_5G.contains(&ch) {
            return Err(format!("5G 频段不支持信道 {ch}"));
        }
        if ch == 165 && !is_20 && !ht_up.is_empty() {
            return Err(
                "5G 信道 165 仅支持 20MHz 频宽，不能搭配 40/80/160MHz（请改用 36/44/149 等信道）"
                    .to_string(),
            );
        }
        if is_160 && (ch >= 149 || (132..=144).contains(&ch)) {
            return Err(format!(
                "5G 160MHz 频宽不支持信道 {ch}（无连续 160MHz 频谱），请改用 36–64 信道或降为 80MHz"
            ));
        }
        return Ok(ch.to_string());
    }

    Ok(ch.to_string())
}

/// Smart MLO channel resolver: preserves valid explicit channels, and automatically pins
/// `"auto"`/`""`/`"0"` or bandwidth/country-conflicting channels (e.g. 5G ch 149 + EHT160,
/// ch 165 + EHT80, out-of-range channel for country) to a legal non-DFS channel
/// (`2g` -> `"6"`, `5g 160M` -> `"36"`, `5g <=80M` -> `"149"`).
/// Returns `(resolved_channel, needs_pin)`.
pub fn resolve_safe_mlo_channel(
    band: &str,
    htmode: &str,
    country: &str,
    raw_channel: &str,
) -> (String, bool) {
    let t = raw_channel.trim();
    let is_auto = t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0";
    if let Ok(ch) = resolve_and_validate_radio_channel(band, htmode, country, raw_channel) {
        let needs_pin = is_auto || ch != t;
        return (ch, needs_pin);
    }
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let is_160 = htmode.trim().to_ascii_uppercase().ends_with("160");
    let fallback = if is_2g {
        "6"
    } else if is_160 {
        "36"
    } else {
        "149"
    };
    (fallback.to_string(), true)
}

/// Optional structured stdin options for `zte-wifi7 set-mlo 0|1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOptions {
    pub disable_80211r: bool,
    pub source_band: String,
    pub upgrade_wpa3: bool,
    pub keep_current_creds: bool,
    pub encryption: String,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            disable_80211r: false,
            source_band: String::new(),
            upgrade_wpa3: false,
            keep_current_creds: true,
            encryption: String::new(),
        }
    }
}

struct MiniJson<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> MiniJson<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            i: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.b.len()
            && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.b.get(self.i).copied()
    }

    fn consume_lit(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.b[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        if self.consume_lit(b"true") {
            Ok(true)
        } else if self.consume_lit(b"false") {
            Ok(false)
        } else {
            Err("选项字段类型应为布尔值".to_string())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.b.get(self.i) != Some(&b'"') {
            return Err("选项字段类型应为字符串".to_string());
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.b.get(self.i).ok_or("JSON 转义不完整")?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("JSON 转义字符无效".to_string()),
                    }
                }
                0x00..=0x1f => return Err("JSON 字符串含非法控制字符".to_string()),
                _ => {
                    let ch = std::str::from_utf8(&self.b[self.i - 1..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or("JSON UTF-8 无效")?;
                    out.push(ch);
                    self.i += ch.len_utf8() - 1;
                }
            }
        }
        Err("JSON 字符串未闭合".to_string())
    }
}

/// Strictly parse optional flat JSON stdin options for `zte-wifi7 set-mlo 0|1`.
/// Empty/whitespace stdin yields `ApplyOptions::default()` for full CLI compatibility.
pub fn parse_apply_options_json(input: &str) -> Result<ApplyOptions, String> {
    let mut opts = ApplyOptions::default();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(opts);
    }
    let mut p = MiniJson::new(trimmed);
    if p.peek() != Some(b'{') {
        return Err("切换选项必须是 JSON 对象".to_string());
    }
    p.i += 1;
    let mut first = true;
    loop {
        match p.peek() {
            Some(b'}') => {
                p.i += 1;
                break;
            }
            Some(b',') if !first => {
                p.i += 1;
            }
            Some(_) if first => {}
            _ => return Err("切换选项 JSON 格式无效".to_string()),
        }
        first = false;
        let key = p.parse_string()?;
        if p.peek() != Some(b':') {
            return Err("切换选项 JSON 缺少冒号".to_string());
        }
        p.i += 1;
        match key.as_str() {
            "disable_80211r" => opts.disable_80211r = p.parse_bool()?,
            "upgrade_wpa3" => opts.upgrade_wpa3 = p.parse_bool()?,
            "keep_current_creds" => opts.keep_current_creds = p.parse_bool()?,
            "source_band" => {
                let band = p.parse_string()?.trim().to_ascii_lowercase();
                if !matches!(band.as_str(), "" | "2g" | "5g") {
                    return Err("source_band 仅支持 \"2g\"、\"5g\" 或空字符串".to_string());
                }
                opts.source_band = band;
            }
            "encryption" => {
                let enc = p.parse_string()?.trim().to_ascii_lowercase();
                if !matches!(enc.as_str(), "" | "sae" | "sae-compat") {
                    return Err(
                        "encryption 仅支持 \"sae\"、\"sae-compat\" 或空字符串".to_string(),
                    );
                }
                opts.encryption = enc;
            }
            _ => return Err(format!("不支持的切换选项字段：{key}")),
        }
    }
    if p.peek().is_some() {
        return Err("切换选项 JSON 存在多余内容".to_string());
    }
    Ok(opts)
}

fn line_matches_global_header(line: &str) -> bool {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    if toks.len() != 3 || toks[0] != "config" {
        return false;
    }
    let name = toks[2].trim_matches(|c| c == '\'' || c == '"');
    name == "global"
}

fn line_option_key(line: &str) -> Option<&str> {
    let mut toks = line.split_ascii_whitespace();
    let kw = toks.next()?;
    if kw != "option" && kw != "list" {
        return None;
    }
    toks.next()
}

fn rewrite_uci_global_option(text: &str, key: &str, val: Option<&str>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len() + 32);
    let mut in_global = false;
    let mut found_global = false;
    let mut updated = false;
    let mut indent = "\t";

    for raw_line in text.split_inclusive('\n') {
        let trimmed = raw_line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with("config ") || trimmed.starts_with("config\t") {
            if in_global && !updated {
                if let Some(v) = val {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(&format!("{indent}option {key} {}\n", uci_quote(v)));
                }
                updated = true;
            }
            in_global = line_matches_global_header(trimmed);
            found_global |= in_global;
            out.push_str(raw_line);
            continue;
        }
        if in_global {
            if let Some(k) = line_option_key(trimmed) {
                let lead_len = raw_line.len() - trimmed.len();
                if lead_len > 0 {
                    indent = &raw_line[..lead_len];
                }
                if k == key {
                    if let Some(v) = val {
                        if !updated {
                            out.push_str(&format!("{indent}option {key} {}\n", uci_quote(v)));
                            updated = true;
                        }
                    }
                    continue;
                }
            }
        }
        out.push_str(raw_line);
    }

    if val.is_some() {
        if !found_global {
            return Err("配置文件缺少 global 节".to_string());
        }
        if in_global && !updated {
            if let Some(v) = val {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&format!("{indent}option {key} {}\n", uci_quote(v)));
            }
        }
    }
    Ok(out)
}

/// Update or insert `option <key> '<val>'` inside the `global` UCI section while preserving comments.
pub fn set_uci_global_option(text: &str, key: &str, val: &str) -> Result<String, String> {
    rewrite_uci_global_option(text, key, Some(val))
}

/// Remove any `option <key>` or `list <key>` entries inside the `global` UCI section while preserving comments.
pub fn delete_uci_global_option(text: &str, key: &str) -> String {
    rewrite_uci_global_option(text, key, None).unwrap_or_else(|_| text.to_string())
}

/// Replace ASCII control bytes (`0x00..=0x1f`, `0x7f`) with `'?'` (matching `LC_ALL=C [[:cntrl:]]`).
pub fn sanitize_ssid_for_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Format an expected SSID identically to hostapd's `wpa_ssid_txt()` (LC_ALL=C):
/// escape `"` and `\` with `\`, and bytes `> 126` as `\x%02x`.
pub fn escape_wpa_ssid_txt(expected: &str) -> String {
    let mut out = String::with_capacity(expected.len() + 8);
    for &b in expected.as_bytes() {
        if b == b'"' || b == b'\\' {
            out.push('\\');
            out.push(b as char);
        } else if b > 126 {
            use std::fmt::Write;
            let _ = write!(out, "\\x{:02x}", b);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn parse_freq_token(tok: &str) -> Option<u32> {
    let rest = tok.strip_prefix('(')?;
    let end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u32>().ok()
}

/// Parse `iw dev zte-mld0 info` to count distinct active MLD links across 2.4 GHz & 5 GHz.
/// A plain AP, two links with the same link ID, or two links on the same band return < 2.
pub fn parse_iw_mld_links(text: &str) -> u32 {
    let mut ap = false;
    let mut mld = false;
    let mut id: Option<String> = None;
    let mut low: HashSet<String> = HashSet::new();
    let mut high: HashSet<String> = HashSet::new();

    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "type" && toks.len() >= 2 {
            ap = toks[1] == "AP";
        }
        if toks[0] == "MLD" && toks.get(1) == Some(&"with") && toks.get(2) == Some(&"links:") {
            mld = true;
        }
        if toks[0] == "-" && toks.get(1) == Some(&"link") {
            id = if toks.get(2) == Some(&"ID")
                && toks
                    .get(3)
                    .map_or(false, |s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                Some(toks[3].to_string())
            } else {
                None
            };
            continue;
        }
        if mld && toks[0] == "channel" && toks.len() >= 3 {
            if let Some(ref link_id) = id {
                if let Some(f) = parse_freq_token(toks[2]) {
                    if (2400..2500).contains(&f) {
                        low.insert(link_id.clone());
                    }
                    if (4900..5925).contains(&f) {
                        high.insert(link_id.clone());
                    }
                }
            }
        }
    }

    if !ap || !mld {
        return 0;
    }
    let mut n = 0u32;
    for a in &low {
        n = n.max(1);
        for b in &high {
            if a != b {
                return 2;
            }
        }
    }
    if n == 0 && !high.is_empty() {
        n = 1;
    }
    n
}

/// Parse `iw dev` output to record non-MLD running AP `(ifname, band)` pairs (band = 2 or 5),
/// sorted and deduplicated (matching `sort -u`). Never retains MACs or SSIDs.
pub fn parse_existing_aps(text: &str, own_ifname: &str) -> Vec<(String, u8)> {
    let mut name = "";
    let mut ap = false;
    let mut set: BTreeSet<(String, u8)> = BTreeSet::new();

    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "Interface" && toks.len() >= 2 {
            name = toks[1];
            ap = false;
        }
        if toks[0] == "type" && toks.len() >= 2 {
            ap = toks[1] == "AP";
        }
        if toks[0] == "channel" && ap && !name.is_empty() && name != own_ifname && toks.len() >= 3 {
            if let Some(f) = parse_freq_token(toks[2]) {
                if (2400..2500).contains(&f) {
                    set.insert((name.to_string(), 2));
                }
                if (4900..5925).contains(&f) {
                    set.insert((name.to_string(), 5));
                }
            }
        }
    }

    set.into_iter().collect()
}

/// Verify `hostapd_cli -i <dev> status` matches expected band, ENABLED state, BSS, optional BSSID,
/// and exact `wpa_ssid_txt()`-escaped SSID.
pub fn check_hostapd_original_ap(
    status: &str,
    dev: &str,
    band: u8,
    expected_ssid: &str,
    expected_addr_lower: &str,
) -> bool {
    let mut enabled = false;
    let mut freq: u32 = 0;
    let mut fields: HashMap<&str, &str> = HashMap::new();
    let mut matched_idx: Option<&str> = None;

    for line in status.lines() {
        if line == "state=ENABLED" {
            enabled = true;
        } else if let Some(rest) = line.strip_prefix("freq=") {
            let end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if end > 0 {
                freq = rest[..end].parse::<u32>().unwrap_or(0);
            }
        } else if let Some((name, val)) = line.split_once('=') {
            if is_indexed_hostapd_field(name) {
                fields.insert(name, val);
                if let Some(idx) = name.strip_prefix("bss") {
                    if idx.starts_with('[') && val == dev {
                        matched_idx = Some(idx);
                    }
                }
            }
        }
    }

    let Some(idx) = matched_idx else {
        return false;
    };
    let freq_ok = (band == 2 && (2400..2500).contains(&freq))
        || (band == 5 && (4900..5925).contains(&freq));
    if !enabled || !freq_ok {
        return false;
    }

    if !expected_addr_lower.is_empty() {
        let bssid_key = format!("bssid{idx}");
        let actual_bssid = fields
            .get(bssid_key.as_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if actual_bssid != expected_addr_lower {
            return false;
        }
    }

    let expected_escaped = escape_wpa_ssid_txt(expected_ssid);
    if expected_escaped.is_empty() {
        return false;
    }
    let ssid_key = format!("ssid{idx}");
    fields.get(ssid_key.as_str()).copied() == Some(expected_escaped.as_str())
}

fn is_indexed_hostapd_field(name: &str) -> bool {
    let rest = if let Some(r) = name.strip_prefix("bssid[") {
        r
    } else if let Some(r) = name.strip_prefix("ssid[") {
        r
    } else if let Some(r) = name.strip_prefix("bss[") {
        r
    } else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(']') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a 17-character hex+colon seed MAC (`!= 00:00:00:00:00:00`) and lowercase it.
pub fn parse_valid_seed_mac(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.len() != 17 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':')
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "00:00:00:00:00:00" {
        return None;
    }
    Some(lower)
}

/// Extract all 17-character MAC-like tokens (normalizing `-` -> `:`, lowercased) into `used`.
pub fn extract_macs_into(text: &str, used: &mut HashSet<String>) {
    let mut norm = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '-' {
            norm.push(':');
        } else if ch.is_ascii_hexdigit() || ch == ':' {
            norm.push(ch.to_ascii_lowercase());
        } else {
            norm.push(' ');
        }
    }
    for tok in norm.split_ascii_whitespace() {
        if tok.len() == 17 {
            used.insert(tok.to_string());
        }
    }
}

/// Deterministically allocate 3 unused locally-administered MAC addresses
/// (`mld_addr`, `low_addr`, `high_addr`) from `sha256("<owner>:<seed>")`.
pub fn allocate_addresses_from_seed(
    owner: &str,
    seed: &str,
    used: &HashSet<String>,
) -> Option<[String; 3]> {
    let digest = sha256_hex(format!("{owner}:{seed}").as_bytes());
    if digest.len() != 64 {
        return None;
    }
    let prefix = format!(
        "02:{}:{}:{}:{}",
        &digest[0..2],
        &digest[2..4],
        &digest[4..6],
        &digest[6..8]
    );
    let mut chosen = Vec::with_capacity(3);
    for i in 0..=255u8 {
        let addr = format!("{prefix}:{i:02x}");
        if !used.contains(&addr) {
            chosen.push(addr);
            if chosen.len() == 3 {
                return Some([
                    chosen.remove(0),
                    chosen.remove(0),
                    chosen.remove(0),
                ]);
            }
        }
    }
    None
}

/// Format BusyBox/GNU `sha256sum`-compatible manifest (`<64-hex>  <name>\n`).
pub fn format_sha256_manifest(entries: &[(&str, &[u8])]) -> String {
    let mut out = String::with_capacity(entries.len() * 80);
    for (name, bytes) in entries {
        out.push_str(&sha256_hex(bytes));
        out.push_str("  ");
        out.push_str(name);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lowlat_ap_options_allowed_and_validated() {
        for opt in ["dtim_period", "uapsd", "uapsd_advertisement_enabled", "macfilter", "maclist"] {
            assert!(is_allowed_ap_option(opt), "{opt} must be allowed");
            assert!(COPYABLE_OPTIONS.contains(&opt), "{opt} must be copyable");
        }
        assert!(!COPYABLE_OPTIONS.contains(&"ocv"));
        assert!(!is_allowed_ap_option("vlan_file"));
        assert_eq!(classify_ap_option("zmesh_managed"), ApOptionClass::Metadata);
        assert_eq!(classify_ap_option("mobility_domain"), ApOptionClass::Ft);
        assert!(matches!(classify_ap_option("ocv"), ApOptionClass::Incompatible(m) if m.contains("OCV")));
        assert!(matches!(classify_ap_option("wds"), ApOptionClass::Incompatible(m) if m.contains("WDS")));
        assert!(matches!(classify_ap_option("multi_ap"), ApOptionClass::Incompatible(m) if m.contains("Multi-AP")));
        assert_eq!(classify_ap_option("macfilter"), ApOptionClass::Allowed);
        assert_eq!(classify_ap_option("maclist"), ApOptionClass::Allowed);
        assert!(matches!(classify_ap_option("vlan_file"), ApOptionClass::Incompatible(m) if m.contains("VLAN")));

        assert_eq!(parse_dtim_period("1"), Some(1));
        assert_eq!(parse_dtim_period("2"), Some(2));
        assert_eq!(parse_dtim_period("255"), Some(255));
        for bad in ["", "0", "256", "99999", "-1", "+1", "1 2", "abc"] {
            assert_eq!(parse_dtim_period(bad), None, "expected invalid: {bad}");
        }

        assert_eq!(normalize_uci_bool("1"), Some(true));
        assert_eq!(normalize_uci_bool("TRUE"), Some(true));
        assert_eq!(normalize_uci_bool("on"), Some(true));
        assert_eq!(normalize_uci_bool("yes"), Some(true));
        assert_eq!(normalize_uci_bool("0"), Some(false));
        assert_eq!(normalize_uci_bool("False"), Some(false));
        assert_eq!(normalize_uci_bool("off"), Some(false));
        assert_eq!(normalize_uci_bool("no"), Some(false));
        assert_eq!(normalize_uci_bool("2"), None);
        assert!(is_valid_copyable_bool_val("0"));
        assert!(!is_valid_copyable_bool_val("invalid"));
    }

    #[test]
    fn test_apply_options_json_and_channel_validator() {
        let def = parse_apply_options_json("").unwrap();
        assert!(!def.disable_80211r);
        assert!(!def.upgrade_wpa3);
        assert!(def.keep_current_creds);
        assert_eq!(def.source_band, "");

        let parsed = parse_apply_options_json(
            r#"{"disable_80211r":true,"source_band":"5g","upgrade_wpa3":true,"keep_current_creds":false}"#,
        )
        .unwrap();
        assert!(parsed.disable_80211r);
        assert_eq!(parsed.source_band, "5g");
        assert!(parsed.upgrade_wpa3);
        assert!(!parsed.keep_current_creds);

        assert!(parse_apply_options_json(r#"{"source_band":"6g"}"#).is_err());
        assert!(parse_apply_options_json(r#"{"disable_80211r":"yes"}"#).is_err());
        assert!(parse_apply_options_json(r#"{"unknown":true}"#).is_err());
        assert!(parse_apply_options_json("[]").is_err());
        assert!(parse_apply_options_json("{bad").is_err());

        assert_eq!(resolve_and_validate_radio_channel("2g", "EHT40", "CN", "auto").unwrap(), "6");
        assert_eq!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "0").unwrap(), "36");
        assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "").unwrap(), "149");
        assert!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "149").is_err());
        assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "165").is_err());
        assert!(resolve_and_validate_radio_channel("2g", "EHT20", "US", "13").is_err());

        // Smart safe MLO channel resolver auto-pins conflicting/auto channels instead of erroring.
        assert_eq!(resolve_safe_mlo_channel("2g", "EHT40", "CN", "auto"), ("6".to_string(), true));
        assert_eq!(resolve_safe_mlo_channel("2g", "EHT20", "CN", "1"), ("1".to_string(), false));
        assert_eq!(resolve_safe_mlo_channel("2g", "EHT20", "US", "13"), ("6".to_string(), true));
        assert_eq!(resolve_safe_mlo_channel("5g", "EHT160", "CN", "149"), ("36".to_string(), true));
        assert_eq!(resolve_safe_mlo_channel("5g", "EHT80", "CN", "165"), ("149".to_string(), true));
        assert_eq!(resolve_safe_mlo_channel("5g", "EHT160", "CN", "36"), ("36".to_string(), false));
        assert_eq!(resolve_safe_mlo_channel("5g", "EHT80", "CN", "bad"), ("149".to_string(), true));

        // Smart htmode auto-upgrade helper.
        assert_eq!(upgrade_htmode_to_eht("2g", Some("EHT20")), None);
        assert_eq!(upgrade_htmode_to_eht("2g", Some("HT20")), Some("EHT20".to_string()));
        assert_eq!(upgrade_htmode_to_eht("2g", Some("HE40")), Some("EHT40".to_string()));
        assert_eq!(upgrade_htmode_to_eht("2g", Some("HT40+")), Some("EHT40".to_string()));
        assert_eq!(upgrade_htmode_to_eht("2g", None), Some("EHT40".to_string()));
        assert_eq!(upgrade_htmode_to_eht("5g", Some("EHT160")), None);
        assert_eq!(upgrade_htmode_to_eht("5g", Some("VHT20")), Some("EHT20".to_string()));
        assert_eq!(upgrade_htmode_to_eht("5g", Some("HE40")), Some("EHT40".to_string()));
        assert_eq!(upgrade_htmode_to_eht("5g", Some("VHT80")), Some("EHT80".to_string()));
        assert_eq!(upgrade_htmode_to_eht("5g", Some("HE160")), Some("EHT160".to_string()));
        assert_eq!(upgrade_htmode_to_eht("5g", None), Some("EHT160".to_string()));
    }

    #[test]
    fn test_global_uci_line_helpers_preserve_comments() {
        let raw = "# keep comment\nconfig zmesh 'global'\n\toption enabled '1'\n\toption roam_11r 'auto'\n\nconfig node 'n1'\n\toption roam_11r '1'\n";
        let s1 = set_uci_global_option(raw, "roam_11r", "0").unwrap();
        assert!(s1.contains("# keep comment\n"));
        assert!(s1.contains("\toption roam_11r '0'\n"));
        assert!(s1.contains("config node 'n1'\n\toption roam_11r '1'\n"));
        let s2 = set_uci_global_option(&s1, "mlo_enable", "1").unwrap();
        assert!(s2.contains("\toption mlo_enable '1'\n"));
        let s3 = delete_uci_global_option(&s2, "roam_11r");
        assert!(!s3.contains("global'\n\toption enabled '1'\n\toption roam_11r"));
        assert!(s3.contains("config node 'n1'\n\toption roam_11r '1'\n"));
    }
}
