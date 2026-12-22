// SPDX-License-Identifier: GPL-2.0-only
//! Lightweight zero-dependency JSON scanning and extraction primitives.

use std::collections::BTreeMap;

use crate::http::{extract_json_bool, extract_json_string, extract_json_u64};

/// Extract a balanced raw RFC-8259 JSON value slice for a top-level (`depth == 1`) `"key": <val>`.
///
/// Preserves surrounding delimiters (`""`, `{}`, `[]`) and skips escaped quotes and nested objects/arrays.
pub(crate) fn extract_json_value_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                if json[i..].starts_with(&needle) {
                    let mut j = i + needle.len();
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        return slice_balanced_json_value(json, j);
                    }
                }
                in_str = true;
                i += 1;
            }
            b'"' => {
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn slice_balanced_json_value(json: &str, start: usize) -> Option<&str> {
    let bytes = json.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    match bytes[start] {
        b'"' => {
            let mut i = start + 1;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    return Some(&json[start..=i]);
                }
                i += 1;
            }
            None
        }
        b'{' | b'[' => {
            let close = if bytes[start] == b'{' { b'}' } else { b']' };
            let mut i = start;
            let mut d = 0usize;
            let mut in_str = false;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => d += 1,
                        b'}' | b']' => {
                            d = d.saturating_sub(1);
                            if d == 0 {
                                return (b == close).then_some(&json[start..=i]);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            (i > start).then_some(&json[start..i])
        }
    }
}

fn find_delimited_body<'a>(obj: &'a str, key: &str, open: char, close: char) -> Option<&'a str> {
    extract_json_value_raw(obj, key)?
        .strip_prefix(open)?
        .strip_suffix(close)
}

/// Extract a top-level balanced JSON object slice **including** outer `{` and `}`.
///
/// Matches legacy `mwan_isp::find_json_object_body` / `zmesh::extract_json_object_raw` semantics.
/// Use [`find_json_object_body`] when the caller expects inner content without braces.
pub(crate) fn find_json_object_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    extract_json_value_raw(json, key).filter(|v| v.starts_with('{') && v.ends_with('}'))
}

/// Extract the inner slice inside `[ ... ]` (**excluding** outer brackets) for a top-level array key.
pub(crate) fn find_json_array_body<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    find_delimited_body(obj, key, '[', ']')
}

/// Extract the inner slice inside `{ ... }` (**excluding** outer braces) for a top-level object key.
///
/// Matches `domains_net::find_json_object_body` semantics. Use [`find_json_object_raw`] when the
/// caller expects outer `{` and `}`.
pub(crate) fn find_json_object_body<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    find_delimited_body(obj, key, '{', '}')
}

/// Split top-level `{ ... }` object slices inside a JSON array body (without outer brackets).
pub(crate) fn split_json_array_objects(arr_body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = arr_body.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(st) = obj_start.take() {
                        out.push(&arr_body[st..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Split top-level `"key": { ... }` pairs inside an object body slice (without outer braces).
///
/// Non-object values (arrays, strings, numbers, booleans, `null`) are skipped cleanly.
pub(crate) fn split_json_object_entries(obj_body: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let bytes = obj_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        let key_start = i + 1;
        let Some(key_raw) = slice_balanced_json_value(obj_body, i) else {
            break;
        };
        let key_end = i + key_raw.len() - 1;
        let key = obj_body[key_start..key_end].to_string();
        i += key_raw.len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some(val) = slice_balanced_json_value(obj_body, i) else {
            break;
        };
        if bytes[i] == b'{' {
            out.push((key, val));
        }
        i += val.len();
    }
    out
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return None,
        };
        val = (val << 4) | digit;
    }
    Some(val)
}

/// Parse a JSON string literal (skipping leading ASCII whitespace), advancing `pos` past closing `"`.
fn parse_json_quoted_str(raw: &str, pos: &mut usize) -> Option<String> {
    let bytes = raw.as_bytes();
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'\\' {
            *pos += 1;
            if *pos >= bytes.len() {
                return None;
            }
            let esc = bytes[*pos];
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if let Some(code) = parse_hex4(&bytes[*pos..]) {
                        *pos += 4;
                        if (0xD800..=0xDBFF).contains(&code)
                            && bytes.get(*pos) == Some(&b'\\')
                            && bytes.get(*pos + 1) == Some(&b'u')
                        {
                            if let Some(low) = parse_hex4(&bytes[*pos + 2..]) {
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    *pos += 6;
                                    let cp = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                    }
                                    continue;
                                }
                            }
                        }
                        if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    } else {
                        out.push('u');
                    }
                }
                other if other < 0x80 => out.push(other as char),
                _ => {
                    // Malformed escape directly before a multi-byte UTF-8 sequence.
                    let ch = raw[*pos - 1..].chars().next()?;
                    out.push(ch);
                    *pos += ch.len_utf8() - 1;
                }
            }
        } else if b == b'"' {
            *pos += 1;
            return Some(out);
        } else {
            let start = *pos;
            while *pos < bytes.len() && bytes[*pos] != b'"' && bytes[*pos] != b'\\' {
                *pos += 1;
            }
            out.push_str(&raw[start..*pos]);
        }
    }
    None
}

/// Parse a flat JSON `{ "k": "v", ... }` object into a `BTreeMap`, normalizing keys with `norm_key`.
///
/// Entries with empty raw or normalized keys are skipped. Insertion follows source order so later
/// entries whose normalized key collides overwrite earlier ones.
pub(crate) fn parse_json_str_map_with<F>(raw: &str, mut norm_key: F) -> BTreeMap<String, String>
where
    F: FnMut(&str) -> String,
{
    let mut out = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return out;
    }
    i += 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        let Some(k) = parse_json_quoted_str(raw, &mut i) else {
            break;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        let Some(v) = parse_json_quoted_str(raw, &mut i) else {
            break;
        };
        if !k.is_empty() {
            let nk = norm_key(&k);
            if !nk.is_empty() {
                out.insert(nk, v);
            }
        }
    }
    out
}

/// Parse a flat JSON `{ "k": "v", ... }` object with ASCII-lowercased keys.
pub(crate) fn parse_json_str_map(raw: &str) -> BTreeMap<String, String> {
    parse_json_str_map_with(raw, |k| k.to_ascii_lowercase())
}

/// Extract a `u64` from either a JSON number or a quoted numeric string (whitespace trimmed).
pub(crate) fn extract_json_u64_flex(json: &str, key: &str) -> Option<u64> {
    extract_json_u64(json, key)
        .or_else(|| extract_json_string(json, key).and_then(|s| s.trim().parse::<u64>().ok()))
}

/// Extract a signed `i64` from a top-level JSON integer or quoted integer string (whitespace trimmed).
pub(crate) fn extract_json_i64_flex(json: &str, key: &str) -> Option<i64> {
    let raw = extract_json_value_raw(json, key)?;
    if raw.starts_with('"') {
        let mut pos = 0usize;
        return parse_json_quoted_str(raw, &mut pos)?
            .trim()
            .parse::<i64>()
            .ok();
    }
    raw.parse::<i64>().ok()
}

/// Extract a `bool` from a JSON boolean, integer (`!= 0`), or string (`1/true/yes/on`, `0/false/no/off`).
pub(crate) fn extract_json_bool_flex(json: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(json, key) {
        return Some(b);
    }
    if let Some(n) = extract_json_u64(json, key) {
        return Some(n != 0);
    }
    extract_json_string(json, key).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    })
}

/// Extract a flexible scalar value as a UCI-oriented string.
///
/// NOTE: Unlike `zmesh::rpc::extract_json_str_flex` (which maps booleans to `"true"`/`"false"`),
/// this maps JSON booleans to `"1"` / `"0"` for OpenWrt UCI compatibility (e.g. `ipv6`).
pub(crate) fn extract_json_str_flex_uci(json: &str, key: &str) -> Option<String> {
    extract_json_string(json, key)
        .or_else(|| extract_json_u64(json, key).map(|v| v.to_string()))
        .or_else(|| extract_json_i64_flex(json, key).map(|v| v.to_string()))
        .or_else(|| extract_json_bool(json, key).map(|b| if b { "1" } else { "0" }.to_string()))
}

/// Returns `true` when a top-level JSON key is explicitly set to `null` or whitespace-only `""`.
pub(crate) fn json_key_is_explicit_clear(json: &str, key: &str) -> bool {
    let Some(raw) = extract_json_value_raw(json, key) else {
        return false;
    };
    if raw == "null" {
        return true;
    }
    if raw.starts_with('"') {
        let mut pos = 0usize;
        return parse_json_quoted_str(raw, &mut pos)
            .map(|s| s.trim().is_empty())
            .unwrap_or(false);
    }
    false
}

/// Extract a top-level JSON array of strings (or comma/whitespace-separated string).
///
/// Non-string elements inside an array (numbers, booleans, `null`, nested objects/arrays) are
/// skipped cleanly.
///
/// NOTE: Returns `Some(vec![])` for explicit clear inputs (`"key": null` and `"key": ""` /
/// whitespace-only), matching `domains_net/shared.rs` semantics. Callers that must treat `null`
/// as "keep existing value" (e.g. `domains_ops` dnsmasq `servers`) should guard with
/// [`extract_json_value_raw`] before calling this helper.
pub(crate) fn extract_json_string_array(json: &str, key: &str) -> Option<Vec<String>> {
    let raw = extract_json_value_raw(json, key)?;
    if let Some(body) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let bytes = body.as_bytes();
        let mut items = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'"' {
                let Some(s) = parse_json_quoted_str(body, &mut i) else {
                    break;
                };
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    items.push(trimmed.to_string());
                }
            } else {
                let Some(skipped) = slice_balanced_json_value(body, i) else {
                    break;
                };
                i += skipped.len();
            }
        }
        return Some(items);
    }
    if raw.starts_with('"') {
        let mut pos = 0usize;
        let s = parse_json_quoted_str(raw, &mut pos)?;
        return Some(
            s.split(|c: char| c.is_ascii_whitespace() || c == ',')
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .map(|t| t.to_string())
                .collect(),
        );
    }
    if raw == "null" {
        return Some(Vec::new());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_raw_and_object_array_delimiters() {
        let json = r#"{
            "note": "含\"nested\": {\"k\": 1} 的备注",
            "nested": {"obj": {"x": 9}, "arr": [1, 2]},
            "obj": {"a": 1, "b": "中文"},
            "arr": [{"id": 1}, {"id": 2}],
            "num": 42,
            "flag": true
        }"#;
        assert_eq!(extract_json_value_raw(json, "k"), None);
        assert_eq!(extract_json_value_raw(json, "x"), None);
        assert_eq!(extract_json_value_raw(json, "num"), Some("42"));
        assert_eq!(extract_json_value_raw(json, "flag"), Some("true"));
        assert_eq!(
            find_json_object_raw(json, "obj"),
            Some(r#"{"a": 1, "b": "中文"}"#)
        );
        assert_eq!(
            find_json_object_body(json, "obj"),
            Some(r#""a": 1, "b": "中文""#)
        );
        assert_eq!(
            find_json_array_body(json, "arr"),
            Some(r#"{"id": 1}, {"id": 2}"#)
        );
        assert_eq!(extract_json_value_raw(r#"{"bad": [1, 2}"#, "bad"), None);
    }

    #[test]
    fn split_objects_and_entries_skip_non_objects() {
        let objs = split_json_array_objects(r#"}{"a": "x}y"}, {"b": {"c": 1}}"#);
        assert_eq!(objs, vec![r#"{"a": "x}y"}"#, r#"{"b": {"c": 1}}"#]);

        let entries = split_json_object_entries(
            r#""skip_num": 1, "skip_arr": [1, "a,b", {"z": 2}], "skip_str": "x,y", "ok": {"v": 3}, "last": {"w": 4},"#,
        );
        assert_eq!(
            entries,
            vec![
                ("ok".to_string(), r#"{"v": 3}"#),
                ("last".to_string(), r#"{"w": 4}"#),
            ]
        );
    }

    #[test]
    fn parse_str_map_normalization_and_unicode_escapes() {
        let raw = r#"{"AA:BB": "first", "aa:bb": "second", "": "skip", "Note": "\u4e2d\u6587\n\uD83D\uDE00\"ok\""}"#;
        let m = parse_json_str_map(raw);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("aa:bb").map(String::as_str), Some("second"));
        assert_eq!(m.get("note").map(String::as_str), Some("中文\n😀\"ok\""));

        let custom = parse_json_str_map_with(r#"{"AA-BB": "1", "aa:bb": "2"}"#, |k| {
            k.replace('-', ":").to_ascii_lowercase()
        });
        assert_eq!(custom.len(), 1);
        assert_eq!(custom.get("aa:bb").map(String::as_str), Some("2"));
    }

    #[test]
    fn flex_scalars_clear_and_string_array() {
        let json = r#"{"u": " 42 ", "i": -72, "iq": " -15 ", "f": -72.5, "b": true, "bf": "OFF", "clr": " \u0020 ", "n": null, "nested": {"i": 99}}"#;
        assert_eq!(extract_json_u64_flex(json, "u"), Some(42));
        assert_eq!(extract_json_i64_flex(json, "i"), Some(-72));
        assert_eq!(extract_json_i64_flex(json, "iq"), Some(-15));
        assert_eq!(extract_json_i64_flex(json, "f"), None);
        assert_eq!(extract_json_bool_flex(json, "b"), Some(true));
        assert_eq!(extract_json_bool_flex(json, "bf"), Some(false));
        assert_eq!(extract_json_str_flex_uci(json, "b"), Some("1".to_string()));
        assert_eq!(
            extract_json_str_flex_uci(r#"{"b": false}"#, "b"),
            Some("0".to_string())
        );
        assert!(json_key_is_explicit_clear(json, "clr"));
        assert!(json_key_is_explicit_clear(json, "n"));
        assert!(!json_key_is_explicit_clear(json, "u"));
        assert!(!json_key_is_explicit_clear(
            r#"{"nested": {"n": null}}"#,
            "n"
        ));

        assert_eq!(
            extract_json_string_array(
                r#"{"s": ["223.5.5.5", 123, {"leak": "no"}, ["nested"], "中文", "1.1.1.1"]}"#,
                "s",
            ),
            Some(vec![
                "223.5.5.5".to_string(),
                "中文".to_string(),
                "1.1.1.1".to_string(),
            ])
        );
        assert_eq!(
            extract_json_string_array(r#"{"s": "223.5.5.5, 1.1.1.1\t8.8.8.8"}"#, "s"),
            Some(vec![
                "223.5.5.5".to_string(),
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string(),
            ])
        );
        assert_eq!(
            extract_json_string_array(r#"{"s": null}"#, "s"),
            Some(vec![])
        );
        assert_eq!(
            extract_json_string_array(r#"{"s": "  "}"#, "s"),
            Some(vec![])
        );
        assert_eq!(extract_json_string_array(r#"{"s": 123}"#, "s"), None);
    }
}
