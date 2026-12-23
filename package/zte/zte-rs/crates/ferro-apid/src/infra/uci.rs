// SPDX-License-Identifier: GPL-2.0-only
//! Shared OpenWrt UCI parsing, formatting, and lossless document primitives.
//!
//! Two intentionally distinct models live here:
//! - Lightweight read-only [`UciSection`] (`parse_uci_str` / `parse_uci_file` /
//!   `canonical_uci_ref`), preserving `crate::domains_net::*` compatibility.
//! - Lossless round-trip AST [`UciDoc`] / [`UciDocSection`] / [`UciEntry`]
//!   (superset of `app_store/shared.rs` and `wireguard.rs`), preserving comments,
//!   indentation, blank lines, and raw formatting for safe write-back.
//!
//! Note: `wan_mode::UciDocument` is intentionally NOT merged into [`UciDoc`]
//! because its strict parser (`parse_strict`), `delete_option` (removes both
//! `Option` and `List`), and whitespace-only `get_list` enforce stricter
//! `/etc/config/network` safety invariants.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// Shared low-level helpers
// ---------------------------------------------------------------------------

/// Return whether an optional UCI value represents an enabled boolean literal.
pub(crate) fn is_uci_truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true" | "yes" | "on"))
}

/// Format a UCI value using single-quote shell/UCI escaping.
pub(crate) fn format_uci_value(val: &str) -> String {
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

fn is_valid_uci_section(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

// ---------------------------------------------------------------------------
// 1. Lightweight read-only UCI model (`domains_net::UciSection` compatible)
// ---------------------------------------------------------------------------

/// Parsed OpenWrt UCI section (`config <stype> ['name']`).
#[derive(Clone, Debug, Default)]
pub struct UciSection {
    pub stype: String,
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    pub fn opt(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(|s| s.as_str())
    }

    pub fn opt_bool(&self, key: &str, default: bool) -> bool {
        match self.opt(key) {
            Some("1" | "true" | "yes" | "on") => true,
            Some("0" | "false" | "no" | "off") => false,
            _ => default,
        }
    }
}

fn split_uci_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'#' {
            break;
        }
        let mut tok = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b' ' | b'\t' | b'#' => break,
                b'\'' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'\'' {
                        let ch = line[i..].chars().next().unwrap();
                        tok.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                        }
                        let ch = line[i..].chars().next().unwrap();
                        tok.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b'\\' if i + 1 < bytes.len() => {
                    i += 1;
                    let ch = line[i..].chars().next().unwrap();
                    tok.push(ch);
                    i += ch.len_utf8();
                }
                _ => {
                    let ch = line[i..].chars().next().unwrap();
                    tok.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        out.push(tok);
    }
    out
}

/// Parse an OpenWrt `/etc/config/*` UCI string cleanly with zero external dependencies.
pub fn parse_uci_str(raw: &str) -> Vec<UciSection> {
    let mut sections: Vec<UciSection> = Vec::new();
    let mut anon_idx: usize = 0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let toks = split_uci_tokens(trimmed);
        if toks.len() < 2 {
            continue;
        }
        match toks[0].as_str() {
            "config" => {
                let stype = toks[1].clone();
                let name = if toks.len() >= 3 && !toks[2].is_empty() {
                    toks[2].clone()
                } else {
                    anon_idx += 1;
                    format!("@{stype}[{anon_idx}]")
                };
                sections.push(UciSection {
                    stype,
                    name,
                    options: BTreeMap::new(),
                    lists: BTreeMap::new(),
                });
            }
            "option" if toks.len() >= 3 => {
                if let Some(sec) = sections.last_mut() {
                    sec.options.insert(toks[1].clone(), toks[2].clone());
                }
            }
            "list" if toks.len() >= 3 => {
                if let Some(sec) = sections.last_mut() {
                    sec.lists
                        .entry(toks[1].clone())
                        .or_default()
                        .push(toks[2].clone());
                }
            }
            _ => {}
        }
    }
    sections
}

/// Parse an OpenWrt `/etc/config/*` UCI file cleanly with zero external dependencies.
/// Returns an empty `Vec` if the file cannot be read.
pub fn parse_uci_file(path: &Path) -> Vec<UciSection> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_uci_str(&raw)
}

/// Resolve the real OpenWrt UCI section reference (named identifier or 0-based `@stype[idx]`).
pub fn canonical_uci_ref(sections: &[UciSection], target_idx: usize) -> String {
    let sec = &sections[target_idx];
    if !sec.name.starts_with('@') && is_valid_uci_section(&sec.name) {
        return sec.name.clone();
    }
    let type_idx = sections[..target_idx]
        .iter()
        .filter(|s| s.stype == sec.stype)
        .count();
    format!("@{}[{type_idx}]", sec.stype)
}

// ---------------------------------------------------------------------------
// 2. Lossless round-trip UCI AST (`app_store/shared.rs` + `wireguard.rs`)
// ---------------------------------------------------------------------------

/// A single preserved line inside a [`UciDocSection`].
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

/// A lossless UCI section preserving its original header and entry lines.
#[derive(Clone, Debug)]
pub(crate) struct UciDocSection {
    header_raw: String,
    pub(crate) stype: String,
    pub(crate) name: Option<String>,
    pub(crate) entries: Vec<UciEntry>,
}

/// A lossless UCI document preserving preamble lines, section headers,
/// comments, indentation, and untouched option/list formatting.
#[derive(Clone, Debug, Default)]
pub(crate) struct UciDoc {
    preamble: Vec<String>,
    pub(crate) sections: Vec<UciDocSection>,
}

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

impl UciDocSection {
    /// Construct a new named section (`config <stype> '<name>'`).
    pub(crate) fn new_named(stype: &str, name: &str) -> Self {
        Self {
            header_raw: format!("config {stype} {}", format_uci_value(name)),
            stype: stype.to_string(),
            name: Some(name.to_string()),
            entries: Vec::new(),
        }
    }

    /// Construct a new anonymous section (`config <stype>`).
    pub(crate) fn new_unnamed(stype: &str) -> Self {
        Self {
            header_raw: format!("config {stype}"),
            stype: stype.to_string(),
            name: None,
            entries: Vec::new(),
        }
    }

    /// Return the value of the last `option <key>` entry in this section.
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

    /// Collect `list <key>` entries, splitting any `option <key>` fallback on
    /// commas or ASCII whitespace (matches `app_store` and `wireguard`).
    pub(crate) fn get_list(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in &self.entries {
            match e {
                UciEntry::List { key: k, val, .. } if k == key => out.push(val.clone()),
                UciEntry::Option { key: k, val, .. } if k == key => {
                    for tok in val.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        let t = tok.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Update the first matching `option <key>` in place (clearing its `raw`
    /// line), or insert a new option before trailing blank lines.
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

    /// Delete all `UciEntry::Option` entries matching `key`.
    /// Intentionally leaves `UciEntry::List` entries untouched.
    pub(crate) fn delete_option(&mut self, key: &str) {
        self.entries
            .retain(|e| !matches!(e, UciEntry::Option { key: k, .. } if k == key));
    }

    /// Replace all `option`/`list` entries matching `key` with `values` at the
    /// position of the first removed entry (or before trailing blank lines).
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

impl UciDoc {
    /// Parse a UCI config text losslessly (tolerating incomplete quotes/escapes).
    pub(crate) fn parse(text: &str) -> Self {
        let mut doc = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("config ")
                .or_else(|| trimmed.strip_prefix("config\t"))
            {
                if let Some((stype, after)) = parse_uci_token(rest) {
                    let name = parse_uci_token(after).map(|(n, _)| n);
                    doc.sections.push(UciDocSection {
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

    /// Render the document back to UCI text, preserving untouched lines verbatim.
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
                    UciEntry::Option { raw: Some(r), .. }
                    | UciEntry::List { raw: Some(r), .. }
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

    /// Return the first section matching `stype`.
    pub(crate) fn first_by_type(&self, stype: &str) -> Option<&UciDocSection> {
        self.sections.iter().find(|s| s.stype == stype)
    }

    /// Return the first section matching `stype`, creating a named section if absent.
    pub(crate) fn ensure_by_type_mut(
        &mut self,
        stype: &str,
        default_name: &str,
    ) -> &mut UciDocSection {
        if let Some(idx) = self.sections.iter().position(|s| s.stype == stype) {
            return &mut self.sections[idx];
        }
        self.sections
            .push(UciDocSection::new_named(stype, default_name));
        self.sections.last_mut().unwrap()
    }

    /// Return the first section matching both `stype` and exact `name`.
    pub(crate) fn find_named(&self, stype: &str, name: &str) -> Option<&UciDocSection> {
        self.sections
            .iter()
            .find(|s| s.stype == stype && s.name.as_deref() == Some(name))
    }

    /// Return a mutable reference to the first section matching `stype` and exact `name`.
    pub(crate) fn find_named_mut(&mut self, stype: &str, name: &str) -> Option<&mut UciDocSection> {
        self.sections
            .iter_mut()
            .find(|s| s.stype == stype && s.name.as_deref() == Some(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truthy_and_format_value_match_contract() {
        for v in ["1", "true", "yes", "on"] {
            assert!(is_uci_truthy(Some(v)));
        }
        for v in ["0", "false", "no", "off", "", "TRUE"] {
            assert!(!is_uci_truthy(Some(v)));
        }
        assert!(!is_uci_truthy(None));
        assert_eq!(format_uci_value("hello"), "'hello'");
        assert_eq!(format_uci_value("it's ok"), "'it'\\''s ok'");
    }

    #[test]
    fn readonly_parse_and_canonical_ref() {
        let raw = "\
# leading comment
config interface 'lan'
\toption proto 'static'
\toption enabled '1'
\tlist dns '1.1.1.1'
\tlist dns '8.8.8.8'

config wifi-iface
\toption mode 'ap'

config wifi-iface 'bad-name'
\toption mode 'sta'

config wifi-iface
\toption mode 'mesh'
";
        let secs = parse_uci_str(raw);
        assert_eq!(secs.len(), 4);
        assert_eq!(secs[0].name, "lan");
        assert_eq!(secs[0].opt("proto"), Some("static"));
        assert!(secs[0].opt_bool("enabled", false));
        assert!(secs[0].opt_bool("missing", true));
        assert_eq!(secs[0].lists.get("dns").unwrap(), &["1.1.1.1", "8.8.8.8"]);
        assert_eq!(secs[1].name, "@wifi-iface[1]");
        assert_eq!(canonical_uci_ref(&secs, 0), "lan");
        assert_eq!(canonical_uci_ref(&secs, 1), "@wifi-iface[0]");
        assert_eq!(canonical_uci_ref(&secs, 2), "@wifi-iface[1]");
        assert_eq!(canonical_uci_ref(&secs, 3), "@wifi-iface[2]");
    }

    #[test]
    fn readonly_parse_unescapes_adjacent_posix_single_quotes() {
        let raw = "\
config wifi-iface 'ap0'
\toption ssid 'Hero'\\''s WiFi'
\toption key \\''leading-quote'
\toption empty_lead ''\\''only'
\toption multi 'a'\\''b'\\''c'
\toption hash 'keep#literal' # trailing comment
";
        let secs = parse_uci_str(raw);
        assert_eq!(secs.len(), 1);
        assert_eq!(secs[0].opt("ssid"), Some("Hero's WiFi"));
        assert_eq!(secs[0].opt("key"), Some("'leading-quote"));
        assert_eq!(secs[0].opt("empty_lead"), Some("'only"));
        assert_eq!(secs[0].opt("multi"), Some("a'b'c"));
        assert_eq!(secs[0].opt("hash"), Some("keep#literal"));
        assert_eq!(
            parse_uci_str(&format!(
                "config demo 'd'\n\toption k {}\n",
                format_uci_value("'Hero's")
            ))[0]
                .opt("k"),
            Some("'Hero's")
        );
    }

    #[test]
    fn uci_doc_preserves_comments_quotes_and_list_semantics() {
        let raw = "\
# file header
config demo 'main'
  # keep indent and double quotes
  option keep \"raw value\"
  option quote 'it'\\''s'
  option dns '1.1.1.1, 8.8.8.8'
  list tag 'alpha'

";
        let mut doc = UciDoc::parse(raw);
        assert_eq!(doc.render(), raw);

        let sec = doc.find_named_mut("demo", "main").unwrap();
        assert_eq!(sec.get_option("quote"), Some("it's"));
        assert_eq!(sec.get_list("dns"), vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(sec.get_list("tag"), vec!["alpha"]);

        // delete_option must remove Option only, leaving List untouched.
        sec.delete_option("tag");
        assert_eq!(sec.get_list("tag"), vec!["alpha"]);

        sec.set_option("extra", "a'b");
        sec.set_list("dns", &["9.9.9.9".to_string(), "223.5.5.5".to_string()]);
        let rendered = doc.render();
        assert!(rendered.contains("  # keep indent and double quotes\n"));
        assert!(rendered.contains("  option keep \"raw value\"\n"));
        assert!(rendered.contains("\tlist dns '9.9.9.9'\n\tlist dns '223.5.5.5'\n"));
        assert!(rendered.contains("\toption extra 'a'\\''b'\n\n"));

        let created = doc.ensure_by_type_mut("other", "cfg0");
        created.set_option("enabled", "1");
        assert_eq!(doc.find_named("other", "cfg0").unwrap().stype, "other");
        assert_eq!(doc.first_by_type("other").unwrap().name.as_deref(), Some("cfg0"));
    }
}
