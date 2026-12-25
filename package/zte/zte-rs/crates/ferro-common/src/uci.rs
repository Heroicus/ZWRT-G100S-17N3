// SPDX-License-Identifier: GPL-2.0-only
//! Lossless, zero-fork OpenWrt UCI file AST & atomic single-package editor.
//!
//! Operates directly on `<root>/etc/config/<package>` so live `/` router execution and
//! `--root <tempdir>` host unit tests share the exact same code path with zero `uci` CLI forks.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::atomic_io;

/// Format a UCI value using canonical single-quoted escaping (`'` -> `'\''`).
pub fn format_uci_value(val: &str) -> String {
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum SectionLine {
    Raw(String),
    Option {
        key: String,
        value: String,
        raw: String,
        indent: String,
        trailing: String,
    },
    List {
        key: String,
        value: String,
        raw: String,
        indent: String,
        trailing: String,
    },
}

/// A single `config <stype> ['<name>']` section preserving all raw/comment lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UciSection {
    pub stype: String,
    pub name: Option<String>,
    header_line: String,
    lines: Vec<SectionLine>,
}

impl UciSection {
    pub fn stype(&self) -> &str {
        &self.stype
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Return the value of `option <key>` (last occurrence wins, matching `libuci`).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.lines.iter().rev().find_map(|line| match line {
            SectionLine::Option { key: k, value, .. } if k == key => Some(value.as_str()),
            _ => None,
        })
    }

    /// Return all values of `list <key>` in declaration order.
    pub fn get_list(&self, key: &str) -> Vec<&str> {
        self.lines
            .iter()
            .filter_map(|line| match line {
                SectionLine::List { key: k, value, .. } if k == key => Some(value.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Return all `(key, value)` option pairs in declaration order.
    pub fn options(&self) -> Vec<(&str, &str)> {
        self.lines
            .iter()
            .filter_map(|line| match line {
                SectionLine::Option { key, value, .. } => Some((key.as_str(), value.as_str())),
                _ => None,
            })
            .collect()
    }

    fn insert_pos_before_trailing_blanks(&self) -> usize {
        let mut pos = self.lines.len();
        while pos > 0 {
            if let SectionLine::Raw(ref s) = self.lines[pos - 1] {
                if s.trim().is_empty() {
                    pos -= 1;
                    continue;
                }
            }
            break;
        }
        pos
    }

    fn ensure_trailing_blank(&mut self) {
        let has_blank = matches!(
            self.lines.last(),
            Some(SectionLine::Raw(s)) if s.trim().is_empty()
        );
        if !has_blank {
            self.lines.push(SectionLine::Raw(String::new()));
        }
    }
}

/// Lossless OpenWrt UCI package file (`/etc/config/<pkg>`).
#[derive(Debug, Clone)]
pub struct UciPackage {
    path: PathBuf,
    package_name: String,
    preamble: Vec<String>,
    sections: Vec<UciSection>,
    dirty: bool,
    file_mode: u32,
}

impl UciPackage {
    fn validate_pkg_name(pkg: &str) -> io::Result<()> {
        if pkg.is_empty()
            || pkg.contains('/')
            || pkg.contains('\\')
            || pkg.contains("..")
            || pkg.bytes().any(|b| b == 0 || b < 0x20)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid UCI package name '{pkg}'"),
            ));
        }
        Ok(())
    }

    fn config_path(root: &Path, pkg: &str) -> PathBuf {
        root.join("etc").join("config").join(pkg)
    }

    /// Load an existing `<root>/etc/config/<pkg>` file, preserving its Unix permission mode.
    pub fn load(root: &Path, pkg: &str) -> io::Result<Self> {
        Self::validate_pkg_name(pkg)?;
        let path = Self::config_path(root, pkg);
        let text = fs::read_to_string(&path)?;
        let mode = atomic_io::file_mode(&path).unwrap_or(0o644) & 0o777;
        let mut parsed = Self::parse(&text);
        parsed.path = path;
        parsed.package_name = pkg.to_string();
        parsed.file_mode = if mode == 0 { 0o644 } else { mode };
        Ok(parsed)
    }

    /// Load `<root>/etc/config/<pkg>` if it exists, or create an empty clean in-memory package
    /// targeting that path (default mode `0o644`).
    pub fn load_or_empty(root: &Path, pkg: &str) -> io::Result<Self> {
        Self::validate_pkg_name(pkg)?;
        let path = Self::config_path(root, pkg);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let mode = atomic_io::file_mode(&path).unwrap_or(0o644) & 0o777;
                let mut parsed = Self::parse(&text);
                parsed.path = path;
                parsed.package_name = pkg.to_string();
                parsed.file_mode = if mode == 0 { 0o644 } else { mode };
                Ok(parsed)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self {
                path,
                package_name: pkg.to_string(),
                preamble: Vec::new(),
                sections: Vec::new(),
                dirty: false,
                file_mode: 0o644,
            }),
            Err(e) => Err(e),
        }
    }

    /// Parse raw UCI text into an in-memory lossless AST.
    pub fn parse(text: &str) -> Self {
        let mut preamble = Vec::new();
        let mut sections: Vec<UciSection> = Vec::new();
        let mut current: Option<UciSection> = None;

        for raw_line in text.lines() {
            let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let parsed = parse_uci_line(line_no_cr);

            match parsed.tokens.first().map(|s| s.as_str()) {
                Some("config") if parsed.tokens.len() >= 2 => {
                    if let Some(sec) = current.take() {
                        sections.push(sec);
                    }
                    current = Some(UciSection {
                        stype: parsed.tokens[1].clone(),
                        name: parsed.tokens.get(2).cloned(),
                        header_line: line_no_cr.to_string(),
                        lines: Vec::new(),
                    });
                }
                Some("option") if parsed.tokens.len() >= 3 => {
                    if let Some(sec) = current.as_mut() {
                        sec.lines.push(SectionLine::Option {
                            key: parsed.tokens[1].clone(),
                            value: parsed.tokens[2].clone(),
                            raw: line_no_cr.to_string(),
                            indent: parsed.indent,
                            trailing: parsed.trailing,
                        });
                    } else {
                        preamble.push(line_no_cr.to_string());
                    }
                }
                Some("list") if parsed.tokens.len() >= 3 => {
                    if let Some(sec) = current.as_mut() {
                        sec.lines.push(SectionLine::List {
                            key: parsed.tokens[1].clone(),
                            value: parsed.tokens[2].clone(),
                            raw: line_no_cr.to_string(),
                            indent: parsed.indent,
                            trailing: parsed.trailing,
                        });
                    } else {
                        preamble.push(line_no_cr.to_string());
                    }
                }
                _ => {
                    if let Some(sec) = current.as_mut() {
                        sec.lines.push(SectionLine::Raw(line_no_cr.to_string()));
                    } else {
                        preamble.push(line_no_cr.to_string());
                    }
                }
            }
        }
        if let Some(sec) = current.take() {
            sections.push(sec);
        }

        Self {
            path: PathBuf::new(),
            package_name: String::new(),
            preamble,
            sections,
            dirty: false,
            file_mode: 0o644,
        }
    }

    /// Render the package back to UCI text, preserving all untouched lines verbatim.
    pub fn render(&self) -> String {
        let mut lines: Vec<&str> = Vec::new();
        for p in &self.preamble {
            lines.push(p.as_str());
        }
        for sec in &self.sections {
            lines.push(sec.header_line.as_str());
            for item in &sec.lines {
                match item {
                    SectionLine::Raw(s) => lines.push(s.as_str()),
                    SectionLine::Option { raw, .. } => lines.push(raw.as_str()),
                    SectionLine::List { raw, .. } => lines.push(raw.as_str()),
                }
            }
        }
        if lines.is_empty() {
            return String::new();
        }
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    pub fn file_mode(&self) -> u32 {
        self.file_mode
    }

    pub fn set_file_mode(&mut self, mode: u32) {
        self.file_mode = mode & 0o777;
    }

    pub fn sections(&self) -> &[UciSection] {
        &self.sections
    }

    /// Return all sections with `sec.stype == stype` in declaration order.
    pub fn sections_of_type(&self, stype: &str) -> Vec<&UciSection> {
        self.sections.iter().filter(|s| s.stype == stype).collect()
    }

    /// Return the `idx`-th section of `stype`, supporting negative indices (`-1` = last).
    pub fn section_by_index(&self, stype: &str, idx: isize) -> Option<&UciSection> {
        let pos = self.resolve_type_index(stype, idx)?;
        self.sections.get(pos)
    }

    /// Return the named section matching `name`.
    pub fn section_by_name(&self, name: &str) -> Option<&UciSection> {
        self.sections.iter().find(|s| s.name.as_deref() == Some(name))
    }

    /// Resolve a section spec (`"lan"`, `"@system[0]"`, `"@system[-1]"`) to a section index.
    pub fn resolve_section(&self, spec: &str) -> Option<usize> {
        if let Some(rest) = spec.strip_prefix('@') {
            if let Some((stype, idx_part)) = rest.split_once('[') {
                let idx_str = idx_part.strip_suffix(']')?;
                let idx = idx_str.parse::<isize>().ok()?;
                return self.resolve_type_index(stype, idx);
            }
        }
        self.sections
            .iter()
            .position(|s| s.name.as_deref() == Some(spec))
    }

    fn resolve_type_index(&self, stype: &str, idx: isize) -> Option<usize> {
        let positions: Vec<usize> = self
            .sections
            .iter()
            .enumerate()
            .filter_map(|(i, s)| (s.stype == stype).then_some(i))
            .collect();
        let len = positions.len() as isize;
        let resolved = if idx < 0 { len + idx } else { idx };
        if resolved < 0 || resolved >= len {
            return None;
        }
        positions.get(resolved as usize).copied()
    }

    /// Get `option <opt>` from `section` (`"name"` or `"@type[idx]"`).
    pub fn get(&self, section: &str, opt: &str) -> Option<&str> {
        let idx = self.resolve_section(section)?;
        self.sections[idx].get(opt)
    }

    /// Get all `list <opt>` values from `section` (`"name"` or `"@type[idx]"`).
    pub fn get_list(&self, section: &str, opt: &str) -> Vec<&str> {
        match self.resolve_section(section) {
            Some(idx) => self.sections[idx].get_list(opt),
            None => Vec::new(),
        }
    }

    /// Set `option <opt> <val>` in `section`. Returns `true` iff a mutation occurred.
    pub fn set(&mut self, section: &str, opt: &str, val: &str) -> bool {
        let Some(sec_idx) = self.resolve_section(section) else {
            return false;
        };
        let sec = &mut self.sections[sec_idx];

        let mut matching_indices = Vec::new();
        for (i, line) in sec.lines.iter().enumerate() {
            match line {
                SectionLine::Option { key, .. } | SectionLine::List { key, .. } if key == opt => {
                    matching_indices.push(i);
                }
                _ => {}
            }
        }

        if matching_indices.len() == 1 {
            let pos = matching_indices[0];
            if let SectionLine::Option {
                value,
                raw,
                indent,
                trailing,
                ..
            } = &mut sec.lines[pos]
            {
                if value == val {
                    return false;
                }
                *value = val.to_string();
                *raw = format!("{indent}option {opt} {}{trailing}", format_uci_value(val));
                self.dirty = true;
                return true;
            }
        }

        if !matching_indices.is_empty() {
            let first = matching_indices[0];
            let (indent, trailing) = match &sec.lines[first] {
                SectionLine::Option {
                    indent, trailing, ..
                }
                | SectionLine::List {
                    indent, trailing, ..
                } => (indent.clone(), trailing.clone()),
                SectionLine::Raw(_) => ("\t".to_string(), String::new()),
            };
            // Remove all old occurrences (in reverse to keep indices valid)
            for &pos in matching_indices.iter().rev() {
                sec.lines.remove(pos);
            }
            let raw = format!("{indent}option {opt} {}{trailing}", format_uci_value(val));
            sec.lines.insert(
                first,
                SectionLine::Option {
                    key: opt.to_string(),
                    value: val.to_string(),
                    raw,
                    indent,
                    trailing,
                },
            );
            self.dirty = true;
            return true;
        }

        let insert_at = sec.insert_pos_before_trailing_blanks();
        let raw = format!("\toption {opt} {}", format_uci_value(val));
        sec.lines.insert(
            insert_at,
            SectionLine::Option {
                key: opt.to_string(),
                value: val.to_string(),
                raw,
                indent: "\t".to_string(),
                trailing: String::new(),
            },
        );
        self.dirty = true;
        true
    }

    /// Replace all `list <opt>` values in `section`. Returns `true` iff a mutation occurred.
    pub fn set_list(&mut self, section: &str, opt: &str, vals: &[&str]) -> bool {
        let Some(sec_idx) = self.resolve_section(section) else {
            return false;
        };
        let sec = &mut self.sections[sec_idx];

        let has_conflicting_option = sec
            .lines
            .iter()
            .any(|l| matches!(l, SectionLine::Option { key, .. } if key == opt));
        let existing: Vec<&str> = sec.get_list(opt);
        if !has_conflicting_option && existing == vals {
            return false;
        }

        let first_pos = sec.lines.iter().position(|l| {
            matches!(
                l,
                SectionLine::Option { key, .. } | SectionLine::List { key, .. } if key == opt
            )
        });
        let indent = first_pos
            .and_then(|p| match &sec.lines[p] {
                SectionLine::Option { indent, .. } | SectionLine::List { indent, .. } => {
                    Some(indent.clone())
                }
                SectionLine::Raw(_) => None,
            })
            .unwrap_or_else(|| "\t".to_string());

        sec.lines.retain(|l| {
            !matches!(
                l,
                SectionLine::Option { key, .. } | SectionLine::List { key, .. } if key == opt
            )
        });

        let insert_at = first_pos
            .map(|p| p.min(sec.lines.len()))
            .unwrap_or_else(|| sec.insert_pos_before_trailing_blanks());

        for (offset, &v) in vals.iter().enumerate() {
            let raw = format!("{indent}list {opt} {}", format_uci_value(v));
            sec.lines.insert(
                insert_at + offset,
                SectionLine::List {
                    key: opt.to_string(),
                    value: v.to_string(),
                    raw,
                    indent: indent.clone(),
                    trailing: String::new(),
                },
            );
        }

        self.dirty = true;
        true
    }

    /// Append `val` to `list <opt>` in `section` if not already present.
    /// If `opt` is currently stored as a scalar `option`, splits its whitespace-separated
    /// tokens, appends `val` if not already present, and upgrades it via [`Self::set_list`]
    /// (matching OpenWrt `uci add_list` so `libuci` never drops the original scalar values).
    /// Returns `true` iff the package was modified.
    pub fn add_list_unique(&mut self, section: &str, opt: &str, val: &str) -> bool {
        let Some(sec_idx) = self.resolve_section(section) else {
            return false;
        };

        if let Some(scalar) = self.sections[sec_idx].get(opt) {
            let mut merged: Vec<String> = Vec::new();
            for tok in scalar.split_whitespace() {
                if !merged.iter().any(|v| v == tok) {
                    merged.push(tok.to_string());
                }
            }
            for item in self.sections[sec_idx].get_list(opt) {
                if !merged.iter().any(|v| v == item) {
                    merged.push(item.to_string());
                }
            }
            if !merged.iter().any(|v| v == val) {
                merged.push(val.to_string());
            }
            let refs: Vec<&str> = merged.iter().map(String::as_str).collect();
            return self.set_list(section, opt, &refs);
        }

        let sec = &mut self.sections[sec_idx];
        if sec.get_list(opt).contains(&val) {
            return false;
        }

        let last_list_pos = sec
            .lines
            .iter()
            .rposition(|l| matches!(l, SectionLine::List { key, .. } if key == opt));
        let (insert_at, indent) = match last_list_pos {
            Some(pos) => {
                let ind = match &sec.lines[pos] {
                    SectionLine::List { indent, .. } => indent.clone(),
                    _ => "\t".to_string(),
                };
                (pos + 1, ind)
            }
            None => (sec.insert_pos_before_trailing_blanks(), "\t".to_string()),
        };

        let raw = format!("{indent}list {opt} {}", format_uci_value(val));
        sec.lines.insert(
            insert_at,
            SectionLine::List {
                key: opt.to_string(),
                value: val.to_string(),
                raw,
                indent,
                trailing: String::new(),
            },
        );
        self.dirty = true;
        true
    }

    /// Delete all `option <opt>` / `list <opt>` lines from `section`.
    /// Returns `true` iff any line was removed.
    pub fn delete_option(&mut self, section: &str, opt: &str) -> bool {
        let Some(sec_idx) = self.resolve_section(section) else {
            return false;
        };
        let sec = &mut self.sections[sec_idx];
        let before = sec.lines.len();
        sec.lines.retain(|l| {
            !matches!(
                l,
                SectionLine::Option { key, .. } | SectionLine::List { key, .. } if key == opt
            )
        });
        if sec.lines.len() != before {
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Delete `section` (`"name"` or `"@type[idx]"`). Returns `true` iff removed.
    pub fn delete_section(&mut self, section: &str) -> bool {
        let Some(sec_idx) = self.resolve_section(section) else {
            return false;
        };
        self.sections.remove(sec_idx);
        self.dirty = true;
        true
    }

    /// Ensure a named section `config <stype> '<name>'` exists.
    /// Returns `true` iff the section was created or its type updated.
    pub fn ensure_named_section(&mut self, stype: &str, name: &str) -> bool {
        if let Some(sec) = self
            .sections
            .iter_mut()
            .find(|s| s.name.as_deref() == Some(name))
        {
            if sec.stype == stype {
                return false;
            }
            sec.stype = stype.to_string();
            sec.header_line = format!("config {stype} {}", format_uci_value(name));
            self.dirty = true;
            return true;
        }
        if let Some(prev) = self.sections.last_mut() {
            prev.ensure_trailing_blank();
        }
        self.sections.push(UciSection {
            stype: stype.to_string(),
            name: Some(name.to_string()),
            header_line: format!("config {stype} {}", format_uci_value(name)),
            lines: Vec::new(),
        });
        self.dirty = true;
        true
    }

    /// Append a new unnamed `config <stype>` section and return its 0-based per-type index
    /// (addressable via `@{stype}[idx]` and [`Self::section_by_index`]).
    pub fn add_unnamed_section(&mut self, stype: &str) -> usize {
        let type_idx = self.sections.iter().filter(|s| s.stype == stype).count();
        if let Some(prev) = self.sections.last_mut() {
            prev.ensure_trailing_blank();
        }
        self.sections.push(UciSection {
            stype: stype.to_string(),
            name: None,
            header_line: format!("config {stype}"),
            lines: Vec::new(),
        });
        self.dirty = true;
        type_idx
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Atomically persist ONLY this single package file if modified (`self.dirty == true`).
    /// Preserves existing file permission mode (e.g. `0o600` for sensitive configs, `0o644` default).
    /// Returns `Ok(true)` if written, `Ok(false)` if clean.
    pub fn save_if_dirty(&mut self) -> io::Result<bool> {
        if !self.dirty {
            return Ok(false);
        }
        if self.path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot save detached in-memory UciPackage without a path",
            ));
        }
        let rendered = self.render();
        atomic_io::write_atomic_str(&self.path, &rendered, self.file_mode)?;
        self.dirty = false;
        Ok(true)
    }
}

struct ParsedLine {
    indent: String,
    tokens: Vec<String>,
    trailing: String,
}

fn parse_uci_line(line: &str) -> ParsedLine {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let indent = line[..i].to_string();
    let mut tokens = Vec::with_capacity(4);
    let mut trailing = String::new();

    while i < n {
        let ws_start = i;
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'#' {
            trailing = line[ws_start..].to_string();
            break;
        }

        let mut tok = String::new();
        while i < n && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'#' {
            match bytes[i] {
                b'\'' => {
                    i += 1;
                    while i < n && bytes[i] != b'\'' {
                        let ch = next_char(line, i);
                        tok.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < n && bytes[i] == b'\'' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < n && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < n {
                            i += 1;
                        }
                        let ch = next_char(line, i);
                        tok.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < n && bytes[i] == b'"' {
                        i += 1;
                    }
                }
                b'\\' if i + 1 < n => {
                    i += 1;
                    let ch = next_char(line, i);
                    tok.push(ch);
                    i += ch.len_utf8();
                }
                _ => {
                    let ch = next_char(line, i);
                    tok.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        tokens.push(tok);
    }

    ParsedLine {
        indent,
        tokens,
        trailing,
    }
}

fn next_char(s: &str, byte_idx: usize) -> char {
    s[byte_idx..].chars().next().unwrap_or('\0')
}

fn is_valid_uci_strict_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Strictly parse one UCI token (single-quoted, double-quoted, or bare word), rejecting
/// unterminated quotes and dangling backslash escapes.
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
                    let ch = next_char(s, i);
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
                    let ch = next_char(s, i);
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
                let ch = next_char(s, i);
                out.push(ch);
                i += ch.len_utf8();
            }
            b' ' | b'\t' | b'\r' | b'\n' | b'#' => break,
            _ => {
                let ch = next_char(s, i);
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Ok(Some((out, &s[i..])))
}

/// Strictly validate raw OpenWrt UCI configuration text prior to persisting to `/etc/config/*`.
///
/// Promoted from `wan_mode::UciDocument::parse_strict`. Rejects:
/// - Empty / whitespace-only documents
/// - NUL (`\0`) or any C0/DEL control character other than `\t`, `\n`, `\r`
/// - Unterminated single-quoted or double-quoted strings
/// - Dangling backslash escape sequences
/// - Orphan `option` or `list` directives appearing before any `config` section
/// - Invalid section types, option/list keys, package names, or unknown directives
/// - Trailing unexpected tokens on any directive line
pub fn validate_uci_strict(raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err("UCI content is empty".to_string());
    }
    if let Some(bad) = raw
        .chars()
        .find(|c| c.is_control() && !matches!(*c, '\t' | '\n' | '\r'))
    {
        return Err(format!("invalid control character 0x{:02x}", bad as u32));
    }

    let mut has_section = false;
    for (idx, raw_line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let kw_end = trimmed
            .find(|c: char| c == ' ' || c == '\t')
            .unwrap_or(trimmed.len());
        let (kw, rest) = (&trimmed[..kw_end], &trimmed[kw_end..]);
        let tok = |s| parse_uci_token_strict(s).map_err(|e| format!("line {lineno}: {e}"));

        match kw {
            "package" => {
                let Some((pkg_name, tail)) = tok(rest)? else {
                    return Err(format!("line {lineno}: missing package name"));
                };
                if !is_valid_uci_strict_ident(&pkg_name) {
                    return Err(format!("line {lineno}: invalid package name '{pkg_name}'"));
                }
                if let Some((extra, _)) = tok(tail)? {
                    return Err(format!("line {lineno}: trailing token '{extra}'"));
                }
            }
            "config" => {
                let Some((stype, after)) = tok(rest)? else {
                    return Err(format!("line {lineno}: missing section type"));
                };
                if !is_valid_uci_strict_ident(&stype) {
                    return Err(format!("line {lineno}: invalid section type '{stype}'"));
                }
                match tok(after)? {
                    Some((name, tail)) => {
                        if name.is_empty() {
                            return Err(format!("line {lineno}: empty section name"));
                        }
                        if !is_valid_uci_strict_ident(&name) {
                            return Err(format!("line {lineno}: invalid section name '{name}'"));
                        }
                        if let Some((extra, _)) = tok(tail)? {
                            return Err(format!("line {lineno}: trailing token '{extra}'"));
                        }
                    }
                    None => {}
                }
                has_section = true;
            }
            "option" | "list" => {
                if !has_section {
                    return Err(format!("line {lineno}: orphan {kw} before any config section"));
                }
                let Some((key, after)) = tok(rest)? else {
                    return Err(format!("line {lineno}: missing key in {kw}"));
                };
                if !is_valid_uci_strict_ident(&key) {
                    return Err(format!("line {lineno}: invalid {kw} key '{key}'"));
                }
                let Some((_val, tail)) = tok(after)? else {
                    return Err(format!("line {lineno}: missing value for {kw} '{key}'"));
                };
                if let Some((extra, _)) = tok(tail)? {
                    return Err(format!("line {lineno}: trailing token '{extra}'"));
                }
            }
            _ => return Err(format!("line {lineno}: unknown directive '{kw}'")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-common-uci-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    #[test]
    fn lossless_roundtrip_preserves_comments_quoting_modes_and_escapes() {
        let root = temp_root("lossless");
        let original = concat!(
            "# Top comment preserved verbatim\n",
            "package wireless\n",
            "\n",
            "config wifi-device 'radio0'\n",
            "\toption type 'mac80211' # inline comment\n",
            "\toption channel \"36\"\n",
            "\toption country CN\n",
            "\n",
            "config wifi-iface 'default_radio0'\n",
            "\toption ssid 'Hero'\\''s Wi-Fi #1'\n",
            "\toption note \"escaped \\\"quote\\\" and \\\\slash\"\n",
            "\toption key ''\n",
            "\tlist maclist 'aa:bb:cc:dd:ee:ff'\n",
        );
        let path = root.join("etc/config/wireless");
        atomic_io::write_atomic_str(&path, original, 0o600).unwrap();

        let mut pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.file_mode(), 0o600);
        assert_eq!(pkg.get("radio0", "type"), Some("mac80211"));
        assert_eq!(pkg.get("radio0", "channel"), Some("36"));
        assert_eq!(pkg.get("radio0", "country"), Some("CN"));
        assert_eq!(pkg.get("default_radio0", "ssid"), Some("Hero's Wi-Fi #1"));
        assert_eq!(
            pkg.get("default_radio0", "note"),
            Some("escaped \"quote\" and \\slash")
        );
        assert_eq!(pkg.get("default_radio0", "key"), Some(""));
        assert_eq!(
            pkg.get_list("default_radio0", "maclist"),
            vec!["aa:bb:cc:dd:ee:ff"]
        );

        // Idempotent sets must NOT mark dirty
        assert!(!pkg.set("radio0", "channel", "36"));
        assert!(!pkg.set("default_radio0", "ssid", "Hero's Wi-Fi #1"));
        assert!(!pkg.add_list_unique("default_radio0", "maclist", "aa:bb:cc:dd:ee:ff"));
        assert!(!pkg.is_dirty());
        assert!(!pkg.save_if_dirty().unwrap());
        assert_eq!(pkg.render(), original);

        // Mutate one option + add list + single quote escape; verify untouched lines & 0600 mode preserved
        assert!(pkg.set("radio0", "type", "mt7996"));
        assert!(pkg.set("default_radio0", "ssid", "O'Brien #6G"));
        assert!(pkg.add_list_unique("default_radio0", "maclist", "11:22:33:44:55:66"));
        assert!(pkg.is_dirty());
        assert!(pkg.save_if_dirty().unwrap());
        assert!(!pkg.is_dirty());

        // Mode 0600 must be preserved!
        assert_eq!(atomic_io::file_mode(&path), Some(0o600));

        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# Top comment preserved verbatim\n"));
        assert!(saved.contains("package wireless\n"));
        assert!(saved.contains("\toption type 'mt7996' # inline comment\n"));
        assert!(saved.contains("\toption channel \"36\"\n"));
        assert!(saved.contains("\toption ssid 'O'\\''Brien #6G'\n"));

        // Re-parse verifies roundtrip of escaped quote & '#' inside quotes
        let reloaded = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(reloaded.get("default_radio0", "ssid"), Some("O'Brien #6G"));
        assert_eq!(
            reloaded.get_list("default_radio0", "maclist"),
            vec!["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unnamed_and_named_sections_negative_indexing_and_mutations() {
        let root = temp_root("sections");
        let mut pkg = UciPackage::load_or_empty(&root, "system").unwrap();
        assert!(!pkg.is_dirty());

        let i0 = pkg.add_unnamed_section("system");
        assert_eq!(i0, 0);
        assert!(pkg.set("@system[0]", "hostname", "FerroOS"));
        assert!(pkg.set("@system[-1]", "zonename", "Asia/Shanghai"));

        let i1 = pkg.add_unnamed_section("system");
        assert_eq!(i1, 1);
        assert!(pkg.set("@system[-1]", "hostname", "Backup"));
        assert_eq!(pkg.get("@system[0]", "hostname"), Some("FerroOS"));
        assert_eq!(pkg.get("@system[-1]", "hostname"), Some("Backup"));
        assert_eq!(pkg.sections_of_type("system").len(), 2);
        assert_eq!(
            pkg.section_by_index("system", -1).and_then(|s| s.get("hostname")),
            Some("Backup")
        );
        assert_eq!(
            pkg.section_by_index("system", -2).and_then(|s| s.get("hostname")),
            Some("FerroOS")
        );
        assert!(pkg.section_by_index("system", -3).is_none());

        assert!(pkg.ensure_named_section("timeserver", "ntp"));
        assert!(!pkg.ensure_named_section("timeserver", "ntp"));
        assert!(pkg.set_list("ntp", "server", &["ntp.aliyun.com", "ntp.tencent.com"]));
        assert!(!pkg.set_list("ntp", "server", &["ntp.aliyun.com", "ntp.tencent.com"]));
        assert!(pkg.delete_option("@system[0]", "zonename"));
        assert!(!pkg.delete_option("@system[0]", "zonename"));
        assert!(pkg.delete_section("@system[1]"));
        assert_eq!(pkg.sections_of_type("system").len(), 1);

        assert!(pkg.save_if_dirty().unwrap());
        let saved_path = root.join("etc/config/system");
        assert_eq!(atomic_io::file_mode(&saved_path), Some(0o644));

        let reloaded = UciPackage::load(&root, "system").unwrap();
        assert_eq!(reloaded.get("@system[0]", "hostname"), Some("FerroOS"));
        assert_eq!(reloaded.get("@system[0]", "zonename"), None);
        assert_eq!(
            reloaded.get_list("ntp", "server"),
            vec!["ntp.aliyun.com", "ntp.tencent.com"]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_invalid_pkg_names_and_preserves_other_files_on_commit() {
        let root = temp_root("isolation");
        assert!(UciPackage::load(&root, "../passwd").is_err());
        assert!(UciPackage::load_or_empty(&root, "a/b").is_err());
        assert!(UciPackage::load_or_empty(&root, "").is_err());

        // Create untouched sibling package; committing `alpha` must never modify `beta`
        let beta_path = root.join("etc/config/beta");
        atomic_io::write_atomic_str(&beta_path, "config x 'y'\n\toption k 'orig'\n", 0o600)
            .unwrap();

        let mut alpha = UciPackage::load_or_empty(&root, "alpha").unwrap();
        assert!(alpha.ensure_named_section("global", "main"));
        assert!(alpha.set("main", "enabled", "1"));
        assert!(alpha.save_if_dirty().unwrap());

        assert_eq!(
            fs::read_to_string(&beta_path).unwrap(),
            "config x 'y'\n\toption k 'orig'\n"
        );
        assert_eq!(atomic_io::file_mode(&beta_path), Some(0o600));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_list_unique_upgrades_scalar_option_and_deduplicates() {
        let firewall = concat!(
            "config zone\n",
            "\toption name 'wan'\n",
            "\toption network 'wan wan6'\n",
            "\toption masq '1'\n",
        );

        let mut pkg = UciPackage::parse(firewall);
        assert!(pkg.add_list_unique("@zone[0]", "network", "wanb"));
        assert!(pkg.is_dirty());
        assert_eq!(pkg.get("@zone[0]", "network"), None);
        assert_eq!(
            pkg.get_list("@zone[0]", "network"),
            vec!["wan", "wan6", "wanb"]
        );

        // Deduplicating an already-present token must be a no-op
        assert!(!pkg.add_list_unique("@zone[0]", "network", "wan"));
        assert_eq!(
            pkg.get_list("@zone[0]", "network"),
            vec!["wan", "wan6", "wanb"]
        );

        let rendered = pkg.render();
        assert!(!rendered.contains("option network"));
        assert_eq!(
            rendered,
            concat!(
                "config zone\n",
                "\toption name 'wan'\n",
                "\tlist network 'wan'\n",
                "\tlist network 'wan6'\n",
                "\tlist network 'wanb'\n",
                "\toption masq '1'\n",
            )
        );

        // Re-parse verifies roundtrip fidelity
        let reparsed = UciPackage::parse(&rendered);
        assert_eq!(reparsed.get("@zone[0]", "network"), None);
        assert_eq!(
            reparsed.get_list("@zone[0]", "network"),
            vec!["wan", "wan6", "wanb"]
        );

        // Upgrading scalar `option network 'wan wan6'` when adding existing token `'wan'`
        // must preserve both tokens as `list` without duplicating `'wan'`
        let mut pkg2 = UciPackage::parse(firewall);
        assert!(pkg2.add_list_unique("@zone[0]", "network", "wan"));
        assert_eq!(pkg2.get("@zone[0]", "network"), None);
        assert_eq!(pkg2.get_list("@zone[0]", "network"), vec!["wan", "wan6"]);
        assert!(!pkg2.add_list_unique("@zone[0]", "network", "wan"));
    }

    #[test]
    fn validate_uci_strict_accepts_valid_and_rejects_malformed() {
        let valid = concat!(
            "# header comment\n",
            "package wireless\n",
            "\n",
            "config wifi-device 'radio0'\n",
            "\toption type 'mac80211' # inline comment\n",
            "\toption ssid 'Hero'\\''s Wi-Fi #1'\n",
            "\toption note \"escaped \\\"quote\\\" and \\\\slash\"\n",
            "\toption empty ''\n",
            "\tlist maclist 'aa:bb:cc:dd:ee:ff'\n",
            "\n",
            "config wifi-iface\n",
            "\toption mode ap\n",
        );
        assert!(validate_uci_strict(valid).is_ok());

        for (label, bad) in [
            ("empty", ""),
            ("whitespace only", "   \n\t\n"),
            ("nul byte", "config a 'b'\n\toption k 'v\0x'\n"),
            ("c0 control", "config a 'b'\n\toption k 'v\x07x'\n"),
            ("unterminated single quote", "config a 'b'\n\toption k 'oops\n"),
            ("unterminated double quote", "config a 'b'\n\toption k \"oops\n"),
            ("dangling escape bare", "config a 'b'\n\toption k val\\\n"),
            ("dangling escape dq", "config a 'b'\n\toption k \"val\\"),
            ("orphan option", "\toption orphan '1'\nconfig a 'b'\n"),
            ("orphan list", "\tlist orphan '1'\nconfig a 'b'\n"),
            ("invalid stype", "config bad!type 'b'\n"),
            ("invalid section name", "config iface 'bad name'\n"),
            ("empty section name", "config iface ''\n"),
            ("invalid key", "config iface 'lan'\n\toption bad.key '1'\n"),
            ("missing value", "config iface 'lan'\n\toption ipaddr\n"),
            ("trailing token", "config iface 'lan'\n\toption ipaddr '1.2.3.4' extra\n"),
            ("unknown directive", "config iface 'lan'\n\tset ipaddr '1.2.3.4'\n"),
            ("bad package name", "package bad/pkg\nconfig a 'b'\n"),
        ] {
            assert!(
                validate_uci_strict(bad).is_err(),
                "validate_uci_strict should reject {label}: {bad:?}"
            );
        }
    }
}
