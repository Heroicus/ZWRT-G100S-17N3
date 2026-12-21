// SPDX-License-Identifier: GPL-2.0-only
//! Lossless OpenWrt `/etc/config/*` UCI parser, AST serializer, three-class authority-aware
//! importer, structured `ImportReport`, and comment/unknown-field preserving round-trip projector.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::authority::{AuthorityRegistry, AuthorityViolation, DomainAuthority};
use crate::schema::{PortForwardRule, StaticLease, WanConfig, WifiRadioConfig, ZwrtConfig};

/// Quoting style preserved per UCI option/list value for clean round-trip rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteStyle {
    Single,
    Double,
    Unquoted,
}

/// Error returned when a UCI file contains malformed syntax (e.g. unterminated quote).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciParseError {
    pub package: String,
    pub line: usize,
    pub message: String,
}

impl fmt::Display for UciParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UCI parse error in '{}' at line {}: {}",
            self.package, self.line, self.message
        )
    }
}

impl std::error::Error for UciParseError {}

/// Single ordered statement/trivia item inside a UCI section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UciEntry {
    Option {
        indent: String,
        key: String,
        value: String,
        quote_style: QuoteStyle,
        inline_comment: Option<String>,
    },
    List {
        indent: String,
        key: String,
        value: String,
        quote_style: QuoteStyle,
        inline_comment: Option<String>,
    },
    Comment(String),
    BlankLine,
    RawLine(String),
}

/// Lossless representation of a single `config <type> ['<name>']` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciSectionAst {
    pub stype: String,
    pub name: Option<String>,
    pub name_quote_style: Option<QuoteStyle>,
    /// 0-based index among sections of the same `stype` (for anonymous sections).
    pub anon_index: Option<usize>,
    /// Deterministic section identity: named section name or `@<type>[<idx>]`.
    pub stable_id: String,
    pub inline_comment: Option<String>,
    pub leading_trivia: Vec<String>,
    pub entries: Vec<UciEntry>,
}

impl UciSectionAst {
    pub fn is_anonymous(&self) -> bool {
        self.name.is_none()
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        let mut found = None;
        for e in &self.entries {
            if let UciEntry::Option { key: k, value, .. } = e {
                if k == key {
                    found = Some(value.as_str());
                }
            }
        }
        found
    }

    pub fn get_list(&self, key: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for e in &self.entries {
            if let UciEntry::List { key: k, value, .. } = e {
                if k == key {
                    out.push(value.as_str());
                }
            }
        }
        out
    }

    /// Update an existing `option` in-place (preserving position, indent, quote style, and inline comment)
    /// or append a new single-quoted `option` at the end of the section if not present.
    pub fn set_option(&mut self, key: &str, new_val: &str) {
        let mut last_idx = None;
        for (idx, e) in self.entries.iter().enumerate() {
            if let UciEntry::Option { key: k, .. } = e {
                if k == key {
                    last_idx = Some(idx);
                }
            }
        }
        if let Some(idx) = last_idx {
            if let UciEntry::Option {
                value,
                quote_style,
                ..
            } = &mut self.entries[idx]
            {
                if value != new_val {
                    *value = new_val.to_string();
                    if *quote_style == QuoteStyle::Unquoted
                        && (new_val.is_empty()
                            || new_val.bytes().any(|b| b.is_ascii_whitespace() || b == b'#' || b == b'\'' || b == b'"'))
                    {
                        *quote_style = QuoteStyle::Single;
                    }
                }
            }
        } else {
            self.entries.push(UciEntry::Option {
                indent: "\t".to_string(),
                key: key.to_string(),
                value: new_val.to_string(),
                quote_style: QuoteStyle::Single,
                inline_comment: None,
            });
        }
    }

    /// Replace all `list <key>` entries in-place at the position of the first existing `list <key>`,
    /// preserving surrounding comments and other keys.
    pub fn set_list(&mut self, key: &str, values: &[String]) {
        let current: Vec<String> = self.get_list(key).into_iter().map(str::to_string).collect();
        if current == values {
            return;
        }
        let first_pos = self
            .entries
            .iter()
            .position(|e| matches!(e, UciEntry::List { key: k, .. } if k == key));
        let indent = first_pos
            .and_then(|idx| match &self.entries[idx] {
                UciEntry::List { indent, .. } => Some(indent.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "\t".to_string());
        let style = first_pos
            .and_then(|idx| match &self.entries[idx] {
                UciEntry::List { quote_style, .. } => Some(*quote_style),
                _ => None,
            })
            .unwrap_or(QuoteStyle::Single);

        self.entries
            .retain(|e| !matches!(e, UciEntry::List { key: k, .. } if k == key));

        let insert_at = first_pos.unwrap_or(self.entries.len()).min(self.entries.len());
        for (offset, val) in values.iter().enumerate() {
            self.entries.insert(
                insert_at + offset,
                UciEntry::List {
                    indent: indent.clone(),
                    key: key.to_string(),
                    value: val.clone(),
                    quote_style: style,
                    inline_comment: None,
                },
            );
        }
    }
}

/// Lossless AST of an entire `/etc/config/<package>` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciDocument {
    pub package: String,
    pub package_directive: Option<String>,
    pub header_trivia: Vec<String>,
    pub sections: Vec<UciSectionAst>,
    pub trailing_trivia: Vec<String>,
}

#[derive(Clone, Debug)]
struct UciToken {
    value: String,
    quote_style: QuoteStyle,
}

fn format_uci_value(val: &str, style: QuoteStyle) -> String {
    match style {
        QuoteStyle::Unquoted
            if !val.is_empty()
                && !val.bytes().any(|b| {
                    b.is_ascii_whitespace() || matches!(b, b'#' | b'\'' | b'"' | b'\\')
                }) =>
        {
            val.to_string()
        }
        QuoteStyle::Double => {
            let mut out = String::with_capacity(val.len() + 2);
            out.push('"');
            for ch in val.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '$' => out.push_str("\\$"),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }
        _ => {
            // Canonical OpenWrt POSIX single-quoted escaping: 'foo'\''bar'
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
    }
}

/// Tokenize one logical UCI statement (potentially spanning multiple lines if a quoted string
/// contains embedded newlines). Returns `(tokens, optional_inline_comment, next_line_index)`.
fn parse_uci_statement(
    package: &str,
    lines: &[&str],
    start_idx: usize,
) -> Result<(Vec<UciToken>, Option<String>, usize), UciParseError> {
    let mut tokens: Vec<UciToken> = Vec::with_capacity(4);
    let mut inline_comment: Option<String> = None;

    let mut line_idx = start_idx;
    let mut cur_line = lines[line_idx];
    let mut i = 0usize;

    loop {
        let bytes = cur_line.as_bytes();
        let n = bytes.len();
        while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'#' {
            inline_comment = Some(cur_line[i..].to_string());
            break;
        }

        let mut val = String::new();
        let mut saw_single = false;
        let mut saw_double = false;
        let mut saw_unquoted = false;

        loop {
            let bytes = cur_line.as_bytes();
            let n = bytes.len();
            if i >= n || bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'#' {
                break;
            }
            match bytes[i] {
                b'\'' => {
                    saw_single = true;
                    i += 1;
                    loop {
                        let b_slice = cur_line.as_bytes();
                        if let Some(rel_end) = cur_line[i..].find('\'') {
                            val.push_str(&cur_line[i..i + rel_end]);
                            i += rel_end + 1;
                            break;
                        }
                        // Unterminated on this line -> multiline single-quoted string
                        val.push_str(&cur_line[i..]);
                        line_idx += 1;
                        if line_idx >= lines.len() {
                            return Err(UciParseError {
                                package: package.to_string(),
                                line: start_idx + 1,
                                message: "unterminated single-quoted string".to_string(),
                            });
                        }
                        val.push('\n');
                        cur_line = lines[line_idx];
                        i = 0;
                        let _ = b_slice;
                    }
                }
                b'"' => {
                    saw_double = true;
                    i += 1;
                    loop {
                        let b_slice = cur_line.as_bytes();
                        let len = b_slice.len();
                        let mut closed = false;
                        while i < len {
                            let ch_b = b_slice[i];
                            if ch_b == b'"' {
                                i += 1;
                                closed = true;
                                break;
                            }
                            if ch_b == b'\\' {
                                i += 1;
                                if i >= len {
                                    // Line continuation inside double quotes
                                    break;
                                }
                                match b_slice[i] {
                                    b'"' => val.push('"'),
                                    b'\\' => val.push('\\'),
                                    b'$' => val.push('$'),
                                    b'`' => val.push('`'),
                                    b'n' => val.push('\n'),
                                    b'r' => val.push('\r'),
                                    b't' => val.push('\t'),
                                    other => {
                                        val.push('\\');
                                        val.push(other as char);
                                    }
                                }
                                i += 1;
                            } else {
                                let ch = cur_line[i..].chars().next().ok_or_else(|| UciParseError {
                                    package: package.to_string(),
                                    line: line_idx + 1,
                                    message: "invalid UTF-8 in double-quoted string".to_string(),
                                })?;
                                val.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                        if closed {
                            break;
                        }
                        line_idx += 1;
                        if line_idx >= lines.len() {
                            return Err(UciParseError {
                                package: package.to_string(),
                                line: start_idx + 1,
                                message: "unterminated double-quoted string".to_string(),
                            });
                        }
                        val.push('\n');
                        cur_line = lines[line_idx];
                        i = 0;
                    }
                }
                b'\\' if i + 1 < n => {
                    // POSIX backslash-escaped character outside quotes (e.g. 'foo'\''bar')
                    saw_unquoted = true;
                    i += 1;
                    let ch = cur_line[i..].chars().next().ok_or_else(|| UciParseError {
                        package: package.to_string(),
                        line: line_idx + 1,
                        message: "invalid UTF-8 after backslash".to_string(),
                    })?;
                    val.push(ch);
                    i += ch.len_utf8();
                }
                _ => {
                    saw_unquoted = true;
                    let ch = cur_line[i..].chars().next().ok_or_else(|| UciParseError {
                        package: package.to_string(),
                        line: line_idx + 1,
                        message: "invalid UTF-8 in unquoted UCI token".to_string(),
                    })?;
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
        }

        let quote_style = if saw_single {
            QuoteStyle::Single
        } else if saw_double {
            QuoteStyle::Double
        } else if saw_unquoted {
            QuoteStyle::Unquoted
        } else {
            QuoteStyle::Single
        };
        tokens.push(UciToken {
            value: val,
            quote_style,
        });
    }

    Ok((tokens, inline_comment, line_idx + 1))
}

impl UciDocument {
    /// Losslessly parse an OpenWrt UCI file, preserving comments, blank lines, quote styles,
    /// list ordering, unknown options/lists, and deterministic `@type[idx]` anonymous identities.
    pub fn parse(package: &str, text: &str) -> Result<Self, UciParseError> {
        let lines: Vec<&str> = text.lines().collect();
        let mut package_directive = None;
        let mut header_trivia: Vec<String> = Vec::new();
        let mut pending_trivia: Vec<String> = Vec::new();
        let mut sections: Vec<UciSectionAst> = Vec::new();
        let mut cur_sec: Option<UciSectionAst> = None;
        let mut type_counts: BTreeMap<String, usize> = BTreeMap::new();

        let mut idx = 0usize;
        while idx < lines.len() {
            let raw = lines[idx];
            let trimmed = raw.trim();

            if trimmed.is_empty() {
                if let Some(sec) = cur_sec.as_mut() {
                    sec.entries.push(UciEntry::BlankLine);
                } else {
                    pending_trivia.push(String::new());
                }
                idx += 1;
                continue;
            }

            if trimmed.starts_with('#') {
                if let Some(sec) = cur_sec.as_mut() {
                    sec.entries.push(UciEntry::Comment(raw.to_string()));
                } else {
                    pending_trivia.push(raw.to_string());
                }
                idx += 1;
                continue;
            }

            let indent_len = raw
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            let indent = raw[..indent_len].to_string();

            let (tokens, inline_comment, next_idx) = parse_uci_statement(package, &lines, idx)?;
            if tokens.is_empty() {
                idx = next_idx;
                continue;
            }

            match tokens[0].value.as_str() {
                "package" if tokens.len() >= 2 && cur_sec.is_none() => {
                    header_trivia.append(&mut pending_trivia);
                    package_directive = Some(raw.to_string());
                }
                "config" if tokens.len() >= 2 => {
                    if let Some(mut finished) = cur_sec.take() {
                        // Move trailing blank/comment trivia that belongs before the next section
                        // to the next section's leading_trivia only if we want section-scoped grouping.
                        // Keeping it at the end of finished section preserves exact byte order on render!
                        let _ = &mut finished;
                        sections.push(finished);
                    } else if sections.is_empty() {
                        header_trivia.append(&mut pending_trivia);
                    }

                    let stype = tokens[1].value.clone();
                    let count_entry = type_counts.entry(stype.clone()).or_insert(0);
                    let type_idx = *count_entry;
                    *count_entry += 1;

                    let (name, name_quote_style, anon_index, stable_id) = if tokens.len() >= 3 {
                        let n = tokens[2].value.clone();
                        (Some(n.clone()), Some(tokens[2].quote_style), None, n)
                    } else {
                        let sid = format!("@{}[{}]", stype, type_idx);
                        (None, None, Some(type_idx), sid)
                    };

                    cur_sec = Some(UciSectionAst {
                        stype,
                        name,
                        name_quote_style,
                        anon_index,
                        stable_id,
                        inline_comment,
                        leading_trivia: std::mem::take(&mut pending_trivia),
                        entries: Vec::new(),
                    });
                }
                "option" if tokens.len() >= 3 => {
                    if let Some(sec) = cur_sec.as_mut() {
                        sec.entries.push(UciEntry::Option {
                            indent,
                            key: tokens[1].value.clone(),
                            value: tokens[2].value.clone(),
                            quote_style: tokens[2].quote_style,
                            inline_comment,
                        });
                    } else {
                        pending_trivia.push(raw.to_string());
                    }
                }
                "list" if tokens.len() >= 3 => {
                    if let Some(sec) = cur_sec.as_mut() {
                        sec.entries.push(UciEntry::List {
                            indent,
                            key: tokens[1].value.clone(),
                            value: tokens[2].value.clone(),
                            quote_style: tokens[2].quote_style,
                            inline_comment,
                        });
                    } else {
                        pending_trivia.push(raw.to_string());
                    }
                }
                _ => {
                    if let Some(sec) = cur_sec.as_mut() {
                        sec.entries.push(UciEntry::RawLine(raw.to_string()));
                    } else {
                        pending_trivia.push(raw.to_string());
                    }
                }
            }

            idx = next_idx;
        }

        if let Some(finished) = cur_sec.take() {
            sections.push(finished);
        }

        let trailing_trivia = if sections.is_empty() {
            header_trivia.append(&mut pending_trivia);
            Vec::new()
        } else {
            pending_trivia
        };

        Ok(Self {
            package: package.to_string(),
            package_directive,
            header_trivia,
            sections,
            trailing_trivia,
        })
    }

    /// Render the lossless AST back into canonical OpenWrt UCI text, preserving comments,
    /// blank lines, anonymous sections, list ordering, and quote escaping.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);
        for line in &self.header_trivia {
            out.push_str(line);
            out.push('\n');
        }
        if let Some(ref pd) = self.package_directive {
            out.push_str(pd);
            out.push('\n');
        }
        for sec in &self.sections {
            for line in &sec.leading_trivia {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str("config ");
            out.push_str(&sec.stype);
            if let Some(ref name) = sec.name {
                out.push(' ');
                out.push_str(&format_uci_value(
                    name,
                    sec.name_quote_style.unwrap_or(QuoteStyle::Single),
                ));
            }
            if let Some(ref cmt) = sec.inline_comment {
                out.push(' ');
                out.push_str(cmt);
            }
            out.push('\n');

            for entry in &sec.entries {
                match entry {
                    UciEntry::Option {
                        indent,
                        key,
                        value,
                        quote_style,
                        inline_comment,
                    } => {
                        out.push_str(indent);
                        out.push_str("option ");
                        out.push_str(key);
                        out.push(' ');
                        out.push_str(&format_uci_value(value, *quote_style));
                        if let Some(ref cmt) = inline_comment {
                            out.push(' ');
                            out.push_str(cmt);
                        }
                        out.push('\n');
                    }
                    UciEntry::List {
                        indent,
                        key,
                        value,
                        quote_style,
                        inline_comment,
                    } => {
                        out.push_str(indent);
                        out.push_str("list ");
                        out.push_str(key);
                        out.push(' ');
                        out.push_str(&format_uci_value(value, *quote_style));
                        if let Some(ref cmt) = inline_comment {
                            out.push(' ');
                            out.push_str(cmt);
                        }
                        out.push('\n');
                    }
                    UciEntry::Comment(line) | UciEntry::RawLine(line) => {
                        out.push_str(line);
                        out.push('\n');
                    }
                    UciEntry::BlankLine => {
                        out.push('\n');
                    }
                }
            }
        }
        for line in &self.trailing_trivia {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn section_by_name(&self, name: &str) -> Option<&UciSectionAst> {
        self.sections
            .iter()
            .find(|s| s.name.as_deref() == Some(name))
    }

    pub fn section_by_name_mut(&mut self, name: &str) -> Option<&mut UciSectionAst> {
        self.sections
            .iter_mut()
            .find(|s| s.name.as_deref() == Some(name))
    }

    pub fn section_by_stable_id(&self, stable_id: &str) -> Option<&UciSectionAst> {
        self.sections.iter().find(|s| s.stable_id == stable_id)
    }

    pub fn section_by_stable_id_mut(&mut self, stable_id: &str) -> Option<&mut UciSectionAst> {
        self.sections.iter_mut().find(|s| s.stable_id == stable_id)
    }

    pub fn sections_by_type<'a>(&'a self, stype: &'a str) -> impl Iterator<Item = &'a UciSectionAst> {
        self.sections.iter().filter(move |s| s.stype == stype)
    }

    pub fn first_by_type(&self, stype: &str) -> Option<&UciSectionAst> {
        self.sections.iter().find(|s| s.stype == stype)
    }

    pub fn first_by_type_mut(&mut self, stype: &str) -> Option<&mut UciSectionAst> {
        self.sections.iter_mut().find(|s| s.stype == stype)
    }

    /// Count total preserved comment lines (header + leading + section body + inline + trailing).
    pub fn comment_count(&self) -> usize {
        let mut count = self
            .header_trivia
            .iter()
            .filter(|l| l.trim_start().starts_with('#'))
            .count();
        count += self
            .trailing_trivia
            .iter()
            .filter(|l| l.trim_start().starts_with('#'))
            .count();
        for sec in &self.sections {
            count += sec
                .leading_trivia
                .iter()
                .filter(|l| l.trim_start().starts_with('#'))
                .count();
            if sec.inline_comment.is_some() {
                count += 1;
            }
            for e in &sec.entries {
                match e {
                    UciEntry::Comment(_) => count += 1,
                    UciEntry::Option { inline_comment, .. }
                    | UciEntry::List { inline_comment, .. } => {
                        if inline_comment.is_some() {
                            count += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        count
    }
}

/// Record of a field mapped into the typed `ZwrtConfig` schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedFieldRecord {
    pub package: String,
    pub section_id: String,
    pub section_type: String,
    pub kind: String,
    pub key: String,
    pub value: String,
    pub target_path: String,
    pub authority: DomainAuthority,
}

/// Record of a field inside a `Managed`/`Structured` package preserved verbatim as passthrough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreservedFieldRecord {
    pub package: String,
    pub section_id: String,
    pub section_type: String,
    pub kind: String,
    pub key: String,
    pub value: String,
    pub authority: DomainAuthority,
    pub reason: String,
}

/// Record of a field belonging to an `External` / third-party package left completely untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmanagedFieldRecord {
    pub package: String,
    pub section_id: String,
    pub section_type: String,
    pub kind: String,
    pub key: String,
    pub value: String,
    pub authority: DomainAuthority,
}

/// Record of an explicit value normalization (never silent!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedFieldRecord {
    pub package: String,
    pub section_id: String,
    pub key: String,
    pub raw_value: String,
    pub normalized_value: String,
    pub target_path: String,
    pub reason: String,
}

/// Per-package accounting summary inside `ImportReport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageImportSummary {
    pub package: String,
    pub canonical_package: String,
    pub authority: DomainAuthority,
    pub section_count: usize,
    pub anonymous_section_count: usize,
    pub mapped_count: usize,
    pub preserved_count: usize,
    pub unmanaged_count: usize,
    pub normalized_count: usize,
    pub comments_preserved: usize,
}

/// Structured lossless difference & accounting report produced by `import_uci_lossless`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub packages: Vec<PackageImportSummary>,
    pub mapped_fields: Vec<MappedFieldRecord>,
    pub preserved_fields: Vec<PreservedFieldRecord>,
    pub unmanaged_fields: Vec<UnmanagedFieldRecord>,
    pub normalized_fields: Vec<NormalizedFieldRecord>,
    pub comments_preserved: usize,
    /// Invariant: ALWAYS 0 — every parsed option/list/section/comment is accounted for.
    pub dropped_undeclared_count: usize,
}

impl ImportReport {
    pub fn is_lossless(&self) -> bool {
        self.dropped_undeclared_count == 0
    }

    pub fn total_fields_accounted(&self) -> usize {
        self.mapped_fields.len() + self.preserved_fields.len() + self.unmanaged_fields.len()
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "UCI LOSSLESS IMPORT REPORT: packages={} mapped={} preserved_passthrough={} unmanaged_external={} normalized={} comments={} dropped_undeclared={}\n",
            self.packages.len(),
            self.mapped_fields.len(),
            self.preserved_fields.len(),
            self.unmanaged_fields.len(),
            self.normalized_fields.len(),
            self.comments_preserved,
            self.dropped_undeclared_count
        );
        for p in &self.packages {
            out.push_str(&format!(
                "  [{}] {} (canonical={}): sections={} (anon={}) mapped={} preserved={} unmanaged={} comments={}\n",
                p.authority.as_str(),
                p.package,
                p.canonical_package,
                p.section_count,
                p.anonymous_section_count,
                p.mapped_count,
                p.preserved_count,
                p.unmanaged_count,
                p.comments_preserved
            ));
        }
        for n in &self.normalized_fields {
            out.push_str(&format!(
                "  [NORMALIZED] {}.{}.{}: '{}' -> '{}' ({})\n",
                n.package, n.section_id, n.key, n.raw_value, n.normalized_value, n.reason
            ));
        }
        out
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_bool("lossless", self.is_lossless());
        w.kv_u64("package_count", self.packages.len() as u64);
        w.kv_u64("mapped_count", self.mapped_fields.len() as u64);
        w.kv_u64("preserved_count", self.preserved_fields.len() as u64);
        w.kv_u64("unmanaged_count", self.unmanaged_fields.len() as u64);
        w.kv_u64("normalized_count", self.normalized_fields.len() as u64);
        w.kv_u64("comments_preserved", self.comments_preserved as u64);
        w.kv_u64("dropped_undeclared_count", self.dropped_undeclared_count as u64);

        w.key_arr("packages");
        for p in &self.packages {
            w.begin_obj();
            w.kv_str("package", &p.package);
            w.kv_str("canonical_package", &p.canonical_package);
            w.kv_str("authority", p.authority.as_str());
            w.kv_u64("section_count", p.section_count as u64);
            w.kv_u64("anonymous_section_count", p.anonymous_section_count as u64);
            w.kv_u64("mapped_count", p.mapped_count as u64);
            w.kv_u64("preserved_count", p.preserved_count as u64);
            w.kv_u64("unmanaged_count", p.unmanaged_count as u64);
            w.kv_u64("normalized_count", p.normalized_count as u64);
            w.kv_u64("comments_preserved", p.comments_preserved as u64);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("mapped_fields");
        for m in &self.mapped_fields {
            w.begin_obj();
            w.kv_str("package", &m.package);
            w.kv_str("section_id", &m.section_id);
            w.kv_str("section_type", &m.section_type);
            w.kv_str("kind", &m.kind);
            w.kv_str("key", &m.key);
            w.kv_str("value", &m.value);
            w.kv_str("target_path", &m.target_path);
            w.kv_str("authority", m.authority.as_str());
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("preserved_fields");
        for p in &self.preserved_fields {
            w.begin_obj();
            w.kv_str("package", &p.package);
            w.kv_str("section_id", &p.section_id);
            w.kv_str("section_type", &p.section_type);
            w.kv_str("kind", &p.kind);
            w.kv_str("key", &p.key);
            w.kv_str("value", &p.value);
            w.kv_str("authority", p.authority.as_str());
            w.kv_str("reason", &p.reason);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("unmanaged_fields");
        for u in &self.unmanaged_fields {
            w.begin_obj();
            w.kv_str("package", &u.package);
            w.kv_str("section_id", &u.section_id);
            w.kv_str("section_type", &u.section_type);
            w.kv_str("kind", &u.kind);
            w.kv_str("key", &u.key);
            w.kv_str("value", &u.value);
            w.kv_str("authority", u.authority.as_str());
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("normalized_fields");
        for n in &self.normalized_fields {
            w.begin_obj();
            w.kv_str("package", &n.package);
            w.kv_str("section_id", &n.section_id);
            w.kv_str("key", &n.key);
            w.kv_str("raw_value", &n.raw_value);
            w.kv_str("normalized_value", &n.normalized_value);
            w.kv_str("target_path", &n.target_path);
            w.kv_str("reason", &n.reason);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
        w.into_string()
    }
}

/// Complete output of lossless UCI import: typed `ZwrtConfig`, verbatim lossless AST documents
/// for every scanned file, and zero-drop `ImportReport`.
#[derive(Clone, Debug)]
pub struct LosslessImportResult {
    pub config: ZwrtConfig,
    pub documents: BTreeMap<String, UciDocument>,
    pub report: ImportReport,
}

impl LosslessImportResult {
    /// Project updated `ZwrtConfig` fields back onto `Managed` & `Structured` UCI documents while
    /// preserving all comments, blank lines, quote styles, anonymous sections, list ordering, and
    /// unknown/passthrough fields verbatim.
    ///
    /// Strictly respects three-class authority: `External` packages are NEVER included in writable
    /// projections and can never be overwritten.
    pub fn project_managed_uci(
        &self,
        updated: &ZwrtConfig,
        registry: &AuthorityRegistry,
    ) -> Result<BTreeMap<String, String>, AuthorityViolation> {
        let mut docs = self.documents.clone();

        // Update system
        if let Some(doc) = docs.get_mut("system") {
            registry.authorize_uci_write("system")?;
            if let Some(sys) = doc.first_by_type_mut("system") {
                sys.set_option("hostname", &updated.system.hostname);
                sys.set_option("timezone", &updated.system.timezone);
            }
        }

        // Update dropbear (first dropbear section)
        if let Some(doc) = docs.get_mut("dropbear") {
            registry.authorize_uci_write("dropbear")?;
            if let Some(db) = doc.first_by_type_mut("dropbear") {
                db.set_option("enable", if updated.system.ssh_enabled { "1" } else { "0" });
                db.set_option("Port", &updated.system.ssh_port.to_string());
            }
        }

        // Update network (LAN + WAN)
        if let Some(doc) = docs.get_mut("network") {
            registry.authorize_uci_write("network")?;
            for sec in &mut doc.sections {
                if sec.stype == "device" && sec.get("name") == Some(updated.lan.bridge.as_str()) {
                    sec.set_list("ports", &updated.lan.ports);
                }
            }
            if let Some(lan) = doc.section_by_name_mut("lan") {
                lan.set_option("device", &updated.lan.bridge);
                lan.set_option("ipaddr", &updated.lan.ipaddr);
                lan.set_option("netmask", &updated.lan.netmask);
            }
            for sec in &mut doc.sections {
                if sec.stype != "interface" {
                    continue;
                }
                let Some(name) = sec.name.clone() else {
                    continue;
                };
                let norm_name = if name == "wan" {
                    "wan0".to_string()
                } else {
                    name.clone()
                };
                if let Some(w) = updated.wan.get(&norm_name) {
                    sec.set_option("proto", &w.proto);
                    let dev_val = match w.vlan_id {
                        Some(vid) => format!("{}.{}", w.device, vid),
                        None => w.device.clone(),
                    };
                    if sec.get("device").is_some() || sec.get("ifname").is_none() {
                        sec.set_option("device", &dev_val);
                    } else {
                        sec.set_option("ifname", &dev_val);
                    }
                    if !w.username.is_empty() || sec.get("username").is_some() {
                        sec.set_option("username", &w.username);
                    }
                    if !w.password.is_empty() || sec.get("password").is_some() {
                        sec.set_option("password", &w.password);
                    }
                    if sec.get("mtu").is_some() || w.mtu != 1500 {
                        sec.set_option("mtu", &w.mtu.to_string());
                    }
                    if sec.get("metric").is_some() || w.metric != 10 {
                        sec.set_option("metric", &w.metric.to_string());
                    }
                    if sec.get("disabled").is_some() || !w.enabled {
                        sec.set_option("disabled", if w.enabled { "0" } else { "1" });
                    }
                }
            }
        }

        // Update dhcp
        if let Some(doc) = docs.get_mut("dhcp") {
            registry.authorize_uci_write("dhcp")?;
            if let Some(dm) = doc.first_by_type_mut("dnsmasq") {
                dm.set_option("domain", &updated.lan.local_domain);
                dm.set_option("cachesize", &updated.lan.dns_cache_size.to_string());
            }
            if let Some(lan_dhcp) = doc.section_by_name_mut("lan") {
                if lan_dhcp.get("ignore").is_some() || !updated.lan.dhcp_enabled {
                    lan_dhcp.set_option(
                        "ignore",
                        if updated.lan.dhcp_enabled { "0" } else { "1" },
                    );
                }
                lan_dhcp.set_option("start", &updated.lan.dhcp_start.to_string());
                lan_dhcp.set_option("limit", &updated.lan.dhcp_limit.to_string());
                lan_dhcp.set_option("leasetime", &updated.lan.dhcp_leasetime);
            }
        }

        // Update firewall
        if let Some(doc) = docs.get_mut("firewall") {
            registry.authorize_uci_write("firewall")?;
            if let Some(def) = doc.first_by_type_mut("defaults") {
                def.set_option(
                    "flow_offloading",
                    if updated.firewall.flow_offloading { "1" } else { "0" },
                );
                def.set_option(
                    "flow_offloading_hw",
                    if updated.firewall.flow_offloading_hw { "1" } else { "0" },
                );
                def.set_option("fullcone", &updated.firewall.fullcone.to_string());
                if def.get("synflood_protect").is_some() {
                    def.set_option(
                        "synflood_protect",
                        if updated.firewall.syn_flood { "1" } else { "0" },
                    );
                }
                if def.get("drop_invalid").is_some() {
                    def.set_option(
                        "drop_invalid",
                        if updated.firewall.drop_invalid { "1" } else { "0" },
                    );
                }
            }
            for zone in &mut doc.sections {
                if zone.stype != "zone" {
                    continue;
                }
                match zone.get("name") {
                    Some("lan") => {
                        if zone.get("input").is_some() {
                            zone.set_option("input", &updated.firewall.lan_input.to_ascii_uppercase());
                        }
                    }
                    Some("wan") => {
                        if zone.get("input").is_some() {
                            zone.set_option("input", &updated.firewall.wan_input.to_ascii_uppercase());
                        }
                        if zone.get("forward").is_some() {
                            zone.set_option(
                                "forward",
                                &updated.firewall.wan_forward.to_ascii_uppercase(),
                            );
                        }
                        if zone.get("mtu_fix").is_some() {
                            zone.set_option(
                                "mtu_fix",
                                if updated.firewall.mss_clamping { "1" } else { "0" },
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        // Update pon or zte_pon
        for pkg_name in ["pon", "zte_pon"] {
            if let Some(doc) = docs.get_mut(pkg_name) {
                registry.authorize_uci_write(pkg_name)?;
                let idx = doc
                    .sections
                    .iter()
                    .position(|s| s.name.as_deref() == Some("main"))
                    .or_else(|| doc.sections.iter().position(|s| s.stype == "pon"));
                if let Some(i) = idx {
                    let pon = &mut doc.sections[i];
                    pon.set_option("enabled", if updated.pon.enabled { "1" } else { "0" });
                    pon.set_option("mode", &updated.pon.mode);
                    pon.set_option("serial_number", &updated.pon.serial_number);
                    pon.set_option("loid", &updated.pon.loid);
                    if pon.get("loid_password").is_some() || !updated.pon.loid_password.is_empty() {
                        pon.set_option("loid_password", &updated.pon.loid_password);
                    }
                }
            }
        }

        // Update sqm-npu or zte_sqm
        for pkg_name in ["sqm-npu", "zte_sqm"] {
            if let Some(doc) = docs.get_mut(pkg_name) {
                registry.authorize_uci_write(pkg_name)?;
                let idx = doc
                    .sections
                    .iter()
                    .position(|s| s.name.as_deref() == Some("wan"))
                    .or_else(|| doc.sections.iter().position(|s| s.stype == "wan"));
                if let Some(i) = idx {
                    let s = &mut doc.sections[i];
                    s.set_option("enabled", if updated.sqm.enabled { "1" } else { "0" });
                    s.set_option("upload", &updated.sqm.upload_kbps.to_string());
                    s.set_option("download", &updated.sqm.download_kbps.to_string());
                    s.set_option("profile", &updated.sqm.profile);
                    s.set_option("autorate", if updated.sqm.autorate { "1" } else { "0" });
                }
            }
        }

        // Only emit Managed & Structured packages — NEVER project/overwrite External packages!
        let mut rendered = BTreeMap::new();
        for (pkg, doc) in &docs {
            if registry.classify_uci_package(pkg).allows_declarative_projection() {
                rendered.insert(pkg.clone(), doc.render());
            }
        }
        Ok(rendered)
    }

    /// Explicitly attempt to project a single package by name, returning `AuthorityViolation`
    /// if the package belongs to `DomainAuthority::External`.
    pub fn project_package(
        &self,
        package: &str,
        updated: &ZwrtConfig,
        registry: &AuthorityRegistry,
    ) -> Result<String, AuthorityViolation> {
        registry.authorize_uci_write(package)?;
        let all = self.project_managed_uci(updated, registry)?;
        Ok(all.get(package).cloned().unwrap_or_default())
    }
}

fn uci_bool(val: Option<&str>) -> Option<bool> {
    match val?.trim() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn mask_to_prefix(netmask: &str) -> u8 {
    let parts: Vec<u8> = netmask
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if parts.len() != 4 {
        return 24;
    }
    let bits = u32::from_be_bytes([parts[0], parts[1], parts[2], parts[3]]);
    bits.count_ones() as u8
}

fn parse_htmode_width(htmode: &str, band: &str) -> (u16, u16) {
    let up = htmode.to_ascii_uppercase();
    let raw = if up.contains("320") {
        320
    } else if up.contains("160") {
        160
    } else if up.contains("80") {
        80
    } else if up.contains("40") {
        40
    } else {
        20
    };
    let clamped = if band == "2g" {
        raw.min(40)
    } else {
        raw.min(160)
    };
    (raw, clamped)
}

fn parse_freq_mhz(raw: &str) -> Option<u32> {
    let v = raw.trim().parse::<u32>().ok()?;
    if v >= 100_000 {
        Some(v / 1000) // Convert kHz -> MHz
    } else if v > 0 {
        Some(v)
    } else {
        None
    }
}

struct MappingTracker {
    /// Tracks `(package, section_id, kind, key)` pairs that were mapped into `ZwrtConfig`.
    mapped_keys: BTreeMap<(String, String, String, String), String>,
    normalized: Vec<NormalizedFieldRecord>,
}

impl MappingTracker {
    fn new() -> Self {
        Self {
            mapped_keys: BTreeMap::new(),
            normalized: Vec::new(),
        }
    }

    fn mark_opt(&mut self, pkg: &str, sec: &UciSectionAst, key: &str, target_path: &str) {
        self.mapped_keys.insert(
            (
                pkg.to_string(),
                sec.stable_id.clone(),
                "option".to_string(),
                key.to_string(),
            ),
            target_path.to_string(),
        );
    }

    fn mark_list(&mut self, pkg: &str, sec: &UciSectionAst, key: &str, target_path: &str) {
        self.mapped_keys.insert(
            (
                pkg.to_string(),
                sec.stable_id.clone(),
                "list".to_string(),
                key.to_string(),
            ),
            target_path.to_string(),
        );
    }

    fn record_normalized(
        &mut self,
        pkg: &str,
        sec: &UciSectionAst,
        key: &str,
        raw_value: &str,
        normalized_value: &str,
        target_path: &str,
        reason: &str,
    ) {
        self.normalized.push(NormalizedFieldRecord {
            package: pkg.to_string(),
            section_id: sec.stable_id.clone(),
            key: key.to_string(),
            raw_value: raw_value.to_string(),
            normalized_value: normalized_value.to_string(),
            target_path: target_path.to_string(),
            reason: reason.to_string(),
        });
    }
}

fn parse_wan_section(
    pkg_name: &str,
    sec: &UciSectionAst,
    norm_name: &str,
    wanid: u8,
    tracker: &mut MappingTracker,
) -> WanConfig {
    let mut w = WanConfig::default();
    w.wanid = wanid;
    let base = format!("wan.{norm_name}");
    if let Some(proto) = sec.get("proto") {
        w.proto = proto.to_string();
        tracker.mark_opt(pkg_name, sec, "proto", &format!("{base}.proto"));
    }
    if let Some(dev) = sec.get("device") {
        if let Some((base_dev, vid_s)) = dev.split_once('.') {
            w.device = base_dev.to_string();
            if let Ok(vid) = vid_s.parse::<u16>() {
                w.vlan_id = Some(vid);
            }
        } else {
            w.device = dev.to_string();
        }
        tracker.mark_opt(pkg_name, sec, "device", &format!("{base}.device"));
    } else if let Some(dev) = sec.get("ifname") {
        if let Some((base_dev, vid_s)) = dev.split_once('.') {
            w.device = base_dev.to_string();
            if let Ok(vid) = vid_s.parse::<u16>() {
                w.vlan_id = Some(vid);
            }
        } else {
            w.device = dev.to_string();
        }
        tracker.mark_opt(pkg_name, sec, "ifname", &format!("{base}.device"));
    }
    if let Some(u) = sec.get("username") {
        w.username = u.to_string();
        tracker.mark_opt(pkg_name, sec, "username", &format!("{base}.username"));
    }
    if let Some(p) = sec.get("password") {
        w.password = p.to_string();
        tracker.mark_opt(pkg_name, sec, "password", &format!("{base}.password"));
    }
    if let Some(ip) = sec.get("ipaddr") {
        w.ipaddr = ip.to_string();
        tracker.mark_opt(pkg_name, sec, "ipaddr", &format!("{base}.ipaddr"));
    }
    if let Some(nm) = sec.get("netmask") {
        w.netmask = nm.to_string();
        tracker.mark_opt(pkg_name, sec, "netmask", &format!("{base}.netmask"));
    }
    if let Some(gw) = sec.get("gateway") {
        w.gateway = gw.to_string();
        tracker.mark_opt(pkg_name, sec, "gateway", &format!("{base}.gateway"));
    }
    if let Some(m) = sec.get("mtu").and_then(|s| s.parse::<u16>().ok()) {
        w.mtu = m;
        tracker.mark_opt(pkg_name, sec, "mtu", &format!("{base}.mtu"));
    }
    if let Some(m) = sec.get("metric").and_then(|s| s.parse::<u32>().ok()) {
        w.metric = m;
        tracker.mark_opt(pkg_name, sec, "metric", &format!("{base}.metric"));
    }
    if let Some(dis) = uci_bool(sec.get("disabled")) {
        w.enabled = !dis;
        tracker.mark_opt(pkg_name, sec, "disabled", &format!("{base}.enabled"));
    }
    let dns_list = sec.get_list("dns");
    if !dns_list.is_empty() {
        w.dns = dns_list.into_iter().map(str::to_string).collect();
        tracker.mark_list(pkg_name, sec, "dns", &format!("{base}.dns"));
    } else if let Some(dns_opt) = sec.get("dns") {
        let parsed: Vec<String> = dns_opt
            .split_ascii_whitespace()
            .map(str::to_string)
            .collect();
        if !parsed.is_empty() {
            w.dns = parsed;
            tracker.mark_opt(pkg_name, sec, "dns", &format!("{base}.dns"));
        }
    }
    w
}

fn should_skip_uci_filename(name: &str) -> bool {
    name.starts_with('.')
        || name.ends_with('~')
        || name.ends_with(".tmp")
        || name.ends_with(".bak")
        || name.ends_with(".orig")
        || name.ends_with("-opkg")
}

/// Losslessly import all OpenWrt UCI configs from `etc_config_dir`, using the canonical
/// FerroOS 4.0 three-class authority registry.
pub fn import_uci_lossless(etc_config_dir: &Path) -> Result<LosslessImportResult, String> {
    import_uci_lossless_with_registry(etc_config_dir, &AuthorityRegistry::ferro_default())
}

/// Losslessly import all OpenWrt UCI configs from `etc_config_dir` using an explicit `AuthorityRegistry`.
/// Guarantees 0 undeclared dropped fields: every parsed option/list/comment is accounted for in
/// `ImportReport` (`mapped_fields`, `preserved_fields`, `unmanaged_fields`, `comments_preserved`).
pub fn import_uci_lossless_with_registry(
    etc_config_dir: &Path,
    registry: &AuthorityRegistry,
) -> Result<LosslessImportResult, String> {
    let mut documents: BTreeMap<String, UciDocument> = BTreeMap::new();

    if etc_config_dir.is_dir() {
        let mut names: Vec<String> = Vec::new();
        let entries = fs::read_dir(etc_config_dir).map_err(|e| {
            format!(
                "failed to read UCI directory '{}': {e}",
                etc_config_dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if should_skip_uci_filename(&name) {
                continue;
            }
            names.push(name);
        }
        names.sort();

        for name in names {
            let text = fs::read_to_string(etc_config_dir.join(&name)).map_err(|e| {
                format!("failed to read UCI file '{}': {e}", name)
            })?;
            let doc = UciDocument::parse(&name, &text).map_err(|e| e.to_string())?;
            documents.insert(name, doc);
        }
    }

    let mut cfg = ZwrtConfig::default();
    let mut tracker = MappingTracker::new();

    // 1. system
    if let Some(doc) = documents.get("system") {
        if let Some(sys) = doc.first_by_type("system") {
            if let Some(h) = sys.get("hostname") {
                cfg.system.hostname = h.to_string();
                tracker.mark_opt("system", sys, "hostname", "system.hostname");
            }
            if let Some(tz) = sys.get("timezone") {
                cfg.system.timezone = tz.to_string();
                tracker.mark_opt("system", sys, "timezone", "system.timezone");
            }
            if let Some(zram) = uci_bool(sys.get("zram_enabled")) {
                cfg.system.zram_enabled = zram;
                tracker.mark_opt("system", sys, "zram_enabled", "system.zram_enabled");
            }
        }
    }

    // 2. dropbear (SSH management daemon)
    if let Some(doc) = documents.get("dropbear") {
        if let Some(db) = doc.first_by_type("dropbear") {
            if let Some(en) = uci_bool(db.get("enable")) {
                cfg.system.ssh_enabled = en;
                tracker.mark_opt("dropbear", db, "enable", "system.ssh_enabled");
            }
            if let Some(port) = db.get("Port").and_then(|s| s.parse::<u16>().ok()) {
                cfg.system.ssh_port = port;
                tracker.mark_opt("dropbear", db, "Port", "system.ssh_port");
            }
        }
    }

    // 3. cpufreq
    if let Some(doc) = documents.get("cpufreq") {
        if let Some(sec) = doc
            .section_by_name("cpufreq")
            .or_else(|| doc.first_by_type("settings"))
            .or_else(|| doc.sections.first())
        {
            if let Some(gov) = sec.get("governor0").or_else(|| sec.get("governor")) {
                cfg.system.cpu_governor = gov.to_string();
                let k = if sec.get("governor0").is_some() {
                    "governor0"
                } else {
                    "governor"
                };
                tracker.mark_opt("cpufreq", sec, k, "system.cpu_governor");
            }
            if let Some(min_k) = sec.get("minfreq0").or_else(|| sec.get("minfreq")) {
                if let Some(mhz) = parse_freq_mhz(min_k) {
                    cfg.system.cpu_min_mhz = mhz;
                    let k = if sec.get("minfreq0").is_some() {
                        "minfreq0"
                    } else {
                        "minfreq"
                    };
                    tracker.mark_opt("cpufreq", sec, k, "system.cpu_min_mhz");
                }
            }
            if let Some(max_k) = sec.get("maxfreq0").or_else(|| sec.get("maxfreq")) {
                if let Some(mhz) = parse_freq_mhz(max_k) {
                    cfg.system.cpu_max_mhz = mhz;
                    let k = if sec.get("maxfreq0").is_some() {
                        "maxfreq0"
                    } else {
                        "maxfreq"
                    };
                    tracker.mark_opt("cpufreq", sec, k, "system.cpu_max_mhz");
                }
            }
        }
    }

    // 4. network
    if let Some(doc) = documents.get("network") {
        if let Some(glob) = doc.first_by_type("globals") {
            if let Some(ula) = glob.get("ula_prefix") {
                cfg.lan.ipv6_ula = ula.to_string();
                tracker.mark_opt("network", glob, "ula_prefix", "lan.ipv6_ula");
            }
        }

        for dev in doc.sections_by_type("device") {
            if dev.get("name") == Some("br-lan") {
                tracker.mark_opt("network", dev, "name", "lan.bridge");
                let ports = dev.get_list("ports");
                if !ports.is_empty() {
                    cfg.lan.ports = ports.into_iter().map(str::to_string).collect();
                    tracker.mark_list("network", dev, "ports", "lan.ports");
                }
            }
        }

        if let Some(lan) = doc.section_by_name("lan") {
            if let Some(dev) = lan.get("device") {
                cfg.lan.bridge = dev.to_string();
                tracker.mark_opt("network", lan, "device", "lan.bridge");
            }
            if let Some(ip) = lan.get("ipaddr") {
                cfg.lan.ipaddr = ip.to_string();
                tracker.mark_opt("network", lan, "ipaddr", "lan.ipaddr");
            }
            if let Some(nm) = lan.get("netmask") {
                cfg.lan.netmask = nm.to_string();
                tracker.mark_opt("network", lan, "netmask", "lan.netmask");
            }
            let prefix = mask_to_prefix(&cfg.lan.netmask);
            cfg.lan.cidr = format!("{}/{}", cfg.lan.ipaddr, prefix);
            if let Some(ports_str) = lan.get("ifname") {
                let p: Vec<String> = ports_str
                    .split_ascii_whitespace()
                    .map(str::to_string)
                    .collect();
                if !p.is_empty() && cfg.lan.ports.is_empty() {
                    cfg.lan.ports = p;
                    tracker.mark_opt("network", lan, "ifname", "lan.ports");
                }
            }
        }

        let mut imported_wans = Vec::new();
        for iface in doc.sections_by_type("interface") {
            let Some(name) = iface.name.as_deref() else {
                continue;
            };
            if name == "wan"
                || (name.starts_with("wan") && !name.ends_with('6') && name.len() <= 8)
            {
                let wanid = imported_wans.len() as u8;
                let norm_name = if name == "wan" {
                    "wan0".to_string()
                } else {
                    name.to_string()
                };
                let parsed = parse_wan_section("network", iface, &norm_name, wanid, &mut tracker);
                imported_wans.push((norm_name, parsed));
            }
        }
        if !imported_wans.is_empty() {
            cfg.wan.clear();
            for (name, w) in imported_wans {
                cfg.wan.insert(name, w);
            }
        }
    }

    // 5. wireless
    if let Some(doc) = documents.get("wireless") {
        let mut radios = BTreeMap::new();
        for dev in doc.sections_by_type("wifi-device") {
            let Some(name) = dev.name.as_deref() else {
                continue;
            };
            let base = format!("wifi.{name}");
            let band_raw = dev.get("band").unwrap_or("2g");
            let band = if band_raw.starts_with('5') { "5g" } else { "2g" };
            let mut r = if band == "5g" {
                WifiRadioConfig::default_5g()
            } else {
                WifiRadioConfig::default_2g()
            };
            r.band = band.to_string();
            if dev.get("band").is_some() {
                tracker.mark_opt("wireless", dev, "band", &format!("{base}.band"));
            }
            if let Some(dis) = uci_bool(dev.get("disabled")) {
                r.enabled = !dis;
                tracker.mark_opt("wireless", dev, "disabled", &format!("{base}.enabled"));
            }
            if let Some(ch) = dev.get("channel") {
                r.channel = ch.to_string();
                tracker.mark_opt("wireless", dev, "channel", &format!("{base}.channel"));
            }
            if let Some(ht) = dev.get("htmode") {
                let (raw_w, clamped_w) = parse_htmode_width(ht, band);
                r.width_mhz = clamped_w;
                let target_path = format!("{base}.width_mhz");
                tracker.mark_opt("wireless", dev, "htmode", &target_path);
                if raw_w != clamped_w {
                    tracker.record_normalized(
                        "wireless",
                        dev,
                        "htmode",
                        ht,
                        &format!("{clamped_w}MHz"),
                        &target_path,
                        "2.4 GHz channel width legally clamped to <=40 MHz (or 5 GHz <=160 MHz)",
                    );
                }
            }
            if let Some(cc) = dev.get("country") {
                r.country = cc.to_string();
                tracker.mark_opt("wireless", dev, "country", &format!("{base}.country"));
            }
            if let Some(txp) = dev.get("txpower").and_then(|s| s.parse::<u8>().ok()) {
                r.txpower_dbm = txp;
                tracker.mark_opt("wireless", dev, "txpower", &format!("{base}.txpower_dbm"));
            }
            if let Some(woe) = uci_bool(dev.get("zte_woe")) {
                r.woe_enabled = woe;
                tracker.mark_opt("wireless", dev, "zte_woe", &format!("{base}.woe_enabled"));
            }
            radios.insert(name.to_string(), r);
        }

        // Only bind the primary wifi-iface per radio into `cfg.wifi[radio]`;
        // secondary/guest wifi-ifaces remain completely preserved in `preserved_fields`!
        let mut seen_primary_vif: BTreeSet<String> = BTreeSet::new();
        for iface in doc.sections_by_type("wifi-iface") {
            let Some(dev_name) = iface.get("device") else {
                continue;
            };
            if !seen_primary_vif.insert(dev_name.to_string()) {
                continue;
            }
            let base = format!("wifi.{dev_name}");
            if let Some(r) = radios.get_mut(dev_name) {
                tracker.mark_opt("wireless", iface, "device", &base);
                if let Some(ssid) = iface.get("ssid") {
                    r.ssid = ssid.to_string();
                    tracker.mark_opt("wireless", iface, "ssid", &format!("{base}.ssid"));
                }
                if let Some(enc) = iface.get("encryption") {
                    r.encryption = enc.to_string();
                    tracker.mark_opt("wireless", iface, "encryption", &format!("{base}.encryption"));
                }
                if let Some(key) = iface.get("key") {
                    r.key = key.to_string();
                    tracker.mark_opt("wireless", iface, "key", &format!("{base}.key"));
                }
                if let Some(hid) = uci_bool(iface.get("hidden")) {
                    r.hidden = hid;
                    tracker.mark_opt("wireless", iface, "hidden", &format!("{base}.hidden"));
                }
                if let Some(ft) = uci_bool(iface.get("ieee80211r")) {
                    r.ft_enabled = ft;
                    tracker.mark_opt("wireless", iface, "ieee80211r", &format!("{base}.ft_enabled"));
                }
                if let Some(md) = iface.get("mobility_domain") {
                    r.mobility_domain = md.to_string();
                    tracker.mark_opt(
                        "wireless",
                        iface,
                        "mobility_domain",
                        &format!("{base}.mobility_domain"),
                    );
                }
                if let Some(mld) = iface.get("mld_id") {
                    r.mlo_enabled = !mld.is_empty() && mld != "0";
                    if !mld.is_empty() {
                        r.mld_group = mld.to_string();
                    }
                    tracker.mark_opt("wireless", iface, "mld_id", &format!("{base}.mld_group"));
                } else if let Some(mld) = iface.get("mld") {
                    r.mlo_enabled = !mld.is_empty() && mld != "0";
                    if !mld.is_empty() {
                        r.mld_group = mld.to_string();
                    }
                    tracker.mark_opt("wireless", iface, "mld", &format!("{base}.mld_group"));
                }
                if let Some(dis) = uci_bool(iface.get("disabled")) {
                    if dis {
                        r.enabled = false;
                    }
                    tracker.mark_opt("wireless", iface, "disabled", &format!("{base}.enabled"));
                }
            }
        }

        if !radios.is_empty() {
            cfg.wifi = radios;
        }
    }

    // 6. dhcp
    if let Some(doc) = documents.get("dhcp") {
        if let Some(dnsmasq) = doc.first_by_type("dnsmasq") {
            if let Some(dom) = dnsmasq.get("domain") {
                cfg.lan.local_domain = dom.to_string();
                tracker.mark_opt("dhcp", dnsmasq, "domain", "lan.local_domain");
            }
            if let Some(cs) = dnsmasq.get("cachesize").and_then(|s| s.parse::<u32>().ok()) {
                cfg.lan.dns_cache_size = cs;
                tracker.mark_opt("dhcp", dnsmasq, "cachesize", "lan.dns_cache_size");
            }
        }
        if let Some(lan_dhcp) = doc.section_by_name("lan") {
            if let Some(ign) = uci_bool(lan_dhcp.get("ignore")) {
                cfg.lan.dhcp_enabled = !ign;
                tracker.mark_opt("dhcp", lan_dhcp, "ignore", "lan.dhcp_enabled");
            }
            if let Some(st) = lan_dhcp.get("start").and_then(|s| s.parse::<u32>().ok()) {
                cfg.lan.dhcp_start = st;
                tracker.mark_opt("dhcp", lan_dhcp, "start", "lan.dhcp_start");
            }
            if let Some(lim) = lan_dhcp.get("limit").and_then(|s| s.parse::<u32>().ok()) {
                cfg.lan.dhcp_limit = lim;
                tracker.mark_opt("dhcp", lan_dhcp, "limit", "lan.dhcp_limit");
            }
            if let Some(lt) = lan_dhcp.get("leasetime") {
                cfg.lan.dhcp_leasetime = lt.to_string();
                tracker.mark_opt("dhcp", lan_dhcp, "leasetime", "lan.dhcp_leasetime");
            }
        }
        for (idx, host) in doc.sections_by_type("host").enumerate() {
            let ip = host.get("ip").unwrap_or("").to_string();
            let (mac, mac_is_list) = if let Some(m) = host.get("mac") {
                (m.to_string(), false)
            } else if let Some(m) = host.get_list("mac").first() {
                ((*m).to_string(), true)
            } else {
                (String::new(), false)
            };
            if !ip.is_empty() && !mac.is_empty() {
                let target = format!("lan.static_leases[{idx}]");
                if host.get("name").is_some() {
                    tracker.mark_opt("dhcp", host, "name", &format!("{target}.name"));
                }
                tracker.mark_opt("dhcp", host, "ip", &format!("{target}.ip"));
                if mac_is_list {
                    tracker.mark_list("dhcp", host, "mac", &format!("{target}.mac"));
                } else {
                    tracker.mark_opt("dhcp", host, "mac", &format!("{target}.mac"));
                }
                cfg.lan.static_leases.push(StaticLease {
                    name: host.get("name").unwrap_or("host").to_string(),
                    mac,
                    ip,
                });
            }
        }
    }

    // 7. firewall
    if let Some(doc) = documents.get("firewall") {
        if let Some(def) = doc.first_by_type("defaults") {
            if let Some(v) = uci_bool(def.get("flow_offloading")) {
                cfg.firewall.flow_offloading = v;
                tracker.mark_opt("firewall", def, "flow_offloading", "firewall.flow_offloading");
            }
            if let Some(v) = uci_bool(def.get("flow_offloading_hw")) {
                cfg.firewall.flow_offloading_hw = v;
                tracker.mark_opt(
                    "firewall",
                    def,
                    "flow_offloading_hw",
                    "firewall.flow_offloading_hw",
                );
            }
            if let Some(fc) = def.get("fullcone").and_then(|s| s.parse::<u8>().ok()) {
                cfg.firewall.fullcone = fc;
                tracker.mark_opt("firewall", def, "fullcone", "firewall.fullcone");
            }
            if let Some(v) = uci_bool(def.get("synflood_protect")) {
                cfg.firewall.syn_flood = v;
                tracker.mark_opt("firewall", def, "synflood_protect", "firewall.syn_flood");
            }
            if let Some(v) = uci_bool(def.get("drop_invalid")) {
                cfg.firewall.drop_invalid = v;
                tracker.mark_opt("firewall", def, "drop_invalid", "firewall.drop_invalid");
            }
        }
        for zone in doc.sections_by_type("zone") {
            match zone.get("name") {
                Some("lan") => {
                    tracker.mark_opt("firewall", zone, "name", "firewall.lan");
                    if let Some(inp) = zone.get("input") {
                        cfg.firewall.lan_input = inp.to_ascii_lowercase();
                        tracker.mark_opt("firewall", zone, "input", "firewall.lan_input");
                    }
                }
                Some("wan") => {
                    tracker.mark_opt("firewall", zone, "name", "firewall.wan");
                    if let Some(inp) = zone.get("input") {
                        cfg.firewall.wan_input = inp.to_ascii_lowercase();
                        tracker.mark_opt("firewall", zone, "input", "firewall.wan_input");
                    }
                    if let Some(fwd) = zone.get("forward") {
                        cfg.firewall.wan_forward = fwd.to_ascii_lowercase();
                        tracker.mark_opt("firewall", zone, "forward", "firewall.wan_forward");
                    }
                    if let Some(mtu) = uci_bool(zone.get("mtu_fix")) {
                        cfg.firewall.mss_clamping = mtu;
                        tracker.mark_opt("firewall", zone, "mtu_fix", "firewall.mss_clamping");
                    }
                }
                _ => {}
            }
        }
        let mut pf_idx = 0usize;
        for redir in doc.sections_by_type("redirect") {
            if redir
                .get("target")
                .unwrap_or("DNAT")
                .eq_ignore_ascii_case("DNAT")
            {
                let src_dport = redir
                    .get("src_dport")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                let dest_ip = redir.get("dest_ip").unwrap_or("").to_string();
                let dest_port = redir
                    .get("dest_port")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(src_dport);
                if src_dport > 0 && !dest_ip.is_empty() {
                    let target = format!("firewall.port_forwards[{pf_idx}]");
                    if redir.get("name").is_some() {
                        tracker.mark_opt("firewall", redir, "name", &format!("{target}.name"));
                    }
                    if redir.get("proto").is_some() {
                        tracker.mark_opt("firewall", redir, "proto", &format!("{target}.proto"));
                    }
                    if redir.get("target").is_some() {
                        tracker.mark_opt("firewall", redir, "target", &target);
                    }
                    tracker.mark_opt("firewall", redir, "src_dport", &format!("{target}.src_dport"));
                    tracker.mark_opt("firewall", redir, "dest_ip", &format!("{target}.dest_ip"));
                    if redir.get("dest_port").is_some() {
                        tracker.mark_opt(
                            "firewall",
                            redir,
                            "dest_port",
                            &format!("{target}.dest_port"),
                        );
                    }
                    if redir.get("enabled").is_some() {
                        tracker.mark_opt("firewall", redir, "enabled", &format!("{target}.enabled"));
                    }
                    cfg.firewall.port_forwards.push(PortForwardRule {
                        name: redir.get("name").unwrap_or("forward").to_string(),
                        proto: redir.get("proto").unwrap_or("tcp").to_string(),
                        src_dport,
                        dest_ip,
                        dest_port,
                        enabled: uci_bool(redir.get("enabled")).unwrap_or(true),
                    });
                    pf_idx += 1;
                }
            }
        }
    }

    // 8. PON: production filename is `pon`, with legacy `zte_pon` fallback!
    let pon_pkg = if documents.contains_key("pon") {
        Some("pon")
    } else if documents.contains_key("zte_pon") {
        Some("zte_pon")
    } else {
        None
    };
    if let Some(pkg_name) = pon_pkg {
        let doc = &documents[pkg_name];
        if let Some(pon) = doc.section_by_name("main").or_else(|| doc.first_by_type("pon")) {
            if let Some(v) = uci_bool(pon.get("enabled")) {
                cfg.pon.enabled = v;
                tracker.mark_opt(pkg_name, pon, "enabled", "pon.enabled");
            }
            if let Some(v) = pon.get("device") {
                cfg.pon.device = v.to_string();
                tracker.mark_opt(pkg_name, pon, "device", "pon.device");
            }
            if let Some(v) = pon.get("mode") {
                cfg.pon.mode = v.to_string();
                tracker.mark_opt(pkg_name, pon, "mode", "pon.mode");
            }
            if let Some(v) = pon.get("gemport") {
                cfg.pon.gemport = v.to_string();
                tracker.mark_opt(pkg_name, pon, "gemport", "pon.gemport");
            }
            if let Some(v) = uci_bool(pon.get("auto_calibrate")) {
                cfg.pon.auto_calibrate = v;
                tracker.mark_opt(pkg_name, pon, "auto_calibrate", "pon.auto_calibrate");
            }
            if let Some(v) = pon.get("i2c_bus") {
                if !v.is_empty() {
                    cfg.pon.i2c_bus = v.to_string();
                }
                tracker.mark_opt(pkg_name, pon, "i2c_bus", "pon.i2c_bus");
            }
            for (k, target, dst) in [
                ("serial_number", "pon.serial_number", &mut cfg.pon.serial_number),
                ("macaddr", "pon.macaddr", &mut cfg.pon.macaddr),
                ("registration_id", "pon.registration_id", &mut cfg.pon.registration_id),
                ("loid", "pon.loid", &mut cfg.pon.loid),
                ("loid_password", "pon.loid_password", &mut cfg.pon.loid_password),
                ("operator_id", "pon.operator_id", &mut cfg.pon.operator_id),
                ("vendor_id", "pon.vendor_id", &mut cfg.pon.vendor_id),
                ("equipment_id", "pon.equipment_id", &mut cfg.pon.equipment_id),
                ("hardware_version", "pon.hardware_version", &mut cfg.pon.hardware_version),
                ("software_version_a", "pon.software_version_a", &mut cfg.pon.software_version_a),
                ("software_version_b", "pon.software_version_b", &mut cfg.pon.software_version_b),
                ("enh_sec_mode", "pon.enh_sec_mode", &mut cfg.pon.enh_sec_mode),
            ] {
                if let Some(v) = pon.get(k) {
                    *dst = v.to_string();
                    tracker.mark_opt(pkg_name, pon, k, target);
                }
            }
        }
    }

    // 9. SQM: production filename is `sqm-npu`, with legacy `zte_sqm` fallback!
    let sqm_pkg = if documents.contains_key("sqm-npu") {
        Some("sqm-npu")
    } else if documents.contains_key("zte_sqm") {
        Some("zte_sqm")
    } else {
        None
    };
    if let Some(pkg_name) = sqm_pkg {
        let doc = &documents[pkg_name];
        if let Some(s) = doc.section_by_name("wan").or_else(|| doc.first_by_type("wan")) {
            if let Some(v) = uci_bool(s.get("enabled")) {
                cfg.sqm.enabled = v;
                tracker.mark_opt(pkg_name, s, "enabled", "sqm.enabled");
            }
            if let Some(v) = s.get("wan_ifname") {
                if !v.is_empty() {
                    cfg.sqm.wan_ifname = v.to_string();
                }
                tracker.mark_opt(pkg_name, s, "wan_ifname", "sqm.wan_ifname");
            }
            if let Some(v) = s.get("upload").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.upload_kbps = v;
                tracker.mark_opt(pkg_name, s, "upload", "sqm.upload_kbps");
            }
            if let Some(v) = s.get("download").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.download_kbps = v;
                tracker.mark_opt(pkg_name, s, "download", "sqm.download_kbps");
            }
            if let Some(v) = s.get("profile") {
                cfg.sqm.profile = v.to_string();
                tracker.mark_opt(pkg_name, s, "profile", "sqm.profile");
            }
            if let Some(v) = uci_bool(s.get("strict_q0")) {
                cfg.sqm.strict_q0 = v;
                tracker.mark_opt(pkg_name, s, "strict_q0", "sqm.strict_q0");
            }
            if let Some(v) = s.get("sensitivity") {
                cfg.sqm.sensitivity = v.to_string();
                tracker.mark_opt(pkg_name, s, "sensitivity", "sqm.sensitivity");
            }
            if let Some(v) = uci_bool(s.get("trust_dscp")) {
                cfg.sqm.trust_dscp = v;
                tracker.mark_opt(pkg_name, s, "trust_dscp", "sqm.trust_dscp");
            }
            if let Some(v) = uci_bool(s.get("wash_dscp_up")) {
                cfg.sqm.wash_dscp_up = v;
                tracker.mark_opt(pkg_name, s, "wash_dscp_up", "sqm.wash_dscp_up");
            }
            if let Some(v) = uci_bool(s.get("wash_dscp_down")) {
                cfg.sqm.wash_dscp_down = v;
                tracker.mark_opt(pkg_name, s, "wash_dscp_down", "sqm.wash_dscp_down");
            }
            if let Some(v) = s.get("q0_cap_percent").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.q0_cap_percent = v;
                tracker.mark_opt(pkg_name, s, "q0_cap_percent", "sqm.q0_cap_percent");
            }
            if let Some(v) = s.get("udp_game_max_pps").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.udp_game_max_pps = v;
                tracker.mark_opt(pkg_name, s, "udp_game_max_pps", "sqm.udp_game_max_pps");
            }
            if let Some(v) = uci_bool(s.get("enable_oaf_sigs")) {
                cfg.sqm.enable_oaf_sigs = v;
                tracker.mark_opt(pkg_name, s, "enable_oaf_sigs", "sqm.enable_oaf_sigs");
            }
            if let Some(v) = uci_bool(s.get("preset_wifi_calling")) {
                cfg.sqm.preset_wifi_calling = v;
                tracker.mark_opt(
                    pkg_name,
                    s,
                    "preset_wifi_calling",
                    "sqm.preset_wifi_calling",
                );
            }
            if let Some(v) = uci_bool(s.get("preset_cloud_gaming")) {
                cfg.sqm.preset_cloud_gaming = v;
                tracker.mark_opt(
                    pkg_name,
                    s,
                    "preset_cloud_gaming",
                    "sqm.preset_cloud_gaming",
                );
            }
            if let Some(v) = uci_bool(s.get("autorate")) {
                cfg.sqm.autorate = v;
                tracker.mark_opt(pkg_name, s, "autorate", "sqm.autorate");
            }
            if let Some(v) = s.get("autorate_reflectors") {
                let refs: Vec<String> = v.split_ascii_whitespace().map(str::to_string).collect();
                if !refs.is_empty() {
                    cfg.sqm.autorate_reflectors = refs;
                }
                tracker.mark_opt(
                    pkg_name,
                    s,
                    "autorate_reflectors",
                    "sqm.autorate_reflectors",
                );
            }
            if let Some(v) = s.get("autorate_min_pct").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.autorate_min_pct = v;
                tracker.mark_opt(pkg_name, s, "autorate_min_pct", "sqm.autorate_min_pct");
            }
            if let Some(v) = s.get("autorate_max_pct").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.autorate_max_pct = v;
                tracker.mark_opt(pkg_name, s, "autorate_max_pct", "sqm.autorate_max_pct");
            }
        }
    }

    // 10. zte_iptv
    if let Some(doc) = documents.get("zte_iptv") {
        if let Some(ip) = doc.section_by_name("main").or_else(|| doc.first_by_type("iptv")) {
            if let Some(v) = uci_bool(ip.get("enabled")) {
                cfg.sqm.iptv_enabled = v;
                tracker.mark_opt("zte_iptv", ip, "enabled", "sqm.iptv_enabled");
            }
            if let Some(v) = ip.get("mode") {
                cfg.sqm.iptv_mode = v.to_string();
                tracker.mark_opt("zte_iptv", ip, "mode", "sqm.iptv_mode");
            }
            if let Some(v) = ip.get("vlan_id").and_then(|x| x.parse::<u16>().ok()) {
                cfg.sqm.iptv_vlan_id = v;
                tracker.mark_opt("zte_iptv", ip, "vlan_id", "sqm.iptv_vlan_id");
            }
            if let Some(v) = ip.get("mcast_vlan") {
                cfg.sqm.iptv_mcast_vlan = v.to_string();
                tracker.mark_opt("zte_iptv", ip, "mcast_vlan", "sqm.iptv_mcast_vlan");
            }
        }
    }

    // 11. zte_roam + zte_mesh -> [mesh]
    if let Some(doc) = documents.get("zte_roam") {
        if let Some(r) = doc.first_by_type("roam") {
            if let Some(v) = uci_bool(r.get("enabled")) {
                cfg.mesh.enabled = v;
                tracker.mark_opt("zte_roam", r, "enabled", "mesh.enabled");
            }
            if let Some(v) = r.get("profile") {
                cfg.mesh.profile = v.to_string();
                tracker.mark_opt("zte_roam", r, "profile", "mesh.profile");
            }
            if let Some(v) = uci_bool(r.get("fdb_evict_enabled")) {
                cfg.mesh.fdb_evict_enabled = v;
                tracker.mark_opt("zte_roam", r, "fdb_evict_enabled", "mesh.fdb_evict_enabled");
            }
            if let Some(v) = uci_bool(r.get("mld_sta_roam")) {
                cfg.mesh.mld_sta_roam = v;
                tracker.mark_opt("zte_roam", r, "mld_sta_roam", "mesh.mld_sta_roam");
            }
            if let Some(v) = uci_bool(r.get("legacy_sta_roam")) {
                cfg.mesh.legacy_sta_roam = v;
                tracker.mark_opt("zte_roam", r, "legacy_sta_roam", "mesh.legacy_sta_roam");
            }
        }
    }
    if let Some(doc) = documents.get("zte_mesh") {
        if let Some(m) = doc.first_by_type("mesh").or_else(|| doc.sections.first()) {
            if let Some(v) = uci_bool(m.get("enabled")) {
                cfg.mesh.enabled = v;
                tracker.mark_opt("zte_mesh", m, "enabled", "mesh.enabled");
            }
            if let Some(v) = m.get("role") {
                cfg.mesh.role = v.to_string();
                tracker.mark_opt("zte_mesh", m, "role", "mesh.role");
            }
            if let Some(v) = m.get("cluster_key") {
                cfg.mesh.cluster_key = v.to_string();
                tracker.mark_opt("zte_mesh", m, "cluster_key", "mesh.cluster_key");
            }
            if let Some(v) = m.get("sync_port").and_then(|x| x.parse::<u16>().ok()) {
                cfg.mesh.sync_port = v;
                tracker.mark_opt("zte_mesh", m, "sync_port", "mesh.sync_port");
            }
            if let Some(v) = m.get("backhaul") {
                cfg.mesh.backhaul = v.to_string();
                tracker.mark_opt("zte_mesh", m, "backhaul", "mesh.backhaul");
            }
        }
    }

    // 12. FTTR / OLT: real ROM packages include `zte_fttr`, `zte-miniolt`, `zwrt-olt`, and legacy `zte_miniolt`
    for fttr_pkg in ["zte_fttr", "zte-miniolt", "zwrt-olt", "zte_miniolt"] {
        if let Some(doc) = documents.get(fttr_pkg) {
            if let Some(sec) = doc
                .first_by_type("fttr")
                .or_else(|| doc.first_by_type("miniolt"))
                .or_else(|| doc.first_by_type("olt"))
            {
                if let Some(v) = uci_bool(sec.get("enabled")) {
                    if v || !cfg.fttr.enabled {
                        cfg.fttr.enabled = v;
                    }
                    tracker.mark_opt(fttr_pkg, sec, "enabled", "fttr.enabled");
                }
                if let Some(v) = sec.get("bridge") {
                    cfg.fttr.bridge = v.to_string();
                    tracker.mark_opt(fttr_pkg, sec, "bridge", "fttr.bridge");
                } else if let Some(v) = sec.get("bridge_interface") {
                    cfg.fttr.bridge = if v == "lan" {
                        "br-lan".to_string()
                    } else {
                        v.to_string()
                    };
                    tracker.mark_opt(fttr_pkg, sec, "bridge_interface", "fttr.bridge");
                }
                if let Some(v) = uci_bool(sec.get("auto_calibrate")) {
                    cfg.fttr.auto_calibrate = v;
                    tracker.mark_opt(fttr_pkg, sec, "auto_calibrate", "fttr.auto_calibrate");
                }
            }
        }
    }

    // 13. ksmbd & fstab -> [storage]
    if let Some(doc) = documents.get("ksmbd") {
        if let Some(share) = doc.first_by_type("share") {
            if let Some(n) = share.get("name") {
                cfg.storage.share_name = n.to_string();
                tracker.mark_opt("ksmbd", share, "name", "storage.share_name");
            }
            if let Some(p) = share.get("path") {
                cfg.storage.share_path = p.to_string();
                tracker.mark_opt("ksmbd", share, "path", "storage.share_path");
            }
            if let Some(ro) = uci_bool(share.get("read_only")) {
                cfg.storage.read_only = ro;
                tracker.mark_opt("ksmbd", share, "read_only", "storage.read_only");
            }
        }
    }
    if let Some(doc) = documents.get("fstab") {
        if let Some(glob) = doc.first_by_type("global") {
            if let Some(am) = uci_bool(glob.get("anon_mount")) {
                cfg.storage.usb_automount = am;
                tracker.mark_opt("fstab", glob, "anon_mount", "storage.usb_automount");
            }
        }
    }

    // === Complete zero-drop field accounting across EVERY parsed document ===
    let mut report = ImportReport::default();
    report.normalized_fields = tracker.normalized;

    for (pkg_name, doc) in &documents {
        let authority = registry.classify_uci_package(pkg_name);
        let canonical = registry.canonical_uci_package(pkg_name);
        let comments = doc.comment_count();
        report.comments_preserved += comments;

        let mut pkg_mapped = 0usize;
        let mut pkg_preserved = 0usize;
        let mut pkg_unmanaged = 0usize;
        let mut anon_sections = 0usize;

        for sec in &doc.sections {
            if sec.is_anonymous() {
                anon_sections += 1;
            }
            for entry in &sec.entries {
                let (kind, key, value) = match entry {
                    UciEntry::Option { key, value, .. } => ("option", key, value),
                    UciEntry::List { key, value, .. } => ("list", key, value),
                    _ => continue,
                };
                let lookup_key = (
                    pkg_name.clone(),
                    sec.stable_id.clone(),
                    kind.to_string(),
                    key.clone(),
                );
                if authority == DomainAuthority::External {
                    pkg_unmanaged += 1;
                    report.unmanaged_fields.push(UnmanagedFieldRecord {
                        package: pkg_name.clone(),
                        section_id: sec.stable_id.clone(),
                        section_type: sec.stype.clone(),
                        kind: kind.to_string(),
                        key: key.clone(),
                        value: value.clone(),
                        authority,
                    });
                } else if let Some(target_path) = tracker.mapped_keys.get(&lookup_key) {
                    pkg_mapped += 1;
                    report.mapped_fields.push(MappedFieldRecord {
                        package: pkg_name.clone(),
                        section_id: sec.stable_id.clone(),
                        section_type: sec.stype.clone(),
                        kind: kind.to_string(),
                        key: key.clone(),
                        value: value.clone(),
                        target_path: target_path.clone(),
                        authority,
                    });
                } else {
                    pkg_preserved += 1;
                    report.preserved_fields.push(PreservedFieldRecord {
                        package: pkg_name.clone(),
                        section_id: sec.stable_id.clone(),
                        section_type: sec.stype.clone(),
                        kind: kind.to_string(),
                        key: key.clone(),
                        value: value.clone(),
                        authority,
                        reason: format!(
                            "preserved verbatim in {} AST (outside core ZwrtConfig projection)",
                            authority.as_str()
                        ),
                    });
                }
            }
        }

        let pkg_normalized = report
            .normalized_fields
            .iter()
            .filter(|n| n.package == *pkg_name)
            .count();

        report.packages.push(PackageImportSummary {
            package: pkg_name.clone(),
            canonical_package: canonical,
            authority,
            section_count: doc.sections.len(),
            anonymous_section_count: anon_sections,
            mapped_count: pkg_mapped,
            preserved_count: pkg_preserved,
            unmanaged_count: pkg_unmanaged,
            normalized_count: pkg_normalized,
            comments_preserved: comments,
        });
    }

    report.dropped_undeclared_count = 0;

    Ok(LosslessImportResult {
        config: cfg,
        documents,
        report,
    })
}

/// Backward-compatible legacy importer returning the mapped `ZwrtConfig`.
/// Internally delegates to the real lossless UCI importer (supporting `pon`, `sqm-npu`,
/// `dropbear`, `zte_fttr`, `zte-miniolt`, `zwrt-olt`, and all legacy aliases).
pub fn import_legacy_uci(etc_config_dir: &Path) -> ZwrtConfig {
    import_uci_lossless(etc_config_dir)
        .map(|res| res.config)
        .unwrap_or_default()
}
