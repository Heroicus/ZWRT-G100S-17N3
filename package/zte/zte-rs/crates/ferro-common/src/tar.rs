// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust streaming USTAR + PAX (`'x'`) tar writer and reader.
//!
//! Supports POSIX USTAR (`prefix` + `name`), PAX `'x'`/`'g'` extended headers (UTF-8 paths,
//! paths/linkpaths >100B, sizes >= 8 GiB), GNU `'L'`/`'K'` longname/longlink, unsigned and
//! signed octal checksum verification, strict 2-zero-block EOF, and optional legacy
//! `allow_lone_zero_blocks` recovery for v4.6.3–v5.0.3 `tar.sh` archives.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

const BLOCK_SIZE: usize = 512;
const ZERO_BLOCK: [u8; BLOCK_SIZE] = [0u8; BLOCK_SIZE];
const OCTAL_MAX_11: u64 = 0o100_000_000_000; // 8 GiB (8_589_934_592)
const MAX_META_BYTES: u64 = 1024 * 1024; // 1 MiB cap for PAX/GNU metadata payloads
const IO_CHUNK_SIZE: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarEntryKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    CharDev,
    BlockDev,
    Fifo,
    Other(u8),
}

impl TarEntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Hardlink => "hardlink",
            Self::CharDev => "chardev",
            Self::BlockDev => "blockdev",
            Self::Fifo => "fifo",
            Self::Other(_) => "other",
        }
    }

    fn to_typeflag(self) -> u8 {
        match self {
            Self::File => b'0',
            Self::Hardlink => b'1',
            Self::Symlink => b'2',
            Self::CharDev => b'3',
            Self::BlockDev => b'4',
            Self::Dir => b'5',
            Self::Fifo => b'6',
            Self::Other(b) => b,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarHeader {
    pub path: String,
    pub kind: TarEntryKind,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub mtime: u64,
    pub link_target: Option<String>,
    pub uname: String,
    pub gname: String,
    pub dev_major: u32,
    pub dev_minor: u32,
}

/// Streaming POSIX USTAR + PAX (`'x'`) tar writer.
///
/// Never emits lone zero blocks. Call [`TarWriter::finish`] to emit the 1024-byte
/// two-zero-block EOF trailer and flush the underlying writer.
pub struct TarWriter<W: Write> {
    writer: W,
    finished: bool,
}

impl<W: Write> TarWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            finished: false,
        }
    }

    /// Append a regular file from an in-memory byte slice.
    pub fn append_bytes(
        &mut self,
        path: &str,
        mode: u32,
        mtime: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        self.write_entry_header(path, TarEntryKind::File, mode, mtime, bytes.len() as u64, None)?;
        self.writer.write_all(bytes)?;
        self.write_padding(bytes.len() as u64)
    }

    /// Stream a regular file of known `size` bytes from `reader`.
    /// Returns `UnexpectedEof` if `reader` yields fewer than `size` bytes.
    pub fn append_reader<R: Read>(
        &mut self,
        path: &str,
        mode: u32,
        mtime: u64,
        size: u64,
        reader: &mut R,
    ) -> io::Result<()> {
        self.write_entry_header(path, TarEntryKind::File, mode, mtime, size, None)?;
        let mut buf = vec![0u8; IO_CHUNK_SIZE];
        let mut remaining = size;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("tar source truncated for '{path}' ({remaining} bytes remaining)"),
                ));
            }
            self.writer.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        self.write_padding(size)
    }

    /// Append a symbolic link entry.
    pub fn append_symlink(&mut self, path: &str, target: &str, mtime: u64) -> io::Result<()> {
        self.write_entry_header(path, TarEntryKind::Symlink, 0o777, mtime, 0, Some(target))
    }

    /// Append a directory entry (normalizes to a trailing `/` if not already present).
    pub fn append_dir(&mut self, path: &str, mode: u32, mtime: u64) -> io::Result<()> {
        let dir_path = if path.is_empty() || path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        self.write_entry_header(&dir_path, TarEntryKind::Dir, mode, mtime, 0, None)
    }

    /// Write the 1024-byte zero EOF trailer, flush, and return the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        if !self.finished {
            self.writer.write_all(&ZERO_BLOCK)?;
            self.writer.write_all(&ZERO_BLOCK)?;
            self.writer.flush()?;
            self.finished = true;
        }
        Ok(self.writer)
    }

    fn write_padding(&mut self, size: u64) -> io::Result<()> {
        let rem = (size % BLOCK_SIZE as u64) as usize;
        if rem != 0 {
            self.writer.write_all(&ZERO_BLOCK[..BLOCK_SIZE - rem])?;
        }
        Ok(())
    }

    fn write_entry_header(
        &mut self,
        path: &str,
        kind: TarEntryKind,
        mode: u32,
        mtime: u64,
        size: u64,
        link_target: Option<&str>,
    ) -> io::Result<()> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tar entry path must be non-empty and contain no NUL bytes",
            ));
        }
        if let Some(t) = link_target {
            if t.as_bytes().contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tar link target must not contain NUL bytes",
                ));
            }
        }

        let need_pax_path = path.len() > 100 || !path.is_ascii();
        let need_pax_link = link_target.is_some_and(|t| t.len() > 100 || !t.is_ascii());
        let need_pax_size = size >= OCTAL_MAX_11;
        let need_pax_mtime = mtime >= OCTAL_MAX_11;

        if need_pax_path || need_pax_link || need_pax_size || need_pax_mtime {
            let mut pax = Vec::new();
            if need_pax_path {
                pax.extend_from_slice(&format_pax_record("path", path));
            }
            if need_pax_link {
                if let Some(t) = link_target {
                    pax.extend_from_slice(&format_pax_record("linkpath", t));
                }
            }
            if need_pax_size {
                pax.extend_from_slice(&format_pax_record("size", &size.to_string()));
            }
            if need_pax_mtime {
                pax.extend_from_slice(&format_pax_record("mtime", &mtime.to_string()));
            }

            let pax_name = make_pax_header_name(path);
            let pax_hdr = build_ustar_header(
                &pax_name,
                "",
                b'x',
                0o644,
                pax.len() as u64,
                mtime.min(OCTAL_MAX_11 - 1),
                "",
            );
            self.writer.write_all(&pax_hdr)?;
            self.writer.write_all(&pax)?;
            self.write_padding(pax.len() as u64)?;
        }

        let (ustar_prefix, ustar_name) = encode_ustar_name_fallback(path);
        let ustar_link = link_target.map(encode_ascii_truncated_100).unwrap_or_default();
        let ustar_size = if size < OCTAL_MAX_11 { size } else { 0 };
        let ustar_mtime = mtime.min(OCTAL_MAX_11 - 1);

        let hdr = build_ustar_header(
            &ustar_name,
            &ustar_prefix,
            kind.to_typeflag(),
            mode & 0o7777,
            ustar_size,
            ustar_mtime,
            &ustar_link,
        );
        self.writer.write_all(&hdr)
    }
}

fn format_pax_record(key: &str, value: &str) -> Vec<u8> {
    // POSIX.1-2001 PAX record: "<len> <key>=<value>\n"
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut digits = 1usize;
    loop {
        let total = digits + body_len;
        let actual_digits = total.to_string().len();
        if actual_digits == digits {
            return format!("{total} {key}={value}\n").into_bytes();
        }
        digits = actual_digits;
    }
}

fn make_pax_header_name(path: &str) -> String {
    let base = path.trim_end_matches('/').rsplit('/').next().unwrap_or("entry");
    let safe: String = base
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                b as char
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if safe.is_empty() {
        "PaxHeaders.0/entry".to_string()
    } else {
        format!("PaxHeaders.0/{safe}")
    }
}

fn encode_ascii_truncated_100(s: &str) -> String {
    if s.is_ascii() && s.len() <= 100 {
        return s.to_string();
    }
    let out: String = s
        .bytes()
        .map(|b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    if out.is_empty() {
        "_".to_string()
    } else {
        out
    }
}

fn encode_ustar_name_fallback(path: &str) -> (String, String) {
    if path.is_ascii() && path.len() <= 100 {
        return (String::new(), path.to_string());
    }
    // Try USTAR prefix/name split for ASCII paths <= 255 bytes
    if path.is_ascii() && path.len() <= 255 {
        let split_limit = path.len().min(155);
        if let Some(pos) = path[..split_limit].rfind('/') {
            let prefix = &path[..pos];
            let name = &path[pos + 1..];
            if !prefix.is_empty() && !name.is_empty() && name.len() <= 100 {
                return (prefix.to_string(), name.to_string());
            }
        }
    }
    (String::new(), encode_ascii_truncated_100(path))
}

fn build_ustar_header(
    name: &str,
    prefix: &str,
    typeflag: u8,
    mode: u32,
    size: u64,
    mtime: u64,
    linkname: &str,
) -> [u8; BLOCK_SIZE] {
    let mut hdr = [0u8; BLOCK_SIZE];
    write_str_field(&mut hdr[0..100], name);
    write_octal_field(&mut hdr[100..108], mode as u64);
    write_octal_field(&mut hdr[108..116], 0); // uid
    write_octal_field(&mut hdr[116..124], 0); // gid
    write_octal_field(&mut hdr[124..136], size);
    write_octal_field(&mut hdr[136..148], mtime);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    write_str_field(&mut hdr[157..257], linkname);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    write_str_field(&mut hdr[265..297], "root");
    write_str_field(&mut hdr[297..329], "root");
    write_octal_field(&mut hdr[329..337], 0); // devmajor
    write_octal_field(&mut hdr[337..345], 0); // devminor
    write_str_field(&mut hdr[345..500], prefix);

    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    hdr
}

fn write_str_field(dst: &mut [u8], s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

fn write_octal_field(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let take = bytes.len().min(width);
    let offset = bytes.len() - take;
    dst[..take].copy_from_slice(&bytes[offset..]);
    dst[width] = 0;
}

/// Streaming USTAR + PAX + GNU tar reader.
pub struct TarReader<R: Read> {
    reader: R,
    allow_lone_zero_blocks: bool,
    skipped_lone_zero_blocks: u64,
    eof: bool,
    entry_remaining: u64,
    entry_padding: usize,
    global_pax: BTreeMap<String, String>,
}

impl<R: Read> TarReader<R> {
    /// Create a strict tar reader (`allow_lone_zero_blocks = false`).
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            allow_lone_zero_blocks: false,
            skipped_lone_zero_blocks: 0,
            eof: false,
            entry_remaining: 0,
            entry_padding: 0,
            global_pax: BTreeMap::new(),
        }
    }

    /// Enable or disable skipping a lone 512-byte zero block followed by a valid header
    /// (needed for legacy v4.6.3–v5.0.3 `tar.sh` archives).
    pub fn with_allow_lone_zero_blocks(mut self, allow: bool) -> Self {
        self.allow_lone_zero_blocks = allow;
        self
    }

    pub fn set_allow_lone_zero_blocks(&mut self, allow: bool) {
        self.allow_lone_zero_blocks = allow;
    }

    pub fn skipped_lone_zero_blocks(&self) -> u64 {
        self.skipped_lone_zero_blocks
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Advance to the next tar entry, automatically draining any unread payload + padding
    /// from the previous entry.
    pub fn next_entry(&mut self) -> io::Result<Option<TarEntry<'_, R>>> {
        if self.eof {
            return Ok(None);
        }

        self.drain_previous_entry()?;

        let mut pax_overrides: BTreeMap<String, String> = BTreeMap::new();
        let mut gnu_longname: Option<String> = None;
        let mut gnu_longlink: Option<String> = None;

        loop {
            let block = match read_block(&mut self.reader)? {
                BlockRead::Eof => {
                    if !pax_overrides.is_empty() || gnu_longname.is_some() || gnu_longlink.is_some()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "dangling tar extended metadata header at EOF",
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated tar archive (missing zero-block EOF trailer)",
                    ));
                }
                BlockRead::Partial(n) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("truncated tar block ({n} of 512 bytes)"),
                    ));
                }
                BlockRead::Block(b) => b,
            };

            let header_block = if is_zero_block(&block) {
                match read_block(&mut self.reader)? {
                    BlockRead::Block(b2) if is_zero_block(&b2) => {
                        if !pax_overrides.is_empty()
                            || gnu_longname.is_some()
                            || gnu_longlink.is_some()
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "dangling tar extended metadata header before EOF",
                            ));
                        }
                        self.eof = true;
                        return Ok(None);
                    }
                    BlockRead::Block(b2) => {
                        if !self.allow_lone_zero_blocks {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "lone 512-byte zero block encountered before EOF",
                            ));
                        }
                        self.skipped_lone_zero_blocks += 1;
                        b2
                    }
                    BlockRead::Eof => {
                        if !self.allow_lone_zero_blocks {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated tar EOF trailer (single zero block)",
                            ));
                        }
                        if !pax_overrides.is_empty()
                            || gnu_longname.is_some()
                            || gnu_longlink.is_some()
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "dangling tar extended metadata header before EOF",
                            ));
                        }
                        self.skipped_lone_zero_blocks += 1;
                        self.eof = true;
                        return Ok(None);
                    }
                    BlockRead::Partial(n) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("truncated tar EOF trailer ({n} of 512 bytes)"),
                        ));
                    }
                }
            } else {
                block
            };

            verify_header_checksum(&header_block)?;
            let typeflag = header_block[156];
            let raw_size = parse_tar_num(&header_block[124..136])?;

            match typeflag {
                b'x' => {
                    let payload = read_meta_payload(&mut self.reader, raw_size)?;
                    parse_pax_records(&payload, &mut pax_overrides)?;
                    continue;
                }
                b'g' => {
                    let payload = read_meta_payload(&mut self.reader, raw_size)?;
                    parse_pax_records(&payload, &mut self.global_pax)?;
                    continue;
                }
                b'L' => {
                    let payload = read_meta_payload(&mut self.reader, raw_size)?;
                    gnu_longname = Some(decode_gnu_string(&payload)?);
                    continue;
                }
                b'K' => {
                    let payload = read_meta_payload(&mut self.reader, raw_size)?;
                    gnu_longlink = Some(decode_gnu_string(&payload)?);
                    continue;
                }
                _ => {}
            }

            let has_path_override = gnu_longname.is_some()
                || pax_overrides.contains_key("path")
                || self.global_pax.contains_key("path");
            let has_link_override = gnu_longlink.is_some()
                || pax_overrides.contains_key("linkpath")
                || self.global_pax.contains_key("linkpath");

            let mut header =
                parse_raw_header(&header_block, has_path_override, has_link_override)?;

            // Apply global PAX -> per-file PAX -> GNU longname/longlink overrides
            apply_pax_map(&mut header, &self.global_pax)?;
            apply_pax_map(&mut header, &pax_overrides)?;
            if let Some(long_path) = gnu_longname.take() {
                header.path = long_path;
            }
            if let Some(long_link) = gnu_longlink.take() {
                header.link_target = Some(long_link);
            }
            // V7 tar: typeflag 0 with trailing '/' means directory
            if typeflag == 0 && header.path.ends_with('/') {
                header.kind = TarEntryKind::Dir;
            }

            if header.size > u64::MAX - BLOCK_SIZE as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "tar entry '{}' size overflows block alignment ({} bytes)",
                        header.path, header.size
                    ),
                ));
            }

            self.entry_remaining = header.size;
            self.entry_padding =
                ((BLOCK_SIZE as u64 - (header.size % BLOCK_SIZE as u64)) % BLOCK_SIZE as u64)
                    as usize;

            return Ok(Some(TarEntry {
                reader: self,
                header,
            }));
        }
    }

    fn drain_previous_entry(&mut self) -> io::Result<()> {
        let mut to_skip = self
            .entry_remaining
            .checked_add(self.entry_padding as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tar entry remaining + padding overflow",
                )
            })?;
        if to_skip == 0 {
            return Ok(());
        }
        let mut sink = [0u8; 4096];
        while to_skip > 0 {
            let want = to_skip.min(sink.len() as u64) as usize;
            let n = self.reader.read(&mut sink[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated tar entry payload or padding",
                ));
            }
            to_skip -= n as u64;
        }
        self.entry_remaining = 0;
        self.entry_padding = 0;
        Ok(())
    }
}

/// Bounded streaming handle for a single entry inside a [`TarReader`].
pub struct TarEntry<'a, R: Read> {
    reader: &'a mut TarReader<R>,
    header: TarHeader,
}

impl<'a, R: Read> TarEntry<'a, R> {
    pub fn header(&self) -> &TarHeader {
        &self.header
    }

    pub fn path(&self) -> &str {
        &self.header.path
    }

    pub fn size(&self) -> u64 {
        self.header.size
    }

    pub fn remaining(&self) -> u64 {
        self.reader.entry_remaining
    }

    /// Read the remaining entry payload into a `Vec<u8>`, enforcing `max_bytes`.
    pub fn read_to_vec(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        if self.reader.entry_remaining > max_bytes as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "tar entry '{}' ({} bytes) exceeds limit ({max_bytes} bytes)",
                    self.header.path, self.reader.entry_remaining
                ),
            ));
        }
        let cap = self.reader.entry_remaining as usize;
        let mut out = Vec::with_capacity(cap);
        self.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Read the remaining entry payload as UTF-8 string, enforcing `max_bytes`.
    pub fn read_to_string(&mut self, max_bytes: usize) -> io::Result<String> {
        let bytes = self.read_to_vec(max_bytes)?;
        String::from_utf8(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tar entry is not valid UTF-8"))
    }
}

impl<'a, R: Read> Read for TarEntry<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.reader.entry_remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.reader.entry_remaining as usize).min(buf.len());
        let n = self.reader.reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "unexpected EOF reading tar entry '{}' ({} bytes left)",
                    self.header.path, self.reader.entry_remaining
                ),
            ));
        }
        self.reader.entry_remaining -= n as u64;
        Ok(n)
    }
}

enum BlockRead {
    Block([u8; BLOCK_SIZE]),
    Eof,
    Partial(usize),
}

fn read_block<R: Read>(reader: &mut R) -> io::Result<BlockRead> {
    let mut buf = [0u8; BLOCK_SIZE];
    let mut filled = 0usize;
    while filled < BLOCK_SIZE {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return if filled == 0 {
                Ok(BlockRead::Eof)
            } else {
                Ok(BlockRead::Partial(filled))
            };
        }
        filled += n;
    }
    Ok(BlockRead::Block(buf))
}

fn is_zero_block(block: &[u8; BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn verify_header_checksum(hdr: &[u8; BLOCK_SIZE]) -> io::Result<()> {
    let stored = parse_octal_strict(&hdr[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        let eff = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += eff as u64;
        signed_sum += (eff as i8) as i64;
    }
    if stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "invalid tar header checksum (stored={stored:#o}, computed={unsigned_sum:#o})"
        ),
    ))
}

fn parse_octal_strict(field: &[u8]) -> io::Result<u64> {
    let trimmed = trim_tar_num(field);
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty octal field in tar header",
        ));
    }
    let mut acc: u64 = 0;
    for &b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid octal digit in tar header",
            ));
        }
        acc = acc
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tar octal overflow"))?;
    }
    Ok(acc)
}

fn parse_tar_num(field: &[u8]) -> io::Result<u64> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU base-256 encoding (high bit set on first byte)
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "negative GNU base-256 field in tar header",
            ));
        }
        let mut acc: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            acc = acc
                .checked_shl(8)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tar base-256 overflow"))?
                | (b as u64);
        }
        return Ok(acc);
    }
    let trimmed = trim_tar_num(field);
    if trimmed.is_empty() {
        return Ok(0);
    }
    let mut acc: u64 = 0;
    for &b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid numeric field in tar header",
            ));
        }
        acc = acc
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tar numeric overflow"))?;
    }
    Ok(acc)
}

fn trim_tar_num(field: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < field.len() && (field[start] == b' ' || field[start] == 0) {
        start += 1;
    }
    let mut end = start;
    while end < field.len() && field[end] != 0 && field[end] != b' ' {
        end += 1;
    }
    &field[start..end]
}

fn parse_nul_str(field: &[u8]) -> io::Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end]).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 string in tar header")
    })?;
    Ok(s.to_string())
}

fn parse_nul_str_lossy(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_raw_header(
    hdr: &[u8; BLOCK_SIZE],
    has_path_override: bool,
    has_link_override: bool,
) -> io::Result<TarHeader> {
    let name = if has_path_override {
        String::new()
    } else {
        parse_nul_str(&hdr[0..100])?
    };
    let mode = parse_tar_num(&hdr[100..108])? as u32;
    let uid = parse_tar_num(&hdr[108..116])?;
    let gid = parse_tar_num(&hdr[116..124])?;
    let size = parse_tar_num(&hdr[124..136])?;
    let mtime = parse_tar_num(&hdr[136..148])?;
    let typeflag = hdr[156];
    let link_raw = if has_link_override {
        String::new()
    } else {
        parse_nul_str(&hdr[157..257])?
    };
    let is_ustar = &hdr[257..262] == b"ustar";
    let uname = if is_ustar {
        parse_nul_str_lossy(&hdr[265..297])
    } else {
        String::new()
    };
    let gname = if is_ustar {
        parse_nul_str_lossy(&hdr[297..329])
    } else {
        String::new()
    };
    let dev_major = if is_ustar {
        parse_tar_num(&hdr[329..337])? as u32
    } else {
        0
    };
    let dev_minor = if is_ustar {
        parse_tar_num(&hdr[337..345])? as u32
    } else {
        0
    };
    let prefix = if is_ustar && !has_path_override {
        parse_nul_str(&hdr[345..500])?
    } else {
        String::new()
    };

    let path = if !prefix.is_empty() {
        format!("{prefix}/{name}")
    } else {
        name
    };

    let kind = match typeflag {
        b'0' | 0 => TarEntryKind::File,
        b'1' => TarEntryKind::Hardlink,
        b'2' => TarEntryKind::Symlink,
        b'3' => TarEntryKind::CharDev,
        b'4' => TarEntryKind::BlockDev,
        b'5' => TarEntryKind::Dir,
        b'6' => TarEntryKind::Fifo,
        other => TarEntryKind::Other(other),
    };

    let link_target = if matches!(kind, TarEntryKind::Symlink | TarEntryKind::Hardlink)
        || !link_raw.is_empty()
    {
        Some(link_raw)
    } else {
        None
    };

    Ok(TarHeader {
        path,
        kind,
        mode,
        uid,
        gid,
        size,
        mtime,
        link_target,
        uname,
        gname,
        dev_major,
        dev_minor,
    })
}

fn read_meta_payload<R: Read>(reader: &mut R, size: u64) -> io::Result<Vec<u8>> {
    if size > MAX_META_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tar extended header too large ({size} bytes)"),
        ));
    }
    let mut payload = vec![0u8; size as usize];
    reader.read_exact(&mut payload)?;
    let pad = ((BLOCK_SIZE as u64 - (size % BLOCK_SIZE as u64)) % BLOCK_SIZE as u64) as usize;
    if pad > 0 {
        let mut discard = [0u8; BLOCK_SIZE];
        reader.read_exact(&mut discard[..pad])?;
    }
    Ok(payload)
}

fn decode_gnu_string(payload: &[u8]) -> io::Result<String> {
    let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
    std::str::from_utf8(&payload[..end])
        .map(|s| s.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in GNU long header"))
}

fn parse_pax_records(payload: &[u8], out: &mut BTreeMap<String, String>) -> io::Result<()> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let rest = &payload[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed PAX record (missing length separator)",
            ));
        };
        let len_str = std::str::from_utf8(&rest[..sp]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in PAX length")
        })?;
        let rec_len: usize = len_str.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid decimal PAX length")
        })?;
        if rec_len < sp + 2 || pos + rec_len > payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PAX record length out of bounds",
            ));
        }
        let rec = &payload[pos + sp + 1..pos + rec_len];
        if rec.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PAX record missing trailing newline",
            ));
        }
        let body = &rec[..rec.len() - 1];
        let Some(eq) = body.iter().position(|&b| b == b'=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PAX record missing '='",
            ));
        };
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in PAX key"))?;
        let val = std::str::from_utf8(&body[eq + 1..]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in PAX value")
        })?;
        out.insert(key.to_string(), val.to_string());
        pos += rec_len;
    }
    Ok(())
}

fn apply_pax_map(header: &mut TarHeader, pax: &BTreeMap<String, String>) -> io::Result<()> {
    if let Some(p) = pax.get("path") {
        header.path = p.clone();
    }
    if let Some(lp) = pax.get("linkpath") {
        header.link_target = Some(lp.clone());
    }
    if let Some(sz) = pax.get("size") {
        let parsed = sz.parse::<u64>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid PAX size attribute")
        })?;
        if parsed > u64::MAX - BLOCK_SIZE as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PAX size attribute overflows tar block alignment",
            ));
        }
        header.size = parsed;
    }
    if let Some(mt) = pax.get("mtime") {
        let secs = mt.split('.').next().unwrap_or(mt);
        if let Ok(v) = secs.parse::<u64>() {
            header.mtime = v;
        }
    }
    if let Some(u) = pax.get("uid") {
        if let Ok(v) = u.parse::<u64>() {
            header.uid = v;
        }
    }
    if let Some(g) = pax.get("gid") {
        if let Ok(v) = g.parse::<u64>() {
            header.gid = v;
        }
    }
    if let Some(un) = pax.get("uname") {
        header.uname = un.clone();
    }
    if let Some(gn) = pax.get("gname") {
        header.gname = gn.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn boundary_sizes_utf8_chinese_long_pax_and_symlinks() {
        let mut buf = Vec::new();
        let long_path = format!(
            "etc/mihomo/providers/{}/very_long_profile_name_exceeding_one_hundred_bytes.yaml",
            "nested_dir_segment".repeat(6)
        );
        assert!(long_path.len() > 100);
        let chinese_path = "etc/mihomo/profiles/香港节点 01.yaml";
        let long_target = format!("/etc/{}/target.conf", "subdir".repeat(20));
        assert!(long_target.len() > 100);

        let payload_0 = b"";
        let payload_511 = vec![0x41u8; 511];
        let payload_512 = vec![0x42u8; 512];
        let payload_513 = vec![0x43u8; 513];

        {
            let mut w = TarWriter::new(&mut buf);
            w.append_dir("etc/mihomo/profiles", 0o755, 1_700_000_000)
                .unwrap();
            w.append_bytes("etc/empty.conf", 0o644, 1_700_000_001, payload_0)
                .unwrap();
            w.append_bytes("etc/s511.bin", 0o600, 1_700_000_002, &payload_511)
                .unwrap();
            w.append_bytes("etc/s512.bin", 0o644, 1_700_000_003, &payload_512)
                .unwrap();
            let mut cur = Cursor::new(&payload_513);
            w.append_reader(
                "etc/s513.bin",
                0o640,
                1_700_000_004,
                payload_513.len() as u64,
                &mut cur,
            )
            .unwrap();
            w.append_bytes(chinese_path, 0o644, 1_700_000_005, b"port: 7890\n")
                .unwrap();
            w.append_bytes(&long_path, 0o644, 1_700_000_006, b"long-ok")
                .unwrap();
            w.append_symlink("etc/rc.d/S99mihomo", "../init.d/mihomo", 1_700_000_007)
                .unwrap();
            w.append_symlink("etc/long-link", &long_target, 1_700_000_008)
                .unwrap();
            w.finish().unwrap();
        }

        // Strict mode must succeed with zero skipped lone zero blocks
        let mut r = TarReader::new(Cursor::new(&buf));
        let mut seen = Vec::new();
        while let Some(mut e) = r.next_entry().unwrap() {
            let hdr = e.header().clone();
            let data = e.read_to_vec(1024 * 1024).unwrap();
            seen.push((hdr, data));
        }
        assert_eq!(r.skipped_lone_zero_blocks(), 0);
        assert_eq!(seen.len(), 9);
        assert_eq!(seen[0].0.path, "etc/mihomo/profiles/");
        assert_eq!(seen[0].0.kind, TarEntryKind::Dir);
        assert_eq!(seen[1].0.path, "etc/empty.conf");
        assert_eq!(seen[1].1, payload_0);
        assert_eq!(seen[2].0.path, "etc/s511.bin");
        assert_eq!(seen[2].0.mode, 0o600);
        assert_eq!(seen[2].1, payload_511);
        assert_eq!(seen[3].0.path, "etc/s512.bin");
        assert_eq!(seen[3].1, payload_512);
        assert_eq!(seen[4].0.path, "etc/s513.bin");
        assert_eq!(seen[4].1, payload_513);
        assert_eq!(seen[5].0.path, chinese_path);
        assert_eq!(seen[5].1, b"port: 7890\n");
        assert_eq!(seen[6].0.path, long_path);
        assert_eq!(seen[6].1, b"long-ok");
        assert_eq!(seen[7].0.kind, TarEntryKind::Symlink);
        assert_eq!(seen[7].0.link_target.as_deref(), Some("../init.d/mihomo"));
        assert_eq!(seen[8].0.kind, TarEntryKind::Symlink);
        assert_eq!(seen[8].0.link_target.as_deref(), Some(long_target.as_str()));
    }

    #[test]
    fn lone_zero_block_rejected_in_strict_mode_and_skipped_in_legacy_mode() {
        // Build archive #1 without EOF trailer, inject a lone 512B zero block (v4.6.3–v5.0.3 tar.sh bug),
        // then append entry #2 + proper 1024B EOF trailer.
        let mut part1 = Vec::new();
        {
            let mut w = TarWriter::new(&mut part1);
            w.append_bytes("etc/uci-defaults/10_disable_services", 0o755, 100, b"#!/bin/sh\n")
                .unwrap();
            w.finish().unwrap();
        }
        // Strip the 1024B trailer from part1 and insert a single 512B zero block
        part1.truncate(part1.len() - 1024);
        part1.extend_from_slice(&ZERO_BLOCK);

        let mut part2 = Vec::new();
        {
            let mut w = TarWriter::new(&mut part2);
            w.append_bytes("etc/config/network", 0o644, 101, b"config interface 'lan'\n")
                .unwrap();
            w.finish().unwrap();
        }
        part1.extend_from_slice(&part2);

        // Strict mode must reject the lone zero block
        let mut strict = TarReader::new(Cursor::new(&part1));
        let e1 = strict.next_entry().unwrap().unwrap();
        assert_eq!(e1.path(), "etc/uci-defaults/10_disable_services");
        drop(e1);
        let err = strict.next_entry().err().expect("strict must reject lone zero block");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Legacy mode must skip the lone zero block and recover /etc/config/network intact
        let mut legacy = TarReader::new(Cursor::new(&part1)).with_allow_lone_zero_blocks(true);
        let mut names = Vec::new();
        let mut network_body = Vec::new();
        while let Some(mut e) = legacy.next_entry().unwrap() {
            names.push(e.path().to_string());
            if e.path() == "etc/config/network" {
                network_body = e.read_to_vec(4096).unwrap();
            }
            // Deliberately skip reading entry #1 to test automatic draining
        }
        assert_eq!(legacy.skipped_lone_zero_blocks(), 1);
        assert_eq!(
            names,
            vec!["etc/uci-defaults/10_disable_services", "etc/config/network"]
        );
        assert_eq!(network_body, b"config interface 'lan'\n");
    }

    #[test]
    fn gnu_longname_and_bad_checksum_rejection() {
        let long_name = format!("etc/{}/file.txt", "gnu_long_segment_".repeat(8));
        let mut archive = Vec::new();
        // GNU 'L' header
        let mut payload = long_name.as_bytes().to_vec();
        payload.push(0);
        let l_hdr = build_ustar_header("././@LongLink", "", b'L', 0, payload.len() as u64, 0, "");
        archive.extend_from_slice(&l_hdr);
        archive.extend_from_slice(&payload);
        let pad = (BLOCK_SIZE - (payload.len() % BLOCK_SIZE)) % BLOCK_SIZE;
        archive.extend_from_slice(&ZERO_BLOCK[..pad]);
        // Target file header + payload
        let body = b"gnu-payload";
        let f_hdr = build_ustar_header("truncated", "", b'0', 0o644, body.len() as u64, 42, "");
        archive.extend_from_slice(&f_hdr);
        archive.extend_from_slice(body);
        archive.extend_from_slice(&ZERO_BLOCK[..BLOCK_SIZE - body.len()]);
        archive.extend_from_slice(&ZERO_BLOCK);
        archive.extend_from_slice(&ZERO_BLOCK);

        let mut r = TarReader::new(Cursor::new(&archive));
        let mut e = r.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), long_name);
        assert_eq!(e.read_to_vec(64).unwrap(), body);
        assert!(r.next_entry().unwrap().is_none());

        // Corrupt a header byte -> checksum failure
        let mut bad = archive.clone();
        bad[0] ^= 0xff;
        let mut r_bad = TarReader::new(Cursor::new(&bad));
        assert!(r_bad.next_entry().is_err());
    }

    #[test]
    fn signed_checksum_fallback_and_truncated_tar_rejection() {
        // Construct a USTAR header with a high-bit byte in unused padding [500] and a signed checksum
        let mut hdr = build_ustar_header("etc/signed.txt", "", b'0', 0o644, 3, 123, "");
        hdr[500] = 0x80; // negative as i8 (-128), positive as u8 (+128)
        hdr[148..156].fill(b' ');
        let signed_sum: i64 = hdr.iter().map(|&b| (b as i8) as i64).sum();
        assert!(signed_sum > 0);
        let chk = format!("{:06o}\0 ", signed_sum as u64);
        hdr[148..156].copy_from_slice(chk.as_bytes());

        let mut archive = Vec::new();
        archive.extend_from_slice(&hdr);
        let mut payload_blk = [0u8; BLOCK_SIZE];
        payload_blk[..3].copy_from_slice(b"abc");
        archive.extend_from_slice(&payload_blk);
        archive.extend_from_slice(&ZERO_BLOCK);
        archive.extend_from_slice(&ZERO_BLOCK);

        let mut r = TarReader::new(Cursor::new(&archive));
        let mut e = r.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), "etc/signed.txt");
        assert_eq!(e.read_to_vec(16).unwrap(), b"abc");
        assert!(r.next_entry().unwrap().is_none());

        // Truncated tar (missing EOF zero blocks) must fail
        let truncated = archive[..archive.len() - 1024].to_vec();
        let mut r_trunc = TarReader::new(Cursor::new(&truncated));
        let _ = r_trunc.next_entry().unwrap().unwrap();
        assert!(r_trunc.next_entry().is_err());

        // End-to-end streaming TarWriter -> GzipStreamWriter -> GunzipStreamReader -> TarReader
        let gz_bytes = {
            let gz_w = crate::gzip::GzipStreamWriter::new(Vec::new()).unwrap();
            let mut tw = TarWriter::new(gz_w);
            tw.append_bytes("etc/config/system", 0o644, 1_700_000_000, b"config system\n")
                .unwrap();
            let gz_w = tw.finish().unwrap();
            gz_w.finish().unwrap()
        };
        let gz_r = crate::gzip::GunzipStreamReader::new(Cursor::new(gz_bytes), 1024 * 1024).unwrap();
        let mut tr = TarReader::new(gz_r);
        let mut e = tr.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), "etc/config/system");
        assert_eq!(e.read_to_string(1024).unwrap(), "config system\n");
        assert!(tr.next_entry().unwrap().is_none());
        let verified_bytes = tr.into_inner().finish().unwrap();
        assert_eq!(verified_bytes, 2048); // 512 header + 512 payload block + 1024 EOF
    }

    #[test]
    fn pax_size_u64_max_and_drain_overflow_rejected() {
        let make_pax_size_archive = |size_str: &str| {
            let mut archive = Vec::new();
            let pax = format_pax_record("size", size_str);
            let pax_hdr = build_ustar_header(
                "PaxHeaders.0/evil",
                "",
                b'x',
                0o644,
                pax.len() as u64,
                0,
                "",
            );
            archive.extend_from_slice(&pax_hdr);
            archive.extend_from_slice(&pax);
            let pad = (BLOCK_SIZE - (pax.len() % BLOCK_SIZE)) % BLOCK_SIZE;
            archive.extend_from_slice(&ZERO_BLOCK[..pad]);
            // Forged Dir header carrying PAX size override
            let dir_hdr = build_ustar_header("etc/evil/", "", b'5', 0o755, 0, 0, "");
            archive.extend_from_slice(&dir_hdr);
            // Trailing normal entry + valid EOF trailer
            let ok_hdr = build_ustar_header("etc/after.txt", "", b'0', 0o644, 0, 0, "");
            archive.extend_from_slice(&ok_hdr);
            archive.extend_from_slice(&ZERO_BLOCK);
            archive.extend_from_slice(&ZERO_BLOCK);
            archive
        };

        // PAX size=u64::MAX must be rejected before setting entry_remaining/padding
        let max_archive = make_pax_size_archive(&u64::MAX.to_string());
        let mut r = TarReader::new(Cursor::new(&max_archive));
        let err = r
            .next_entry()
            .err()
            .expect("PAX size=u64::MAX must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Boundary: u64::MAX - BLOCK_SIZE + 1 must also be rejected
        let boundary_archive =
            make_pax_size_archive(&(u64::MAX - BLOCK_SIZE as u64 + 1).to_string());
        let mut r_bound = TarReader::new(Cursor::new(&boundary_archive));
        let err = r_bound
            .next_entry()
            .err()
            .expect("PAX size > u64::MAX - 512 must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Defense-in-depth: drain_previous_entry() must use checked_add and never wrap/panic
        let mut reader = TarReader::new(Cursor::new(Vec::<u8>::new()));
        reader.entry_remaining = u64::MAX;
        reader.entry_padding = 1;
        let err = reader
            .drain_previous_entry()
            .expect_err("drain_previous_entry must reject u64 overflow");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn single_zero_block_truncated_eof_increments_skipped_lone_zero_blocks() {
        let mut archive = Vec::new();
        {
            let mut w = TarWriter::new(&mut archive);
            w.append_bytes("etc/config/system", 0o644, 100, b"config system\n")
                .unwrap();
            w.finish().unwrap();
        }
        // Truncate the second 512B zero block so only a single 512B zero block precedes EOF
        archive.truncate(archive.len() - BLOCK_SIZE);

        // Strict mode must reject the truncated single-zero-block trailer
        let mut strict = TarReader::new(Cursor::new(&archive));
        let e = strict.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), "etc/config/system");
        drop(e);
        let err = strict
            .next_entry()
            .err()
            .expect("strict mode must reject single-zero-block EOF trailer");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Legacy mode allows returning Ok(None), but MUST increment skipped_lone_zero_blocks
        // so v6.0 manifest verification catches truncated trailers.
        let mut legacy = TarReader::new(Cursor::new(&archive)).with_allow_lone_zero_blocks(true);
        let mut e = legacy.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), "etc/config/system");
        assert_eq!(e.read_to_string(64).unwrap(), "config system\n");
        assert!(legacy.next_entry().unwrap().is_none());
        assert_eq!(legacy.skipped_lone_zero_blocks(), 1);
    }

    fn recompute_ustar_checksum(hdr: &mut [u8; BLOCK_SIZE]) {
        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
    }

    fn append_padded_block(archive: &mut Vec<u8>, payload: &[u8]) {
        archive.extend_from_slice(payload);
        let pad = (BLOCK_SIZE - (payload.len() % BLOCK_SIZE)) % BLOCK_SIZE;
        if pad > 0 {
            archive.extend_from_slice(&ZERO_BLOCK[..pad]);
        }
    }

    #[test]
    fn gnu_longname_with_mid_utf8_sliced_ustar_fallback_decodes_cleanly() {
        // 20 ASCII bytes + 26 CJK chars (78 bytes) = 98 bytes; 27th char '晴' (e6 99 b4)
        // is byte-sliced at byte 100 leaving orphan trailing bytes [0xe6, 0x99].
        let long_cjk_path = format!(
            "etc/mihomo/profiles/{}晴节点配置.yaml",
            "香港".repeat(13)
        );
        assert!(long_cjk_path.len() > 100);
        let raw_fallback = &long_cjk_path.as_bytes()[..100];
        assert_eq!(&raw_fallback[98..100], &[0xe6, 0x99]);
        assert!(std::str::from_utf8(raw_fallback).is_err());

        let mut archive = Vec::new();
        // GNU 'L' longname header + NUL-terminated full UTF-8 path
        let mut l_payload = long_cjk_path.as_bytes().to_vec();
        l_payload.push(0);
        let l_hdr = build_ustar_header(
            "././@LongLink",
            "",
            b'L',
            0,
            l_payload.len() as u64,
            0,
            "",
        );
        archive.extend_from_slice(&l_hdr);
        append_padded_block(&mut archive, &l_payload);

        // File header carrying raw byte-sliced invalid UTF-8 in hdr[0..100] and hdr[345..500]
        let body = b"mixed-port: 7890\n";
        let mut f_hdr = build_ustar_header("", "", b'0', 0o644, body.len() as u64, 1_700_000_100, "");
        f_hdr[0..100].copy_from_slice(raw_fallback);
        f_hdr[345..349].copy_from_slice(&[b'x', b'/', 0xe6, 0x99]);
        recompute_ustar_checksum(&mut f_hdr);
        archive.extend_from_slice(&f_hdr);
        append_padded_block(&mut archive, body);
        archive.extend_from_slice(&ZERO_BLOCK);
        archive.extend_from_slice(&ZERO_BLOCK);

        let mut r = TarReader::new(Cursor::new(&archive));
        let mut e = r.next_entry().unwrap().unwrap();
        assert_eq!(e.path(), long_cjk_path);
        assert_eq!(e.header().kind, TarEntryKind::File);
        assert_eq!(e.read_to_vec(1024).unwrap(), body);
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn pax_and_gnu_link_overrides_with_mid_utf8_sliced_fallbacks_decode_cleanly() {
        let long_cjk_path = format!(
            "etc/mihomo/profiles/{}晴节点配置.yaml",
            "香港".repeat(13)
        );
        let raw_path_fallback = &long_cjk_path.as_bytes()[..100];
        assert_eq!(&raw_path_fallback[98..100], &[0xe6, 0x99]);
        assert!(std::str::from_utf8(raw_path_fallback).is_err());

        // 20 ASCII bytes + 26 CJK chars (78 bytes) = 98 bytes; '晴' (e6 99 b4) sliced at byte 100
        let long_cjk_target = format!(
            "/etc/mihomo/targets/{}晴目标配置.yaml",
            "日本".repeat(13)
        );
        let raw_link_fallback = &long_cjk_target.as_bytes()[..100];
        assert_eq!(&raw_link_fallback[98..100], &[0xe6, 0x99]);
        assert!(std::str::from_utf8(raw_link_fallback).is_err());

        let mut archive = Vec::new();

        // Entry 1: PAX 'x' overriding both path and linkpath over mid-UTF-8 USTAR fallbacks
        let mut pax = Vec::new();
        pax.extend_from_slice(&format_pax_record("path", &long_cjk_path));
        pax.extend_from_slice(&format_pax_record("linkpath", &long_cjk_target));
        let pax_hdr = build_ustar_header(
            "PaxHeaders.0/cjk",
            "",
            b'x',
            0o644,
            pax.len() as u64,
            0,
            "",
        );
        archive.extend_from_slice(&pax_hdr);
        append_padded_block(&mut archive, &pax);

        let mut pax_link_hdr = build_ustar_header("", "", b'2', 0o777, 0, 1_700_000_200, "");
        pax_link_hdr[0..100].copy_from_slice(raw_path_fallback);
        pax_link_hdr[157..257].copy_from_slice(raw_link_fallback);
        pax_link_hdr[345..347].copy_from_slice(&[0xe6, 0x99]);
        recompute_ustar_checksum(&mut pax_link_hdr);
        archive.extend_from_slice(&pax_link_hdr);

        // Entry 2: GNU 'K' longlink overriding mid-UTF-8 hdr[157..257] on symlink
        let mut k_payload = long_cjk_target.as_bytes().to_vec();
        k_payload.push(0);
        let k_hdr = build_ustar_header(
            "././@LongLink",
            "",
            b'K',
            0,
            k_payload.len() as u64,
            0,
            "",
        );
        archive.extend_from_slice(&k_hdr);
        append_padded_block(&mut archive, &k_payload);

        let mut gnu_link_hdr =
            build_ustar_header("etc/mihomo/current.yaml", "", b'2', 0o777, 0, 1_700_000_201, "");
        gnu_link_hdr[157..257].copy_from_slice(raw_link_fallback);
        recompute_ustar_checksum(&mut gnu_link_hdr);
        archive.extend_from_slice(&gnu_link_hdr);

        archive.extend_from_slice(&ZERO_BLOCK);
        archive.extend_from_slice(&ZERO_BLOCK);

        let mut r = TarReader::new(Cursor::new(&archive));
        let e1 = r.next_entry().unwrap().unwrap();
        assert_eq!(e1.path(), long_cjk_path);
        assert_eq!(e1.header().kind, TarEntryKind::Symlink);
        assert_eq!(
            e1.header().link_target.as_deref(),
            Some(long_cjk_target.as_str())
        );
        drop(e1);

        let e2 = r.next_entry().unwrap().unwrap();
        assert_eq!(e2.path(), "etc/mihomo/current.yaml");
        assert_eq!(e2.header().kind, TarEntryKind::Symlink);
        assert_eq!(
            e2.header().link_target.as_deref(),
            Some(long_cjk_target.as_str())
        );
        drop(e2);

        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn non_utf8_ustar_uname_gname_decoded_lossily_and_pax_overrides_honored() {
        let mut archive = Vec::new();

        // Entry 1: truncated CJK in uname + Latin-1 in gname, no PAX override
        let mut hdr1 = build_ustar_header("etc/config/lossy", "", b'0', 0o644, 2, 1_700_000_300, "");
        hdr1[265..297].fill(0);
        // "管理员" truncated mid-3-byte UTF-8 sequence (last char sliced to 2 bytes)
        hdr1[265..273].copy_from_slice(&[0xe7, 0xae, 0xa1, 0xe7, 0x90, 0x86, 0xe5, 0x91]);
        hdr1[297..329].fill(0);
        // Latin-1 "caf\xe9"
        hdr1[297..301].copy_from_slice(&[b'c', b'a', b'f', 0xe9]);
        recompute_ustar_checksum(&mut hdr1);
        archive.extend_from_slice(&hdr1);
        append_padded_block(&mut archive, b"ok");

        // Entry 2: invalid USTAR uname/gname overridden by PAX 'x' uname/gname
        let mut pax = Vec::new();
        pax.extend_from_slice(&format_pax_record("uname", "管理员"));
        pax.extend_from_slice(&format_pax_record("gname", "运维组"));
        let pax_hdr = build_ustar_header(
            "PaxHeaders.0/owner",
            "",
            b'x',
            0o644,
            pax.len() as u64,
            0,
            "",
        );
        archive.extend_from_slice(&pax_hdr);
        append_padded_block(&mut archive, &pax);

        let mut hdr2 = build_ustar_header("etc/config/pax_owner", "", b'0', 0o644, 0, 1_700_000_301, "");
        hdr2[265..297].fill(0);
        hdr2[265..267].copy_from_slice(&[0xe6, 0x99]);
        hdr2[297..329].fill(0);
        hdr2[297..299].copy_from_slice(&[0xff, 0xfe]);
        recompute_ustar_checksum(&mut hdr2);
        archive.extend_from_slice(&hdr2);

        archive.extend_from_slice(&ZERO_BLOCK);
        archive.extend_from_slice(&ZERO_BLOCK);

        let mut r = TarReader::new(Cursor::new(&archive));
        let mut e1 = r.next_entry().unwrap().unwrap();
        assert_eq!(e1.path(), "etc/config/lossy");
        assert_eq!(e1.header().uname, "管理\u{FFFD}");
        assert_eq!(e1.header().gname, "caf\u{FFFD}");
        assert_eq!(e1.read_to_vec(16).unwrap(), b"ok");
        drop(e1);

        let e2 = r.next_entry().unwrap().unwrap();
        assert_eq!(e2.path(), "etc/config/pax_owner");
        assert_eq!(e2.header().uname, "管理员");
        assert_eq!(e2.header().gname, "运维组");
        drop(e2);

        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn plain_ustar_invalid_utf8_without_override_is_strictly_rejected() {
        let make_single_entry_archive = |hdr: [u8; BLOCK_SIZE]| {
            let mut archive = Vec::new();
            archive.extend_from_slice(&hdr);
            archive.extend_from_slice(&ZERO_BLOCK);
            archive.extend_from_slice(&ZERO_BLOCK);
            archive
        };

        // 1. Invalid UTF-8 in USTAR name (hdr[0..100]) without path override -> rejected
        let mut bad_name = build_ustar_header("", "", b'0', 0o644, 0, 1_700_000_400, "");
        bad_name[0..8].copy_from_slice(&[b'e', b't', b'c', b'/', 0xe6, 0x99, 0x00, 0x00]);
        recompute_ustar_checksum(&mut bad_name);
        let mut r1 = TarReader::new(Cursor::new(make_single_entry_archive(bad_name)));
        let err1 = r1
            .next_entry()
            .err()
            .expect("plain USTAR invalid UTF-8 name must be rejected");
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);

        // 2. Invalid UTF-8 in USTAR prefix (hdr[345..500]) without path override -> rejected
        let mut bad_prefix = build_ustar_header("ok.conf", "", b'0', 0o644, 0, 1_700_000_401, "");
        bad_prefix[345..351].copy_from_slice(&[b'e', b't', b'c', b'/', 0xe6, 0x99]);
        recompute_ustar_checksum(&mut bad_prefix);
        let mut r2 = TarReader::new(Cursor::new(make_single_entry_archive(bad_prefix)));
        let err2 = r2
            .next_entry()
            .err()
            .expect("plain USTAR invalid UTF-8 prefix must be rejected");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);

        // 3. Invalid UTF-8 in USTAR linkname (hdr[157..257]) without linkpath override -> rejected
        let mut bad_link = build_ustar_header("etc/badlink", "", b'2', 0o777, 0, 1_700_000_402, "");
        bad_link[157..163].copy_from_slice(&[b'/', b't', b'm', b'p', 0xe6, 0x99]);
        recompute_ustar_checksum(&mut bad_link);
        let mut r3 = TarReader::new(Cursor::new(make_single_entry_archive(bad_link)));
        let err3 = r3
            .next_entry()
            .err()
            .expect("plain USTAR invalid UTF-8 linkname must be rejected");
        assert_eq!(err3.kind(), io::ErrorKind::InvalidData);
    }
}
