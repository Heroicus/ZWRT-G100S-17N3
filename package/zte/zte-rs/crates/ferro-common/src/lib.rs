// SPDX-License-Identifier: GPL-2.0-only
//! Shared zero-dependency foundation primitives for FerroOS 6.0:
//! - [`sha256`]: Streaming FIPS 180-4 SHA-256
//! - [`atomic_io`]: Atomic file writes, directory creation & fsync helpers
//! - [`flock`]: RAII advisory file locking (`flock(2)`)
//! - [`locks`]: Canonical cross-process lock paths and helpers
//! - [`json`]: Strict RFC 8259 JSON parser and deterministic serializer
//! - [`tar`]: Streaming USTAR + PAX (`'x'`) tar writer and reader (with legacy lone-zero support)
//! - [`gzip`]: Streaming gzip encoder/decoder with decompression-bomb protection
//! - [`uci`]: Lossless, zero-fork OpenWrt UCI file AST & editor
//! - [`manifest`]: Shared backup, package-restore, and boot-marker schemas
//! - [`tx`]: Multi-domain atomic transaction manifest, monotonic watchdog & fail-closed restore

pub mod atomic_io;
pub mod flock;
pub mod gzip;
pub mod json;
pub mod locks;
pub mod manifest;
pub mod sha256;
pub mod tar;
pub mod tx;
pub mod uci;
