// SPDX-License-Identifier: GPL-2.0-only
//! Versioned `SecretRef` (`secret://<domain>/<key>@v<N>`), zero-dependency encrypted
//! `0600` local Secret Vault (SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC), and
//! plaintext-free configuration sealing & redaction helpers for FerroOS 4.0.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zte_sys::json::JsonWriter;

use crate::hash::Sha256;
use crate::schema::{fsync_dir, ZwrtConfig};
use crate::toml::{parse_toml, serialize_toml, TomlTable, TomlValue};

/// Redaction placeholder emitted in logs, diffs, and redacted exports whenever a
/// plaintext secret has not yet been sealed into a `SecretRef`.
pub const REDACTED_PLACEHOLDER: &str = "***REDACTED***";
pub const SECRET_REF_SCHEME: &str = "secret://";
const VAULT_FILE_NAME: &str = "vault.toml";
const VAULT_KEY_FILE_NAME: &str = "vault.key";
const PBKDF2_ITERATIONS: u32 = 20_000;

static SECRET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Versioned secret reference URI: `secret://<domain>/<key>@v<N>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef {
    pub domain: String,
    pub key: String,
    pub version: u64,
}

/// Errors produced by `SecretRef` parsing or `SecretVault` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretError {
    InvalidRef(String),
    VaultLocked,
    InvalidPassphrase,
    NotFound(String),
    IntegrityFailure(String),
    UnsafePermissions(String),
    Io(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRef(msg) => write!(f, "invalid SecretRef: {msg}"),
            Self::VaultLocked => write!(f, "secret vault is locked (external unlock required)"),
            Self::InvalidPassphrase => write!(f, "secret vault unlock passphrase rejected"),
            Self::NotFound(uri) => write!(f, "secret reference not found in vault: {uri}"),
            Self::IntegrityFailure(msg) => write!(f, "secret vault integrity check failed: {msg}"),
            Self::UnsafePermissions(msg) => write!(f, "unsafe secret storage permissions: {msg}"),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SecretError {}

impl SecretError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRef(_) => "INVALID_SECRET_REF",
            Self::VaultLocked => "VAULT_LOCKED",
            Self::InvalidPassphrase => "VAULT_UNLOCK_FAILED",
            Self::NotFound(_) => "SECRET_NOT_FOUND",
            Self::IntegrityFailure(_) => "VAULT_INTEGRITY_ERROR",
            Self::UnsafePermissions(_) => "VAULT_UNSAFE_PERMISSIONS",
            Self::Io(_) => "VAULT_IO_ERROR",
        }
    }
}

fn valid_domain_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_key_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
        })
}

impl SecretRef {
    pub fn new(domain: impl Into<String>, key: impl Into<String>, version: u64) -> Result<Self, SecretError> {
        let domain = domain.into();
        let key = key.into();
        if !valid_domain_segment(&domain) {
            return Err(SecretError::InvalidRef(format!(
                "invalid domain segment '{domain}'"
            )));
        }
        if !valid_key_segment(&key) {
            return Err(SecretError::InvalidRef(format!(
                "invalid key segment '{key}'"
            )));
        }
        if version == 0 {
            return Err(SecretError::InvalidRef(
                "secret version must be >= 1".to_string(),
            ));
        }
        Ok(Self {
            domain,
            key,
            version,
        })
    }

    /// Parse `secret://<domain>/<key>@v<N>` strictly.
    pub fn parse(raw: &str) -> Result<Self, SecretError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix(SECRET_REF_SCHEME)
            .ok_or_else(|| SecretError::InvalidRef(format!("missing '{SECRET_REF_SCHEME}' prefix")))?;
        let (path_part, ver_part) = rest
            .rsplit_once("@v")
            .ok_or_else(|| SecretError::InvalidRef("missing '@v<N>' version suffix".to_string()))?;
        let (domain, key) = path_part
            .split_once('/')
            .ok_or_else(|| SecretError::InvalidRef("missing '<domain>/<key>' separator".to_string()))?;
        if key.contains('/') {
            return Err(SecretError::InvalidRef(
                "nested '/' is not allowed inside secret key".to_string(),
            ));
        }
        if ver_part.is_empty() || ver_part.starts_with('0') {
            return Err(SecretError::InvalidRef(format!(
                "invalid version number '{ver_part}'"
            )));
        }
        let version: u64 = ver_part
            .parse()
            .map_err(|_| SecretError::InvalidRef(format!("non-numeric version '{ver_part}'")))?;
        Self::new(domain, key, version)
    }

    pub fn is_secret_ref(raw: &str) -> bool {
        Self::parse(raw).is_ok()
    }

    pub fn logical_id(&self) -> String {
        format!("{}/{}", self.domain, self.key)
    }

    pub fn to_uri(&self) -> String {
        format!("{SECRET_REF_SCHEME}{}/{}@v{}", self.domain, self.key, self.version)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SECRET_REF_SCHEME}{}/{}@v{}",
            self.domain, self.key, self.version
        )
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Authenticated Encryption (SHA-256 CTR + HMAC-SHA256 EtM)
// ---------------------------------------------------------------------------

/// RFC 2104 HMAC-SHA256 using crate-local FIPS 180-4 SHA-256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut kh = Sha256::new();
        kh.update(key);
        let d = kh.finalize();
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Constant-time byte slice equality for MAC verification.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// PBKDF2-HMAC-SHA256 (single 32-byte block) for external passphrase unlock mode.
fn pbkdf2_hmac_sha256(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(passphrase, &msg);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(passphrase, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

fn derive_subkeys(master_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let k_enc = hmac_sha256(master_key, b"ferro-vault-v1:enc-subkey");
    let k_mac = hmac_sha256(master_key, b"ferro-vault-v1:mac-subkey");
    (k_enc, k_mac)
}

fn keystream_xor(k_enc: &[u8; 32], nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut ctr = 0u32;
    let mut offset = 0usize;
    let mut block_in = [0u8; 20];
    block_in[..16].copy_from_slice(nonce);
    while offset < input.len() {
        block_in[16..20].copy_from_slice(&ctr.to_be_bytes());
        let ks = hmac_sha256(k_enc, &block_in);
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out.push(input[offset + i] ^ ks[i]);
        }
        offset += take;
        ctr = ctr.wrapping_add(1);
    }
    out
}

fn compute_auth_tag(k_mac: &[u8; 32], aad: &[u8], nonce: &[u8; 16], ciphertext: &[u8]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(aad.len() + 8 + 16 + 8 + ciphertext.len());
    payload.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    payload.extend_from_slice(aad);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    payload.extend_from_slice(ciphertext);
    hmac_sha256(k_mac, &payload)
}

fn seal_authenticated(
    master_key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let (k_enc, k_mac) = derive_subkeys(master_key);
    let ciphertext = keystream_xor(&k_enc, nonce, plaintext);
    let tag = compute_auth_tag(&k_mac, aad, nonce, &ciphertext);
    (ciphertext, tag)
}

fn open_authenticated(
    master_key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 32],
) -> Result<Vec<u8>, SecretError> {
    let (k_enc, k_mac) = derive_subkeys(master_key);
    let actual_tag = compute_auth_tag(&k_mac, aad, nonce, ciphertext);
    if !ct_eq(&actual_tag, expected_tag) {
        return Err(SecretError::IntegrityFailure(
            "authentication tag mismatch (tampered vault record or wrong key)".to_string(),
        ));
    }
    Ok(keystream_xor(&k_enc, nonce, ciphertext))
}

fn fill_random_bytes(buf: &mut [u8]) -> Result<(), SecretError> {
    let mut f = File::open("/dev/urandom")
        .map_err(|e| SecretError::Io(format!("failed to open /dev/urandom: {e}")))?;
    f.read_exact(buf)
        .map_err(|e| SecretError::Io(format!("failed to read /dev/urandom: {e}")))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, SecretError> {
    let s = hex.trim();
    if s.len() % 2 != 0 {
        return Err(SecretError::IntegrityFailure(
            "odd-length hex string in vault".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let nibble = |b: u8| -> Result<u8, SecretError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(SecretError::IntegrityFailure(
                "invalid hex character in vault".to_string(),
            )),
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i])?;
        let lo = nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_to_fixed<const N: usize>(hex: &str) -> Result<[u8; N], SecretError> {
    let v = hex_to_bytes(hex)?;
    if v.len() != N {
        return Err(SecretError::IntegrityFailure(format!(
            "expected {N} bytes in vault field, got {}",
            v.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Ensure directory exists with strict `0700` permissions.
fn ensure_secure_dir_0700(dir: &Path) -> Result<(), SecretError> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(dir)
            .map_err(|e| SecretError::Io(format!("failed to create vault dir '{}': {e}", dir.display())))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| SecretError::Io(format!("failed to chmod 0700 '{}': {e}", dir.display())))?;
    let mode = fs::symlink_metadata(dir)
        .map_err(|e| SecretError::Io(e.to_string()))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(SecretError::UnsafePermissions(format!(
            "vault dir '{}' has mode {:04o} (must be 0700)",
            dir.display(),
            mode
        )));
    }
    Ok(())
}

/// Atomically persist sensitive bytes with strict `0600` mode BEFORE any byte is written,
/// followed by file fsync, atomic rename, and parent directory fsync.
pub fn write_secret_file_atomic_0600(path: &Path, content: &[u8]) -> Result<(), SecretError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_secure_dir_0700(parent)?;
        }
    }
    let seq = SECRET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.sec.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("vault"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| SecretError::Io(format!("failed to create '{}': {e}", tmp_path.display())))?;
        if let Err(e) = f.write_all(content) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SecretError::Io(format!("failed to write '{}': {e}", tmp_path.display())));
        }
        if let Err(e) = f.sync_all() {
            let _ = fs::remove_file(&tmp_path);
            return Err(SecretError::Io(format!("failed to fsync '{}': {e}", tmp_path.display())));
        }
    }
    // Enforce 0600 explicitly regardless of process umask.
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SecretError::Io(format!("failed to chmod 0600 '{}': {e}", tmp_path.display())));
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        SecretError::Io(format!("failed to rename '{}' -> '{}': {e}", tmp_path.display(), path.display()))
    })?;
    if let Some(parent) = path.parent() {
        fsync_dir(parent).map_err(SecretError::Io)?;
    }
    Ok(())
}

fn verify_file_mode_0600(path: &Path) -> Result<(), SecretError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| SecretError::Io(format!("failed to stat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(SecretError::UnsafePermissions(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(SecretError::UnsafePermissions(format!(
            "'{}' has overly permissive mode {:04o} (must be 0600)",
            path.display(),
            mode
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Vault Unlock Mode & Encrypted Persistent Store
// ---------------------------------------------------------------------------

/// Vault key-protection mode aligned with `docs/ferroos/transaction-domains.yaml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultUnlockMode {
    /// Mode A: local `0600` device-bound master key allowing unattended reboot recovery.
    /// Prevents config export/git/unprivileged leaks; not offline NAND-extraction proof.
    ModeAAutoBoot,
    /// Mode B: PBKDF2-derived key from external admin passphrase; boots in explicit locked
    /// state until unlocked before secret-dependent WAN/VPN services start.
    ModeBExternalUnlock,
}

impl VaultUnlockMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModeAAutoBoot => "mode_a_auto_boot",
            Self::ModeBExternalUnlock => "mode_b_external_unlock",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s.trim() {
            "mode_b_external_unlock" => Self::ModeBExternalUnlock,
            _ => Self::ModeAAutoBoot,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EncryptedSecretEntry {
    secret_ref: SecretRef,
    created_at_sec: u64,
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 32],
}

/// Local `0600` encrypted versioned Secret Vault backing `SecretRef` resolution and rollback.
#[derive(Clone, Debug)]
pub struct SecretVault {
    vault_dir: PathBuf,
    unlock_mode: VaultUnlockMode,
    salt: [u8; 16],
    key_check_mac: [u8; 32],
    master_key: Option<[u8; 32]>,
    entries: BTreeMap<String, EncryptedSecretEntry>,
}

impl SecretVault {
    /// Open an existing Mode A auto-boot vault or initialize a new one inside `vault_dir` (`0700`).
    pub fn open_or_init_auto(vault_dir: &Path) -> Result<Self, SecretError> {
        ensure_secure_dir_0700(vault_dir)?;
        let vault_path = vault_dir.join(VAULT_FILE_NAME);
        let key_path = vault_dir.join(VAULT_KEY_FILE_NAME);

        if vault_path.exists() {
            verify_file_mode_0600(&vault_path)?;
            let mut vault = Self::load_file_locked(vault_dir)?;
            if vault.unlock_mode == VaultUnlockMode::ModeAAutoBoot {
                verify_file_mode_0600(&key_path)?;
                let key_hex = fs::read_to_string(&key_path)
                    .map_err(|e| SecretError::Io(format!("failed to read vault key: {e}")))?;
                let mk: [u8; 32] = hex_to_fixed(&key_hex)?;
                let check = hmac_sha256(&mk, &vault.salt);
                if !ct_eq(&check, &vault.key_check_mac) {
                    return Err(SecretError::IntegrityFailure(
                        "vault master key verification failed".to_string(),
                    ));
                }
                vault.master_key = Some(mk);
            }
            return Ok(vault);
        }

        let mut master_key = [0u8; 32];
        let mut salt = [0u8; 16];
        fill_random_bytes(&mut master_key)?;
        fill_random_bytes(&mut salt)?;
        let key_check_mac = hmac_sha256(&master_key, &salt);

        write_secret_file_atomic_0600(&key_path, bytes_to_hex(&master_key).as_bytes())?;
        let vault = Self {
            vault_dir: vault_dir.to_path_buf(),
            unlock_mode: VaultUnlockMode::ModeAAutoBoot,
            salt,
            key_check_mac,
            master_key: Some(master_key),
            entries: BTreeMap::new(),
        };
        vault.persist()?;
        Ok(vault)
    }

    /// Initialize a Mode B external-passphrase vault (unlocked immediately in memory; future
    /// cold boots call `open_locked` + `unlock_with_passphrase`).
    pub fn init_external_unlock(vault_dir: &Path, passphrase: &str) -> Result<Self, SecretError> {
        if passphrase.len() < 8 {
            return Err(SecretError::InvalidPassphrase);
        }
        ensure_secure_dir_0700(vault_dir)?;
        let mut salt = [0u8; 16];
        fill_random_bytes(&mut salt)?;
        let master_key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS);
        let key_check_mac = hmac_sha256(&master_key, &salt);

        // Ensure no plaintext/auto-boot key file sits alongside a Mode B vault.
        let key_path = vault_dir.join(VAULT_KEY_FILE_NAME);
        if key_path.exists() {
            let _ = fs::remove_file(&key_path);
        }

        let vault = Self {
            vault_dir: vault_dir.to_path_buf(),
            unlock_mode: VaultUnlockMode::ModeBExternalUnlock,
            salt,
            key_check_mac,
            master_key: Some(master_key),
            entries: BTreeMap::new(),
        };
        vault.persist()?;
        Ok(vault)
    }

    /// Open an existing vault in explicit locked state (requires `unlock_with_passphrase`
    /// before reading or writing secrets).
    pub fn open_locked(vault_dir: &Path) -> Result<Self, SecretError> {
        let vault_path = vault_dir.join(VAULT_FILE_NAME);
        verify_file_mode_0600(&vault_path)?;
        Self::load_file_locked(vault_dir)
    }

    pub fn unlock_mode(&self) -> VaultUnlockMode {
        self.unlock_mode
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    pub fn lock(&mut self) {
        if let Some(ref mut mk) = self.master_key {
            mk.fill(0);
        }
        self.master_key = None;
    }

    /// Unlock a Mode B vault with the external admin passphrase.
    pub fn unlock_with_passphrase(&mut self, passphrase: &str) -> Result<(), SecretError> {
        let candidate = pbkdf2_hmac_sha256(passphrase.as_bytes(), &self.salt, PBKDF2_ITERATIONS);
        let check = hmac_sha256(&candidate, &self.salt);
        if !ct_eq(&check, &self.key_check_mac) {
            return Err(SecretError::InvalidPassphrase);
        }
        self.master_key = Some(candidate);
        Ok(())
    }

    /// Store `plaintext` under `<domain>/<key>`, allocating a monotonic version (`@v1`, `@v2`, ...)
    /// or reusing the latest `SecretRef` if its decrypted value is already identical.
    pub fn put(
        &mut self,
        domain: &str,
        key: &str,
        plaintext: &str,
        now_sec: u64,
    ) -> Result<SecretRef, SecretError> {
        let mk = self.master_key.ok_or(SecretError::VaultLocked)?;
        let _ = SecretRef::new(domain, key, 1)?;

        let existing_versions = self.versions(domain, key);
        if let Some(&latest_ver) = existing_versions.last() {
            let latest_ref = SecretRef::new(domain, key, latest_ver)?;
            if let Ok(existing_plain) = self.get(&latest_ref) {
                if ct_eq(existing_plain.as_bytes(), plaintext.as_bytes()) {
                    return Ok(latest_ref);
                }
            }
        }

        let next_ver = existing_versions.last().copied().unwrap_or(0).saturating_add(1);
        let secret_ref = SecretRef::new(domain, key, next_ver)?;
        let uri = secret_ref.to_uri();
        let mut nonce = [0u8; 16];
        fill_random_bytes(&mut nonce)?;
        let (ciphertext, tag) = seal_authenticated(&mk, &nonce, uri.as_bytes(), plaintext.as_bytes());

        self.entries.insert(
            uri,
            EncryptedSecretEntry {
                secret_ref: secret_ref.clone(),
                created_at_sec: now_sec,
                nonce,
                ciphertext,
                tag,
            },
        );
        self.persist()?;
        Ok(secret_ref)
    }

    /// Resolve and authenticate a specific versioned `SecretRef` back to plaintext in memory.
    pub fn get(&self, secret_ref: &SecretRef) -> Result<String, SecretError> {
        let mk = self.master_key.ok_or(SecretError::VaultLocked)?;
        let uri = secret_ref.to_uri();
        let entry = self
            .entries
            .get(&uri)
            .ok_or_else(|| SecretError::NotFound(uri.clone()))?;
        let plain_bytes = open_authenticated(
            &mk,
            &entry.nonce,
            uri.as_bytes(),
            &entry.ciphertext,
            &entry.tag,
        )?;
        String::from_utf8(plain_bytes).map_err(|_| {
            SecretError::IntegrityFailure(format!("decrypted secret '{uri}' is not valid UTF-8"))
        })
    }

    pub fn contains(&self, secret_ref: &SecretRef) -> bool {
        self.entries.contains_key(&secret_ref.to_uri())
    }

    /// Sorted list of all stored versions for `<domain>/<key>`.
    pub fn versions(&self, domain: &str, key: &str) -> Vec<u64> {
        let mut vers: Vec<u64> = self
            .entries
            .values()
            .filter(|e| e.secret_ref.domain == domain && e.secret_ref.key == key)
            .map(|e| e.secret_ref.version)
            .collect();
        vers.sort_unstable();
        vers
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Prune obsolete secret revisions while strictly retaining every `SecretRef` referenced by
    /// `keep_uris` (HEAD + active rollback window generations) AND the latest `keep_latest_per_key`
    /// versions of each logical key.
    pub fn prune_revisions_keeping(
        &mut self,
        keep_uris: &BTreeSet<String>,
        keep_latest_per_key: usize,
    ) -> Result<usize, SecretError> {
        if !self.is_unlocked() {
            return Err(SecretError::VaultLocked);
        }
        let mut by_logical: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
        for e in self.entries.values() {
            by_logical
                .entry((e.secret_ref.domain.clone(), e.secret_ref.key.clone()))
                .or_default()
                .push(e.secret_ref.version);
        }
        let mut keep_set = keep_uris.clone();
        for ((domain, key), mut vers) in by_logical {
            vers.sort_unstable();
            for v in vers.into_iter().rev().take(keep_latest_per_key.max(1)) {
                if let Ok(r) = SecretRef::new(&domain, &key, v) {
                    keep_set.insert(r.to_uri());
                }
            }
        }

        let before = self.entries.len();
        self.entries.retain(|uri, _| keep_set.contains(uri));
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Rotate the Mode A master key and re-encrypt every stored revision (used for cross-board
    /// migration rebind so factory identity material is never reused).
    pub fn rotate_master_key_auto(&mut self) -> Result<(), SecretError> {
        let old_mk = self.master_key.ok_or(SecretError::VaultLocked)?;
        if self.unlock_mode != VaultUnlockMode::ModeAAutoBoot {
            return Err(SecretError::IntegrityFailure(
                "rotate_master_key_auto only applies to Mode A auto-boot vault".to_string(),
            ));
        }

        let mut decrypted: Vec<(String, SecretRef, u64, Vec<u8>)> = Vec::with_capacity(self.entries.len());
        for (uri, entry) in &self.entries {
            let plain = open_authenticated(
                &old_mk,
                &entry.nonce,
                uri.as_bytes(),
                &entry.ciphertext,
                &entry.tag,
            )?;
            decrypted.push((uri.clone(), entry.secret_ref.clone(), entry.created_at_sec, plain));
        }

        let mut new_mk = [0u8; 32];
        let mut new_salt = [0u8; 16];
        fill_random_bytes(&mut new_mk)?;
        fill_random_bytes(&mut new_salt)?;
        let new_check = hmac_sha256(&new_mk, &new_salt);

        let mut new_entries = BTreeMap::new();
        for (uri, sref, created_at_sec, plain) in decrypted {
            let mut nonce = [0u8; 16];
            fill_random_bytes(&mut nonce)?;
            let (ciphertext, tag) = seal_authenticated(&new_mk, &nonce, uri.as_bytes(), &plain);
            new_entries.insert(
                uri,
                EncryptedSecretEntry {
                    secret_ref: sref,
                    created_at_sec,
                    nonce,
                    ciphertext,
                    tag,
                },
            );
        }

        let key_path = self.vault_dir.join(VAULT_KEY_FILE_NAME);
        write_secret_file_atomic_0600(&key_path, bytes_to_hex(&new_mk).as_bytes())?;
        self.salt = new_salt;
        self.key_check_mac = new_check;
        self.master_key = Some(new_mk);
        self.entries = new_entries;
        self.persist()
    }

    fn persist(&self) -> Result<(), SecretError> {
        let mut meta = TomlTable::new();
        meta.insert("schema".into(), TomlValue::String("ferro-vault/v1".to_string()));
        meta.insert(
            "unlock_mode".into(),
            TomlValue::String(self.unlock_mode.as_str().to_string()),
        );
        meta.insert("salt_hex".into(), TomlValue::String(bytes_to_hex(&self.salt)));
        meta.insert(
            "key_check_mac".into(),
            TomlValue::String(bytes_to_hex(&self.key_check_mac)),
        );

        let mut root = TomlTable::new();
        root.insert("vault".into(), TomlValue::Table(meta));

        if !self.entries.is_empty() {
            let mut arr = Vec::with_capacity(self.entries.len());
            for (uri, entry) in &self.entries {
                let mut t = TomlTable::new();
                t.insert("ref".into(), TomlValue::String(uri.clone()));
                t.insert(
                    "created_at_sec".into(),
                    TomlValue::Int(entry.created_at_sec as i64),
                );
                t.insert(
                    "nonce_hex".into(),
                    TomlValue::String(bytes_to_hex(&entry.nonce)),
                );
                t.insert(
                    "ciphertext_hex".into(),
                    TomlValue::String(bytes_to_hex(&entry.ciphertext)),
                );
                t.insert(
                    "tag_hex".into(),
                    TomlValue::String(bytes_to_hex(&entry.tag)),
                );
                arr.push(TomlValue::Table(t));
            }
            root.insert("secrets".into(), TomlValue::Array(arr));
        }

        let toml_text = serialize_toml(&root);
        let path = self.vault_dir.join(VAULT_FILE_NAME);
        write_secret_file_atomic_0600(&path, toml_text.as_bytes())
    }

    fn load_file_locked(vault_dir: &Path) -> Result<Self, SecretError> {
        let path = vault_dir.join(VAULT_FILE_NAME);
        let text = fs::read_to_string(&path)
            .map_err(|e| SecretError::Io(format!("failed to read vault '{}': {e}", path.display())))?;
        let root = parse_toml(&text)
            .map_err(|e| SecretError::IntegrityFailure(format!("malformed vault TOML: {e}")))?;
        let meta = root
            .get("vault")
            .and_then(|v| v.as_table())
            .ok_or_else(|| SecretError::IntegrityFailure("missing [vault] header".to_string()))?;
        let unlock_mode = VaultUnlockMode::from_str_name(
            meta.get("unlock_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("mode_a_auto_boot"),
        );
        let salt_hex = meta
            .get("salt_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SecretError::IntegrityFailure("missing salt_hex".to_string()))?;
        let mac_hex = meta
            .get("key_check_mac")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SecretError::IntegrityFailure("missing key_check_mac".to_string()))?;
        let salt: [u8; 16] = hex_to_fixed(salt_hex)?;
        let key_check_mac: [u8; 32] = hex_to_fixed(mac_hex)?;

        let mut entries = BTreeMap::new();
        if let Some(arr) = root.get("secrets").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(t) = item.as_table() else {
                    continue;
                };
                let uri = t
                    .get("ref")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| SecretError::IntegrityFailure("secret entry missing ref".into()))?;
                let secret_ref = SecretRef::parse(uri)?;
                let created_at_sec = t
                    .get("created_at_sec")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let nonce: [u8; 16] = hex_to_fixed(
                    t.get("nonce_hex")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )?;
                let ciphertext = hex_to_bytes(
                    t.get("ciphertext_hex")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )?;
                let tag: [u8; 32] = hex_to_fixed(
                    t.get("tag_hex")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )?;
                entries.insert(
                    secret_ref.to_uri(),
                    EncryptedSecretEntry {
                        secret_ref,
                        created_at_sec,
                        nonce,
                        ciphertext,
                        tag,
                    },
                );
            }
        }

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            unlock_mode,
            salt,
            key_check_mac,
            master_key: None,
            entries,
        })
    }
}

// ---------------------------------------------------------------------------
// Sensitive Path Classification, Auto-Sealing & Redaction
// ---------------------------------------------------------------------------

/// Return true if a TOML dotted path or UCI field key carries credentials/secrets.
pub fn is_sensitive_config_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    let leaf = lower
        .rsplit('.')
        .next()
        .unwrap_or(lower.as_str());
    matches!(
        leaf,
        "password"
            | "loid_password"
            | "key"
            | "cluster_key"
            | "psk"
            | "private_key"
            | "preshared_key"
            | "secret"
            | "auth_pass"
            | "bearer_token"
            | "passphrase"
            | "vpn_psk"
            | "wg_private_key"
    ) || lower.ends_with(".password")
        || lower.ends_with(".secret")
        || lower.ends_with(".private_key")
}

/// Redact a value if `path` is sensitive and the value is NOT already an empty string or
/// a valid `SecretRef` (`secret://...`). Returns `(safe_value, was_redacted)`.
pub fn redact_value_for_path(path: &str, raw_value: &str) -> (String, bool) {
    if !is_sensitive_config_path(path) {
        return (raw_value.to_string(), false);
    }
    let trimmed = raw_value.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(trimmed);
    if unquoted.is_empty() || SecretRef::is_secret_ref(unquoted) || unquoted == REDACTED_PLACEHOLDER
    {
        return (raw_value.to_string(), false);
    }
    (REDACTED_PLACEHOLDER.to_string(), true)
}

/// Audit record of a plaintext credential migrated to a versioned `SecretRef`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedFieldMigration {
    pub config_path: String,
    pub secret_ref: SecretRef,
}

impl SealedFieldMigration {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("config_path", &self.config_path);
        w.kv_str("secret_ref", &self.secret_ref.to_uri());
        w.end_obj();
    }
}

/// Collect dotted paths of all non-empty plaintext secret fields in `cfg` that have not yet
/// been converted to versioned `SecretRef` URIs.
pub fn find_plaintext_secret_paths(cfg: &ZwrtConfig) -> Vec<String> {
    let mut out = Vec::new();
    let check = |out: &mut Vec<String>, path: String, val: &str| {
        if !val.trim().is_empty() && !SecretRef::is_secret_ref(val) && val != REDACTED_PLACEHOLDER {
            out.push(path);
        }
    };
    for (name, w) in &cfg.wan {
        check(&mut out, format!("wan.{name}.password"), &w.password);
    }
    for (name, r) in &cfg.wifi {
        check(&mut out, format!("wifi.{name}.key"), &r.key);
    }
    check(&mut out, "pon.loid_password".to_string(), &cfg.pon.loid_password);
    check(&mut out, "mesh.cluster_key".to_string(), &cfg.mesh.cluster_key);
    out
}

/// Collect all `SecretRef` URIs currently referenced anywhere in `cfg`.
pub fn collect_secret_refs(cfg: &ZwrtConfig) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let mut push_if = |v: &str| {
        if let Ok(r) = SecretRef::parse(v) {
            refs.insert(r.to_uri());
        }
    };
    for w in cfg.wan.values() {
        push_if(&w.password);
    }
    for r in cfg.wifi.values() {
        push_if(&r.key);
    }
    push_if(&cfg.pon.loid_password);
    push_if(&cfg.mesh.cluster_key);
    refs
}

/// Seal all plaintext credentials in `cfg` into `vault` and replace each field with its
/// versioned `SecretRef` (`secret://<domain>/<key>@v<N>`), returning `(sealed_cfg, migrations)`.
///
/// Guarantees the returned `ZwrtConfig` has zero plaintext credentials when serialized to TOML.
pub fn seal_config_secrets(
    cfg: &ZwrtConfig,
    vault: &mut SecretVault,
    now_sec: u64,
) -> Result<(ZwrtConfig, Vec<SealedFieldMigration>), SecretError> {
    let mut sealed = cfg.clone();
    let mut migrations = Vec::new();

    let mut seal_field = |domain: &str,
                          key: &str,
                          path: String,
                          field: &mut String|
     -> Result<(), SecretError> {
        if field.trim().is_empty() {
            return Ok(());
        }
        if let Ok(existing_ref) = SecretRef::parse(field) {
            if !vault.contains(&existing_ref) {
                return Err(SecretError::NotFound(existing_ref.to_uri()));
            }
            return Ok(());
        }
        let sref = vault.put(domain, key, field, now_sec)?;
        *field = sref.to_uri();
        migrations.push(SealedFieldMigration {
            config_path: path,
            secret_ref: sref,
        });
        Ok(())
    };

    for (name, w) in &mut sealed.wan {
        seal_field(
            "wan",
            &format!("{name}.password"),
            format!("wan.{name}.password"),
            &mut w.password,
        )?;
    }
    for (name, r) in &mut sealed.wifi {
        seal_field(
            "wifi",
            &format!("{name}.key"),
            format!("wifi.{name}.key"),
            &mut r.key,
        )?;
    }
    seal_field(
        "pon",
        "loid_password",
        "pon.loid_password".to_string(),
        &mut sealed.pon.loid_password,
    )?;
    seal_field(
        "mesh",
        "cluster_key",
        "mesh.cluster_key".to_string(),
        &mut sealed.mesh.cluster_key,
    )?;

    Ok((sealed, migrations))
}

/// Resolve all `SecretRef` fields in `cfg` back to plaintext in memory for runtime executors.
/// Fails cleanly with `SecretError::VaultLocked` or `SecretError::NotFound` if unresolvable.
pub fn resolve_config_secrets(
    cfg: &ZwrtConfig,
    vault: &SecretVault,
) -> Result<ZwrtConfig, SecretError> {
    let mut resolved = cfg.clone();

    let resolve_field = |field: &mut String| -> Result<(), SecretError> {
        if field.trim().starts_with(SECRET_REF_SCHEME) {
            let sref = SecretRef::parse(field)?;
            *field = vault.get(&sref)?;
        }
        Ok(())
    };

    for w in resolved.wan.values_mut() {
        resolve_field(&mut w.password)?;
    }
    for r in resolved.wifi.values_mut() {
        resolve_field(&mut r.key)?;
    }
    resolve_field(&mut resolved.pon.loid_password)?;
    resolve_field(&mut resolved.mesh.cluster_key)?;

    Ok(resolved)
}

/// Produce a redacted copy of `cfg` suitable for logs, API previews, or `FerroProfile.toml`
/// exports: any unsealed plaintext secret becomes `***REDACTED***` (safe `SecretRef` URIs
/// remain intact unless `strip_secret_refs` is true for shareable profiles).
pub fn redact_config(cfg: &ZwrtConfig, strip_secret_refs: bool) -> ZwrtConfig {
    let mut out = cfg.clone();
    let scrub = |field: &mut String| {
        if field.trim().is_empty() {
            return;
        }
        if SecretRef::is_secret_ref(field) {
            if strip_secret_refs {
                *field = REDACTED_PLACEHOLDER.to_string();
            }
        } else {
            *field = REDACTED_PLACEHOLDER.to_string();
        }
    };
    for w in out.wan.values_mut() {
        scrub(&mut w.password);
    }
    for r in out.wifi.values_mut() {
        scrub(&mut r.key);
    }
    scrub(&mut out.pon.loid_password);
    scrub(&mut out.mesh.cluster_key);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_vector_2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            bytes_to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn secret_ref_strict_parsing_and_rejection() {
        let r = SecretRef::parse("secret://wan/wan0.password@v1").unwrap();
        assert_eq!(r.domain, "wan");
        assert_eq!(r.key, "wan0.password");
        assert_eq!(r.version, 1);
        assert_eq!(r.to_uri(), "secret://wan/wan0.password@v1");

        for bad in [
            "",
            "plaintext-pass",
            "secret://wan/wan0.password",
            "secret://wan/wan0.password@v0",
            "secret://wan/wan0.password@v01",
            "secret://WAN/upper@v1",
            "secret://../escape@v1",
            "secret://wan/a/b@v1",
        ] {
            assert!(SecretRef::parse(bad).is_err(), "must reject '{bad}'");
        }
    }
}
