// SPDX-License-Identifier: GPL-2.0-only
//! Host unit + fault-injection test matrix for `ferro-upgrade` (covers every item in `#1208` Sec 3F
//! and `#1207` Sec 3A).

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::gzip::{gunzip_bytes, gzip_bytes};
use ferro_common::manifest::{
    BackupProfile, ConfigRestoredMarker, FerroBackupManifest, PkgRestoreManifest, RestoreSource,
    FERRO_MANIFEST_REL_PATH, PKG_RESTORE_MANIFEST_REL_PATH,
};
use ferro_common::sha256::sha256_hex;
use ferro_common::tar::{TarReader, TarWriter};
use ferro_common::uci::UciPackage;
use ferro_upgrade::{
    inspect_image, list_files, pack_to_file, pack_to_writer, run_cli, unpack_archive,
    verify_archive, PackOptions, UnpackMode, UnpackOptions, VerifyMode, VerifyOptions,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "ferro-upgrade-test-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_exec_file(path: &Path, content: &[u8]) {
    write_file(path, content);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn build_mock_sysroot(tag: &str) -> PathBuf {
    let root = temp_dir(tag);
    write_file(
        &root.join("proc/device-tree/compatible"),
        b"zte,zxen-g100s-17n3\0zte,zx279133\0",
    );
    write_file(
        &root.join("proc/mtd"),
        b"dev:    size   erasesize  name\n\
         mtd0: 00100000 00040000 \"u-boot\"\n\
         mtd4: 01000000 00040000 \"kernel\"\n\
         mtd5: 1d000000 00040000 \"ubi\"\n",
    );
    write_file(&root.join("sys/class/mtd/mtd4/offset"), b"29360128\n"); // 0x01c00000
    write_file(&root.join("sys/class/mtd/mtd5/offset"), b"46137344\n"); // 0x02c00000
    write_file(
        &root.join("proc/meminfo"),
        b"MemTotal:        524288 kB\nMemAvailable:    320000 kB\n",
    );
    write_file(
        &root.join("proc/sys/kernel/random/boot_id"),
        b"11111111-2222-3333-4444-555555555555\n",
    );
    write_file(&root.join("proc/sys/kernel/osrelease"), b"6.6.110\n");
    write_file(&root.join("etc/zwrt_version"), b"6.0.0\n");
    write_file(
        &root.join("etc/config/system"),
        b"config system\n\toption hostname 'FerroOS'\n\toption compat_version '2.0'\n",
    );
    write_file(
        &root.join("etc/config/network"),
        b"config interface 'lan'\n\toption ipaddr '192.168.10.1'\n",
    );
    write_file(
        &root.join("etc/passwd"),
        b"root:x:0:0:root:/root:/bin/ash\n",
    );
    write_file(&root.join("etc/group"), b"root:x:0:\n");
    write_file(&root.join("etc/shadow"), b"root:$6$abc:0:0:99999:7:::\n");
    write_file(
        &root.join("etc/sysupgrade.conf"),
        b"/etc/config/\n/etc/passwd\n/etc/group\n/etc/shadow\n/etc/mihomo/\n/etc/ferro/\n/etc/lucky/\n/etc/firmware/zte/zx279133/mcode_intel.bin\n",
    );
    write_file(
        &root.join("rom/lib/apk/db/installed"),
        b"P:base-files\nV:1-r1\n\nP:kernel\nV:6.6.110~0123456789abcdef0123456789abcdef-r1\n\nP:miniupnpd-nftables\nV:2.3.7-r1\np:miniupnpd=2.3.7-r1\n\n",
    );
    write_file(
        &root.join("lib/apk/db/installed"),
        b"P:base-files\nV:1-r1\n\nP:kernel\nV:6.6.110~0123456789abcdef0123456789abcdef-r1\n\nP:miniupnpd-nftables\nV:2.3.7-r1\np:miniupnpd=2.3.7-r1\n\nP:tailscale\nV:1.80-r1\n\nP:sing-box\nV:1.11-r1\n\n",
    );
    write_file(
        &root.join("etc/apk/world"),
        b"# user world packages\nbase-files\nminiupnpd\n!negated-pkg\ntailscale@testing\nsing-box>=1.10\n--allow-untrusted\n../evil\naria2\n",
    );
    root
}

/// Helper: craft a raw tar header with arbitrary fields (for adversarial tests).
fn raw_tar_header(name: &str, typeflag: u8, mode: u32, size: u64, linkname: &str) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    hdr[136..148].copy_from_slice(format!("{:011o}\0", 1_766_620_000u64).as_bytes());
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    hdr
}

fn append_raw_member(buf: &mut Vec<u8>, name: &str, typeflag: u8, mode: u32, data: &[u8], link: &str) {
    buf.extend_from_slice(&raw_tar_header(name, typeflag, mode, data.len() as u64, link));
    buf.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        buf.extend_from_slice(&vec![0u8; 512 - rem]);
    }
}

fn finish_raw_tar_gz(raw: &mut Vec<u8>) -> Vec<u8> {
    raw.extend_from_slice(&[0u8; 1024]);
    gzip_bytes(raw).unwrap()
}

// ============================================================================
// 1. Archive / Tar / Gzip Framing, UTF-8, Spaces, >100B PAX, Tamper & CRC
// ============================================================================

#[test]
fn framing_boundaries_utf8_spaces_pax_and_tamper_detection() {
    let root = build_mock_sysroot("framing");

    // 0B, 511B, 512B, 513B, 1024B members
    for (name, len) in [
        ("etc/ferro/size_0.bin", 0usize),
        ("etc/ferro/size_511.bin", 511),
        ("etc/ferro/size_512.bin", 512),
        ("etc/ferro/size_513.bin", 513),
        ("etc/ferro/size_1024.bin", 1024),
    ] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 29 + 3) & 0xff) as u8).collect();
        write_file(&root.join(name), &data);
    }

    // UTF-8 Chinese filename, space in filename, and >100B PAX path
    let utf8_rel = "etc/mihomo/profiles/香港节点.yaml";
    let space_rel = "etc/mihomo/profiles/My Home Profile.yaml";
    let long_rel = format!(
        "etc/mihomo/profiles/{}_long_config.yaml",
        "segment_1234567890_".repeat(6)
    );
    assert!(long_rel.len() > 110);
    write_file(&root.join(utf8_rel), b"proxies: [{name: hk}]\n");
    write_file(&root.join(space_rel), b"proxies: [{name: home}]\n");
    write_file(&root.join(&long_rel), b"proxies: [{name: long}]\n");

    // APK conffiles_static with space in path (changed from recorded hash)
    write_file(
        &root.join("lib/apk/packages/custom.conffiles_static"),
        b"/etc/ferro/with space.conf 0000000000000000000000000000000000000000000000000000000000000000\n",
    );
    write_file(&root.join("etc/ferro/with space.conf"), b"changed=1\n");

    let archive = root.join("out.tar.gz");
    let opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        ..Default::default()
    };
    let summary = pack_to_file(&archive, &opts).expect("pack must succeed");
    assert!(!summary.manifest.entries.is_empty());

    // Verify clean archive
    let report = verify_archive(&archive, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect("verify must pass");
    assert!(!report.legacy);
    assert_eq!(report.profile, Some(BackupProfile::WebConfig));
    assert!(report.config_entry_count >= 9);

    // Unpack into fresh target and verify byte-for-byte identity
    let dst = temp_dir("framing-dst");
    let mut uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    uopts.target = dst.clone();
    uopts.sync_compat = false;
    unpack_archive(&archive, &uopts).expect("unpack must pass");

    assert_eq!(fs::read(dst.join("etc/ferro/size_0.bin")).unwrap().len(), 0);
    assert_eq!(fs::read(dst.join("etc/ferro/size_511.bin")).unwrap().len(), 511);
    assert_eq!(fs::read(dst.join("etc/ferro/size_512.bin")).unwrap().len(), 512);
    assert_eq!(fs::read(dst.join("etc/ferro/size_513.bin")).unwrap().len(), 513);
    assert_eq!(fs::read(dst.join("etc/ferro/size_1024.bin")).unwrap().len(), 1024);
    assert_eq!(fs::read_to_string(dst.join(utf8_rel)).unwrap(), "proxies: [{name: hk}]\n");
    assert_eq!(fs::read_to_string(dst.join(space_rel)).unwrap(), "proxies: [{name: home}]\n");
    assert_eq!(fs::read_to_string(dst.join(&long_rel)).unwrap(), "proxies: [{name: long}]\n");
    assert_eq!(
        fs::read_to_string(dst.join("etc/ferro/with space.conf")).unwrap(),
        "changed=1\n"
    );

    // Truncated gzip must be rejected
    let raw_gz = fs::read(&archive).unwrap();
    let trunc_path = root.join("trunc.tar.gz");
    fs::write(&trunc_path, &raw_gz[..raw_gz.len() - 6]).unwrap();
    assert!(verify_archive(&trunc_path, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_err());

    // Flipped gzip CRC bit must be rejected
    let mut bad_crc = raw_gz.clone();
    let len = bad_crc.len();
    bad_crc[len - 6] ^= 0x01;
    let crc_path = root.join("badcrc.tar.gz");
    fs::write(&crc_path, &bad_crc).unwrap();
    assert!(verify_archive(&crc_path, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_err());

    // Tampered member payload vs ferro-manifest.json SHA-256 must be rejected
    let mut plain_tar = gunzip_bytes(&raw_gz, 64 * 1024 * 1024).unwrap();
    let needle = b"192.168.10.1";
    let pos = plain_tar
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("network payload present");
    plain_tar[pos] = b'2'; // flip '1' -> '2' without updating manifest SHA-256
    let tampered_path = root.join("tampered.tar.gz");
    fs::write(&tampered_path, gzip_bytes(&plain_tar).unwrap()).unwrap();
    let err = verify_archive(&tampered_path, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect_err("tampered payload must fail SHA-256 check");
    assert!(err.contains("SHA-256 mismatch"), "unexpected err: {err}");

    // Empty conffiles list (metadata-only archive) must fail verification
    let empty_list = root.join("empty.list");
    write_file(&empty_list, b"# no files\n");
    let meta_only = root.join("meta-only.tar.gz");
    let meta_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        conffiles_list: Some(empty_list),
        ..Default::default()
    };
    pack_to_file(&meta_only, &meta_opts).unwrap();
    let err = verify_archive(&meta_only, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect_err("metadata-only archive must be rejected");
    assert!(err.contains("no valid configuration files"), "unexpected err: {err}");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&dst);
}

// ============================================================================
// 2. Legacy Compatibility (v4.6.3-v5.0.3 lone zero block & plain OpenWrt tar.gz)
// ============================================================================

#[test]
fn legacy_lone_zero_block_and_plain_openwrt_archive_succeed() {
    let dir = temp_dir("legacy");

    // Synthetic v4.6.3-v5.0.3 archive: zero-byte user_world_packages.txt + LONE 512B ZERO BLOCK + etc/config/network
    let mut raw = Vec::new();
    append_raw_member(&mut raw, "etc/backup/user_world_packages.txt", b'0', 0o644, b"", "");
    raw.extend_from_slice(&[0u8; 512]); // lone 512B zero block bug from old tar.sh!
    append_raw_member(
        &mut raw,
        "etc/config/network",
        b'0',
        0o600,
        b"config interface 'lan'\n\toption ipaddr '192.168.50.1'\n",
        "",
    );
    let gz = finish_raw_tar_gz(&mut raw);
    let legacy_path = dir.join("legacy-lone-zero.tgz");
    fs::write(&legacy_path, &gz).unwrap();

    // Verify in both Upgrade (sysupgrade -f / preflight) and WebRestore modes
    let rep_up = verify_archive(&legacy_path, &VerifyOptions::for_mode(VerifyMode::Upgrade))
        .expect("legacy lone-zero archive must pass upgrade verify");
    assert!(rep_up.legacy);
    assert_eq!(rep_up.config_entry_count, 1);

    let rep_web = verify_archive(&legacy_path, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect("legacy lone-zero archive must pass web-restore verify");
    assert!(rep_web.legacy);

    // Unpack in Preinit mode -> writes BOTH /tmp/zwrt-config-restored & persistent config-restored.json
    let dst = temp_dir("legacy-dst");
    let state_file = dst.join("tmp/zwrt-config-restored");
    let marker_file = dst.join("overlay/.zwrt/config-restored.json");
    let uopts = UnpackOptions {
        target: dst.clone(),
        mode: UnpackMode::Preinit,
        max_uncompressed: ferro_upgrade::UPGRADE_MAX_UNCOMPRESSED_BYTES,
        sync_compat: false,
        state_file: Some(state_file.clone()),
        persistent_marker: Some(marker_file.clone()),
    };
    let summary = unpack_archive(&legacy_path, &uopts).expect("legacy unpack must succeed");
    assert!(summary.report.legacy);
    assert!(fs::read_to_string(dst.join("etc/config/network"))
        .unwrap()
        .contains("192.168.50.1"));
    assert_eq!(fs::read_to_string(&state_file).unwrap(), "ok\n");
    let marker = ConfigRestoredMarker::parse(&fs::read_to_string(&marker_file).unwrap()).unwrap();
    assert!(marker.is_ok());
    assert_eq!(marker.archive_sha256, summary.report.archive_sha256);

    // Plain OpenWrt sysupgrade -b tarball with leading `./` and no manifest
    let mut plain = Vec::new();
    append_raw_member(&mut plain, "./etc/config/wireless", b'0', 0o600, b"config wifi-device 'radio0'\n", "");
    let plain_path = dir.join("openwrt-plain.tgz");
    fs::write(&plain_path, finish_raw_tar_gz(&mut plain)).unwrap();
    let rep_plain = verify_archive(&plain_path, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect("plain OpenWrt archive must pass");
    assert!(rep_plain.legacy);
    assert_eq!(rep_plain.config_entry_count, 1);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dst);
}

// ============================================================================
// 3. Security & Adversarial Inputs (all rejected with ZERO files extracted!)
// ============================================================================

#[test]
fn adversarial_archives_rejected_with_zero_files_extracted() {
    let dir = temp_dir("adversarial");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("dotdot_traversal", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "../etc/pwned", b'0', 0o644, b"bad", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("absolute_path", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "/etc/shadow", b'0', 0o600, b"root::0:::\n", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("backslash_path", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc\\config\\network", b'0', 0o644, b"bad", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("usr_sbin_overwrite_in_web_restore", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "usr/sbin/ferro-apid", b'0', 0o755, b"\x7fELF", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("setuid_4755", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o4755, b"ok\n", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("char_device", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/null", b'3', 0o666, b"", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("block_device", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/sda", b'4', 0o660, b"", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("fifo", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/pipe", b'6', 0o644, b"", "");
            finish_raw_tar_gz(&mut r)
        }),
        ("hardlink", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/hl", b'1', 0o644, b"", "etc/config/network");
            finish_raw_tar_gz(&mut r)
        }),
        ("symlink_escape_absolute", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/escape", b'2', 0o777, b"", "/usr/sbin/dropbear");
            finish_raw_tar_gz(&mut r)
        }),
        ("symlink_escape_relative", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/config/network", b'0', 0o644, b"ok\n", "");
            append_raw_member(&mut r, "etc/rc.d/S99evil", b'2', 0o777, b"", "../../usr/bin/sh");
            finish_raw_tar_gz(&mut r)
        }),
        ("symlink_dir_chain_escape", {
            let mut r = Vec::new();
            append_raw_member(&mut r, "etc/sub", b'2', 0o777, b"", "../etc/real");
            append_raw_member(&mut r, "etc/sub/payload", b'0', 0o644, b"pwn", "");
            finish_raw_tar_gz(&mut r)
        }),
    ];

    for (name, bytes) in cases {
        let p = dir.join(format!("{name}.tgz"));
        fs::write(&p, &bytes).unwrap();
        let target = dir.join(format!("dst-{name}"));
        fs::create_dir_all(&target).unwrap();

        let mut uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
        uopts.target = target.clone();
        uopts.sync_compat = false;

        assert!(
            unpack_archive(&p, &uopts).is_err(),
            "adversarial case '{name}' MUST be rejected"
        );
        // Zero files extracted!
        assert_eq!(
            fs::read_dir(&target).unwrap().count(),
            0,
            "adversarial case '{name}' must extract zero files"
        );
    }

    // Valid relative symlink inside /etc/rc.d/ + /var/lib/tailscale/ MUST PASS
    let mut valid_raw = Vec::new();
    append_raw_member(&mut valid_raw, "etc/init.d/demo", b'0', 0o755, b"#!/bin/sh\n", "");
    append_raw_member(&mut valid_raw, "etc/rc.d/S99demo", b'2', 0o777, b"", "../init.d/demo");
    append_raw_member(
        &mut valid_raw,
        "var/lib/tailscale/tailscaled.state",
        b'0',
        0o600,
        b"{}",
        "",
    );
    let valid_path = dir.join("valid-rel-symlink.tgz");
    fs::write(&valid_path, finish_raw_tar_gz(&mut valid_raw)).unwrap();
    let ok_dst = dir.join("dst-valid");
    fs::create_dir_all(&ok_dst).unwrap();
    let mut ok_opts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    ok_opts.target = ok_dst.clone();
    ok_opts.sync_compat = false;
    unpack_archive(&valid_path, &ok_opts).expect("valid relative symlink inside etc/ must pass");
    assert_eq!(
        fs::read_link(ok_dst.join("etc/rc.d/S99demo")).unwrap(),
        PathBuf::from("../init.d/demo")
    );

    // 600 KiB tar-listing bypass test (>512 KiB of tar -tvzf output with malicious tail!)
    let mut huge_list_buf = Vec::new();
    {
        let mut tw = TarWriter::new(&mut huge_list_buf);
        // 7500 entries * ~85 bytes of `tar -tvzf` listing per line = ~637 KiB (> 512 KiB!)
        for idx in 0..7500u32 {
            let p = format!("etc/ferro/listing_pad_dir/entry_{idx:05}.conf");
            tw.append_bytes(&p, 0o644, 1_766_620_000, b"a=1\n").unwrap();
        }
        // Malicious tail beyond 512 KiB listing truncation point!
        tw.append_bytes("usr/sbin/ferro-apid", 0o755, 1_766_620_000, b"\x7fELF")
            .unwrap();
        tw.finish().unwrap();
    }
    let listing_bypass_path = dir.join("listing-bypass.tgz");
    fs::write(&listing_bypass_path, gzip_bytes(&huge_list_buf).unwrap()).unwrap();
    let bypass_dst = dir.join("dst-bypass");
    fs::create_dir_all(&bypass_dst).unwrap();
    let mut bopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    bopts.target = bypass_dst.clone();
    bopts.sync_compat = false;
    let err = unpack_archive(&listing_bypass_path, &bopts)
        .expect_err("600 KiB listing tail malicious entry MUST be caught");
    assert!(err.contains("allowlist"), "unexpected err: {err}");
    assert_eq!(fs::read_dir(&bypass_dst).unwrap().count(), 0);

    // Decompression bomb: tiny compressed gzip expanding to >32 MiB zeros -> rejected with 0 files extracted
    let mut bomb_tar = Vec::new();
    {
        let mut tw = TarWriter::new(&mut bomb_tar);
        tw.append_bytes("etc/config/network", 0o644, 1_766_620_000, b"ok\n").unwrap();
        let big_zeros = vec![0u8; 34 * 1024 * 1024]; // 34 MiB > 32 MiB WebRestore cap
        tw.append_bytes("etc/ferro/bomb.bin", 0o644, 1_766_620_000, &big_zeros)
            .unwrap();
        tw.finish().unwrap();
    }
    let bomb_gz = gzip_bytes(&bomb_tar).unwrap();
    assert!(bomb_gz.len() < 128 * 1024, "bomb gzip should be tiny");
    let bomb_path = dir.join("bomb.tgz");
    fs::write(&bomb_path, &bomb_gz).unwrap();
    let bomb_dst = dir.join("dst-bomb");
    fs::create_dir_all(&bomb_dst).unwrap();
    let mut bomb_opts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    bomb_opts.target = bomb_dst.clone();
    bomb_opts.sync_compat = false;
    let err = unpack_archive(&bomb_path, &bomb_opts).expect_err("34 MiB bomb must fail");
    assert!(err.contains("uncompressed size limit exceeded"), "unexpected err: {err}");
    assert_eq!(fs::read_dir(&bomb_dst).unwrap().count(), 0);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. TOCTOU & Live-Restore Safety (vanishing .tmp, passwd/shadow merge, compat_version resync, stale markers)
// ============================================================================

#[test]
fn toctou_vanishing_file_and_live_restore_account_merge_compat_resync_and_marker_cleanup() {
    let src = build_mock_sysroot("toctou-src");

    // Transient .tmp files in /etc/ferro/ must be excluded automatically
    write_file(&src.join("etc/ferro/live.json"), b"{\"ok\":true}\n");
    write_file(&src.join("etc/ferro/.live.json.123.tmp"), b"partial");
    write_file(&src.join("etc/ferro/upload.part"), b"partial");

    // Legacy 1.0 compat_version in backup + passwd/shadow WITHOUT trailing newlines!
    write_file(
        &src.join("etc/config/system"),
        b"config system\n\toption hostname 'OldRouter'\n\toption compat_version '1.0'\n",
    );
    write_file(&src.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/ash"); // no trailing \n!
    write_file(&src.join("etc/group"), b"root:x:0:"); // no trailing \n!
    write_file(&src.join("etc/shadow"), b"root:$6$oldhash:0:0:99999:7:::"); // no trailing \n!

    // Also test vanishing ENOENT file via conffiles_list
    let custom_list = src.join("conffiles.list");
    write_file(
        &custom_list,
        b"/etc/config/system\n/etc/config/network\n/etc/passwd\n/etc/group\n/etc/shadow\n/etc/ferro/live.json\n/etc/ferro/vanished_mid_pack.conf\n",
    );
    let archive = src.join("backup.tar.gz");
    let opts = PackOptions {
        sysroot: src.clone(),
        profile: BackupProfile::WebConfig,
        conffiles_list: Some(custom_list),
        ..Default::default()
    };
    let summary = pack_to_file(&archive, &opts).expect("vanishing ENOENT file must not abort pack");
    assert!(summary
        .manifest
        .entries
        .iter()
        .all(|e| !e.path.ends_with(".tmp") && !e.path.contains("vanished_mid_pack")));

    // Prepare LiveRestore target: unified G100S-17N3 (compat 2.0) with new v6.0 ROM system user & `*` in shadow
    let dst = build_mock_sysroot("live-dst");
    write_file(
        &dst.join("rom/etc/passwd"),
        b"root:x:0:0:root:/root:/bin/ash\nferro-svc:x:999:999:Ferro:/var/run:/bin/false\n",
    );
    write_file(&dst.join("rom/etc/group"), b"root:x:0:\nferro-svc:x:999:\n");
    write_file(
        &dst.join("rom/etc/shadow"),
        b"root:*:0:0:99999:7:::\nferro-svc:*:0:0:99999:7:::\n",
    );
    // Stale restore markers that MUST be cleared on live-restore
    write_file(&dst.join("etc/backup/restore-user-packages.done"), b"old\n");
    write_file(&dst.join("etc/backup/restore-user-packages.failed"), b"old\n");
    write_file(&dst.join("etc/backup/pkg-restore-state.json"), b"{\"schema\":1,\"state\":\"completed\"}\n");

    let mut uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    uopts.target = dst.clone();
    let unpack_sum = unpack_archive(&archive, &uopts).expect("live-restore must succeed");

    // 1. Account merge: no line concatenation, `*` preserved literally (zero globbing!), mode 0600 on shadow
    assert!(unpack_sum.merged_accounts);
    let passwd = fs::read_to_string(dst.join("etc/passwd")).unwrap();
    assert_eq!(
        passwd.lines().collect::<Vec<_>>(),
        vec![
            "root:x:0:0:root:/root:/bin/ash",
            "ferro-svc:x:999:999:Ferro:/var/run:/bin/false"
        ]
    );
    let shadow = fs::read_to_string(dst.join("etc/shadow")).unwrap();
    assert_eq!(
        shadow.lines().collect::<Vec<_>>(),
        vec![
            "root:$6$oldhash:0:0:99999:7:::",
            "ferro-svc:*:0:0:99999:7:::"
        ]
    );
    assert_eq!(
        fs::metadata(dst.join("etc/shadow")).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 2. compat_version auto-resynced from 1.0 -> 2.0 while preserving user hostname 'OldRouter'!
    assert_eq!(unpack_sum.compat_synced_to.as_deref(), Some("2.0"));
    let sys_pkg = UciPackage::load(&dst, "system").unwrap();
    assert_eq!(sys_pkg.get("@system[0]", "compat_version"), Some("2.0"));
    assert_eq!(sys_pkg.get("@system[0]", "hostname"), Some("OldRouter"));

    // 3. Stale restore markers cleared
    assert!(!dst.join("etc/backup/restore-user-packages.done").exists());
    assert!(!dst.join("etc/backup/restore-user-packages.failed").exists());
    assert!(!dst.join("etc/backup/pkg-restore-state.json").exists());

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&dst);
}

// ============================================================================
// 5. Manifest Contracts, Web-Config vs Upgrade Split, Budget & 256M/512M NAND
// ============================================================================

#[test]
fn manifest_contracts_web_vs_upgrade_split_and_unified_budgets() {
    let root = build_mock_sysroot("split-budget");

    // Disabled vs enabled executable init scripts + non-executable junk
    write_exec_file(
        &root.join("etc/init.d/aria2"),
        b"#!/bin/sh /etc/rc.common\nSTART=95\nSTOP=10\n",
    );
    write_exec_file(
        &root.join("etc/init.d/mihomo"),
        b"#!/bin/sh /etc/rc.common\nSTART=99\nSTOP=10\n",
    );
    write_file(&root.join("etc/init.d/README.txt"), b"not executable\n");
    fs::create_dir_all(root.join("etc/rc.d")).unwrap();
    std::os::unix::fs::symlink("../init.d/mihomo", root.join("etc/rc.d/S99mihomo")).unwrap();
    std::os::unix::fs::symlink("../init.d/mihomo", root.join("etc/rc.d/K10mihomo")).unwrap();

    // Custom APK key vs ROM APK key
    write_file(&root.join("rom/etc/apk/keys/public-key.pem"), b"ROM-KEY\n");
    write_file(&root.join("etc/apk/keys/public-key.pem"), b"ROM-KEY\n");
    write_file(&root.join("etc/apk/keys/thirdparty.pem"), b"CUSTOM-KEY\n");

    // ROM-identical NPU microcode (must be excluded!)
    write_file(
        &root.join("rom/etc/firmware/zte/zx279133/mcode_intel.bin"),
        b"MCODE_V1",
    );
    write_file(
        &root.join("etc/firmware/zte/zx279133/mcode_intel.bin"),
        b"MCODE_V1",
    );

    // Raw binaries (mihomo via regular symlink to test deref, lucky regular), Geo DB, UI, cache, .bak
    write_file(&root.join("opt/mihomo-real"), &vec![b'M'; 256 * 1024]);
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink(root.join("opt/mihomo-real"), root.join("usr/bin/mihomo")).unwrap();
    write_file(&root.join("usr/sbin/lucky"), &vec![b'L'; 128 * 1024]);
    write_file(&root.join("etc/mihomo/config.yaml"), b"mixed-port: 7890\n");
    write_file(&root.join("etc/mihomo/geoip.metadb"), &vec![b'G'; 64 * 1024]);
    write_file(&root.join("etc/mihomo/ui/index.html"), b"<html>ui</html>");
    write_file(&root.join("etc/mihomo/cache.db"), b"cache");
    write_file(&root.join("etc/lucky/app.log"), b"log");
    write_file(&root.join("etc/urandom.seed"), &[0xa5; 512]);
    write_file(&root.join("etc/ferro/old.full.bak"), b"bak");
    write_file(&root.join("etc/ferro/old.legacy.bak"), b"bak");
    write_file(&root.join("etc/ipsec-gw/ipsec-gw-ctl.pre-r7.bak"), b"bak");
    write_file(&root.join("etc/ipsec-gw/ipsec_gw.nft.bak-before-google6"), b"bak");

    // A) web-config profile excludes raw bins, geo, UI, cache, logs, .bak, ROM mcode, ROM keys
    let web_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        ..Default::default()
    };
    let web_list = list_files(&web_opts).unwrap();
    assert!(web_list.contains(&"/etc/mihomo/config.yaml".to_string()));
    assert!(web_list.contains(&"/etc/apk/keys/thirdparty.pem".to_string()));
    for forbidden in [
        "/usr/bin/mihomo",
        "/usr/sbin/lucky",
        "/etc/mihomo/geoip.metadb",
        "/etc/mihomo/ui/index.html",
        "/etc/mihomo/cache.db",
        "/etc/lucky/app.log",
        "/etc/urandom.seed",
        "/etc/ferro/old.full.bak",
        "/etc/ferro/old.legacy.bak",
        "/etc/ipsec-gw/ipsec-gw-ctl.pre-r7.bak",
        "/etc/ipsec-gw/ipsec_gw.nft.bak-before-google6",
        "/etc/firmware/zte/zx279133/mcode_intel.bin",
        "/etc/apk/keys/public-key.pem",
    ] {
        assert!(
            !web_list.contains(&forbidden.to_string()),
            "web-config must exclude {forbidden}"
        );
    }

    let web_tgz = root.join("web.tgz");
    let web_sum = pack_to_file(&web_tgz, &web_opts).unwrap();
    assert_eq!(web_sum.pkg_manifest.source, RestoreSource::WebBackup);
    assert_eq!(web_sum.pkg_manifest.apk_world, vec!["tailscale", "sing-box", "aria2"]);
    assert_eq!(web_sum.pkg_manifest.disabled_services, vec!["aria2"]);
    assert_eq!(web_sum.pkg_manifest.custom_apk_keys.len(), 1);
    assert_eq!(web_sum.pkg_manifest.custom_apk_keys[0].name, "thirdparty.pem");
    assert_eq!(
        web_sum.pkg_manifest.custom_apk_keys[0].sha256,
        sha256_hex(b"CUSTOM-KEY\n")
    );
    assert!(web_sum
        .pkg_manifest
        .raw_binaries
        .iter()
        .all(|r| r.status == "excluded_web_backup"));

    // B) upgrade profile with ample budget packs binaries (dereferenced!), BOTH S* & K* symlinks, Geo, UI
    let up_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::Upgrade,
        ..Default::default()
    };
    let up_tgz = root.join("upgrade-ok.tgz");
    let up_sum = pack_to_file(&up_tgz, &up_opts).unwrap();
    assert_eq!(up_sum.pkg_manifest.source, RestoreSource::Sysupgrade);
    assert_eq!(up_sum.pkg_manifest.from_vermagic, "0123456789abcdef0123456789abcdef");
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "etc/rc.d/S99mihomo" && e.kind == "symlink"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "etc/rc.d/K10mihomo" && e.kind == "symlink"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "usr/bin/mihomo" && e.kind == "file"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "usr/sbin/lucky" && e.kind == "file"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "etc/mihomo/geoip.metadb" && e.kind == "file"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "etc/mihomo/ui/index.html" && e.kind == "file"));
    assert!(up_sum.manifest.entries.iter().any(|e| e.path == "etc/urandom.seed" && e.kind == "file"));
    for excluded_bak in [
        "etc/ferro/old.full.bak",
        "etc/ferro/old.legacy.bak",
        "etc/ipsec-gw/ipsec-gw-ctl.pre-r7.bak",
        "etc/ipsec-gw/ipsec_gw.nft.bak-before-google6",
    ] {
        assert!(
            !up_sum.manifest.entries.iter().any(|e| e.path == excluded_bak),
            "upgrade profile must exclude legacy backup artifact {excluded_bak}"
        );
    }
    assert!(up_sum.manifest.skipped.is_empty());
    let mihomo_rb = up_sum
        .pkg_manifest
        .raw_binaries
        .iter()
        .find(|r| r.id == "mihomo")
        .unwrap();
    assert_eq!(mihomo_rb.status, "preserved");
    assert!(mihomo_rb.enabled);
    assert_eq!(mihomo_rb.sha256.as_deref(), Some(sha256_hex(&vec![b'M'; 256 * 1024]).as_str()));

    // Verify pkg-restore-manifest.json is actually embedded inside the archive
    let gz_bytes = fs::read(&up_tgz).unwrap();
    let raw_tar = gunzip_bytes(&gz_bytes, 32 * 1024 * 1024).unwrap();
    let mut tr = TarReader::new(raw_tar.as_slice());
    let mut found_pkg_manifest = false;
    let mut found_ferro_manifest = false;
    while let Some(mut e) = tr.next_entry().unwrap() {
        if e.path() == PKG_RESTORE_MANIFEST_REL_PATH {
            let parsed = PkgRestoreManifest::parse(&e.read_to_string(1024 * 1024).unwrap()).unwrap();
            assert_eq!(parsed.apk_world, vec!["tailscale", "sing-box", "aria2"]);
            found_pkg_manifest = true;
        } else if e.path() == FERRO_MANIFEST_REL_PATH {
            let parsed = FerroBackupManifest::parse(&e.read_to_string(1024 * 1024).unwrap()).unwrap();
            assert_eq!(parsed.profile, BackupProfile::Upgrade);
            found_ferro_manifest = true;
        }
    }
    assert!(found_pkg_manifest && found_ferro_manifest);

    // C) Tight tmpfs/RAM budget: skips binaries in-memory WITHOUT writing /etc/backup/upgrade-preserved-skipped.txt to live sysroot!
    write_file(
        &root.join("proc/meminfo"),
        b"MemTotal:        131072 kB\nMemAvailable:     66000 kB\n",
    ); // 64.45 MiB avail - 64 MiB reserve = ~0.45 MiB -> fits lucky/geo? Wait: add 10 MiB staged_fw_bytes -> 0 budget!
    let tight_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::Upgrade,
        staged_fw_bytes: 10 * 1024 * 1024,
        ..Default::default()
    };
    let tight_tgz = root.join("upgrade-tight-tmp.tgz");
    let tight_sum = pack_to_file(&tight_tgz, &tight_opts).unwrap();
    assert!(!tight_sum.manifest.skipped.is_empty());
    assert!(tight_sum
        .manifest
        .skipped
        .iter()
        .all(|s| s.reason == "low_tmp_budget"));
    assert!(tight_sum
        .manifest
        .entries
        .iter()
        .any(|e| e.path == "etc/backup/upgrade-preserved-skipped.txt"));
    // MUST NEVER mutate live /etc/backup/upgrade-preserved-skipped.txt on flash!
    assert!(!root
        .join("etc/backup/upgrade-preserved-skipped.txt")
        .exists());

    // D) Tight 256M UBIFS budget: ample RAM, tight UBI -> skips with low_ubi_budget
    write_file(
        &root.join("proc/meminfo"),
        b"MemTotal:        524288 kB\nMemAvailable:    320000 kB\n",
    );
    write_file(&root.join("sys/class/ubi/ubi0/eraseblock_size"), b"131072\n");
    write_file(&root.join("sys/class/ubi/ubi0/avail_eraseblocks"), b"0\n");
    write_file(&root.join("sys/class/ubi/ubi0_0/name"), b"rootfs\n");
    write_file(&root.join("sys/class/ubi/ubi0_0/reserved_ebs"), b"250\n");
    write_file(&root.join("sys/class/ubi/ubi0_1/name"), b"rootfs_data\n");
    write_file(&root.join("sys/class/ubi/ubi0_1/reserved_ebs"), b"26\n"); // only 2 usable LEBs after 24 reserved = 256 KiB!
    let tight_ubi_tgz = root.join("upgrade-tight-ubi.tgz");
    let ubi_sum = pack_to_file(&tight_ubi_tgz, &up_opts).unwrap();
    assert!(ubi_sum
        .manifest
        .skipped
        .iter()
        .any(|s| s.reason == "low_ubi_budget"));
    assert!(!root
        .join("etc/backup/upgrade-preserved-skipped.txt")
        .exists());

    // E) verify_archive UBIFS rounded-up LEB + uncompressed headroom check & CLI exit code 2
    let mut vopts = VerifyOptions::for_mode(VerifyMode::Upgrade);
    vopts.leb_bytes = Some(131_072);
    vopts.rootfs_bytes = Some(131_073); // rounds UP to 2 LEBs = 262_144!
    // Total needed: 2*131072 + compressed + uncompressed (~450 KiB) + 24*131072 (~3.14 MiB) = ~3.9 MiB
    vopts.ubi_avail_bytes = Some(3 * 1024 * 1024); // too small!
    assert!(verify_archive(&up_tgz, &vopts).is_err());

    let cli_rc = run_cli(&[
        "ferro-upgrade".into(),
        "verify".into(),
        "--mode".into(),
        "upgrade".into(),
        "--ubi-avail-bytes".into(),
        (3 * 1024 * 1024).to_string(),
        "--rootfs-bytes".into(),
        "131073".into(),
        "--leb-bytes".into(),
        "131072".into(),
        up_tgz.to_string_lossy().into_owned(),
    ]);
    assert_eq!(cli_rc, 2, "UBIFS insufficient space must return exit code 2");

    vopts.ubi_avail_bytes = Some(16 * 1024 * 1024);
    assert!(verify_archive(&up_tgz, &vopts).is_ok());

    // F) pack_to_writer with non-Send-free standard Vec<u8> writer
    let mut out_vec = Vec::new();
    let writer_sum = pack_to_writer(&mut out_vec, &web_opts).unwrap();
    assert_eq!(writer_sum.compressed_bytes, out_vec.len() as u64);
    assert_eq!(&out_vec[..2], &[0x1f, 0x8b]);

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// 6. inspect_image (zero-byte /tmp check mode + extract mode + fault cases)
// ============================================================================

#[test]
fn inspect_image_streams_zero_disk_and_validates_firmware_tar() {
    let dir = temp_dir("inspect-img");
    let img_path = dir.join("fw.bin");

    let mut kernel_data = vec![0xd0, 0x0d, 0xfe, 0xed];
    kernel_data.extend_from_slice(&[0x55; 4096]);
    let mut root_data = vec![0x68, 0x73, 0x71, 0x73];
    root_data.extend_from_slice(&[0xaa; 8192]);
    let release_json = b"{\"schema\":\"zwrt-release/v1\"}\n";
    let sig_bytes = b"untrusted comment: test\nAAAA\n";

    {
        let mut f = File::create(&img_path).unwrap();
        let mut tw = TarWriter::new(&mut f);
        tw.append_dir("sysupgrade-zte_g100s-17n3/", 0o755, 1_766_620_000)
            .unwrap();
        tw.append_bytes(
            "sysupgrade-zte_g100s-17n3/CONTROL",
            0o644,
            1_766_620_000,
            b"BOARD=zte_g100s-17n3\n",
        )
        .unwrap();
        tw.append_bytes("sysupgrade-zte_g100s-17n3/kernel", 0o644, 1_766_620_000, &kernel_data)
            .unwrap();
        tw.append_bytes("sysupgrade-zte_g100s-17n3/root", 0o644, 1_766_620_000, &root_data)
            .unwrap();
        tw.append_bytes(
            "sysupgrade-zte_g100s-17n3/ZWRT.release",
            0o644,
            1_766_620_000,
            release_json,
        )
        .unwrap();
        tw.append_bytes(
            "sysupgrade-zte_g100s-17n3/ZWRT.release.sig",
            0o644,
            1_766_620_000,
            sig_bytes,
        )
        .unwrap();
        let inner = tw.finish().unwrap();
        // Append trailing fwtool metadata bytes after tar EOF (must be ignored cleanly!)
        inner.write_all(b"{\"compat_version\":\"2.0\"}FWx0").unwrap();
    }

    // Check mode (extract_dir = None): zero files written
    let info = inspect_image(&img_path, Some("zte,zxen-g100s-17n3"), None).unwrap();
    assert_eq!(info.get_u64("kernel_size"), Some(kernel_data.len() as u64));
    assert_eq!(info.get_u64("root_size"), Some(root_data.len() as u64));
    assert_eq!(info.get_str("kernel_sha256"), Some(sha256_hex(&kernel_data).as_str()));
    assert_eq!(info.get_str("root_sha256"), Some(sha256_hex(&root_data).as_str()));
    assert_eq!(info.get_bool("signed"), Some(true));

    // Wrong board rejected
    assert!(inspect_image(&img_path, Some("zte,g100p-17n6"), None).is_err());

    // Extract mode writes kernel/root/release/sig in single pass
    let ex_dir = dir.join("extracted");
    inspect_image(&img_path, Some("zte,g100s-17n3"), Some(&ex_dir)).unwrap();
    assert_eq!(fs::read(ex_dir.join("kernel")).unwrap(), kernel_data);
    assert_eq!(fs::read(ex_dir.join("root")).unwrap(), root_data);
    assert_eq!(fs::read(ex_dir.join("release")).unwrap(), release_json);
    assert_eq!(fs::read(ex_dir.join("sig")).unwrap(), sig_bytes);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 7. Shell Fault-Injection Tests (S95done, G100 kernel bad_blocks, fwtool.sh)
// ============================================================================

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(5)
        .unwrap()
        .to_path_buf()
}

#[test]
fn shell_s95done_preserves_failed_backup_and_cleans_ok_backup() {
    let repo = repo_root();
    let done_script = fs::read_to_string(repo.join("package/base-files/files/etc/init.d/done")).unwrap();
    let dir = temp_dir("s95done");

    let run_done = |case_name: &str, marker_content: Option<&str>| -> PathBuf {
        let root = dir.join(case_name);
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::create_dir_all(root.join("overlay/.zwrt")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        write_file(&root.join("sysupgrade.tgz"), b"precious-backup-bytes");
        write_file(&root.join("etc/diag.sh"), b"set_state() { :; }\n");
        if let Some(m) = marker_content {
            write_file(&root.join("tmp/zwrt-config-restored"), m.as_bytes());
        }

        // Redirect absolute paths in done script to temp root
        let rewritten = done_script
            .lines()
            .skip(1) // skip #!/bin/sh /etc/rc.common
            .collect::<Vec<_>>()
            .join("\n")
            .replace("/sysupgrade.tgz", &format!("{}/sysupgrade.tgz", root.display()))
            .replace("/tmp/zwrt-config-restored", &format!("{}/tmp/zwrt-config-restored", root.display()))
            .replace("/tmp/sysupgrade.tar", &format!("{}/tmp/sysupgrade.tar", root.display()))
            .replace("/overlay/.zwrt", &format!("{}/overlay/.zwrt", root.display()))
            .replace("/etc/rc.local", &format!("{}/etc/rc.local", root.display()))
            .replace("/etc/diag.sh", &format!("{}/etc/diag.sh", root.display()));

        let harness = format!("mount_root() {{ :; }}\nsync() {{ :; }}\n{rewritten}\nboot\n");
        let status = Command::new("sh")
            .arg("-c")
            .arg(&harness)
            .status()
            .expect("sh execution");
        assert!(status.success(), "S95done case '{case_name}' failed");
        root
    };

    // Case 1: restore failed -> MUST preserve backup at /overlay/.zwrt/sysupgrade-failed.tgz!
    let r_fail = run_done("failed", Some("failed\n"));
    assert!(!r_fail.join("sysupgrade.tgz").exists());
    assert_eq!(
        fs::read(r_fail.join("overlay/.zwrt/sysupgrade-failed.tgz")).unwrap(),
        b"precious-backup-bytes"
    );

    // Case 2: restore ok -> removes /sysupgrade.tgz cleanly
    let r_ok = run_done("ok", Some("ok\n"));
    assert!(!r_ok.join("sysupgrade.tgz").exists());
    assert!(!r_ok.join("overlay/.zwrt/sysupgrade-failed.tgz").exists());

    // Case 3: marker absent -> removes /sysupgrade.tgz cleanly
    let r_absent = run_done("absent", None);
    assert!(!r_absent.join("sysupgrade.tgz").exists());
    assert!(!r_absent.join("overlay/.zwrt/sysupgrade-failed.tgz").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shell_g100_preflight_enforces_kernel_bad_blocks_on_all_boards_and_pebs() {
    let repo = repo_root();
    let up_sh = fs::read_to_string(
        repo.join("target/linux/zte/zx279133/base-files/lib/upgrade/zte-g100-upgrade.sh"),
    )
    .unwrap();
    let dir = temp_dir("bad-blocks");

    // Test all 3 G100 boards across 128K (max_bad=8), 256K (max_bad=4), 512K (max_bad=2)
    for (board, peb, max_bad) in [
        ("zte,g100p-17n3-256m", 131_072u64, 8u64),
        ("zte,g100s-17n3", 262_144, 4),
        ("zte,g100p-17n6", 524_288, 2),
    ] {
        for (bad_blocks, expect_ok) in [(max_bad, true), (max_bad + 1, false)] {
            let root = dir.join(format!("{}-{peb}-{bad_blocks}", board.replace(',', "_")));
            fs::create_dir_all(root.join("dev")).unwrap();
            fs::create_dir_all(root.join("proc")).unwrap();
            fs::create_dir_all(root.join("work")).unwrap();
            for dev in ["mtd7", "mtd8", "ubi0"] {
                write_file(&root.join("dev").join(dev), b"");
            }
            write_file(&root.join("proc/mounts"), b"tmpfs / tmpfs rw 0 0\n");
            for m in [7, 8] {
                write_file(
                    &root.join(format!("sys/class/mtd/mtd{m}/erasesize")),
                    format!("{peb}\n").as_bytes(),
                );
                write_file(&root.join(format!("sys/class/mtd/mtd{m}/writesize")), b"2048\n");
                write_file(
                    &root.join(format!("sys/class/mtd/mtd{m}/bad_blocks")),
                    format!("{bad_blocks}\n").as_bytes(),
                );
            }
            write_file(&root.join("sys/class/ubi/ubi0/ro_mode"), b"0\n");
            write_file(&root.join("sys/class/ubi/ubi0/eraseblock_size"), b"126976\n");
            write_file(&root.join("sys/class/ubi/ubi0/avail_eraseblocks"), b"0\n");
            write_file(&root.join("sys/class/ubi/ubi0_0/reserved_ebs"), b"100\n");
            write_file(&root.join("sys/class/ubi/ubi0_1/reserved_ebs"), b"200\n");

            let rewritten = up_sh
                .replace("/proc/mounts", &format!("{}/proc/mounts", root.display()))
                .replace("/sys/class/", &format!("{}/sys/class/", root.display()))
                .replace("/dev/mtd", &format!("{}/dev/mtd", root.display()))
                .replace("/dev/$ubidev", &format!("{}/dev/$ubidev", root.display()))
                .replace("/dev/ubiblock", &format!("{}/dev/ubiblock", root.display()))
                .replace("[ -c ", "[ -f ");

            let harness = format!(
                "v() {{ :; }}\n\
                 zte_mtd_is_writeable() {{ return 0; }}\n\
                 zte_find_ubi() {{ echo ubi0; }}\n\
                 zte_find_ubi_vol() {{ case \"$2\" in rootfs) echo ubi0_0;; rootfs_data) echo ubi0_1;; esac; }}\n\
                 for c in ubiattach ubirmvol ubimkvol ubiblock ubiupdatevol flash_erase nandwrite nanddump; do eval \"$c() {{ :; }}\"; done\n\
                 board='{board}'; kmtd=7; umtd=8; rsz=1000000; UPGRADE_BACKUP=''; work='{}/work'\n\
                 {rewritten}\n\
                 g100_preflight\n",
                root.display()
            );
            let status = Command::new("sh")
                .arg("-c")
                .arg(&harness)
                .status()
                .expect("sh execution");
            assert_eq!(
                status.success(),
                expect_ok,
                "board={board} peb={peb} bad_blocks={bad_blocks} expected={expect_ok}"
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shell_fwtool_guards_empty_oem_and_minor_compat() {
    let repo = repo_root();
    let fwtool = fs::read_to_string(repo.join("package/base-files/files/lib/upgrade/fwtool.sh")).unwrap();
    // Ensure fixed patterns are present and buggy `${devicecompat#.*}` is gone
    assert!(!fwtool.contains("${devicecompat#.*}"));
    assert!(!fwtool.contains("${imagecompat#.*}"));
    assert!(fwtool.contains("${devicecompat#*.}"));
    assert!(fwtool.contains("${imagecompat#*.}"));
    assert!(fwtool.contains(r#"[ -n "$oem" ] && [ "$dev" = "$oem" ]"#));

    // Verify shell parameter expansion behaves properly on minor compat versions
    let out = Command::new("sh")
        .arg("-c")
        .arg("devicecompat=1.0; imagecompat=1.1; [ \"${devicecompat#*.}\" != \"${imagecompat#*.}\" ]")
        .status()
        .unwrap();
    assert!(out.success());
}

#[test]
fn web_config_8mib_compressed_cap_and_overlay_skip_unchanged_and_custom_mcode() {
    let root = build_mock_sysroot("web-cap-overlay");

    // Customized mcode_intel.bin differing from /rom MUST be preserved (whereas ROM-identical is skipped)
    write_file(
        &root.join("rom/etc/firmware/zte/zx279133/mcode_intel.bin"),
        b"MCODE_ROM",
    );
    write_file(
        &root.join("etc/firmware/zte/zx279133/mcode_intel.bin"),
        b"MCODE_CUSTOM_OVERRIDE",
    );
    let custom_list = list_files(&PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        ..Default::default()
    })
    .unwrap();
    assert!(custom_list.contains(&"/etc/firmware/zte/zx279133/mcode_intel.bin".to_string()));

    // Overlay mode (-c / -o) + skip_unchanged (-u)
    write_file(&root.join("overlay/upper/etc/config/custom_ov"), b"option a '1'\n");
    write_file(&root.join("etc/config/custom_ov"), b"option a '1'\n");
    write_file(&root.join("overlay/upper/etc/config/unchanged_ov"), b"same\n");
    write_file(&root.join("etc/config/unchanged_ov"), b"same\n");
    write_file(&root.join("rom/etc/config/unchanged_ov"), b"same\n");
    let ov_list = list_files(&PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        overlay_dir: Some(PathBuf::from("/etc")),
        skip_unchanged: true,
        ..Default::default()
    })
    .unwrap();
    assert!(ov_list.contains(&"/etc/config/custom_ov".to_string()));
    assert!(!ov_list.contains(&"/etc/config/unchanged_ov".to_string()));

    // Incompressible >8 MiB payload in web-config must fail cleanly without leaving temp files
    let mut rng_state: u64 = 0x1234_5678_9abc_def0;
    let mut big_incompressible = vec![0u8; 8 * 1024 * 1024 + 256 * 1024];
    for chunk in big_incompressible.chunks_mut(8) {
        // xorshift64*
        rng_state ^= rng_state >> 12;
        rng_state ^= rng_state << 25;
        rng_state ^= rng_state >> 27;
        let v = rng_state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let bytes = v.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    write_file(&root.join("etc/ferro/huge_random.bin"), &big_incompressible);
    let out_dir = temp_dir("web-cap-out");
    let out_tgz = out_dir.join("too-big.tgz");
    let err = pack_to_file(
        &out_tgz,
        &PackOptions {
            sysroot: root.clone(),
            profile: BackupProfile::WebConfig,
            ..Default::default()
        },
    )
    .expect_err("web-config >8 MiB compressed must fail");
    assert!(err.contains("8 MiB compressed limit"), "unexpected err: {err}");
    assert!(!out_tgz.exists());
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0, "no temp files leaked");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn cli_end_to_end_pack_list_verify_unpack_and_preinit_hook() {
    let root = build_mock_sysroot("cli-e2e");
    let out_tgz = root.join("cli-backup.tgz");

    assert_eq!(
        run_cli(&[
            "ferro-upgrade".into(),
            "pack".into(),
            "--profile".into(),
            "upgrade".into(),
            "--sysroot".into(),
            root.to_string_lossy().into_owned(),
            "--output".into(),
            out_tgz.to_string_lossy().into_owned(),
        ]),
        0
    );
    assert_eq!(
        run_cli(&[
            "ferro-upgrade".into(),
            "list".into(),
            "--profile".into(),
            "web-config".into(),
            "--sysroot".into(),
            root.to_string_lossy().into_owned(),
        ]),
        0
    );
    assert_eq!(
        run_cli(&[
            "ferro-upgrade".into(),
            "verify".into(),
            "--mode".into(),
            "upgrade".into(),
            "--json".into(),
            out_tgz.to_string_lossy().into_owned(),
        ]),
        0
    );

    let dst = temp_dir("cli-dst");
    let state_file = dst.join("tmp/zwrt-config-restored");
    let marker_file = dst.join("overlay/.zwrt/config-restored.json");
    assert_eq!(
        run_cli(&[
            "ferro-upgrade".into(),
            "unpack".into(),
            "--mode".into(),
            "preinit".into(),
            "--target".into(),
            dst.to_string_lossy().into_owned(),
            "--state-file".into(),
            state_file.to_string_lossy().into_owned(),
            "--persistent-marker".into(),
            marker_file.to_string_lossy().into_owned(),
            "--json".into(),
            out_tgz.to_string_lossy().into_owned(),
        ]),
        0
    );
    assert_eq!(fs::read_to_string(&state_file).unwrap(), "ok\n");
    let m = ConfigRestoredMarker::parse(&fs::read_to_string(&marker_file).unwrap()).unwrap();
    assert!(m.is_ok());
    assert!(fs::read_to_string(dst.join("etc/config/network"))
        .unwrap()
        .contains("192.168.10.1"));

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn shell_80_mount_root_delegates_to_real_ferro_upgrade_binary_including_legacy_lone_zero() {
    let repo = repo_root();
    let preinit_src = fs::read_to_string(
        repo.join("package/base-files/files/lib/preinit/80_mount_root"),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_ferro-upgrade");
    let root = temp_dir("preinit-e2e");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("tmp")).unwrap();
    fs::create_dir_all(root.join("overlay/.zwrt")).unwrap();
    fs::create_dir_all(root.join("proc")).unwrap();
    fs::create_dir_all(root.join("dev")).unwrap();
    write_file(&root.join("proc/cmdline"), b"");
    write_file(&root.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/ash\nnewsvc:x:900:900::/:/bin/false\n");
    write_file(&root.join("etc/group"), b"root:x:0:\nnewsvc:x:900:\n");
    write_file(&root.join("etc/shadow"), b"root:*:0:0:99999:7:::\nnewsvc:*:0:0:99999:7:::\n");

    // Place a legacy v4.6.3-v5.0.3 lone-zero-block sysupgrade.tgz at <root>/sysupgrade.tgz
    let mut raw = Vec::new();
    append_raw_member(&mut raw, "etc/backup/user_world_packages.txt", b'0', 0o644, b"", "");
    raw.extend_from_slice(&[0u8; 512]); // lone zero block
    append_raw_member(&mut raw, "etc/config/network", b'0', 0o600, b"config interface 'lan'\n", "");
    append_raw_member(&mut raw, "etc/passwd", b'0', 0o644, b"root:x:0:0:root:/root:/bin/ash", "");
    append_raw_member(&mut raw, "etc/shadow", b'0', 0o600, b"root:$6$saved:0:0:99999:7:::", "");
    write_file(&root.join("sysupgrade.tgz"), &finish_raw_tar_gz(&mut raw));

    // Rewrite absolute paths in 80_mount_root to our temp root + point to compiled ferro-upgrade binary
    let r = root.display().to_string();
    let rewritten = preinit_src
        .replace("/usr/sbin/ferro-upgrade", bin)
        .replace("/sysupgrade.tgz", &format!("{r}/sysupgrade.tgz"))
        .replace("/tmp/sysupgrade.tar", &format!("{r}/tmp/sysupgrade.tar"))
        .replace("/tmp/zwrt-restore-tar.XXXXXX", &format!("{r}/tmp/zwrt-restore-tar.XXXXXX"))
        .replace("/tmp/zwrt-config-restored", &format!("{r}/tmp/zwrt-config-restored"))
        .replace("/overlay/.zwrt", &format!("{r}/overlay/.zwrt"))
        .replace("/proc/cmdline", &format!("{r}/proc/cmdline"))
        .replace("/dev/kmsg", &format!("{r}/dev/kmsg"))
        .replace(
            "--target /",
            &format!(
                "--target {r} --state-file {r}/tmp/zwrt-config-restored --persistent-marker {r}/overlay/.zwrt/config-restored.json"
            ),
        );

    let harness = format!(
        "INITRAMFS=1\nmount_root() {{ :; }}\nboot_run_hook() {{ :; }}\nsync() {{ :; }}\n{rewritten}\ndo_mount_root\n"
    );
    let out = Command::new("sh")
        .arg("-c")
        .arg(&harness)
        .output()
        .expect("run 80_mount_root");
    assert!(
        out.status.success(),
        "80_mount_root failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(root.join("tmp/zwrt-config-restored")).unwrap(),
        "ok\n"
    );
    let marker = ConfigRestoredMarker::parse(
        &fs::read_to_string(root.join("overlay/.zwrt/config-restored.json")).unwrap(),
    )
    .unwrap();
    assert!(marker.is_ok());
    assert!(fs::read_to_string(root.join("etc/config/network"))
        .unwrap()
        .contains("lan"));
    // Account merge preserved newsvc + restored root hash without globbing `*`
    let shadow = fs::read_to_string(root.join("etc/shadow")).unwrap();
    assert!(shadow.contains("root:$6$saved:0:0:99999:7:::"));
    assert!(shadow.contains("newsvc:*:0:0:99999:7:::"));

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// 8. Red-Team Regression Tests (`#1233` P0-1, P0-2, P0-3, P1-4)
// ============================================================================

#[test]
fn redteam_openwrt_var_to_tmp_symlink_preserved_and_tailscale_restored() {
    let dir = temp_dir("var-tmp-symlink");

    // Build archive with `var/` Dir entry + `var/lib/tailscale/tailscaled.state` + `etc/config/network`
    let mut raw = Vec::new();
    append_raw_member(&mut raw, "etc/config/network", b'0', 0o644, b"config interface 'lan'\n", "");
    append_raw_member(&mut raw, "var/", b'5', 0o755, b"", "");
    append_raw_member(&mut raw, "var/lib/", b'5', 0o755, b"", "");
    append_raw_member(&mut raw, "var/lib/tailscale/", b'5', 0o755, b"", "");
    append_raw_member(
        &mut raw,
        "var/lib/tailscale/tailscaled.state",
        b'0',
        0o600,
        b"{\"node\":\"ok\"}\n",
        "",
    );
    append_raw_member(
        &mut raw,
        "var/lib/zerotier-one/identity.secret",
        b'0',
        0o600,
        b"zt-secret\n",
        "",
    );
    let tgz = dir.join("backup-with-var.tgz");
    fs::write(&tgz, finish_raw_tar_gz(&mut raw)).unwrap();

    // Live OpenWrt target layout: `dst/tmp` real dir + `dst/var -> tmp` symlink!
    let dst = dir.join("dst");
    fs::create_dir_all(dst.join("tmp")).unwrap();
    fs::create_dir_all(dst.join("etc")).unwrap();
    std::os::unix::fs::symlink("tmp", dst.join("var")).unwrap();

    let mut uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    uopts.target = dst.clone();
    uopts.sync_compat = false;
    unpack_archive(&tgz, &uopts).expect("unpack with OpenWrt /var -> tmp symlink must succeed");

    // `/var` symlink MUST remain intact (never unlinked/replaced with real dir!)
    assert!(fs::symlink_metadata(dst.join("var")).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(dst.join("var")).unwrap(), PathBuf::from("tmp"));
    assert_eq!(
        fs::read_to_string(dst.join("tmp/lib/tailscale/tailscaled.state")).unwrap(),
        "{\"node\":\"ok\"}\n"
    );
    assert_eq!(
        fs::read_to_string(dst.join("var/lib/zerotier-one/identity.secret")).unwrap(),
        "zt-secret\n"
    );

    // Symlink pointing anywhere else (e.g. `dst2/var -> etc`) MUST STILL be rejected!
    let dst2 = dir.join("dst-bad-var");
    fs::create_dir_all(dst2.join("etc")).unwrap();
    std::os::unix::fs::symlink("etc", dst2.join("var")).unwrap();
    let mut uopts2 = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    uopts2.target = dst2.clone();
    uopts2.sync_compat = false;
    assert!(
        unpack_archive(&tgz, &uopts2).is_err(),
        "unexpected /var -> etc symlink traversal must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redteam_rejects_nonzero_dir_symlink_size_trailing_garbage_and_duplicate_or_conflicting_paths() {
    let dir = temp_dir("redteam-sec");

    // 1. PAX size=u64::MAX on a Dir entry -> rejected cleanly (no overflow/panic!)
    let mut pax_dir = Vec::new();
    append_raw_member(&mut pax_dir, "etc/config/network", b'0', 0o644, b"ok\n", "");
    let pax_rec = b"25 size=18446744073709551615\n";
    let pax_rec_full = format!("{} size=18446744073709551615\n", " size=18446744073709551615\n".len() + 2);
    let _ = pax_rec;
    append_raw_member(&mut pax_dir, "PaxHeaders.0/foo", b'x', 0o644, pax_rec_full.as_bytes(), "");
    append_raw_member(&mut pax_dir, "etc/foo/", b'5', 0o755, b"", "");
    let p_pax_dir = dir.join("pax-u64max-dir.tgz");
    fs::write(&p_pax_dir, finish_raw_tar_gz(&mut pax_dir)).unwrap();
    assert!(verify_archive(&p_pax_dir, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_err());

    // Non-zero USTAR size on Symlink entry -> rejected cleanly
    let mut bad_sym = Vec::new();
    append_raw_member(&mut bad_sym, "etc/config/network", b'0', 0o644, b"ok\n", "");
    bad_sym.extend_from_slice(&raw_tar_header("etc/rc.d/S99x", b'2', 0o777, 16, "../init.d/x"));
    bad_sym.extend_from_slice(&[0u8; 512]);
    let p_bad_sym = dir.join("nonzero-symlink.tgz");
    fs::write(&p_bad_sym, finish_raw_tar_gz(&mut bad_sym)).unwrap();
    assert!(verify_archive(&p_bad_sym, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_err());

    // 2. Trailing non-zero smuggled data after 2-zero-block EOF -> rejected;
    //    standard trailing zero padding (e.g. 10 KiB blocking factor) -> accepted!
    let mut base_tar = Vec::new();
    append_raw_member(&mut base_tar, "etc/config/network", b'0', 0o644, b"ok\n", "");
    base_tar.extend_from_slice(&[0u8; 1024]); // valid 2-zero-block EOF

    let mut padded_ok = base_tar.clone();
    padded_ok.extend_from_slice(&[0u8; 8192]); // standard 10 KiB zero-padding
    let p_pad_ok = dir.join("zero-padded-ok.tgz");
    fs::write(&p_pad_ok, gzip_bytes(&padded_ok).unwrap()).unwrap();
    assert!(verify_archive(&p_pad_ok, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_ok());

    let mut smuggled = base_tar.clone();
    smuggled.extend_from_slice(b"SMUGGLED_PAYLOAD_AFTER_EOF");
    let p_smuggled = dir.join("trailing-garbage.tgz");
    fs::write(&p_smuggled, gzip_bytes(&smuggled).unwrap()).unwrap();
    let err = verify_archive(&p_smuggled, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect_err("trailing non-zero garbage after EOF must fail");
    assert!(err.contains("trailing non-zero"), "unexpected err: {err}");

    // 3. Duplicate normalized paths (`etc/config/network` twice) -> rejected
    let mut dup = Vec::new();
    append_raw_member(&mut dup, "etc/config/network", b'0', 0o644, b"first\n", "");
    append_raw_member(&mut dup, "./etc/config/network", b'0', 0o644, b"second\n", "");
    let p_dup = dir.join("dup.tgz");
    fs::write(&p_dup, finish_raw_tar_gz(&mut dup)).unwrap();
    let err = verify_archive(&p_dup, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect_err("duplicate path must fail");
    assert!(err.contains("duplicate path"), "unexpected err: {err}");

    // 4. Reverse-order ancestor conflict: `etc/sub/a` (File) then `etc/sub` (Symlink or File) -> rejected with 0 files extracted
    let mut rev_conflict = Vec::new();
    append_raw_member(&mut rev_conflict, "etc/config/network", b'0', 0o644, b"ok\n", "");
    append_raw_member(&mut rev_conflict, "etc/sub/a", b'0', 0o644, b"a\n", "");
    append_raw_member(&mut rev_conflict, "etc/sub", b'2', 0o777, b"", "config");
    let p_rev = dir.join("rev-conflict.tgz");
    fs::write(&p_rev, finish_raw_tar_gz(&mut rev_conflict)).unwrap();
    let dst = dir.join("dst-rev");
    fs::create_dir_all(&dst).unwrap();
    let mut uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    uopts.target = dst.clone();
    uopts.sync_compat = false;
    assert!(unpack_archive(&p_rev, &uopts).is_err());
    assert_eq!(fs::read_dir(&dst).unwrap().count(), 0, "must fail verify-before-write");

    // 5. Forward Dir-then-File conflict: `etc/sub/` (Dir) then `etc/sub` (File) -> rejected
    let mut dir_file = Vec::new();
    append_raw_member(&mut dir_file, "etc/config/network", b'0', 0o644, b"ok\n", "");
    append_raw_member(&mut dir_file, "etc/sub/", b'5', 0o755, b"", "");
    append_raw_member(&mut dir_file, "etc/sub", b'0', 0o644, b"file", "");
    let p_df = dir.join("dir-file.tgz");
    fs::write(&p_df, finish_raw_tar_gz(&mut dir_file)).unwrap();
    assert!(verify_archive(&p_df, &VerifyOptions::for_mode(VerifyMode::WebRestore)).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn carbon_pack_and_list_skip_disallowed_symlinks_for_both_profiles() {
    let root = build_mock_sysroot("pack-symlink-policy");

    // Populate /overlay/upper/etc and live /etc with typical OpenWrt symlinks that
    // violate web-restore and/or upgrade symlink policies, alongside a valid etc/ symlink.
    write_file(&root.join("overlay/upper/etc/config/network"), b"config interface 'lan'\n");
    write_file(&root.join("etc/init.d/demo"), b"#!/bin/sh\n");
    write_file(&root.join("overlay/upper/etc/init.d/demo"), b"#!/bin/sh\n");
    fs::create_dir_all(root.join("etc/rc.d")).unwrap();
    fs::create_dir_all(root.join("overlay/upper/etc/rc.d")).unwrap();
    fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
    fs::create_dir_all(root.join("overlay/upper/etc/ssl/certs")).unwrap();

    // Allowed in BOTH profiles (stays inside etc/)
    std::os::unix::fs::symlink("../init.d/demo", root.join("etc/rc.d/S99demo")).unwrap();
    std::os::unix::fs::symlink("../init.d/demo", root.join("overlay/upper/etc/rc.d/S99demo")).unwrap();

    // Disallowed in WebConfig (outside etc/), allowed in Upgrade
    std::os::unix::fs::symlink("/tmp/resolv.conf.d/resolv.conf.auto", root.join("etc/resolv.conf")).unwrap();
    std::os::unix::fs::symlink("/tmp/resolv.conf.d/resolv.conf.auto", root.join("overlay/upper/etc/resolv.conf")).unwrap();
    std::os::unix::fs::symlink("/usr/share/zoneinfo/Asia/Shanghai", root.join("etc/localtime")).unwrap();
    std::os::unix::fs::symlink("/usr/share/zoneinfo/Asia/Shanghai", root.join("overlay/upper/etc/localtime")).unwrap();
    std::os::unix::fs::symlink("/usr/share/ca-certificates/ca.pem", root.join("etc/ssl/certs/ca.pem")).unwrap();
    std::os::unix::fs::symlink("/usr/share/ca-certificates/ca.pem", root.join("overlay/upper/etc/ssl/certs/ca.pem")).unwrap();

    // Disallowed in BOTH WebConfig AND Upgrade (/proc, /usr/sbin)
    std::os::unix::fs::symlink("/proc/mounts", root.join("etc/mtab")).unwrap();
    std::os::unix::fs::symlink("/proc/mounts", root.join("overlay/upper/etc/mtab")).unwrap();
    std::os::unix::fs::symlink("/usr/sbin/dropbear", root.join("etc/badlink")).unwrap();
    std::os::unix::fs::symlink("/usr/sbin/dropbear", root.join("overlay/upper/etc/badlink")).unwrap();

    // 1. WebConfig (`sysupgrade -c -b` style): must skip disallowed symlinks, keep S99demo,
    //    and produce an archive that passes WebRestore verify & LiveRestore unpack!
    let web_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::WebConfig,
        overlay_dir: Some(PathBuf::from("/etc")),
        ..Default::default()
    };
    let web_listed = list_files(&web_opts).unwrap();
    assert!(web_listed.contains(&"/etc/rc.d/S99demo".to_string()));
    for bad in [
        "/etc/resolv.conf",
        "/etc/localtime",
        "/etc/ssl/certs/ca.pem",
        "/etc/mtab",
        "/etc/badlink",
    ] {
        assert!(!web_listed.contains(&bad.to_string()), "web list must skip {bad}");
    }
    let web_tgz = root.join("web-overlay.tgz");
    pack_to_file(&web_tgz, &web_opts).expect("web-config pack must succeed");
    verify_archive(&web_tgz, &VerifyOptions::for_mode(VerifyMode::WebRestore))
        .expect("web-config archive must pass WebRestore verify without self-poisoning");
    let web_dst = temp_dir("web-policy-dst");
    let mut web_uopts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    web_uopts.target = web_dst.clone();
    web_uopts.sync_compat = false;
    unpack_archive(&web_tgz, &web_uopts).expect("web-config archive must unpack cleanly");
    assert_eq!(
        fs::read_link(web_dst.join("etc/rc.d/S99demo")).unwrap(),
        PathBuf::from("../init.d/demo")
    );
    assert!(fs::symlink_metadata(web_dst.join("etc/resolv.conf")).is_err());

    // 2. Upgrade (`sysupgrade -c` style): must skip /proc and /usr/sbin symlinks,
    //    and produce an archive that passes Upgrade verify & Preinit unpack!
    let up_opts = PackOptions {
        sysroot: root.clone(),
        profile: BackupProfile::Upgrade,
        overlay_dir: Some(PathBuf::from("/etc")),
        ..Default::default()
    };
    let up_listed = list_files(&up_opts).unwrap();
    assert!(up_listed.contains(&"/etc/rc.d/S99demo".to_string()));
    assert!(up_listed.contains(&"/etc/resolv.conf".to_string()));
    assert!(!up_listed.contains(&"/etc/mtab".to_string()));
    assert!(!up_listed.contains(&"/etc/badlink".to_string()));
    let up_tgz = root.join("upgrade-overlay.tgz");
    pack_to_file(&up_tgz, &up_opts).expect("upgrade pack must succeed");
    verify_archive(&up_tgz, &VerifyOptions::for_mode(VerifyMode::Upgrade))
        .expect("upgrade archive must pass Upgrade verify without self-poisoning");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&web_dst);
}
