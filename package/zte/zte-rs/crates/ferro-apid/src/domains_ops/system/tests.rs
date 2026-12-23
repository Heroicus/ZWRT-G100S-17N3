// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `domains_ops::system`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use zte_sys::libc_ffi::monotonic_ms;

use super::backup::{
    backup_archive_impl, backup_restore_impl, has_gzip_magic, validate_tar_entries,
    BACKUP_ARCHIVE_TMP_NAME, BACKUP_RESTORE_TMP_NAME,
};
use super::general::{power_action_shell_cmd, redact_log_line};
use super::ota::{
    ota_flash_impl, ota_upload_clear_impl, ota_upload_impl, OTA_UPLOAD_FINAL_NAME,
    OTA_UPLOAD_MAX_TOTAL_BYTES, OTA_UPLOAD_META_NAME, OTA_UPLOAD_PART_NAME,
};
use super::services::optional_plugin_prereq_service;
use super::super::shared::{make_post, resp_body, tmp_dir};
use super::{
    handle_system_backup_status, handle_system_cron_get, handle_system_cron_post,
    handle_system_general_get, handle_system_general_post, handle_system_power_action,
    handle_system_service_action, handle_system_services_get, handle_tx_ledger,
};
use crate::crypto::{bytes_to_hex, sha256};
use crate::http::{extract_json_string, HttpRequest};
use crate::snapshot::BoardCapabilities;
use crate::wan_mode::{abort_net_tx, begin_net_tx};

#[test]
fn system_services_rc_d_general_and_reset_work_in_isolated_sysroot() {
    let dir = tmp_dir("system_mutators");
    let sysroot = dir.join("sys");
    let state = dir.join("state");
    fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
    fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(&state).unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // 1. Real `/etc/rc.d/S*<name>` detection for `GET /api/system/services`
    fs::write(sysroot.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();
    fs::write(sysroot.join("etc/init.d/dropbear"), "#!/bin/sh\n").unwrap();
    fs::write(sysroot.join("etc/rc.d/S19dnsmasq"), "").unwrap();
    let svc_resp = handle_system_services_get(Some(&sysroot), &board);
    assert_eq!(svc_resp.status, 200);
    let svc_body = resp_body(&svc_resp);
    assert!(svc_body.contains(r#"{"name":"dnsmasq","protected_core":false,"enabled":true}"#), "{svc_body}");
    assert!(svc_body.contains(r#"{"name":"dropbear","protected_core":true,"enabled":false}"#), "{svc_body}");


    let sys_ok = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"hostname":"Ferro-G100S","timezone":"CST-8","zonename":"Asia/Shanghai"}"#,
        ),
        &state,
        &board,
        "req-14",
    );
    assert_eq!(sys_ok.status, 200);

    let reset_ok = handle_system_power_action(
        "factory-reset",
        &make_post("/api/system/factory-reset", r#"{"confirm_phrase":"RESET"}"#),
        &board,
        "req-15",
    );
    assert_eq!(reset_ok.status, 202);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn system_general_cpufreq_get_and_post_enforce_1200mhz_ceiling() {
    let dir = std::env::temp_dir().join(format!(
        "ferro_cpufreq_test_{}_{}",
        std::process::id(),
        monotonic_ms()
    ));
    let sysroot = dir.join("sysroot");
    let state = dir.join("state");
    let cf_sys = sysroot.join("sys/devices/system/cpu/cpu0/cpufreq");
    fs::create_dir_all(&cf_sys).unwrap();
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(&state).unwrap();

    fs::write(cf_sys.join("scaling_governor"), "performance\n").unwrap();
    fs::write(cf_sys.join("scaling_cur_freq"), "1200000\n").unwrap();
    fs::write(cf_sys.join("scaling_min_freq"), "688128\n").unwrap();
    fs::write(cf_sys.join("scaling_max_freq"), "1200000\n").unwrap();
    fs::write(
        cf_sys.join("scaling_available_governors"),
        "userspace performance schedutil\n",
    )
    .unwrap();
    // Deliberately include 1300000 and 1500000 to verify strict <= 1200000 filter
    fs::write(
        cf_sys.join("scaling_available_frequencies"),
        "500000 688128 900000 1000000 1100000 1200000 1300000 1500000\n",
    )
    .unwrap();
    fs::write(
        sysroot.join("etc/config/cpufreq"),
        "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
    )
    .unwrap();

    let board = BoardCapabilities::detect(Some(&sysroot));
    let get_resp = handle_system_general_get(Some(&sysroot), &board);
    assert_eq!(get_resp.status, 200);
    let get_body = resp_body(&get_resp);
    assert!(get_body.contains(r#""safe_max_khz":1200000"#), "{get_body}");
    assert!(get_body.contains(r#""governor":"performance""#), "{get_body}");
    assert!(get_body.contains(r#""cur_freq_khz":1200000"#), "{get_body}");
    assert!(
        get_body.contains(r#""available_freqs_khz":[500000,688128,900000,1000000,1100000,1200000]"#),
        "{get_body}"
    );
    assert!(!get_body.contains("1300000"), "must filter >1200MHz: {get_body}");
    assert!(!get_body.contains("1500000"), "must filter >1200MHz: {get_body}");

    // Over 1200 MHz ceiling MUST fail with 400
    let over_max = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"action":"set_cpufreq","governor":"performance","min_freq_khz":688128,"max_freq_khz":1300000}"#,
        ),
        &state,
        &board,
        "cf-1",
    );
    assert_eq!(over_max.status, 400);
    assert!(resp_body(&over_max).contains("1200 MHz"));

    // min > max MUST fail with 400
    let bad_range = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":1100000,"max_freq_khz":900000}"#,
        ),
        &state,
        &board,
        "cf-2",
    );
    assert_eq!(bad_range.status, 400);

    // Unknown governor MUST fail with 400
    let bad_gov = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"action":"set_cpufreq","governor":"turbo","min_freq_khz":500000,"max_freq_khz":1200000}"#,
        ),
        &state,
        &board,
        "cf-3",
    );
    assert_eq!(bad_gov.status, 400);

    // Valid request MUST succeed and return updated cpufreq snapshot
    let ok_resp = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":500000,"max_freq_khz":1200000}"#,
        ),
        &state,
        &board,
        "cf-4",
    );
    assert_eq!(ok_resp.status, 200);
    let ok_body = resp_body(&ok_resp);
    assert!(ok_body.contains(r#""saved":true"#), "{ok_body}");
    assert!(ok_body.contains(r#""governor":"schedutil""#), "{ok_body}");
    assert!(ok_body.contains(r#""min_freq_khz":500000"#), "{ok_body}");
    assert!(ok_body.contains(r#""max_freq_khz":1200000"#), "{ok_body}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manual_ota_upload_validates_chunks_itb_space_sha256_compat_and_clear() {
    let dir = tmp_dir("ota_upload");
    let board = BoardCapabilities::g100s_17n3();

    fn pass_tester(_p: &Path) -> (bool, String) {
        (true, "Image metadata verified (compat_version=2.0)".to_string())
    }
    fn fail_tester(_p: &Path) -> (bool, String) {
        (false, "Image compat_version mismatch (1.0 != 2.0)".to_string())
    }

    let make_chunk = |query: &str, data: Vec<u8>| HttpRequest {
        method: "POST".to_string(),
        target: format!("/api/system/ota/upload?{query}"),
        path: "/api/system/ota/upload".to_string(),
        query: query.to_string(),
        headers: BTreeMap::new(),
        body: data,
    };

    // 0. Reject when board NAND read-only anti-brick guard is active (403)
    let mut ro_board = board.clone();
    ro_board.nand_read_only_guard = true;
    let ro_resp = ota_upload_impl(
        &make_chunk("offset=0&total=16&filename=fw.bin&final=1", vec![0u8; 16]),
        &ro_board,
        "ota-ro",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(ro_resp.status, 403);

    // 1. Reject .itb filename immediately at offset=0
    let itb_resp = ota_upload_impl(
        &make_chunk("offset=0&total=16&filename=kernel-fit.itb&final=1", vec![0u8; 16]),
        &board,
        "ota-itb",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(itb_resp.status, 400);

    // 2. Reject total > 64 MiB
    let big_total = OTA_UPLOAD_MAX_TOTAL_BYTES + 1;
    let big_resp = ota_upload_impl(
        &make_chunk(
            &format!("offset=0&total={big_total}&filename=fw.bin&final=0"),
            vec![0u8; 16],
        ),
        &board,
        "ota-big",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(big_resp.status, 413);

    // 3. Reject insufficient /tmp free space (< total + 32 MiB)
    let low_space = ota_upload_impl(
        &make_chunk("offset=0&total=1048576&filename=fw.bin&final=0", vec![1u8; 1024]),
        &board,
        "ota-space",
        &dir,
        Some(16 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(low_space.status, 503);

    // 4. Stream two chunks -> atomic final file + SHA-256 + sysupgrade --test pass
    let chunk1 = vec![0xABu8; 4096];
    let chunk2 = vec![0xCDu8; 2048];
    let mut combined = chunk1.clone();
    combined.extend_from_slice(&chunk2);
    let expected_sha = bytes_to_hex(&sha256(&combined));
    let total = combined.len();

    let r1 = ota_upload_impl(
        &make_chunk(
            &format!("offset=0&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=0"),
            chunk1,
        ),
        &board,
        "ota-c1",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(r1.status, 200);
    assert!(resp_body(&r1).contains(r#""received_bytes":4096"#));

    // Out-of-order offset MUST be rejected with 409
    let bad_off = ota_upload_impl(
        &make_chunk(
            &format!("offset=1024&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=1"),
            chunk2.clone(),
        ),
        &board,
        "ota-bad-off",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(bad_off.status, 409);

    let r2 = ota_upload_impl(
        &make_chunk(
            &format!("offset=4096&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=1"),
            chunk2,
        ),
        &board,
        "ota-c2",
        &dir,
        Some(256 * 1024 * 1024),
        pass_tester,
    );
    assert_eq!(r2.status, 200);
    let b2 = resp_body(&r2);
    assert!(b2.contains(r#""ok":true"#), "{b2}");
    assert!(b2.contains(&format!(r#""size_bytes":{total}"#)), "{b2}");
    assert!(b2.contains(&format!(r#""sha256":"{expected_sha}""#)), "{b2}");
    assert!(b2.contains(r#""sysupgrade_test_ok":true"#), "{b2}");
    assert!(b2.contains(r#""board":"g100s-17n3""#), "{b2}");
    assert!(b2.contains(r#""compat_version":"2.0""#), "{b2}");
    assert!(dir.join(OTA_UPLOAD_FINAL_NAME).is_file());
    assert!(!dir.join(OTA_UPLOAD_PART_NAME).exists());

    // 5. Flash rejects mismatched SHA-256 (409)
    let bad_sha = ota_flash_impl(
        &make_post(
            "/api/system/ota/flash",
            &format!(r#"{{"expected_sha256":"{}","keep_config":true}}"#, "0".repeat(64)),
        ),
        &board,
        "ota-flash-badsha",
        &dir,
        pass_tester,
        false,
    );
    assert_eq!(bad_sha.status, 409);

    // 6. Flash rejects when sysupgrade --test fails (anti-brick redline, 409)
    let bad_compat = ota_flash_impl(
        &make_post(
            "/api/system/ota/flash",
            &format!(r#"{{"expected_sha256":"{expected_sha}","keep_config":true}}"#),
        ),
        &board,
        "ota-flash-compat",
        &dir,
        fail_tester,
        false,
    );
    assert_eq!(bad_compat.status, 409);
    assert!(resp_body(&bad_compat).contains("COMPAT_CHECK_FAILED"));

    // 7. Flash succeeds when SHA-256 & sysupgrade --test both pass
    let ok_flash = ota_flash_impl(
        &make_post(
            "/api/system/ota/flash",
            &format!(r#"{{"expected_sha256":"{expected_sha}","keep_config":false}}"#),
        ),
        &board,
        "ota-flash-ok",
        &dir,
        pass_tester,
        false,
    );
    assert_eq!(ok_flash.status, 200);
    let bf = resp_body(&ok_flash);
    assert!(bf.contains(r#""flashing":true"#), "{bf}");
    assert!(bf.contains(r#""keep_config":false"#), "{bf}");
    assert!(bf.contains(&format!(r#""sha256":"{expected_sha}""#)), "{bf}");

    // 8. Clear removes staged firmware and metadata cleanly
    let clr = ota_upload_clear_impl("ota-clear", &dir);
    assert_eq!(clr.status, 200);
    assert!(!dir.join(OTA_UPLOAD_FINAL_NAME).exists());
    assert!(!dir.join(OTA_UPLOAD_META_NAME).exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn factory_reset_and_backup_archive_restore_validate_safety_and_traversal() {
    let dir = tmp_dir("backup_reset");
    let board = BoardCapabilities::g100s_17n3();
    let mut ro_board = board.clone();
    ro_board.nand_read_only_guard = true;

    // 1. Power action command planning & Heyang NAND guard
    assert_eq!(
        power_action_shell_cmd("reboot", &board),
        Some("sleep 2 && /sbin/reboot")
    );
    assert_eq!(
        power_action_shell_cmd("factory-reset", &board),
        Some("sleep 2 && /sbin/firstboot -y && /sbin/reboot")
    );
    assert_eq!(power_action_shell_cmd("factory-reset", &ro_board), None);
    let ro_reset = handle_system_power_action(
        "factory-reset",
        &make_post("/api/system/factory-reset", r#"{"confirm_phrase":"RESET"}"#),
        &ro_board,
        "rst-ro",
    );
    assert_eq!(ro_reset.status, 409);
    assert!(resp_body(&ro_reset).contains("HEYANG_FLASH_READ_ONLY"));

    // 2. Tar path-traversal rejection unit check
    assert!(validate_tar_entries("etc/config/network\netc/config/wireless\n").is_ok());
    assert!(validate_tar_entries("/etc/shadow\n").is_err());
    assert!(validate_tar_entries("../etc/passwd\n").is_err());
    assert!(validate_tar_entries("etc/../../tmp/pwn\n").is_err());
    assert!(validate_tar_entries("").is_err());

    // 3. Build a genuine safe .tar.gz via host `tar -czf` and verify archive export + restore
    let stage_src = dir.join("stage_src");
    fs::create_dir_all(stage_src.join("etc/config")).unwrap();
    fs::write(
        stage_src.join("etc/config/network"),
        "config interface 'lan'\n\toption proto 'static'\n",
    )
    .unwrap();
    let built_tgz = dir.join("sample.tar.gz");
    let (c, _, e) = crate::live_hw::run_cmd_capture_timeout(
        "tar",
        &[
            "-czf",
            built_tgz.to_str().unwrap(),
            "-C",
            stage_src.to_str().unwrap(),
            "etc/config/network",
        ],
        5000,
    )
    .expect("host tar should create sample archive");
    assert_eq!(c, 0, "tar failed: {e}");
    let valid_tgz_bytes = fs::read(&built_tgz).unwrap();

    // Test `backup_archive_impl` with a builder writing a valid gzip archive + verifying cleanup
    fn mock_builder(out_path: &Path) -> Result<(), String> {
        let src = out_path.parent().unwrap().join("stage_src");
        let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
            "tar",
            &[
                "-czf",
                out_path.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                "etc/config/network",
            ],
            5000,
        )?;
        if code != 0 {
            return Err(stderr);
        }
        Ok(())
    }
    let dl = backup_archive_impl("bak-dl", &dir, mock_builder);
    assert_eq!(dl.status, 200);
    assert_eq!(dl.content_type, "application/gzip");
    assert!(has_gzip_magic(&dl.body));
    assert!(dl.extra_headers.iter().any(|(k, v)| {
        k == "Content-Disposition" && v.contains("ferroos-backup.tar.gz")
    }));
    assert!(!dir.join(BACKUP_ARCHIVE_TMP_NAME).exists());

    // 4. Reject non-gzip payload (400), empty payload (400), and read-only NAND board (403)
    let mk_restore = |bytes: Vec<u8>| HttpRequest {
        method: "POST".to_string(),
        target: "/api/system/backup/restore".to_string(),
        path: "/api/system/backup/restore".to_string(),
        query: String::new(),
        headers: BTreeMap::new(),
        body: bytes,
    };
    fn noop_restore(_p: &Path) -> Result<(), String> {
        Ok(())
    }

    assert_eq!(
        backup_restore_impl(&mk_restore(Vec::new()), &board, "bak-0", &dir, noop_restore, false)
            .status,
        400
    );
    assert_eq!(
        backup_restore_impl(
            &mk_restore(b"not-a-gzip-file".to_vec()),
            &board,
            "bak-bad",
            &dir,
            noop_restore,
            false,
        )
        .status,
        400
    );
    assert_eq!(
        backup_restore_impl(
            &mk_restore(valid_tgz_bytes.clone()),
            &ro_board,
            "bak-ro",
            &dir,
            noop_restore,
            false,
        )
        .status,
        403
    );
    // Corrupt gzip header + junk body MUST fail `tar -tzf` (400)
    assert_eq!(
        backup_restore_impl(
            &mk_restore(vec![0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff]),
            &board,
            "bak-corrupt",
            &dir,
            noop_restore,
            false,
        )
        .status,
        400
    );

    // 5. Valid .tar.gz restore succeeds and returns `{ ok: true, restored: true, rebooting: true }`
    let ok_res = backup_restore_impl(
        &mk_restore(valid_tgz_bytes),
        &board,
        "bak-ok",
        &dir,
        noop_restore,
        false,
    );
    assert_eq!(ok_res.status, 200);
    let ok_body = resp_body(&ok_res);
    assert!(ok_body.contains(r#""ok":true"#), "{ok_body}");
    assert!(ok_body.contains(r#""restored":true"#), "{ok_body}");
    assert!(ok_body.contains(r#""rebooting":true"#), "{ok_body}");
    assert!(ok_body.contains(r#""entries_count":1"#), "{ok_body}");
    assert!(!dir.join(BACKUP_RESTORE_TMP_NAME).exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ttyd_truth_unification_in_system_services_get() {
    let dir = tmp_dir("system_ttyd");
    let sysroot = dir.join("sys");
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
    fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
    fs::create_dir_all(sysroot.join("proc")).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 5. Issue #27-6: ttyd truth unification (rc.d S99ttyd alone with UCI enable='0' MUST be enabled=false, running=false)
    fs::write(sysroot.join("etc/init.d/ttyd"), "#!/bin/sh\n").unwrap();
    fs::write(sysroot.join("etc/rc.d/S99ttyd"), "").unwrap();
    fs::write(
        sysroot.join("etc/config/ttyd"),
        "config ttyd\n\toption enable '0'\n\toption interface '@lan'\n\toption port '7681'\n",
    )
    .unwrap();
    let svcs_off = resp_body(&handle_system_services_get(Some(&sysroot), &board));
    assert!(
        svcs_off.contains(r#"{"name":"ttyd","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
        "{svcs_off}"
    );

    // Enable in UCI + live ttyd process in /proc -> both enabled=true and running=true
    fs::write(
        sysroot.join("etc/config/ttyd"),
        "config ttyd\n\toption enable '1'\n\toption interface '@lan'\n\toption port '7681'\n",
    )
    .unwrap();
    fs::create_dir_all(sysroot.join("proc/5511")).unwrap();
    fs::write(sysroot.join("proc/5511/comm"), "ttyd\n").unwrap();
    fs::write(
        sysroot.join("proc/5511/status"),
        "Name:\tttyd\nState:\tS (sleeping)\nVmRSS:\t   4096 kB\n",
    )
    .unwrap();
    let svcs_on = resp_body(&handle_system_services_get(Some(&sysroot), &board));
    assert!(
        svcs_on.contains(r#"{"name":"ttyd","protected_core":false,"enabled":true,"running":true,"rss_kb":4096}"#),
        "{svcs_on}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn optional_plugins_proc_rss_and_atomic_on_off_guards() {
    let dir = tmp_dir("optional_plugins");
    let sysroot = dir.join("sys");
    fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
    fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(sysroot.join("proc")).unwrap();

    let board = BoardCapabilities::g100s_17n3();
    let board_17n6 = BoardCapabilities::g100p_17n6();

    for svc in [
        "ferro-apid",
        "dropbear",
        "ddnsto",
        "ttyd",
        "swanctl",
        "ksmbd",
        "miniupnpd",
        "usteer",
        "zte-fttrd",
        "zmeshd",
        "zmesh-agent",
        "prplmesh",
        "sqm-npu",
        "g100s-lowlat",
        "ddns",
    ] {
        fs::write(sysroot.join(format!("etc/init.d/{svc}")), "#!/bin/sh\n").unwrap();
    }
    fs::write(sysroot.join("etc/rc.d/S99ddnsto"), "").unwrap();
    fs::write(
        sysroot.join("etc/config/ddnsto"),
        "config ddnsto\n\toption enabled '0'\n",
    )
    .unwrap();

    // Populate synthetic /proc entries:
    // 1. ddnstod running (14128 kB)
    fs::create_dir_all(sysroot.join("proc/101")).unwrap();
    fs::write(sysroot.join("proc/101/comm"), "ddnstod\n").unwrap();
    fs::write(
        sysroot.join("proc/101/status"),
        "Name:\tddnstod\nState:\tS (sleeping)\nVmRSS:\t  14128 kB\n",
    )
    .unwrap();
    // 2. ksmbd.mountd multi-process summation (1200 + 800 = 2000 kB)
    for (pid, rss) in [(102, 1200), (103, 800)] {
        let p = sysroot.join(format!("proc/{pid}"));
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("comm"), "ksmbd.mountd\n").unwrap();
        fs::write(p.join("status"), format!("State:\tS (sleeping)\nVmRSS:\t{rss} kB\n"))
            .unwrap();
    }
    // 3. Truncated 15-char comm for sqm-npu-autorate + cmdline
    fs::create_dir_all(sysroot.join("proc/104")).unwrap();
    fs::write(sysroot.join("proc/104/comm"), "sqm-npu-autorat\n").unwrap();
    fs::write(sysroot.join("proc/104/cmdline"), b"/usr/sbin/sqm-npu-autorate\0--policy-guard\0").unwrap();
    fs::write(sysroot.join("proc/104/status"), "State:\tS (sleeping)\nVmRSS:\t1536 kB\n").unwrap();
    // 4. Shell-wrapped dynamic_dns_updater.sh
    fs::create_dir_all(sysroot.join("proc/105")).unwrap();
    fs::write(sysroot.join("proc/105/comm"), "sh\n").unwrap();
    fs::write(
        sysroot.join("proc/105/cmdline"),
        b"/bin/sh\0/usr/lib/ddns/dynamic_dns_updater.sh\0-v\00\0",
    )
    .unwrap();
    fs::write(sysroot.join("proc/105/status"), "State:\tS (sleeping)\nVmRSS:\t920 kB\n").unwrap();
    // 5. Zombie usteerd MUST be ignored (running=false, rss_kb=0)
    fs::create_dir_all(sysroot.join("proc/106")).unwrap();
    fs::write(sysroot.join("proc/106/comm"), "usteerd\n").unwrap();
    fs::write(sysroot.join("proc/106/status"), "State:\tZ (zombie)\nVmRSS:\t512 kB\n").unwrap();
    // 6. zmeshd (420 kB) + multi-daemon prplmesh (ieee1905_transport 2100 + beerocks_controller 4300 = 6400 kB)
    fs::create_dir_all(sysroot.join("proc/107")).unwrap();
    fs::write(sysroot.join("proc/107/comm"), "zmeshd\n").unwrap();
    fs::write(sysroot.join("proc/107/status"), "State:\tS (sleeping)\nVmRSS:\t420 kB\n").unwrap();
    for (pid, comm, rss) in [
        (108, "ieee1905_transp", 2100),
        (109, "beerocks_contro", 4300),
    ] {
        let p = sysroot.join(format!("proc/{pid}"));
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(p.join("status"), format!("State:\tS (sleeping)\nVmRSS:\t{rss} kB\n")).unwrap();
    }

    let body = resp_body(&handle_system_services_get(Some(&sysroot), &board));
    assert!(
        body.contains(r#"{"name":"ddnsto","protected_core":false,"enabled":false,"running":true,"rss_kb":14128}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"ksmbd","protected_core":false,"enabled":false,"running":true,"rss_kb":2000}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"sqm-npu","protected_core":false,"enabled":false,"running":true,"rss_kb":1536}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"ddns","protected_core":false,"enabled":false,"running":true,"rss_kb":920}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"usteer","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"swanctl","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"zmeshd","protected_core":false,"enabled":false,"running":true,"rss_kb":420}"#),
        "{body}"
    );
    assert!(
        body.contains(r#"{"name":"prplmesh","protected_core":false,"enabled":false,"running":true,"rss_kb":6400}"#),
        "{body}"
    );

    // Protected core services strictly reject `off` with 409 AUTHORITY_VIOLATION
    for core in ["ferro-apid", "dropbear"] {
        let r = handle_system_service_action(core, "off", Some(&sysroot), &board, "req-core");
        assert_eq!(r.status, 409, "{core}");
        assert!(resp_body(&r).contains("AUTHORITY_VIOLATION"));
    }

    // `ddnsto` `on` without token is rejected with 400 + Chinese guidance
    let no_tok = handle_system_service_action("ddnsto", "on", Some(&sysroot), &board, "req-nt");
    assert_eq!(no_tok.status, 400);
    let no_tok_body = resp_body(&no_tok);
    assert!(no_tok_body.contains("Token"), "{no_tok_body}");
    assert!(no_tok_body.contains("ddnsto_token_missing"), "{no_tok_body}");

    // `ddnsto` `off` without token is still allowed
    let off_ok = handle_system_service_action("ddnsto", "off", Some(&sysroot), &board, "req-off");
    assert_eq!(off_ok.status, 200);

    // Once token is configured, `ddnsto` `on` succeeds
    fs::write(
        sysroot.join("etc/config/ddnsto"),
        "config ddnsto\n\toption enabled '0'\n\toption token 'tok-test-12345'\n",
    )
    .unwrap();
    let on_ok = handle_system_service_action("ddnsto", "on", Some(&sysroot), &board, "req-on");
    assert_eq!(on_ok.status, 200);

    // `zte-fttrd` `on` rejected (409) on unsupported board, allowed (200) on 17N6 and 17N3
    let board_unsup = BoardCapabilities::unknown_board();
    let fttr_unsup =
        handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board_unsup, "req-fu");
    assert_eq!(fttr_unsup.status, 409);
    let fttr_17n6 =
        handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board_17n6, "req-f6");
    assert_eq!(fttr_17n6.status, 200);
    let fttr_17n3 =
        handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board, "req-f3");
    assert_eq!(fttr_17n3.status, 200);

    // Remaining optional plugins accept atomic `on` and `off`
    for svc in [
        "ttyd",
        "swanctl",
        "ksmbd",
        "miniupnpd",
        "usteer",
        "zmeshd",
        "zmesh-agent",
        "prplmesh",
        "sqm-npu",
        "g100s-lowlat",
        "ddns",
    ] {
        assert_eq!(
            handle_system_service_action(svc, "on", Some(&sysroot), &board, "req-p-on").status,
            200,
            "{svc} on"
        );
        assert_eq!(
            handle_system_service_action(svc, "off", Some(&sysroot), &board, "req-p-off").status,
            200,
            "{svc} off"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v420_system_hostname_and_cron_hardening() {
    let dir = std::env::temp_dir().join(format!(
        "ferro_v420_system_test_{}_{}",
        std::process::id(),
        monotonic_ms()
    ));
    let sysroot = dir.join("sysroot");
    let state = dir.join("state");
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(sysroot.join("etc/crontabs")).unwrap();
    fs::create_dir_all(&state).unwrap();
    let board = BoardCapabilities::detect(Some(&sysroot));

    // 4. Hostname RFC1123 rejects underscore `_`
    assert_eq!(
        handle_system_general_post(
            &make_post("/api/system/general", r#"{"hostname":"bad_host"}"#),
            &state,
            &board,
            "hn-bad",
        )
        .status,
        400
    );
    assert_eq!(
        handle_system_general_post(
            &make_post("/api/system/general", r#"{"hostname":"Ferro-G100.lan"}"#),
            &state,
            &board,
            "hn-ok",
        )
        .status,
        200
    );

    // 9. Crontab: read error returns 500 (never silently empty); turning off scheduled reboot
    //    removes ONLY `# ferro-auto-reboot` and preserves user cron jobs.
    let cron_file = sysroot.join("etc/crontabs/root");
    fs::create_dir(&cron_file).unwrap(); // directory -> read_to_string fails with IsADirectory!
    assert_eq!(handle_system_cron_get(Some(&sysroot), &board).status, 500);
    assert_eq!(
        handle_system_cron_post(
            &make_post("/api/system/cron", r#"{"action":"set_reboot","reboot_mode":"off"}"#),
            Some(&sysroot),
            &board,
            "cron-err",
        )
        .status,
        500
    );
    fs::remove_dir(&cron_file).unwrap();

    fs::write(
        &cron_file,
        "0 3 * * * /usr/bin/logger reboot-check\n*/5 * * * * /usr/bin/keepalive\n",
    )
    .unwrap();
    let rb_on = handle_system_cron_post(
        &make_post(
            "/api/system/cron",
            r#"{"action":"set_reboot","reboot_mode":"daily","hour":4,"minute":30}"#,
        ),
        Some(&sysroot),
        &board,
        "cron-on",
    );
    assert_eq!(rb_on.status, 200);
    let after_on = fs::read_to_string(&cron_file).unwrap();
    assert!(after_on.contains("30 4 * * * sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot"), "{after_on}");
    assert!(after_on.contains("/usr/bin/logger reboot-check"), "{after_on}");
    assert!(after_on.contains("/usr/bin/keepalive"), "{after_on}");

    let rb_off = handle_system_cron_post(
        &make_post("/api/system/cron", r#"{"action":"set_reboot","reboot_mode":"off"}"#),
        Some(&sysroot),
        &board,
        "cron-off",
    );
    assert_eq!(rb_off.status, 200);
    let after_off = fs::read_to_string(&cron_file).unwrap();
    assert!(!after_off.contains("# ferro-auto-reboot"), "{after_off}");
    assert!(after_off.contains("0 3 * * * /usr/bin/logger reboot-check"), "{after_off}");
    assert!(after_off.contains("*/5 * * * * /usr/bin/keepalive"), "{after_off}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tar_tvzf_rejects_links_and_devices_and_logs_redact_secrets_and_ntp_roundtrips() {
    // 1. tar -tvzf validation rejects symlinks, hardlinks, devices, FIFOs, and unsafe targets
    assert!(validate_tar_entries(
        "drwxr-xr-x 0/0         0 2026-01-01 00:00:00 etc/config/\n\
         -rw------- 0/0       128 2026-01-01 00:00:00 etc/config/network\n"
    )
    .is_ok());
    assert!(validate_tar_entries(
        "lrwxrwxrwx 0/0         0 2026-01-01 00:00:00 etc/evil -> /etc/shadow\n"
    )
    .is_err());
    assert!(validate_tar_entries(
        "hrw-r--r-- 0/0         0 2026-01-01 00:00:00 etc/hl link to ../etc/passwd\n"
    )
    .is_err());
    assert!(validate_tar_entries(
        "crw-r--r-- 0/0       1,3 2026-01-01 00:00:00 dev/null\n"
    )
    .is_err());
    assert!(validate_tar_entries(
        "brw-r--r-- 0/0       8,0 2026-01-01 00:00:00 dev/sda\n"
    )
    .is_err());

    // 2. Log secret redaction covers all required patterns
    let redacted = redact_log_line(
        "cmd password=secret123 passwd='p2' token=tok_abc feat_password=fp9 secret: s4 --authkey tskey-auth-xyz --authkey=k5",
    );
    for leaked in ["secret123", "p2", "tok_abc", "fp9", "s4", "tskey-auth-xyz", "k5"] {
        assert!(!redacted.contains(leaked), "leaked {leaked} in {redacted}");
    }

    // 3. NTP fields exposed on GET and validated/saved on POST
    let dir = tmp_dir("ntp_general");
    let sysroot = dir.join("sys");
    let state = dir.join("state");
    fs::create_dir_all(sysroot.join("etc/config")).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::write(
        sysroot.join("etc/config/system"),
        "config system\n\toption hostname 'Ferro'\n\toption timezone 'CST-8'\n\n\
         config timeserver 'ntp'\n\toption enabled '1'\n\tlist server 'ntp.aliyun.com'\n\tlist server 'time.apple.com'\n",
    )
    .unwrap();
    let board = BoardCapabilities::g100s_17n3();
    let get_body = resp_body(&handle_system_general_get(Some(&sysroot), &board));
    assert!(get_body.contains(r#""current_time_utc":""#), "{get_body}");
    assert!(get_body.contains(r#""ntp_enabled":true"#), "{get_body}");
    assert!(
        get_body.contains(r#""ntp_servers":["ntp.aliyun.com","time.apple.com"]"#),
        "{get_body}"
    );
    let bad_ntp = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"ntp_servers":["bad;rm -rf /"]}"#,
        ),
        &state,
        &board,
        "ntp-bad",
    );
    assert_eq!(bad_ntp.status, 400);
    let ok_ntp = handle_system_general_post(
        &make_post(
            "/api/system/general",
            r#"{"ntp_enabled":true,"ntp_servers":["ntp.aliyun.com","ntp.tencent.com"]}"#,
        ),
        &state,
        &board,
        "ntp-ok",
    );
    assert_eq!(ok_ntp.status, 200);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn system_backup_status_reads_native_uci_redacts_secrets_and_reports_sha256() {
    let dir = tmp_dir("backup_native_uci");
    let sysroot = dir.join("sys");
    let etc_cfg = sysroot.join("etc/config");
    fs::create_dir_all(&etc_cfg).unwrap();

    let system_uci = "config system\n\toption hostname 'iStoreOS'\n\toption timezone 'CST-8'\n";
    let network_uci = "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.5.1'\n\toption netmask '255.255.255.0'\n\n\
         config interface 'wan'\n\toption device 'pon.1644'\n\toption proto 'pppoe'\n\toption username 'user@isp'\n\toption password 'UltraSecretPppoe!'\n";
    let wireless_uci = "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '1'\n\toption htmode 'HE20'\n\n\
         config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'LiveHome2G'\n\toption encryption 'sae-mixed'\n\toption key 'UltraSecretWifi!'\n\toption sae_password \"UltraSecretSae!\"\n";
    let wg_uci = "config wireguard_wg0\n\toption private_key 'WgPrivSecretKey='\n\toption preshared_key 'WgPskSecretKey='\n\toption token 'ApiTokSecret99'\n";

    fs::write(etc_cfg.join("system"), system_uci).unwrap();
    fs::write(etc_cfg.join("network"), network_uci).unwrap();
    fs::write(etc_cfg.join("wireless"), wireless_uci).unwrap();
    fs::write(etc_cfg.join("wireguard"), wg_uci).unwrap();

    // Ignored noise entries: hidden, .bak, .tmp, ~, and subdirectory
    fs::write(etc_cfg.join(".hidden"), "config foo\n\toption password 'IgnoredSecret'\n").unwrap();
    fs::write(etc_cfg.join("network.bak"), "backup\n").unwrap();
    fs::write(etc_cfg.join("wireless.tmp"), "temp\n").unwrap();
    fs::write(etc_cfg.join("system~"), "tilde\n").unwrap();
    fs::create_dir_all(etc_cfg.join("nested_dir")).unwrap();
    fs::write(etc_cfg.join("nested_dir/inside"), "nested\n").unwrap();

    // Unreadable non-UTF-8 file surfaces in failed_packages and Degraded health
    fs::write(etc_cfg.join("corrupt_bin"), [0xffu8, 0xfe, 0xfd]).unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let deg_resp = handle_system_backup_status(Some(&sysroot), &board);
    assert_eq!(deg_resp.status, 200);
    let deg_body = resp_body(&deg_resp);
    assert!(deg_body.contains(r#""board_id":"g100p-17n6""#), "{deg_body}");
    assert!(deg_body.contains(r#""compatible":"zte,g100p-17n6""#), "{deg_body}");
    assert!(deg_body.contains(r#""config_source":"native_uci""#), "{deg_body}");
    assert!(deg_body.contains(r#""backup_format":"openwrt_tar_gz""#), "{deg_body}");
    assert!(deg_body.contains(r#""secrets_redacted":true"#), "{deg_body}");
    assert!(deg_body.contains(r#""package_count":4"#), "{deg_body}");
    assert!(deg_body.contains(r#""failed_packages":["corrupt_bin"]"#), "{deg_body}");
    assert!(deg_body.contains(r#""health":"Degraded""#), "{deg_body}");
    assert!(
        deg_body.contains(r#""archive_endpoint":"/api/system/backup/archive""#),
        "{deg_body}"
    );
    assert!(
        deg_body.contains(r#""restore_endpoint":"/api/system/backup/restore""#),
        "{deg_body}"
    );

    // Zero plaintext secret leakage across all sensitive UCI keys
    for leaked in [
        "UltraSecretPppoe!",
        "UltraSecretWifi!",
        "UltraSecretSae!",
        "WgPrivSecretKey=",
        "WgPskSecretKey=",
        "ApiTokSecret99",
        "IgnoredSecret",
    ] {
        assert!(!deg_body.contains(leaked), "leaked secret {leaked}: {deg_body}");
    }
    for skipped in [".hidden", "network.bak", "wireless.tmp", "system~", "nested_dir"] {
        assert!(!deg_body.contains(skipped), "should skip {skipped}: {deg_body}");
    }

    // Remove unreadable binary file -> Healthy receipt and verifiable uci_sha256
    fs::remove_file(etc_cfg.join("corrupt_bin")).unwrap();
    let ok_resp = handle_system_backup_status(Some(&sysroot), &board);
    assert_eq!(ok_resp.status, 200);
    let ok_body = resp_body(&ok_resp);
    assert!(ok_body.contains(r#""failed_packages":[]"#), "{ok_body}");
    assert!(ok_body.contains(r#""health":"Healthy""#), "{ok_body}");
    assert!(ok_body.contains(r#""package_count":4"#), "{ok_body}");
    assert!(
        ok_body.contains(&format!(r#"{{"name":"network","size_bytes":{}}}"#, network_uci.len())),
        "{ok_body}"
    );
    assert!(
        ok_body.contains(&format!(r#"{{"name":"system","size_bytes":{}}}"#, system_uci.len())),
        "{ok_body}"
    );

    let snapshot = extract_json_string(&ok_body, "uci_snapshot").expect("uci_snapshot");
    let reported_sha = extract_json_string(&ok_body, "uci_sha256").expect("uci_sha256");
    assert_eq!(reported_sha.len(), 64);
    assert_eq!(reported_sha, bytes_to_hex(&sha256(snapshot.as_bytes())));
    assert!(snapshot.contains("# === /etc/config/network ===\n"), "{snapshot}");
    assert!(snapshot.contains("# === /etc/config/system ===\n"), "{snapshot}");
    assert!(snapshot.contains("# === /etc/config/wireguard ===\n"), "{snapshot}");
    assert!(snapshot.contains("# === /etc/config/wireless ===\n"), "{snapshot}");
    assert!(snapshot.contains("option password '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option key '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option sae_password '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option private_key '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option preshared_key '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option token '***REDACTED***'"), "{snapshot}");
    assert!(snapshot.contains("option hostname 'iStoreOS'"), "{snapshot}");
    assert!(snapshot.contains("option ssid 'LiveHome2G'"), "{snapshot}");
    assert!(snapshot.contains("option ipaddr '192.168.5.1'"), "{snapshot}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tx_ledger_reports_native_uci_fingerprint_and_live_net_tx_state() {
    let dir = tmp_dir("tx_ledger_native");
    let sysroot = dir.join("sys");
    let etc_cfg = sysroot.join("etc/config");
    fs::create_dir_all(&etc_cfg).unwrap();

    let net_path = etc_cfg.join("network");
    let net_raw = "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n";
    fs::write(&net_path, net_raw).unwrap();
    fs::write(
        etc_cfg.join("system"),
        "config system\n\toption hostname 'Ferro-G100S'\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();
    let backup_body = resp_body(&handle_system_backup_status(Some(&sysroot), &board));
    let expected_sha = extract_json_string(&backup_body, "uci_sha256").expect("uci_sha256");

    // 1. Idle state: zero pending tx, matches native /etc/config count & SHA-256
    let idle_resp = handle_tx_ledger(Some(&sysroot), &board);
    assert_eq!(idle_resp.status, 200);
    let idle_body = resp_body(&idle_resp);
    assert!(idle_body.contains(r#""board_id":"g100s-17n3""#), "{idle_body}");
    assert!(idle_body.contains(r#""config_source":"native_uci""#), "{idle_body}");
    assert!(idle_body.contains(r#""package_count":2"#), "{idle_body}");
    assert!(
        idle_body.contains(&format!(r#""live_config_sha256":"{expected_sha}""#)),
        "{idle_body}"
    );
    assert!(idle_body.contains(r#""current_phase":"idle""#), "{idle_body}");
    assert!(idle_body.contains(r#""pending_tx":null"#), "{idle_body}");
    assert!(idle_body.contains(r#""entries":[]"#), "{idle_body}");

    // 2. Active ferro-net-tx: surfaces applied phase and pending_tx details
    let tx = begin_net_tx(Some(&sysroot), &net_path, net_raw, false).unwrap();
    let active_resp = handle_tx_ledger(Some(&sysroot), &board);
    assert_eq!(active_resp.status, 200);
    let active_body = resp_body(&active_resp);
    assert!(active_body.contains(r#""current_phase":"applied""#), "{active_body}");
    assert!(
        active_body.contains(&format!(r#""tx_id":"{}""#, tx.tx_id)),
        "{active_body}"
    );
    assert!(active_body.contains(r#""rollback_timeout_s":90"#), "{active_body}");
    assert!(active_body.contains(r#""entries":[]"#), "{active_body}");

    abort_net_tx(Some(&sysroot), &tx.tx_id);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn optional_plugin_prereq_service_maps_avahi_to_dbus_socket() {
    assert_eq!(
        optional_plugin_prereq_service("avahi-daemon"),
        Some(("/etc/init.d/dbus", "/var/run/dbus/system_bus_socket"))
    );
    for other in [
        "dbus",
        "dnsmasq",
        "ddnsto",
        "ttyd",
        "ksmbd",
        "miniupnpd",
        "swanctl",
        "",
    ] {
        assert_eq!(optional_plugin_prereq_service(other), None, "{other}");
    }
}
