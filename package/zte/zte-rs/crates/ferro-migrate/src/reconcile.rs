// SPDX-License-Identifier: GPL-2.0-only
//! Idempotent per-upgrade reconcilers `R1`–`R10` (strictly non-destructive, zero mutations
//! on pass 2 when invariants already hold).

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;

use crate::env::{format_mac_colon, run_quiet, Env};

/// R1 — `zx201_conduit_guard`:
/// Add `network.zx201_conduit` (`eth0`, `proto=none`) ONLY when DT + `board.json` agree
/// (supporting `zte,zxen-g100s-17n3` too!) and neither `eth0` nor `zx201_conduit` appears
/// anywhere in `/etc/config/network`.
pub fn reconcile_r1_zx201_conduit_guard(env: &Env) -> Result<bool, String> {
    if !env.is_g100_board() {
        return Ok(false);
    }
    let board = env.board_name();
    let first_compat = env.dt_compatibles().into_iter().next().unwrap_or_default();
    if board.is_empty() || first_compat != board {
        return Ok(false);
    }

    let nppt = "/proc/device-tree/soc/ethernet@19000000";
    let comp_lan_len = fs::metadata(env.path(&format!("{nppt}/zte,companion-lan")))
        .map(|m| m.len())
        .unwrap_or(0);
    if comp_lan_len == 0 {
        return Ok(false);
    }
    let label = fs::read(env.path(&format!("{nppt}/label")))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .trim_matches(['\0', '\n', '\r', ' '])
                .to_string()
        })
        .unwrap_or_default();
    if label != "eth0" {
        return Ok(false);
    }
    if env.exists(&format!("{nppt}/status")) {
        let status = fs::read(env.path(&format!("{nppt}/status")))
            .ok()
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_matches(['\0', '\n', '\r', ' '])
                    .to_string()
            })
            .unwrap_or_default();
        if !matches!(status.as_str(), "okay" | "ok") {
            return Ok(false);
        }
    }

    let Some(bj) = env.read_board_json() else {
        return Ok(false);
    };
    if bj.get("model").and_then(|m| m.get_str("id")) != Some(board.as_str()) {
        return Ok(false);
    }
    let Some(net_obj) = bj.get("network") else {
        return Ok(false);
    };
    let conduit = net_obj.get("zx201_conduit");
    if conduit.and_then(|c| c.get_str("device")) != Some("eth0")
        || conduit.and_then(|c| c.get_str("protocol")) != Some("none")
    {
        return Ok(false);
    }
    let Some(lan_ports) = net_obj.get("lan").and_then(|l| l.get_array("ports")) else {
        return Ok(false);
    };
    let has_lan1 = lan_ports.iter().any(|p| p.as_str() == Some("lan1"));
    let has_eth0_port = lan_ports
        .iter()
        .any(|p| p.as_str().is_some_and(|s| s.contains("eth0")));
    if !has_lan1 || has_eth0_port {
        return Ok(false);
    }
    if let Some(wan_dev) = net_obj.get("wan").and_then(|w| w.get_str("device")) {
        if wan_dev == "eth0" || wan_dev.starts_with("eth0.") {
            return Ok(false);
        }
    }

    if !env.exists("/etc/config/network") {
        return Ok(false);
    }
    let mut net = env
        .load_uci("network")
        .map_err(|e| format!("R1 load network failed: {e}"))?;
    if net.sections().is_empty() {
        return Ok(false);
    }
    let already_owned = net.sections().iter().any(|sec| {
        sec.name()
            .is_some_and(|n| n.contains("eth0") || n.contains("zx201_conduit"))
            || sec.options().iter().any(|(k, v)| {
                k.contains("eth0")
                    || k.contains("zx201_conduit")
                    || v.contains("eth0")
                    || v.contains("zx201_conduit")
            })
            || sec
                .get_list("ports")
                .iter()
                .chain(sec.get_list("ifname").iter())
                .any(|v| v.contains("eth0") || v.contains("zx201_conduit"))
    });
    if already_owned {
        return Ok(false);
    }

    net.ensure_named_section("interface", "zx201_conduit");
    net.set("zx201_conduit", "proto", "none");
    net.set("zx201_conduit", "device", "eth0");
    net.save_if_dirty()
        .map_err(|e| format!("R1 commit network failed: {e}"))
}

/// R2 — `pon_wan_proto_repair`:
/// Repair `network.wan.proto='pppoe'` ONLY when `network.wan` is an `interface` with
/// non-empty `username` and empty/missing `proto`.
pub fn reconcile_r2_pon_wan_proto_repair(env: &Env) -> Result<bool, String> {
    if !env.exists("/etc/config/network") {
        return Ok(false);
    }
    let mut net = env
        .load_uci("network")
        .map_err(|e| format!("R2 load network failed: {e}"))?;
    let Some(wan) = net.section_by_name("wan") else {
        return Ok(false);
    };
    if wan.stype() != "interface" {
        return Ok(false);
    }
    if wan.get("proto").is_some_and(|p| !p.is_empty()) {
        return Ok(false);
    }
    if wan.get("username").map(str::is_empty).unwrap_or(true) {
        return Ok(false);
    }
    net.set("wan", "proto", "pppoe");
    net.save_if_dirty()
        .map_err(|e| format!("R2 commit network failed: {e}"))
}

/// R3 — `fw4_docker_nat_clean` & `ota_mirror_migrate`.
pub fn reconcile_r3_fw4_and_ota_mirror(env: &Env) -> Result<bool, String> {
    let mut changed = false;

    if env.exists("/etc/config/firewall") {
        let mut fw = env
            .load_uci("firewall")
            .map_err(|e| format!("R3 load firewall failed: {e}"))?;
        if let Some(sec) = fw.section_by_name("docker_nat") {
            if sec.stype() == "nat" {
                let name = sec.get("name").unwrap_or("").to_string();
                let src_ip = sec.get("src_ip").unwrap_or("").to_string();
                let has_extra = sec.get("extra").is_some();
                if !env.is_executable("/usr/bin/dockerd")
                    && name == "DockerNAT"
                    && src_ip == "172.16.0.0/12"
                {
                    fw.delete_section("docker_nat");
                } else if has_extra {
                    fw.delete_option("docker_nat", "extra");
                }
                if fw
                    .save_if_dirty()
                    .map_err(|e| format!("R3 commit firewall failed: {e}"))?
                {
                    changed = true;
                }
            }
        }
    }

    if env.exists("/etc/config/zte_ota") {
        let mut ota = env
            .load_uci("zte_ota")
            .map_err(|e| format!("R3 load zte_ota failed: {e}"))?;
        if matches!(
            ota.get("main", "mirror_prefix"),
            Some("https://ghfast.top/" | "https://ghfast.top")
        ) {
            ota.set("main", "mirror_prefix", "https://ota.heroicus.cn/");
            if ota
                .save_if_dirty()
                .map_err(|e| format!("R3 commit zte_ota failed: {e}"))?
            {
                changed = true;
            }
        }
    }

    Ok(changed)
}

fn is_published_g100_kmods_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v") else {
        return false;
    };
    let Some(ver) = rest.strip_suffix("/packages.adb") else {
        return false;
    };
    let (base, pre) = match ver.split_once('-') {
        Some((b, p)) => (b, Some(p)),
        None => (ver, None),
    };
    let parts: Vec<&str> = base.split('.').collect();
    let base_ok = (parts.len() == 2 || parts.len() == 3)
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let pre_ok = match pre {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        }
    };
    base_ok && pre_ok
}

/// R4 — `kmods_feed_and_distfeeds_sync`:
/// Comment non-existent `targets/zte/zx279133` in `distfeeds.list` and sync published
/// `g100s-kmods.list` URL dynamically from `/etc/zwrt_version` (zero hardcoded version!).
pub fn reconcile_r4_kmods_and_distfeeds(env: &Env) -> Result<bool, String> {
    if !env.is_g100_board() {
        return Ok(false);
    }
    let mut changed = false;

    // 1. Silence non-existent upstream targets/zte/zx279133 entries in distfeeds.list
    let dist_path = env.path("/etc/apk/repositories.d/distfeeds.list");
    if env.is_regular_file("/etc/apk/repositories.d/distfeeds.list") {
        if let Ok(text) = fs::read_to_string(&dist_path) {
            let mut dirty = false;
            let mut out = Vec::new();
            for raw in text.lines() {
                let line = raw.strip_suffix('\r').unwrap_or(raw);
                if (line.starts_with("http://") || line.starts_with("https://"))
                    && line
                        .split_whitespace()
                        .next()
                        .is_some_and(|u| u.contains("/targets/zte/zx279133/"))
                {
                    out.push(format!("# {line} (custom target built locally)"));
                    dirty = true;
                } else {
                    out.push(line.to_string());
                }
            }
            if dirty {
                let mut rendered = out.join("\n");
                rendered.push('\n');
                atomic_io::write_atomic_str(&dist_path, &rendered, 0o644)
                    .map_err(|e| format!("R4 write distfeeds.list failed: {e}"))?;
                changed = true;
            }
        }
    }

    // 2. Remove legacy zwrt-g100s-kmods.list
    let legacy_feed = env.path("/etc/apk/repositories.d/zwrt-g100s-kmods.list");
    if legacy_feed.exists() {
        let _ = fs::remove_file(&legacy_feed);
        changed = true;
    }

    // 3. Dynamic g100s-kmods.list URL from /etc/zwrt_version
    let repo_dir = env.path("/etc/apk/repositories.d");
    let feed_path = env.path("/etc/apk/repositories.d/g100s-kmods.list");
    let feed_is_symlink = fs::symlink_metadata(&feed_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let is_local_kernel = env
        .read_to_string("/etc/openwrt_release")
        .is_some_and(|t| t.lines().any(|l| l.starts_with("DISTRIB_REVISION='local-")));

    if is_local_kernel {
        if env.is_regular_file("/etc/apk/repositories.d/g100s-kmods.list") {
            if let Ok(text) = fs::read_to_string(&feed_path) {
                let mut dirty = false;
                let mut out = Vec::new();
                for raw in text.lines() {
                    let line = raw.strip_suffix('\r').unwrap_or(raw);
                    if is_published_g100_kmods_url(line) {
                        out.push(format!("# local kernel: {line}"));
                        dirty = true;
                    } else {
                        out.push(line.to_string());
                    }
                }
                if dirty {
                    let mut rendered = out.join("\n");
                    rendered.push('\n');
                    atomic_io::write_atomic_str(&feed_path, &rendered, 0o644)
                        .map_err(|e| format!("R4 write g100s-kmods.list failed: {e}"))?;
                    changed = true;
                }
            }
        }
        return Ok(changed);
    }

    let ver = env.current_firmware_version();
    let ver_clean = ver.trim().trim_start_matches(['v', 'V']);
    if ver_clean.is_empty()
        || !ver_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Ok(changed);
    }
    let target_url = format!("https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v{ver_clean}/packages.adb");

    if repo_dir.is_dir() && !feed_path.exists() && !feed_is_symlink {
        let content = format!("# G100S / G100P signed kernel modules\n{target_url}\n");
        atomic_io::write_atomic_str(&feed_path, &content, 0o644)
            .map_err(|e| format!("R4 create g100s-kmods.list failed: {e}"))?;
        changed = true;
    } else if env.is_regular_file("/etc/apk/repositories.d/g100s-kmods.list") {
        if let Ok(text) = fs::read_to_string(&feed_path) {
            let mut dirty = false;
            let mut out = Vec::new();
            for raw in text.lines() {
                let line = raw.strip_suffix('\r').unwrap_or(raw);
                let restored_candidate = line.strip_prefix("# local kernel: ");
                if restored_candidate.is_some_and(is_published_g100_kmods_url)
                    || is_published_g100_kmods_url(line)
                {
                    if line != target_url {
                        out.push(target_url.clone());
                        dirty = true;
                    } else {
                        out.push(line.to_string());
                    }
                } else {
                    out.push(line.to_string());
                }
            }
            if dirty {
                let mut rendered = out.join("\n");
                rendered.push('\n');
                atomic_io::write_atomic_str(&feed_path, &rendered, 0o644)
                    .map_err(|e| format!("R4 update g100s-kmods.list failed: {e}"))?;
                changed = true;
            }
        }
    }

    Ok(changed)
}

/// R5 — `ipsec_gw_rom_unshadow` & `legacy_rc_local_mt7996e_strip` & `ferro_sysupgrade_keep`:
/// - Self-heals shadowed `/usr/sbin/ipsec-gw-{update,ctl}` from `/rom` & prunes those 2 lines from `sysupgrade.conf`.
/// - Strips legacy 2-line `mt7996e` IRQ stanza from `/etc/rc.local`.
/// - Ensures `/etc/ferro` exists and is listed in `/etc/sysupgrade.conf`.
/// - Fixes `#1208` P1-9 (`mcode_intel.bin` shadow): NEVER touches/copies-up `mcode_intel.bin`
///   to overlay, and prunes stale `/etc/firmware/zte/zx279133/mcode_intel.bin` from
///   `/etc/sysupgrade.conf` when identical to `/rom` (`keep.d/zte-npu-firmware` handles real overrides).
pub fn reconcile_r5_unshadow_rc_local_and_keep(env: &Env) -> Result<bool, String> {
    let mut changed = false;
    let mut prune_lines: HashSet<&str> = HashSet::new();

    // 1. ipsec-gw-update & ipsec-gw-ctl ROM unshadow
    if unshadow_from_rom(
        env,
        "/rom/usr/sbin/ipsec-gw-update",
        "/usr/sbin/ipsec-gw-update",
        "/etc/ipsec-gw/ipsec-gw-update.legacy.bak",
        &["exec /usr/sbin/ferro-ipsec", "cn-domains-compact.list"],
        true,
    )? {
        prune_lines.insert("/usr/sbin/ipsec-gw-update");
    }
    if unshadow_from_rom(
        env,
        "/rom/usr/sbin/ipsec-gw-ctl",
        "/usr/sbin/ipsec-gw-ctl",
        "/etc/ipsec-gw/ipsec-gw-ctl.legacy.bak",
        &["exec /usr/sbin/ferro-ipsec", "CFG_DNS_MODE="],
        false,
    )? {
        prune_lines.insert("/usr/sbin/ipsec-gw-ctl");
    }

    // 1b. Remove obsolete legacy overlay helpers `ipsec-gw-{dns-check,bootstrap}` absent from `/rom`
    for obsolete_name in ["ipsec-gw-dns-check", "ipsec-gw-bootstrap"] {
        let rom_rel = format!("/rom/usr/sbin/{obsolete_name}");
        if !env.exists(&rom_rel) {
            for cand in [
                format!("/overlay/upper/usr/sbin/{obsolete_name}"),
                format!("/usr/sbin/{obsolete_name}"),
            ] {
                let p = env.path(&cand);
                if fs::symlink_metadata(&p).is_ok() && fs::remove_file(&p).is_ok() {
                    changed = true;
                }
            }
        }
    }
    prune_lines.insert("/usr/sbin/ipsec-gw-dns-check");
    prune_lines.insert("/usr/sbin/ipsec-gw-bootstrap");

    // 2. NPU microcode shadow fix (#1208 P1-9): do NOT copy-up mcode_intel.bin!
    // If /etc/sysupgrade.conf carries a stale entry from 99-zte-npu-fw-persist and the file
    // matches /rom (not customized by user), prune that redundant line.
    const MCODE_PATH: &str = "/etc/firmware/zte/zx279133/mcode_intel.bin";
    const ROM_MCODE_PATH: &str = "/rom/etc/firmware/zte/zx279133/mcode_intel.bin";
    if env.exists(ROM_MCODE_PATH)
        && (!env.exists(MCODE_PATH) || env.files_identical(MCODE_PATH, ROM_MCODE_PATH))
    {
        prune_lines.insert(MCODE_PATH);
    }

    // 3. Ensure /etc/ferro dir & keep entry on G100; update /etc/sysupgrade.conf atomically
    let ensure_ferro_keep = env.is_g100_board();
    if ensure_ferro_keep {
        let _ = atomic_io::ensure_dir(&env.path("/etc/ferro"), 0o755);
    }

    let sysup_path = env.path("/etc/sysupgrade.conf");
    let sysup_is_symlink = fs::symlink_metadata(&sysup_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if !sysup_is_symlink {
        if let Ok(text) = fs::read_to_string(&sysup_path) {
            let mut dirty = false;
            let mut out: Vec<String> = Vec::new();
            let mut has_ferro = false;
            for raw in text.lines() {
                let line = raw.strip_suffix('\r').unwrap_or(raw);
                if prune_lines.contains(line) {
                    dirty = true;
                    continue;
                }
                if line == "/etc/ferro" {
                    has_ferro = true;
                }
                out.push(line.to_string());
            }
            if ensure_ferro_keep && !has_ferro {
                out.push("/etc/ferro".to_string());
                dirty = true;
            }
            if dirty {
                let mut rendered = out.join("\n");
                if !rendered.is_empty() {
                    rendered.push('\n');
                }
                atomic_io::write_atomic_str(&sysup_path, &rendered, 0o644)
                    .map_err(|e| format!("R5 write /etc/sysupgrade.conf failed: {e}"))?;
                changed = true;
            }
        } else if ensure_ferro_keep {
            atomic_io::write_atomic_str(&sysup_path, "/etc/ferro\n", 0o644)
                .map_err(|e| format!("R5 create /etc/sysupgrade.conf failed: {e}"))?;
            changed = true;
        }
    }

    // 4. Strip legacy exact 2-line mt7996e IRQ stanza from /etc/rc.local
    if env.is_g100_board() && env.is_regular_file("/etc/rc.local") {
        let rc_path = env.path("/etc/rc.local");
        if let Ok(text) = fs::read_to_string(&rc_path) {
            const LINE1: &str = "MT_IRQ=$(awk -F: '/mt7996e/{gsub(/ /,\"\",$1); print $1; exit}' /proc/interrupts)";
            const LINE2: &str = "[ -n \"$MT_IRQ\" ] && [ -w \"/proc/irq/$MT_IRQ/smp_affinity\" ] && echo 2 > \"/proc/irq/$MT_IRQ/smp_affinity\" 2>/dev/null || true";
            let lines: Vec<&str> = text
                .lines()
                .map(|l| l.strip_suffix('\r').unwrap_or(l))
                .collect();
            let mut out = Vec::with_capacity(lines.len());
            let mut i = 0;
            let mut dirty = false;
            while i < lines.len() {
                if lines[i] == LINE1 && i + 1 < lines.len() && lines[i + 1] == LINE2 {
                    dirty = true;
                    i += 2;
                    continue;
                }
                out.push(lines[i]);
                i += 1;
            }
            if dirty {
                let mode = atomic_io::file_mode(&rc_path).unwrap_or(0o755) & 0o777;
                let mut rendered = out.join("\n");
                rendered.push('\n');
                atomic_io::write_atomic_str(
                    &rc_path,
                    &rendered,
                    if mode == 0 { 0o755 } else { mode },
                )
                .map_err(|e| format!("R5 write /etc/rc.local failed: {e}"))?;
                changed = true;
            }
        }
    }

    // 5. Snapshot legacy /etc/uci-defaults/10_disable_services before S10boot deletes it
    //    so S99restore-user-packages (ferro-pkg-restore) still knows user-disabled APK services
    //    on legacy v5.0.x -> v6.0 upgrades lacking pkg-restore-manifest.json.
    if env.exists("/etc/uci-defaults/10_disable_services")
        && !env.exists("/etc/backup/pkg-restore-manifest.json")
    {
        let mut disabled: Vec<String> = env
            .user_disabled_services()
            .into_iter()
            .filter(|s| ferro_common::manifest::is_valid_pkg_name(s))
            .collect();
        disabled.sort();
        if !disabled.is_empty() {
            let mut rendered = disabled.join("\n");
            rendered.push('\n');
            let dst = env.path("/etc/backup/legacy-disabled-services.txt");
            if fs::read_to_string(&dst).ok().as_deref() != Some(rendered.as_str()) {
                atomic_io::write_atomic_str(&dst, &rendered, 0o600)
                    .map_err(|e| format!("R5 write legacy-disabled-services.txt failed: {e}"))?;
                changed = true;
            }
        }
    }

    Ok(changed)
}

fn unshadow_from_rom(
    env: &Env,
    rom_abs: &str,
    dst_abs: &str,
    bak_abs: &str,
    markers: &[&str],
    require_cmp_equal: bool,
) -> Result<bool, String> {
    if !env.is_regular_file(rom_abs) {
        return Ok(false);
    }
    let Ok(rom_bytes) = fs::read(env.path(rom_abs)) else {
        return Ok(false);
    };
    let rom_text = String::from_utf8_lossy(&rom_bytes);
    let Some(&active_marker) = markers.iter().find(|m| rom_text.contains(**m)) else {
        return Ok(false);
    };

    let dst_path = env.path(dst_abs);
    let dst_bytes = fs::read(&dst_path).ok();
    let dst_has_marker = dst_bytes
        .as_ref()
        .is_some_and(|b| String::from_utf8_lossy(b).contains(active_marker));
    let cmp_equal = require_cmp_equal || active_marker == "exec /usr/sbin/ferro-ipsec";
    let needs_copy = !env.is_executable(dst_abs)
        || !dst_has_marker
        || (cmp_equal && dst_bytes.as_deref() != Some(rom_bytes.as_slice()));

    if needs_copy {
        if let Some(old_bytes) = dst_bytes {
            let bak_path = env.path(bak_abs);
            if !bak_path.exists() && !dst_has_marker {
                let _ = atomic_io::write_atomic(&bak_path, &old_bytes, 0o644);
            }
        }
        atomic_io::write_atomic(&dst_path, &rom_bytes, 0o755)
            .map_err(|e| format!("R5 restore {dst_abs} from {rom_abs} failed: {e}"))?;
    }
    Ok(true)
}

fn cron_minute_from_seed(seed: &str) -> u32 {
    const TABLE: &str = "0123456789abcdefABCDEF:-";
    let mut s: u32 = 0;
    for ch in seed.chars() {
        let idx = TABLE.find(ch).map(|i| (i + 1) as u32).unwrap_or(0);
        s = (s.wrapping_mul(31).wrapping_add(idx)) % 60;
    }
    s
}

/// R6 — `ota_crontab_ensure`:
/// Ensures `/etc/crontabs/root` has the `*/6` periodic `zte-ota check --background` line
/// seeded from real factory MAC (not random `eth0`), cleans stale `timeset/handler` and
/// `ipsec-gw-dns-check` zombie entries, and **NEVER re-enables user-disabled `cron`**!
pub fn reconcile_r6_ota_crontab_ensure(env: &Env) -> Result<bool, String> {
    const CRON_CMD: &str = "/usr/sbin/zte-ota check --background";
    let cron_dir = env.path("/etc/crontabs");
    if !cron_dir.is_dir() {
        fs::create_dir_all(&cron_dir)
            .map_err(|e| format!("R6 mkdir /etc/crontabs failed: {e}"))?;
    }
    let cron_path = env.path("/etc/crontabs/root");
    let existing = fs::read_to_string(&cron_path).unwrap_or_default();

    let seed = env
        .discover_duid_mac()
        .map(|m| format_mac_colon(&m))
        .or_else(|| env.read_trimmed("/proc/sys/kernel/random/boot_id"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "zwrt".to_string());
    let min = cron_minute_from_seed(&seed);
    let make_ota_line = |minute_tok: &str| {
        format!(
            "{minute_tok} */6 * * * [ \"$(uci -q get zte_ota.main.enabled 2>/dev/null)\" = \"1\" ] && [ -x /usr/sbin/zte-ota ] && {CRON_CMD} >/dev/null 2>&1"
        )
    };

    let mut dirty = false;
    let mut has_ota = false;
    let mut kept_lines: Vec<String> = Vec::new();

    for raw in existing.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim();
        if !trimmed.starts_with('#')
            && (trimmed.contains("/usr/libexec/timeset/handler")
                || trimmed.contains("/usr/sbin/ipsec-gw-dns-check"))
        {
            dirty = true;
            continue;
        }
        if !trimmed.starts_with('#') && trimmed.contains(CRON_CMD) {
            has_ota = true;
            let mut fields = trimmed.split_ascii_whitespace();
            let f_min = fields.next().unwrap_or("");
            let f_hr = fields.next().unwrap_or("");
            if !f_min.is_empty()
                && f_min.bytes().all(|b| b.is_ascii_digit())
                && f_hr == "*"
                && trimmed.contains("[ \"$(uci -q get zte_ota.main.enabled")
            {
                let upgraded = make_ota_line(f_min);
                if line != upgraded {
                    kept_lines.push(upgraded);
                    dirty = true;
                    continue;
                }
            }
        }
        kept_lines.push(line.to_string());
    }

    if !has_ota {
        kept_lines.push(make_ota_line(&min.to_string()));
        dirty = true;
    }

    if !dirty {
        return Ok(false);
    }

    let mut next = kept_lines.join("\n");
    if !next.is_empty() {
        next.push('\n');
    }
    let mode = atomic_io::file_mode(&cron_path).unwrap_or(0o644) & 0o777;
    atomic_io::write_atomic_str(&cron_path, &next, if mode == 0 { 0o644 } else { mode })
        .map_err(|e| format!("R6 write /etc/crontabs/root failed: {e}"))?;

    // STRICT: NEVER call `/etc/init.d/cron enable`! Only reload if live & already enabled.
    if env.is_live && env.service_is_enabled("cron") {
        let _ = run_quiet("/etc/init.d/cron", &["restart"]);
    }

    Ok(true)
}

/// R7 — `uhttpd_http_mode_reconcile`:
/// When `uhttpd.main.redirect_https != '1'`, ensure `uhttpd` is disabled during `S10boot`
/// BEFORE `S50uhttpd` runs (eliminates `:80` bind race with `S45ferro-apid`).
pub fn reconcile_r7_uhttpd_http_mode(env: &Env) -> Result<bool, String> {
    if !env.exists("/etc/config/uhttpd") || !env.exists("/etc/init.d/uhttpd") {
        return Ok(false);
    }
    let uh = env
        .load_uci("uhttpd")
        .map_err(|e| format!("R7 load uhttpd failed: {e}"))?;
    let redirect_https = uh.get("main", "redirect_https").unwrap_or("0");
    if redirect_https != "1" && env.service_is_enabled("uhttpd") {
        let disabled = env.service_disable("uhttpd", true);
        return Ok(disabled);
    }
    Ok(false)
}

/// R8 — `ttyd_init_guard_nonfatal`:
/// Patches `/etc/init.d/ttyd` logical-interface guard if present and unpatched, and
/// registers `ucitrack.@ttyd`. NEVER fails or aborts subsequent reconcilers if `ttyd`
/// is missing or modified!
pub fn reconcile_r8_ttyd_init_guard_nonfatal(
    env: &Env,
    warnings: &mut Vec<String>,
) -> bool {
    if !env.is_g100_board() {
        return false;
    }
    let mut changed = false;

    const TARGET_BLOCK: &str = concat!(
        "\t[ \"${interface::1}\" = @ ] && {\n",
        "\t\tinterface=$(\n",
        "\t\t\t. /lib/functions/network.sh\n",
        "\t\t\tnetwork_get_device device \"${interface:1}\"\n",
        "\t\t\techo -n \"$device\"\n",
        "\t\t)\n",
        "\t}\n",
    );
    const PATCHED_BLOCK: &str = concat!(
        "\t[ \"${interface::1}\" = @ ] && {\n",
        "\t\tinterface=$(\n",
        "\t\t\t. /lib/functions/network.sh\n",
        "\t\t\tnetwork_get_device device \"${interface:1}\"\n",
        "\t\t\techo -n \"$device\"\n",
        "\t\t)\n",
        "\t\t[ -n \"$interface\" ] || return 1\n",
        "\t}\n",
    );
    const GUARD_TAIL: &str = concat!(
        "\ncase \"$action\" in\n",
        "\tboot|reload) enabled || exit 1 ;;\n",
        "esac\n",
        "case \"$action\" in\n",
        "\tboot|start|restart|reload|trace) /usr/libexec/zwrt-ttyd-reload check || exit 1 ;;\n",
        "esac\n",
    );
    const GUARD_CHECK_LINE: &str =
        "\tboot|start|restart|reload|trace) /usr/libexec/zwrt-ttyd-reload check || exit 1 ;;";

    let init_path = env.path("/etc/init.d/ttyd");
    let pending_path = env.path("/etc/init.d/ttyd.pending");
    let src_path = if env.is_regular_file("/etc/init.d/ttyd") {
        Some(init_path.clone())
    } else if env.is_regular_file("/etc/init.d/ttyd.pending") {
        Some(pending_path.clone())
    } else {
        None
    };

    if let Some(src) = src_path {
        if let Ok(text) = fs::read_to_string(&src) {
            let norm = text.replace("\r\n", "\n");
            let already_patched =
                norm.contains(PATCHED_BLOCK) && norm.contains(GUARD_CHECK_LINE);
            if already_patched {
                if src == pending_path {
                    if atomic_io::write_atomic_str(&init_path, &norm, 0o755).is_ok() {
                        let _ = fs::remove_file(&pending_path);
                        changed = true;
                    }
                } else if let Ok(meta) = fs::metadata(&init_path) {
                    if (meta.permissions().mode() & 0o111) == 0 {
                        let _ = fs::set_permissions(
                            &init_path,
                            fs::Permissions::from_mode(0o755),
                        );
                        changed = true;
                    }
                }
            } else if norm.matches(TARGET_BLOCK).count() == 1
                && !norm.contains(GUARD_CHECK_LINE)
            {
                let mut patched = norm.replacen(TARGET_BLOCK, PATCHED_BLOCK, 1);
                if !patched.ends_with('\n') {
                    patched.push('\n');
                }
                patched.push_str(GUARD_TAIL);
                if atomic_io::write_atomic_str(&init_path, &patched, 0o755).is_ok() {
                    let _ = fs::remove_file(&pending_path);
                    changed = true;
                } else {
                    let msg = "R8 warning: failed writing guarded /etc/init.d/ttyd (non-fatal)".to_string();
                    eprintln!("ferro-migrate: {msg}");
                    warnings.push(msg);
                }
            } else {
                let msg = "R8 warning: /etc/init.d/ttyd did not match expected guard block (non-fatal skip)".to_string();
                eprintln!("ferro-migrate: {msg}");
                warnings.push(msg);
            }
        }
    }

    // Register ucitrack.@ttyd if ttyd config and reload helper exist
    if env.exists("/etc/config/ttyd") && env.is_executable("/usr/libexec/zwrt-ttyd-reload") {
        if let Ok(mut ut) = env.load_uci_or_empty("ucitrack") {
            if ut.get("@ttyd[0]", "exec") != Some("/usr/libexec/zwrt-ttyd-reload") {
                if ut.resolve_section("@ttyd[0]").is_none() {
                    ut.add_unnamed_section("ttyd");
                }
                ut.set("@ttyd[0]", "exec", "/usr/libexec/zwrt-ttyd-reload");
                if ut.save_if_dirty().unwrap_or(false) {
                    changed = true;
                }
            }
        }
    }

    changed
}

fn has_mode_token(mode: &str, token: &str) -> bool {
    mode.split_whitespace().any(|t| t == token)
}

fn has_speed_mode(mode: &str) -> bool {
    mode.split_whitespace().any(|t| {
        t.strip_prefix("link_")
            .is_some_and(|rest| rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    })
}

fn is_port_led_entry(sysfs: &str, trigger: &str, dev: &str) -> bool {
    if sysfs.ends_with(":wan")
        || sysfs.ends_with(":lan1")
        || sysfs.ends_with(":lan2")
        || sysfs.ends_with(":lan3")
        || sysfs.ends_with(":lan4")
    {
        return true;
    }
    trigger == "netdev" && matches!(dev, "lan1" | "lan2" | "lan3" | "lan4")
}

/// R9 — `leds_reconcile`:
/// Prune stale nonexistent port LEDs (and legacy v1.0.0 `led_wlan` dev=`phy0.0-ap0`),
/// repair invalid PHY netdev mode flags, and add missing `board.json` / live `*:lan1..4` LEDs
/// without clobbering user custom LEDs.
pub fn reconcile_r9_leds(env: &Env) -> Result<bool, String> {
    let sys_path = env.path("/etc/config/system");
    if fs::metadata(&sys_path).map(|m| m.len() == 0).unwrap_or(true) {
        return Ok(false);
    }

    let mut sys = env
        .load_uci("system")
        .map_err(|e| format!("R9 load system failed: {e}"))?;

    // Clean legacy v1.0.0 single-band led_wlan (dev=phy0.0-ap0)
    if sys.get("led_wlan", "sysfs") == Some("green:wlan")
        && sys.get("led_wlan", "dev") == Some("phy0.0-ap0")
    {
        sys.delete_section("led_wlan");
    }

    let mut bound_sysfs: HashSet<String> = HashSet::new();
    let mut stale_specs: Vec<String> = Vec::new();
    let mut mode_fixes: Vec<(String, &'static str)> = Vec::new();

    for (idx, sec) in sys.sections_of_type("led").iter().enumerate() {
        let Some(sysfs) = sec.get("sysfs").filter(|s| !s.is_empty()) else {
            continue;
        };
        let trigger = sec.get("trigger").unwrap_or("");
        let dev = sec.get("dev").unwrap_or("");
        let mode = sec.get("mode").unwrap_or("");
        let spec = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("@led[{idx}]"));

        let led_dir = env.path(&format!("/sys/class/leds/{sysfs}"));
        if fs::symlink_metadata(&led_dir).is_err() {
            if is_port_led_entry(sysfs, trigger, dev) {
                stale_specs.push(spec);
            }
            continue;
        }

        bound_sysfs.insert(sysfs.to_string());

        if trigger == "netdev" {
            let is_phy = fs::symlink_metadata(led_dir.join("device/phy_id")).is_ok();
            if is_phy {
                if has_mode_token(mode, "link") {
                    mode_fixes.push((spec, "link_10 link_100 link_1000 link_2500 tx rx"));
                }
            } else if has_mode_token(mode, "link") && has_speed_mode(mode) {
                mode_fixes.push((spec, "link tx rx"));
            }
        }
    }

    for (spec, new_mode) in mode_fixes {
        sys.set(&spec, "mode", new_mode);
    }
    // Delete stale sections in reverse order so unnamed `@led[idx]` indices remain valid
    for spec in stale_specs.into_iter().rev() {
        sys.delete_section(&spec);
    }

    let add_netdev_led =
        |sys: &mut ferro_common::uci::UciPackage,
         bound: &mut HashSet<String>,
         key: &str,
         name: &str,
         sysfs: &str,
         dev: &str,
         mode: &str| {
            if sysfs.is_empty() || bound.contains(sysfs) {
                return;
            }
            if fs::symlink_metadata(env.path(&format!("/sys/class/leds/{sysfs}"))).is_err() {
                return;
            }
            let sec_name = format!("led_{key}");
            let target_spec = if sys.resolve_section(&sec_name).is_some() {
                let idx = sys.add_unnamed_section("led");
                format!("@led[{idx}]")
            } else {
                sys.ensure_named_section("led", &sec_name);
                sec_name
            };
            sys.set(&target_spec, "name", name);
            sys.set(&target_spec, "sysfs", sysfs);
            sys.set(&target_spec, "trigger", "netdev");
            sys.set(&target_spec, "dev", dev);
            sys.set(&target_spec, "mode", mode);
            bound.insert(sysfs.to_string());
        };

    // 1. Reconcile authoritative netdev LEDs from /etc/board.json
    if let Some(bj) = env.read_board_json() {
        if let Some(leds) = bj.get_obj("led") {
            for (key, obj) in leds {
                if !matches!(obj, JsonValue::Object(_)) {
                    continue;
                }
                if obj.get_str("type") != Some("netdev") {
                    continue;
                }
                let sysfs = obj.get_str("sysfs").unwrap_or("");
                let device = obj.get_str("device").unwrap_or("");
                let name = obj
                    .get_str("name")
                    .filter(|s| !s.is_empty())
                    .unwrap_or(key.as_str());
                let mode = obj
                    .get_str("mode")
                    .filter(|s| !s.is_empty())
                    .unwrap_or("link tx rx");
                add_netdev_led(&mut sys, &mut bound_sysfs, key, name, sysfs, device, mode);
            }
        }
    }

    // 2. Discover live *:lan1..4 LEDs probed after preinit
    let leds_dir = env.path("/sys/class/leds");
    if let Ok(entries) = fs::read_dir(&leds_dir) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .collect();
        names.sort();
        for idx in 1..=4 {
            let port = format!("lan{idx}");
            let suffix = format!(":{port}");
            if let Some(led_sysfs) = names.iter().find(|n| n.ends_with(&suffix)) {
                let is_phy = fs::symlink_metadata(leds_dir.join(led_sysfs).join("device/phy_id"))
                    .is_ok();
                let mode = if is_phy {
                    "link_10 link_100 link_1000 link_2500 tx rx"
                } else {
                    "link tx rx"
                };
                add_netdev_led(
                    &mut sys,
                    &mut bound_sysfs,
                    &port,
                    &format!("LAN{idx}"),
                    led_sysfs,
                    &port,
                    mode,
                );
            }
        }
    }

    sys.save_if_dirty()
        .map_err(|e| format!("R9 commit system failed: {e}"))
}

/// R10 — `lowlat_boot_kick`:
/// Start `g100s-lowlat` ONLY if live and explicitly enabled (respects user-disabled state!).
pub fn reconcile_r10_lowlat_boot_kick(env: &Env) {
    if !env.is_g100_board() || !env.is_live {
        return;
    }
    if env.is_executable("/etc/init.d/g100s-lowlat") && env.service_is_enabled("g100s-lowlat") {
        let _ = run_quiet("/etc/init.d/g100s-lowlat", &["start"]);
    }
}

/// R11 — `v602_daemon_and_sysctl_hygiene`:
/// Idempotently converges existing `v6.0.1` devices upgrading to `v6.0.2`:
/// - `ubihealthd.@ubihealthd[0].interval='86400'` (eliminates 90.4/s idle SPI interrupts);
/// - `dhcp.odhcpd.loglevel='3'` (silences 13 normal `LOG_WARNING` RFC9096 PIO notices);
/// - Managed `/etc/sysctl.d/96-g100-conntrack.conf` aligned to `nf_conntrack_max=16384`
///   (preserving any user-customized file without FerroOS managed header);
/// - Disables/stops `swanctl` when `ferro-ipsec` is disabled (reclaims `2.46 MiB` RAM).
pub fn reconcile_r11_v602_daemon_and_sysctl_hygiene(env: &Env) -> Result<bool, String> {
    let mut changed = false;

    // 1. ubihealthd interval -> 86400s when unset or stock default ('120')
    if env.exists("/etc/config/ubihealthd") {
        let mut ubi = env
            .load_uci("ubihealthd")
            .map_err(|e| format!("R11 load ubihealthd failed: {e}"))?;
        if ubi.resolve_section("@ubihealthd[0]").is_some() {
            let cur = ubi.get("@ubihealthd[0]", "interval").unwrap_or("").trim();
            if cur.is_empty() || cur == "120" {
                ubi.set("@ubihealthd[0]", "interval", "86400");
                if ubi
                    .save_if_dirty()
                    .map_err(|e| format!("R11 commit ubihealthd failed: {e}"))?
                {
                    changed = true;
                }
            }
        }
    }

    // 2. odhcpd loglevel -> '3' (LOG_ERR) when still at stock '4' (LOG_WARNING)
    if env.exists("/etc/config/dhcp") {
        let mut dhcp = env
            .load_uci("dhcp")
            .map_err(|e| format!("R11 load dhcp failed: {e}"))?;
        let spec = if dhcp.resolve_section("odhcpd").is_some() {
            Some("odhcpd")
        } else if dhcp.resolve_section("@odhcpd[0]").is_some() {
            Some("@odhcpd[0]")
        } else {
            None
        };
        if let Some(s) = spec {
            if dhcp.get(s, "loglevel") == Some("4") {
                dhcp.set(s, "loglevel", "3");
                if dhcp
                    .save_if_dirty()
                    .map_err(|e| format!("R11 commit dhcp failed: {e}"))?
                {
                    changed = true;
                }
            }
        }
    }

    // 3. Managed 96-g100-conntrack.conf -> nf_conntrack_max=16384 (never touches user overrides)
    if env.path("/etc/sysctl.d").is_dir() {
        let ct_path = env.path("/etc/sysctl.d/96-g100-conntrack.conf");
        let is_symlink = fs::symlink_metadata(&ct_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_symlink {
            let should_write = match fs::read_to_string(&ct_path) {
                Err(_) => false,
                Ok(text) => text.lines().any(|l| {
                    l == "# Generated by FerroOS from non-CMA RAM"
                        || l.starts_with("# Managed by FerroOS 4.0.2 mem-slim")
                        || l.starts_with("# Managed by FerroOS ferro-migrate")
                }),
            };
            if should_write {
                let desired = "# Managed by FerroOS ferro-migrate (unified with 95-g100s-opt.conf)\n\
                               net.netfilter.nf_conntrack_buckets=8192\n\
                               net.netfilter.nf_conntrack_max=16384\n";
                if fs::read_to_string(&ct_path).ok().as_deref() != Some(desired) {
                    atomic_io::write_atomic_str(&ct_path, desired, 0o644)
                        .map_err(|e| format!("R11 write 96-g100-conntrack.conf failed: {e}"))?;
                    changed = true;
                    if env.is_live {
                        let _ = fs::write("/proc/sys/net/netfilter/nf_conntrack_max", "16384\n");
                    }
                }
            }
        }
    }

    // 4. Stop/disable swanctl when ferro-ipsec is disabled
    let ipsec_en = env.exists("/etc/ipsec-gw/enabled")
        || env
            .load_uci("ipsec_gw")
            .ok()
            .and_then(|i| i.get("main", "enabled").map(str::to_string))
            .as_deref()
            == Some("1");
    if !ipsec_en && env.service_is_enabled("swanctl") {
        if env.service_disable("swanctl", true) {
            changed = true;
        }
    }

    // 5. Smoothly upgrade unmodified legacy IPsec MTU/MSS defaults (1360/1260 or 1400/1340 -> 1408/1348)
    //    for native IPv6 ESP zero-fragmentation throughput while preserving custom user overrides.
    if env.exists("/etc/config/ipsec_gw") {
        let mut gw = env
            .load_uci("ipsec_gw")
            .map_err(|e| format!("R11 load ipsec_gw failed: {e}"))?;
        let spec = if gw.resolve_section("main").is_some() {
            Some("main")
        } else if gw.resolve_section("@ipsec_gw[0]").is_some() {
            Some("@ipsec_gw[0]")
        } else {
            None
        };
        if let Some(s) = spec {
            let cur_pair = (gw.get(s, "mtu").map(str::trim), gw.get(s, "mss").map(str::trim));
            if matches!(
                cur_pair,
                (Some("1360"), Some("1260")) | (Some("1400"), Some("1340"))
            ) {
                gw.set(s, "mtu", "1408");
                gw.set(s, "mss", "1348");
                gw.set_file_mode(0o600);
                if gw
                    .save_if_dirty()
                    .map_err(|e| format!("R11 commit ipsec_gw failed: {e}"))?
                {
                    changed = true;
                }
            }
        }
    }

    Ok(changed)
}

#[cfg(test)]
mod r5_ipsec_unshadow_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn write_exec(root: &PathBuf, rel: &str, body: &str) {
        let p = root.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn r5_unshadows_legacy_ipsec_shell_scripts_to_rust_wrappers() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-migrate-r5-ipsec-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc")).unwrap();

        // New v6.0 2-line Rust wrappers in /rom
        let rom_ctl = "#!/bin/sh\nexec /usr/sbin/ferro-ipsec \"$@\"\n";
        let rom_upd = "#!/bin/sh\nexec /usr/sbin/ferro-ipsec update \"$@\"\n";
        write_exec(&root, "/rom/usr/sbin/ipsec-gw-ctl", rom_ctl);
        write_exec(&root, "/rom/usr/sbin/ipsec-gw-update", rom_upd);

        // Legacy v5.0.x 701L/145L shell scripts shadowing /overlay
        let legacy_ctl = "#!/bin/sh\nCFG_DNS_MODE=\"compact\"\n# legacy 701L script\n";
        let legacy_upd = "#!/bin/sh\nCOMPACT_LIST=/usr/share/ferro-ipsec-gw/cn-domains-compact.list\n";
        write_exec(&root, "/usr/sbin/ipsec-gw-ctl", legacy_ctl);
        write_exec(&root, "/usr/sbin/ipsec-gw-update", legacy_upd);

        fs::write(
            root.join("etc/sysupgrade.conf"),
            "/usr/sbin/ipsec-gw-ctl\n/usr/sbin/ipsec-gw-update\n/etc/custom-keep\n",
        )
        .unwrap();

        let env = Env::new(&root);
        let changed = reconcile_r5_unshadow_rc_local_and_keep(&env).unwrap();
        assert!(changed);

        assert_eq!(
            fs::read_to_string(root.join("usr/sbin/ipsec-gw-ctl")).unwrap(),
            rom_ctl
        );
        assert_eq!(
            fs::read_to_string(root.join("usr/sbin/ipsec-gw-update")).unwrap(),
            rom_upd
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/ipsec-gw/ipsec-gw-ctl.legacy.bak")).unwrap(),
            legacy_ctl
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/ipsec-gw/ipsec-gw-update.legacy.bak")).unwrap(),
            legacy_upd
        );
        let sysup = fs::read_to_string(root.join("etc/sysupgrade.conf")).unwrap();
        assert!(!sysup.contains("/usr/sbin/ipsec-gw-ctl"));
        assert!(!sysup.contains("/usr/sbin/ipsec-gw-update"));
        assert!(sysup.contains("/etc/custom-keep"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn v602_r5_r6_r11_clean_legacy_ipsec_cron_ubihealthd_odhcpd_and_conntrack_idempotently() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-migrate-v602-hygiene-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("etc/crontabs")).unwrap();
        fs::create_dir_all(root.join("etc/sysctl.d")).unwrap();

        write_exec(&root, "/overlay/upper/usr/sbin/ipsec-gw-dns-check", "#!/bin/sh\n");
        write_exec(&root, "/usr/sbin/ipsec-gw-bootstrap", "#!/bin/sh\n");
        fs::write(
            root.join("etc/sysupgrade.conf"),
            "/usr/sbin/ipsec-gw-dns-check\n/usr/sbin/ipsec-gw-bootstrap\n/etc/ferro\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/crontabs/root"),
            "00 4 * * * /usr/libexec/timeset/handler reboot\n\
             5 4 * * * /usr/sbin/ipsec-gw-dns-check >/dev/null 2>&1\n\
             25 * * * * [ \"$(uci -q get zte_ota.main.enabled 2>/dev/null)\" = \"1\" ] && [ -x /usr/sbin/zte-ota ] && /usr/sbin/zte-ota check --background >/dev/null 2>&1\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/ubihealthd"),
            "config ubihealthd\n\toption interval '120'\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/dhcp"),
            "config odhcpd 'odhcpd'\n\toption loglevel '4'\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/sysctl.d/96-g100-conntrack.conf"),
            "# Managed by FerroOS ferro-migrate (unified with 95-g100s-opt.conf)\n\
             net.netfilter.nf_conntrack_buckets=16384\n\
             net.netfilter.nf_conntrack_max=32768\n",
        )
        .unwrap();

        let env = Env::new(&root);
        assert!(reconcile_r5_unshadow_rc_local_and_keep(&env).unwrap());
        assert!(reconcile_r6_ota_crontab_ensure(&env).unwrap());
        assert!(reconcile_r11_v602_daemon_and_sysctl_hygiene(&env).unwrap());

        assert!(!root.join("overlay/upper/usr/sbin/ipsec-gw-dns-check").exists());
        assert!(!root.join("usr/sbin/ipsec-gw-bootstrap").exists());
        let sysup = fs::read_to_string(root.join("etc/sysupgrade.conf")).unwrap();
        assert!(!sysup.contains("ipsec-gw-dns-check") && !sysup.contains("ipsec-gw-bootstrap"));

        let cron = fs::read_to_string(root.join("etc/crontabs/root")).unwrap();
        assert!(!cron.contains("timeset/handler") && !cron.contains("ipsec-gw-dns-check"));
        assert!(cron.contains("25 */6 * * *"), "OTA schedule must upgrade to */6: {cron}");

        assert_eq!(
            env.load_uci("ubihealthd").unwrap().get("@ubihealthd[0]", "interval"),
            Some("86400")
        );
        assert_eq!(
            env.load_uci("dhcp").unwrap().get("odhcpd", "loglevel"),
            Some("3")
        );
        assert!(fs::read_to_string(root.join("etc/sysctl.d/96-g100-conntrack.conf"))
            .unwrap()
            .contains("nf_conntrack_max=16384"));

        // Pass 2 must be 100% idempotent (zero mutations)
        assert!(!reconcile_r5_unshadow_rc_local_and_keep(&env).unwrap());
        assert!(!reconcile_r6_ota_crontab_ensure(&env).unwrap());
        assert!(!reconcile_r11_v602_daemon_and_sysctl_hygiene(&env).unwrap());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r11_upgrades_legacy_ipsec_mtu_mss_defaults_and_preserves_custom_values() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-migrate-r11-ipsec-mtu-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();

        // 1. Legacy unmodified defaults (1360/1260 and 1400/1340) upgrade cleanly to 1408/1348 with 0600 mode
        let gw_path = root.join("etc/config/ipsec_gw");
        for (old_mtu, old_mss) in [("1360", "1260"), ("1400", "1340")] {
            fs::write(
                &gw_path,
                format!(
                    "config ipsec_gw 'main'\n\toption enabled '1'\n\toption mtu '{old_mtu}'\n\toption mss '{old_mss}'\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&gw_path, fs::Permissions::from_mode(0o600)).unwrap();

            let env = Env::new(&root);
            assert!(reconcile_r11_v602_daemon_and_sysctl_hygiene(&env).unwrap());
            let gw = env.load_uci("ipsec_gw").unwrap();
            assert_eq!(gw.get("main", "mtu"), Some("1408"));
            assert_eq!(gw.get("main", "mss"), Some("1348"));
            assert_eq!(
                fs::metadata(&gw_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Pass 2 is strictly idempotent
            assert!(!reconcile_r11_v602_daemon_and_sysctl_hygiene(&env).unwrap());
        }

        // 2. Custom user overrides (e.g. 1360/1240 or 1320/1260) are never clobbered
        let env = Env::new(&root);
        fs::write(
            &gw_path,
            "config ipsec_gw 'main'\n\toption enabled '1'\n\toption mtu '1360'\n\toption mss '1240'\n",
        )
        .unwrap();
        assert!(!reconcile_r11_v602_daemon_and_sysctl_hygiene(&env).unwrap());
        let gw_custom = env.load_uci("ipsec_gw").unwrap();
        assert_eq!(gw_custom.get("main", "mtu"), Some("1360"));
        assert_eq!(gw_custom.get("main", "mss"), Some("1240"));

        let _ = fs::remove_dir_all(&root);
    }
}
