// SPDX-License-Identifier: GPL-2.0-only
//! End-to-end fixture tests (with `ZTE_SYSROOT` & `ZTE_UCI_USE_CLI`) for `zte-npu-status`,
//! `zte-mru`, `zte-wifi7`, plus a latency benchmark of `zte-npu-status` on a full fixture tree.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use zte_sqm_helpers::common::{create_temp_dir, sha256_hex};
use zte_sqm_helpers::main_zte_mru;
use zte_sqm_helpers::main_zte_npu_status;
use zte_sqm_helpers::npu_status::render_status_json;
use zte_sqm_helpers::npu_status::runtime::collect_status;
use zte_sqm_helpers::uci_compat::UciDoc;
use zte_sqm_helpers::wifi7::parsers::{allocate_addresses_from_seed, OWNER};
use zte_sqm_helpers::wifi7::{run_with_mode, ApplyMode};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    root: PathBuf,
    old_sysroot: Option<String>,
    old_uci_cli: Option<String>,
    old_path: Option<String>,
    old_poll_ms: Option<String>,
}

impl Fixture {
    fn new(prefix: &str, use_uci_cli: bool) -> Self {
        let base = env::temp_dir();
        let root = create_temp_dir(&base, prefix).expect("temp dir");
        let old_sysroot = env::var("ZTE_SYSROOT").ok();
        let old_uci_cli = env::var("ZTE_UCI_USE_CLI").ok();
        let old_path = env::var("PATH").ok();
        let old_poll_ms = env::var("ZTE_WIFI7_POLL_MS").ok();

        env::set_var("ZTE_SYSROOT", &root);
        if use_uci_cli {
            env::set_var("ZTE_UCI_USE_CLI", "1");
        } else {
            env::remove_var("ZTE_UCI_USE_CLI");
        }
        let new_path = match &old_path {
            Some(p) => format!("{}:{p}", root.display()),
            None => format!("{}:/usr/bin:/bin", root.display()),
        };
        env::set_var("PATH", new_path);
        env::set_var("ZTE_WIFI7_POLL_MS", "0");

        Self {
            root,
            old_sysroot,
            old_uci_cli,
            old_path,
            old_poll_ms,
        }
    }

    fn write(&self, rel: &str, content: &str, exec: bool) {
        let path = self.root.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, content).unwrap();
        if exec {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        match &self.old_sysroot {
            Some(v) => env::set_var("ZTE_SYSROOT", v),
            None => env::remove_var("ZTE_SYSROOT"),
        }
        match &self.old_uci_cli {
            Some(v) => env::set_var("ZTE_UCI_USE_CLI", v),
            None => env::remove_var("ZTE_UCI_USE_CLI"),
        }
        match &self.old_path {
            Some(v) => env::set_var("PATH", v),
            None => env::remove_var("PATH"),
        }
        match &self.old_poll_ms {
            Some(v) => env::set_var("ZTE_WIFI7_POLL_MS", v),
            None => env::remove_var("ZTE_WIFI7_POLL_MS"),
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn populate_full_npu_fixture(fx: &Fixture) {
    fx.write(
        "etc/config/firewall",
        "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\toption fullcone '2'\n",
        false,
    );
    fx.write(
        "etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        false,
    );
    fx.write("etc/sysctl.d/95-g100s-opt.conf", "# opt\nnet.ipv4.tcp_congestion_control=bbr\n", false);
    fx.write("proc/sys/net/ipv4/tcp_congestion_control", "bbr\n", false);
    fx.write("proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic bbr\n", false);

    let eth = "sys/devices/platform/soc/19000000.ethernet/";
    fx.write(&format!("{eth}offload_info"), "api=2 ready=1 ikey_depth=512 stat_depth=256 age_depth=128 ddr_bytes=16777216\n", false);
    fx.write(&format!("{eth}npu_qos"), "enabled=1 seddr_mb=32 plcr_buckets=2028\n", false);
    fx.write(&format!("{eth}npu_esp_rss"), "active=1 ipv6=1\n", false);
    fx.write(&format!("{eth}wan_ports"), "pon\nlan1\n", false);

    let mut flows = String::with_capacity(32 * 1024);
    for i in 0..256u32 {
        let dir = if i % 2 == 0 { "up" } else { "down" };
        flows.push_str(&format!(
            "{i:032x} {dir} full wanid 1 pppoe 1 tun4in6 0 snat 1 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 zcam 0/0/{i}\n"
        ));
    }
    flows.push_str("host_sync pending 2 error -5 zcam_used 142\n");
    flows.push_str("host 02:00:00:00:00:aa port 1 zcam 0/0/3 flows 3\n");
    fx.write("sys/kernel/debug/zx279133-flows-19000000.ethernet", &flows, false);
    fx.write("sys/kernel/debug/zx279133-l2br", "ppu_armed=1 entries=64\n", false);

    let mut ct = String::with_capacity(24 * 1024);
    for i in 0..500u32 {
        match i % 4 {
            0 => ct.push_str("ipv4 2 tcp 6 [OFFLOAD] [HW_OFFLOAD]\n"),
            1 => ct.push_str("ipv4 2 tcp 6 [OFFLOAD]\n"),
            2 => ct.push_str("ipv4 2 udp 17 [HW_OFFLOAD]\n"),
            _ => ct.push_str("ipv4 2 tcp 6 ESTABLISHED\n"),
        }
    }
    fx.write("proc/net/nf_conntrack", &ct, false);

    let pol = "sys/devices/system/cpu/cpufreq/policy0/";
    fx.write(&format!("{pol}scaling_cur_freq"), "1000000\n", false);
    fx.write(&format!("{pol}scaling_min_freq"), "688128\n", false);
    fx.write(&format!("{pol}scaling_max_freq"), "1200000\n", false);
    fx.write(&format!("{pol}scaling_governor"), "schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_governors"), "performance schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_frequencies"), "500000 688128 1000000 1100000 1200000 1300000\n", false);

    fx.write("sys/class/hwmon/hwmon0/name", "zx279133_pvt\n", false);
    fx.write("sys/class/hwmon/hwmon0/temp1_input", "49350\n", false);
    fx.write("sys/class/hwmon/hwmon1/name", "mt7996_phy0.0\n", false);
    fx.write("sys/class/hwmon/hwmon1/temp1_input", "41240\n", false);
    fx.write("sys/class/hwmon/hwmon2/name", "mt7996_phy0.1\n", false);
    fx.write("sys/class/hwmon/hwmon2/temp1_input", "45960\n", false);

    fx.write("proc/meminfo", "MemTotal:       496000 kB\nMemAvailable:   310000 kB\n", false);
    fx.write("proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t100000\t1200\t100\n", false);
    fx.write("proc/loadavg", "0.18 0.12 0.08 1/92 420\n", false);
    fx.write("proc/uptime", "5960.42 11000.00\n", false);

    fx.write("sys/kernel/debug/zx279133_wifi", "soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=7)\nprivate_fixture\n", false);
    fx.write("sys/kernel/debug/zx279133_woe", "woe0: en=1 batches=27\nwoe1: en=1 batches=4\n", false);
    fx.write("sys/module/mt7996e/parameters/zte_qidx", "woe0: tx_calls=48 hw_free=51\nwoe1: tx_calls=12 hw_free=19\n", false);

    fx.write("sys/bus/spi/devices/spi7.2/of_node/compatible", "vendor,other\0zte,zx279201\0", false);
    fx.write(
        "sys/bus/spi/devices/spi7.2/ethernet_links",
        "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n\
         innerport_xmac0_link=1 rj45_xmac3_link=1 rj45_link=1 rj45_speed_mbps=2500 rj45_duplex=full\n",
        false,
    );

    for dev in ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"] {
        let p = format!("sys/class/net/{dev}/");
        fx.write(&format!("{p}carrier"), "1\n", false);
        fx.write(&format!("{p}speed"), "1000\n", false);
        fx.write(&format!("{p}duplex"), "full\n", false);
        fx.write(&format!("{p}operstate"), "up\n", false);
        fx.write(&format!("{p}statistics/rx_bytes"), "123456\n", false);
        fx.write(&format!("{p}statistics/tx_bytes"), "654321\n", false);
    }
}

#[test]
fn test_npu_status_full_json_schema_and_benchmark() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-bench-", false);
    populate_full_npu_fixture(&fx);
    // Avoid calling host `iw`/`nft` if present in VM PATH by restricting PATH to empty temp bin.
    let empty_bin = fx.path("empty_bin");
    fs::create_dir_all(&empty_bin).unwrap();
    env::set_var("PATH", &empty_bin);

    let st = collect_status();
    let json = render_status_json(&st);

    // Zero private leak
    assert!(!json.contains("private_fixture"));
    assert!(!json.contains("02:00:00:00:00:aa"));

    // Verify key schema markers & values
    for needle in [
        r#""wifi":{"mode":"woe-hw-d16","woe_enabled":true,"stas":7,"zcam":7,"bands":["#,
        r#""en":true,"batches":27,"hw_free":51"#,
        r#""flow_offloading":true,"flow_offloading_hw":true,"fullcone":2"#,
        r#""ready":true,"api":2,"ikey_depth":512,"stat_depth":256,"age_depth":128,"ddr_mb":16"#,
        r#""zcam_used":142,"hw_flows":256,"pending":2,"error":-5"#,
        r#""conntrack_total":500,"conntrack_offload":375,"conntrack_hw":250"#,
        r#""wan_ports":"pon lan1","qos_enabled":true,"seddr_mb":32,"plcr_buckets":2028"#,
        r#""esp_rss":true,"esp_ipv6":true,"l2br_armed":true"#,
        r#""tcp_cc":"bbr","tcp_available":"reno cubic bbr""#,
        r#""zx279201_ready":true,"zx279201_10g_link":true,"zx279201_phy_link":true,"zx279201_2500basex_link":true,"zx279201_speed_mbps":2500,"zx279201_duplex":"full""#,
        r#""cpu_configurable":true,"cpu_saved_gov":"schedutil","cpu_saved_min":"688128","cpu_saved_max":"1200000""#,
        r#""temp_cpu_c":49.4,"temp_wifi24_c":41.2,"temp_wifi5_c":46.0"#,
        r#""mem_total_kb":496000,"mem_used_kb":186000,"mem_avail_kb":310000,"zram_total_kb":100000,"zram_used_kb":1200"#,
        r#""load1":"0.18","uptime_sec":5960"#,
        r#""name":"lan1","role":"2.5G 高速电口","cap":"2.5G","up":true,"speed":2500"#,
    ] {
        assert!(json.contains(needle), "missing {needle} in:\n{json}");
    }

    // Benchmark 50 polls on the full fixture tree; target < 5 ms/poll.
    let iters = 50usize;
    let mut samples_us = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let snap = collect_status();
        let out = render_status_json(&snap);
        assert!(out.len() > 500);
        samples_us.push(t0.elapsed().as_micros());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[iters / 2];
    let min_us = samples_us[0];
    let max_us = samples_us[iters - 1];
    eprintln!(
        "[bench] zte-npu-status full fixture (256 flows + 500 ct + hwmon + SPI + 6 ports, n={iters}): min={min_us}us median={median_us}us max={max_us}us ({:.3} ms)",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 5_000,
        "median latency {}us exceeded 5ms target!",
        median_us
    );
}

#[test]
fn test_npu_status_actions_and_cli_mode() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-act-", true);
    let uci_dir = fx.path("uci_kv");
    fs::create_dir_all(&uci_dir).unwrap();
    let uci_script = format!(
        "#!/bin/sh\n[ \"$1\" != -q ] || shift\ncase \"$1\" in\n\
         changes) [ ! -e \"{d}/dirty\" ] || echo pending ;;\n\
         get) case \"$2\" in\n\
           cpufreq.global) exit 1 ;;\n\
           \"cpufreq.@cpufreq[0]\"|\"firewall.@defaults[0]\") echo section ;;\n\
           *) cat \"{d}/$2\" 2>/dev/null ;;\n\
         esac ;;\n\
         set) echo \"${{2#*=}}\" > \"{d}/${{2%%=*}}\" ;;\n\
         commit|delete) exit 0 ;;\n\
         *) exit 1 ;;\nesac\n",
        d = uci_dir.display()
    );
    fx.write("uci", &uci_script, true);
    fx.write("etc/init.d/firewall", "#!/bin/sh\nexit 7\n", true);
    fx.write("nft", "#!/bin/sh\nexit 1\n", true);

    let pol = "sys/devices/system/cpu/cpufreq/policy0/";
    fx.write(&format!("{pol}scaling_available_governors"), "performance schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_frequencies"), "500000 688128 1000000 1100000 1200000 1300000\n", false);
    fx.write(&format!("{pol}scaling_governor"), "schedutil\n", false);
    fx.write(&format!("{pol}scaling_min_freq"), "500000\n", false);
    fx.write(&format!("{pol}scaling_max_freq"), "1000000\n", false);

    // Firewall reload exit code 7 propagates verbatim.
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "0"])), 7);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-fullcone", "0"])), 7);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "9"])), 0);

    // Invalid frequencies rejected (1300000 > 1200000 cap, 800000 unsupported, min > max).
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance", "1300000"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "688128", "1000000"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "-", "-"])), 0);

    // Valid cpufreq transitions: raise both bounds, lower both bounds, min-only update.
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance", "500000"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "schedutil", "1200000", "688128"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "500000", "500000"])), 0);

    // Dirty UCI blocks writes.
    fs::write(uci_dir.join("dirty"), "").unwrap();
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "1"])), 0);
    fs::remove_file(uci_dir.join("dirty")).unwrap();

    // TCP CC persistence via /proc/sys
    fx.write("proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n", false);
    fx.write("proc/sys/net/ipv4/tcp_congestion_control", "cubic\n", false);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "reno"])), 0);
    fx.write("etc/sysctl.d/95-g100s-opt.conf", "# unrelated\n", false);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "bbr"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "reno"])), 0);
    let cfg = fs::read_to_string(fx.path("etc/sysctl.d/95-g100s-opt.conf")).unwrap();
    assert!(cfg.contains("# unrelated") && cfg.contains("net.ipv4.tcp_congestion_control=reno"));
}

#[test]
fn test_mru_end_to_end_transitions() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-mru-e2e-", false);
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "2\n", false);
    fx.write(
        "etc/modules.d/mt7996e",
        "# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n",
        false,
    );

    assert_eq!(main_zte_mru(&svec(&["zte-mru", "status"])), 0);
    for req in ["1", "0", "0", "1"] {
        assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", req])), 0);
        let conf = fs::read_to_string(fx.path("etc/modules.d/mt7996e")).unwrap();
        assert_eq!(
            conf,
            format!("# retain\nmt7996e zte_mru={req} zte_woe_en=1 zte_woe_poll_ms=10 # keep\n")
        );
        let node = fs::read_to_string(fx.path("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru")).unwrap();
        assert_eq!(node.trim(), req);
    }

    // Invalid inputs rejected.
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "-1"])), 1);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1", "0"])), 1);
    assert_eq!(main_zte_mru(&svec(&["zte-mru"])), 1);

    // No active EHT BSS (3) blocks set.
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "3\n", false);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1"])), 1);

    // Duplicate zte_mru option in config blocks set.
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "2\n", false);
    fx.write("etc/modules.d/mt7996e", "mt7996e zte_mru=1 zte_mru=0\n", false);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1"])), 1);
    assert_eq!(
        fs::read_to_string(fx.path("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru")).unwrap(),
        "2\n"
    );
}

fn setup_wifi7_fixture(fx: &Fixture) -> (String, String, [String; 3]) {
    let seed = "02:00:00:00:00:4d".to_string();
    let digest = sha256_hex(format!("{OWNER}:{seed}").as_bytes());
    let prefix = format!(
        "02:{}:{}:{}:{}",
        &digest[0..2], &digest[2..4], &digest[4..6], &digest[6..8]
    );
    let cand = |v: u8| format!("{prefix}:{v:02x}");

    let base_cfg = format!(
        "# Original user AP configuration\n\
config wifi-device 'lowradio'\n\
 option type 'mac80211'\n\
 option path 'test/phy'\n\
 option band '2g'\n\
 option radio '0'\n\
 option htmode 'EHT20'\n\n\
config wifi-device 'highradio'\n\
 option type 'mac80211'\n\
 option path 'test/phy'\n\
 option band '5g'\n\
 option radio '1'\n\
 option htmode 'EHT80'\n\n\
config wifi-iface\n\
 option mode 'ap'\n\
 option device 'lowradio'\n\
 option macaddr '{}'\n\
 option network 'lan'\n\
 option encryption 'sae-mixed'\n\
 option ssid 'Home'\\''s \"test\"'\n\
 option key 'fixture'\\''$home\\test!#&'\n\
 option ieee80211r '0'\n\
 option ieee80211w '1'\n\
 option ieee80211k '1'\n\
 option ocv '0'\n\
 option disabled '0'\n\
 option bss_transition '1'\n\n\
config wifi-iface\n\
 option mode 'ap'\n\
 option device 'highradio'\n\
 option macaddr '{seed}'\n\
 option network 'lan'\n\
 option encryption 'sae-mixed'\n\
 option ssid 'Home'\\''s \"test\"'\n\
 option key 'fixture'\\''$home\\test!#&'\n\
 option ieee80211r '0'\n\
 option ieee80211w '1'\n\
 option ieee80211k '1'\n\
 option ocv '0'\n\
 option disabled '0'\n\
 option bss_transition '1'\n",
        cand(0)
    );

    fx.write("etc/config/wireless", &base_cfg, false);
    fx.write("sys/class/net/ethernet/address", &format!("{}\n", cand(1).to_uppercase()), false);
    fx.write("sys/class/ieee80211/phy0/addresses", &format!("{}\n", cand(2)), false);

    let root_s = fx.root.display().to_string();
    let iw_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
if [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then\n\
    [ ! -e \"$R/live\" ] || [ -e \"$R/legacy\" ] || exit 0\n\
    echo 'phy#0\n Interface phy0-ap0\n  type AP\n  channel 1 (2412 MHz), width: 20 MHz\n Interface phy0-ap1\n  type AP\n  channel 149 (5745 MHz), width: 80 MHz'\n\
    exit 0\n\
fi\n\
[ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\n\
echo 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID  0 link addr omitted\n    channel 1 (2412 MHz), width: 20 MHz'\n\
[ -e \"$R/partial\" ] || echo '  - link ID  1 link addr omitted\n    channel 149 (5745 MHz), width: 80 MHz'\n\
exit 0\n"
    );
    let wifi_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
[ \"$*\" = reload ] || exit 2\n\
echo reload >> \"$R/calls\"\n\
if [ -e \"$R/fail\" ]; then rm \"$R/fail\"; exit 1; fi\n\
if [ -e \"$R/conflict\" ]; then echo '# concurrent edit' >> \"$R/etc/config/wireless\"; exit 1; fi\n\
if grep -q 'zte_wifi7_mlo' \"$R/etc/config/wireless\"; then touch \"$R/live\"; else rm -f \"$R/live\"; fi\n\
exit 0\n"
    );
    let hostapd_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
if [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then\n\
    if [ \"$4\" = 1 ] && [ -f \"$R/dfs\" ]; then echo state=DFS; else echo state=ENABLED; fi\n\
    exit 0\n\
fi\n\
[ \"$1 $3\" = \"-i status\" ] || exit 1\n\
case \"$2\" in\n\
    phy0-ap0) freq=2412; dev=lowradio; defaddr=\"{low}\" ;;\n\
    phy0-ap1) freq=5745; dev=highradio; defaddr=\"{seed}\" ;;\n\
    *) exit 1 ;;\n\
esac\n\
addr=$(awk -v d=\"$dev\" '/^config wifi-iface/{{insec=1; matchd=0; mac=\"\"}} insec && $1==\"option\" && $2==\"device\"{{gsub(/\\047/,\"\",$3); if($3==d) matchd=1}} insec && $1==\"option\" && $2==\"macaddr\"{{gsub(/\\047/,\"\",$3); mac=$3}} matchd && mac!=\"\"{{print mac; exit}}' \"$R/etc/config/wireless\")\n\
[ -n \"$addr\" ] || addr=\"$defaddr\"\n\
state=ENABLED\n\
if [ \"$2\" = phy0-ap0 ] && [ -e \"$R/wrong-ap\" ]; then addr=unrelated; fi\n\
echo \"state=$state\"\necho \"freq=$freq\"\necho \"bss[0]=$2\"\necho \"bssid[0]=$addr\"\n\
printf '%s\\n' 'ssid[0]=Home'\\''s \\\"test\\\"'\n",
        low = cand(0)
    );

    fx.write("iw", &iw_script, true);
    fx.write("wifi", &wifi_script, true);
    fx.write("hostapd_cli", &hostapd_script, true);
    fx.write("ubus", "#!/bin/sh\necho '\"mld_set\": {}'\n", true);
    fx.write("sync", &format!("#!/bin/sh\necho sync >> \"{root_s}/sync.calls\"\n"), true);
    fx.write("sleep", "#!/bin/sh\nexit 0\n", true);

    let mut used = HashSet::new();
    for i in 0..3u8 {
        used.insert(cand(i));
    }
    let expected_macs = allocate_addresses_from_seed(OWNER, &seed, &used).unwrap();
    (base_cfg, seed, expected_macs)
}

fn read_op_field(fx: &Fixture, key: &str) -> String {
    let text = fs::read_to_string(fx.path("var/run/zte-wifi7/op.state")).unwrap_or_default();
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or("")
        .to_string()
}

#[test]
fn test_wifi7_mlo_enable_disable_merge_and_rollback() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-e2e-", false);
    let (base_cfg, _seed, expected_macs) = setup_wifi7_fixture(&fx);
    let cfg_path = fx.path("etc/config/wireless");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    // 1. Enable MLO synchronously
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let result_err = read_op_field(&fx, "op_result");
    assert_eq!(result_err.trim(), "", "enable failed: {result_err}");
    assert_eq!(read_op_field(&fx, "op_phase"), "succeeded");
    assert_eq!(read_op_field(&fx, "op_target"), "enable");

    let enabled_cfg = fs::read_to_string(&cfg_path).unwrap();
    assert_eq!(enabled_cfg.matches("config wifi-iface").count(), 1);
    assert!(!enabled_cfg.contains(concat!("-", "MLO")));
    assert_eq!(fs::read_to_string(backup_dir.join("original")).unwrap(), base_cfg);
    assert!(fx.path("sync.calls").exists());

    // Backup permissions must be 0700 / 0600 (zero group/world bits).
    let bmode = fs::metadata(&backup_dir).unwrap().permissions().mode();
    assert_eq!(bmode & 0o077, 0);
    for entry in fs::read_dir(&backup_dir).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    // Verify synthesized MLO UCI fields & allocated MAC addresses.
    let doc = UciDoc::parse_strict(&enabled_cfg).unwrap();
    let sec = doc.section_by_name("zte_wifi7_mlo").unwrap();
    assert_eq!(sec.get_option("zte_owner"), Some("zte-wifi7-v2"));
    assert_eq!(sec.get_option("encryption"), Some("sae-compat"));
    assert_eq!(sec.get_option("ieee80211w"), Some("0"));
    assert_eq!(sec.get_option("ieee80211r"), Some("0"));
    assert_eq!(sec.get_option("gcmp256"), Some("1"));
    assert_eq!(sec.get_option("sae_ext_key"), Some("1"));
    assert_eq!(sec.get_option("ssid"), Some("Home's \"test\""));
    assert_eq!(sec.get_option("key"), Some("fixture'$home\\test!#&"));
    assert_eq!(sec.get_option("macaddr"), Some(expected_macs[0].as_str()));
    assert_eq!(
        sec.get_str_joined("radio_macaddr").as_deref(),
        Some(format!("{} {}", expected_macs[1], expected_macs[2]).as_str())
    );

    // 2. Disable MLO restores EXACT original bytes and removes backup directory.
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(read_op_field(&fx, "op_result").trim(), "");
    assert_eq!(read_op_field(&fx, "op_phase"), "succeeded");
    assert_eq!(read_op_field(&fx, "op_target"), "disable");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg);
    assert!(!backup_dir.exists());

    // 3. Re-enable, simulate LuCI adding an extra section, then disable preserves custom section!
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let reformatted = fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("\toption", "  option")
        + "\nconfig wifi-iface 'custom'\n option ssid 'unrelated'\n";
    fs::write(&cfg_path, &reformatted).unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(read_op_field(&fx, "op_result").trim(), "");
    let merged = fs::read_to_string(&cfg_path).unwrap();
    let merged_doc = UciDoc::parse_strict(&merged).unwrap();
    assert_eq!(
        merged_doc.section_by_name("custom").unwrap().get_option("ssid"),
        Some("unrelated")
    );
    assert_eq!(merged_doc.sections_by_type("wifi-iface").count(), 3);
    assert!(!backup_dir.exists());

    // 4. Rollback on failed wifi reload during enable restores BASE and cleans backup.
    fs::write(&cfg_path, &base_cfg).unwrap();
    fs::write(fx.path("fail"), "").unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let fail_msg = read_op_field(&fx, "op_result");
    assert!(!fail_msg.trim().is_empty());
    assert_eq!(read_op_field(&fx, "op_phase"), "failed");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg);
    assert!(!backup_dir.exists());

    // 5. Tampered backup still safely splits managed MLD instead of deadlocking disable.
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let orig_aps = fs::read_to_string(backup_dir.join("aps")).unwrap();
    fs::write(backup_dir.join("aps"), format!("{orig_aps}# tamper\n")).unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    let split_msg = read_op_field(&fx, "op_result");
    assert_eq!(split_msg.trim(), "", "tampered backup disable must succeed via split: {split_msg}");
    let split_cfg = fs::read_to_string(&cfg_path).unwrap();
    assert!(!split_cfg.contains("zte_wifi7_mlo"));
    let split_doc = UciDoc::parse_strict(&split_cfg).unwrap();
    assert_eq!(split_doc.sections_by_type("wifi-iface").count(), 2);
    // Clean any quarantined backup dir before step 6.
    for ent in fs::read_dir(fx.path("etc/config")).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with(".zte-wifi7-original") {
            let _ = fs::remove_dir_all(ent.path());
        }
    }

    // 6. P1-06: Wrong AP BSSID during disable with healthy iw & no DFS CAC rolls back to original MLO
    //    and leaves the backup snapshot intact.
    fs::write(&cfg_path, &base_cfg).unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    fs::write(fx.path("wrong-ap"), "").unwrap();
    let calls_before = fs::read_to_string(fx.path("calls")).unwrap().lines().count();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    let calls_after = fs::read_to_string(fx.path("calls")).unwrap().lines().count();
    assert_eq!(calls_after, calls_before + 2);
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo"));
    assert!(backup_dir.exists());
    let timeout_msg = read_op_field(&fx, "op_result");
    assert!(timeout_msg.contains("已恢复原配置"), "{timeout_msg}");
    fs::remove_file(fx.path("wrong-ap")).unwrap();
    fs::remove_dir_all(&backup_dir).unwrap();

    // 7. Concurrent edit during failed enable does NOT overwrite user's concurrent edit.
    fs::write(&cfg_path, &base_cfg).unwrap();
    let _ = fs::remove_file(fx.path("live"));
    fs::write(fx.path("conflict"), "").unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("# concurrent edit"));
    assert!(Path::new(&backup_dir.join("original")).is_file());
}

#[test]
fn test_npu_status_radio_timeout_and_woe_bracketing() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-radio-", false);
    let tx_rel = "sys/kernel/debug/ieee80211/phy3/mt76/woe_tx";
    let tx_abs = fx.path(tx_rel);
    let next_abs = fx.path("next_woe");

    let row = |mac: u8, wcid: u16, link: u8, hw: u64, host: u64, mlo: u8, links: u16, port: u16| {
        format!(
            "02:00:00:00:00:{mac:02x} wcid={wcid} band={link} sta_hw={hw} sta_host={host} \
             stat1=0 peer_mlo={mlo} valid_links={links} link_valid={} \
             link_id={link} mld5_ptk_ready=1 woe_vport={port}\n",
            u8::from(links > 0)
        )
    };
    let header = "polls=120 deferred=0\n";
    let first = format!(
        "{header}{}{}",
        row(1, 3, 0, 8, 10, 1, 3, 0),
        row(1, 4, 1, 2, 20, 1, 3, 17),
    );
    let second = format!(
        "{header}{}{}",
        row(1, 4, 1, 5, 20, 1, 3, 17),
        row(1, 3, 0, 9, 17, 1, 3, 0),
    );
    fx.write(tx_rel, &first, false);
    fx.write("next_woe", &second, false);

    // Mock iw copies next_woe into woe_tx during radio inventory and returns an AP on band 0.
    fx.write(
        "iw",
        &format!(
            "#!/bin/sh\ncp \"{}\" \"{}\"\nif [ \"$1\" = dev ] && [ \"$#\" = 1 ]; then\n\
             echo 'Interface ap2'\necho 'type AP'\necho 'channel 6 (2437 MHz), width: 20 MHz'\nexit 0\nfi\nexit 1\n",
            next_abs.display(),
            tx_abs.display()
        ),
        true,
    );
    // Mock hostapd_cli hangs for 6s after printing partial output -> must be killed at 1s timeout.
    fx.write(
        "hostapd_cli",
        "#!/bin/sh\necho state=ENABLED\necho freq=2437\necho channel=6\necho 'bss[0]=ap2'\nexec sleep 6\n",
        true,
    );

    let t0 = Instant::now();
    let snap = collect_status();
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() >= 900 && elapsed.as_millis() < 3000,
        "expected ~1s radio timeout, got {}ms",
        elapsed.as_millis()
    );
    let band0 = snap.wifi.bands[0].radio.as_ref().expect("band0 present");
    assert_eq!(band0.channel, 6);
    assert_eq!(band0.ap_state, None, "hung hostapd_cli must yield null ap_state");

    let peers = snap.wifi.peers.as_ref().expect("bracketed woe_tx peers");
    assert_eq!(peers.mlo.seen, 1);
    assert_eq!(peers.mlo.requested, 1);
    assert_eq!(peers.mlo.hw_free, 14);
    assert_eq!(peers.mlo.hw_delta, Some(4));
    assert_eq!(peers.mlo.host_delta, Some(7));
}

#[test]
fn test_wifi7_rejection_matrix_and_legacy_v1() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-rej-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    let cfg_path = fx.path("etc/config/wireless");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    // 1. OCV enabled/mismatched/missing is auto-scrubbed instead of hard-blocking enable,
    //    while genuine Open Wi-Fi still refuses.
    for ocv_cfg in [
        base_cfg.replacen("ocv '0'", "ocv '1'", 1),
        base_cfg.replace("ocv '0'", "ocv '2'"),
        base_cfg.replacen("option ocv '0'\n", "", 1),
    ] {
        fs::write(&cfg_path, &ocv_cfg).unwrap();
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported && ctx.state.can_enable, "reason: {}", ctx.state.reason);
        assert!(ctx.state.required_confirmations.is_empty());
    }
    let open_cfg = base_cfg
        .replace("option encryption 'sae-mixed'", "option encryption 'none'")
        .replace("option key 'fixture'\\''$home\\test!#&'\n", "");
    fs::write(&cfg_path, &open_cfg).unwrap();
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(!ctx.state.supported && !ctx.state.can_enable);
        assert!(ctx.state.reason.contains("开放"), "reason: {}", ctx.state.reason);
    }

    // 2. Staged UCI file blocks enable.
    fs::write(&cfg_path, &base_cfg).unwrap();
    fx.write("tmp/.uci/wireless", "pending", false);
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(!ctx.state.supported);
    }
    fs::remove_file(fx.path("tmp/.uci/wireless")).unwrap();

    // 3. Stale backup dir does NOT deadlock enable; unrelated files are quarantined intact.
    fx.write("etc/config/.zte-wifi7-original/unrelated", "preserve", false);
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported && ctx.state.can_enable, "{}", ctx.state.reason);
        assert!(ctx.state.reason.contains("隔离"), "{}", ctx.state.reason);
        assert_eq!(
            fs::read_to_string(backup_dir.join("unrelated")).unwrap(),
            "preserve"
        );
    }
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert_eq!(read_op_field(&fx, "op_result").trim(), "");
    let mut quarantined_found = false;
    for ent in fs::read_dir(fx.path("etc/config")).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with(".zte-wifi7-original.stale.") {
            assert_eq!(fs::read_to_string(ent.path().join("unrelated")).unwrap(), "preserve");
            quarantined_found = true;
            let _ = fs::remove_dir_all(ent.path());
        }
    }
    assert!(quarantined_found, "stale backup must be quarantined, not deleted");
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert!(!backup_dir.exists());

    // 4. Legacy zte-wifi7-v1 section: detected as legacy, refuses enable, removes cleanly on disable.
    let legacy_cfg = format!(
        "{base_cfg}\nconfig wifi-iface 'zte_wifi7_mlo'\n option ifname 'zte-mld0'\n \
         option zte_owner 'zte-wifi7-v1'\n option mode 'ap'\n option mlo '1'\n option ssid 'legacy'\n"
    );
    fs::write(&cfg_path, &legacy_cfg).unwrap();
    fs::write(fx.path("legacy"), "").unwrap();
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.legacy && ctx.state.managed && ctx.state.supported && ctx.state.can_disable);
        assert_eq!(ctx.state.restore_mode, "legacy");
    }
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(read_op_field(&fx, "op_result").trim(), "");
    assert!(!fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo"));
}

#[test]
fn test_wifi7_cycle_enable_disable_20_rounds() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-20rounds-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    fx.write(
        "etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption mlo_enable '0'\n",
        false,
    );
    let cfg_path = fx.path("etc/config/wireless");
    let zmesh_path = fx.path("etc/config/zmesh");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    for round in 0..20 {
        assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
        let err_on = read_op_field(&fx, "op_result");
        assert_eq!(err_on.trim(), "", "round {round} enable failed: {err_on}");
        assert!(fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo"));
        assert!(fs::read_to_string(&zmesh_path).unwrap().contains("option mlo_enable '1'"));

        assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
        let err_off = read_op_field(&fx, "op_result");
        assert_eq!(err_off.trim(), "", "round {round} disable failed: {err_off}");
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg, "round {round} mismatch");
        assert!(fs::read_to_string(&zmesh_path).unwrap().contains("option mlo_enable '0'"));
        assert!(!backup_dir.exists(), "round {round} backup leaked");
    }
}

#[test]
fn test_wifi7_11r_cleanup_side_configs_and_rollback() {
    use zte_sqm_helpers::wifi7::parsers::ApplyOptions;
    use zte_sqm_helpers::wifi7::run_with_options;

    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-11r-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    let cfg_11r = format!(
        "{}\nconfig wifi-iface 'zmesh_extra_keep'\n\toption device 'lowradio'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'KeepMeta'\n\toption key '12345678'\n\toption encryption 'sae'\n\toption ieee80211r '1'\n\toption mobility_domain '5a4d'\n\toption zmesh_orig_ssid 'OrigSSID'\n\toption disabled '1'\n",
        base_cfg
            .replace(
                "option ieee80211r '0'",
                "option ieee80211r '1'\n option mobility_domain '5a4d'\n option ft_over_ds '0'\n list r0kh 'ff:ff:ff:ff:ff:ff,*,0011'\n option ieee80211v '1'\n option zmesh_managed '1'",
            )
            .replace("option bss_transition '1'\n", "")
    );
    let roam_orig = "config zte_roam 'global'\n\toption ieee80211r '1'\n\toption ieee80211v '1'\n";
    let zmesh_orig = "config zmesh 'global'\n\toption roam_11r '1'\n\toption mlo_enable '0'\n";
    let ztemesh_orig = "config zte_mesh 'global'\n\toption ieee80211r '1'\n";

    fx.write("etc/config/wireless", &cfg_11r, false);
    fx.write("etc/config/zte_roam", roam_orig, false);
    fx.write("etc/config/zmesh", zmesh_orig, false);
    fx.write("etc/config/zte_mesh", ztemesh_orig, false);

    // 1. Failed reload with default options (auto-disabling 802.11r without confirmation gate):
    //    rolls back wireless AND all 3 side configs byte-for-byte.
    fx.write("fail", "", false);
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert_eq!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap(), cfg_11r);
    assert_eq!(fs::read_to_string(fx.path("etc/config/zte_roam")).unwrap(), roam_orig);
    assert_eq!(fs::read_to_string(fx.path("etc/config/zmesh")).unwrap(), zmesh_orig);
    assert_eq!(fs::read_to_string(fx.path("etc/config/zte_mesh")).unwrap(), ztemesh_orig);

    // 2. Default enable (without requiring disable_80211r: true) auto-scrubs 802.11r/FT,
    //    migrates ieee80211v -> bss_transition, cleans side configs, preserves zmesh_orig_* metadata,
    //    syncs mlo_enable=1, and surfaces the 802.11r auto-disable warning.
    let opts = ApplyOptions::default();
    assert_eq!(run_with_options(&svec(&["set-mlo", "1"]), ApplyMode::Sync, &opts), 0);
    let err = read_op_field(&fx, "op_result");
    assert_eq!(err.trim(), "", "auto 11r enable failed: {err}");
    assert!(
        read_op_field(&fx, "warning").contains("802.11r"),
        "expected 802.11r warning: {}",
        read_op_field(&fx, "warning")
    );
    let mlo_doc = UciDoc::load_file(&fx.path("etc/config/wireless")).unwrap();
    let mlo = mlo_doc.section_by_name("zte_wifi7_mlo").unwrap();
    assert_eq!(mlo.get_option("ieee80211r"), Some("0"));
    assert_eq!(mlo.get_option("bss_transition"), Some("1"));
    assert!(mlo.get_entry("ieee80211v").is_none());
    assert!(mlo.get_entry("mobility_domain").is_none());
    assert!(mlo.get_entry("r0kh").is_none());
    assert!(mlo.get_entry("zmesh_managed").is_none());
    let extra = mlo_doc.section_by_name("zmesh_extra_keep").unwrap();
    assert_eq!(extra.get_option("ieee80211r"), Some("0"));
    assert!(extra.get_entry("mobility_domain").is_none());
    assert_eq!(extra.get_option("zmesh_orig_ssid"), Some("OrigSSID"));
    let roam = fs::read_to_string(fx.path("etc/config/zte_roam")).unwrap();
    assert!(roam.contains("option ieee80211r '0'") && !roam.contains("ieee80211v"));
    let zmesh = fs::read_to_string(fx.path("etc/config/zmesh")).unwrap();
    assert!(zmesh.contains("option roam_11r '0'") && zmesh.contains("option mlo_enable '1'"));
    assert!(fs::read_to_string(fx.path("etc/config/zte_mesh")).unwrap().contains("option ieee80211r '0'"));
}

#[test]
fn test_wifi7_diff_ssid_wpa2_upgrade_and_preserved_guest_ap() {
    use zte_sqm_helpers::wifi7::parsers::ApplyOptions;
    use zte_sqm_helpers::wifi7::run_with_options;

    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-mixed-", false);
    let seed = "02:00:00:00:00:5a";
    let cfg = format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '2g'\n\
         \toption radio '0'\n\
         \toption htmode 'EHT40'\n\
         \toption channel '6'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '5g'\n\
         \toption radio '1'\n\
         \toption htmode 'EHT160'\n\
         \toption channel 'auto'\n\n\
         config wifi-iface 'zmesh_ap_radio0'\n\
         \toption device 'radio0'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption ssid 'Home2G'\n\
         \toption key 'pass2g1234'\n\
         \toption encryption 'psk2'\n\
         \toption hidden 'false'\n\
         \toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ap_radio1'\n\
         \toption device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption macaddr '{seed}'\n\
         \toption ssid 'Home5G'\n\
         \toption key 'pass5g5678'\n\
         \toption encryption 'psk2+ccmp'\n\
         \toption hidden '0'\n\
         \toption disabled '0'\n\n\
         config wifi-iface 'zmesh_guest_radio0'\n\
         \toption device 'radio0'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption ssid 'Guest2G'\n\
         \toption key 'guestpass99'\n\
         \toption encryption 'psk2'\n\
         \toption isolate '1'\n\
         \toption disabled '0'\n"
    );
    fx.write("etc/config/wireless", &cfg, false);
    let root_s = fx.root.display().to_string();
    fx.write(
        "iw",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then\n\
               if [ -e \"$R/live\" ]; then\n\
                 echo 'Interface phy0-ap0\n type AP\n channel 6 (2437 MHz)'\n\
               else\n\
                 echo 'Interface phy0-ap0\n type AP\n channel 6 (2437 MHz)\nInterface phy0-ap1\n type AP\n channel 6 (2437 MHz)\nInterface phy1-ap0\n type AP\n channel 36 (5180 MHz)'\n\
               fi\n\
               exit 0\n\
             fi\n\
             [ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\n\
             echo 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID  0\n    channel 6 (2437 MHz)\n  - link ID  1\n    channel 36 (5180 MHz)'\n"
        ),
        true,
    );
    fx.write(
        "wifi",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if grep -q 'zte_wifi7_mlo' \"$R/etc/config/wireless\"; then touch \"$R/live\"; else rm -f \"$R/live\"; fi\n\
             exit 0\n"
        ),
        true,
    );
    fx.write(
        "hostapd_cli",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then echo state=ENABLED; exit 0; fi\n\
             case \"$2\" in\n\
               phy0-ap0)\n\
                 if [ -e \"$R/live\" ]; then s=Guest2G; else s=Home2G; fi\n\
                 echo 'state=ENABLED'; echo 'freq=2437'; echo 'bss[0]=phy0-ap0'; echo \"ssid[0]=$s\" ;;\n\
               phy0-ap1)\n\
                 echo 'state=ENABLED'; echo 'freq=2437'; echo 'bss[0]=phy0-ap1'; echo 'ssid[0]=Guest2G' ;;\n\
               phy1-ap0)\n\
                 echo 'state=ENABLED'; echo 'freq=5180'; echo 'bss[0]=phy1-ap0'; echo 'bssid[0]={seed}'; echo 'ssid[0]=Home5G' ;;\n\
               *) exit 1 ;;\n\
             esac\n"
        ),
        true,
    );
    fx.write("ubus", "#!/bin/sh\necho '\"mld_set\": {}'\n", true);
    fx.write("sync", "#!/bin/sh\nexit 0\n", true);
    fx.write("sleep", "#!/bin/sh\nexit 0\n", true);

    // 1. Default options auto-select 5G + auto-upgrade WPA2 to sae-compat with ZERO confirmation deadlocks.
    let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.can_enable);
    assert!(ctx.state.supported);
    assert!(ctx.state.required_confirmations.is_empty());
    assert_eq!(ctx.state.primary_2g, "zmesh_ap_radio0");
    assert_eq!(ctx.state.primary_5g, "zmesh_ap_radio1");
    assert_eq!(ctx.state.ssid, "Home5G");
    assert_eq!(ctx.state.encryption, "sae-compat");

    // 2. Explicit source_band="2g" and encryption="sae" are still honored in preflight.
    ctx.prepare_with_options(&ApplyOptions {
        source_band: "2g".to_string(),
        encryption: "sae".to_string(),
        ..ApplyOptions::default()
    });
    assert!(ctx.state.can_enable && ctx.state.supported);
    assert_eq!(ctx.state.ssid, "Home2G");
    assert_eq!(ctx.state.encryption, "sae");

    // 3. Default 1-click enable merges using 5G creds, upgrades WPA2 -> sae-compat (ieee80211w=0),
    //    pins CN EHT160 ch=36 + background_radar=0, normalizes hidden, AND preserves Guest2G untouched!
    let opts_ok = ApplyOptions::default();
    assert_eq!(run_with_options(&svec(&["set-mlo", "1"]), ApplyMode::Sync, &opts_ok), 0);
    let err = read_op_field(&fx, "op_result");
    assert_eq!(err.trim(), "", "mixed enable failed: {err}");
    let doc = UciDoc::load_file(&fx.path("etc/config/wireless")).unwrap();
    let mlo = doc.section_by_name("zte_wifi7_mlo").unwrap();
    assert_eq!(mlo.get_option("ssid"), Some("Home5G"));
    assert_eq!(mlo.get_option("key"), Some("pass5g5678"));
    assert_eq!(mlo.get_option("encryption"), Some("sae-compat"));
    assert_eq!(mlo.get_option("ieee80211w"), Some("0"));
    assert_eq!(doc.section_by_name("radio1").unwrap().get_option("channel"), Some("36"));
    assert_eq!(doc.section_by_name("radio1").unwrap().get_option("background_radar"), Some("0"));
    let guest = doc.section_by_name("zmesh_guest_radio0").unwrap();
    assert_eq!(guest.get_option("ssid"), Some("Guest2G"));
    assert_eq!(guest.get_option("key"), Some("guestpass99"));

    // 3b. 2B #4: After merging 5G over different 2.4G credentials, status MUST report
    //     credentials_changed=true, snapshot_available=true, restore_mode="split" even when
    //     only channel changed (so default keep_current_creds=true never silently reverts 2.4G).
    let mlo_saved = fs::read_to_string(fx.path("etc/config/wireless")).unwrap();
    let ch_only = mlo_saved.replace("option channel '36'", "option channel '44'");
    fx.write("etc/config/wireless", &ch_only, false);
    ctx.prepare();
    assert!(ctx.state.snapshot_available);
    assert!(ctx.state.credentials_changed);
    assert_eq!(ctx.state.restore_mode, "split");

    let ssid_edited = ch_only.replace("option ssid 'Home5G'", "option ssid 'Edited5G'");
    fx.write("etc/config/wireless", &ssid_edited, false);
    ctx.prepare();
    assert!(ctx.state.snapshot_available);
    assert!(ctx.state.credentials_changed);
    assert_eq!(ctx.state.restore_mode, "split");

    fx.write("etc/config/wireless", &mlo_saved, false);

    // 4. Explicit keep_current_creds=false restores exact original bytes including Guest2G.
    assert_eq!(
        run_with_options(
            &svec(&["set-mlo", "0"]),
            ApplyMode::Sync,
            &ApplyOptions {
                keep_current_creds: false,
                ..ApplyOptions::default()
            }
        ),
        0
    );
    let err_off = read_op_field(&fx, "op_result");
    assert_eq!(err_off.trim(), "", "mixed disable failed: {err_off}");
    assert_eq!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap(), cfg);

    // 5. Rollback on failed reload preserves Guest2G too!
    fx.write(
        "wifi",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if [ -e \"$R/fail\" ]; then rm \"$R/fail\"; exit 1; fi\n\
             if grep -q 'zte_wifi7_mlo' \"$R/etc/config/wireless\"; then touch \"$R/live\"; else rm -f \"$R/live\"; fi\n\
             exit 0\n"
        ),
        true,
    );
    fx.write("fail", "", false);
    assert_eq!(run_with_options(&svec(&["set-mlo", "1"]), ApplyMode::Sync, &opts_ok), 0);
    let rb_err = read_op_field(&fx, "op_result");
    assert!(rb_err.contains("已恢复原配置"), "unexpected rollback msg: {rb_err}");
    assert_eq!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap(), cfg);

    // 6. Conflicting original section name on restore allocates a conflict-free name without deleting occupier,
    //    AND extra file causing remove_dir failure quarantines backup and still reports disable success with warning!
    assert_eq!(run_with_options(&svec(&["set-mlo", "1"]), ApplyMode::Sync, &opts_ok), 0);
    let cur_mlo = fs::read_to_string(fx.path("etc/config/wireless")).unwrap();
    let with_occupier = format!(
        "{cur_mlo}\nconfig wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'sta'\n\toption ssid 'Occupier'\n"
    );
    fx.write("etc/config/wireless", &with_occupier, false);
    fx.write("etc/config/.zte-wifi7-original/extra_leftover", "keep", false);
    assert_eq!(
        run_with_options(
            &svec(&["set-mlo", "0"]),
            ApplyMode::Sync,
            &ApplyOptions {
                keep_current_creds: false,
                ..ApplyOptions::default()
            }
        ),
        0
    );
    let occ_res = read_op_field(&fx, "op_result");
    assert_eq!(occ_res.trim(), "", "disable with occupier + leftover failed: {occ_res}");
    let warn_txt = read_op_field(&fx, "warning");
    assert!(warn_txt.contains("隔离") || warn_txt.contains("快照"), "expected warning: {warn_txt}");
    assert!(!fx.path("etc/config/.zte-wifi7-original").exists());
    let final_doc = UciDoc::load_file(&fx.path("etc/config/wireless")).unwrap();
    assert_eq!(
        final_doc.section_by_name("zmesh_ap_radio0").unwrap().get_option("ssid"),
        Some("Occupier")
    );
    assert_eq!(
        final_doc.section_by_name("zmesh_ap_radio0_mlo_split").unwrap().get_option("ssid"),
        Some("Home2G")
    );
    assert!(final_doc.section_by_name("zmesh_guest_radio0").is_some());
}

#[test]
fn test_wifi7_fork_mode_process_level() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;
    use zte_sys::libc_ffi::{close, flock, open, LOCK_EX, LOCK_NB, LOCK_UN, O_RDONLY};

    // Subprocess branch invoked by the outer test below (runs in a clean single-threaded process).
    if env::var("ZTE_WIFI7_FORK_SUBPROC").ok().as_deref() == Some("1") {
        let arg = env::var("ZTE_WIFI7_FORK_ARG").unwrap_or_else(|_| "1".to_string());
        let rc = run_with_mode(&svec(&["set-mlo", &arg]), ApplyMode::Fork);
        assert_eq!(rc, 0);
        return;
    }

    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-fork-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    fx.write(
        "etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption mlo_enable '0'\n",
        false,
    );
    let exe = env::current_exe().expect("current_exe");

    // 1. Genuine rejection (open Wi-Fi) in Fork mode returns ok:false synchronously with zero UCI modifications.
    let cfg_open = base_cfg
        .replace("option encryption 'sae-mixed'", "option encryption 'none'")
        .replace("option key 'fixture'\\''$home\\test!#&'\n", "");
    fx.write("etc/config/wireless", &cfg_open, false);
    let out_rej = Command::new(&exe)
        .args(["--exact", "test_wifi7_fork_mode_process_level"])
        .env("ZTE_WIFI7_FORK_SUBPROC", "1")
        .env("ZTE_WIFI7_FORK_ARG", "1")
        .env("ZTE_SYSROOT", &fx.root)
        .env("PATH", env::var("PATH").unwrap())
        .env("ZTE_WIFI7_POLL_MS", "0")
        .stdout(Stdio::piped())
        .output()
        .expect("spawn rej");
    assert!(out_rej.status.success());
    let rej_stdout = String::from_utf8_lossy(&out_rej.stdout);
    let rej_json = rej_stdout
        .lines()
        .find(|l| l.starts_with("{\"ok\":"))
        .expect(&format!("missing JSON in {rej_stdout}"));
    assert!(rej_json.contains("\"ok\":false"), "{rej_json}");
    assert!(rej_json.contains("开放"), "{rej_json}");
    assert_eq!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap(), cfg_open);

    // 2. Accepted enable in Fork mode: parent returns pending:true + operation_id immediately,
    //    detached child holds flock and completes enable + zmesh.global.mlo_enable='1'.
    fx.write("etc/config/wireless", &base_cfg, false);
    let out_ok = Command::new(&exe)
        .args(["--exact", "test_wifi7_fork_mode_process_level"])
        .env("ZTE_WIFI7_FORK_SUBPROC", "1")
        .env("ZTE_WIFI7_FORK_ARG", "1")
        .env("ZTE_SYSROOT", &fx.root)
        .env("PATH", env::var("PATH").unwrap())
        .env("ZTE_WIFI7_POLL_MS", "0")
        .stdout(Stdio::piped())
        .output()
        .expect("spawn fork enable");
    assert!(out_ok.status.success());
    let ok_stdout = String::from_utf8_lossy(&out_ok.stdout);
    let ok_json = ok_stdout
        .lines()
        .find(|l| l.starts_with("{\"ok\":"))
        .expect(&format!("missing JSON in {ok_stdout}"));
    assert!(ok_json.contains("\"ok\":true"), "{ok_json}");
    assert!(ok_json.contains("\"pending\":true"), "{ok_json}");
    assert!(ok_json.contains("\"operation_id\":\""), "{ok_json}");
    assert!(!ok_json.contains("\"op_deadline_sec\":0,"), "{ok_json}");
    let op_id_start = ok_json.find("\"operation_id\":\"").unwrap() + "\"operation_id\":\"".len();
    let op_id_end = ok_json[op_id_start..].find('"').unwrap() + op_id_start;
    let op_id = &ok_json[op_id_start..op_id_end];
    assert!(!op_id.is_empty());

    // Wait for detached child to release flock (max 5s).
    let lock_path = fx.path("var/run/zte-wifi7/lock");
    let c_lock = CString::new(lock_path.as_os_str().as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut unlocked = false;
    while Instant::now() < deadline {
        let fd = unsafe { open(c_lock.as_ptr(), O_RDONLY, 0) };
        if fd >= 0 {
            if unsafe { flock(fd, LOCK_EX | LOCK_NB) } == 0 {
                unsafe {
                    let _ = flock(fd, LOCK_UN);
                    close(fd);
                }
                unlocked = true;
                break;
            }
            unsafe { close(fd) };
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(unlocked, "fork worker never released lock");
    let res = read_op_field(&fx, "op_result");
    assert_eq!(res.trim(), "", "fork worker failed: {res}");
    assert_eq!(read_op_field(&fx, "op_phase"), "succeeded");
    assert_eq!(read_op_field(&fx, "op_target"), "enable");
    assert_eq!(read_op_field(&fx, "op_deadline_sec"), "0");
    assert!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap().contains("zte_wifi7_mlo"));
    assert!(fs::read_to_string(fx.path("etc/config/zmesh")).unwrap().contains("option mlo_enable '1'"));
    let st = zte_sqm_helpers::wifi7::status_json();
    assert!(st.contains(&format!("\"operation_id\":\"{op_id}\"")), "{st}");
    assert!(st.contains("\"op_phase\":\"succeeded\""), "{st}");
    assert!(st.contains("\"op_target\":\"enable\""), "{st}");
    assert!(st.contains("\"op_deadline_sec\":0,"), "{st}");
    assert!(st.contains("\"pending\":false"), "{st}");
    assert!(st.contains("\"can_disable\":true"), "{st}");
    assert!(st.contains("\"active\":true"), "{st}");

    // 2b. Normal disable in Fork mode: new operation_id, op_target="disable", completes cleanly.
    let out_off = Command::new(&exe)
        .args(["--exact", "test_wifi7_fork_mode_process_level"])
        .env("ZTE_WIFI7_FORK_SUBPROC", "1")
        .env("ZTE_WIFI7_FORK_ARG", "0")
        .env("ZTE_SYSROOT", &fx.root)
        .env("PATH", env::var("PATH").unwrap())
        .env("ZTE_WIFI7_POLL_MS", "0")
        .stdout(Stdio::piped())
        .output()
        .expect("spawn fork disable");
    assert!(out_off.status.success());
    let off_stdout = String::from_utf8_lossy(&out_off.stdout);
    let off_json = off_stdout
        .lines()
        .find(|l| l.starts_with("{\"ok\":"))
        .expect(&format!("missing JSON in {off_stdout}"));
    assert!(off_json.contains("\"ok\":true"), "{off_json}");
    assert!(off_json.contains("\"op_target\":\"disable\""), "{off_json}");
    assert!(off_json.contains("\"op_phase\":\"pending\""), "{off_json}");
    let off_s = off_json.find("\"operation_id\":\"").unwrap() + "\"operation_id\":\"".len();
    let off_e = off_json[off_s..].find('"').unwrap() + off_s;
    let op_id_off = &off_json[off_s..off_e];
    assert_ne!(op_id_off, op_id);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut off_done = false;
    while Instant::now() < deadline {
        let fd = unsafe { open(c_lock.as_ptr(), O_RDONLY, 0) };
        if fd >= 0 {
            if unsafe { flock(fd, LOCK_EX | LOCK_NB) } == 0 {
                unsafe {
                    let _ = flock(fd, LOCK_UN);
                    close(fd);
                }
                off_done = true;
                break;
            }
            unsafe { close(fd) };
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(off_done, "fork disable worker never released lock");
    assert_eq!(fs::read_to_string(fx.path("etc/config/wireless")).unwrap(), base_cfg);
    assert!(fs::read_to_string(fx.path("etc/config/zmesh")).unwrap().contains("option mlo_enable '0'"));
    let st_off = zte_sqm_helpers::wifi7::status_json();
    assert!(st_off.contains(&format!("\"operation_id\":\"{op_id_off}\"")), "{st_off}");
    assert!(st_off.contains("\"op_phase\":\"succeeded\""), "{st_off}");
    assert!(st_off.contains("\"op_target\":\"disable\""), "{st_off}");

    // 2c. Crashed/interrupted pending op.state while lock is free auto-heals to failed,
    //     and starting a new op cleanly clears old error under a distinct operation_id.
    fx.write(
        "var/run/zte-wifi7/op.state",
        "operation_id=stale-crash-1\nop_target=enable\nop_phase=pending\nop_result=\nwarning=\n",
        false,
    );
    let healed_st = zte_sqm_helpers::wifi7::status_json();
    assert!(healed_st.contains("\"op_phase\":\"failed\""), "{healed_st}");
    assert!(healed_st.contains("上次切换任务意外中断"), "{healed_st}");
    assert!(healed_st.contains("\"last_error\":\"上次切换任务意外中断"), "{healed_st}");
    assert_eq!(read_op_field(&fx, "op_phase"), "failed");

    let out_fresh = Command::new(&exe)
        .args(["--exact", "test_wifi7_fork_mode_process_level"])
        .env("ZTE_WIFI7_FORK_SUBPROC", "1")
        .env("ZTE_WIFI7_FORK_ARG", "1")
        .env("ZTE_SYSROOT", &fx.root)
        .env("PATH", env::var("PATH").unwrap())
        .env("ZTE_WIFI7_POLL_MS", "0")
        .stdout(Stdio::piped())
        .output()
        .expect("spawn fork after crash");
    let fresh_stdout = String::from_utf8_lossy(&out_fresh.stdout);
    let fresh_json = fresh_stdout
        .lines()
        .find(|l| l.starts_with("{\"ok\":"))
        .expect(&format!("missing JSON in {fresh_stdout}"));
    assert!(!fresh_json.contains("stale-crash-1"), "{fresh_json}");
    assert!(fresh_json.contains("\"op_phase\":\"pending\""), "{fresh_json}");
    assert!(fresh_json.contains("\"last_error\":\"\""), "{fresh_json}");
    assert!(fresh_json.contains("\"op_result\":\"\""), "{fresh_json}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let fd = unsafe { open(c_lock.as_ptr(), O_RDONLY, 0) };
        if fd >= 0 && unsafe { flock(fd, LOCK_EX | LOCK_NB) } == 0 {
            unsafe {
                let _ = flock(fd, LOCK_UN);
                close(fd);
            }
            break;
        }
        if fd >= 0 {
            unsafe { close(fd) };
        }
        thread::sleep(Duration::from_millis(20));
    }

    // 3. Read-only status_json() must NOT block when lock is held exclusively.
    let held_fd = unsafe { open(c_lock.as_ptr(), O_RDONLY, 0) };
    assert!(held_fd >= 0);
    assert_eq!(unsafe { flock(held_fd, LOCK_EX | LOCK_NB) }, 0);
    let t0 = Instant::now();
    let busy_st = zte_sqm_helpers::wifi7::status_json();
    assert!(t0.elapsed() < Duration::from_millis(500));
    assert!(busy_st.contains("\"pending\":true"), "{busy_st}");
    unsafe {
        let _ = flock(held_fd, LOCK_UN);
        close(held_fd);
    }
}

#[test]
fn test_wifi7_audit2_regressions() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-audit2-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    let cfg_path = fx.path("etc/config/wireless");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    // 1. P1-10: Anonymous primary wifi-iface sections output canonical @wifi-iface[N] refs.
    let anon_st = zte_sqm_helpers::wifi7::status_json();
    assert!(anon_st.contains("\"primary_2g\":\"@wifi-iface[0]\""), "{anon_st}");
    assert!(anon_st.contains("\"primary_5g\":\"@wifi-iface[1]\""), "{anon_st}");

    // 2. Same SSID + different password defaults smoothly to 5G with zero confirmation deadlocks.
    let diff_key_cfg = base_cfg.replacen(
        "option key 'fixture'\\''$home\\test!#&'",
        "option key 'different_key_9'",
        1,
    );
    fx.write("etc/config/wireless", &diff_key_cfg, false);
    let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.can_enable);
    assert!(ctx.state.supported);
    assert!(ctx.state.required_confirmations.is_empty());
    assert_eq!(ctx.plan.target_key, "fixture'$home\\test!#&");

    // 3. P1-05: Deleting or tampering merged_creds invalidates snapshot -> snapshot_available=false, split mode.
    fx.write("etc/config/wireless", &base_cfg, false);
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert!(backup_dir.join("merged_creds").is_file());
    fs::write(backup_dir.join("merged_creds"), "badhash\n").unwrap();
    ctx.prepare();
    assert!(!ctx.state.snapshot_available);
    assert_eq!(ctx.state.restore_mode, "split");

    // 4. P1-06: Disabled radio blocks split; enabled radios with disabled='1' on MLD still split as disabled='0'.
    let mlo_cfg = fs::read_to_string(&cfg_path).unwrap();
    let mlo_disabled_radio = mlo_cfg.replace("option band '5g'", "option band '5g'\n\toption disabled '1'");
    fx.write("etc/config/wireless", &mlo_disabled_radio, false);
    ctx.prepare();
    assert!(!ctx.state.can_disable);

    let mlo_disabled_ap = mlo_cfg.replace("option disabled '0'", "option disabled '1'");
    fx.write("etc/config/wireless", &mlo_disabled_ap, false);
    ctx.prepare();
    assert!(ctx.state.can_disable);
    assert_eq!(ctx.state.restore_mode, "split");
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    let split_doc = UciDoc::load_file(&cfg_path).unwrap();
    assert_eq!(split_doc.sections_by_type("wifi-iface").count(), 2);
    for ap in split_doc.sections_by_type("wifi-iface") {
        assert_eq!(ap.get_option("disabled"), Some("0"));
    }
    let _ = fs::remove_dir_all(&backup_dir);

    // 5. P1-06: Legacy removal must NOT fake-pass when `iw dev` returns empty output.
    let legacy_cfg = format!(
        "{base_cfg}\nconfig wifi-iface 'zte_wifi7_mlo'\n option ifname 'zte-mld0'\n \
         option zte_owner 'zte-wifi7-v1'\n option mode 'ap'\n option mlo '1'\n option ssid 'legacy'\n"
    );
    fx.write("etc/config/wireless", &legacy_cfg, false);
    fx.write("iw", "#!/bin/sh\nexit 1\n", true);
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    let legacy_err = read_op_field(&fx, "op_result");
    assert!(!legacy_err.trim().is_empty(), "empty iw dev must not fake-pass legacy disable");
    assert!(legacy_err.contains("iw 异常"), "{legacy_err}");

    // 6. Simple pending compensation: after releasing the lock, consume zmesh-sync.pending
    //    and invoke /usr/libexec/zmesh/sync-local-wifi once with the recorded action.
    let (_b2, _s2, _m2) = setup_wifi7_fixture(&fx);
    let sync_log = fx.path("zmesh-sync.log");
    let pending_file = fx.path("var/run/zte-wifi7/zmesh-sync.pending");
    fx.write(
        "usr/libexec/zmesh/sync-local-wifi",
        &format!("#!/bin/sh\necho \"args=$*\" >> \"{}\"\nexit 0\n", sync_log.display()),
        true,
    );

    fx.write("var/run/zte-wifi7/zmesh-sync.pending", "restore\n", false);
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert!(!pending_file.exists());
    assert_eq!(fs::read_to_string(&sync_log).unwrap().trim(), "args=--restore");

    fx.write("var/run/zte-wifi7/zmesh-sync.pending", "sync\n", false);
    fs::write(&sync_log, "").unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert!(!pending_file.exists());
    assert_eq!(fs::read_to_string(&sync_log).unwrap().trim(), "args=");
}
