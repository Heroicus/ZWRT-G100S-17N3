// SPDX-License-Identifier: GPL-2.0-only
//! Host unit, cross-version upgrade, idempotency, and fault-injection test suites
//! covering every scenario in `#1209` Sec 3.7 (zero root, `--root <tempdir>`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::uci::UciPackage;

use crate::{preinit_mru, run_cli, run_phase, status, Phase, CURRENT_SCHEMA};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestRoot {
    dir: PathBuf,
}

impl TestRoot {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-migrate-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("etc/rc.d")).unwrap();
        fs::create_dir_all(dir.join("etc/sysctl.d")).unwrap();
        fs::create_dir_all(dir.join("etc/apk/repositories.d")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.dir.join(rel.trim_start_matches('/'))
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let p = self.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }

    fn write_exec(&self, rel: &str, content: &str) {
        self.write(rel, content);
        fs::set_permissions(self.join(rel), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.join(rel)).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.join(rel)).unwrap()
    }

    fn uci(&self, pkg: &str) -> UciPackage {
        UciPackage::load(&self.dir, pkg).unwrap()
    }

    fn add_init_service(&self, name: &str, start: u32, enabled: bool) {
        self.write_exec(
            &format!("/etc/init.d/{name}"),
            &format!("#!/bin/sh /etc/rc.common\nSTART={start:02}\n"),
        );
        if enabled {
            let link = self.join(&format!("/etc/rc.d/S{start:02}{name}"));
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(format!("../init.d/{name}"), link).unwrap();
        }
    }

    fn is_rc_enabled(&self, name: &str) -> bool {
        let Ok(entries) = fs::read_dir(self.join("/etc/rc.d")) else {
            return false;
        };
        entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|f| f.len() == 3 + name.len() && f.starts_with('S') && &f[3..] == name)
        })
    }

    fn setup_board(&self, board: &str, mtd: &str, mem_total_kib: u64, cma_kib: u64, fw_ver: &str) {
        self.write("/tmp/sysinfo/board_name", &format!("{board}\n"));
        let compat = format!("{board}\0zte,zx279133\0");
        self.write_bytes("/proc/device-tree/compatible", compat.as_bytes());
        self.write("/proc/mtd", mtd);
        self.write(
            "/proc/meminfo",
            &format!("MemTotal:       {mem_total_kib} kB\nCmaTotal:       {cma_kib} kB\n"),
        );
        self.write("/etc/zwrt_version", &format!("{fw_ver}\n"));
    }

    fn setup_factory_mac(&self, mac: &str) {
        self.write(
            "/tmp/zte-pon-factory",
            &format!("factory_sn=ZTEG11223344\nfactory_mac={mac}\n"),
        );
    }

    fn setup_random_netdev(&self, dev: &str, la_mac: &str) {
        self.write(&format!("/sys/class/net/{dev}/type"), "1\n");
        self.write(&format!("/sys/class/net/{dev}/address"), &format!("{la_mac}\n"));
        self.mkdir(&format!("/sys/class/net/{dev}/device"));
    }

    fn setup_fresh_base_configs(&self) {
        self.write(
            "/etc/config/ferroos",
            "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
        );
        self.write(
            "/etc/config/system",
            "config system\n\toption hostname 'FerroOS'\n\toption timezone 'UTC'\n\toption zonename 'UTC'\n",
        );
        self.write(
            "/etc/config/network",
            "config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\n\
             config globals 'globals'\n\toption ula_prefix 'fd00::/48'\n\n\
             config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\n\
             config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\toption netmask '255.255.255.0'\n",
        );
        self.write(
            "/etc/config/firewall",
            "config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n",
        );
        self.write(
            "/etc/config/dhcp",
            "config dnsmasq\n\toption domainneeded '1'\n\toption filter_aaaa '1'\n",
        );
        self.write(
            "/etc/config/cpufreq",
            "config settings\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1000000'\n",
        );
        // OpenWrt cpufreq section type is `cpufreq`
        self.write(
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1000000'\n",
        );
        self.write(
            "/etc/config/uhttpd",
            "config uhttpd 'main'\n\toption home '/www'\n\toption cgi_prefix '/cgi-bin'\n\tlist proxy_prefix '/api/v2=unix:/run/ferro/apid.sock'\n\n\
             config cert 'defaults'\n\toption commonname 'iStoreOS'\n",
        );
        self.write("/www/ferro/index.html", "<!doctype html>\n");
        self.add_init_service("uhttpd", 50, true);
        self.add_init_service("zram", 15, true);
        self.add_init_service("rpcd", 12, true);
        self.add_init_service("cron", 50, true);
        self.add_init_service("g100s-lowlat", 95, true);
    }

    fn setup_fresh_wifi_with_eht160(&self) {
        self.mkdir("/sys/class/ieee80211/phy0");
        self.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y\n");
        self.write(
            "/etc/board.json",
            r#"{
  "model": { "id": "zte,g100s-17n3" },
  "network": {
    "lan": { "ports": ["lan1", "lan2", "lan3", "lan4"] },
    "wan": { "device": "pon" },
    "zx201_conduit": { "device": "eth0", "protocol": "none" }
  },
  "wlan": {
    "phy0": {
      "path": "pci0000:00/0000:00:00.0",
      "info": {
        "bands": {
          "5G": { "modes": ["HE80", "EHT80", "EHT160"] }
        }
      }
    }
  }
}"#,
        );
        self.write(
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption path 'pci0000:00/0000:00:00.0'\n\toption band '2g'\n\toption channel '1'\n\toption htmode 'EHT40'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption path 'pci0000:00/0000:00:00.0'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n\toption disabled '1'\n",
        );
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const MTD_UNIFIED_20: &str = "\
dev:    size   erasesize  name
mtd0: 00400000 00020000 \"uboot\"
mtd4: 00400000 00020000 \"parameter tags\"
mtd5: 01000000 00020000 \"kernel\"
mtd6: 1dc00000 00020000 \"ubi\"
";

const MTD_RESCUE_30: &str = "\
dev:    size   erasesize  name
mtd4: 00400000 00020000 \"parameter tags\"
mtd5: 01000000 00020000 \"rescue\"
mtd6: 1c000000 00020000 \"ubi\"
";

// ============================================================================
// Suite 1: Fresh G100S-17N3
// ============================================================================
#[test]
fn suite1_fresh_g100s_17n3() {
    let root = TestRoot::new("s1-g100s");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("C4:70:0B:11:22:33");
    // Random kernel locally-administered MACs on netdevs MUST be ignored in favor of factory MAC!
    root.setup_random_netdev("pon", "02:de:ad:be:ef:01");
    root.setup_random_netdev("eth0", "02:de:ad:be:ef:02");
    root.setup_fresh_base_configs();
    root.setup_fresh_wifi_with_eht160();
    root.write(
        "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
        "ok",
    );
    root.write(
        "/etc/apk/repositories.d/distfeeds.list",
        "https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages.adb\n\
         https://downloads.openwrt.org/releases/25.12/packages/aarch64_generic/base/packages.adb\n",
    );

    let r_early = run_phase(root.path(), Phase::Early).expect("early phase");
    assert!(!r_early.is_upgrade);
    assert_eq!(r_early.end_schema, 2);

    let r_main = run_phase(root.path(), Phase::Main).expect("main phase");
    assert!(!r_main.is_upgrade);
    assert_eq!(r_main.end_schema, CURRENT_SCHEMA);
    assert_eq!(r_main.last_firmware, "6.0.0");

    // LAN IP = 192.168.100.1, br-lan vlan_filtering = 0, fttr0 bridged
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(net.get("lan", "netmask"), Some("255.255.255.0"));
    assert_eq!(net.get("lan", "auto"), Some("1"));
    assert_eq!(net.get("@device[0]", "vlan_filtering"), Some("0"));
    assert!(net.get_list("@device[0]", "ports").contains(&"fttr0"));
    assert_eq!(net.get("globals", "packet_steering"), Some("0"));
    // DUID-LL MUST use factory MAC, NOT 02:de:ad:be:ef:01!
    assert_eq!(
        net.get("globals", "dhcp_default_duid"),
        Some("00030001c4700b112233")
    );

    // System compat_version=2.0, timezone/zonename, ZRAM=192
    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "compat_version"), Some("2.0"));
    assert_eq!(sys.get("@system[0]", "timezone"), Some("CST-8"));
    assert_eq!(sys.get("@system[0]", "zonename"), Some("Asia/Shanghai"));
    assert_eq!(sys.get("@system[0]", "zram_enabled"), Some("1"));
    assert_eq!(sys.get("@system[0]", "zram_size_mb"), Some("192"));
    assert_eq!(sys.get("@system[0]", "zram_comp_algo"), Some("lz4"));

    // Firewall offload + fullcone=2
    let fw = root.uci("firewall");
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "fullcone"), Some("2"));

    // CPUFreq migrated once
    let cf = root.uci("cpufreq");
    assert_eq!(cf.get("@cpufreq[0]", "governor"), Some("performance"));
    assert_eq!(cf.get("@cpufreq[0]", "minfreq"), Some("688128"));
    assert_eq!(cf.get("@cpufreq[0]", "maxfreq"), Some("1200000"));

    // Wi-Fi fresh ZWRT + EHT160 + lowlat + uapsd=1 + mt7996e zte_mru=1
    let wifi = root.uci("wireless");
    assert_eq!(wifi.get("radio0", "country"), Some("CN"));
    assert_eq!(wifi.get("radio0", "htmode"), Some("EHT20"));
    assert_eq!(wifi.get("radio1", "country"), Some("CN"));
    assert_eq!(wifi.get("radio1", "htmode"), Some("EHT160"));
    assert_eq!(wifi.get("default_radio0", "ssid"), Some("ZWRT"));
    assert_eq!(wifi.get("default_radio1", "ssid"), Some("ZWRT"));
    assert_eq!(wifi.get("default_radio1", "disabled"), Some("0"));
    assert_eq!(wifi.get("default_radio1", "dtim_period"), None);
    assert_eq!(wifi.get("default_radio1", "uapsd"), Some("1"));
    assert_eq!(wifi.get("radio1", "tx_burst"), None);
    assert_eq!(wifi.get("radio1", "vht_txop_ps"), None);
    assert_eq!(wifi.get("radio1", "he_mu_edca_ac_be_ecwmin"), None);
    assert_eq!(sys.get("@system[0]", "g100s_wifi_clean_v602"), Some("1"));
    assert!(wifi
        .get_list("radio1", "hostapd_options")
        .contains(&"he_twt_responder=0"));
    assert!(root.read("/etc/modules.d/mt7996e").contains("zte_mru=1"));

    // uhttpd configured & disabled in HTTP mode; rpcd disabled
    let uh = root.uci("uhttpd");
    assert_eq!(
        uh.get_list("main", "proxy_prefix"),
        vec!["/api=unix:/run/ferro/apid.sock"]
    );
    assert_eq!(uh.get("defaults", "commonname"), Some("FerroOS"));
    assert!(!root.is_rc_enabled("uhttpd"));
    assert!(!root.is_rc_enabled("rpcd"));

    // Dynamic kmods feed URL matches /etc/zwrt_version (6.0.0, NOT v5.0.10!)
    let kmods = root.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods.contains("/kmods/v6.0.0/packages.adb"));
    assert!(!kmods.contains("v5.0.10"));
    let dist = root.read("/etc/apk/repositories.d/distfeeds.list");
    assert!(dist.contains("# https://downloads.openwrt.org/releases/25.12/targets/zte/zx279133/packages.adb (custom target built locally)"));

    // ferroos schema_version = 14
    let ferroos = root.uci("ferroos");
    assert_eq!(ferroos.get("migration", "schema_version"), Some("14"));
    assert_eq!(ferroos.get("migration", "last_firmware"), Some("6.0.0"));
    assert_eq!(ferroos.get("migration", "bootstrap_mode"), None);

    // Post-fresh-install guarantee: user later enables MLO & sets uapsd='0', then upgrades -> NEVER reverted!
    let mut w = root.uci("wireless");
    w.ensure_named_section("wifi-iface", "zte_wifi7_mlo");
    w.set("zte_wifi7_mlo", "zte_owner", "zte-wifi7-v2");
    w.set("zte_wifi7_mlo", "uapsd", "0");
    w.save_if_dirty().unwrap();
    root.write("/etc/zwrt_version", "6.0.1\n");
    run_phase(root.path(), Phase::Early).unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
}

// ============================================================================
// Suite 2: Fresh G100P-17N6, G100P-17N3-256M, and zte,zxen-g100s-17n3 alias parity
// ============================================================================
#[test]
fn suite2_fresh_g100p_17n6_and_256m_and_zxen_alias() {
    // 2a. G100P-17N6 with 1 GiB non-CMA RAM -> lan=192.168.1.1, compat=2.0, zram=256
    let n6 = TestRoot::new("s2-17n6");
    n6.setup_board("zte,g100p-17n6", MTD_UNIFIED_20, 1_048_576, 131_072, "6.0.0");
    n6.setup_factory_mac("a0:b1:c2:11:22:33");
    n6.setup_fresh_base_configs();
    run_phase(n6.path(), Phase::Early).unwrap();
    run_phase(n6.path(), Phase::Main).unwrap();
    assert_eq!(n6.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(n6.uci("system").get("@system[0]", "compat_version"), Some("2.0"));
    assert_eq!(n6.uci("system").get("@system[0]", "zram_size_mb"), Some("256"));

    // 2b. G100P-17N6 with 2 GiB non-CMA RAM + rescue layout -> compat=3.0, zram=512
    let n6_2g = TestRoot::new("s2-17n6-2g");
    n6_2g.setup_board("zte,g100p-17n6", MTD_RESCUE_30, 2_097_152, 131_072, "6.0.0");
    n6_2g.setup_fresh_base_configs();
    run_phase(n6_2g.path(), Phase::Early).unwrap();
    run_phase(n6_2g.path(), Phase::Main).unwrap();
    assert_eq!(n6_2g.uci("system").get("@system[0]", "compat_version"), Some("3.0"));
    assert_eq!(n6_2g.uci("system").get("@system[0]", "zram_size_mb"), Some("512"));

    // 2c. G100P-17N3-256M -> lan=192.168.1.1, compat=1.0, zram=192
    let p256 = TestRoot::new("s2-256m");
    p256.setup_board("zte,g100p-17n3-256m", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    p256.setup_fresh_base_configs();
    run_phase(p256.path(), Phase::Early).unwrap();
    run_phase(p256.path(), Phase::Main).unwrap();
    assert_eq!(p256.uci("network").get("lan", "ipaddr"), Some("192.168.1.1"));
    assert_eq!(p256.uci("system").get("@system[0]", "compat_version"), Some("1.0"));
    assert_eq!(p256.uci("system").get("@system[0]", "zram_size_mb"), Some("192"));

    // 2d. zte,zxen-g100s-17n3 alias parity (LAN=192.168.100.1, compat=2.0, zx201_conduit, kmods)
    let zxen = TestRoot::new("s2-zxen");
    zxen.setup_board("zte,zxen-g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    zxen.setup_fresh_base_configs();
    zxen.write("/proc/device-tree/soc/ethernet@19000000/zte,companion-lan", "1");
    zxen.write("/proc/device-tree/soc/ethernet@19000000/label", "eth0\0");
    zxen.write("/proc/device-tree/soc/ethernet@19000000/status", "okay\0");
    zxen.write(
        "/etc/board.json",
        r#"{
  "model": { "id": "zte,zxen-g100s-17n3" },
  "network": {
    "lan": { "ports": ["lan1", "lan2"] },
    "wan": { "device": "pon" },
    "zx201_conduit": { "device": "eth0", "protocol": "none" }
  }
}"#,
    );
    run_phase(zxen.path(), Phase::Early).unwrap();
    run_phase(zxen.path(), Phase::Main).unwrap();
    let net = zxen.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(net.get("zx201_conduit", "proto"), Some("none"));
    assert_eq!(net.get("zx201_conduit", "device"), Some("eth0"));
    assert_eq!(zxen.uci("system").get("@system[0]", "compat_version"), Some("2.0"));
    assert!(zxen
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0/packages.adb"));
}

// ============================================================================
// Suite 3: v4.0.x -> v6.0 Upgrade
// ============================================================================
#[test]
fn suite3_v40x_to_v60_upgrade() {
    let root = TestRoot::new("s3-v40x");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:aa:bb:cc");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
    );
    // Custom timezone='UTC' WITHOUT sr1010_defaults or zte_onu_net_init
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'MyRouter'\n\toption timezone 'UTC'\n\toption zonename 'UTC'\n\n\
         config led 'led_lan1'\n\toption name 'LAN1'\n\toption sysfs 'green:lan1'\n\toption trigger 'netdev'\n\toption dev 'lan1'\n\toption mode 'link tx rx'\n\n\
         config led 'led_custom'\n\toption name 'Custom'\n\toption sysfs 'amber:status'\n\toption trigger 'heartbeat'\n",
    );
    root.mkdir("/sys/class/leds/blue:lan1");
    // Custom LAN IP 192.168.10.1 WITHOUT zte_onu_net_init + legacy PON MAC mirror + broken WAN proto
    root.write(
        "/etc/config/network",
        "config globals 'globals'\n\toption dhcp_default_duid '00040123456789abcdef0123456789abcdef'\n\n\
         config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\n\
         config device 'dev_pon'\n\toption name 'pon'\n\toption macaddr '00:11:22:33:44:55'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n\n\
         config interface 'wan'\n\toption device 'pon'\n\toption username 'isp_user'\n",
    );
    // Legacy /etc/config/zte-pon + pon.omci split section + existing non-empty pon.main.loid
    root.write(
        "/etc/config/zte-pon",
        "config pon 'pon'\n\toption sn 'ZTEG99887766'\n\toption loid 'LEGACY_SHOULD_NOT_OVERWRITE'\n\toption loid_password 'secret_pw'\n",
    );
    root.write(
        "/etc/config/pon",
        "config pon 'main'\n\toption loid 'EXISTING_LOID'\n\toption device 'line0'\n\n\
         config omci 'omci'\n\toption regid 'REGID123'\n\toption vendor_id 'HWTC'\n",
    );
    // Legacy zte_mesh with ALREADY configured zmesh (must NOT clobber zmesh!)
    root.write(
        "/etc/config/zte_mesh",
        "config zte_mesh 'global'\n\toption enabled '0'\n\toption ssid 'OLD_MESH'\n\toption passphrase 'oldpass'\n",
    );
    root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'MyLiveMesh'\n\toption passphrase 'livepass'\n",
    );
    // Legacy dead OTA mirror
    root.write(
        "/etc/config/zte_ota",
        "config zte_ota 'main'\n\toption enabled '1'\n\toption mirror_prefix 'https://ghfast.top/'\n",
    );
    // Firewall: fullcone='1', flow_offloading='0', legacy docker_nat (no dockerd)
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading '0'\n\toption fullcone '1'\n\n\
         config nat 'docker_nat'\n\toption name 'DockerNAT'\n\toption src_ip '172.16.0.0/12'\n\toption extra '-j MASQ'\n",
    );
    // Single-band 5G AP with old uapsd='0' (no v507 sentinel -> should migrate ONCE to '1')
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption country 'CN'\n\n\
         config wifi-iface 'ap5g'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'MyHome5G'\n\toption key '12345678'\n\toption uapsd '0'\n",
    );
    // mcode_intel.bin shadow test (#1208 P1-9): ROM-identical -> pruned from sysupgrade.conf
    root.write("/rom/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_MCODE_V6");
    root.write("/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_MCODE_V6");
    root.write(
        "/etc/sysupgrade.conf",
        "/etc/firmware/zte/zx279133/mcode_intel.bin\n/usr/sbin/ipsec-gw-update\n/etc/custom-keep\n",
    );
    // Shadowed ipsec-gw-update
    root.write_exec(
        "/rom/usr/sbin/ipsec-gw-update",
        "#!/bin/sh\n# cn-domains-compact.list v6\n",
    );
    root.write_exec("/usr/sbin/ipsec-gw-update", "#!/bin/sh\n# old legacy\n");
    // Legacy /etc/rc.local 2-line mt7996e IRQ stanza
    root.write_exec(
        "/etc/rc.local",
        "#!/bin/sh\n\
         MT_IRQ=$(awk -F: '/mt7996e/{gsub(/ /,\"\",$1); print $1; exit}' /proc/interrupts)\n\
         [ -n \"$MT_IRQ\" ] && [ -w \"/proc/irq/$MT_IRQ/smp_affinity\" ] && echo 2 > \"/proc/irq/$MT_IRQ/smp_affinity\" 2>/dev/null || true\n\
         # keep user line\n\
         exit 0\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    run_phase(root.path(), Phase::Main).unwrap();

    // Custom LAN IP & timezone strictly preserved
    let net = root.uci("network");
    assert_eq!(net.get("lan", "ipaddr"), Some("192.168.10.1"));
    assert_eq!(net.get("wan", "proto"), Some("pppoe"));
    assert_eq!(net.get("dev_pon", "macaddr"), None); // retired after pon commit!
    assert_eq!(
        net.get("globals", "dhcp_default_duid"),
        Some("00030001c4700baabbcc")
    );

    let sys = root.uci("system");
    assert_eq!(sys.get("@system[0]", "timezone"), Some("UTC"));
    assert_eq!(sys.get("@system[0]", "zonename"), Some("UTC"));
    // Stale green:lan1 pruned, live blue:lan1 added, custom LED preserved
    assert!(sys.section_by_name("led_custom").is_some());
    assert_eq!(sys.get("led_lan1", "sysfs"), Some("blue:lan1"));

    // PON legacy migrated losslessly, existing loid NOT overwritten, zte-pon unlinked
    assert!(!root.join("/etc/config/zte-pon").exists());
    let pon = root.uci("pon");
    assert_eq!(pon.get("main", "loid"), Some("EXISTING_LOID"));
    assert_eq!(pon.get("main", "serial_number"), Some("ZTEG99887766"));
    assert_eq!(pon.get("main", "loid_password"), Some("secret_pw"));
    assert_eq!(pon.get("main", "registration_id"), Some("REGID123"));
    assert_eq!(pon.get("main", "vendor_id"), Some("HWTC"));
    assert_eq!(pon.get("main", "macaddr"), Some("00:11:22:33:44:55"));
    assert_eq!(pon.get("main", "device"), Some("pon"));
    assert!(pon.section_by_name("omci").is_none());

    // Configured zmesh strictly NOT clobbered
    let zm = root.uci("zmesh");
    assert_eq!(zm.get("global", "enabled"), Some("1"));
    assert_eq!(zm.get("global", "ssid"), Some("MyLiveMesh"));
    assert_eq!(zm.get("global", "passphrase"), Some("livepass"));
    assert_eq!(zm.get("global", "_migrated_zte_mesh"), Some("1"));

    // OTA mirror migrated; docker_nat pruned; fullcone='1' & flow_offloading='0' preserved
    assert_eq!(
        root.uci("zte_ota").get("main", "mirror_prefix"),
        Some("https://ota.heroicus.cn/")
    );
    let fw = root.uci("firewall");
    assert!(fw.section_by_name("docker_nat").is_none());
    assert_eq!(fw.get("@defaults[0]", "fullcone"), Some("1"));
    assert_eq!(fw.get("@defaults[0]", "flow_offloading"), Some("0"));

    // Single-band 5G AP uapsd migrated 0 -> 1 once
    assert_eq!(root.uci("wireless").get("ap5g", "uapsd"), Some("1"));
    assert_eq!(root.uci("wireless").get("ap5g", "ssid"), Some("MyHome5G"));

    // R5 checks: mcode_intel.bin & ipsec-gw-update pruned from sysupgrade.conf, /etc/ferro & custom kept
    let sysup = root.read("/etc/sysupgrade.conf");
    assert!(!sysup.contains("mcode_intel.bin"));
    assert!(!sysup.contains("/usr/sbin/ipsec-gw-update"));
    assert!(sysup.contains("/etc/custom-keep"));
    assert!(sysup.contains("/etc/ferro"));
    assert!(root
        .read("/usr/sbin/ipsec-gw-update")
        .contains("cn-domains-compact.list v6"));
    assert!(root
        .read("/etc/ipsec-gw/ipsec-gw-update.legacy.bak")
        .contains("old legacy"));
    let rc_local = root.read("/etc/rc.local");
    assert!(!rc_local.contains("MT_IRQ="));
    assert!(rc_local.contains("# keep user line"));

    // Also test untouched default zmesh receives zte_mesh migration with deduplicated acl_mac
    let zm_root = TestRoot::new("s3-zmesh-dedup");
    zm_root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    zm_root.write(
        "/etc/config/zte_mesh",
        "config zte_mesh 'global'\n\toption enabled '1'\n\toption role 'main'\n\toption arch_mode 'zwrt_hybrid'\n\toption ssid 'LegacyHome'\n\toption key 'secret99'\n\tlist acl_mac 'aa:bb:cc:dd:ee:01'\n\tlist acl_mac 'aa:bb:cc:dd:ee:01'\n\tlist acl_mac 'aa:bb:cc:dd:ee:02'\n",
    );
    zm_root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '0'\n\toption role 'controller'\n\toption ssid 'ZMesh'\n\toption passphrase ''\n",
    );
    run_phase(zm_root.path(), Phase::Main).unwrap();
    let zm2 = zm_root.uci("zmesh");
    assert_eq!(zm2.get("global", "enabled"), Some("1"));
    assert_eq!(zm2.get("global", "role"), Some("controller"));
    assert_eq!(zm2.get("global", "arch_mode"), Some("zmesh_hybrid"));
    assert_eq!(zm2.get("global", "ssid"), Some("LegacyHome"));
    assert_eq!(zm2.get("global", "passphrase"), Some("secret99"));
    assert_eq!(
        zm2.get_list("global", "acl_mac"),
        vec!["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]
    );
}

// ============================================================================
// Suite 4: v5.0.4–v5.0.6 -> v6.0 Upgrade
// ============================================================================
#[test]
fn suite4_v504_v506_to_v60_upgrade() {
    let root = TestRoot::new("s4-v506");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption zte_onu_net_init '1'\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_idle_svc_init '1'\n",
    );
    root.write(
        "/etc/config/network",
        "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.100.1'\n\n\
         config interface 'wan_bridge'\n\toption l2br_untagged '0'\n",
    );
    root.write(
        "/etc/config/zte_fttr",
        "config global 'global'\n\toption enabled '1'\n\toption auto_bridge '0'\n",
    );
    root.write(
        "/etc/config/zmesh",
        "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'UserMesh'\n",
    );
    root.write(
        "/etc/config/pon",
        "config pon 'main'\n\toption serial_number 'ZTEG55667788'\n\toption loid 'MYLOID'\n\toption loid_password 'MYPW'\n\toption macaddr '00:aa:bb:cc:dd:ee'\n",
    );
    root.write("/etc/ferro/apps.json", "{\"mihomo\":true}\n");
    root.write("/etc/mihomo/config.yaml", "mixed-port: 7890\n");
    root.write("/etc/lucky/lucky.conf", "port=16601\n");
    root.write("/etc/ipsec-gw/ipsec_gw.nft", "# user nft\n");
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ssid 'MyMLO'\n\toption uapsd '0'\n\n\
         config wifi-iface 'guest_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Guest5G'\n\toption uapsd '0'\n",
    );
    // Mock zte-wifi7 helper that validates & upgrades zte_wifi7_mlo.uapsd -> 1
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\n\
         if [ \"$1\" = \"migrate-lowlat\" ]; then\n\
             sed -i.bak \"s/option uapsd '0'/option uapsd '1'/\" \"$ZTE_SYSROOT/etc/config/wireless\" && rm -f \"$ZTE_SYSROOT/etc/config/wireless.bak\"\n\
             printf '{\"ok\":true}\\n'\n\
             exit 0\n\
         fi\n\
         exit 1\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(rep.warnings.is_empty());

    // Both managed MLO and single-band 5G migrated ONCE to uapsd='1'
    let w = root.uci("wireless");
    assert_eq!(w.get("zte_wifi7_mlo", "uapsd"), Some("1"));
    assert_eq!(w.get("guest_5g", "uapsd"), Some("1"));

    // All user configs strictly untouched!
    assert_eq!(root.uci("zte_fttr").get("global", "enabled"), Some("1"));
    assert_eq!(root.uci("zmesh").get("global", "enabled"), Some("1"));
    assert_eq!(
        root.uci("network").get("wan_bridge", "l2br_untagged"),
        Some("0")
    );
    let pon = root.uci("pon");
    assert_eq!(pon.get("main", "serial_number"), Some("ZTEG55667788"));
    assert_eq!(pon.get("main", "loid"), Some("MYLOID"));
    assert_eq!(pon.get("main", "loid_password"), Some("MYPW"));
    assert_eq!(pon.get("main", "macaddr"), Some("00:aa:bb:cc:dd:ee"));
    assert_eq!(root.read("/etc/ferro/apps.json"), "{\"mihomo\":true}\n");
    assert_eq!(root.read("/etc/mihomo/config.yaml"), "mixed-port: 7890\n");
    assert_eq!(root.read("/etc/lucky/lucky.conf"), "port=16601\n");
    assert_eq!(root.read("/etc/ipsec-gw/ipsec_gw.nft"), "# user nft\n");
}

// ============================================================================
// Suite 5: v5.0.7–v5.0.10 -> v6.0 Upgrade (Post-migration user revert guard)
// ============================================================================
#[test]
fn suite5_v507_v5010_user_revert_guard() {
    let root = TestRoot::new("s5-v5010");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:55:66:77");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption zte_onu_net_init '1'\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n\toption ferro402_mem_slim_migrated '1'\n\toption ferro402_plugins_ondemand_migrated '1'\n\toption g100s_idle_svc_init '1'\n",
    );
    // User explicitly turned off uapsd='0' on zte_wifi7_mlo AFTER v5.0.7!
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption uapsd '0'\n",
    );
    // Even if a mock zte-wifi7 existed, S14 MUST NOT even invoke it!
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\necho 'MUST NOT BE CALLED' >&2\nexit 99\n",
    );
    // User reverted CPUFreq to schedutil via ferro-apid (ONLY zwrt_gov_migrated='1', NO ferro40_gov_migrated!)
    root.write(
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1200000'\n\toption zwrt_gov_migrated '1'\n",
    );
    // User raised dnsmasq cachesize='4096' while IPsec-GW is enabled in compact mode
    root.write("/etc/ipsec-gw/enabled", "1\n");
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\toption enabled '1'\n\toption dns_mode 'compact'\n",
    );
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '4096'\n",
    );
    // User explicitly set fullcone='0'
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption fullcone '0'\n\toption flow_offloading '0'\n",
    );
    // User explicitly disabled cron and g100s-lowlat (no S* links + listed in 10_disable_services)
    root.add_init_service("cron", 50, false);
    root.add_init_service("g100s-lowlat", 95, false);
    root.write(
        "/etc/uci-defaults/10_disable_services",
        "/etc/init.d/cron disable\n/etc/init.d/g100s-lowlat disable\n",
    );

    run_phase(root.path(), Phase::Early).unwrap();
    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(rep.warnings.is_empty());

    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
    assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "governor"), Some("schedutil"));
    assert_eq!(root.uci("cpufreq").get("@cpufreq[0]", "minfreq"), Some("500000"));
    assert_eq!(root.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("4096"));
    assert_eq!(root.uci("firewall").get("@defaults[0]", "fullcone"), Some("0"));
    assert!(!root.is_rc_enabled("cron"));
    assert!(!root.is_rc_enabled("g100s-lowlat"));
    // Crontab entry still installed (seeded from factory MAC) without re-enabling cron
    assert!(root
        .read("/etc/crontabs/root")
        .contains("/usr/sbin/zte-ota check --background"));

    // Also verify fullcone='1' is preserved
    let root_fc1 = TestRoot::new("s5-fc1");
    root_fc1.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root_fc1.write(
        "/etc/config/firewall",
        "config defaults\n\toption fullcone '1'\n",
    );
    run_phase(root_fc1.path(), Phase::Main).unwrap();
    assert_eq!(
        root_fc1.uci("firewall").get("@defaults[0]", "fullcone"),
        Some("1")
    );
}

// ============================================================================
// Suite 6: v6.0 -> v6.0 Idempotency (ZERO config mutations on pass 2)
// ============================================================================
#[test]
fn suite6_v60_idempotency_zero_mutations_pass2() {
    let root = TestRoot::new("s6-idem");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_factory_mac("c4:70:0b:11:22:33");
    root.setup_fresh_base_configs();
    root.setup_fresh_wifi_with_eht160();

    // Pass 1
    run_phase(root.path(), Phase::Early).unwrap();
    let p1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(p1.end_schema, CURRENT_SCHEMA);

    let snapshot = |base: &Path| -> BTreeMap<PathBuf, (u64, Vec<u8>)> {
        let mut map = BTreeMap::new();
        fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<PathBuf, (u64, Vec<u8>)>) {
            let Ok(entries) = fs::read_dir(dir) else { return };
            for ent in entries.flatten() {
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else { continue };
                if meta.is_dir() {
                    walk(&p, root, out);
                } else if meta.is_file() {
                    let rel = p.strip_prefix(root).unwrap().to_path_buf();
                    let bytes = fs::read(&p).unwrap();
                    out.insert(rel, (meta.ino(), bytes));
                }
            }
        }
        walk(&base.join("etc"), base, &mut map);
        map
    };

    let before = snapshot(root.path());

    // Pass 2 (same v6.0 -> v6.0)
    let p2_early = run_phase(root.path(), Phase::Early).unwrap();
    let p2_main = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(p2_early.start_schema, CURRENT_SCHEMA);
    assert_eq!(p2_early.end_schema, CURRENT_SCHEMA);
    assert_eq!(p2_main.start_schema, CURRENT_SCHEMA);
    assert_eq!(p2_main.end_schema, CURRENT_SCHEMA);

    let after = snapshot(root.path());
    // Both contents AND inode numbers must match 1:1 (proving ZERO files were rewritten!)
    assert_eq!(before, after, "Pass 2 MUST NOT rewrite any file under /etc");

    // Verify status CLI & JSON API
    let st = status(root.path()).unwrap();
    assert!(st.up_to_date);
    assert_eq!(st.schema_version, CURRENT_SCHEMA);
    assert_eq!(st.last_firmware, "6.0.0");
    let rc = run_cli(&[
        "ferro-migrate".to_string(),
        "status".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    assert_eq!(rc, 0);
}

// ============================================================================
// Suite 7: Fault-Injection / Resilience (all 5 subtests a–e)
// ============================================================================
#[test]
fn suite7a_ttyd_missing_or_modified_never_aborts_kmods_or_sysupgrade_conf() {
    // Missing /etc/init.d/ttyd & unrecognized /etc/init.d/ttyd must NOT block R4/R5/schema 14!
    let root = TestRoot::new("s7a-ttyd-bad");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_fresh_base_configs();
    root.write_exec(
        "/etc/init.d/ttyd",
        "#!/bin/sh /etc/rc.common\n# modified upstream ttyd without expected lookup block\n",
    );

    let rep = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(
        rep.warnings.iter().any(|w| w.contains("R8 warning")),
        "expected non-fatal R8 warning, got: {:?}",
        rep.warnings
    );
    assert!(root
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0/packages.adb"));
    assert!(root.read("/etc/sysupgrade.conf").contains("/etc/ferro"));
    // Unrecognized ttyd must NOT be quarantined/deleted
    assert!(root.join("/etc/init.d/ttyd").is_file());

    // Conversely, a standard unpatched /etc/init.d/ttyd IS patched cleanly
    let ok_root = TestRoot::new("s7a-ttyd-ok");
    ok_root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    ok_root.setup_fresh_base_configs();
    ok_root.write("/etc/config/ttyd", "config ttyd\n\toption command '/bin/login'\n");
    ok_root.write_exec("/usr/libexec/zwrt-ttyd-reload", "#!/bin/sh\nexit 0\n");
    ok_root.write_exec(
        "/etc/init.d/ttyd",
        "#!/bin/sh /etc/rc.common\n\
         validate_section() {\n\
         \t[ \"${interface::1}\" = @ ] && {\n\
         \t\tinterface=$(\n\
         \t\t\t. /lib/functions/network.sh\n\
         \t\t\tnetwork_get_device device \"${interface:1}\"\n\
         \t\t\techo -n \"$device\"\n\
         \t\t)\n\
         \t}\n\
         }\n",
    );
    let rep_ok = run_phase(ok_root.path(), Phase::Main).unwrap();
    assert!(rep_ok.warnings.is_empty());
    let patched = ok_root.read("/etc/init.d/ttyd");
    assert!(patched.contains("[ -n \"$interface\" ] || return 1"));
    assert!(patched.contains("/usr/libexec/zwrt-ttyd-reload check || exit 1"));
    assert_eq!(
        ok_root.uci("ucitrack").get("@ttyd[0]", "exec"),
        Some("/usr/libexec/zwrt-ttyd-reload")
    );
}

#[test]
fn suite7b_no_wifi_phy_never_boot_loops() {
    let root = TestRoot::new("s7b-nophy");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.setup_fresh_base_configs();
    // Deliberately NO /sys/class/ieee80211/phy* and NO /etc/config/wireless!

    let rc_early = run_cli(&[
        "ferro-migrate".to_string(),
        "run".to_string(),
        "--phase".to_string(),
        "early".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    let rc_main = run_cli(&[
        "ferro-migrate".to_string(),
        "run".to_string(),
        "--phase".to_string(),
        "main".to_string(),
        "--root".to_string(),
        root.path().to_string_lossy().into_owned(),
    ]);
    assert_eq!(rc_early, 0);
    assert_eq!(rc_main, 0);
    assert_eq!(
        root.uci("ferroos").get("migration", "schema_version"),
        Some("14")
    );
}

#[test]
fn suite7c_pon_commit_failure_preserves_legacy_zte_pon() {
    let root = TestRoot::new("s7c-pon-fail");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write(
        "/etc/config/zte-pon",
        "config pon 'pon'\n\toption sn 'ZTEGDEAD1234'\n\toption loid 'CRITICAL_LOID'\n\toption loid_password 'CRITICAL_PW'\n",
    );
    // Inject commit failure: make /etc/config/pon a directory so rename onto it fails (EISDIR)!
    root.mkdir("/etc/config/pon");

    let res = run_phase(root.path(), Phase::Early);
    assert!(res.is_err(), "expected S01 commit error when /etc/config/pon is a dir");
    // CRITICAL: /etc/config/zte-pon MUST STILL EXIST intact!
    assert!(root.join("/etc/config/zte-pon").is_file());
    assert!(root
        .read("/etc/config/zte-pon")
        .contains("CRITICAL_LOID"));
    // schema_version MUST NOT have advanced past 0
    assert_eq!(status(root.path()).unwrap().schema_version, 0);
}

#[test]
fn suite7d_tampered_mlo_backup_digest_warns_and_advances_s14_no_boot_loop() {
    let root = TestRoot::new("s7d-mlo-tamper");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    root.write("/tmp/zwrt-config-restored", "ok\n");
    root.write(
        "/etc/config/system",
        "config system\n\toption g100s_wifi_mesh_init '1'\n\toption g100s_wifi_lowlat_v213 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");
    root.write(
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption uapsd '0'\n",
    );
    // Simulate tampered backup digest rejection by zte-wifi7 migrate-lowlat
    root.write_exec(
        "/usr/sbin/zte-wifi7",
        "#!/bin/sh\nprintf '{\"ok\":false,\"error\":\"托管热点或恢复快照不匹配，未更改配置\"}\\n'\nexit 0\n",
    );

    let rep = run_phase(root.path(), Phase::Main).expect("S14 must advance cleanly without failing");
    assert_eq!(rep.end_schema, CURRENT_SCHEMA);
    assert!(
        rep.warnings.iter().any(|w| w.contains("S14 warning")),
        "expected S14 warning on tampered digest, got: {:?}",
        rep.warnings
    );
    // Tampered MLO config untouched, and pass 2 produces zero warnings / zero retry loop
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "uapsd"), Some("0"));
    let rep2 = run_phase(root.path(), Phase::Main).unwrap();
    assert!(rep2.warnings.is_empty());
}

#[test]
fn suite7e_preinit_mru_preserves_explicit_zero_and_patches_missing() {
    // 1. Explicit zte_mru=0 MUST be preserved
    let r_zero = TestRoot::new("s7e-mru-zero");
    r_zero.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_zero.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y zte_mru=0\n");
    assert!(!preinit_mru(r_zero.path()).unwrap());
    assert_eq!(
        r_zero.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=Y zte_mru=0\n"
    );

    // 2. Absent zte_mru= IS patched cleanly, preserving inline comment
    let r_add = TestRoot::new("s7e-mru-add");
    r_add.setup_board("zte,zxen-g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_add.write("/etc/modules.d/mt7996e", "mt7996e wed_enable=Y # keep comment\n");
    assert!(preinit_mru(r_add.path()).unwrap());
    assert_eq!(
        r_add.read("/etc/modules.d/mt7996e"),
        "mt7996e wed_enable=Y zte_mru=1 # keep comment\n"
    );
    // Second invocation is an idempotent no-op
    assert!(!preinit_mru(r_add.path()).unwrap());
}

// ============================================================================
// Additional Edge-Case & Regression Guards
// ============================================================================
#[test]
fn extra_edge_cases_lan_dhcp_random_la_mac_usteer_ipsec_kmods_uhttpd_mcode() {
    // 1. AP-mode lan.proto='dhcp' is NEVER overwritten; random LA netdev MAC NEVER frozen into DUID-LL
    let r1 = TestRoot::new("extra-ap-la");
    r1.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    // Only locally-administered random netdev MAC (bit 0x02 set), no factory MAC, no board.json
    r1.setup_random_netdev("pon", "02:aa:bb:cc:dd:ee");
    r1.write(
        "/etc/config/network",
        "config globals 'globals'\n\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'dhcp'\n",
    );
    run_phase(r1.path(), Phase::Early).unwrap();
    run_phase(r1.path(), Phase::Main).unwrap();
    let net1 = r1.uci("network");
    assert_eq!(net1.get("lan", "proto"), Some("dhcp"));
    assert_eq!(net1.get("lan", "ipaddr"), None);
    assert_eq!(net1.get("globals", "dhcp_default_duid"), None);

    // 2. S07 usteer template recognition (differs from /rom) + mwan3 + upnpd + custom conntrack
    let r2 = TestRoot::new("extra-s07");
    r2.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r2.add_init_service("usteer", 50, true);
    r2.write("/rom/etc/config/usteer", "config usteer\n\toption network 'lan'\n");
    // Simulated v3.x/v4.0.1 usteer previously written by 96-g100s-wifi-mesh (differs from /rom!)
    r2.write(
        "/etc/config/usteer",
        "config usteer\n\toption enabled '1'\n\toption network 'lan'\n\toption syslog '1'\n\toption debug_level '1'\n\toption local_mode '0'\n\toption roam_scan_snr '0'\n\toption band_steering_interval '120000'\n",
    );
    r2.write("/rom/etc/config/mwan3", "config interface 'wan'\n\toption enabled '1'\n");
    r2.write("/etc/config/mwan3", "config interface 'wan'\n\toption enabled '1'\n");
    r2.write("/etc/config/upnpd", "config upnpd 'config'\n\toption use_stun '0'\n");
    r2.write(
        "/etc/sysctl.d/96-g100-conntrack.conf",
        "# User custom override\nnet.netfilter.nf_conntrack_max=65536\n",
    );
    run_phase(r2.path(), Phase::Main).unwrap();
    assert!(!r2.is_rc_enabled("usteer"));
    assert_eq!(r2.uci("mwan3").get("wan", "enabled"), Some("0"));
    assert_eq!(r2.uci("upnpd").get("config", "stun_host"), Some("stun.sipgate.net"));
    assert_eq!(r2.uci("upnpd").get("config", "force_forwarding"), Some("1"));
    assert_eq!(r2.uci("upnpd").get("config", "use_stun"), None);
    assert!(r2
        .read("/etc/sysctl.d/96-g100-conntrack.conf")
        .contains("nf_conntrack_max=65536"));

    // 3. S09 pre-v4.0.2 oversized 10-cn-domains.conf (>512 KiB) clamps cachesize ONCE,
    //    then future upgrade preserves user's raised cachesize; R7 fixes uhttpd :80 race;
    //    R4 handles local- kernel + release restore; R5 preserves user-customized mcode_intel.bin!
    let r3 = TestRoot::new("extra-s09-r4-r5-r7");
    r3.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r3.write("/etc/config/ipsec_gw", "config ipsec_gw 'main'\n\toption enabled '1'\n");
    r3.write("/etc/ipsec-gw/enabled", "1\n");
    let big_dns = "server=/example.cn/223.5.5.5\n".repeat(20_000); // >524 KiB
    r3.write("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf", &big_dns);
    r3.write(
        "/etc/ipsec-gw/dnsmasq.d/99-extra.conf",
        "cache-size=8000\n",
    );
    r3.write("/etc/config/dhcp", "config dnsmasq\n\toption cachesize '10000'\n");
    // Already-migrated ferro_apid_uhttpd_init='1' but squashfs re-enabled S50uhttpd!
    r3.write(
        "/etc/config/system",
        "config system\n\toption ferro_apid_uhttpd_init '1'\n",
    );
    r3.write("/etc/config/uhttpd", "config uhttpd 'main'\n\toption redirect_https '0'\n");
    r3.add_init_service("uhttpd", 50, true);
    // Local kernel comment-out test
    r3.write("/etc/openwrt_release", "DISTRIB_REVISION='local-test'\n");
    r3.write(
        "/etc/apk/repositories.d/g100s-kmods.list",
        "https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb\n\
         # https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb\n\
         https://custom.example.org/packages.adb\n",
    );
    // Customized mcode_intel.bin (differs from /rom) MUST be preserved in sysupgrade.conf!
    r3.write("/rom/etc/firmware/zte/zx279133/mcode_intel.bin", "ROM_DEFAULT");
    r3.write("/etc/firmware/zte/zx279133/mcode_intel.bin", "USER_CUSTOM_NPU_FW");
    r3.write(
        "/etc/sysupgrade.conf",
        "/etc/firmware/zte/zx279133/mcode_intel.bin\n",
    );

    run_phase(r3.path(), Phase::Main).unwrap();
    assert_eq!(r3.uci("ipsec_gw").get("main", "dns_mode"), Some("compact"));
    assert_eq!(r3.uci("ipsec_gw").get("main", "cn_dns"), Some("223.5.5.5"));
    assert!(r3.join("/etc/ipsec-gw/10-cn-domains.conf.full.bak").is_file());
    assert_eq!(r3.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("2000"));
    assert_eq!(r3.read("/etc/ipsec-gw/dnsmasq.d/99-extra.conf"), "cache-size=2000\n");
    assert!(!r3.is_rc_enabled("uhttpd"));
    let kmods_local = r3.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods_local.contains("# local kernel: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb"));
    assert!(kmods_local.contains("# https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb"));
    assert!(kmods_local.contains("https://custom.example.org/packages.adb"));
    assert!(r3
        .read("/etc/sysupgrade.conf")
        .contains("/etc/firmware/zte/zx279133/mcode_intel.bin"));

    // Now user raises cachesize to 4096 and upgrades to release 6.0.1 -> cachesize preserved, kmods restored to v6.0.1!
    let mut dhcp = r3.uci("dhcp");
    dhcp.set("@dnsmasq[0]", "cachesize", "4096");
    dhcp.save_if_dirty().unwrap();
    r3.write("/etc/openwrt_release", "DISTRIB_REVISION='r1'\n");
    r3.write("/etc/zwrt_version", "6.0.1\n");
    run_phase(r3.path(), Phase::Main).unwrap();
    assert_eq!(r3.uci("dhcp").get("@dnsmasq[0]", "cachesize"), Some("4096"));
    let kmods_rel = r3.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(kmods_rel.contains("https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.0.1/packages.adb"));
    assert!(kmods_rel.contains("# https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v4.0.0/packages.adb"));
    assert!(kmods_rel.contains("https://custom.example.org/packages.adb"));
}

// ============================================================================
// Red-Team Regression Guards (#1229 Bugs 1, 3, 4, 5)
// ============================================================================
#[test]
fn redteam_regressions_failed_restore_legacy_disabled_phy_defer_prerelease_kmods() {
    // 1. Failed preinit restore ("failed" volatile + JSON marker) MUST NOT be treated as upgrade:
    //    fresh fallback LAN (192.168.100.1), TZ (CST-8), and ZWRT Wi-Fi MUST apply!
    let r_fail = TestRoot::new("rt-failed-restore");
    r_fail.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_fail.setup_factory_mac("c4:70:0b:11:22:33");
    r_fail.setup_fresh_base_configs();
    r_fail.setup_fresh_wifi_with_eht160();
    r_fail.write("/tmp/zwrt-config-restored", "failed\n");
    r_fail.write(
        "/overlay/.zwrt/config-restored.json",
        "{\"status\":\"failed\",\"boot_id\":\"b1\",\"archive_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}\n",
    );
    let rep_e = run_phase(r_fail.path(), Phase::Early).unwrap();
    assert!(!rep_e.is_upgrade, "failed restore must fall back to fresh mode");
    let rep_m = run_phase(r_fail.path(), Phase::Main).unwrap();
    assert!(!rep_m.is_upgrade);
    assert_eq!(r_fail.uci("network").get("lan", "ipaddr"), Some("192.168.100.1"));
    assert_eq!(r_fail.uci("system").get("@system[0]", "timezone"), Some("CST-8"));
    assert_eq!(r_fail.uci("wireless").get("default_radio1", "ssid"), Some("ZWRT"));
    assert_eq!(r_fail.uci("wireless").get("default_radio1", "disabled"), Some("0"));

    // 2. Legacy & v6.0 single-quoted 10_disable_services parsing + S10 non-re-enable guard (#1250)
    let r_dis = TestRoot::new("rt-legacy-disabled");
    r_dis.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_dis.add_init_service("zx279133-wan-ports", 19, false);
    r_dis.write("/etc/config/firewall", "config defaults\n\toption input 'REJECT'\n");
    r_dis.write(
        "/etc/uci-defaults/10_disable_services",
        "#!/bin/sh\n\
         '/etc/init.d/zx279133-wan-ports' disable\n\
         '/etc/init.d/cron' disable\n\
         \"/etc/init.d/aria2\" disable\n\
         /etc/init.d/tailscale disable\n\
         '/etc/init.d/--bad' disable\n\
         \nexit 0\n",
    );
    run_phase(r_dis.path(), Phase::Main).unwrap();
    // S10 MUST NOT re-enable zx279133-wan-ports when single-quoted in 10_disable_services!
    assert!(!r_dis.is_rc_enabled("zx279133-wan-ports"));
    assert_eq!(
        r_dis.read("/etc/backup/legacy-disabled-services.txt"),
        "aria2\ncron\ntailscale\nzx279133-wan-ports\n"
    );
    let mode = fs::metadata(r_dis.join("/etc/backup/legacy-disabled-services.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // 3. Fresh-boot PHY present with uncommitted /etc/config/wireless MUST defer S12 (NOT stamp 14!)
    let r_phy = TestRoot::new("rt-phy-defer");
    r_phy.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0");
    r_phy.setup_fresh_base_configs();
    r_phy.mkdir("/sys/class/ieee80211/phy0");
    // wireless missing/uncommitted while phy0 exists -> must defer at S12 (schema stays 11)
    let err = run_phase(r_phy.path(), Phase::Main).expect_err("expected S12 defer when phy0 present but wireless uncommitted");
    assert!(err.contains("S12 deferred"), "unexpected err: {err}");
    assert_eq!(status(r_phy.path()).unwrap().schema_version, 11);
    // Once 10-wifi-detect commits wireless, retry succeeds & configures ZWRT Wi-Fi -> schema 14!
    r_phy.setup_fresh_wifi_with_eht160();
    let rep_ok = run_phase(r_phy.path(), Phase::Main).unwrap();
    assert_eq!(rep_ok.end_schema, CURRENT_SCHEMA);
    assert_eq!(r_phy.uci("wireless").get("default_radio1", "ssid"), Some("ZWRT"));
    assert_eq!(r_phy.uci("wireless").get("default_radio1", "disabled"), Some("0"));

    // 4. R4 prerelease hyphenated version upgrade (v6.0.0-rc1 -> v6.0.0)
    let r_pre = TestRoot::new("rt-prerelease-kmods");
    r_pre.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.0-rc1");
    run_phase(r_pre.path(), Phase::Main).unwrap();
    assert!(r_pre
        .read("/etc/apk/repositories.d/g100s-kmods.list")
        .contains("/kmods/v6.0.0-rc1/packages.adb"));
    r_pre.write("/etc/zwrt_version", "6.0.0\n");
    run_phase(r_pre.path(), Phase::Main).unwrap();
    let updated = r_pre.read("/etc/apk/repositories.d/g100s-kmods.list");
    assert!(updated.contains("/kmods/v6.0.0/packages.adb"));
    assert!(!updated.contains("v6.0.0-rc1"));
}

#[test]
fn v602_wifi_cleanup_scrubs_legacy_s13_params_preserves_custom_and_syncs_mlo_backup() {
    let root = TestRoot::new("v602-wifi-clean");
    root.setup_board("zte,g100s-17n3", MTD_UNIFIED_20, 524_288, 102_400, "6.0.2");
    root.write(
        "/etc/config/ferroos",
        "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.0.1'\n",
    );
    root.write(
        "/etc/config/system",
        "config system\n\toption hostname 'FerroOS'\n\toption g100s_wifi_lowlat_v213 '1'\n\toption g100s_wifi_uapsd_v507 '1'\n",
    );
    root.mkdir("/sys/class/ieee80211/phy0");

    let legacy_s13_mu = "\
\toption he_mu_edca_ac_vo_aifsn '2'\n\
\toption he_mu_edca_ac_vo_ecwmin '3'\n\
\toption he_mu_edca_ac_vo_ecwmax '4'\n\
\toption he_mu_edca_ac_vo_timer '2'\n\
\toption he_mu_edca_ac_vi_aifsn '3'\n\
\toption he_mu_edca_ac_vi_ecwmin '4'\n\
\toption he_mu_edca_ac_vi_ecwmax '5'\n\
\toption he_mu_edca_ac_vi_timer '2'\n\
\toption he_mu_edca_ac_be_aifsn '3'\n\
\toption he_mu_edca_ac_be_ecwmin '4'\n\
\toption he_mu_edca_ac_be_ecwmax '7'\n\
\toption he_mu_edca_ac_be_timer '2'\n\
\toption he_mu_edca_ac_bk_aifsn '15'\n\
\toption he_mu_edca_ac_bk_ecwmin '6'\n\
\toption he_mu_edca_ac_bk_ecwmax '9'\n\
\toption he_mu_edca_ac_bk_timer '8'\n";

    // radio0: legacy S13 MU_EDCA + EHT40 -> MU_EDCA deleted & EHT40 normalized to EHT20.
    // radio1: user-customized MU_EDCA (be_timer='16') + tx_burst='0' + vht_txop_ps='0' ->
    //         tx_burst/vht_txop_ps deleted, custom MU_EDCA & EHT160/channel/country preserved!
    // zte_wifi7_mlo: dtim_period='1' -> '2', SSID 'Q.' & key/MLO preserved!
    let live_wireless = format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption band '2g'\n\
         \toption channel '6'\n\
         \toption htmode 'EHT40'\n\
         \toption country 'CN'\n\
         {legacy_s13_mu}\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption band '5g'\n\
         \toption channel '36'\n\
         \toption htmode 'EHT160'\n\
         \toption country 'CN'\n\
         \toption tx_burst '0'\n\
         \toption vht_txop_ps '0'\n\
         {}\n\
         config wifi-iface 'zte_wifi7_mlo'\n\
         \toption zte_owner 'zte-wifi7-v2'\n\
         \toption ifname 'zte-mld0'\n\
         \tlist device 'radio0'\n\
         \tlist device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption mlo '1'\n\
         \toption ssid 'Q.'\n\
         \toption encryption 'sae-compat'\n\
         \toption key 'MySecretPass88'\n\
         \toption dtim_period '1'\n\
         \toption uapsd '1'\n",
        legacy_s13_mu.replace("he_mu_edca_ac_be_timer '2'", "he_mu_edca_ac_be_timer '16'")
    );
    root.write("/etc/config/wireless", &live_wireless);

    // Also populate /etc/config/.zte-wifi7-original with HE40 + tx_burst='0' + dtim_period='1'
    let orig_backup = format!(
        "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE40'\n{legacy_s13_mu}\n\
         config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption tx_burst '0'\n\toption vht_txop_ps '0'\n{legacy_s13_mu}\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Q.'\n\toption dtim_period '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Q.'\n\toption dtim_period '1'\n"
    );
    root.write("/etc/config/.zte-wifi7-original/original", &orig_backup);
    root.write(
        "/etc/config/.zte-wifi7-original/aps",
        "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption dtim_period '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption dtim_period '1'\n",
    );
    root.write("/etc/config/.zte-wifi7-original/enabled", "oldhash\n");
    root.write("/etc/config/.zte-wifi7-original/owner", "oldowner\n");
    root.write("/etc/config/.zte-wifi7-original/manifest", "old  original\n");

    let rep1 = run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(rep1.end_schema, CURRENT_SCHEMA);
    assert_eq!(
        root.uci("system").get("@system[0]", "g100s_wifi_clean_v602"),
        Some("1")
    );

    let w = root.uci("wireless");
    assert_eq!(w.get("radio0", "htmode"), Some("EHT20"));
    assert_eq!(w.get("radio0", "channel"), Some("6"));
    assert_eq!(w.get("radio0", "country"), Some("CN"));
    assert_eq!(w.get("radio0", "he_mu_edca_ac_vo_aifsn"), None);
    assert_eq!(w.get("radio0", "he_mu_edca_ac_be_timer"), None);

    assert_eq!(w.get("radio1", "htmode"), Some("EHT160"));
    assert_eq!(w.get("radio1", "tx_burst"), None);
    assert_eq!(w.get("radio1", "vht_txop_ps"), None);
    // Custom MU_EDCA on radio1 strictly preserved!
    assert_eq!(w.get("radio1", "he_mu_edca_ac_be_timer"), Some("16"));

    assert_eq!(w.get("zte_wifi7_mlo", "ssid"), Some("Q."));
    assert_eq!(w.get("zte_wifi7_mlo", "key"), Some("MySecretPass88"));
    assert_eq!(w.get("zte_wifi7_mlo", "mlo"), Some("1"));
    assert_eq!(w.get("zte_wifi7_mlo", "dtim_period"), Some("2"));

    // Backup snapshot also cleaned (HE40 -> HE20, tx_burst=0 & legacy MU_EDCA deleted, dtim_period=1 -> 2)
    let cleaned_orig = root.read("/etc/config/.zte-wifi7-original/original");
    assert!(cleaned_orig.contains("option htmode 'HE20'"), "{cleaned_orig}");
    assert!(!cleaned_orig.contains("tx_burst"), "{cleaned_orig}");
    assert!(!cleaned_orig.contains("he_mu_edca_"), "{cleaned_orig}");
    assert!(cleaned_orig.contains("option dtim_period '2'"), "{cleaned_orig}");

    // Second pass is a strict no-op (even if user subsequently sets dtim_period='1' manually)
    let mut w_manual = root.uci("wireless");
    w_manual.set("zte_wifi7_mlo", "dtim_period", "1");
    w_manual.save_if_dirty().unwrap();
    run_phase(root.path(), Phase::Main).unwrap();
    assert_eq!(root.uci("wireless").get("zte_wifi7_mlo", "dtim_period"), Some("1"));
}
