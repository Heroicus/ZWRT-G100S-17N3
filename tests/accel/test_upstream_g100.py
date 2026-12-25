# SPDX-License-Identifier: GPL-2.0-only
"""Replay the G100 compatibility backports without changing any host interfaces."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
KPATCH = ROOT / "target/linux/zte/patches-7.3"
MSD = ROOT / "package/zte/zte-iptv-msd"
OMC = ROOT / "package/zte/zte-iptv-omcproxy"

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import run_applet


def compile_run(source):
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "test"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-D_GNU_SOURCE",
                        "-Wall", "-Wextra", "-Werror", "-I", str(MSD / "src"),
                        "-x", "c", "-", "-o", str(target)], input=source,
                       text=True, check=True, timeout=45)
        subprocess.run([target], check=True, cwd=directory, timeout=12)


def patched(name):
    """Extract a generated file from the real patch series in its actual order."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / name
        path.parent.mkdir(parents=True)
        for diff in sorted(KPATCH.glob("*.patch")):
            for block in re.split(r"(?m)(?=^--- (?:a/|/dev/null))",
                                  diff.read_text(errors="replace")):
                if f"+++ b/{name}\n" not in block:
                    continue
                proc = subprocess.run(["patch", "-p1", "-f", "-F0"], input=block,
                                      text=True, cwd=directory, capture_output=True,
                                      timeout=15)
                if proc.returncode:
                    raise AssertionError(f"{diff.name}: {proc.stdout} {proc.stderr}")
        return path.read_text()


def function(src, head):
    start = src.index(head)
    return src[start:src.index("\n}", start) + 2] + "\n"


class G100Upstream(unittest.TestCase):
    def test_pon_software_checksum(self):
        src = patched("drivers/net/ethernet/zte/zx279133-pon.c")
        block = src[src.index("ndev->hw_features ="):src.index("ndev->pcpu_stat_type")]
        compile_run(r"""
#include <assert.h>
#define NETIF_F_HW_TC 1
#define NETIF_F_RXHASH 2
#define NETIF_F_HW_VLAN_CTAG_FILTER 4
#define NETIF_F_RXCSUM 8
#define NETIF_F_SG 16
#define NETIF_F_IP_CSUM 32
#define NETIF_F_IPV6_CSUM 64
int main(void)
{
    for (unsigned int old = 0; old <= 1; old++) {
        struct eth { unsigned int is_zx279132; } e = { old };
        struct pon { struct eth *eth; } p = { &e }, *pon = &p;
        struct dev { unsigned int hw_features, features, vlan_features; } d, *ndev = &d;
""" + block + r"""
        /* 737 enables NETIF_F_SG (16) for GSO/bridge propagation while keeping HW TX csum off. */
        assert(d.hw_features == (old ? 23U : 31U));
        assert(d.features == d.hw_features);
        assert(d.vlan_features == (old ? 16U : 24U));
        assert(!(d.hw_features & (NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM)));
        assert(!(d.vlan_features & (NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM)));
    }
}
""")

    def test_gc_preserves_teardown_race(self):
        # ZFP V4.0 replaces the 761 kick_gc workaround in 300/317 with an explicit
        # NF_FLOW_WANT_DEL lock-free handoff loop inside flow_offload_work_handler().
        p317 = (KPATCH / "317-netfilter-flowtable-sqm-learn.patch").read_text()
        offload_part = p317[p317.index("--- a/net/netfilter/nf_flow_table_offload.c"):]
        idx = offload_part.index("+\tfor (;;) {\n+\t\tif (offload->cmd != FLOW_CLS_DESTROY")
        block = offload_part[idx:idx + 1200]
        self.assertIn("offload->cmd != FLOW_CLS_DESTROY", block)
        self.assertIn("test_and_clear_bit(NF_FLOW_WANT_DEL", block)
        self.assertIn("set_bit(NF_FLOW_HW_DYING", block)
        self.assertIn("clear_bit(NF_FLOW_PENDING", block)
        self.assertIn("test_and_set_bit(NF_FLOW_PENDING", block)

    def test_reconnect_only_rearms_confirmed_loss(self):
        # ZFP V4.0 generalizes 762 into universal zx201_rj45_sync_work_fn (2500BASE-X + SGMII).
        src = patched("drivers/mfd/zx279201.c")
        program = src[src.index("static void zx201_rj45_sync_work_fn("):
                      src.index("static void zx201_cleanup_rj45_notifier(")]
        self.assertNotIn("ZX201_PON_", program)
        cleanup = function(src, "static void zx201_cleanup_rj45_notifier(")
        self.assertLess(cleanup.index("unregister_netdevice_notifier"),
                        cleanup.index("cancel_work_sync"))
        self.assertLess(cleanup.index("cancel_work_sync"), cleanup.index("of_node_put"))
        compile_run(r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#define BIT(n) (1U << (n))
#define ZX201_INNERPORT_STATUS 0x0b0021
#define ZX201_INNERPORT_XMAC3_LINK BIT(1)
typedef int phy_interface_t;
#define PHY_INTERFACE_MODE_2500BASEX 4
#define PHY_INTERFACE_MODE_SGMII 5
#define PHY_INTERFACE_MODE_1000BASEX 6
#define SPEED_2500 2500
#define SPEED_1000 1000
#define DUPLEX_FULL 1
#define DUPLEX_HALF 0
#define NETDEV_CHANGE 1
#define NETDEV_DOWN 2
#define NETDEV_UP 3
#define NOTIFY_DONE 0
struct notifier_block { int unused; };
struct work_struct { int scheduled; };
struct device { int unused; };
struct spi_device { struct device dev; };
struct node { int unused; };
struct regmap { int up, verify_err, reconfig_err, reconfigs, reads; };
struct net_device { struct phy_device *phydev; int running, carrier; };
struct phy_device {
    struct { struct { struct node *of_node; } dev; } mdio;
    int lock, link, interface, speed, duplex;
    struct net_device *attached_dev;
};
struct zx201_bus {
    struct spi_device *spi;
    struct regmap *regmap;
    struct node *rj45_phy_np;
    struct notifier_block netdev_nb;
    struct work_struct rj45_sync_work;
    int rj45_lock;
    phy_interface_t rj45_cur_iface;
    int rj45_cur_speed, rj45_cur_duplex;
    bool rj45_cur_sgmii_an;
    int rj45_link_dropped;
    bool sfp_active; /* SFP combo mux active: RJ45 sync must stay idle */
};
static struct phy_device phy;
static struct phy_device *of_phy_find_device(struct node *np)
{
    return np == phy.mdio.dev.of_node ? &phy : NULL;
}
static bool zx201_phy_uses_sgmii_an(struct phy_device *p) { (void)p; return true; }
#define phy_modes(m) ((void)(m), "mode")
static int atomic_xchg(int *v, int n) { int old = *v; *v = n; return old; }
#define atomic_set(v,n) (*(v) = (n))
#define READ_ONCE(x) (x)
#define mutex_lock(p) assert(!(*(p))++)
#define mutex_unlock(p) assert(!(--(*(p))))
#define put_device(d) ((void)0)
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
#define netdev_notifier_info_to_dev(p) (p)
#define netif_running(d) ((d)->running)
#define netif_carrier_ok(d) ((d)->carrier)
#define schedule_work(w) ((w)->scheduled++)
#define dev_warn(...) ((void)0)
#define dev_info(...) ((void)0)
static int regmap_read(struct regmap *map, int reg, unsigned *v)
{
    assert(!phy.lock && reg == ZX201_INNERPORT_STATUS);
    map->reads++;
    *v = map->up ? ZX201_INNERPORT_XMAC3_LINK : 0;
    return map->verify_err;
}
static int zx201_configure_rj45_port(struct device *dev, struct regmap *map,
                                     phy_interface_t iface, int speed,
                                     int duplex, bool sgmii_an, bool rearm)
{
    (void)dev; (void)iface; (void)speed; (void)duplex; (void)sgmii_an;
    assert(!phy.lock && rearm);
    map->reconfigs++;
    if (map->reconfig_err)
        return map->reconfig_err;
    map->up = 1;
    return 0;
}
""" + program + r"""
int main(void)
{
    struct spi_device spi = {0};
    struct node node = {0}, foreign = {0};
    struct regmap regs = {.up = 1};
    struct net_device net = {.phydev = &phy, .running = 1, .carrier = 1};
    struct zx201_bus bus = {
        .spi = &spi, .rj45_phy_np = &node, .regmap = &regs,
        .rj45_cur_iface = PHY_INTERFACE_MODE_2500BASEX,
        .rj45_cur_speed = SPEED_2500, .rj45_cur_duplex = DUPLEX_FULL,
    };
    phy.attached_dev = &net;
    phy.interface = PHY_INTERFACE_MODE_2500BASEX;
    phy.speed = SPEED_2500;
    phy.duplex = DUPLEX_FULL;
    phy.link = true;
    phy.mdio.dev.of_node = &foreign;
    zx201_netdev_event(&bus.netdev_nb, NETDEV_DOWN, &net);
    assert(!bus.rj45_link_dropped);
    phy.mdio.dev.of_node = &node;
    zx201_netdev_event(&bus.netdev_nb, NETDEV_DOWN, &net);
    assert(bus.rj45_link_dropped && !bus.rj45_sync_work.scheduled);
    zx201_netdev_event(&bus.netdev_nb, NETDEV_UP, &net);
    assert(bus.rj45_sync_work.scheduled && !regs.reads);
    /* 2500BASE-X with XMAC3 link already up: 0 reconfig writes. */
    zx201_rj45_sync_work_fn(&bus.rj45_sync_work);
    assert(!bus.rj45_link_dropped && !regs.reconfigs && regs.reads == 1);
    /* Link drop + XMAC3 link lost -> triggers re-arm; failure re-arms flag. */
    net.carrier = 0;
    zx201_netdev_event(&bus.netdev_nb, NETDEV_CHANGE, &net);
    assert(bus.rj45_link_dropped);
    net.carrier = 1;
    regs.up = 0;
    regs.reconfig_err = -EIO;
    zx201_rj45_sync_work_fn(&bus.rj45_sync_work);
    assert(bus.rj45_link_dropped && regs.reconfigs == 1);
    regs.reconfig_err = 0;
    zx201_rj45_sync_work_fn(&bus.rj45_sync_work);
    assert(!bus.rj45_link_dropped && regs.up && regs.reconfigs == 2);
    /* Steady state: no redundant reconfig. */
    zx201_rj45_sync_work_fn(&bus.rj45_sync_work);
    assert(regs.reconfigs == 2);
    /* Mode switch to SGMII 1000M reconfigures cleanly. */
    phy.interface = PHY_INTERFACE_MODE_SGMII;
    phy.speed = SPEED_1000;
    zx201_rj45_sync_work_fn(&bus.rj45_sync_work);
    assert(regs.reconfigs == 3 && bus.rj45_cur_iface == PHY_INTERFACE_MODE_SGMII);
    return 0;
}
""")

    def test_iptv_disabled_and_interface_guards(self):
        for init_path in (MSD / "files/zte-iptv-msd.init", OMC / "files/zte-iptv-omcproxy.init"):
            subprocess.run(["sh", "-n", str(init_path)], check=True)
        cfg = (MSD / "files/zte-iptv-msd.config").read_text()
        self.assertIn("option enabled '0'", cfg)
        self.assertIn("option igmp_iface 'auto'", cfg)
        msd_init = (MSD / "files/zte-iptv-msd.init").read_text()
        self.assertIn("/usr/sbin/zte-iptv-ctl msd-init triggers", msd_init)
        self.assertIn("/usr/sbin/zte-iptv-ctl msd-init prepare", msd_init)
        self.assertIn("/usr/sbin/zte-iptv-msd --from-state /var/run/zte-iptv-msd/runtime.cfg", msd_init)
        omc_init = (OMC / "files/zte-iptv-omcproxy.init").read_text()
        self.assertIn("/usr/sbin/zte-iptv-ctl omc-init triggers", omc_init)
        self.assertIn("/usr/sbin/zte-iptv-ctl omc-init prepare", omc_init)
        self.assertIn("/usr/sbin/zte-iptv-omcproxy --from-state /var/run/zte-iptv-omcproxy/runtime.cfg", omc_init)

        # Exercise REAL compiled Rust `zte-iptv-ctl {msd,omc}-init` under isolated ZTE_SYSROOT:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("etc/config", "var/lock", "sys/class/net/wan", "sys/class/net/pppoe-wan",
                        "sys/class/net/br-lan", "sys/class/net/eth_pub"):
                (root / sub).mkdir(parents=True, exist_ok=True)
            (root / "etc/config/network").write_text(
                "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.100.1'\n\n"
                "config interface 'wan'\n\toption device 'pppoe-wan'\n\n"
                "config interface 'isp_pub'\n\toption device 'eth_pub'\n"
            )
            (root / "etc/config/firewall").write_text(
                "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'isp_pub'\n"
            )
            env = dict(os.environ, ZTE_SYSROOT=str(root))

            # 1. Disabled config -> empty triggers (zero network reload trigger!) and exit 10 standby
            (root / "etc/config/zte_msd").write_text(cfg)
            (root / "etc/config/zte_omcproxy").write_text("config omcproxy 'main'\n\toption enabled '0'\n")
            self.assertEqual(run_applet("zte-iptv-ctl", "msd-init", "triggers", env=env).stdout, "")
            self.assertEqual(run_applet("zte-iptv-ctl", "omc-init", "triggers", env=env).stdout, "")
            self.assertEqual(run_applet("zte-iptv-ctl", "msd-init", "prepare", check=False, env=env).returncode, 10)
            self.assertEqual(run_applet("zte-iptv-ctl", "omc-init", "prepare", check=False, env=env).returncode, 10)

            # 2. Public WAN guard: mcast_iface/igmp_iface/ucast_iface pointing at wan, pppoe-wan,
            #    or firewall `wan` zone member `isp_pub`/`eth_pub` MUST be refused (exit 10, no runtime.cfg)!
            for bad_iface in ("wan", "pppoe-wan", "isp_pub", "eth_pub"):
                with self.subTest(public_wan=bad_iface):
                    (root / "etc/config/zte_msd").write_text(
                        "config msd 'main'\n\toption enabled '1'\n\toption bind_scope 'lan'\n"
                        f"\toption mcast_iface '{bad_iface}'\n\toption igmp_iface '{bad_iface}'\n"
                        f"\toption ucast_iface '{bad_iface}'\n"
                    )
                    res_m = run_applet("zte-iptv-ctl", "msd-init", "prepare", check=False, env=env)
                    self.assertEqual(res_m.returncode, 10)
                    self.assertFalse((root / "var/run/zte-iptv-msd/runtime.cfg").exists())

                    (root / "etc/config/zte_omcproxy").write_text(
                        "config omcproxy 'main'\n\toption enabled '1'\n"
                        f"\toption uplink '{bad_iface}'\n\tlist downlink 'lan'\n"
                    )
                    res_o = run_applet("zte-iptv-ctl", "omc-init", "prepare", check=False, env=env)
                    self.assertEqual(res_o.returncode, 10)
                    self.assertFalse((root / "var/run/zte-iptv-omcproxy/runtime.cfg").exists())

    def test_iptv_rust_daemons_replace_legacy_c_and_fail_closed(self):
        # Legacy C sources & shell zte-iptv-ctl were retired in Wave 2 pure-Rust consolidation
        self.assertFalse((MSD / "src/zte_iptv_msd.c").exists())
        self.assertFalse((OMC / "src/zte_iptv_omcproxy.c").exists())
        self.assertFalse((ROOT / "package/zte/luci-app-zte-iptv/root/usr/sbin/zte-iptv-ctl").exists())

        # Compiled Rust daemons fail closed on missing or invalid `--from-state` files
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = root / "does-not-exist.cfg"
            bad_msd = root / "bad-msd.cfg"
            bad_msd.write_text("bind_ip=not-an-ip\nbind_port=4022\n", encoding="utf-8")
            bad_omc = root / "bad-omc.cfg"
            bad_omc.write_text("up_name=\ndown_names=\n", encoding="utf-8")

            for applet, state_path in (
                ("zte-iptv-msd", missing),
                ("zte-iptv-msd", bad_msd),
                ("zte-iptv-omcproxy", missing),
                ("zte-iptv-omcproxy", bad_omc),
            ):
                with self.subTest(applet=applet, state=state_path.name):
                    res = run_applet(applet, "--from-state", str(state_path), check=False)
                    self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
