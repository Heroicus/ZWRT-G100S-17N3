#!/usr/bin/env python3
"""Real UCI parser and production shell with isolated wireless files and mocked iw/wifi."""
from pathlib import Path
import argparse
import hashlib
import fcntl
import json
import os
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "package/zte/luci-app-zte-sqm/root/usr/sbin/zte-wifi7"
UCI_URL = "https://sources.openwrt.org/uci-2025.12.02~66127cd7.tar.zst"
UCI_SHA = "ff23a9825aeac8da14a7142e985d598043c0287a463279f24863c580622bf18d"

BASE = r"""# Original user AP configuration
config wifi-device 'lowradio'
 option type 'mac80211'
 option path 'test/phy'
 option band '2g'
 option radio '0'
 option htmode 'EHT20'

config wifi-device 'highradio'
 option type 'mac80211'
 option path 'test/phy'
 option band '5g'
 option radio '1'
 option htmode 'EHT80'

config wifi-iface
 option mode 'ap'
 option device 'lowradio'
 option network 'lan'
 option encryption 'psk2'
 option ssid 'Example-IoT'

config wifi-iface
 option mode 'ap'
 option device 'highradio'
 option network 'lan'
 option encryption 'sae-mixed'
 option ssid 'Home'\''s "test"'
 option key 'fixture'\''$home\test!#&'
 option ieee80211r '1'
"""

def fixture_addr(value):
    return ":".join(f"{b:02x}" for b in bytes([2,0,0,0,0,value]))


SEED = fixture_addr(77)
PREFIX = hashlib.sha256(("zte-wifi7-v1:" + SEED).encode()).hexdigest()[:8]
def candidate(value):
    return ":".join(f"{b:02x}" for b in bytes.fromhex("02" + PREFIX) + bytes([value]))


BASE = BASE.replace(" option device 'highradio'", f" option device 'highradio'\n option macaddr '{SEED}'")
BASE = BASE.replace(" option device 'lowradio'", f" option device 'lowradio'\n option macaddr '{candidate(0)}'")


IW = """#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = dev ]; then
    echo 'phy#0
 Interface phy0-ap0
  type AP
  channel 1 (2412 MHz), width: 20 MHz
 Interface phy0-ap1
  type AP
  channel 149 (5745 MHz), width: 80 MHz'
    exit 0
fi
[ "$*" = "dev zte-mld0 info" ] && [ -e live ] || exit 1
echo 'Interface zte-mld0
    type AP
    MLD with links:
     - link ID  0 link addr omitted
       channel 1 (2412 MHz), width: 20 MHz'
[ -e partial ] || echo ' - link ID  1 link addr omitted
       channel 149 (5745 MHz), width: 80 MHz'
exit 0
"""

WIFI = """#!/bin/sh
[ "$*" = reload ] || exit 2
echo reload >> calls
if [ -e fail ]; then rm fail; exit 1; fi
if [ -e conflict ]; then echo '# concurrent edit' >> etc/config/wireless; exit 1; fi
if grep -q 'zte_wifi7_mlo' etc/config/wireless; then touch live; else rm -f live; fi
exit 0
"""

LOCK = """#!/usr/bin/env python3
import fcntl,sys
try:
    fcntl.flock(int(sys.argv[2]),fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
"""


def build_uci(directory):
    src = directory / "src"
    src.mkdir()
    archive = directory / "source.tar.zst"
    subprocess.run(["curl", "-fsSL", "--max-time", "30", UCI_URL, "-o", archive], check=True)
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == UCI_SHA
    subprocess.run(["tar", "-xf", archive, "--strip-components=1", "-C", src], check=True)
    (src / "uci_config.h").touch()
    subprocess.run(["cc", "-std=gnu99", "-I.", "-o", directory / "uci", "libuci.c", "file.c",
                    "util.c", "delta.c", "parse.c", "cli.c"], check=True, cwd=src)


def test(base, cli):
    if cli:
        (base / "uci").symlink_to(cli)
    else:
        build_uci(base)
    for d in ["etc/config", "tmp/.uci", "var/run/rpcd/uci-session", "sys/class/net"]:
        (base / d).mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PATH=str(base) + ":" + os.environ["PATH"])
    program = SCRIPT.read_text()
    for root in ["/tmp/", "/etc/config", "/var/run/", "/sys/class/"]:
        program = program.replace(root, str(base) + root)
    (base / "sys/class/net/ethernet").mkdir()
    (base / "sys/class/net/ethernet/address").write_text(candidate(1).upper() + "\n")
    (base / "sys/class/ieee80211/phy0").mkdir(parents=True)
    (base / "sys/class/ieee80211/phy0/addresses").write_text(candidate(2) + "\n")
    for name, text in {"iw":IW, "wifi":WIFI, "flock":LOCK,
                       "ubus":"""#!/bin/sh\necho '"mld_set": {}'\n""", "sleep":"#!/bin/sh\nexit 0\n", "run":program}.items():
        (base / name).write_text(text)
        (base / name).chmod(0o700)
    cfg = base / "etc/config/wireless"
    cfg.write_text(BASE)

    def call(*args):
        proc = subprocess.run([base / "run", *args], cwd=base, env=env, text=True,
                              capture_output=True, check=True, timeout=12)
        assert not proc.stderr and "fixture" not in proc.stdout
        assert SEED not in proc.stdout and candidate(0)[:14] not in proc.stdout.lower()
        return json.loads(proc.stdout)

    def wait():
        for _ in range(80):
            m = call("status")["mlo"]
            if not m["pending"]:
                return m
            time.sleep(.04)
        raise AssertionError("worker did not finish")

    def switch(value):
        result = call("set-mlo", str(value))
        assert result["ok"] and result["mlo"]["pending"], result
        return wait()

    def get(option):
        return subprocess.check_output([base / "uci", "-q", "-c", cfg.parent, "get",
                                        "wireless." + option], text=True).rstrip("\n")

    first = wait()
    assert first["supported"] and first["ssid"] == """Home's "test"-MLO""", first
    with (base / "var/run/zte-wifi7/lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert call("status")["mlo"]["pending"]
        assert not call("set-mlo", "1")["ok"]
        assert cfg.read_text() == BASE
    assert not call("set-mlo", "invalid")["ok"]
    assert not call("set-mlo", "1", "ignored")["ok"]
    enabled = switch(1)
    assert enabled["managed"] and enabled["active"] and enabled["links"] == 2, enabled
    assert cfg.read_text().startswith(BASE)
    def addresses():
        return [get("zte_wifi7_mlo.macaddr"), *get("zte_wifi7_mlo.radio_macaddr").split()]

    chosen = addresses()
    assert chosen == [candidate(i) for i in [3, 4, 5]]
    assert len(set(chosen)) == 3 and all(int(v[:2], 16) & 3 == 2 for v in chosen)
    assert get("@wifi-iface[0].macaddr") == candidate(0)
    assert get("@wifi-iface[1].macaddr") == SEED
    assert get("zte_wifi7_mlo.key") == get("@wifi-iface[1].key")
    for name, value in {"encryption":"sae", "ieee80211w":"2", "ieee80211r":"0",
                        "device":"lowradio highradio", "mlo":"1", "sae_ext_key":"1",
                        "gcmp256":"1", "network":"lan"}.items():
        assert get("zte_wifi7_mlo." + name) == value
    assert get("@wifi-iface[1].ieee80211r") == "1"
    assert not call("set-mlo","1")["mlo"]["pending"]
    iw = base / "iw"
    for bad in [IW.replace("ID  1", "ID  0"), IW.replace("5745 MHz", "2417 MHz"),
                IW.replace("type AP", "type managed")]:
        iw.write_text(bad)
        assert not wait()["active"]
    iw.write_text(IW)
    assert not switch(0)["managed"]
    assert cfg.read_text() == BASE
    assert get("@wifi-iface[0].ssid") == "Example-IoT"
    assert get("@wifi-iface[1].ieee80211r") == "1"
    assert (base / "calls").read_text().count("reload") == 2
    assert switch(1)["active"]
    assert addresses() == chosen
    # A previously generated interface without pinned addresses must remain removable.
    cfg.write_text(BASE + "\n".join(line for line in cfg.read_text()[len(BASE):].splitlines()
                                     if "macaddr" not in line) + "\n")
    assert wait()["managed"]
    assert not switch(0)["managed"]
    assert cfg.read_text() == BASE
    # Do not allocate a live wireless link address, even when absent in /sys/class/net.
    iw.write_text(IW.replace("phy#0", "phy#0\n - link ID  3 link addr " + candidate(3)))
    assert switch(1)["active"]
    assert addresses() == [candidate(i) for i in [4, 5, 6]]
    assert not switch(0)["managed"]
    iw.write_text(IW)
    for sample in [
        BASE.replace("EHT20","HE20"), BASE.replace("radio '1'","radio '0'"),
        BASE.replace("sae-mixed","none"), BASE.replace("sae-mixed","psk2"),
        BASE + "\nconfig wifi-iface 'user_mld'\n option mlo '1'\n",
        BASE + "\nconfig wifi-iface 'zte_wifi7_mlo'\n option mlo '1'\n",
        BASE + "\nconfig wifi-iface 'other'\n option ifname 'zte-mld0'\n",
        BASE.replace("option ssid 'Example-IoT'", r"""option ssid 'Home'\''s "test"-MLO'""")
    ]:
        cfg.write_text(sample)
        assert not call("set-mlo", "1")["ok"]
        assert cfg.read_text() == sample
    cfg.write_text(BASE)
    for name in ["tmp/.uci/wireless","var/run/rpcd/uci-session/network"]:
        delta=base / name
        delta.write_text("pending")
        assert not call("set-mlo","1")["ok"]
        assert cfg.read_text() == BASE and delta.read_text() == "pending"
        delta.unlink()
    for name in ["fail", "partial"]:
        (base/name).touch()
        result=switch(1)
        assert result["last_error"] and not result["managed"],result
        assert cfg.read_text() == BASE
        (base/name).unlink(missing_ok=True)
    assert switch(1)["active"]
    # Simulate a separate LuCI commit that reformats the file and adds a new BSS.
    cfg.write_text(cfg.read_text().replace("# BEGIN zte-wifi7-v1", "") +
                   "\nconfig wifi-iface 'custom'\n option ssid 'unrelated'\n")
    (base/"fail").touch()
    failed=switch(0)
    assert failed["last_error"] and failed["active"]
    assert not switch(0)["managed"]
    assert get("custom.ssid") == "unrelated"
    (base/"conflict").touch()
    failed = switch(1)
    assert failed["last_error"] and "# concurrent edit" in cfg.read_text()
    assert not list((base / "tmp").glob("zte-wifi7.*"))
    print("PASS: MLO UCI, credentials, ownership, conflicts, async readback and rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--uci", type=Path, help="path to host UCI CLI")
    parser.add_argument("--build-uci", action="store_true", help="download and build pinned OpenWrt UCI for tests")
    options = parser.parse_args()
    cli = options.uci or shutil.which("uci")
    if not options.build_uci and not cli:
        parser.error("use --uci PATH or --build-uci")
    with tempfile.TemporaryDirectory(prefix="mlo-test-") as work:
        test(Path(work), None if options.build_uci else Path(cli).resolve())
