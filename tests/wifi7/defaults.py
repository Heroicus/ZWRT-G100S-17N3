# SPDX-License-Identifier: GPL-2.0-only
"""Run the board's first-boot scripts on a private UCI database."""
import os
from pathlib import Path
import subprocess
import tempfile

SCRIPTS = Path(__file__).resolve().parents[2] / "target/linux/zte/zx279133/base-files/etc/uci-defaults"


def verify_defaults(cli):
    with tempfile.TemporaryDirectory(prefix="wifi-defaults-") as tmp:
        root = Path(tmp)
        for sub in ("etc/config", "proc/device-tree", "tmp/.uci", "delta", "overrides"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        cfg = root / "etc/config"
        shim = root / "uci"
        shim.write_text(f'#!/bin/sh\nexec "{cli}" -c "{cfg}" -t "{root}/delta" -C "{root}/overrides" "$@"\n')
        shim.chmod(0o755)
        (root / "etc/board.json").touch()
        filt = root / "jsonfilter"
        filt.write_text('#!/bin/sh\ncase "$4" in *.path) cat phy;; *) cat modes;; esac\n')
        filt.chmod(0o755)
        env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
        script = (SCRIPTS / "96-g100s-wifi-mesh").read_text()
        for prefix in ("/etc/", "/rom/", "/sys/", "/proc/", "/sbin/", "/tmp/"):
            script = script.replace(prefix, "./" + prefix[1:])
        # Use relative paths inside the isolated tree. No real boot scripts run.
        def run(code=script):
            subprocess.run(["sh", "-c", code], cwd=root, env=env, check=True, timeout=8)
        def get(key):
            return subprocess.check_output([shim, "-q", "get", key], cwd=root, env=env, text=True).strip()
        def initial(board="g100s-17n3", mode="EHT160"):
            (root / "proc/device-tree/compatible").write_bytes(f"zte,{board}\0zte,zx279133\0".encode())
            (cfg / "system").write_text("config system\n")
            (root / "phy").write_text("test/phy\n")
            (root / "modes").write_text(mode + "\n")
            text = ""
            for i, (band, channel, width) in enumerate((("2g", 1, 20), ("5g", 36, 80))):
                text += f"""config wifi-device 'radio{i}'
 option type 'mac80211'
 option band '{band}'
 option channel '{channel}'
 option path 'test/phy'
 option radio '{i}'
 option htmode 'EHT{width}'
config wifi-iface 'default_radio{i}'
 option device 'radio{i}'
 option mode 'ap'
 option ssid 'OpenWrt'
 option encryption 'none'
 option disabled '1'
"""
            (cfg / "wireless").write_text(text)
            return text

        for board in ("g100s-17n3", "g100p-17n3-256m"):
            initial(board)
            run()
            assert get("wireless.radio1.htmode") == "EHT160"
            assert get("wireless.radio0.htmode") == "EHT20"
            for idx in (0, 1):
                assert get(f"wireless.default_radio{idx}.disabled") == "1"
                assert get(f"wireless.default_radio{idx}.ssid") == "OpenWrt"
            saved = (cfg / "wireless").read_text().replace("EHT160", "EHT80")
            (cfg / "wireless").write_text(saved)
            run()
            assert (cfg / "wireless").read_text() == saved

        for field, value in (("ssid 'OpenWrt'", "ssid 'Home'"), ("disabled '1'", "disabled '0'"),
                             ("encryption 'none'", "encryption 'sae'"), ("type 'mac80211'", "country 'CN'\n option type 'mac80211'"),
                             ("mode 'ap'", "mlo '1'\n option mode 'ap'")):
            modified = initial().replace(field, value)
            (cfg / "wireless").write_text(modified)
            run()
            assert (cfg / "wireless").read_text() == modified, field
        for case in ("unsupported", "multiple", "out-of-band", "legacy", "staged", "other-board"):
            text = initial("other" if case == "other-board" else "g100s-17n3",
                           "EHT80" if case == "unsupported" else "EHT160")
            if case == "multiple":
                (root / "phy").write_text("test/phy\ntest/phy2\n")
            if case == "out-of-band":
                text = text.replace("'36'", "'149'")
            if case == "legacy":
                text = text.replace("EHT80", "HE80")
            if case == "staged":
                (root / "tmp/.uci/wireless").write_text("pending\n")
            (cfg / "wireless").write_text(text)
            run()
            assert get("wireless.radio1.htmode") == ("HE80" if case == "legacy" else "EHT80"), case
            if case in ("staged", "other-board"):
                assert (cfg / "wireless").read_text() == text
            (root / "tmp/.uci/wireless").unlink(missing_ok=True)

        defaults = (SCRIPTS / "95-g100s-17n3-defaults").read_text()
        block = defaults[defaults.index("# Never undo an explicit offload"):defaults.index('if [ "$(uci -q get dhcp.')]
        for flags in (None, ("0", "0"), ("1", "0"), ("1", "1")):
            text = "config defaults\n"
            if flags:
                text += f" option flow_offloading '{flags[0]}'\n option flow_offloading_hw '{flags[1]}'\n"
            (cfg / "firewall").write_text(text)
            run(block)
            assert tuple(get("firewall.@defaults[0]." + k) for k in
                         ("flow_offloading", "flow_offloading_hw")) == (flags or ("1", "1"))
    print("PASS: fresh G100 defaults, hardware capability, existing Wi-Fi and firewall settings")
