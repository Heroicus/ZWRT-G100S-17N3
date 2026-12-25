# SPDX-License-Identifier: GPL-2.0-only
"""Run ferro-migrate (S05, S12, S13) on a private UCI database."""
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet


def verify_defaults(_cli=None):
    with tempfile.TemporaryDirectory(prefix="wifi-defaults-") as tmp:
        root = Path(tmp)
        for sub in ("etc/config", "proc/device-tree", "sys/class/ieee80211/phy0", "tmp/.uci"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        cfg = root / "etc/config"

        def run():
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))

        def get(key: str):
            pkg, sec, opt = key.split(".", 2)
            val = parse_uci_file(cfg / pkg).get(sec, {}).get(opt)
            if isinstance(val, list):
                return " ".join(val)
            return val

        def assert_missing(key: str):
            assert get(key) is None, (key, get(key))

        def initial(board="g100s-17n3", mode="EHT160", multiple=False):
            (root / "proc/device-tree/compatible").write_bytes(f"zte,{board}\0zte,zx279133\0".encode())
            (cfg / "system").write_text("config system\n")
            (cfg / "ferroos").write_text(
                "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n"
            )
            wlan = {
                "phy0": {
                    "path": "test/phy",
                    "info": {"bands": {"5G": {"modes": [mode]}}},
                }
            }
            if multiple:
                wlan["phy1"] = {
                    "path": "test/phy2",
                    "info": {"bands": {"5G": {"modes": [mode]}}},
                }
            (root / "etc/board.json").write_text(json.dumps({"wlan": wlan}))
            text = ""
            for i, (band, channel, width) in enumerate((("2g", 1, 20), ("5g", 36, 80))):
                text += f"""config wifi-device 'radio{i}'
\toption type 'mac80211'
\toption band '{band}'
\toption channel '{channel}'
\toption path 'test/phy'
\toption radio '{i}'
\toption htmode 'EHT{width}'
config wifi-iface 'default_radio{i}'
\toption device 'radio{i}'
\toption mode 'ap'
\toption ssid 'OpenWrt'
\toption encryption 'none'
\toption disabled '1'
"""
            (cfg / "wireless").write_text(text)
            return text

        expected_lowlat = {
            "wireless.radio0.he_mu_edca_ac_vo_aifsn": "2",
            "wireless.radio0.he_mu_edca_ac_vo_ecwmin": "3",
            "wireless.radio0.he_mu_edca_ac_vo_ecwmax": "4",
            "wireless.radio0.he_mu_edca_ac_vo_timer": "2",
            "wireless.radio0.he_mu_edca_ac_vi_aifsn": "3",
            "wireless.radio0.he_mu_edca_ac_vi_ecwmin": "4",
            "wireless.radio0.he_mu_edca_ac_vi_ecwmax": "5",
            "wireless.radio0.he_mu_edca_ac_vi_timer": "2",
            "wireless.radio0.he_mu_edca_ac_be_aifsn": "3",
            "wireless.radio0.he_mu_edca_ac_be_ecwmin": "4",
            "wireless.radio0.he_mu_edca_ac_be_ecwmax": "7",
            "wireless.radio0.he_mu_edca_ac_be_timer": "2",
            "wireless.radio0.he_mu_edca_ac_bk_aifsn": "15",
            "wireless.radio0.he_mu_edca_ac_bk_ecwmin": "6",
            "wireless.radio0.he_mu_edca_ac_bk_ecwmax": "9",
            "wireless.radio0.he_mu_edca_ac_bk_timer": "8",
            "wireless.radio0.hostapd_options": "he_twt_responder=0",
            "wireless.radio1.he_mu_edca_ac_vo_aifsn": "2",
            "wireless.radio1.he_mu_edca_ac_vo_ecwmin": "3",
            "wireless.radio1.he_mu_edca_ac_vo_ecwmax": "4",
            "wireless.radio1.he_mu_edca_ac_vo_timer": "2",
            "wireless.radio1.he_mu_edca_ac_vi_aifsn": "3",
            "wireless.radio1.he_mu_edca_ac_vi_ecwmin": "4",
            "wireless.radio1.he_mu_edca_ac_vi_ecwmax": "5",
            "wireless.radio1.he_mu_edca_ac_vi_timer": "2",
            "wireless.radio1.he_mu_edca_ac_be_aifsn": "3",
            "wireless.radio1.he_mu_edca_ac_be_ecwmin": "4",
            "wireless.radio1.he_mu_edca_ac_be_ecwmax": "7",
            "wireless.radio1.he_mu_edca_ac_be_timer": "2",
            "wireless.radio1.he_mu_edca_ac_bk_aifsn": "15",
            "wireless.radio1.he_mu_edca_ac_bk_ecwmin": "6",
            "wireless.radio1.he_mu_edca_ac_bk_ecwmax": "9",
            "wireless.radio1.he_mu_edca_ac_bk_timer": "8",
            "wireless.radio1.hostapd_options": "he_twt_responder=0",
            "wireless.radio1.tx_burst": "0",
            "wireless.radio1.vht_txop_ps": "0",
        }
        expected_ap = {
            "wireless.default_radio1.dtim_period": "1",
            "wireless.default_radio1.uapsd": "1",
        }

        for board in ("g100s-17n3", "g100p-17n3-256m", "g100p-17n6"):
            initial(board)
            run()
            assert get("wireless.radio1.htmode") == "EHT160"
            assert get("wireless.radio0.htmode") == "EHT20"
            assert "background_radar" not in (cfg / "wireless").read_text()
            for idx in (0, 1):
                assert get(f"wireless.default_radio{idx}.disabled") == "0"
                assert get(f"wireless.default_radio{idx}.ssid") == "ZWRT"
                assert get(f"wireless.default_radio{idx}.encryption") == "none"
            for key, val in {**expected_lowlat, **expected_ap}.items():
                assert get(key) == val, f"{board}: {key}"
            assert get("ferroos.migration.schema_version") == "14"
            saved = (cfg / "wireless").read_text().replace("EHT160", "EHT80")
            (cfg / "wireless").write_text(saved)
            run()
            assert (cfg / "wireless").read_text() == saved

        for field, value in (
            ("ssid 'OpenWrt'", "ssid 'Home'"),
            ("disabled '1'", "disabled '0'"),
            ("encryption 'none'", "encryption 'sae'"),
            ("type 'mac80211'", "country 'CN'\n\toption type 'mac80211'"),
            ("mode 'ap'", "mlo '1'\n\toption mode 'ap'"),
        ):
            modified = initial().replace(field, value)
            (cfg / "wireless").write_text(modified)
            run()
            assert get("wireless.radio1.htmode") == "EHT80", field
            assert get("wireless.default_radio1.ssid") != "ZWRT", field
            for key, val in expected_lowlat.items():
                assert get(key) == val, f"{field}: {key}"
            if "option mlo '1'" in modified:
                for idx in (0, 1):
                    assert get(f"wireless.default_radio{idx}.mlo") == "1"
                    assert_missing(f"wireless.default_radio{idx}.dtim_period")
                    assert_missing(f"wireless.default_radio{idx}.uapsd")
            else:
                for key, val in expected_ap.items():
                    assert get(key) == val, f"{field}: {key}"
            migrated = (cfg / "wireless").read_text()
            run()
            assert (cfg / "wireless").read_text() == migrated, field

        # Sysupgrade with user-customized lowlat/txpower preserves every custom setting
        custom = (
            initial()
            .replace("option htmode 'EHT80'", "option htmode 'EHT80'\n\toption txpower '20'\n\toption he_mu_edca_ac_be_timer '32'")
            .replace("option disabled '1'\n", "option disabled '0'\n\toption dtim_period '3'\n\toption uapsd '1'\n")
        )
        (cfg / "system").write_text("config system\n\toption g100s_wifi_mesh_init '1'\n")
        (cfg / "wireless").write_text(custom)
        run()
        assert get("wireless.radio1.txpower") == "20"
        assert get("wireless.radio1.he_mu_edca_ac_be_timer") == "32"
        assert get("wireless.default_radio1.dtim_period") == "3"
        assert get("wireless.default_radio1.uapsd") == "1"
        assert get("wireless.radio1.he_mu_edca_ac_vo_aifsn") == "2"
        after_custom = (cfg / "wireless").read_text()
        run()
        assert (cfg / "wireless").read_text() == after_custom

        for case in ("unsupported", "multiple", "out-of-band", "legacy", "other-board"):
            text = initial(
                "other" if case == "other-board" else "g100s-17n3",
                "EHT80" if case == "unsupported" else "EHT160",
                multiple=(case == "multiple"),
            )
            if case == "out-of-band":
                text = text.replace("'36'", "'149'")
            if case == "legacy":
                text = text.replace("EHT80", "HE80")
            (cfg / "wireless").write_text(text)
            run()
            assert get("wireless.radio1.htmode") == ("HE80" if case == "legacy" else "EHT80"), case
            if case == "other-board":
                assert (cfg / "wireless").read_text() == text

        # S05 firewall offload preservation
        for flags in (None, ("0", "0"), ("1", "0"), ("1", "1")):
            (cfg / "ferroos").write_text(
                "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n"
            )
            text = "config defaults\n"
            if flags:
                text += f"\toption flow_offloading '{flags[0]}'\n\toption flow_offloading_hw '{flags[1]}'\n"
            (cfg / "firewall").write_text(text)
            run()
            assert (get("firewall.@defaults[0].flow_offloading"),
                    get("firewall.@defaults[0].flow_offloading_hw")) == (flags or ("1", "1"))
    print("PASS: fresh G100 defaults, hardware capability, existing Wi-Fi and firewall settings")


if __name__ == "__main__":
    verify_defaults()
