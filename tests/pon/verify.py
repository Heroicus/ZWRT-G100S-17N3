"""Offline checks. No PON driver, live ubus or device credentials required."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import run_applet
from manager import verify_manager

TOOLS = ROOT / "package/zte/zte-pon-tools"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def verify_driver_fields(work):
    # Extract the project's UAPI only. No kernel or device access.
    patch = ROOT / "target/linux/zte/patches-7.3/420-net-zx279133-pon.patch"
    block = patch.read_text().split("+++ b/include/uapi/linux/zte_pon.h\n", 1)[1]
    header = "\n".join(line[1:] for line in block.split("--- /dev/null", 1)[0].splitlines()
                       if line.startswith("+"))
    inc = work / "linux"
    inc.mkdir()
    (inc / "zte_pon.h").write_text(header + "\n")
    if sys.platform == "darwin":
        (inc / "ioctl.h").write_text("#include <sys/ioctl.h>\n")
        (inc / "types.h").write_text(
            "#include <stdint.h>\ntypedef uint8_t __u8; typedef uint16_t __u16; "
            "typedef int16_t __s16; typedef uint32_t __u32; typedef uint64_t __u64;\n")
    run("cc", "-std=c11", "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-I", work,
        "-fsyntax-only", TOOLS / "src/ponctl.c", TOOLS / "src/pon_shm.c",
        TOOLS / "src/epon_oam.c", TOOLS / "src/main.c",
        TOOLS / "src/uci_cfg.c", TOOLS / "src/omci_flow.c")
    run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wshadow", "-Wformat=2",
        "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-I", work, "-I", TOOLS / "src",
        "-fsyntax-only", TOOLS / "src/epon_oam.c", TOOLS / "src/ponctl.c")
    binary = work / "epon_oam_test"
    run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_GNU_SOURCE",
        "-D_DARWIN_C_SOURCE", "-I", work, "-I", TOOLS / "src",
        ROOT / "tests/pon/epon_oam_test.c", TOOLS / "src/epon_oam.c",
        "-lm", "-o", binary)
    run(binary)
    print("PASS: CTC 3.0 10G-EPON Sym OAM discovery, 7B confirm, LOID 0x05, 9B churning, Cap-1/2/3 & Port VLAN")
    binary = work / "fec"
    run("cc", "-std=c11", "-Wall", "-Wextra", "-I", work, "-I", TOOLS / "src",
        ROOT / "tests/pon/fec.c", "-o", binary)
    run(binary)
    print("PASS: EPON directional FEC flags, missing and inconsistent ioctl snapshots")
    binary = work / "links"
    linker = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    run("cc", "-std=c11", "-D_GNU_SOURCE", "-D_DARWIN_C_SOURCE", "-ffunction-sections",
        "-I", work, "-I", TOOLS / "src", ROOT / "tests/pon/links.c",
        TOOLS / "src/ux3326s_fttr.c", linker, "-lm", "-o", binary)
    samples = subprocess.check_output([binary], cwd=work, text=True)
    disabled, locked, legacy, zero, invalid = [json.loads(line) for line in samples.splitlines()]
    for sample in (disabled, locked, legacy, invalid):
        assert not sample["onu_counts_valid"] and sample["onu_online"] is None and sample["onu_total"] is None
    for sample in (disabled, locked):
        assert sample["zx279201"]["ready"] is None and sample["zx279201"]["tx_disable"] is None
    assert disabled["zx279201"]["serdes_enabled"] is False and disabled["zx279201"]["rx_los"] is True
    assert all(locked["zx279201"][key] is True for key in
               ("serdes_enabled", "pll_locked", "cdr_locked", "urxr_init_done", "udbr_init_done"))
    assert legacy["zx279201"]["ready"] is True and legacy["zx279201"]["tx_disable"] is None
    assert zero["onu_counts_valid"] and zero["onu_online"] == 0 and zero["onu_total"] == 2
    assert zero["zx279201"]["tx_disable"] is False
    print("PASS: FTTR SPI status, independent TX and ONU validity, missing or malformed snapshots")
    print("PASS: ZX279201 SPI compatibility, backbone, 2500BASE-X, RJ45 and legacy fallback")


def verify():
    run("node", ROOT / "tests/pon/pages.cjs")
    run("node", ROOT / "tests/pon/olt_ui.cjs")
    run("node", ROOT / "tests/pon/multidial_ui.cjs")
    # /usr/sbin/zte-pon-mgr is now a pure-Rust applet inside zte-core; legacy shell copy must stay deleted.
    assert not (ROOT / "package/zte/luci-app-zte-pon/root/usr/sbin/zte-pon-mgr").exists()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        binary = work / "shm"
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-I", TOOLS / "src",
            TOOLS / "tests/test_pon_shm.c", "-o", binary)
        run(binary)
        verify_driver_fields(work)
        verify_manager(work, TOOLS / "files/zte-pond.init")

        # Exercise pure-Rust `zte-pon-mgr capabilities` against synthetic DT / calibration / UCI sysroot
        sysroot = work / "sysroot"
        (sysroot / "etc/config").mkdir(parents=True)
        (sysroot / "var/run").mkdir(parents=True)
        dt_dir = work / "dt"
        dt_dir.mkdir()
        env = dict(os.environ, ZTE_SYSROOT=str(sysroot), ZTE_PON_DT_DIR=str(dt_dir))
        modes = dt_dir / "zte,supported-pon-modes"
        for raw, expected in [
            (b"xgpon\0" b"10gepon\0", ["xgpon", "10gepon_asym"]),
            (b"gpon,xgpon,invalid,gpon,xgspon", ["gpon", "xgpon", "xgspon"]),
            (b"epon,10gepon_sym", ["epon", "10gepon_sym"]),
            (b"xgpon\0xgspon\0" b"10g-epon\0", ["xgpon", "xgspon", "10gepon_sym"]),
        ]:
            modes.write_bytes(raw)
            res = run_applet("zte-pon-mgr", "capabilities", env=env)
            assert json.loads(res.stdout)["supported_modes"] == expected
        modes.unlink()

        (sysroot / "var/run/zte-pon-calib.state").write_text(
            "calib_chip=GN28L96\ncalib_requested_mode=10gepon_sym\n"
        )
        caps = json.loads(run_applet("zte-pon-mgr", "capabilities", env=env).stdout)
        assert caps["symmetric_10g"] and {"xgspon", "10gepon_sym"} <= set(caps["supported_modes"])
        print("PASS: GN28L96 symmetric capabilities and distinct mode names")

        (sysroot / "var/run/zte-pon-calib.state").unlink()
        (sysroot / "etc/config/pon").write_text("config pon 'main'\n\toption symmetric_10g '1'\n")
        sym_cap = json.loads(run_applet("zte-pon-mgr", "capabilities", env=env).stdout)
        assert sym_cap["symmetric_10g"] is True and "10gepon_sym" in sym_cap["supported_modes"]
        print("PASS: PON mode selection from synthetic device trees and symmetric_10g UCI override")

        init_src = (TOOLS / "files/zte-pond.init").read_text()
        start_body = init_src.split("start_service() {", 1)[1].split("\n}\n", 1)[0]
        reload_body = init_src.split("reload_service() {", 1)[1].split("\n}\n", 1)[0]
        assert "/usr/sbin/zte-pon-mgr prepare-start" in start_body
        assert "/usr/sbin/zte-pon-mgr apply" in reload_body
        assert "pgrep -f" not in init_src

        # Exercise REAL compiled Rust `zte-pon-mgr prepare-start` lifecycle against synthetic sysroot:
        # 1. Normal boot: applies ponctl -> brings `pon` UP after `apply` -> exits 0
        prep_root = work / "prep-sysroot"
        for sub in ("etc/config", "dev", "sys/class/net/pon", "usr/sbin", "sbin", "var/run", "var/lock", "proc/device-tree"):
            (prep_root / sub).mkdir(parents=True, exist_ok=True)
        (prep_root / "dev/zte-pon").write_text("")
        (prep_root / "sys/class/net/pon/address").write_text("00:11:22:33:44:5d\n")
        (prep_root / "tmp").mkdir(exist_ok=True)
        (prep_root / "tmp/zte-pon-factory").write_text("factory_mac=00:11:22:33:44:55\n")
        (prep_root / "etc/config/pon").write_text("config pon 'main'\n\toption enabled '1'\n\toption mode 'xgpon'\n")
        (prep_root / "var/run/zte-pon-calib.state").write_text("calib_status=ok\ncalib_requested_mode=xgpon\n")
        trace_log = prep_root / "trace.log"
        ponctl_stub = prep_root / "usr/sbin/zte-ponctl"
        ponctl_stub.write_text(f'#!/bin/sh\necho "ponctl:$*" >> "{trace_log}"\nexit 0\n')
        ponctl_stub.chmod(0o755)
        ip_stub = prep_root / "sbin/ip"
        ip_stub.write_text(f'#!/bin/sh\necho "ip:$*" >> "{trace_log}"\nexit 0\n')
        ip_stub.chmod(0o755)
        prep_env = dict(os.environ, ZTE_SYSROOT=str(prep_root), ZTE_PON_ALREADY_APPLIED="0")
        res_ok = run_applet("zte-pon-mgr", "prepare-start", check=False, env=prep_env)
        assert res_ok.returncode == 0, res_ok.stderr
        trace = trace_log.read_text().splitlines()
        assert "ponctl:apply" in trace and "ip:link set dev pon up" in trace
        assert trace.index("ip:link set dev pon up") > trace.index("ponctl:apply")

        # 2. Disabled (`enabled=0`): downs `pon`, stops laser, exits 2 (clean skip)
        trace_log.write_text("")
        (prep_root / "etc/config/pon").write_text("config pon 'main'\n\toption enabled '0'\n")
        res_dis = run_applet("zte-pon-mgr", "prepare-start", check=False, env=prep_env)
        assert res_dis.returncode == 2, f"Expected exit 2 for disabled PON, got {res_dis.returncode}"
        assert "ponctl:stop" in trace_log.read_text().splitlines()

        # 3. N6 calibration failure: `zte-pon-calibrate` fails -> calls `zte-ponctl stop` & exits non-zero
        trace_log.write_text("")
        (prep_root / "etc/config/pon").write_text("config pon 'main'\n\toption enabled '1'\n\toption mode 'xgpon'\n")
        (prep_root / "proc/device-tree/compatible").write_bytes(b"zte,g100p-17n6\0zte,zx279133\0")
        (prep_root / "var/run/zte-pon-calib.state").write_text("calib_status=failed\n")
        cal_stub = prep_root / "usr/sbin/zte-pon-calibrate"
        cal_stub.write_text(f'#!/bin/sh\necho "cal:$*" >> "{trace_log}"\nexit 1\n')
        cal_stub.chmod(0o755)
        res_n6 = run_applet("zte-pon-mgr", "prepare-start", check=False, env=prep_env)
        assert res_n6.returncode == 1, f"Expected exit 1 on N6 calibration failure, got {res_n6.returncode}"
        n6_trace = trace_log.read_text().splitlines()
        assert "ponctl:apply" in n6_trace and "cal:--force" in n6_trace and "ponctl:stop" in n6_trace
        assert "ip:link set dev pon up" not in n6_trace

        # 4. ZTE_PON_ALREADY_APPLIED=1 short-circuits cleanly (deadlock-free)
        trace_log.write_text("")
        res_skip = run_applet(
            "zte-pon-mgr", "prepare-start", check=False,
            env=dict(prep_env, ZTE_PON_ALREADY_APPLIED="1"),
        )
        assert res_skip.returncode == 0 and trace_log.read_text() == ""
        print("PASS: zte-pon-mgr prepare-start (apply->up, disabled skip, N6 calibration guard, already-applied)")


if __name__ == "__main__":
    verify()
