"""Offline checks. No PON driver, live ubus or device credentials required."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

sys.dont_write_bytecode = True
from manager import verify_manager

ROOT = Path(__file__).resolve().parents[2]
MGR = ROOT / "package/zte/luci-app-zte-pon/root/usr/sbin/zte-pon-mgr"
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
        "-fsyntax-only", TOOLS / "src/ponctl.c", TOOLS / "src/pon_shm.c")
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
    run(binary, cwd=work)
    print("PASS: ZX279201 SPI compatibility, backbone, 2500BASE-X, RJ45 and legacy fallback")


def verify():
    run("node", ROOT / "tests/pon/pages.cjs")
    run("sh", "-n", MGR)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        binary = work / "shm"
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-I", TOOLS / "src",
            TOOLS / "tests/test_pon_shm.c", "-o", binary)
        run(binary)
        verify_driver_fields(work)
        verify_manager(work, MGR, TOOLS / "files/zte-pond.init")
        env = dict(os.environ, ZTE_PON_DT_DIR=directory)
        modes = work / "zte,supported-pon-modes"
        for raw, expected in [
            (b"xgpon\0" b"10gepon\0", ["xgpon", "10gepon_asym"]),
            (b"gpon,xgpon,invalid,gpon,xgspon", ["gpon", "xgpon", "xgspon"]),
            (b"epon,10gepon_sym", ["epon", "10gepon_sym"]),
        ]:
            modes.write_bytes(raw)
            result = subprocess.check_output(["sh", MGR, "capabilities"], env=env)
            assert json.loads(result)["supported_modes"] == expected
        print("PASS: PON mode selection from synthetic device trees")


if __name__ == "__main__":
    verify()
