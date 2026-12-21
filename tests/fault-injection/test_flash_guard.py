# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the shipped 256M read-only gates, without any physical MTD."""
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/g100s-17n3"
SCRIPT = TOOLS / "g100p-migrate-256m.sh"
PATCH = next((ROOT / "target/linux/zte/patches-7.3").glob("*hyf2gq4utacae*.patch"))
MODEL = "HYF2GQ4UTACAE"


class FlashGuard(unittest.TestCase):
    def test_generated_stock_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            sp.run([SCRIPT, "--backup-script", "--pc-ip", "192.168.1.100",
                    "--dir", tmp], check=True, capture_output=True)
            backup = (Path(tmp) / "stock/backup.sh").read_text()
            self.assertNotIn("mtd_write_strict", backup)
            self.assertNotIn("mtd_debug write", backup)
            self.assertNotIn("mtd_debug erase", backup)
            guard = backup[backup.index("flash_kind()"):backup.index("grep -q '^mtd0:")]
            guard = guard.replace("/proc/capability/", "./")
            script = SCRIPT.read_text()
            write = next(line for line in script.splitlines() if line.startswith('[ "$kind" = winbond ]'))
            for ident, model, ok, writable in (
                    ("ef,aa,22", "", True, True),
                    ("EF,AA,22,00,00", "W25N02GV", True, True),
                    ("01,25,01,25,00,00,00,00", MODEL, True, False),
                    ("01,25,01,25,00,00,00", MODEL, True, False),
                    ("01,25,01,25", MODEL, True, False),
                    ("01,25", MODEL, False, False),
                    ("01,25,01,25", "S35ML02G300", False, False),
                    ("01,25,01,25,00,00,00,00", "S35ML02G300", False, False),
                    ("ef,aa,220", "", False, False),
                    ("c9,22", MODEL, False, False)):
                (Path(tmp) / "flashid").write_text("flashid: " + ident + "\n")
                (Path(tmp) / "flashtype").write_text("flashtype: " + model + "\n")
                for suffix, expected in (("", ok), (write, writable)):
                    result = sp.run(["sh", "-c", "die() { exit 7; }\n" + guard + suffix],
                                    capture_output=True, cwd=tmp)
                    self.assertEqual(result.returncode, 0 if expected else 7, (ident, model, suffix))

    def test_transit_requires_writable_winbond_before_upload(self):
        src = SCRIPT.read_text().split("do_stage2() {", 1)[1].split("scp_put", 1)[0]
        gate = src.split("ssh_run '", 1)[1].split("' || die", 1)[0]
        gate = gate.replace("/sys/class/mtd/", "./")
        with tempfile.TemporaryDirectory() as tmp:
            for idx in (1, 7, 8):
                (Path(tmp) / f"mtd{idx}").mkdir()
            for name, ro in (("Winbond", 0), ("Winbond", 1), ("Winbond", 7), ("Winbond", 8),
                             ("SkyHigh", 0), ("HeYangTek", 0)):
                for idx in (1, 7, 8):
                    (Path(tmp) / f"mtd{idx}/flags").write_text("0x800" if ro == idx else "0xc00")
                fixture = "dmesg() { echo '" + name + " SPI NAND was found.'; }\n"
                rc = sp.run(["sh", "-c", fixture + gate], cwd=tmp).returncode
                self.assertEqual(rc == 0, name == "Winbond" and not ro)

    @unittest.skipUnless(shutil.which("cc"), "C compiler required")
    def test_driver_status_and_stock_writer(self):
        added = "\n".join(s[1:] for s in PATCH.read_text().splitlines() if s.startswith("+"))
        self.assertIn("SPINAND_READID_METHOD_OPCODE_DUMMY, 0x25, 0x01, 0x25", added)
        self.assertIn('of_machine_is_compatible("zte,g100p-17n3-256m")', added)
        self.assertIn("NAND_MEMORG(1, 2048, 128, 64, 2048", added)
        self.assertIn("NAND_ECCREQ(6, 512)", added)
        helpers = added[added.index("static int hyf2gq4ut_ecc_get_status"):added.index("static const struct spinand_info")]
        bad = added[added.index("if (spinand->manufacturer =="):added.index("if (spinand->strict_read_only)")]
        stock = (TOOLS / "stock_nand.h").read_text().replace("/proc/capability/flashid", "flashid")
        prog = stock + """
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
typedef unsigned char u8;
struct spinand_device { int strict_read_only; u8 cfg_cache[1]; void *manufacturer; };
#define BIT(x) (1u << (x))
#define CFG_ECC_ENABLE BIT(4)
#define STATUS_ECC_MASK 0x30
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define nanddev_pages_per_eraseblock(n) 64
static int hyf2gq4ut_spinand_manufacturer;
""" + helpers + """
static bool isbad(struct spinand_device *spinand, int marked, int failed) {
    struct { int ooblen; struct {int page;} pos; } req;
    u8 marker[2];
    int ret;
#define spinand_read_page(s, r) (marker[0] = (r)->pos.page == marked ? 0 : 255, (r)->pos.page == failed ? -1 : 0)
""" + bad + """
    return true;
}
int main(void) {
    struct spinand_device s = {1, {16}, &hyf2gq4ut_spinand_manufacturer};
    int expected[] = {0, 2, 6, -EBADMSG};
    for (int i=0; i<256; i++) {
        assert(hyf2gq4ut_ecc_get_status(&s, i) == expected[(i >> 4) & 3]);
        s.cfg_cache[0] = i;
        assert((hyf2gq4ut_check_read_only(&s) == 0) == ((i & 0xd2) == 16));
    }
    s.cfg_cache[0] = 16; s.strict_read_only = 0;
    assert(hyf2gq4ut_check_read_only(&s) == -EROFS);
    assert(!isbad(&s, -1, -1) && !isbad(&s, 2, -1));
    assert(isbad(&s, 0, -1) && isbad(&s, 1, -1) && isbad(&s, 63, -1) && isbad(&s, -1, 63));
    assert(!stock_nand_writable(131072) && stock_nand_writable(262144));
    FILE *f = fopen("flashid", "w"); fputs("flashid: 01,25,01,25", f); fclose(f);
    assert(!stock_nand_writable(131072));
    f = fopen("flashid", "w"); fputs("flashid: ef,aa,22,00", f); fclose(f);
    assert(stock_nand_writable(131072));
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            sp.run(["cc", "-std=c11", "-x", "c", "-", "-o", "test"], cwd=tmp, check=True,
                   input=prog, text=True)
            sp.run(["./test"], cwd=tmp, check=True)


if __name__ == "__main__":
    unittest.main()
