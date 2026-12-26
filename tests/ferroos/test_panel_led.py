# SPDX-License-Identifier: GPL-2.0-only
"""Run the shipped one-shot hook against LED class files, never a GPIO device."""
from pathlib import Path
import subprocess
import tempfile
import unittest


HOOK = Path(__file__).resolve().parents[2] / "package/zte/zte-core/files/etc/init.d/ferro-led"


class PanelLED(unittest.TestCase):
    def test_boot_mute_and_live_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leds = root / "leds"
            for name in ("green:power", "green:wlan", "green:lan1", "green:pon", "red:los"):
                led = leds / name
                led.mkdir(parents=True)
                (led / "trigger").write_text("none [timer] phy0radio")
                (led / "brightness").write_text("1")
                (led / "max_brightness").write_text("1")
            script = (HOOK.read_text().replace("/sys/class/leds", "./leds")
                      .replace("/tmp/sysinfo/board_name", "board")
                      .replace("/var/run/", "./").replace("/etc/init.d/led", "native_led"))
            # Reading a trigger lists the selected value in square brackets.
            script += """
uci() { test "$3" = 'system.@system[-1].leds_off' && command cat off; }
cat() { echo cat >> helpers; command cat "$@"; }
grep() { echo grep >> helpers; command grep "$@"; }
echo() { case "$1" in none) printf '[none] phy0radio';; *) printf '%s' "$1";; esac; }
native_led() { test "$1" = restart && printf '[netdev]' > leds/green:lan1/trigger; }
"$1"
"""

            def run(action, off, board="zte,g100s-17n3"):
                (root / "board").write_text(board)
                (root / "off").write_text(str(off))
                return subprocess.run(["sh", "-c", script, "hook", action], cwd=root).returncode

            self.assertEqual(run("boot", 1, "other"), 0)
            self.assertFalse((root / "ferro-led.off").exists())
            self.assertEqual(run("boot", 1), 0)
            self.assertTrue((root / "ferro-led.off").exists())
            for led in leds.iterdir():
                self.assertEqual((led / "brightness").read_text(), "0")
                self.assertIn("[none]", (led / "trigger").read_text())
            self.assertEqual(run("start", 0, "zte,g100p-17n3-256m"), 0)
            self.assertFalse((root / "ferro-led.off").exists())
            self.assertTrue((root / "ferro-led.refresh").exists())
            self.assertEqual((leds / "green:power/brightness").read_text().strip(), "1")
            self.assertEqual((leds / "green:wlan/trigger").read_text(), "phy0radio")
            self.assertEqual((leds / "green:lan1/trigger").read_text(), "[netdev]")
            self.assertEqual((leds / "green:pon/brightness").read_text(), "0")
            self.assertEqual(run("start", 1), 0)
            self.assertEqual((leds / "green:power/brightness").read_text(), "0")
            self.assertFalse((root / "helpers").exists(), "LED checks must use shell builtins")
            (leds / "green:power/max_brightness").write_text("0\n")
            self.assertEqual(run("boot", 0), 1)


if __name__ == "__main__":
    unittest.main()
