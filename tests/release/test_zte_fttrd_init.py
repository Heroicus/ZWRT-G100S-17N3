#!/usr/bin/env python3
"""Contracts for /etc/init.d/zte-fttrd PID matching and drain timeout safety."""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INIT_PATH = ROOT / "package/zte/zte-fttrd/files/zte-fttrd.init"
INIT_TEXT = INIT_PATH.read_text()


class ZteFttrdInitContract(unittest.TestCase):
    def test_shell_syntax_valid(self):
        res = subprocess.run(["sh", "-n", str(INIT_PATH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_pid_check_never_matches_init_script_self(self):
        # Linux binfmt_script sets /proc/$$/comm to "zte-fttrd" when executing
        # /etc/init.d/zte-fttrd, so `pidof zte-fttrd` includes $$. Matching comm
        # or substring `*zte-fttrd*` causes `restart` -> `service_stopped` ->
        # `fttr_drain_own_daemon` to spin for 25s / SIGKILL itself.
        self.assertIn('[ "$pid" = "$$" ] && return 1', INIT_TEXT)
        self.assertIn('/proc/$pid/exe', INIT_TEXT)
        self.assertNotIn('[ "$comm" = "zte-fttrd" ] && return 0', INIT_TEXT)
        self.assertNotIn('*zte-fttrd*) return 0', INIT_TEXT)

    def test_drain_loop_bounds_integer_sleep_fallback(self):
        # BusyBox sleep lacks fractional seconds; integer sleep fallback must
        # advance the counter proportionally instead of spinning 25 seconds.
        self.assertIn("tries=$((tries + 5))", INIT_TEXT)
        self.assertIn("elif fttr_own_daemon_running; then", INIT_TEXT)


if __name__ == "__main__":
    unittest.main()
