# SPDX-License-Identifier: GPL-2.0-only
import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "tools/ferro4/check-candidate-identity.py"
spec = importlib.util.spec_from_file_location("ferro4_candidate_identity", SCRIPT)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
VERSION = "4.0.0_pre1"
FEED = "https://example.test/kmods/private-abcdef/packages.adb"
LEGACY = "https://example.test/kmods/v3.0.2/packages.adb"


class CandidateIdentity(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ferro4-identity-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def file(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")

    def args(self, version=VERSION, feed=FEED):
        return ["--root", str(self.root), "--image-version", version, "--kmod-index-url", feed]

    def test_identity_checks_do_not_claim_signature_or_abi(self):
        self.file(gate.VERSION_PATH, VERSION + "\n")
        self.file(gate.DEFAULTS_PATH, f'#!/bin/sh\nurl="{FEED}"\n')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(gate.main(self.args()), 0)
        self.assertIn("require independent verification", output.getvalue())

    def test_old_version_and_feed_are_independent_blockers(self):
        self.file(gate.VERSION_PATH, "3.0.2\n")
        self.file(gate.DEFAULTS_PATH, f"url={LEGACY}\n")
        with contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(gate.main(self.args()), 2)
        self.assertIn("image version is '3.0.2'", output.getvalue())
        self.assertIn("legacy v3.0.2 kmod feed", output.getvalue())

    def test_mismatch_duplicate_and_dynamic_feed_are_not_accepted(self):
        self.file(gate.VERSION_PATH, VERSION + "\n")
        for declarations in (
            "url=https://example.test/other/packages.adb\n",
            f"url={FEED}\nurl={FEED}\n",
            'url="$(echo https://example.test/kmods/private-abcdef/packages.adb)"\n',
        ):
            with self.subTest(declarations=declarations):
                self.file(gate.DEFAULTS_PATH, declarations)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(gate.main(self.args()), 2)

    def test_legacy_values_cannot_become_expected_candidate_values(self):
        for args in (self.args(version="3.0.2"), self.args(feed=LEGACY)):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                gate.main(args)
            self.assertEqual(raised.exception.code, 2)

    def test_url_with_shell_metacharacters_is_not_literal(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            gate.main(self.args(feed="https://example.test/kmods/bad;command/packages.adb"))
        self.assertEqual(raised.exception.code, 2)

    def test_missing_input_fails_closed(self):
        with contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(gate.main(self.args()), 2)
        self.assertIn("candidate metadata unavailable", output.getvalue())


if __name__ == "__main__":
    unittest.main()
