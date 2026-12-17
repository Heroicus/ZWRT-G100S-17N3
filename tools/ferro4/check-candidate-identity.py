#!/usr/bin/env python3
"""Check the image version and feed declaration before staging; never build or sign."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

VERSION_PATH = "etc/zwrt_version"
DEFAULTS_PATH = "etc/uci-defaults/95-g100s-17n3-defaults"
LEGACY_VERSION = "3.0.2"
PRIVATE_VERSION = re.compile(r"4\.0\.\d+(?:[-_][0-9A-Za-z][0-9A-Za-z._-]*)?\Z", re.ASCII)
FEED_ASSIGNMENT = re.compile(r"""url=(?:'([^']*)'|"([^"]*)"|(\S+))\Z""")


def feed_is_literal(value):
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    return (
        value.startswith("https://")
        and url.hostname is not None
        and url.username is None
        and url.password is None
        and url.path.endswith("/packages.adb")
        and not url.query
        and not url.fragment
        and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~-]+)*/packages[.]adb", value) is not None
    )


def identity_errors(root, expected_version, expected_feed):
    version = (root / VERSION_PATH).read_text(encoding="utf-8").strip()
    defaults = (root / DEFAULTS_PATH).read_text(encoding="utf-8")
    assignments = [line.strip() for line in defaults.splitlines()
                   if line.strip().startswith("url=")]
    errors = []
    if version != expected_version:
        errors.append(f"image version is {version!r}, expected {expected_version!r}")
    if len(assignments) != 1:
        errors.append("expected exactly one literal url= declaration in board defaults")
    else:
        match = FEED_ASSIGNMENT.fullmatch(assignments[0])
        feed = next((part for part in match.groups() if part is not None), None) if match else None
        if not feed or not feed_is_literal(feed):
            errors.append("feed declaration is not a literal HTTPS package index URL")
        elif urlsplit(feed).path.endswith(f"/kmods/v{LEGACY_VERSION}/packages.adb"):
            errors.append(f"board defaults still select the legacy v{LEGACY_VERSION} kmod feed")
        elif feed != expected_feed:
            errors.append("board defaults do not select the expected private-candidate feed")
    return errors


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, required=True,
                     help="board base-files directory or an independently extracted image root")
    cli.add_argument("--image-version", required=True,
                     help="exact 4.0.x image marker, independent of the 3.0.2 behavior baseline")
    cli.add_argument("--kmod-index-url", required=True,
                     help="expected literal HTTPS URL for the matching package index")
    args = cli.parse_args(argv)
    if not PRIVATE_VERSION.fullmatch(args.image_version):
        cli.error("--image-version must identify the 4.0.x private candidate")
    if not feed_is_literal(args.kmod_index_url):
        cli.error("--kmod-index-url must be a literal HTTPS package index URL")
    if urlsplit(args.kmod_index_url).path.endswith(f"/kmods/v{LEGACY_VERSION}/packages.adb"):
        cli.error("the legacy v3.0.2 index is not a 4.0 private-candidate feed")

    try:
        errors = identity_errors(args.root, args.image_version, args.kmod_index_url)
    except (OSError, UnicodeError) as exc:
        print(f"candidate metadata unavailable: {exc}", file=sys.stderr)
        return 2
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2
    print("4.0 metadata matches; signature, kernel ABI and runtime still require independent verification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
