#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sign a staged sysupgrade image or detached manifest offline; never overwrite inputs."""
import argparse
import os
from pathlib import Path
import sys
import tarfile
import tempfile

from ota_signing import MAX_MANIFEST, repack_256m_ota_bridge, sign_bytes, sign_image, verify_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "After signing images, regenerate the affected board SHA256SUMS files and "
        "then SHA256SUMS.txt from the final artifacts before manifest generation."
    ))
    parser.add_argument("action", choices=("image", "sign", "bridge-256m"))
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--backend", choices=("usign", "pynacl"), default="usign")
    parser.add_argument("--secret", type=Path, required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--version")
    parser.add_argument("--build-id")
    parser.add_argument("--sequence", type=int)
    parser.add_argument("--replace-fwtool-signature", action="store_true",
                        help="Explicitly discard obsolete outer ucert before re-signing it separately")
    a = parser.parse_args()
    if a.output.resolve() in {p.resolve() for p in (a.input, a.public, a.secret)}:
        parser.error("Output must be a separate file")
    if a.action in ("image", "bridge-256m") and not all((a.version, a.build_id, a.sequence)):
        parser.error(f"{a.action} requires --version --build-id --sequence")
    if a.action == "sign" and not 0 < a.input.stat().st_size <= MAX_MANIFEST:
        parser.error("Input must be between 1 and 262144 bytes")
    public = a.public.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.output.parent) as tmp:
        out = Path(tmp) / "signed"
        if a.action == "image":
            sign_image(a.input, out, public, a.secret, a.backend, a.version, a.build_id, a.sequence,
                       a.replace_fwtool_signature)
        elif a.action == "bridge-256m":
            repack_256m_ota_bridge(a.input, out, public, a.secret, a.backend, a.version, a.build_id, a.sequence)
        else:
            data = a.input.read_bytes()
            out.write_bytes(sign_bytes(data, a.secret, public, a.backend))
            verify_bytes(data, out.read_bytes(), public)
        os.replace(out, a.output)
    print(f"Signed and verified: {a.output}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, ImportError, tarfile.TarError) as exc:
        sys.exit(f"ERROR: {exc}")
