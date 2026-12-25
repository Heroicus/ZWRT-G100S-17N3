# SPDX-License-Identifier: GPL-2.0-only
"""Shared host-binary helper for FerroOS 6.0 Wave 1 Python integration tests."""
from __future__ import annotations

import functools
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "package/zte/zte-rs/Cargo.toml"


@functools.lru_cache(maxsize=1)
def zte_core_binary() -> Path:
    """Build (or reuse cached) host `zte-core` multicall binary for offline tests."""
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR") or "/tmp/ferro-pytests-target")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(MANIFEST),
            "-p",
            "zte-core-bin",
            "--no-default-features",
            "--features",
            "production,ferro-api",
            "--offline",
            "--locked",
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    binary = target_dir / "debug" / "zte-core"
    if not binary.is_file():
        raise FileNotFoundError(f"Expected host zte-core binary at {binary}")
    return binary


def install_applet_symlinks(bin_dir: Path, applets: tuple[str, ...] = (
    "ferro-migrate",
    "ferro-upgrade",
    "ferro-pkg-restore",
)) -> Path:
    """Create applet symlinks pointing to the host `zte-core` binary."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    core = zte_core_binary()
    for name in applets:
        link = bin_dir / name
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(core)
    return core


def run_applet(
    applet: str,
    *args: str,
    check: bool = True,
    env: dict | None = None,
    cwd: Path | str | None = None,
    input: str | bytes | None = None,
    timeout: int = 15,
) -> subprocess.CompletedProcess:
    cmd = [str(zte_core_binary()), applet, *args]
    return subprocess.run(
        cmd,
        check=check,
        env=env,
        cwd=cwd,
        input=input,
        capture_output=True,
        text=not isinstance(input, bytes),
        timeout=timeout,
    )


def parse_uci_file(path: Path) -> dict[str, dict[str, object]]:
    """Minimal UCI config reader for verifying `ferro-migrate` output files."""
    sections: dict[str, dict[str, object]] = {}
    type_counts: dict[str, int] = {}
    cur_keys: list[str] = []
    if not path.is_file():
        return sections
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("config "):
            parts = line.split(None, 2)
            stype = parts[1].strip("'\"")
            idx = type_counts.get(stype, 0)
            type_counts[stype] = idx + 1
            anon_key = f"@{stype}[{idx}]"
            data: dict[str, object] = {".type": stype}
            sections[anon_key] = data
            cur_keys = [anon_key]
            if len(parts) == 3:
                name = parts[2].strip("'\"")
                data[".name"] = name
                sections[name] = data
                cur_keys.append(name)
        elif cur_keys and (line.startswith("option ") or line.startswith("list ")):
            kind, rest = line.split(None, 1)
            key, _, val = rest.partition(" ")
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            target = sections[cur_keys[0]]
            if kind == "option":
                target[key] = val
            else:
                existing = target.get(key)
                if isinstance(existing, list):
                    existing.append(val)
                else:
                    target[key] = [val]
    return sections
