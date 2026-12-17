#!/usr/bin/env python3
"""Stage one raw representation per candidate-bound Cockpit route."""
# SPDX-License-Identifier: GPL-2.0-only
from argparse import ArgumentParser
from html.parser import HTMLParser
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from urllib.parse import urlsplit
import json
import re
import stat
import struct

from cockpit_asset_inventory import ASSET_SPECS, HOME_ROUTES

CRATE_REL = Path("package/zte/zte-rs/crates/zwrt-cockpit")
ROUTE_ALIASES = {
    "index.html": ("/",),
    "diagnostics.html": (
        "/diagnostics", "/diagnostics/", "/xray", "/xray/", "/net", "/net/",
        "/wifi", "/wifi/", "/pon", "/pon/", "/sys", "/sys/", "/mesh/nodes", "/mesh/nodes/",
    ),
    "observations.html": ("/observations", "/observations/"),
    "settings.html": ("/settings", "/settings/"),
    "product.html": (
        "/network", "/network/", "/wireless", "/wireless/", "/fiber", "/fiber/",
        "/diagnosis", "/diagnosis/", "/system", "/system/",
    ),
    "login.html": ("/login", "/login/"),
    "maintenance.html": ("/maintenance", "/maintenance/"),
    "upgrade.html": ("/upgrade", "/upgrade/"),
    "rescue.html": ("/rescue", "/rescue/"),
}
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ROUTE_NAME = re.compile(r"/[A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*(?:/)?\Z")
GIT_ID = re.compile(r"[0-9a-f]{40}\Z")

# Ferro 4.0 v0.4 Q1 owner decision; actual cold transport needs a separate trace.
HOME_RAW_LIMIT = 300 * 1024
CORE_RAW_LIMIT = 400 * 1024
CORE_ENTRIES = ("/", "/network", "/wireless", "/fiber", "/diagnosis", "/system",
                "/settings", "/login", "/observations", "/maintenance", "/upgrade", "/rescue")
LEGACY_ON_DEMAND = {"diagnostics.html", "app.js", "app.css", "transport.js"}
ESM_IMPORT = re.compile(r"""\bimport\s*(?:\(\s*|[^'";\n]*?\bfrom\s*)?['"]([^'"]+)['"]""")
REGISTER_WORKER = re.compile(r"""\bserviceWorker\.register\(\s*['"]([^'"]+)['"]""")
CSS_ASSET = re.compile(r"""url\(\s*['"]?([^'")\s]+)['"]?\s*\)""")
CSS_IMPORT = re.compile(r"""@import\s+['"]([^'"]+)['"]""")


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def git(repo: Path, *args: str) -> bytes:
    return check_output(["git", "-C", str(repo), *args])


def verified_file(repo: Path, commit: str, rel: Path) -> bytes:
    source = repo / rel
    if source.resolve() != source or not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError(f"expected an exact regular source file: {rel}")
    committed = git(repo, "show", f"{commit}:{rel.as_posix()}")
    current = source.read_bytes()
    if current != committed:
        raise ValueError(f"working asset differs from pinned commit: {rel}")
    return current


class AutomaticAssets(HTMLParser):
    """Static resources that opening this HTML actually requests, not links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.paths: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "base" or (tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh"):
            raise ValueError("automatic navigation is not in the static release manifest")
        if tag == "link":
            rel = set((a.get("rel") or "").lower().split())
            if rel.intersection({"stylesheet", "icon", "manifest", "modulepreload", "preload",
                                 "prefetch", "prerender", "apple-touch-icon"}):
                if value := a.get("href"):
                    self.paths.add(value)
        elif tag in {"script", "img", "iframe", "audio", "video", "track", "source", "embed"}:
            if value := a.get("src"):
                self.paths.add(value)
            if value := a.get("poster"):
                self.paths.add(value)
            if a.get("srcset"):
                raise ValueError("requires explicit srcset closure in static release inventory")
        elif tag == "object" and a.get("data"):
            raise ValueError("embedded object is not in the static release manifest")
        if a.get("style"):
            self.paths.update(CSS_ASSET.findall(a["style"]))


def dependencies(filename: str, raw: bytes) -> set[str]:
    source = raw.decode()
    if filename.endswith(".html"):
        parser = AutomaticAssets()
        parser.feed(source)
        return parser.paths | set(CSS_ASSET.findall(source))
    if filename.endswith(".css"):
        return set(CSS_ASSET.findall(source) + CSS_IMPORT.findall(source))
    if filename == "manifest.json":
        manifest = json.loads(source)
        return {img["src"] for kind in ("icons", "screenshots") for img in manifest.get(kind, [])}
    if filename == "sw.js":
        install = re.compile(
            r"""self\.addEventListener\('install',\s*\(event\)\s*=>\s*\{\s*"""
            r"""event\.waitUntil\(self\.skipWaiting\(\)\);\s*\}\);"""
        )
        if not install.search(source) or source.count("addEventListener('install'") != 1 or ".addAll(" in source:
            raise ValueError("service worker must not precache or fetch assets during installation")
        return set()
    if filename.endswith(".js"):
        return set(ESM_IMPORT.findall(source) + REGISTER_WORKER.findall(source))
    return set()


def resource_closure(roots: tuple[str, ...], objects: dict[str, bytes], routes: dict[str, str]) -> set[str]:
    seen: set[str] = set()
    queue = list(roots)
    while queue:
        path = queue.pop()
        if path.startswith("#"):
            continue
        parsed = urlsplit(path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or not path.startswith("/"):
            raise ValueError(f"unscoped automatic browser resource {path!r}")
        if path not in routes:
            raise ValueError(f"automatic browser resource is absent from the release inventory: {path}")
        name = routes[path]
        if name in seen:
            continue
        seen.add(name)
        queue.extend(dependencies(name, objects[name]))
    return seen


def build(repo: Path, commit: str) -> dict[str, bytes]:
    if not GIT_ID.fullmatch(commit):
        raise ValueError("expected a full, lowercase source commit")
    resolved, tree = git(repo, "rev-parse", f"{commit}^{{commit}}", f"{commit}^{{tree}}").decode().split()
    if commit != resolved or not GIT_ID.fullmatch(tree):
        raise ValueError("could not bind the source commit and tree")

    files: dict[str, bytes] = {}
    objects: dict[str, bytes] = {}
    rows: list[dict] = []
    claimed_routes: dict[str, str] = {}
    for _, route, filename, mime in ASSET_SPECS:
        routes = (route, *ROUTE_ALIASES.get(filename, ()))
        if (not FILE_NAME.fullmatch(filename) or ".." in filename or len(set(routes)) != len(routes)
                or filename in objects
                or any(not ROUTE_NAME.fullmatch(item) or ".." in item or item in claimed_routes
                       for item in routes)):
            raise ValueError(f"invalid static route or asset name: {filename}")
        claimed_routes.update({item: filename for item in routes})
        authored = verified_file(repo, commit, CRATE_REL / "web" / filename)
        objects[filename] = authored
        files[f"site/{commit}/{filename}"] = authored
        raw_sha = digest(authored)
        rows.append({
            "routes": routes,
            "file": filename,
            "mime": mime,
            "bytes": len(authored),
            "sha256": raw_sha,
            "etag": f'"ferro-raw-{raw_sha}"',
        })

    if any(route == "/api" or route.startswith(("/api/", "/cgi-bin/", "/ubus/", "/mcp/", "/rpc/"))
           or route in ("/cgi-bin", "/ubus", "/mcp", "/rpc", "/probe")
           for route in claimed_routes):
        raise ValueError("static site cannot claim a privileged or independently owned route")

    home = resource_closure(("/",), objects, claimed_routes)
    core = resource_closure(CORE_ENTRIES, objects, claimed_routes)
    home_roster = {claimed_routes[route] for route in HOME_ROUTES}
    if home != home_roster:
        raise ValueError(f"default Home dependency set differs from reviewed inventory: {sorted(home ^ home_roster)}")
    if core.intersection(LEGACY_ON_DEMAND) or core | LEGACY_ON_DEMAND != set(objects):
        raise ValueError("core dependencies include on-demand legacy or an asset is unclassified")
    # Verify the optional entry still has its actual runtime dependencies.
    if LEGACY_ON_DEMAND - resource_closure(("/diagnostics.html",), objects, claimed_routes):
        raise ValueError("legacy diagnostics lost a packaged dependency")
    for row in rows:
        name = row["file"]
        row["scope"] = "home" if name in home else "core" if name in core else "legacy_on_demand"

    raw_home = sum(len(objects[name]) for name in home)
    raw_core = sum(len(objects[name]) for name in core)
    raw_legacy = sum(len(objects[name]) for name in LEGACY_ON_DEMAND)
    if raw_home > HOME_RAW_LIMIT or raw_core > CORE_RAW_LIMIT:
        raise ValueError(f"raw source asset budget exceeded: Home {raw_home}/{HOME_RAW_LIMIT} B, "
                         f"core {raw_core}/{CORE_RAW_LIMIT} B")
    marker_fields = {
        "schema": 3,
        "source_commit": commit,
        "source_tree": tree,
        "format": "uhttpd_exact_static_raw",
    }
    manifest = {
        **marker_fields,
        "evidence_level": "build_artifacts_only",
        "http_transport_verified": False,
        "hardware_verified": False,
        "assets": rows,
        "static_package_raw_bytes": sum(len(data) for data in objects.values()),
        "core_unique_raw_bytes": raw_core,
        "home_source_raw_bytes": raw_home,
        "legacy_on_demand_raw_bytes": raw_legacy,
        "core_unique_raw_limit_bytes": CORE_RAW_LIMIT,
        "home_cold_raw_limit_bytes": HOME_RAW_LIMIT,
        "home_cold_transfer_bytes": None,
    }
    marker_prefix = json.dumps(marker_fields, indent=2).removesuffix("\n}") + ",\n"
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
    if not manifest_bytes.startswith(marker_prefix.encode()):
        raise ValueError("static marker identity prefix differs from the installed manifest")
    files["asset-manifest.json"] = manifest_bytes
    files["ferro-static-assets.h"] = make_header(commit, rows, marker_prefix, len(manifest_bytes))
    return files


def make_header(commit: str, rows: list[dict], marker_prefix: str, marker_bytes: int) -> bytes:
    def quote(value: str) -> str:
        return json.dumps(value, ensure_ascii=True)
    lines = [
        "/* Generated from the candidate's exact raw Cockpit source. */",
        f'#define FERRO_SITE_COMMIT "{commit}"',
        f"#define FERRO_SITE_MARKER_PREFIX {quote(marker_prefix)}",
        f"#define FERRO_SITE_MARKER_BYTES {marker_bytes}",
        "static const struct ferro_asset ferro_assets[] = {",
    ]
    for row in rows:
        lines.append("    { " + ", ".join((quote(row["file"]), quote(row["mime"]),
                     quote(row["etag"]), str(row["bytes"]))) + " },")
    lines.extend(("};", "static const struct ferro_route ferro_routes[] = {"))
    for i, row in enumerate(rows):
        lines.extend(f"    {{ {quote(route)}, {i} }}," for route in row["routes"])
    lines.extend(("};", ""))
    return "\n".join(lines).encode()


def stage(output: Path, files: dict[str, bytes]) -> None:
    if output.is_symlink():
        raise ValueError("stage path must not be a symlink")
    if output.exists():
        if not output.is_dir():
            raise ValueError("stage path is not a directory")
        inventory: set[str] = set()
        for path in output.rglob("*"):
            if path.is_symlink() or not path.is_dir():
                inventory.add(path.relative_to(output).as_posix())
        if inventory != set(files):
            raise ValueError("existing stage inventory differs; use a fresh directory")
        for name, data in files.items():
            path = output / name
            if path.resolve() != path or not path.is_file() or path.read_bytes() != data:
                raise ValueError(f"existing stage does not match {name}")
        return

    output.mkdir()
    for name, data in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(data)


def image_file(root: Path, name: str, max_bytes: int, *, executable: bool = False) -> bytes:
    # This is an already extracted, stable build artifact, not a running rootfs.
    path = root / name
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= max_bytes or (executable and not info.st_mode & 0o111)):
        raise ValueError(f"invalid extracted image file: {name}")
    return path.read_bytes()


def aarch64_load_segments(raw: bytes) -> list[bytes]:
    if (len(raw) < 64 or raw[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<HHI", raw, 16) not in ((2, 183, 1), (3, 183, 1))):
        raise ValueError("installed uhttpd is not an AArch64 executable")
    phoff, = struct.unpack_from("<Q", raw, 32)
    ehsize, entsize, count = struct.unpack_from("<HHH", raw, 52)
    if ehsize != 64 or entsize != 56 or not 0 < count <= 128 or not 64 <= phoff <= len(raw) - count * entsize:
        raise ValueError("invalid ELF program table in installed uhttpd")
    segments = []
    for offset in range(phoff, phoff + count * entsize, entsize):
        kind, flags, start, _, _, size, memsz, _ = struct.unpack_from("<IIQQQQQQ", raw, offset)
        if kind != 1:  # PT_LOAD
            continue
        if not size <= memsz or not start <= len(raw) - size:
            raise ValueError("invalid ELF segment in installed uhttpd")
        if flags & 4 and size:  # PF_R
            segments.append(raw[start:start + size])
    return segments


def check_extracted_image(root: Path, files: dict[str, bytes]) -> None:
    expected_manifest = files["asset-manifest.json"]
    manifest = json.loads(expected_manifest)
    for name, data in files.items():
        if name == "ferro-static-assets.h":
            continue  # Build input for uhttpd, not an installed asset.
        installed = image_file(root, f"usr/share/ferro-cockpit/{name}", len(data))
        if installed != data:
            raise ValueError(f"extracted Cockpit asset differs from pinned candidate: {name}")

    native = image_file(root, "usr/sbin/uhttpd", 4 * 1024 * 1024, executable=True)
    segments = aarch64_load_segments(native)
    # The staged header writes this prefix and ETags as C string literals. Locate
    # those exact bytes in loaded data, not in symbol tables or an appended note.
    marker = expected_manifest.split(b'  "evidence_level": ', 1)[0]
    expected_strings = [marker, *(row["etag"].encode() for row in manifest["assets"])]
    if not all(any(value + b"\0" in segment for segment in segments) for value in expected_strings):
        raise ValueError("installed uhttpd lacks the pinned Cockpit carrier markers")
    image_file(root, "etc/init.d/uhttpd", 256 * 1024, executable=True)


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path)
    target.add_argument("--header", type=Path)
    target.add_argument("--check-extracted-image", type=Path)
    opts = parser.parse_args()
    repo = opts.repository.resolve(strict=True)
    files = build(repo, opts.source_commit)
    if opts.check_extracted_image:
        try:
            check_extracted_image(opts.check_extracted_image.resolve(strict=True), files)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Cockpit image verification failed: {error}\n")
        print("verified extracted static bytes and native AArch64 carrier markers; "
              "service startup, HTTPS and authentication not measured")
        return
    if opts.header:
        header = opts.header
        data = files["ferro-static-assets.h"]
        if header.is_symlink():
            raise ValueError("route table path must not be a symlink")
        if header.exists():
            if not header.is_file() or header.read_bytes() != data:
                raise ValueError("existing route table differs; use a fresh build directory")
        else:
            with header.open("xb") as out:
                out.write(data)
    else:
        # Refuse a symlink even if the stage entry's target is missing.
        output = opts.output.parent.resolve(strict=True) / opts.output.name
        stage(output, files)
    print(f"verified {len(files) - 2} exact raw static assets (cold browser transfer not measured)")


if __name__ == "__main__":
    main()
