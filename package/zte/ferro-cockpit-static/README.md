# FerroOS Cockpit static package

This optional package stages the committed React/TypeScript assets as raw bytes
under `/usr/share/ferro-cockpit/site`, along with the manifest for that Git
commit. It does not register a service or activate the management interface.

The stager enforces the uncompressed limits (300 KiB Home, 400 KiB unique
core). Existing embedded assets are not used for this package. Device
installation and endpoint checks must use the native HTTPS carrier on the
same firmware candidate.

## Check an extracted image without running it

After its normal board and signature checks, inspect the candidate's
already extracted, read-only root filesystem. Use the exact source checkout:

```sh
python3 -B package/zte/zte-rs/crates/zwrt-cockpit/tools/stage_static_cockpit.py \
  --repository "$PWD" --source-commit "$(git rev-parse HEAD)" \
  --check-extracted-image /absolute/path/to/extracted-rootfs
```

The check rejects mismatched assets, a stock or stale uhttpd, missing
executable uhttpd init files, and a non-AArch64 carrier. A pass shows only
that the pinned bytes and loadable carrier markers are present. It does
not prove an enabled service, the native Rust auth provider, cold browser
transfer, an HTTPS login, signatures, or safety on any device.
