# FerroOS Cockpit static package

This optional package stages the committed React/TypeScript assets as raw bytes
under `/usr/share/ferro-cockpit/site`, along with the manifest for that Git
commit. It does not register a service or activate the management interface.

The stager enforces the uncompressed limits (300 KiB Home, 400 KiB unique
core). Existing embedded assets are not used for this package. Device
installation and endpoint checks must use the native HTTPS carrier on the
same firmware candidate.
