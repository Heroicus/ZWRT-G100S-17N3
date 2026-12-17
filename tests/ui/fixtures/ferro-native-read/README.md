# Native read fixture bytes

The JSON files are verbatim output of the pinned Rust serializer, not browser
responses or examples reconstructed from field definitions. Source commit:
`11dcada03aa2090b45dcbcbeb1f1018a10218808`. The immutable
`zte-agentd/src/rpcd_read.rs` blob SHA-256 is
`3049f131e158f4a553bb0469b4e87ea188d97040a1400ac845cf0a24e7967919`.

To regenerate, copy the pinned Rust workspace and add print-only hooks inside
its existing `rpcd_read::tests` fixtures (do not change the serializers):

- `timer_only_shared_source_and_pread_publishers_fail_closed`: print both
  `status` locals immediately after `runtime.status_json()` (ready, then
  unknown PON after the publisher fixture is truncated).
- `native_recorder_restart_never_joins_same_boot_old_bins`: print
  `before_drop`, `after_restart`, and `still_records`.

Run `cargo test --offline --locked -p zte-agentd --features rpcd-read-candidate
--lib rpcd_read::tests -- --nocapture --test-threads=1`. Keep each JSON text
verbatim without the log prefix or the trailing newline. The clocks, boot
epochs, table counts, and sources here are synthetic Rust fixture inputs.
The TypeScript transport tests supply local mocked HTTP response framing;
they do not prove TLS, cookie provisioning, a socket, or measurements on a board.
