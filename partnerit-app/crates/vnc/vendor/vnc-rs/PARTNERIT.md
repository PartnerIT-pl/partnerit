# vnc-rs in PartnerIT

This is `vnc-rs` 0.6.1 as published on crates.io (https://github.com/HsuJv/vnc-rs, MIT OR Apache-2.0; `LICENSE-MIT`,
`LICENSE-APACHE`), changed for one purpose: it opens desktops of up to 8192x8192 pixels. The published version stops at
8,294,400 pixels (3840x2160) with a constant that cannot be set from outside, so a 5K screen or two 4K screens side by side
were refused. It is the workspace crate `partnerit-vnc-rs`, used by `partnerit-vnc` alone; `use vnc::…` stays as it was.

The changes, each marked or explained where it is made:

- `src/limits.rs`: `MAX_PIXELS` is 8192 * 8192; what is decoded in one piece (`piece`: a cursor, a Tight rectangle of more than one
  colour) keeps the former limit; the compressed bytes of a ZRLE rectangle may be as many as its pixels need.
- `src/codec/mod.rs` (`bands`), `raw.rs`, `tight.rs`: a rectangle of raw pixels or of one colour arrives as several image events of
  at most 1,048,576 pixels, so a large one needs 4 MiB at a time beside the caller's picture and not up to 256 MiB.
- `src/codec/zlib.rs` (`ZlibStream`), `zrle.rs`: the compressed bytes of a ZRLE rectangle, up to 256 MiB for the largest, are read
  and inflated in pieces while its tiles are decoded; `trle.rs`: the bytes it passes over are not held.
- Three of the library's tests that name a size above the limit name 8193x8192; `src/codec/tests.rs` has two more, `src/codec/zrle/tests.rs` one.
- `Cargo.toml`: the name and the version of a workspace crate; no `homepage`, no unused dependency (`async_io_stream`), no
  development dependencies of the example and no release profile. `Cargo.lock` and `ARD-VERIFICATION.md` are left out.

To take a newer version: copy its `src`, `tests` and licences here and make these changes again, or, once the published limit can be
set, remove this directory and depend on the published crate again. A security notice about `vnc-rs` does not name this copy: look here
when one appears. `cargo test -p partnerit-vnc-rs` runs the library's own tests.
