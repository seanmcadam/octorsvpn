# Wire fuzz targets

`cargo-fuzz` needs a nightly toolchain. Fuzzing stays out of required CI.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run decode_frame --fuzz-dir crates/wire/fuzz -- -max_total_time=30
```

Seed corpus: `corpus/decode_frame/` holds every pin `.hex` file as raw
frame bytes, plus the same frames with a 2-byte big-endian TCP length
prefix.

Properties:

- `decode` never panics
- a successful decode re-encodes to a frame the decoder accepts
- input shorter than 32 bytes returns `OVPN-W3001`

A crasher is added as a local regression test. octorsvpn does not edit
the protocol repo; list the crasher under Open protocol questions.
