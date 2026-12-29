# octorsvpn

Rust implementation of octovpn: route network traffic over multiple
simultaneous paths, following the octovpn-protocol wire spec.

This tree is at milestone M1: message catalog, logging, software version,
and the `octorsvpn` CLI and daemon skeleton. M0 is tagged `v0.0.1`. The
development plan is in
[`docs/DEVELOPMENT-PLAN.md`](docs/DEVELOPMENT-PLAN.md). Feature PRs
target `dev`.

The language-neutral wire protocol lives in
[octovpn-protocol](https://github.com/seanmcadam/octovpn-protocol),
consumed as a git submodule at `third_party/octovpn-protocol`, pinned to
annotated tag `v1.0.0-draft.2`.

## Build and test

Requires Rust 1.92 or later (edition 2024). CI runs MSRV 1.92 and stable.

```bash
git submodule update --init
git -C third_party/octovpn-protocol fetch --tags
git -C third_party/octovpn-protocol describe --tags --exact-match

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test -p octorsvpn-wire --test vector_manifest` loads the pin
manifest, selects vectors by SemVer 2.0.0 precedence, and reports the
selected count. Decode is pending until M4.

`cargo test -p octorsvpn-metrics` checks the registry and that the JSON
snapshot contains `octovpn_build_info`, `octovpn_start_time_seconds`,
and `octovpn_metrics_series`.

`cargo test -p octorsvpn-log` loads `registry/messages.json` and checks
log records for level, code, msg, subsystem, and version.

```bash
cargo run -p octorsvpn -- version
cargo run -p octorsvpn -- help
```

`octorsvpn version` prints `git describe --tags --dirty`, or `v0.0.1-dev`
when no software tag is available. `check-config` and `check-privileges`
are stubs until M2 and M3.

Release notes accumulate in [`CHANGES.md`](CHANGES.md). Logo art is in
[`art/`](art/).
