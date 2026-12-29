# octorsvpn

Rust implementation of octovpn: route network traffic over multiple
simultaneous paths, following the octovpn-protocol wire spec.

M0 is complete and tagged `v0.0.1`: Cargo workspace, CI, metrics
registry, and the protocol pin. The development plan is in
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

Release notes accumulate in [`CHANGES.md`](CHANGES.md). Logo art is in
[`art/`](art/).
