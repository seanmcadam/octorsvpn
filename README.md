# octorsvpn

Rust implementation of octovpn: route network traffic over multiple
simultaneous paths, following the octovpn-protocol wire spec.

M16 is complete and tagged `v0.17.0`: JSON config load, schema
validation, the `octorsvpncfg` tool, Linux capability
preflight, the wire codec, pin-vector decode, a
`decode_frame` fuzz target, the `crates/core` test kit:
injected fake clock, in-memory path pair, impairment shim, metrics
asserter, and family coverage helper, and loop, sink, and
generator endpoints in `crates/endpoint`, started from
`octorsvpn run`, with the `octorsvpn-peer` binary. Inner packet
rules are the protocol `docs/ENDPOINTS.md`; generator keys are typed
on the config endpoint, and the UDP underlay in `crates/underlay`
and a single path in `crates/core`: IPv4 and IPv6 sockets, Don't
Fragment, link MTU, message-too-big as an error, one frame per
datagram, and a plain protector that copies bytes and checks length
and version. Implementation notes are in
[`docs/UNDERLAY.md`](docs/UNDERLAY.md), and the version handshake
in `crates/compat` and `crates/core`: Hello and HelloAck first on each
path, the pin compatibility table, Node ID persistence, and the
HelloAck-before-Hello hold. Implementation notes are in
[`docs/HANDSHAKE.md`](docs/HANDSHAKE.md), and Ping/Pong, RFC 6298
RTT, ping-loss EWMA, path events, and a shared in-flight limiter.
Notes are in [`docs/LIVENESS.md`](docs/LIVENESS.md), and the site
loop: `octorsvpn run` opens every configured path and
endpoint, routes inner packets on the first Up path, and writes a
metrics snapshot only when `--metrics FILE` is given (READY, `SIGUSR1`,
and shutdown). Operator flags, signals, `sd_notify`, and `state_dir`
follow the pin [`docs/OPERATIONS.md`](third_party/octovpn-protocol/docs/OPERATIONS.md).
Notes are in [`docs/SITE.md`](docs/SITE.md). M11 adds the per-Session
dedup window in `crates/core`: 4096 Packet IDs, Packet ID 0 invalid,
Session reset, and a jump more than 4096 ahead that clears the window.
Notes are in [`docs/DEDUP.md`](docs/DEDUP.md). M12 adds the
scheduler in `crates/core`: `n` / `n+1` / `n+m` select `1+m_extra`
paths ranked by SRTT, with the draft.15 hysteresis. Notes are in
[`docs/SCHED.md`](docs/SCHED.md). M13 wires both into the site loop. M14 adds path quality bands, adaptive ranking, and `site_state`. Notes are in [`docs/QUALITY.md`](docs/QUALITY.md). M15 adds the remote netns harness. Notes are in [`docs/NETNS.md`](docs/NETNS.md). M16 adds per-path MTU discovery. Notes are in [`docs/MTU.md`](docs/MTU.md). fauxtun is the unprivileged TUN
stand-in from spec §14: config `device.type: fauxtun`, inject and
capture scripts, and pin `vectors/faux` replay. Notes are in
[`docs/FAUXTUN.md`](docs/FAUXTUN.md). M13 wires the scheduler and
dedup window into the site loop: copies go out on the selected paths,
one Session and Packet ID counter per remote site, and the first
complete copy wins. Notes are in [`docs/MULTIPATH.md`](docs/MULTIPATH.md).
The development plan is in
[`docs/DEVELOPMENT-PLAN.md`](docs/DEVELOPMENT-PLAN.md). Feature PRs
target `dev`.

The language-neutral wire protocol lives in
[octovpn-protocol](https://github.com/seanmcadam/octovpn-protocol),
consumed as a git submodule at `third_party/octovpn-protocol`, pinned to
annotated tag `v1.0.0-draft.28`.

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

`cargo test -p octorsvpn-wire` encodes and decodes wire version 1,
runs every pin vector (45 at `v1.0.0-draft.28`: decode, reject,
re-encode), and checks TLV skip rules. The codec is family-independent.
Nonzero Auth / ext with no negotiated scheme is `OVPN-W3005`. Reserved
types 7 and 8 are unknown (`OVPN-W3002`). Hello and HelloAck carry a
nonzero site id. Site id 0, an all-zero Node ID, a software version that
contains `+`, and a header Version that disagrees with the payload Wire
version are `OVPN-W3001`. Packet ID 0 on a Data or Fragment frame is
`OVPN-W3001`. Pin vector `helloack-site-id-loop` decodes at
the codec; the peer-site-id loop check (`OVPN-E7008`) runs in the M8
handshake.

`cargo test -p octorsvpn-core --test testkit` checks the fake clock,
in-memory path pair (including per-direction MTU drops), impairment
shim (loss, delay, reorder, duplicate, seed), metrics asserter, and
family coverage helper. Unit tests advance the fake clock and do not
sleep. The kit is family-independent; the helper itself runs `ipv4`
and `ipv6`.

`cargo test -p octorsvpn-endpoint` checks loop bounce, sink discard,
and generator emit and reply scoring. Inner IPv4 and IPv6 packets
both run. The pin inner vectors `generator-ipv4`, `generator-ipv6`,
`loop-bounce-ipv4`, and `loop-bounce-ipv6` must pass. Assertions use
the metrics snapshot. Inner packet rules are the protocol
`docs/ENDPOINTS.md`.

`cargo test -p octorsvpn-underlay` opens UDP sockets on `127.0.0.1` and
`::1`, checks Don't Fragment and link MTU, and fails an oversize send
locally. `cargo test -p octorsvpn-core --test path_udp` sends one frame
each way on a single path, counts too-big and live wire decode errors,
and asserts the M7 series from the metrics snapshot. Implementation
notes are in [`docs/UNDERLAY.md`](docs/UNDERLAY.md).

`cargo test -p octorsvpn-compat` checks the embedded table and the
spec §7.3 verdict, including site-id loop, deny list, missing release,
and unadvertised features. `cargo test -p octorsvpn-core --test handshake`
runs Hello/HelloAck on the fake clock and memory path, impairment
(loss, reorder, duplicate), the HelloAck-before-Hello hold, handshake
vectors, and UDP loopback on `127.0.0.1` and `::1`. Notes are in
[`docs/HANDSHAKE.md`](docs/HANDSHAKE.md).

`cargo test -p octorsvpn-core --test liveness` runs Ping/Pong on the
fake clock and memory path, limiter min/default/full, three-loss Down,
reconnect backoff, late and duplicate Pong drops, Data Packet ID, and
UDP loopback on `127.0.0.1` and `::1`. Raw paths do not ping. Notes
are in [`docs/LIVENESS.md`](docs/LIVENESS.md).

`cargo test -p octorsvpn-core --test site` runs the M10 site loop on
FakeClock and the memory path. `cargo test -p octorsvpn` runs the
in-process harness and the two-process gate on `127.0.0.1` and `::1`. Accept sends 10,000 packets at `rate_pps` 2000 and requires
0 lost and RTT under 50 ms. Notes are in [`docs/SITE.md`](docs/SITE.md).

`cargo test -p octorsvpn-endpoint --test fauxtun` replays every pin
`vectors/faux` fauxtun script, checks invalid-frame reasons, equal and
decreasing `t_us`, and ordered versus set expect matching. Notes are
in [`docs/FAUXTUN.md`](docs/FAUXTUN.md).

`cargo test -p octorsvpn-core --test sched` checks the M12 scheduler:
redundancy mapping, SRTT rank, ties, unsampled paths, hysteresis,
shortfall, Probing eligibility, and every pin `testdata/sched`
vector. Ranking is family-independent; the vectors also run under
`ipv4` and `ipv6` labels. Notes are in [`docs/SCHED.md`](docs/SCHED.md).

`cargo test -p octorsvpn-core --test multipath` checks M13: shared
Session and Packet ID, redundant copies, dedup across paths, saturated
skip, failover, mixed IPv4/IPv6 paths, pin `testdata/dedup` replay,
registry labels, and a three-path UDP run with 50% loss on one path.
Notes are in [`docs/MULTIPATH.md`](docs/MULTIPATH.md).

`cargo test -p octorsvpn-core --test dedup` checks the M11 window:
Packet ID 0, first packet, edges 4095/4096/4097, jumps, Session reset,
duplicates, out-of-order IDs, too-old IDs, `u64` near-max, pin Data
and Fragment vectors, and a reference-model property walk. Notes are
in [`docs/DEDUP.md`](docs/DEDUP.md).

## Coverage

CI job `coverage` measures the workspace with `cargo-llvm-cov`
(source-based coverage via `rustc -C instrument-coverage`). There is no
Codecov, Coveralls, or other outside service.

On every run the job uploads an HTML report as the `coverage-html`
workflow artifact. Open `html/index.html` from that artifact.

On a pull request the job also measures the base commit in a separate
worktree and posts one sticky comment (updated in place on later
pushes). The same table is written to the job summary. Columns:

- workspace line %, region %, and function % for the PR head and the base, plus the delta
- per-crate line % for the head and the base, plus the delta

The headline average is workspace line %. The coverage check fails when
that value on the PR is lower than the base, compared at two decimal
places, so a drop is visible and blocks auto-merge. Region % and
function % are reported and do not gate. cargo-llvm-cov default
filename exclusions apply (`tests/`, `examples/`, `benches/`,
`target/`, registry sources). Library crates and binaries are included.

On a push to `dev` or `main` the job reports head numbers only.

Local HTML report:

```bash
cargo install cargo-llvm-cov
cargo llvm-cov --workspace --html
```

The HTML lands in `target/llvm-cov/html`. `llvm-tools-preview` must be
installed for the active toolchain (`rustup component add llvm-tools-preview`).

Fuzzing needs nightly and stays out of required CI:

```bash
cargo +nightly fuzz run decode_frame --fuzz-dir crates/wire/fuzz -- -max_total_time=30
```

See [`crates/wire/fuzz/README.md`](crates/wire/fuzz/README.md).

`cargo test -p octorsvpn-metrics` checks the registry and that the JSON
snapshot contains `octovpn_build_info`, `octovpn_start_time_seconds`,
and `octovpn_metrics_series`.

`cargo test -p octorsvpn-log` loads `registry/messages.json` and checks
log records for level, code, msg, subsystem, and version.

`cargo test -p octorsvpn-config` loads every pin `valid-*.json` example
(21 at this pin), rejects every `invalid-*.json` example (47 at this
pin) with the catalog code named in `schema/config-invalid-codes.json`,
and checks that `fmt` is idempotent. IPv4 and IPv6 address fixtures
both run, including the default API listeners `127.0.0.1:9100` and
`[::1]:9100`. Top-level `site_id` is required (`OVPN-E2001` when
missing or `0`). Site `id` is required and unique. A `sites[].id`
equal to local `site_id` is `OVPN-E2011`. Path `role` is
`server` or `client`. A TUN `route_table` is a Linux table name matching
`^[A-Za-z_][A-Za-z0-9_.-]*$` or a number in `0..=4294967295`.
Generator keys `packet_size`, `rate_pps`, `family`, and `count` load as
typed settings on a generator endpoint and are `OVPN-E2010` on any
other endpoint type. Top-level `compat.deny[]` rows of
`implementation` and `software_version` load as typed config for M8.
Those rows add to the compatibility table deny list and cannot remove
table entries. Top-level `state_dir` holds `node.id`. Root or systemd
defaults to `/var/lib/octorsvpn`. A non-root process outside systemd MUST
set `state_dir` (`OVPN-E2012`). Draft.12 `docs/CONFIG.md` records
that `OVPN-E2012` is a startup check that resolves the effective
`state_dir`, not a load or schema error, so `check-config` does not
apply it and valid fixtures MAY omit `state_dir`. Empty `state_dir`
is `OVPN-E2001`. `api.tls.state_dir` defaults to top-level `state_dir`. Endpoint
`device` MAY be a faux object (`fauxtun` on `tun`, `fauxtap` on
`tap`). Relative `inject`, `capture`, and `expect` paths resolve
against the directory that contains the config file. A missing
inject file is `OVPN-E2001`. A decreasing inject `t_us` is
`OVPN-E2013`. The devices themselves are later milestones.

`cargo test -p octorsvpn-priv` injects capability state and checks
required caps from config, including IPv4 and IPv6 listeners. A path
`listen` below port 1024 needs `CAP_NET_BIND_SERVICE` only when
`role` is `server`. The ignored test
`privileged_tun_preflight_with_real_caps` needs `CAP_NET_ADMIN` and
stays out of the default CI job.

```bash
cargo run -p octorsvpn -- version
cargo run -p octorsvpn -- help
cargo run -p octorsvpncfg -- validate --config third_party/octovpn-protocol/schema/examples/valid-minimal.json
cargo run -p octorsvpn -- check-config --config third_party/octovpn-protocol/schema/examples/valid-minimal.json
cargo run -p octorsvpn -- check-privileges --config third_party/octovpn-protocol/schema/examples/valid-minimal.json
cargo run -p octorsvpn-peer -- --mode loop
cargo run -p octorsvpn-peer -- --mode loop --listen 127.0.0.1:4500 --site-id 200 --peer-site-id 100
```

`octorsvpn version` prints `git describe --tags --dirty`, or `v0.17.0-dev`
when no software tag is available. `version --json` prints
`implementation`, `version`, the pinned protocol tag, and `commit`.
`run`, `check-config`, and `check-privileges` take `--config FILE`.
When `--config` is omitted they read `/etc/octorsvpn/config.json`.
A missing file exits 1 with `OVPN-E2001` and names the path.
`check-privileges` reports whether the process holds the capabilities
the config needs and prints a `setcap` fix on failure.
Config files are pretty-printed JSON with a 2-space indent.
`octorsvpncfg init [--site-id N] [--out FILE]` writes a minimal document
to stdout or to `FILE`. `--site-id` must be a non-zero `u32`. If it is
omitted, init writes a random non-zero id. `validate` and `fmt` take
`--config FILE`.

Release notes accumulate in [`CHANGES.md`](CHANGES.md). Logo art is in
[`art/`](art/).
